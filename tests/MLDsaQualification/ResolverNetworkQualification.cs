using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static partial class ResolverPolicyQualification
{
    // This fixture runs only in an isolated CI network namespace. The addresses
    // are TEST-NET-1 aliases on its loopback interface; it never queries public DNS.
    private static readonly IPAddress RootAddress = IPAddress.Parse("192.0.2.53");
    private static readonly IPAddress ParentAddress = IPAddress.Parse("192.0.2.54");
    private static readonly IPAddress ChildAddress = IPAddress.Parse("192.0.2.55");
    private const string RootNS = "root.fixture";
    private const string ParentNS = "ns." + Zone;
    private const string ChildNS = "ns." + ChildZone;
    private const string SecondHost = "second." + ChildZone;

    private sealed class LocalDnsFixture : IDisposable
    {
        private readonly UdpClient _socket;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _serve;
        private readonly TcpListener _listener;
        private readonly Task _serveTcp;
        private readonly int _udpLimit;
        private readonly ConcurrentDictionary<(string, DnsResourceRecordType), int> _truncated = new();
        private readonly ConcurrentDictionary<(string, DnsResourceRecordType), int> _tcpQueries = new();
        private readonly ConcurrentDictionary<(string, DnsResourceRecordType), int> _queries = new();
        private int _referrals;

        internal int Referrals => Volatile.Read(ref _referrals);
        internal string QueryTrace => string.Join(", ", _queries.Select(pair => $"[{pair.Key.Item1}]/{pair.Key.Item2}={pair.Value}"));

        internal LocalDnsFixture(IPAddress address, Func<DnsDatagram, DnsDatagram> respond, int udpLimit = 4096)
        {
            _udpLimit = udpLimit;
            _socket = new UdpClient(new IPEndPoint(address, 53));
            _listener = new TcpListener(address, 53);
            _listener.Start();
            _serve = Serve(respond);
            _serveTcp = ServeTcp(respond);
        }

        internal bool RetrievedOverTcp(string name, DnsResourceRecordType type)
            => _tcpQueries.ContainsKey((name, type));

        internal bool RetriedOverTcp(string name, DnsResourceRecordType type)
            => _truncated.ContainsKey((name, type)) && RetrievedOverTcp(name, type);

        internal int Queries(string name, DnsResourceRecordType type)
            => _queries.TryGetValue((name, type), out int count) ? count : 0;

        private async Task Serve(Func<DnsDatagram, DnsDatagram> respond)
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    UdpReceiveResult packet = await _socket.ReceiveAsync(_stop.Token);
                    using MemoryStream input = new(packet.Buffer);
                    DnsDatagram request = DnsDatagram.ReadFrom(input);
                    DnsQuestionRecord question = request.Question.Single();
                    _queries.AddOrUpdate((question.Name.ToLowerInvariant(), question.Type), 1, (_, old) => old + 1);
                    DnsDatagram response = respond(request);
                    if (response.Answer.Count == 0 && response.Authority.Any(r => r.Type == DnsResourceRecordType.NS))
                        Interlocked.Increment(ref _referrals);

                    using MemoryStream output = new();
                    response.WriteTo(output);
                    if (output.Length > _udpLimit)
                    {
                        _truncated.AddOrUpdate((question.Name.ToLowerInvariant(), question.Type), 1, (_, old) => old + 1);
                        DnsDatagram truncated = new(request.Identifier, true, DnsOpcode.StandardQuery, response.AuthoritativeAnswer, true,
                            request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question,
                            udpPayloadSize: (ushort)_udpLimit, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                        output.SetLength(0);
                        truncated.WriteTo(output);
                    }
                    Require(output.Length <= _udpLimit, "Truncated response exceeds UDP limit.");
                    await _socket.SendAsync(output.ToArray(), packet.RemoteEndPoint, _stop.Token);
                }
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        }

        private async Task ServeTcp(Func<DnsDatagram, DnsDatagram> respond)
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    using TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    using NetworkStream stream = client.GetStream();
                    // The resolver can reuse a TCP connection for subsequent DNSKEY queries.
                    while (!_stop.IsCancellationRequested)
                    {
                        DnsDatagram request;
                        try
                        {
                            request = await DnsDatagram.ReadFromTcpAsync(stream, cancellationToken: _stop.Token);
                        }
                        catch (EndOfStreamException)
                        {
                            break; //peer closed the connection
                        }

                        DnsQuestionRecord question = request.Question.Single();
                        DnsDatagram response = respond(request);
                        _tcpQueries.AddOrUpdate((question.Name.ToLowerInvariant(), question.Type), 1, (_, old) => old + 1);
                        await response.WriteToTcpAsync(stream, cancellationToken: _stop.Token);
                        Console.WriteLine($"TCP fixture: [{question.Name}]/{question.Type}");
                    }
                }
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        }

        public void Dispose()
        {
            _stop.Cancel();
            try { Task.WhenAll(_serve, _serveTcp).GetAwaiter().GetResult(); }
            finally
            {
                _listener.Stop();
                _socket.Dispose();
                _stop.Dispose();
            }
        }
    }

    private static DnsDatagram WireResponse(DnsDatagram request, DnsResourceRecord[] answer = null, DnsResourceRecord[] authority = null, DnsResourceRecord[] additional = null, bool authoritative = true)
        => new(request.Identifier, true, DnsOpcode.StandardQuery, authoritative, false, request.RecursionDesired, false, false, request.CheckingDisabled,
            DnsResponseCode.NoError, request.Question, answer, authority, additional, 4096, EDnsHeaderFlags.DNSSEC_OK);

    private static DnsDatagram WireKeys(DnsDatagram request, DnsResourceRecord[] keys, DnsResourceRecord signer)
        => WireResponse(request, [.. keys, Sign(keys, signer)]);

    private static DnsResourceRecord Ns(string owner, string ns)
        => new(owner, DnsResourceRecordType.NS, DnsClass.IN, Ttl, new DnsNSRecordData(ns));

    private static DnsResourceRecord Address(string owner, IPAddress address)
        => new(owner, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(address));

    private static DnsDatagram Referral(DnsDatagram request, string zone, string ns, IPAddress address, DnsResourceRecord[] keys, DnsResourceRecord signer)
    {
        DnsResourceRecord[] ds = keys.Select(k => Ds(k, zone)).ToArray();
        return WireResponse(request, authority: [Ns(zone, ns), .. ds, Sign(ds, signer)], additional: [Address(ns, address)], authoritative: false);
    }

    private static void QualifyRecursiveNetwork(int scenario)
    {
        int udpLimit = scenario == 5 ? 1232 : 4096;
        bool strictParent = scenario is 3 or 4;
        bool strictChild = !strictParent && scenario != 7;
        bool shouldReject = scenario is 1 or 2 or 4 or 6;
        DnsResourceRecord root = Key(DnssecAlgorithm.ED25519, "");
        DnsResourceRecord parentEd = Key(DnssecAlgorithm.ED25519);
        DnsResourceRecord parentMl = Key(DnssecAlgorithm.MLDSA44);
        DnsResourceRecord childEd = Key(DnssecAlgorithm.ED25519, ChildZone);
        DnsResourceRecord childMl = Key(DnssecAlgorithm.MLDSA44, ChildZone);
        DnsResourceRecord[] ParentKeys() => strictParent ? [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)] : [Key(DnssecAlgorithm.ED25519)];
        DnsResourceRecord[] ChildKeys() => strictChild || scenario == 7 ? [Key(DnssecAlgorithm.MLDSA44, ChildZone), Key(DnssecAlgorithm.ED25519, ChildZone)] : [Key(DnssecAlgorithm.ED25519, ChildZone)];
        DnsResourceRecord[] ChildDsKeys() => scenario == 7 ? [childEd] : ChildKeys();

        FieldInfo hints = typeof(DnsClient).GetField("IPv4_ROOT_HINTS", BindingFlags.NonPublic | BindingFlags.Static)!;
        FieldInfo anchors = typeof(DnsClient).GetField("ROOT_TRUST_ANCHORS", BindingFlags.NonPublic | BindingFlags.Static)!;
        object originalHints = hints.GetValue(null);
        object originalAnchors = anchors.GetValue(null);
        hints.SetValue(null, (IReadOnlyList<NameServerAddress>)[new NameServerAddress(RootNS, RootAddress)]);
        anchors.SetValue(null, (IReadOnlyList<DnsResourceRecord>)[Ds(root, "")]);

        try
        {
            using LocalDnsFixture rootServer = new(RootAddress, request =>
            {
                DnsQuestionRecord q = request.Question[0];
                if (q.Name.Length == 0 && q.Type == DnsResourceRecordType.NS)
                {
                    DnsResourceRecord[] ns = [Ns("", RootNS)];
                    return WireResponse(request, [.. ns, Sign(ns, root)], additional: [Address(RootNS, RootAddress)]);
                }
                if (q.Name.Length == 0 && q.Type == DnsResourceRecordType.DNSKEY)
                    return WireKeys(request, [Key(DnssecAlgorithm.ED25519, "")], root);
                if (q.Name.Equals(Zone, StringComparison.OrdinalIgnoreCase) && q.Type == DnsResourceRecordType.DS)
                {
                    DnsResourceRecord[] ds = ParentKeys().Select(k => Ds(k, Zone)).ToArray();
                    return WireResponse(request, [.. ds, Sign(ds, root)]);
                }
                if (q.Name.EndsWith("." + Zone, StringComparison.OrdinalIgnoreCase))
                    return Referral(request, Zone, ParentNS, ParentAddress, ParentKeys(), root);
                throw new InvalidOperationException("Unexpected root query " + q);
            }, udpLimit);
            using LocalDnsFixture parentServer = new(ParentAddress, request =>
            {
                DnsQuestionRecord q = request.Question[0];
                if (q.Name.Equals(Zone, StringComparison.OrdinalIgnoreCase) && q.Type == DnsResourceRecordType.DNSKEY)
                    return WireKeys(request, ParentKeys(), strictParent ? parentMl : parentEd);
                if (q.Name.Equals(ChildZone, StringComparison.OrdinalIgnoreCase) && q.Type == DnsResourceRecordType.DS)
                {
                    DnsResourceRecord[] ds = ChildDsKeys().Select(k => Ds(k, ChildZone)).ToArray();
                    DnsResourceRecord sig = Sign(ds, scenario == 4 ? parentEd : strictParent ? parentMl : parentEd, corrupt: scenario == 6);
                    if (scenario == 6)
                        return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, true, request.CheckingDisabled,
                            DnsResponseCode.NoError, request.Question, [.. ds, sig], udpPayloadSize: 4096, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                    return WireResponse(request, [.. ds, sig]);
                }
                if (q.Name.EndsWith("." + ChildZone, StringComparison.OrdinalIgnoreCase))
                {
                    if (scenario == 6)
                    {
                        DnsResourceRecord[] ds = ChildDsKeys().Select(k => Ds(k, ChildZone)).ToArray();
                        return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, true, request.CheckingDisabled,
                            DnsResponseCode.NoError, request.Question, authority: [Ns(ChildZone, ChildNS), .. ds, Sign(ds, parentEd, corrupt: true)],
                            additional: [Address(ChildNS, ChildAddress)], udpPayloadSize: 4096, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                    }
                    return Referral(request, ChildZone, ChildNS, ChildAddress, ChildDsKeys(), scenario == 4 ? parentEd : strictParent ? parentMl : parentEd);
                }
                throw new InvalidOperationException("Unexpected parent query " + q);
            }, udpLimit);
            using LocalDnsFixture childServer = new(ChildAddress, request =>
            {
                DnsQuestionRecord q = request.Question[0];
                if (q.Name.Equals(ChildZone, StringComparison.OrdinalIgnoreCase) && q.Type == DnsResourceRecordType.DNSKEY)
                    return WireKeys(request, ChildKeys(), strictChild ? childMl : childEd);
                if (q.Type == DnsResourceRecordType.A && (q.Name.Equals(Host, StringComparison.OrdinalIgnoreCase) || q.Name.Equals(SecondHost, StringComparison.OrdinalIgnoreCase)))
                {
                    DnsResourceRecord[] answer = [Address(q.Name, IPAddress.Parse("192.0.2.1"))];
                    DnsResourceRecord signer = scenario == 2 ? parentEd : scenario == 1 || !strictChild ? childEd : childMl;
                    return WireResponse(request, [.. answer, Sign(answer, signer)]);
                }
                throw new InvalidOperationException("Unexpected child query " + q);
            }, udpLimit);

            DnsCache cache = new();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(15));
            DnsDatagram Resolve(string name) => DnsClient.RecursiveResolveAsync(new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN),
                cache, udpPayloadSize: (ushort)udpLimit, dnssecValidation: true, retries: 1, timeout: 1000, concurrency: 1, cancellationToken: timeout.Token).GetAwaiter().GetResult();

            bool rejected = false;
            try
            {
                DnsDatagram response = Resolve(Host);
                Require(response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus == DnssecStatus.Secure, "Recursive answer not authenticated.");
            }
            catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException") { rejected = true; }

            Require(rejected == shouldReject, "Unexpected recursive DNSSEC outcome.");
            Console.WriteLine($"Recursive fixture {scenario}: root {rootServer.QueryTrace}; parent {parentServer.QueryTrace}; child {childServer.QueryTrace}");
            Require(rootServer.Referrals > 0 && parentServer.Referrals > 0, "Recursive entry point did not traverse both referrals.");
            if (scenario is not (4 or 6))
                Require(childServer.Queries(Host, DnsResourceRecordType.A) > 0, "Child authority was not reached.");
            else
                Require(childServer.Queries(Host, DnsResourceRecordType.A) == 0 && childServer.Queries(ChildZone, DnsResourceRecordType.DNSKEY) == 0, "Invalid parent referral advanced to child.");

            if (scenario == 5)
            {
                // The resolver may use TCP directly after the signed answer was truncated.
                Require(childServer.RetrievedOverTcp(ChildZone, DnsResourceRecordType.DNSKEY), "DNSKEY was not retrieved over TCP.");
                Require(childServer.RetriedOverTcp(Host, DnsResourceRecordType.A), "Signed answer UDP truncation did not trigger TCP retrieval.");
            }

            if (scenario == 0)
            {
                int rootReferrals = rootServer.Referrals;
                int parentReferrals = parentServer.Referrals;
                DnsDatagram cachedReferralResponse = Resolve(SecondHost);
                Require(cachedReferralResponse.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus == DnssecStatus.Secure, "Warm referral did not authenticate child response.");
                Require(rootServer.Referrals == rootReferrals && parentServer.Referrals == parentReferrals && childServer.Queries(SecondHost, DnsResourceRecordType.A) > 0, "Warm referral path was not exercised.");
            }
        }
        finally
        {
            hints.SetValue(null, originalHints);
            anchors.SetValue(null, originalAnchors);
        }
    }

    internal static void RunNetwork(Action<string, Action> check)
    {
        foreach (var scenario in new (int Id, string Name)[]
        {
            (0, "Recursive network: strict child and warm referral cache"),
            (1, "Recursive network: strict child rejects classical signature"),
            (2, "Recursive network: strict child rejects ancestor signature"),
            (3, "Recursive network: strict parent permits classical child"),
            (4, "Recursive network: strict parent rejects classical referral DS signature"),
            (5, "Recursive network: UDP truncation and TCP authentication at 1232 bytes"),
            (6, "Recursive network: forged AD and invalid ML-DSA referral DS rejected"),
            (7, "Recursive network: published ML-DSA key without DS permits classical authentication")
        })
            check(scenario.Name, () => QualifyRecursiveNetwork(scenario.Id));
    }
}
