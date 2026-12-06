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
        private readonly ConcurrentDictionary<(string, DnsResourceRecordType), int> _queries = new();
        private int _referrals;

        internal int Referrals => Volatile.Read(ref _referrals);
        internal string QueryTrace => string.Join(", ", _queries.Select(pair => $"[{pair.Key.Item1}]/{pair.Key.Item2}={pair.Value}"));

        internal LocalDnsFixture(IPAddress address, Func<DnsDatagram, DnsDatagram> respond)
        {
            _socket = new UdpClient(new IPEndPoint(address, 53));
            _serve = Serve(respond);
        }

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
                    Require(output.Length <= 4096, "Fixture requires TCP; UDP response exceeds advertised buffer.");
                    await _socket.SendAsync(output.ToArray(), packet.RemoteEndPoint, _stop.Token);
                }
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        }

        public void Dispose()
        {
            _stop.Cancel();
            try { _serve.GetAwaiter().GetResult(); }
            finally
            {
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
        bool strictParent = scenario is 3 or 4;
        bool strictChild = !strictParent;
        bool shouldReject = scenario is 1 or 2 or 4;
        DnsResourceRecord root = Key(DnssecAlgorithm.ED25519, "");
        DnsResourceRecord parentEd = Key(DnssecAlgorithm.ED25519);
        DnsResourceRecord parentMl = Key(DnssecAlgorithm.MLDSA44);
        DnsResourceRecord childEd = Key(DnssecAlgorithm.ED25519, ChildZone);
        DnsResourceRecord childMl = Key(DnssecAlgorithm.MLDSA44, ChildZone);
        DnsResourceRecord[] ParentKeys() => strictParent ? [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)] : [Key(DnssecAlgorithm.ED25519)];
        DnsResourceRecord[] ChildKeys() => strictChild ? [Key(DnssecAlgorithm.MLDSA44, ChildZone), Key(DnssecAlgorithm.ED25519, ChildZone)] : [Key(DnssecAlgorithm.ED25519, ChildZone)];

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
            });
            using LocalDnsFixture parentServer = new(ParentAddress, request =>
            {
                DnsQuestionRecord q = request.Question[0];
                if (q.Name.Equals(Zone, StringComparison.OrdinalIgnoreCase) && q.Type == DnsResourceRecordType.DNSKEY)
                    return WireKeys(request, ParentKeys(), strictParent ? parentMl : parentEd);
                if (q.Name.Equals(ChildZone, StringComparison.OrdinalIgnoreCase) && q.Type == DnsResourceRecordType.DS)
                {
                    DnsResourceRecord[] ds = ChildKeys().Select(k => Ds(k, ChildZone)).ToArray();
                    return WireResponse(request, [.. ds, Sign(ds, scenario == 4 ? parentEd : strictParent ? parentMl : parentEd)]);
                }
                if (q.Name.EndsWith("." + ChildZone, StringComparison.OrdinalIgnoreCase))
                    return Referral(request, ChildZone, ChildNS, ChildAddress, ChildKeys(), scenario == 4 ? parentEd : strictParent ? parentMl : parentEd);
                throw new InvalidOperationException("Unexpected parent query " + q);
            });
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
            });

            DnsCache cache = new();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(15));
            DnsDatagram Resolve(string name) => DnsClient.RecursiveResolveAsync(new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN),
                cache, udpPayloadSize: 4096, dnssecValidation: true, retries: 1, timeout: 1000, concurrency: 1, cancellationToken: timeout.Token).GetAwaiter().GetResult();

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
            if (scenario != 4)
                Require(childServer.Queries(Host, DnsResourceRecordType.A) > 0, "Child authority was not reached.");
            else
                Require(childServer.Queries(Host, DnsResourceRecordType.A) == 0, "Invalid parent referral advanced to child.");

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
            (4, "Recursive network: strict parent rejects classical referral DS signature")
        })
            check(scenario.Name, () => QualifyRecursiveNetwork(scenario.Id));
    }
}
