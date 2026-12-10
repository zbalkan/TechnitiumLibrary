using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Running;
using BenchmarkDotNet.Exporters.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length == 2 && args[0] == "--counts")
{
    const int iterations = 2000;
    List<object> results = new();
    foreach (string scenario in ClassicalBenchmark.Scenarios)
    {
        ClassicalFixture counts = new(scenario, true);
        counts.Check(counts.Execute());
        int beforeRequests = counts.Requests;
        long beforeCalls = counts.Calls;
        for (int i = 0; i < iterations; i++) counts.Execute();
        counts.CheckCounts(iterations, counts.Requests - beforeRequests, counts.Calls - beforeCalls);
        ClassicalFixture timing = new(scenario, false);
        for (int i = 0; i < 4096; i++) timing.Execute();
        double[] ns = new double[iterations];
        int requests = timing.Requests;
        for (int i = 0; i < iterations; i++)
        {
            long start = Stopwatch.GetTimestamp();
            timing.Execute();
            ns[i] = Stopwatch.GetElapsedTime(start).TotalNanoseconds;
        }
        timing.Check(timing.Execute());
        if (timing.Requests - requests != (iterations + 1) * timing.ExpectedRequests)
            throw new InvalidOperationException("Unexpected timing fixture requests.");
        Array.Sort(ns);
        double Percentile(double p) => ns[(int)Math.Ceiling(p * iterations) - 1];
        results.Add(new { scenario, iterations, requests = counts.Requests - beforeRequests,
            verificationCalls = counts.Calls - beforeCalls, meanNs = ns.Average(),
            p50Ns = Percentile(0.50), p95Ns = Percentile(0.95), p99Ns = Percentile(0.99), maxNs = ns[^1], samplesNs = ns });
        Console.WriteLine($"{scenario}: {counts.Calls - beforeCalls} verifications, {counts.Requests - beforeRequests} requests, p95={Percentile(0.95):F0} ns");
    }
    File.WriteAllText(args[1], JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}
var summaries = BenchmarkSwitcher.FromAssembly(typeof(ClassicalBenchmark).Assembly).Run(args).ToArray();
return summaries.SelectMany(s => s.Reports).Count() == ClassicalBenchmark.Scenarios.Length &&
    summaries.SelectMany(s => s.Reports).All(r => r.Success && r.ResultStatistics is not null) ? 0 : 1;

[MemoryDiagnoser]
[SimpleJob(launchCount: 1, warmupCount: 5, iterationCount: 8)]
[JsonExporterAttribute.Full]
public class ClassicalBenchmark
{
    public static readonly string[] Scenarios = ["DNSKEY", "DS", "forwarding-default", "forwarding-anchor",
        "forwarding-unrelated-pqc", "positive", "nsec-nodata", "nsec3-nodata", "wildcard"];
    public IEnumerable<string> Cases => Scenarios;
    [ParamsSource(nameof(Cases))]
    public string Scenario { get; set; }
    private ClassicalFixture _fixture;
    private object _last;
    [GlobalSetup]
    public void Setup()
    {
        _fixture = new(Scenario, false);
        _fixture.Check(_fixture.Execute());
    }
    [Benchmark]
    public object Resolve() => _last = _fixture.Execute();
    [GlobalCleanup]
    public void Cleanup()
    {
        _fixture.Check(_last);
        if (_fixture.ExpectedRequests == 0 && _fixture.Requests != 0)
            throw new InvalidOperationException("Warm path issued an upstream request.");
    }
}

internal sealed class ClassicalFixture
{
    const string parent = "example.com";
    const string zone = "child.example.com";
    const string host = "www.child.example.com";
    const uint ttl = 3600;
    private readonly uint now = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    private readonly bool _instrument;
    private long _calls;
    private readonly FixtureClient _client;
    private readonly Func<object> _operation;
    private readonly string _scenario;
    private readonly DnsResourceRecordType _expectedType;
    public long Calls => _calls;
    public int Requests => _client.Requests;
    public int ExpectedRequests { get; }
    private int ExpectedVerifications { get; }

    // Bind once outside measurement. The delegate adapters account for real candidate policy creation.
    private delegate Task<IReadOnlyList<DnsResourceRecord>> KeysBaseline(IReadOnlyList<DnsResourceRecord> ds, DnsClient client, IDnsCache cache, ushort udp, DnsClient.ResolverContext context, CancellationToken token);
    private delegate Task<IReadOnlyList<DnsResourceRecord>> KeysCandidate(IReadOnlyList<DnsResourceRecord> ds, DnsClient client, IDnsCache cache, ushort udp, Dictionary<string,bool> policy, DnsClient.ResolverContext context, CancellationToken token);
    private delegate Task<IReadOnlyList<DnsResourceRecord>> DsBaseline(string name, DnsClass cls, IReadOnlyList<DnsResourceRecord> keys, DnsClient client, IDnsCache cache, ushort udp, DnsDatagram response, DnsClient.ResolverContext context, CancellationToken token);
    private delegate Task<IReadOnlyList<DnsResourceRecord>> DsCandidate(string name, DnsClass cls, IReadOnlyList<DnsResourceRecord> keys, DnsClient client, IDnsCache cache, ushort udp, DnsDatagram response, Dictionary<string,bool> policy, DnsClient.ResolverContext context, CancellationToken token);

    public ClassicalFixture(string scenario, bool instrument)
    {
        _scenario = scenario;
        _instrument = instrument;
        DnsResourceRecord[] keys = [Key(zone)];
        DnsResourceRecord[] childDs = [new(host, DnsResourceRecordType.DS, DnsClass.IN, ttl, Ds(host))];
        DnsResourceRecord[] ds = [new(zone, DnsResourceRecordType.DS, DnsClass.IN, ttl, Ds(zone))];
        DnsDatagram keyReply = Reply(zone, DnsResourceRecordType.DNSKEY, [..keys, Sign(keys, zone)]);
        DnsDatagram dsReply = Reply(host, DnsResourceRecordType.DS, [..childDs, Sign(childDs, zone)]);
        DnsDatagram address = AddressReply(scenario.StartsWith("forwarding-") || scenario is "DNSKEY" or "DS" ? "positive" : scenario);
        DnsQuestionRecord question = address.Question[0];
        var replies = new Dictionary<(string, DnsResourceRecordType), DnsDatagram>
        {
            [(zone, DnsResourceRecordType.DNSKEY)] = keyReply,
            [(host, DnsResourceRecordType.A)] = address
        };
        _client = new FixtureClient(replies) { DnssecValidation = true };
        _expectedType = scenario == "DNSKEY" ? DnsResourceRecordType.DNSKEY :
            scenario == "DS" ? DnsResourceRecordType.DS : DnsResourceRecordType.A;
        DnsCache cache = new();
        if (scenario is "DNSKEY" or "DS" || scenario.StartsWith("forwarding-"))
        {
            // Validate signatures before seeding secure records. This is setup only.
            Seed(cache, keyReply, keys);
            if (scenario == "DS") Seed(cache, dsReply, keys);
            if (scenario.StartsWith("forwarding-")) Seed(cache, address, keys);
            _client.Cache = cache;
            if (scenario == "DNSKEY")
            {
                MethodInfo method = typeof(DnsClient).GetMethod("GetDnsKeyForAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
                if (method.GetParameters().Length == typeof(KeysBaseline).GetMethod("Invoke")!.GetParameters().Length)
                {
                    var call = method.CreateDelegate<KeysBaseline>();
                    _operation = () => call(ds, _client, cache, 1232, new(), default).GetAwaiter().GetResult();
                }
                else if (method.GetParameters().Length == typeof(KeysCandidate).GetMethod("Invoke")!.GetParameters().Length)
                {
                    var call = method.CreateDelegate<KeysCandidate>();
                    _operation = () => call(ds, _client, cache, 1232, new(StringComparer.OrdinalIgnoreCase), new(), default).GetAwaiter().GetResult();
                }
                else
                    throw new InvalidOperationException("Unexpected DNSKEY retrieval signature: " + method);
            }
            else if (scenario == "DS")
            {
                MethodInfo method = typeof(DnsClient).GetMethod("GetDSForAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
                if (method.GetParameters().Length == typeof(DsBaseline).GetMethod("Invoke")!.GetParameters().Length)
                {
                    var call = method.CreateDelegate<DsBaseline>();
                    _operation = () => call(host, DnsClass.IN, keys, _client, cache, 1232, Reply(host, DnsResourceRecordType.DS, []), new(), default).GetAwaiter().GetResult();
                }
                else if (method.GetParameters().Length == typeof(DsCandidate).GetMethod("Invoke")!.GetParameters().Length)
                {
                    var call = method.CreateDelegate<DsCandidate>();
                    _operation = () => call(host, DnsClass.IN, keys, _client, cache, 1232, Reply(host, DnsResourceRecordType.DS, []), new(StringComparer.OrdinalIgnoreCase) { [zone] = false }, new(), default).GetAwaiter().GetResult();
                }
                else
                    throw new InvalidOperationException("Unexpected DS retrieval signature: " + method);
            }
            else
            {
                if (scenario != "forwarding-default")
                    _client.AddTrustAnchor(zone, Ds(zone));
                if (scenario == "forwarding-unrelated-pqc")
                    _client.AddTrustAnchor("unrelated.example.net", 1234, (DnssecAlgorithm)18, DnssecDigestType.SHA256, new byte[32]);
                _operation = () => _client.ResolveAsync(question).GetAwaiter().GetResult();
            }
        }
        else
        {
            _client.AddTrustAnchor(zone, Ds(zone));
            ExpectedRequests = 2;
            ExpectedVerifications = scenario == "positive" ? 2 : 3;
            _operation = () => _client.ResolveAsync(question).GetAwaiter().GetResult();
        }
    }

    private static void Seed(DnsCache cache, DnsDatagram response, DnsResourceRecord[] keys)
    {
        MethodInfo mark = typeof(DnsResourceRecord).GetMethod("SetDnssecStatus", BindingFlags.Instance | BindingFlags.NonPublic)!;
        foreach (DnsResourceRecord signature in response.Answer.Where(r => r.Type == DnsResourceRecordType.RRSIG))
        {
            DnsRRSIGRecordData sig = (DnsRRSIGRecordData)signature.RDATA;
            var rrset = response.Answer.Where(r => r.Type == sig.TypeCovered && r.Name == signature.Name).ToArray();
            if (!sig.IsSignatureValid(rrset, keys, out _)) throw new InvalidOperationException("Invalid seed signature.");
            mark.Invoke(signature, [DnssecStatus.Secure, true]);
            foreach (var rr in rrset) mark.Invoke(rr, [DnssecStatus.Secure, true]);
        }
        cache.CacheResponse(response);
    }

    public object Execute() => _operation();
    public void Check(object value)
    {
        if (value is DnsDatagram response)
        {
            if (response.RCODE != DnsResponseCode.NoError) throw new InvalidOperationException("Unexpected RCODE.");
            if (_scenario is "nsec-nodata" or "nsec3-nodata")
            {
                if (response.Answer.Count != 0 || !response.Authority.Any(r => (r.Type is DnsResourceRecordType.NSEC or DnsResourceRecordType.NSEC3) && r.DnssecStatus == DnssecStatus.Secure))
                    throw new InvalidOperationException("Negative response not authenticated.");
                return;
            }
            value = response.Answer;
        }
        if (value is not IReadOnlyList<DnsResourceRecord> records ||
            !records.Any(r => r.Type == _expectedType && r.DnssecStatus == DnssecStatus.Secure))
            throw new InvalidOperationException("Expected secure record: " + _scenario);
    }
    public void CheckCounts(int iterations, int requests, long calls)
    {
        if (requests != iterations * ExpectedRequests || calls != (long)iterations * ExpectedVerifications)
            throw new InvalidOperationException($"Unexpected counts: {_scenario} requests={requests}, calls={calls}.");
    }

    Ed25519PrivateKeyParameters PrivateKey(string name) =>
        new(SHA256.HashData(Encoding.ASCII.GetBytes("classical-differential:" + name)), 0);
    
    DnsResourceRecord Key(string name)
    {
        DnssecPublicKey key = DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, PrivateKey(name).GeneratePublicKey().GetEncoded());
        if (_instrument) key = new CountingKey(key, () => _calls++);
        return new(name, DnsResourceRecordType.DNSKEY, DnsClass.IN, ttl,
            new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519, key));
    }
    
    DnsDSRecordData Ds(string name) => ((DnsDNSKEYRecordData)Key(name).RDATA).CreateDS(name, DnssecDigestType.SHA256);
    
    DnsResourceRecord Sign(DnsResourceRecord[] rrset, string signer, bool wildcard = false, bool corrupt = false, bool expired = false)
    {
        DnsDNSKEYRecordData key = (DnsDNSKEYRecordData)Key(signer).RDATA;
        DnsResourceRecord first = rrset[0];
        DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
            DnsRRSIGRecordData.GetLabelCount(wildcard ? signer : first.Name), ttl,
            expired ? now - 3600 : now + 86400, now - 86400, key.ComputedKeyTag, signer, sig);
        if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[] input, out _))
            throw new InvalidOperationException("Fixture canonicalisation failed.");
        Ed25519Signer signing = new();
        signing.Init(true, PrivateKey(signer));
        signing.BlockUpdate(input, 0, input.Length);
        byte[] signature = signing.GenerateSignature();
        if (corrupt)
            signature[0] ^= 1;
        return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, ttl, Header(signature));
    }
    
    DnsDatagram Reply(string name, DnsResourceRecordType type, DnsResourceRecord[] answer, DnsResourceRecord[] authority = null,
        DnsResponseCode rcode = DnsResponseCode.NoError) =>
        new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, rcode,
            [new DnsQuestionRecord(name, type, DnsClass.IN)], answer, authority);
    
    DnsDatagram KeyReply(string name)
    {
        DnsResourceRecord[] keys = [Key(name)];
        return Reply(name, DnsResourceRecordType.DNSKEY, [.. keys, Sign(keys, name)]);
    }
    
    DnsDatagram AddressReply(string scenario)
    {
        if (scenario is "nsec-nodata" or "nsec3-nodata")
        {
            DnsResourceRecord soa = new(zone, DnsResourceRecordType.SOA, DnsClass.IN, ttl,
                new DnsSOARecordData("ns." + zone, "hostmaster." + zone, 1, 3600, 600, 86400, ttl));
            // Independent SHA-1 over the canonical wire name www.child.example.com, no salt or iterations.
            DnsResourceRecord denial = scenario == "nsec3-nodata"
                ? new("u5bththujajdro40dqi051qcupkqs8l8." + zone, DnsResourceRecordType.NSEC3, DnsClass.IN, ttl,
                    new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, [],
                        Convert.FromHexString("f157d8f63e9aa6dde0806ea402874cf669ae22a8"), [DnsResourceRecordType.TXT, DnsResourceRecordType.RRSIG]))
                : new(host, DnsResourceRecordType.NSEC, DnsClass.IN, ttl,
                    new DnsNSECRecordData("zzz." + zone, [DnsResourceRecordType.TXT, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
            return Reply(host, DnsResourceRecordType.A, [], [soa, Sign([soa], zone), denial, Sign([denial], zone)]);
        }
    
        DnsResourceRecord[] records = [new(host, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(IPAddress.Parse("192.0.2.1")))];
        bool wildcard = scenario is "wildcard" or "wildcard-no-proof";
        DnsResourceRecord[] authority = [];
        if (scenario == "wildcard")
        {
            DnsResourceRecord proof = new("a." + zone, DnsResourceRecordType.NSEC, DnsClass.IN, ttl,
                new DnsNSECRecordData("zzz." + zone, [DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
            authority = [proof, Sign([proof], zone)];
        }
    
        return Reply(host, DnsResourceRecordType.A,
            [.. records, Sign(records, zone, wildcard, scenario == "corrupt", scenario == "expired")], authority);
    }
    
    

    private sealed class CountingKey(DnssecPublicKey inner, Action count) : DnssecPublicKey(inner.RawPublicKey)
    {
        public override bool IsAlgorithmSupported => inner.IsAlgorithmSupported;
        public override bool IsSignatureValid(byte[] hash, byte[] signature, HashAlgorithmName algorithm)
        {
            count();
            return inner.IsSignatureValid(hash, signature, algorithm);
        }
    }

    private sealed class FixtureClient(Dictionary<(string, DnsResourceRecordType), DnsDatagram> replies) : DnsClient(IPAddress.Loopback)
    {
        public int Requests { get; private set; }
        protected override Task<DnsDatagram> InternalResolveAsync(DnsDatagram request,
            Func<DnsDatagram, CancellationToken, Task<DnsDatagram>> getValidatedResponseAsync = null,
            bool doNotReorderNameServers = false, ResolverContext context = null, CancellationToken cancellationToken = default)
        {
            Requests++;
            var q = request.Question[0];
            if (!replies.TryGetValue((q.Name.ToLowerInvariant(), q.Type), out var template))
                throw new InvalidOperationException("Unexpected fixture query: " + q);
            // Clone only record state, not cryptographic material; no signing in the timed operation.
            DnsDatagram response = ReplyCopy(template);
            return getValidatedResponseAsync is null ? Task.FromResult(response) : getValidatedResponseAsync(response, cancellationToken);
        }
        private static DnsDatagram ReplyCopy(DnsDatagram template) => new(0, true, DnsOpcode.StandardQuery,
            true, false, true, true, false, false, template.RCODE, template.Question,
            template.Answer.Select(r => r.CloneAs(r.Type)).ToArray(), template.Authority.Select(r => r.CloneAs(r.Type)).ToArray());
    }
}
