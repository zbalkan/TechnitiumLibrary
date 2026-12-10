using System.Security.Cryptography;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

// Public bridge for the separate benchmark executable; not part of the library.
public sealed record CacheBenchmarkFixture(Action Execute, Func<long> VerificationCalls, Func<int> Requests)
{
    public static CacheBenchmarkFixture Create(string path, bool strict, bool instrument)
        => ResolverPolicyQualification.CreateCacheBenchmark(path, strict, instrument);
}

internal static partial class ResolverPolicyQualification
{
    private sealed class CountingKey : DnssecPublicKey
    {
        private readonly DnssecPublicKey _inner;
        internal long Calls { get; private set; }

        internal CountingKey(DnssecPublicKey inner) : base(inner.RawPublicKey)
            => _inner = inner;

        public override bool IsAlgorithmSupported => _inner.IsAlgorithmSupported;

        public override bool IsSignatureValid(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm)
        {
            Calls++;
            return _inner.IsSignatureValid(hash, signature, hashAlgorithm);
        }
    }

    internal static CacheBenchmarkFixture CreateCacheBenchmark(string path, bool strict, bool instrument)
    {
        DnssecAlgorithm algorithm = strict ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519;
        DnsResourceRecord original = Key(algorithm);
        DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)original.RDATA;
        CountingKey counter = instrument ? new(data.PublicKey) : null;
        DnsResourceRecord key = instrument
            ? new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl,
                new DnsDNSKEYRecordData(data.Flags, data.Protocol, algorithm, counter))
            : original;

        DnsResourceRecord[] keys = [key];
        DnsResourceRecord[] ds = [Ds(key)];
        DnsResourceRecord keySignature = Sign(keys, original);
        Validate(keys, [keySignature], keys, Policy(strict), true);
        DnsCache cache = new();
        cache.CacheResponse(KeyResponse(keys, keySignature));
        FixtureClient client = new() { Cache = cache, DnssecValidation = true };
        Action operation;

        switch (path)
        {
            case "DNSKEY":
                operation = () =>
                {
                    Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
                    var result = RetrieveKeys(ds, client, cache, policy, new());
                    Require(policy[Zone] == strict &&
                        result.Single(r => r.Type == DnsResourceRecordType.DNSKEY).DnssecStatus == DnssecStatus.Secure,
                        "Warm DNSKEY authentication changed.");
                };
                break;

            case "DS":
                DnsResourceRecord[] childDS = [Ds(Key(DnssecAlgorithm.ED25519, ChildZone), ChildZone)];
                DnsResourceRecord dsSignature = Sign(childDS, original);
                Validate(childDS, [dsSignature], keys, Policy(strict), true);
                cache.CacheResponse(DSResponse(DnsResponseCode.NoError, [.. childDS, dsSignature]));
                operation = () =>
                {
                    var result = RetrieveDS(keys, client, cache, strict, new());
                    Require(result.Count == 1 && result[0].DnssecStatus == DnssecStatus.Secure,
                        "Warm DS authentication changed.");
                };
                break;

            case "Forwarding":
                const string name = "www." + Zone;
                DnsResourceRecord[] answer = [new(name, DnsResourceRecordType.A, DnsClass.IN, Ttl,
                    new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))];
                DnsResourceRecord signature = Sign(answer, original);
                Validate(answer, [signature], keys, Policy(strict), true);
                DnsQuestionRecord question = new(name, DnsResourceRecordType.A, DnsClass.IN);
                cache.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                    DnsResponseCode.NoError, [question], [.. answer, signature]));
                client.AddTrustAnchor(Zone, (DnsDSRecordData)ds[0].RDATA);
                operation = () =>
                {
                    var result = client.ResolveAsync(question).GetAwaiter().GetResult();
                    Require(result.RCODE == DnsResponseCode.NoError &&
                        result.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus == DnssecStatus.Secure,
                        "Warm forwarding authentication changed.");
                };
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(path));
        }

        long initialCalls = counter?.Calls ?? 0;
        return new(operation, () => (counter?.Calls ?? 0) - initialCalls, () => client.Requests);
    }
}
