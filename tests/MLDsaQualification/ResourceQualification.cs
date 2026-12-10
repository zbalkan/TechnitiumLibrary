using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

// Test-only bridge; all key material is generated for the isolated fixtures.
public sealed record CryptoCostFixture(Func<DnssecPublicKey> Decode, Action ProviderSetup,
    Func<byte[]> Canonicalise, Func<bool> Verify, Func<bool> Reject, Func<bool> VerifyRrsig,
    Func<DnsDatagram> ValidateResponse, Action Check)
{
    public static CryptoCostFixture Create(string algorithm, int records) =>
        ResolverPolicyQualification.CreateCryptoCost(algorithm, records);
}

public static class ResourceMeasurements
{
    public static object Memory(string algorithm, int count, bool cached) =>
        ResolverPolicyQualification.MeasureMemory(algorithm, count, cached);
    public static object Load(string profile, bool cold, bool rollover, int workers, int iterations) =>
        ResolverPolicyQualification.MeasureLoad(profile, cold, rollover, workers, iterations);
}

internal static partial class ResolverPolicyQualification
{
    private static DnssecAlgorithm MeasurementAlgorithm(string name) =>
        Enum.Parse<DnssecAlgorithm>(name);

    private delegate Task ValidateCostDelegate(DnsDatagram response, IReadOnlyList<DnsResourceRecord> keys,
        IReadOnlyList<string> unsigned, Dictionary<string, bool> policy, DnsClient.ResolverContext context);

    internal static CryptoCostFixture CreateCryptoCost(string name, int count)
    {
        DnssecAlgorithm algorithm = MeasurementAlgorithm(name);
        DnsResourceRecord[] rrset = Enumerable.Range(1, count).Select(i =>
            new DnsResourceRecord(Zone, DnsResourceRecordType.A, DnsClass.IN, Ttl,
                new DnsARecordData(IPAddress.Parse("192.0.2." + i)))).ToArray();
        DnsResourceRecord key, signature;
        Action setup;
        if (algorithm == DnssecAlgorithm.ECDSAP256SHA256)
        {
            using ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters pub = signer.ExportParameters(false);
            DnssecEcdsaPublicKey parsed = new(pub);
            key = new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl,
                new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, algorithm, parsed));
            DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)key.RDATA;
            DnsRRSIGRecordData Header(byte[] sig) => new(DnsResourceRecordType.A, algorithm,
                DnsRRSIGRecordData.GetLabelCount(Zone), Ttl, Now + 86400, Now - 86400,
                data.ComputedKeyTag, Zone, sig);
            Require(DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[] hash, out _),
                "ECDSA fixture hash failed.");
            signature = new(Zone, DnsResourceRecordType.RRSIG, DnsClass.IN, Ttl,
                Header(signer.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
            setup = () => { using ECDsa verifier = ECDsa.Create(pub); };
        }
        else
        {
            key = Key(algorithm);
            signature = Sign(rrset, key);
            byte[] raw = ((DnsDNSKEYRecordData)key.RDATA).PublicKey.RawPublicKey;
            if (algorithm == DnssecAlgorithm.MLDSA44)
            {
                MLDsaPublicKeyParameters pub = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, raw);
                setup = () => { MLDsaSigner verifier = new(MLDsaParameters.ml_dsa_44, false); verifier.Init(false, pub); };
            }
            else
            {
                Ed25519PublicKeyParameters pub = new(raw);
                setup = () => { Ed25519Signer verifier = new(); verifier.Init(false, pub); };
            }
        }
        DnssecPublicKey publicKey = ((DnsDNSKEYRecordData)key.RDATA).PublicKey;
        byte[] rawPublicKey = publicKey.RawPublicKey;
        DnsRRSIGRecordData rrsig = (DnsRRSIGRecordData)signature.RDATA;
        byte[] Canonicalise()
        {
            if (!DnsRRSIGRecordData.TryGetRRSetHash(rrsig, rrset, out byte[] input, out _))
                throw new InvalidOperationException("Canonicalisation failed.");
            return input;
        }
        byte[] canonical = Canonicalise();
        byte[] invalid = (byte[])rrsig.Signature.Clone();
        invalid[0] ^= 1;
        HashAlgorithmName hashAlgorithm = DnsRRSIGRecordData.GetHashAlgorithmName(algorithm);
        DnsResourceRecord[] keys = [key];
        var validate = ValidateMethod.CreateDelegate<ValidateCostDelegate>();
        bool strict = algorithm == DnssecAlgorithm.MLDSA44;
        DnsDatagram ValidateResponse()
        {
            DnsResourceRecord[] records = [.. rrset.Select(r => r.CloneAs(r.Type)), signature.CloneAs(signature.Type)];
            DnsDatagram response = new(0, true, DnsOpcode.StandardQuery, true, false, false, false, false, false,
                DnsResponseCode.NoError, [new DnsQuestionRecord(Zone, DnsResourceRecordType.A, DnsClass.IN)], records);
            validate(response, keys, null, Policy(strict), new()).GetAwaiter().GetResult();
            return response;
        }
        bool Verify() => publicKey.IsSignatureValid(canonical, rrsig.Signature, hashAlgorithm);
        bool Reject() => !publicKey.IsSignatureValid(canonical, invalid, hashAlgorithm);
        bool VerifyRrsig() => rrsig.IsSignatureValid(rrset, keys, out _);
        void Check()
        {
            Require(Verify() && Reject() && VerifyRrsig(), "Crypto measurement fixture failed.");
            Require(ValidateResponse().Answer.All(r => r.DnssecStatus == DnssecStatus.Secure),
                "Response validation fixture failed.");
            if (strict)
                Require(!publicKey.IsSignatureValid(canonical, new byte[2419], hashAlgorithm),
                    "Truncated signature was accepted.");
        }
        Check();
        return new(() => DnssecPublicKey.Parse(algorithm, rawPublicKey), setup, Canonicalise,
            Verify, Reject, VerifyRrsig, ValidateResponse, Check);
    }

    private static long FullCollection() => GC.GetTotalMemory(true);

    private static DnsDatagram MemoryKeyResponse(DnssecAlgorithm algorithm, int index)
    {
        string owner = $"z{index}.memory.example";
        DnsResourceRecord key = Key(algorithm, owner);
        DnsResourceRecord[] keys = [key];
        DnsResourceRecord signature = Sign(keys, key);
        return ProvenanceWire(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, false, false,
            false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord(owner, DnsResourceRecordType.DNSKEY, DnsClass.IN)], [key, signature]));
    }

    private static DnsDatagram MemoryQuery(int index) =>
        new(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord($"z{index}.memory.example", DnsResourceRecordType.DNSKEY, DnsClass.IN)],
            null, null, null, 1232, EDnsHeaderFlags.DNSSEC_OK);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static (long before, long retained, long afterFlush) PopulateMemory(DnssecAlgorithm algorithm, int count, bool cached)
    {
        // Warm the same path before collecting the baseline; no signing or allocation timing here.
        DnsCache cache = new();
        List<DnsDatagram> parsed = new();
        long before = FullCollection();
        for (int i = 0; i < count; i++)
        {
            DnsDatagram response = MemoryKeyResponse(algorithm, i);
            if (cached)
            {
                DnsResourceRecord[] keys = [response.Answer[0]];
                Validate(keys, [response.Answer[1]], keys,
                    new(StringComparer.OrdinalIgnoreCase) { [keys[0].Name] = algorithm == DnssecAlgorithm.MLDSA44 }, true);
                cache.CacheResponse(response);
            }
            else
                parsed.Add(response);
        }
        if (cached)
        {
            foreach (int i in new[] { 0, count - 1 })
            {
                DnsDatagram response = cache.QueryAsync(MemoryQuery(i)).GetAwaiter().GetResult();
                Require(response is not null && response.Answer.Any(r => r.Type == DnsResourceRecordType.DNSKEY &&
                    r.DnssecStatus == DnssecStatus.Secure), "Retained cache entry was not found.");
            }
        }
        else
            Require(parsed.Count == count && parsed.All(r => r.Answer.Count == 2), "Incomplete parsed population.");
        long retained = FullCollection();
        cache.Flush();
        parsed.Clear();
        if (cached)
        {
            DnsDatagram response = cache.QueryAsync(MemoryQuery(0)).GetAwaiter().GetResult();
            Require(response is null || !response.Answer.Any(r => r.Type == DnsResourceRecordType.DNSKEY),
                "Flushed cache still returned DNSKEY.");
        }
        long afterFlush = FullCollection();
        GC.KeepAlive(cache);
        GC.KeepAlive(parsed);
        return (before, retained, afterFlush);
    }

    internal static object MeasureMemory(string name, int count, bool cached)
    {
        DnssecAlgorithm algorithm = MeasurementAlgorithm(name);
        PopulateMemory(algorithm, 4, cached);
        long start = FullCollection();
        var result = PopulateMemory(algorithm, count, cached);
        long released = FullCollection();
        return new { algorithm = name, count, cached, baselineBytes = result.before, retainedBytes = result.retained,
            deltaBytes = result.retained - result.before, bytesPerEntry = (double)(result.retained - result.before) / count,
            afterFlushBytes = result.afterFlush, afterScopeBytes = released, beforeScopeBytes = start,
            workingSetBytes = Process.GetCurrentProcess().WorkingSet64 };
    }

    private sealed class LoadCountingKey(DnssecPublicKey inner, Action count) : DnssecPublicKey(inner.RawPublicKey)
    {
        public override bool IsAlgorithmSupported => inner.IsAlgorithmSupported;
        public override bool IsSignatureValid(byte[] hash, byte[] signature, HashAlgorithmName algorithm)
        {
            count();
            return inner.IsSignatureValid(hash, signature, algorithm);
        }
    }

    private sealed class LoadClient(DnsDatagram keyReply, DnsDatagram answerReply) : DnsClient(IPAddress.Loopback)
    {
        private int _requests;
        public int Requests => Volatile.Read(ref _requests);
        protected override Task<DnsDatagram> InternalResolveAsync(DnsDatagram request,
            Func<DnsDatagram, CancellationToken, Task<DnsDatagram>> getValidatedResponseAsync = null,
            bool doNotReorderNameServers = false, ResolverContext context = null, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _requests);
            var q = request.Question[0];
            DnsDatagram template = q.Name == keyReply.Question[0].Name && q.Type == DnsResourceRecordType.DNSKEY
                ? keyReply : q.Equals(answerReply.Question[0]) ? answerReply :
                    throw new InvalidOperationException("Unexpected load fixture query: " + q);
            DnsDatagram response = new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                template.RCODE, template.Question, template.Answer.Select(r => r.CloneAs(r.Type)).ToArray());
            return getValidatedResponseAsync is null ? Task.FromResult(response) : getValidatedResponseAsync(response, cancellationToken);
        }
    }

    private sealed record LoadFixture(Action Resolve, Func<long> Calls, Func<int> Requests);

    private static LoadFixture CreateLoad(bool strict, bool cold, bool rollover, bool instrument)
    {
        DnssecAlgorithm algorithm = strict ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519;
        // The classical control uses one key; rollover applies to ML-DSA.
        DnsResourceRecord[] originals = strict && rollover ? [Key(algorithm), Key(algorithm, generation: 1)] : [Key(algorithm)];
        long calls = 0;
        DnsResourceRecord[] keys = originals.Select(record =>
        {
            var data = (DnsDNSKEYRecordData)record.RDATA;
            return instrument ? new DnsResourceRecord(record.Name, record.Type, record.Class, Ttl,
                new DnsDNSKEYRecordData(data.Flags, data.Protocol, algorithm,
                    new LoadCountingKey(data.PublicKey, () => Interlocked.Increment(ref calls)))) : record;
        }).ToArray();
        DnsResourceRecord[] keySigs = originals.Select((key, i) => Sign(keys, key, generation: i)).ToArray();
        DnsResourceRecord[] rrset = [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl,
            new DnsARecordData(IPAddress.Parse("192.0.2.1")))];
        DnsResourceRecord[] signatures = originals.Select((key, i) => Sign(rrset, key, generation: i)).ToArray();
        DnsDatagram keyReply = KeyResponse(keys, keySigs);
        DnsQuestionRecord question = new(Host, DnsResourceRecordType.A, DnsClass.IN);
        DnsDatagram answerReply = new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
            DnsResponseCode.NoError, [question], [.. rrset, .. signatures]);
        LoadClient client = new(keyReply, answerReply) { DnssecValidation = true };
        foreach (DnsResourceRecord key in keys)
            client.AddTrustAnchor(Zone, (DnsDSRecordData)Ds(key).RDATA);
        if (!cold)
        {
            Validate(keys, keySigs, keys, Policy(strict), true);
            Validate(rrset, signatures, keys, Policy(strict), true);
            DnsCache cache = new();
            cache.CacheResponse(keyReply);
            cache.CacheResponse(answerReply);
            client.Cache = cache;
        }
        void Resolve()
        {
            var response = client.ResolveAsync(question).GetAwaiter().GetResult();
            Require(response.RCODE == DnsResponseCode.NoError &&
                response.Answer.Any(r => r.Type == DnsResourceRecordType.A && r.DnssecStatus == DnssecStatus.Secure),
                "Shared load fixture returned an unauthenticated result.");
        }
        return new(Resolve, () => Interlocked.Read(ref calls), () => client.Requests);
    }

    internal static object MeasureLoad(string profile, bool cold, bool rollover, int workers, int iterations)
    {
        Require(workers > 0 && iterations > 0 && (iterations & 1) == 0, "Invalid load parameters.");
        bool mixed = profile == "mixed";
        bool strict = profile == "strict";
        LoadFixture[] Create(bool instrument) => mixed
            ? [CreateLoad(false, cold, false, instrument), CreateLoad(true, cold, rollover, instrument)]
            : [CreateLoad(strict, cold, rollover, instrument)];
        LoadFixture[] reference = Create(true);
        foreach (LoadFixture f in reference)
        {
            long calls = f.Calls();
            int requests = f.Requests();
            f.Resolve();
            long expectedCalls = f.Calls() - calls;
            int expectedRequests = f.Requests() - requests;
            Require(expectedRequests == (cold ? 2 : 0), "Serial reference request count differs.");
            Require(expectedCalls == 0 ? !cold && (profile == "classical" || mixed) : expectedCalls >= 2,
                "Serial verification count differs.");
        }

        // Derive exact rollover accounting from the serial fixture and demand equality under contention.
        var expected = reference.Select(f =>
        {
            long calls = f.Calls(); int requests = f.Requests();
            f.Resolve();
            return (calls: f.Calls() - calls, requests: f.Requests() - requests);
        }).ToArray();
        for (int i = 0; i < reference.Length; i++)
        {
            bool isStrict = mixed ? i == 1 : strict;
            int count = isStrict && rollover ? 4 : (isStrict || cold ? 2 : 0);
            Require(expected[i].calls == count, "Unexpected serial signature count: " + expected[i].calls);
        }

        LoadFixture[] counts = Create(true);
        LoadFixture[] timing = Create(false);
        foreach (var f in timing) for (int i = 0; i < 128; i++) f.Resolve();

        static double[] Run(LoadFixture[] fixtures, int workers, int iterations, bool measure)
        {
            double[] samples = new double[workers * iterations];
            using Barrier gate = new(workers + 1);
            Task[] tasks = Enumerable.Range(0, workers).Select(worker =>
                Task.Factory.StartNew(() =>
                {
                    gate.SignalAndWait();
                    for (int i = 0; i < iterations; i++)
                    {
                        LoadFixture f = fixtures[i % fixtures.Length];
                        long start = measure ? Stopwatch.GetTimestamp() : 0;
                        f.Resolve();
                        if (measure) samples[worker * iterations + i] = Stopwatch.GetElapsedTime(start).TotalNanoseconds;
                    }
                }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();
            gate.SignalAndWait();
            Task.WaitAll(tasks);
            return samples;
        }
        long[] callsBefore = counts.Select(f => f.Calls()).ToArray();
        int[] requestsBefore = counts.Select(f => f.Requests()).ToArray();
        Run(counts, workers, iterations, false);
        int operationsPerFixture = workers * iterations / counts.Length;
        for (int i = 0; i < counts.Length; i++)
        {
            Require(counts[i].Calls() - callsBefore[i] == operationsPerFixture * expected[i].calls &&
                counts[i].Requests() - requestsBefore[i] == operationsPerFixture * expected[i].requests,
                "Concurrent verification or retrieval counts differ from serial reference.");
        }

        int[] timingRequests = timing.Select(f => f.Requests()).ToArray();
        using Process process = Process.GetCurrentProcess();
        TimeSpan cpu = process.TotalProcessorTime;
        int[] gc = Enumerable.Range(0, 3).Select(GC.CollectionCount).ToArray();
        long allocated = GC.GetTotalAllocatedBytes(true);
        long wall = Stopwatch.GetTimestamp();
        double[] ns = Run(timing, workers, iterations, true);
        double seconds = Stopwatch.GetElapsedTime(wall).TotalSeconds;
        double cpuSeconds = (process.TotalProcessorTime - cpu).TotalSeconds;
        long bytes = GC.GetTotalAllocatedBytes(true) - allocated;
        for (int i = 0; i < timing.Length; i++)
            Require(timing[i].Requests() - timingRequests[i] == operationsPerFixture * expected[i].requests,
                "Uninstrumented retrieval counts differ.");
        Array.Sort(ns);
        double Percentile(double p) => ns[(int)Math.Ceiling(p * ns.Length) - 1];
        return new { profile, cold, rollover, workers, iterations, operations = ns.Length,
            seconds, operationsPerSecond = ns.Length / seconds, cpuSeconds, allocatedBytes = bytes,
            bytesPerOperation = (double)bytes / ns.Length,
            gcCollections = Enumerable.Range(0, 3).Select(i => GC.CollectionCount(i) - gc[i]).ToArray(),
            p50Ns = Percentile(0.5), p95Ns = Percentile(0.95), p99Ns = Percentile(0.99),
            verifications = counts.Select((f, i) => f.Calls() - callsBefore[i]).Sum(),
            retrievals = counts.Select((f, i) => f.Requests() - requestsBefore[i]).Sum() };
    }
}
