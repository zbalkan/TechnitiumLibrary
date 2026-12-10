using System.Reflection;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static partial class ResolverPolicyQualification
{
    private const string Zone = "example.com";
    private const uint Ttl = 3600;
    private static readonly uint Now = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    // Deterministic test-only keys, separated by zone and algorithm.
    private static byte[] Seed(string zone, string algorithm)
        => System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(algorithm + ":" + zone.ToLowerInvariant()));

    private static MLDsaPrivateKeyParameters MlKey(string zone, int generation = 0)
        => MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_44, Seed(zone, generation == 0 ? "ML-DSA-44" : "ML-DSA-44:" + generation));

    private static Ed25519PrivateKeyParameters EdKey(string zone)
        => new(Seed(zone, "Ed25519"), 0);

    // Invoke the existing private resolver algorithms without adding production test hooks.
    private static readonly MethodInfo RequiresMethod = typeof(DnsClient).GetMethod("IsMldsaRequired", BindingFlags.NonPublic | BindingFlags.Static)!;
    private static readonly MethodInfo MatchMethod = typeof(DnsClient).GetMethod("FindDsMatchedDnsKeys", BindingFlags.NonPublic | BindingFlags.Static)!;
    private static readonly MethodInfo ValidateMethod = typeof(DnsClient).GetMethod("DnssecValidateSignatureAsync", BindingFlags.NonPublic | BindingFlags.Static, null,
        [typeof(DnsDatagram), typeof(IReadOnlyList<DnsResourceRecord>), typeof(IReadOnlyList<string>), typeof(Dictionary<string, bool>), typeof(DnsClient.ResolverContext)], null)!;

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private static DnsResourceRecord Key(DnssecAlgorithm algorithm, string zone = Zone, DnsClass cls = DnsClass.IN, DnsDnsKeyFlag flags = DnsDnsKeyFlag.ZoneKey, int generation = 0)
    {
        byte[] raw = algorithm == DnssecAlgorithm.MLDSA44 ? MlKey(zone, generation).GetPublicKeyEncoded() : EdKey(zone).GeneratePublicKey().GetEncoded();
        return new DnsResourceRecord(zone, DnsResourceRecordType.DNSKEY, cls, Ttl, new DnsDNSKEYRecordData(flags, 3, algorithm, DnssecPublicKey.Parse(algorithm, raw)));
    }

    private static DnsResourceRecord Ds(DnsResourceRecord key, string owner = Zone, DnsClass cls = DnsClass.IN)
        => new(owner, DnsResourceRecordType.DS, cls, Ttl, ((DnsDNSKEYRecordData)key.RDATA).CreateDS(owner, DnssecDigestType.SHA256));

    private static DnsResourceRecord UnsupportedDigestDs(DnsResourceRecord key)
    {
        DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)key.RDATA;
        return WireDs(key.Name, data.ComputedKeyTag, data.Algorithm, (DnssecDigestType)250);
    }

    private static DnsResourceRecord WireDs(string owner, ushort tag, DnssecAlgorithm algorithm, DnssecDigestType digestType)
    {
        // Unknown digest types are accepted from the wire, not by the authoring constructor.
        using MemoryStream wire = new(new byte[38]); // RDLENGTH + key tag + algorithm + digest type + 32 digest bytes
        wire.WriteByte(0);
        wire.WriteByte(36);
        wire.WriteByte((byte)(tag >> 8));
        wire.WriteByte((byte)tag);
        wire.WriteByte((byte)algorithm);
        wire.WriteByte((byte)digestType);
        wire.Position = 0;
        DnsDSRecordData parsed = new(wire);
        Require(parsed.DigestType == digestType && parsed.KeyTag == tag && parsed.Algorithm == algorithm && parsed.Digest.Length == 32 && wire.Position == wire.Length, "Unsupported digest wire fixture was not parsed correctly.");
        return new(owner, DnsResourceRecordType.DS, DnsClass.IN, Ttl, parsed);
    }

    private static bool Requires(IReadOnlyList<DnsResourceRecord> records)
        => (bool)RequiresMethod.Invoke(null, [records, Zone, DnsClass.IN])!;

    private static List<DnsResourceRecord> Match(IReadOnlyList<DnsResourceRecord> keys, IReadOnlyList<DnsResourceRecord> ds, out bool collisions)
    {
        object[] args = [keys, ds, Zone, DnsClass.IN, Requires(ds), false];
        List<DnsResourceRecord> result = (List<DnsResourceRecord>)MatchMethod.Invoke(null, args)!;
        collisions = (bool)args[5]!;
        return result;
    }

    private static DnsResourceRecord Sign(DnsResourceRecord[] rrset, DnsResourceRecord key, bool corrupt = false, byte? labels = null, int generation = 0, bool expired = false)
    {
        DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)key.RDATA;
        DnsResourceRecord first = rrset[0];
        DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, data.Algorithm, labels ?? DnsRRSIGRecordData.GetLabelCount(first.Name), Ttl, expired ? Now - 3600 : Now + 86400, Now - 86400, data.ComputedKeyTag, key.Name, sig);
        Require(DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[] input, out _), "Fixture canonicalisation failed.");
        byte[] signature;
        if (data.Algorithm == DnssecAlgorithm.MLDSA44)
        {
            MLDsaSigner signer = new(MLDsaParameters.ml_dsa_44, true);
            signer.Init(true, MlKey(key.Name, generation));
            signer.BlockUpdate(input, 0, input.Length);
            signature = signer.GenerateSignature();
        }
        else
        {
            Ed25519Signer signer = new();
            signer.Init(true, EdKey(key.Name));
            signer.BlockUpdate(input, 0, input.Length);
            signature = signer.GenerateSignature();
        }
        if (corrupt)
            signature[0] ^= 1;
        return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, Ttl, Header(signature));
    }

    private static void Validate(DnsResourceRecord[] rrset, DnsResourceRecord[] signatures, IReadOnlyList<DnsResourceRecord> keys, Dictionary<string, bool> policy, bool secure, DnsClient.ResolverContext context = null, bool authority = false)
    {
        DnsResourceRecord[] records = [.. rrset, .. signatures];
        DnsDatagram response = new(0, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord(rrset[0].Name, rrset[0].Type, rrset[0].Class)], authority ? null : records, authority ? records : null);
        bool rejected = false;
        try
        {
            ((Task)ValidateMethod.Invoke(null, [response, keys, null, policy, context])!).GetAwaiter().GetResult();
        }
        catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException")
        {
            rejected = true;
        }

        Require(rejected != secure, secure ? "Expected successful validation." : "Expected DNSSEC validation exception.");
        Require(rrset.All(r => r.DnssecStatus == (secure ? DnssecStatus.Secure : DnssecStatus.Bogus)), "Unexpected RRset authentication status.");
    }

    private static Dictionary<string, bool> Policy(bool strict)
        => new(StringComparer.OrdinalIgnoreCase) { [Zone.ToUpperInvariant()] = strict };

    private static DnsResourceRecord[] Mx()
        => [new(Zone, DnsResourceRecordType.MX, DnsClass.IN, Ttl, new DnsMXRecordData(10, "mail.example.com"))];

    private sealed class FixtureClient : DnsClient
    {
        private readonly DnsDatagram _response;
        internal int Requests { get; private set; }

        internal FixtureClient(DnsDatagram response = null) : base(System.Net.IPAddress.Loopback)
        {
            _response = response;
        }

        protected override Task<DnsDatagram> InternalResolveAsync(DnsDatagram request, Func<DnsDatagram, CancellationToken, Task<DnsDatagram>> getValidatedResponseAsync = null, bool doNotReorderNameServers = false, ResolverContext context = null, CancellationToken cancellationToken = default)
        {
            Requests++;
            if (_response is null)
                throw new InvalidOperationException("Unexpected network retrieval.");
            Require(request.Question[0].Type == _response.Question[0].Type && request.Question[0].Name == _response.Question[0].Name && request.DnssecOk, "Unexpected network query.");
            return getValidatedResponseAsync(_response, cancellationToken);
        }
    }

    private static DnsDatagram KeyResponse(DnsResourceRecord[] keys, params DnsResourceRecord[] signatures)
        => new(0, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN)], [.. keys, .. signatures]);

    private static IReadOnlyList<DnsResourceRecord> RetrieveKeys(DnsResourceRecord[] ds, FixtureClient client, IDnsCache cache, Dictionary<string, bool> policy, DnsClient.ResolverContext context)
    {
        MethodInfo method = typeof(DnsClient).GetMethod("GetDnsKeyForAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
        return ((Task<IReadOnlyList<DnsResourceRecord>>)method.Invoke(null, [ds, client, cache, (ushort)1232, policy, context, CancellationToken.None])!).GetAwaiter().GetResult();
    }

    private static void CacheQualification(Action<string, Action> check)
    {
        check("DNSKEY cache: strict authenticated RRset is reused without network", () =>
        {
            DnsResourceRecord[] keys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord sig = Sign(keys, keys[0]);
            Validate(keys, [sig], keys, Policy(true), true);
            DnsCache cache = new();
            cache.CacheResponse(KeyResponse(keys, sig));
            FixtureClient client = new();
            DnsClient.ResolverContext context = new();
            int before = context.MaxCryptoValidations;
            for (int i = 0; i < 2; i++)
            {
                Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
                IReadOnlyList<DnsResourceRecord> result = RetrieveKeys([Ds(keys[0]), Ds(keys[1])], client, cache, policy, context);
                Require(result.Count(r => r.Type == DnsResourceRecordType.DNSKEY) == 2 && result.Where(r => r.Type == DnsResourceRecordType.DNSKEY).All(r => r.DnssecStatus == DnssecStatus.Secure), "Incomplete or unauthenticated DNSKEY RRset.");
                Require(policy.TryGetValue(Zone, out bool strict) && strict && client.Requests == 0, "Cache hit did not publish strict policy or triggered retrieval.");
                Require(!result.Any(r => keys.Any(k => ReferenceEquals(k, r))), "Reauthentication returned shared cache records.");
            }
            Require(context.MaxCryptoValidations == before - 2 && keys.All(k => k.DnssecStatus == DnssecStatus.Secure), "Incorrect accounting or original cache state changed.");
        });

        foreach (bool invalidMl in new[] { false, true })
        {
            check(invalidMl ? "DNSKEY cache: invalid ML-DSA cannot reuse classical Secure status" : "DNSKEY cache: missing ML-DSA signature triggers retrieval", () =>
            {
                DnsResourceRecord[] oldKeys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
                DnsResourceRecord[] oldSignatures = invalidMl ? [Sign(oldKeys, oldKeys[1]), Sign(oldKeys, oldKeys[0], true)] : [Sign(oldKeys, oldKeys[1])];
                Validate(oldKeys, oldSignatures, oldKeys, Policy(false), true);
                DnssecStatus[] statuses = oldKeys.Concat(oldSignatures).Select(r => r.DnssecStatus).ToArray();
                DnsCache cache = new();
                cache.CacheResponse(KeyResponse(oldKeys, oldSignatures));
                DnsResourceRecord[] freshKeys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
                FixtureClient client = new(KeyResponse(freshKeys, Sign(freshKeys, freshKeys[0])));
                Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
                DnsClient.ResolverContext context = new();
                int before = context.MaxCryptoFailures;
                IReadOnlyList<DnsResourceRecord> result = RetrieveKeys([Ds(oldKeys[0]), Ds(oldKeys[1])], client, cache, policy, context);
                Require(client.Requests == 1 && policy[Zone] && result.Any(r => ReferenceEquals(r, freshKeys[0])), "Expected authenticated network fallback.");
                Require(oldKeys.Concat(oldSignatures).Select(r => r.DnssecStatus).SequenceEqual(statuses), "Failed reauthentication mutated original cache records.");
                Require(context.MaxCryptoFailures == before - (invalidMl ? 1 : 0), "Cache failure did not use shared accounting.");
            });
        }

        check("DNSKEY cache: failed fallback cannot publish strict policy", () =>
        {
            DnsResourceRecord[] oldKeys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord oldSig = Sign(oldKeys, oldKeys[1]);
            Validate(oldKeys, [oldSig], oldKeys, Policy(false), true);
            DnsCache cache = new();
            cache.CacheResponse(KeyResponse(oldKeys, oldSig));
            DnsResourceRecord[] freshKeys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            FixtureClient client = new(KeyResponse(freshKeys, Sign(freshKeys, freshKeys[1])));
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
            bool rejected = false;
            try
            {
                _ = RetrieveKeys([Ds(oldKeys[0]), Ds(oldKeys[1])], client, cache, policy, new());
            }
            catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException")
            {
                rejected = true;
            }
            Require(rejected && client.Requests == 1 && !policy.ContainsKey(Zone), "Failed authentication established policy or failed to retrieve.");
            Require(oldKeys.All(r => r.DnssecStatus == DnssecStatus.Secure), "Original cache authentication state changed.");
        });

        check("DNSKEY cache: exhausted shared failure budget cannot authenticate cached or fresh keys", () =>
        {
            DnsResourceRecord[] keys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord signature = Sign(keys, keys[0]);
            Validate(keys, [signature], keys, Policy(true), true);
            DnsCache cache = new();
            cache.CacheResponse(KeyResponse(keys, signature));

            DnsClient.ResolverContext context = new();
            int failureLimit = context.MaxCryptoFailures;
            for (int i = 0; i < failureLimit; i++)
            {
                DnsResourceRecord[] records = Mx();
                Validate(records, [Sign(records, keys[0], corrupt: true)], keys, Policy(true), false, context);
            }
            Require(context.MaxCryptoFailures == 0, "Fixture did not exhaust shared failure budget.");

            DnsResourceRecord[] fresh = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            FixtureClient client = new(KeyResponse(fresh, Sign(fresh, fresh[0])));
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
            bool rejected = false;
            try
            {
                _ = RetrieveKeys([Ds(keys[0])], client, cache, policy, context);
            }
            catch (DnsClientResponseDnssecValidationException ex)
            {
                Require(ex.Response.DnsClientExtendedErrors.Any(e => e.InfoCode == EDnsExtendedDnsErrorCode.TooManyCryptoValidations), "Unexpected exhaustion diagnostic.");
                rejected = true;
            }

            Require(rejected && client.Requests == 1 && !policy.ContainsKey(Zone), "Exhaustion permitted authentication or policy publication.");
            Require(context.MaxCryptoFailures == 0, "Shared failure budget was replenished or underflowed.");
            Require(keys.All(k => k.DnssecStatus == DnssecStatus.Secure) && signature.DnssecStatus == DnssecStatus.Secure, "Exhaustion mutated cached authentication state.");
        });

        check("DNSKEY cache: classical path remains unchanged", () =>
        {
            DnsResourceRecord[] keys = [Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord sig = Sign(keys, keys[0]);
            Validate(keys, [sig], keys, Policy(false), true);
            DnsCache cache = new();
            cache.CacheResponse(KeyResponse(keys, sig));
            FixtureClient client = new();
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
            DnsClient.ResolverContext context = new();
            int before = context.MaxCryptoValidations;
            IReadOnlyList<DnsResourceRecord> result = RetrieveKeys([Ds(keys[0])], client, cache, policy, context);
            Require(result.Count == 1 && result[0].DnssecStatus == DnssecStatus.Secure && !policy[Zone] && client.Requests == 0 && context.MaxCryptoValidations == before, "Classical cache behaviour changed.");
        });
    }

    private const string ChildZone = "child.example.com";

    private sealed class ResponseCache : IDnsCache
    {
        private readonly DnsDatagram _response;
        internal ResponseCache(DnsDatagram response) { _response = response; }
        public Task<DnsDatagram> QueryAsync(DnsDatagram request, bool serveStale = false, bool findClosestNameServers = false, bool resetExpiry = false)
            => Task.FromResult(_response);
        public void CacheResponse(DnsDatagram response, bool isDnssecBadCache = false, string zoneCut = null) { }
    }

    private static DnsDatagram DSResponse(DnsResponseCode code, DnsResourceRecord[] answer = null, DnsResourceRecord[] authority = null)
        => new(0, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, code, [new DnsQuestionRecord(ChildZone, DnsResourceRecordType.DS, DnsClass.IN)], answer, authority);

    private static IReadOnlyList<DnsResourceRecord> RetrieveDS(DnsResourceRecord[] parentKeys, FixtureClient client, IDnsCache cache, bool strict, DnsClient.ResolverContext context)
    {
        MethodInfo method = typeof(DnsClient).GetMethod("GetDSForAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
        return ((Task<IReadOnlyList<DnsResourceRecord>>)method.Invoke(null, [ChildZone, DnsClass.IN, parentKeys, client, cache, (ushort)1232, DSResponse(DnsResponseCode.NoError), Policy(strict), context, CancellationToken.None])!).GetAwaiter().GetResult();
    }

    private static void DSCacheQualification(Action<string, Action> check)
    {
        check("DS cache: strict parent reauthenticates positive DS without retrieval", () =>
        {
            DnsResourceRecord[] parent = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord[] records = [Ds(Key(DnssecAlgorithm.ED25519, ChildZone), ChildZone)];
            DnsResourceRecord sig = Sign(records, parent[0]);
            Validate(records, [sig], parent, Policy(true), true);
            DnsCache cache = new();
            cache.CacheResponse(DSResponse(DnsResponseCode.NoError, [.. records, sig]));
            FixtureClient client = new();
            DnsClient.ResolverContext context = new();
            int before = context.MaxCryptoValidations;
            IReadOnlyList<DnsResourceRecord> result = RetrieveDS(parent, client, cache, true, context);
            Require(result.Count == 1 && result[0].DnssecStatus == DnssecStatus.Secure && !ReferenceEquals(result[0], records[0]) && client.Requests == 0, "Strict cache hit not authenticated in isolation.");
            Require(context.MaxCryptoValidations == before - 1 && records[0].DnssecStatus == DnssecStatus.Secure, "Cache accounting or isolation failed.");
        });

        check("DS cache: classical authentication cannot establish strict parent trust", () =>
        {
            DnsResourceRecord[] parent = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord[] old = [Ds(Key(DnssecAlgorithm.ED25519, ChildZone), ChildZone)];
            DnsResourceRecord sig = Sign(old, parent[1]);
            Validate(old, [sig], parent, Policy(false), true);
            DnsCache cache = new();
            cache.CacheResponse(DSResponse(DnsResponseCode.NoError, [.. old, sig]));
            DnsResourceRecord[] fresh = [Ds(Key(DnssecAlgorithm.MLDSA44, ChildZone), ChildZone)];
            FixtureClient client = new(DSResponse(DnsResponseCode.NoError, [.. fresh, Sign(fresh, parent[0])]));
            IReadOnlyList<DnsResourceRecord> result = RetrieveDS(parent, client, cache, true, new());
            Require(client.Requests == 1 && result.Count == 1 && ((DnsDSRecordData)result[0].RDATA).Algorithm == DnssecAlgorithm.MLDSA44 && old[0].DnssecStatus == DnssecStatus.Secure, "Classically authenticated DS reused or original status changed.");
        });

        foreach (bool strictSignature in new[] { true, false })
        {
            check(strictSignature ? "DS cache: ML-DSA authenticated NSEC permits insecure delegation" : "DS cache: classical NSEC cannot establish insecure delegation under strict policy", () =>
            {
                DnsResourceRecord[] parent = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
                DnsResourceRecord[] denial = [new(ChildZone, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl, new DnsNSECRecordData("next.example.com", [DnsResourceRecordType.NS, DnsResourceRecordType.RRSIG, DnsResourceRecordType.NSEC]))];
                DnsResourceRecord sig = Sign(denial, parent[strictSignature ? 0 : 1]);
                Validate(denial, [sig], parent, Policy(strictSignature), true, authority: true);
                // Negative DS cache responses require the parent SOA before the denial proof.
                DnsResourceRecord[] soa = [new(Zone, DnsResourceRecordType.SOA, DnsClass.IN, Ttl, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, Ttl))];
                DnsResourceRecord soaSig = Sign(soa, parent[0]);
                Validate(soa, [soaSig], parent, Policy(true), true, authority: true);
                DnsResourceRecord[] fresh = [Ds(Key(DnssecAlgorithm.MLDSA44, ChildZone), ChildZone)];
                FixtureClient client = strictSignature ? new() : new(DSResponse(DnsResponseCode.NoError, [.. fresh, Sign(fresh, parent[0])]));
                ResponseCache cache = new(DSResponse(DnsResponseCode.NoError, authority: [.. soa, soaSig, .. denial, sig]));
                IReadOnlyList<DnsResourceRecord> result = RetrieveDS(parent, client, cache, true, new());
                Require(strictSignature ? result is null && client.Requests == 0 : result is not null && result.Count == 1 && client.Requests == 1, "Incorrect denial authentication.");
                Require(denial[0].DnssecStatus == DnssecStatus.Secure, "Original proof status mutated.");
            });
        }

        check("DS cache: bare NXDOMAIN cannot disable strict validation", () =>
        {
            DnsResourceRecord[] parent = [Key(DnssecAlgorithm.MLDSA44)];
            DnsResourceRecord[] fresh = [Ds(Key(DnssecAlgorithm.MLDSA44, ChildZone), ChildZone)];
            FixtureClient client = new(DSResponse(DnsResponseCode.NoError, [.. fresh, Sign(fresh, parent[0])]));
            IReadOnlyList<DnsResourceRecord> result = RetrieveDS(parent, client, new ResponseCache(DSResponse(DnsResponseCode.NxDomain)), true, new());
            Require(client.Requests == 1 && result.Count == 1, "Bare cached NXDOMAIN disabled validation.");
        });

        check("DS network: bare NXDOMAIN cannot disable strict validation", () =>
        {
            DnsResourceRecord[] parent = [Key(DnssecAlgorithm.MLDSA44)];
            FixtureClient client = new(DSResponse(DnsResponseCode.NxDomain));
            bool rejected = false;
            try { _ = RetrieveDS(parent, client, new ResponseCache(null), true, new()); }
            catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException") { rejected = true; }
            Require(rejected && client.Requests == 1, "Bare network NXDOMAIN disabled validation.");
        });

        check("DS cache: classical parent path remains unchanged", () =>
        {
            DnsResourceRecord[] parent = [Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord[] records = [Ds(Key(DnssecAlgorithm.ED25519, ChildZone), ChildZone)];
            DnsResourceRecord sig = Sign(records, parent[0]);
            Validate(records, [sig], parent, Policy(false), true);
            DnsCache cache = new();
            cache.CacheResponse(DSResponse(DnsResponseCode.NoError, [.. records, sig]));
            FixtureClient client = new();
            DnsClient.ResolverContext context = new();
            int before = context.MaxCryptoValidations;
            IReadOnlyList<DnsResourceRecord> result = RetrieveDS(parent, client, cache, false, context);
            Require(result.Count == 1 && result[0].DnssecStatus == DnssecStatus.Secure && client.Requests == 0 && context.MaxCryptoValidations == before, "Classical DS cache path changed.");
        });
    }

    private static void ClassicalQualification(Action<string, Action> check)
    {
        foreach (DnssecAlgorithm algorithm in new[] { DnssecAlgorithm.RSASHA256, DnssecAlgorithm.RSASHA512, DnssecAlgorithm.ECDSAP256SHA256, DnssecAlgorithm.ECDSAP384SHA384 })
        {
            check("Classical regression: " + algorithm, () =>
            {
                bool rsaAlgorithm = algorithm == DnssecAlgorithm.RSASHA256 || algorithm == DnssecAlgorithm.RSASHA512;
                using System.Security.Cryptography.RSA rsa = rsaAlgorithm ? System.Security.Cryptography.RSA.Create(2048) : null;
                using System.Security.Cryptography.ECDsa ec = rsaAlgorithm ? null : System.Security.Cryptography.ECDsa.Create(algorithm == DnssecAlgorithm.ECDSAP256SHA256 ? System.Security.Cryptography.ECCurve.NamedCurves.nistP256 : System.Security.Cryptography.ECCurve.NamedCurves.nistP384);
                DnssecPublicKey publicKey = rsaAlgorithm ? new DnssecRsaPublicKey(rsa.ExportParameters(false)) : new DnssecEcdsaPublicKey(ec.ExportParameters(false));
                DnsDNSKEYRecordData data = new(DnsDnsKeyFlag.ZoneKey, 3, algorithm, DnssecPublicKey.Parse(algorithm, publicKey.RawPublicKey));
                DnsResourceRecord key = new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl, data);
                Require(Match([key], [Ds(key)], out _).SequenceEqual([key]), "Classical DS matching failed.");
                foreach (bool strict in new[] { false, true })
                {
                    DnsResourceRecord[] records = Mx();
                    DnsRRSIGRecordData Header(byte[] sig) => new(DnsResourceRecordType.MX, algorithm, 2, Ttl, Now + 86400, Now - 86400, data.ComputedKeyTag, Zone, sig);
                    Require(DnsRRSIGRecordData.TryGetRRSetHash(Header([]), records, out byte[] hash, out _), "Classical canonicalisation failed.");
                    byte[] signature = rsaAlgorithm ? rsa.SignHash(hash, DnsRRSIGRecordData.GetHashAlgorithmName(algorithm), System.Security.Cryptography.RSASignaturePadding.Pkcs1) : ec.SignHash(hash, System.Security.Cryptography.DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    DnsResourceRecord sig = new(Zone, DnsResourceRecordType.RRSIG, DnsClass.IN, Ttl, Header(signature));
                    Validate(records, [sig], [key], Policy(strict), !strict);
                }
            });
        }
    }

    // Adapted from the independent hard-validation hierarchy (I01, I02, I05, I07, I14).
    // Only controlled local responses are used; no global trust-anchor mutation or network traffic.
    private sealed class HierarchyClient : DnsClient
    {
        private readonly Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> _responses;
        internal int AddressRequests { get; private set; }
        internal ResolverContext DnsKeyContext { get; private set; }

        internal HierarchyClient(Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> responses) : base(System.Net.IPAddress.Loopback)
        {
            _responses = responses;
            DnssecValidation = true;
        }

        protected override Task<DnsDatagram> InternalResolveAsync(DnsDatagram request, Func<DnsDatagram, CancellationToken, Task<DnsDatagram>> getValidatedResponseAsync = null, bool doNotReorderNameServers = false, ResolverContext context = null, CancellationToken cancellationToken = default)
        {
            DnsQuestionRecord question = request.Question[0];
            if (question.Type == DnsResourceRecordType.A)
                AddressRequests++;
            else if (question.Type == DnsResourceRecordType.DNSKEY)
                DnsKeyContext = context;

            if (!_responses.TryGetValue((question.Name.ToLowerInvariant(), question.Type), out var make))
                throw new InvalidOperationException("Unexpected fixture query: " + question);
            DnsDatagram response = make();
            return getValidatedResponseAsync is null ? Task.FromResult(response) : getValidatedResponseAsync(response, cancellationToken);
        }
    }

    private const string Host = "www." + ChildZone;

    private static DnsDatagram SignedResponse(string name, DnsResourceRecordType type, DnsResourceRecord[] records, params DnsResourceRecord[] signers)
        => new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord(name, type, DnsClass.IN)], [.. records, .. signers.Select(k => Sign(records, k))]);

    private static DnsResourceRecord[] SplitDs()
        => [WireDs(ChildZone, 1, DnssecAlgorithm.MLDSA44, (DnssecDigestType)250), WireDs(ChildZone, 2, (DnssecAlgorithm)253, DnssecDigestType.SHA256)];

    private static void ForwardingQualification(Action<string, Action> check)
    {
        foreach (var scenario in new (string Name, bool Strict, bool ClassicalSignature, bool ChildAnchor, bool Split, bool Reverse, bool AddUsable, string Expected)[]
        {
            ("ML-DSA child", true, false, false, false, false, false, "Secure"),
            ("mixed child rejects classical-only signature", true, true, false, false, false, false, "Rejected"),
            ("configured ML-DSA child anchor", true, false, true, false, false, false, "Secure"),
            ("classical child", false, true, false, false, false, false, "Secure"),
            ("split DS support", true, false, false, true, false, false, "Insecure"),
            ("split DS support reversed", true, false, false, true, true, false, "Insecure"),
            ("split DS with usable ML-DSA record", true, false, false, true, false, true, "Secure")
        })
        {
            check("Forwarding hierarchy: " + scenario.Name, () =>
            {
                DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
                DnsResourceRecord childClassical = Key(DnssecAlgorithm.ED25519, ChildZone);
                DnsResourceRecord childMl = Key(DnssecAlgorithm.MLDSA44, ChildZone);
                Require(!((DnsDNSKEYRecordData)parent.RDATA).PublicKey.RawPublicKey.SequenceEqual(((DnsDNSKEYRecordData)childClassical.RDATA).PublicKey.RawPublicKey), "Zones must have distinct keys.");
                DnsResourceRecord[] ChildKeys() => scenario.Strict ? [Key(DnssecAlgorithm.MLDSA44, ChildZone), Key(DnssecAlgorithm.ED25519, ChildZone)] : [Key(DnssecAlgorithm.ED25519, ChildZone)];
                DnsResourceRecord[] ChildDS()
                {
                    if (!scenario.Split)
                        return ChildKeys().Select(k => Ds(k, ChildZone)).ToArray();
                    DnsResourceRecord[] ds = SplitDs();
                    if (scenario.Reverse) Array.Reverse(ds);
                    return scenario.AddUsable ? [.. ds, Ds(childMl, ChildZone)] : ds;
                }

                Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> responses = new()
                {
                    [(Zone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(Zone, DnsResourceRecordType.DNSKEY, [Key(DnssecAlgorithm.ED25519)], parent),
                    [(ChildZone, DnsResourceRecordType.DS)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DS, ChildDS(), parent),
                    [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, ChildKeys(), ChildKeys()),
                    [(Host, DnsResourceRecordType.A)] = () => SignedResponse(Host, DnsResourceRecordType.A,
                        [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))],
                        scenario.ClassicalSignature ? childClassical : childMl)
                };
                HierarchyClient client = new(responses);
                DnsResourceRecord anchor = scenario.ChildAnchor ? Ds(childMl, ChildZone) : Ds(parent);
                client.AddTrustAnchor(anchor.Name, (DnsDSRecordData)anchor.RDATA);

                string actual;
                try
                {
                    DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
                    actual = response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus.ToString();
                }
                catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException")
                {
                    actual = "Rejected";
                }
                Require(actual == scenario.Expected, "Expected " + scenario.Expected + ", observed " + actual);
            });
        }

        foreach (bool usable in new[] { false, true })
        {
            check(usable ? "DS referral: supported pair among unsupported records" : "DS referral: split support is not a usable path", () =>
            {
                DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
                DnsResourceRecord[] records = usable ? [.. SplitDs(), Ds(Key(DnssecAlgorithm.MLDSA44, ChildZone), ChildZone)] : SplitDs();
                DnsResourceRecord signature = Sign(records, parent);
                Validate(records, [signature], [parent], Policy(false), true, authority: true);
                DnsDatagram response = new(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError,
                    [new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)], null, [.. records, signature]);
                MethodInfo method = typeof(DnsClient).GetMethod("TryGetDSFromResponseAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
                var result = ((Task<Tuple<bool, IReadOnlyList<DnsResourceRecord>>>)method.Invoke(null, [response, ChildZone, new DnsClient.ResolverContext()])!).GetAwaiter().GetResult();
                Require(result.Item1 && (usable ? result.Item2 is not null && result.Item2.Count == records.Length : result.Item2 is null), "Incorrect referral DS eligibility.");
            });
        }
    }

    private static void AuthorityQualification(Action<string, Action> check)
    {
        check("Authority: root zone and parent lookup retain strict policy", () =>
        {
            MethodInfo method = typeof(DnsClient).GetMethod("CrossesKnownMldsaBoundary", BindingFlags.NonPublic | BindingFlags.Static)!;
            MethodInfo lookup = typeof(DnsClient).GetMethod("GetAuthorityLookupName", BindingFlags.NonPublic | BindingFlags.Static)!;
            DnsResourceRecord rootKey = Key(DnssecAlgorithm.MLDSA44, "");
            DnsResourceRecord delegation = Ds(Key(DnssecAlgorithm.MLDSA44, "example"), "example");
            DnsResourceRecord apex = new("", DnsResourceRecordType.NSEC, DnsClass.IN, Ttl,
                new DnsNSECRecordData("example", [DnsResourceRecordType.SOA, DnsResourceRecordType.NS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [""] = true };
            foreach (DnsResourceRecord record in new[] { rootKey, delegation, apex })
            {
                Require((string?)lookup.Invoke(null, [record]) == "", "Valid root authority was not identified.");
                Require(!(bool)method.Invoke(null, [record, "", policy])!, "Valid root-zone authority was rejected.");
            }
        });

        check("Authority: missing parent preserves applicable policy", () =>
        {
            // Local root trust material only; no response, signature, or network fixture.
            DnsResourceRecord rootAnchor = Ds(Key(DnssecAlgorithm.MLDSA44, ""), "");
            MethodInfo method = typeof(DnsClient).GetMethod("CrossesKnownMldsaBoundary", BindingFlags.NonPublic | BindingFlags.Static)!;
            MethodInfo lookup = typeof(DnsClient).GetMethod("GetAuthorityLookupName", BindingFlags.NonPublic | BindingFlags.Static)!;
            Require(lookup.Invoke(null, [rootAnchor]) is null, "Root has no parent authority.");
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [""] = false };
            bool Crosses() => (bool)method.Invoke(null, [rootAnchor, "", policy])!;
            Require(!Crosses(), "Classical policy changed.");
            policy["example"] = true;
            Require(!Crosses(), "Unrelated strict policy changed root handling.");
            policy[""] = true;
            Require(Crosses(), "Applicable strict policy was not preserved.");
        });

        check("Authority: nearest known policy respects classical sub-delegation", () =>
        {
            MethodInfo method = typeof(DnsClient).GetMethod("IsMldsaRequiredForName", BindingFlags.NonPublic | BindingFlags.Static)!;
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [Zone] = true, [ChildZone] = false };
            bool RequiresForName(string name) => (bool)method.Invoke(null, [name, policy])!;
            Require(RequiresForName("other." + Zone), "Unknown descendant did not inherit known strict policy.");
            Require(!RequiresForName(Host.ToUpperInvariant()), "Classical sub-delegation did not override ancestor policy.");
            Require(!RequiresForName("example.net"), "Unrelated name inherited strict policy.");
            policy[ChildZone] = true;
            Require(RequiresForName(Host), "Known strict child policy was lost.");
        });

        check("Authority: strict zone remains protected within an unsigned ancestor", () =>
        {
            MethodInfo method = typeof(DnsClient).GetMethod("IsDomainUnsigned", BindingFlags.NonPublic | BindingFlags.Static)!;
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [ChildZone.ToUpperInvariant()] = true };
            bool IsUnsigned(string name, params string[] zones) => (bool)method.Invoke(null, [name, zones, policy])!;
            Require(!IsUnsigned(ChildZone, Zone), "Strict apex was classified as unsigned.");
            Require(!IsUnsigned(Host, Zone), "Strict descendant was classified as unsigned.");
            Require(IsUnsigned("other." + Zone, Zone), "Unrelated unsigned name was rejected.");
            Require(IsUnsigned("www.unsigned." + ChildZone, "unsigned." + ChildZone), "Unsigned sub-delegation beneath strict zone was rejected.");
            policy[ChildZone] = false;
            Require(IsUnsigned(Host, Zone), "Classical unsigned-zone behaviour changed.");
        });

        check("Authority: NSEC3 owner must be immediately beneath the signing zone", () =>
        {
            MethodInfo method = typeof(DnsClient).GetMethod("CrossesKnownMldsaBoundary", BindingFlags.NonPublic | BindingFlags.Static)!;
            byte[] hash = Convert.FromHexString("801deada8ec92c26d2a25c099c30e2533029e4d6");
            DnsResourceRecord nsec3 = new("g0eulmkep4m2dkl2bg4poc72aco2jp6m." + ChildZone, DnsResourceRecordType.NSEC3, DnsClass.IN, Ttl,
                new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, [], hash, [DnsResourceRecordType.NS]));
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { ["other." + Zone] = true, [Zone] = false, [ChildZone] = false };
            bool Crosses(string signer) => (bool)method.Invoke(null, [nsec3, signer, policy])!;
            Require(!Crosses(Zone), "Unrelated strict policy changed classical NSEC3 authority handling.");
            policy[ChildZone] = true;
            Require(Crosses(Zone), "Strict NSEC3 owner accepted a non-enclosing ancestor signer.");
            Require(!Crosses(ChildZone.ToUpperInvariant()), "Correct NSEC3 signing zone was rejected.");
            policy[ChildZone] = false;
            policy[Zone] = true;
            Require(Crosses(Zone), "Strict ancestor accepted a non-enclosing NSEC3 owner.");
            policy[Zone] = false;
            policy["other." + Zone] = false;
            Require(!Crosses(Zone), "Strict NSEC3 restriction applied to classical-only policy.");
        });

        check("Authority: strict policy boundary checks do not alter the classical path", () =>
        {
            MethodInfo method = typeof(DnsClient).GetMethod("CrossesKnownMldsaBoundary", BindingFlags.NonPublic | BindingFlags.Static)!;
            DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
            DnsResourceRecord ds = Ds(child, ChildZone);
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [Zone] = false, [ChildZone] = false };
            Require(!(bool)method.Invoke(null, [ds, ChildZone, policy])!, "ML-DSA authority restriction applied to a classical-only policy.");
            policy["other.example.net"] = true;
            Require(!(bool)method.Invoke(null, [ds, ChildZone, policy])!, "Unrelated strict policy changed classical DS authority handling.");
            policy[Zone] = true;
            Require((bool)method.Invoke(null, [ds, ChildZone, policy])!, "Strict parent-side authority restriction was lost.");
            Require(!(bool)method.Invoke(null, [ds, Zone, policy])!, "Strict parent-side DS authority was rejected.");
            policy[Zone] = false;
            policy[ChildZone] = true;
            Require((bool)method.Invoke(null, [ds, ChildZone, policy])!, "Strict child accepted its own parent-side DS.");
            Require(!(bool)method.Invoke(null, [ds, Zone, policy])!, "Classical parent-side DS at strict child was rejected.");
        });

        foreach (bool includeValidChildSignature in new[] { false, true })
        {
            check(includeValidChildSignature ? "Authority: valid child signature survives irrelevant ancestor signature" : "Authority: known strict child rejects ancestor signature", () =>
            {
                DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
                DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
                DnsResourceRecord[] records = [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))];
                Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [Zone] = false, [ChildZone] = true };
                DnsResourceRecord[] signatures = includeValidChildSignature ? [Sign(records, parent), Sign(records, child)] : [Sign(records, parent)];
                Validate(records, signatures, [parent, child], policy, includeValidChildSignature);
            });
        }

        check("Authority: parent-side DS remains valid at strict child cut", () =>
        {
            DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
            DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
            DnsResourceRecord[] records = [Ds(child, ChildZone)];
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [Zone] = false, [ChildZone] = true };
            Validate(records, [Sign(records, parent)], [parent, child], policy, true);
        });

        check("Authority: parent-side NSEC remains valid at strict child cut", () =>
        {
            DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
            DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
            DnsResourceRecord[] records = [new(ChildZone, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl, new DnsNSECRecordData("next.example.com", [DnsResourceRecordType.NS, DnsResourceRecordType.DS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]))];
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [Zone] = false, [ChildZone] = true };
            Validate(records, [Sign(records, parent)], [parent, child], policy, true, authority: true);
        });

        check("Authority: child-side apex NSEC cannot use parent signature", () =>
        {
            DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
            DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
            DnsResourceRecord[] records = [new(ChildZone, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl, new DnsNSECRecordData(Host, [DnsResourceRecordType.SOA, DnsResourceRecordType.NS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]))];
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase) { [Zone] = false, [ChildZone] = true };
            Validate(records, [Sign(records, parent)], [parent, child], policy, false, authority: true);
        });

        foreach (bool includeValidChildSignature in new[] { false, true })
        {
            check(includeValidChildSignature ? "Trust anchor: strict child survives ancestor-first signature ordering" : "Trust anchor: reject ancestor signature despite configured classical parent", () =>
            {
                DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
                DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
                Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> responses = new()
                {
                    [(Zone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(Zone, DnsResourceRecordType.DNSKEY, [Key(DnssecAlgorithm.ED25519)], parent),
                    [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [Key(DnssecAlgorithm.MLDSA44, ChildZone)], child),
                    [(Host, DnsResourceRecordType.A)] = () => SignedResponse(Host, DnsResourceRecordType.A,
                        [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))],
                        includeValidChildSignature ? [parent, child] : [parent])
                };
                HierarchyClient client = new(responses);
                client.AddTrustAnchor(Zone, (DnsDSRecordData)Ds(parent).RDATA);
                client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(child, ChildZone).RDATA);

                string actual;
                try
                {
                    DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
                    actual = response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus.ToString();
                }
                catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException") { actual = "Rejected"; }
                Require(actual == (includeValidChildSignature ? "Secure" : "Rejected"), "Unexpected anchor validation outcome: " + actual);
            });
        }

        check("Trust anchor: DS at strict apex still uses parent anchor", () =>
        {
            DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
            DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
            Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> responses = new()
            {
                [(Zone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(Zone, DnsResourceRecordType.DNSKEY, [Key(DnssecAlgorithm.ED25519)], parent),
                [(ChildZone, DnsResourceRecordType.DS)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DS, [Ds(child, ChildZone)], parent)
            };
            HierarchyClient client = new(responses);
            client.AddTrustAnchor(Zone, (DnsDSRecordData)Ds(parent).RDATA);
            client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(child, ChildZone).RDATA);
            DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(ChildZone, DnsResourceRecordType.DS, DnsClass.IN)).GetAwaiter().GetResult();
            Require(response.Answer.Single(r => r.Type == DnsResourceRecordType.DS).DnssecStatus == DnssecStatus.Secure, "Parent-side DS did not authenticate.");
        });
    }

    private static void RolloverQualification(Action<string, Action> check)
    {
        foreach (bool validMl in new[] { false, true })
        foreach (bool reverse in new[] { false, true })
        {
            check($"Signature order: valid ML-DSA={validMl}, reversed={reverse}", () =>
            {
                DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
                DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519);
                DnsResourceRecord[] records = Mx();
                DnsResourceRecord[] signatures = [Sign(records, ml, corrupt: !validMl), Sign(records, ed)];
                if (reverse)
                    Array.Reverse(signatures);
                Validate(records, signatures, [ml, ed], Policy(true), validMl);
                Require(signatures.Single(r => ((DnsRRSIGRecordData)r.RDATA).Algorithm == DnssecAlgorithm.ED25519).DnssecStatus != DnssecStatus.Secure,
                    "Classical signature authenticated under strict policy.");
            });
        }

        foreach (bool reverse in new[] { false, true })
        {
            check($"DNSKEY rollover: overlapping ML-DSA DS and DNSKEY order reversed={reverse}", () =>
            {
                DnsResourceRecord old = Key(DnssecAlgorithm.MLDSA44);
                DnsResourceRecord next = Key(DnssecAlgorithm.MLDSA44, generation: 1);
                Require(!((DnsDNSKEYRecordData)old.RDATA).PublicKey.RawPublicKey.SequenceEqual(((DnsDNSKEYRecordData)next.RDATA).PublicKey.RawPublicKey), "Rollover keys must differ.");
                DnsResourceRecord[] keys = [old, next];
                DnsResourceRecord[] ds = [Ds(old), Ds(next)];
                DnsResourceRecord[] signatures = [Sign(keys, old), Sign(keys, next, generation: 1)];
                if (reverse)
                {
                    Array.Reverse(keys);
                    Array.Reverse(ds);
                    Array.Reverse(signatures);
                }
                FixtureClient client = new(KeyResponse(keys, signatures));
                Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
                IReadOnlyList<DnsResourceRecord> result = RetrieveKeys(ds, client, new DnsCache(), policy, new());
                Require(policy[Zone] && client.Requests == 1 && result.Count(r => r.Type == DnsResourceRecordType.DNSKEY && r.DnssecStatus == DnssecStatus.Secure) == 2, "Overlapping rollover RRset was not authenticated.");
            });
        }

        foreach (bool validReplacement in new[] { false, true })
        {
            check($"DNSKEY rollover: new DS invalidates old cache, valid replacement={validReplacement}", () =>
            {
                DnsResourceRecord old = Key(DnssecAlgorithm.MLDSA44);
                DnsResourceRecord[] oldKeys = [old];
                DnsResourceRecord oldSig = Sign(oldKeys, old);
                Validate(oldKeys, [oldSig], oldKeys, Policy(true), true);
                DnsCache cache = new();
                cache.CacheResponse(KeyResponse(oldKeys, oldSig));
                DnsResourceRecord next = Key(DnssecAlgorithm.MLDSA44, generation: 1);
                DnsResourceRecord[] fresh = [next];
                FixtureClient client = new(KeyResponse(fresh, Sign(fresh, next, corrupt: !validReplacement, generation: 1)));
                Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
                bool rejected = false;
                try
                {
                    IReadOnlyList<DnsResourceRecord> result = RetrieveKeys([Ds(next)], client, cache, policy, new());
                    Require(result.Any(r => ReferenceEquals(r, next)) && policy[Zone], "New DNSKEY was not authenticated.");
                }
                catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException") { rejected = true; }
                Require(rejected != validReplacement && client.Requests == 1 && policy.ContainsKey(Zone) == validReplacement, "Incorrect key rollover outcome.");
                Require(old.DnssecStatus == DnssecStatus.Secure && oldSig.DnssecStatus == DnssecStatus.Secure, "Rollover mutated original cache records.");
            });
        }

        check("DNSKEY rollover: classical-only cache cannot authenticate new ML-DSA DS", () =>
        {
            DnsResourceRecord[] old = [Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord signature = Sign(old, old[0]);
            Validate(old, [signature], old, Policy(false), true);
            DnsCache cache = new();
            cache.CacheResponse(KeyResponse(old, signature));
            DnsResourceRecord[] fresh = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            FixtureClient client = new(KeyResponse(fresh, Sign(fresh, fresh[0])));
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
            IReadOnlyList<DnsResourceRecord> result = RetrieveKeys([Ds(fresh[0]), Ds(fresh[1])], client, cache, policy, new());
            Require(policy[Zone] && client.Requests == 1 && result.Any(r => ReferenceEquals(r, fresh[0])), "Algorithm rollover reused classical-only cache.");
        });

        check("DNSKEY cache: expired ML-DSA signature requires fresh authentication", () =>
        {
            DnsResourceRecord[] old = [Key(DnssecAlgorithm.MLDSA44)];
            DnsResourceRecord expired = Sign(old, old[0], expired: true);
            // Model a previously authenticated cache entry whose signature has since expired.
            DnsDatagram cachedResponse = KeyResponse(old, expired);
            cachedResponse.SetDnssecStatusForAllRecords(DnssecStatus.Secure);
            Require(old[0].DnssecStatus == DnssecStatus.Secure && expired.DnssecStatus == DnssecStatus.Secure, "Cache fixture status was not established.");
            DnsCache cache = new();
            cache.CacheResponse(cachedResponse);
            DnsResourceRecord[] fresh = [Key(DnssecAlgorithm.MLDSA44)];
            FixtureClient client = new(KeyResponse(fresh, Sign(fresh, fresh[0])));
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
            IReadOnlyList<DnsResourceRecord> result = RetrieveKeys([Ds(old[0])], client, cache, policy, new());
            Require(policy[Zone] && client.Requests == 1 && result.Any(r => ReferenceEquals(r, fresh[0])), "Expired signature established strict authentication.");
            Require(expired.DnssecStatus == DnssecStatus.Secure, "Reauthentication mutated cached status.");
        });
    }

    private static void CrossZoneQualification(Action<string, Action> check)
    {
        const string targetZone = "other.example.net";
        const string target = "www." + targetZone;
        foreach (bool sourceStrict in new[] { false, true })
        foreach (bool targetStrict in new[] { false, true })
        {
            if (!sourceStrict && !targetStrict)
                continue;

            foreach (bool downgrade in new[] { false, true })
            {
                check($"Cross-zone CNAME: source strict={sourceStrict}, target strict={targetStrict}, downgrade={downgrade}", () =>
                {
                    DnsResourceRecord sourceKey = Key(sourceStrict ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519, ChildZone);
                    DnsResourceRecord targetKey = Key(targetStrict ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519, targetZone);
                    DnsResourceRecord sourceEd = Key(DnssecAlgorithm.ED25519, ChildZone);
                    DnsResourceRecord targetEd = Key(DnssecAlgorithm.ED25519, targetZone);
                    DnsResourceRecord[] Keys(bool strict, string zone) => strict
                        ? [Key(DnssecAlgorithm.MLDSA44, zone), Key(DnssecAlgorithm.ED25519, zone)]
                        : [Key(DnssecAlgorithm.ED25519, zone)];
                    HierarchyClient client = new(new()
                    {
                        [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, Keys(sourceStrict, ChildZone), sourceKey),
                        [(targetZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(targetZone, DnsResourceRecordType.DNSKEY, Keys(targetStrict, targetZone), targetKey),
                        [(Host, DnsResourceRecordType.A)] = () =>
                        {
                            DnsResourceRecord alias = new(Host, DnsResourceRecordType.CNAME, DnsClass.IN, Ttl, new DnsCNAMERecordData(target));
                            DnsResourceRecord address = new(target, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")));
                            return new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                                [new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)],
                                [alias, Sign([alias], downgrade && sourceStrict && !targetStrict ? sourceEd : sourceKey),
                                 address, Sign([address], downgrade && targetStrict ? targetEd : targetKey)]);
                        }
                    });
                    client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(sourceKey, ChildZone).RDATA);
                    client.AddTrustAnchor(targetZone, (DnsDSRecordData)Ds(targetKey, targetZone).RDATA);
                    bool rejected = false;
                    try
                    {
                        DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
                        Require(response.Answer.Count(r => r.Type is DnsResourceRecordType.CNAME or DnsResourceRecordType.A) == 2 &&
                            response.Answer.Where(r => r.Type is DnsResourceRecordType.CNAME or DnsResourceRecordType.A).All(r => r.DnssecStatus == DnssecStatus.Secure), "Incomplete cross-zone authentication.");
                    }
                    catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException") { rejected = true; }
                    Require(rejected == downgrade, "Incorrect cross-zone policy outcome.");
                });
            }
        }

        foreach (bool sourceStrict in new[] { false, true })
        foreach (int scenario in new[] { 0, 1, 2, 3, 4 })
        foreach (bool nsec3 in new[] { false, true })
        {
            // Additional denial association cases apply only to a strict wildcard target.
            if ((sourceStrict && scenario >= 3) || (nsec3 && (sourceStrict || scenario is 0 or 2)))
                continue;

            bool includeProof = scenario is 1 or 4;
            bool rejectedWildcard = scenario == 2;
            bool unrelatedProof = scenario >= 3;
            check($"Cross-zone wildcard: source strict={sourceStrict}, target proof={includeProof}, rejected wildcard={rejectedWildcard}, unrelated proof={unrelatedProof}, NSEC3={nsec3}", () =>
            {
                DnsResourceRecord sourceKey = Key(sourceStrict ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519, ChildZone);
                DnsResourceRecord targetKey = Key(sourceStrict ? DnssecAlgorithm.ED25519 : DnssecAlgorithm.MLDSA44, targetZone);
                HierarchyClient client = new(new()
                {
                    [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [sourceKey], sourceKey),
                    [(targetZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(targetZone, DnsResourceRecordType.DNSKEY, [targetKey], targetKey),
                    [(Host, DnsResourceRecordType.A)] = () =>
                    {
                        DnsResourceRecord alias = new(Host, DnsResourceRecordType.CNAME, DnsClass.IN, Ttl, new DnsCNAMERecordData(target));
                        DnsResourceRecord address = new(target, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")));
                        // Independent SHA-1 over canonical wire names, zero iterations and empty salt.
                        // Target NSEC3 interval wraps from the wildcard hash to the apex hash.
                        DnsResourceRecord proof = nsec3
                            ? new("v79aeqfgg6aa5g2ca7s70u6tbtm1ijmu." + targetZone, DnsResourceRecordType.NSEC3, DnsClass.IN, Ttl,
                                new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, [],
                                    Convert.FromHexString("9b604169532f861960e9ff92b0f470af91a04992"), [DnsResourceRecordType.A, DnsResourceRecordType.RRSIG]))
                            : new("a." + targetZone, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl,
                                new DnsNSECRecordData("zzz." + targetZone, [DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
                        string proofTarget = nsec3 ? "dl8q1ft9opsm6vds8l6qmvkk2td2nrl1." + targetZone : target;
                        string proofNext = nsec3 ? "jdg42qaj5u31io79vu9b1t3glu8q0ici." + targetZone : "zzz." + targetZone;
                        if (nsec3)
                            Require(((DnsNSEC3RecordData)proof.RDATA).ComputeHashedOwnerName(target).Equals("dl8q1ft9opsm6vds8l6qmvkk2td2nrl1", StringComparison.OrdinalIgnoreCase), "Independent target hash differs.");
                        Require(DnsNSECRecordData.IsDomainCovered(proof.Name, proofNext, proofTarget), "Wildcard denial fixture does not cover target.");
                        List<DnsResourceRecord> authority = new();
                        if (unrelatedProof)
                        {
                            DnsResourceRecord unrelated = nsec3
                                ? new("u5bththujajdro40dqi051qcupkqs8l8." + ChildZone, DnsResourceRecordType.NSEC3, DnsClass.IN, Ttl,
                                    new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, [],
                                        Convert.FromHexString("801deada8ec92c26d2a25c099c30e2533029e4d6"), [DnsResourceRecordType.CNAME, DnsResourceRecordType.RRSIG]))
                                : new("zzz." + ChildZone, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl,
                                    new DnsNSECRecordData(ChildZone, [DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
                            string unrelatedNext = nsec3 ? "g0eulmkep4m2dkl2bg4poc72aco2jp6m." + ChildZone : ChildZone;
                            Require(DnsNSECRecordData.IsDomainCovered(unrelated.Name, unrelatedNext, proofTarget), "Unrelated denial fixture must exercise proof selection.");
                            authority.AddRange([unrelated, Sign([unrelated], sourceKey)]);
                        }

                        if (includeProof)
                            authority.AddRange([proof, Sign([proof], targetKey)]);

                        return new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError,
                            [new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)],
                            rejectedWildcard
                                ? [alias, Sign([alias], sourceKey), address, Sign([address], targetKey), Sign([address], targetKey, corrupt: true, labels: DnsRRSIGRecordData.GetLabelCount(targetZone))]
                                : [alias, Sign([alias], sourceKey), address, Sign([address], targetKey, labels: DnsRRSIGRecordData.GetLabelCount(targetZone))],
                            authority);
                    }
                });
                client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(sourceKey, ChildZone).RDATA);
                client.AddTrustAnchor(targetZone, (DnsDSRecordData)Ds(targetKey, targetZone).RDATA);
                bool rejected = false;
                try
                {
                    DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
                    Require(response.Answer.Count(r => r.Type is DnsResourceRecordType.CNAME or DnsResourceRecordType.A) == 2 &&
                        response.Answer.Where(r => r.Type is DnsResourceRecordType.CNAME or DnsResourceRecordType.A).All(r => r.DnssecStatus == DnssecStatus.Secure), "Incomplete cross-zone wildcard authentication.");
                }
                catch (DnsClientResponseDnssecValidationException ex)
                {
                    Require(ex.Response.DnsClientExtendedErrors.Any(e => e.InfoCode == EDnsExtendedDnsErrorCode.NSECMissing), "Unexpected wildcard rejection reason.");
                    rejected = true;
                }
                bool expectedSecure = includeProof || (rejectedWildcard && !sourceStrict);
                Require(rejected != expectedSecure, "Incorrect cross-zone wildcard proof outcome.");
            });
        }

        check("DNSKEY cache: strict to classical policy transition preserves existing reuse", () =>
        {
            DnsResourceRecord[] keys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord signature = Sign(keys, keys[0]);
            Validate(keys, [signature], keys, Policy(true), true);
            DnsCache cache = new();
            cache.CacheResponse(KeyResponse(keys, signature));
            FixtureClient client = new();
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
            DnsClient.ResolverContext context = new();
            int before = context.MaxCryptoValidations;
            IReadOnlyList<DnsResourceRecord> result = RetrieveKeys([Ds(keys[1])], client, cache, policy, context);
            Require(!policy[Zone] && client.Requests == 0 && context.MaxCryptoValidations == before &&
                result.Count(r => r.Type == DnsResourceRecordType.DNSKEY) == 2, "Classical policy did not reuse the authenticated RRset.");
        });
    }

    private static void TransitionQualification(Action<string, Action> check)
    {
        foreach (bool badCache in new[] { false, true })
        {
            check(badCache ? "Forwarding cache: strict anchor preserves cached DNSSEC failure" : "Forwarding cache: strict anchor preserves cached resolution failure", () =>
            {
                DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
                DnsQuestionRecord question = new(Host, DnsResourceRecordType.A, DnsClass.IN);
                DnsCache cache = new();
                cache.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false,
                    badCache ? DnsResponseCode.NoError : DnsResponseCode.ServerFailure, [question]), badCache);
                HierarchyClient client = new(new()) { Cache = cache };
                client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(child, ChildZone).RDATA);
                for (int i = 0; i < 2; i++)
                {
                    DnsDatagram response = client.ResolveAsync(question).GetAwaiter().GetResult();
                    Require(response.RCODE == DnsResponseCode.ServerFailure && !response.AuthenticData && response.Answer.Count == 0, "Cached failure became an authenticated answer.");
                }
                Require(client.AddressRequests == 0, "Cached failure triggered an outbound query.");
            });
        }

        check("DNSKEY cache: concurrent strict reauthentication isolates record state", () =>
        {
            DnsResourceRecord[] keys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            DnsResourceRecord signature = Sign(keys, keys[0]);
            Validate(keys, [signature], keys, Policy(true), true);
            DnsCache cache = new();
            cache.CacheResponse(KeyResponse(keys, signature));
            DnsResourceRecord[] ds = [Ds(keys[0]), Ds(keys[1])];
            FixtureClient client = new();
            Parallel.For(0, 32, _ =>
            {
                Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
                IReadOnlyList<DnsResourceRecord> result = RetrieveKeys(ds, client, cache, policy, new());
                Require(policy[Zone] && result.Count(r => r.Type == DnsResourceRecordType.DNSKEY) == 2, "Incomplete concurrent authentication.");
                Require(result.Where(r => r.Type == DnsResourceRecordType.DNSKEY).All(r => r.DnssecStatus == DnssecStatus.Secure && !keys.Any(k => ReferenceEquals(k, r))), "Concurrent authentication reused shared record state.");
            });
            Require(client.Requests == 0 && keys.All(k => k.DnssecStatus == DnssecStatus.Secure) && signature.DnssecStatus == DnssecStatus.Secure, "Concurrent cache validation changed source state or queried upstream.");
        });

        foreach (bool ancestorOnly in new[] { false, true })
        {
            check(ancestorOnly ? "Trust anchor: nested strict child rejects ancestor signature" : "Trust anchor: nested strict child uses its own key", () =>
            {
                DnsResourceRecord parent = Key(DnssecAlgorithm.MLDSA44);
                DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
                HierarchyClient client = new(new()
                {
                    [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [Key(DnssecAlgorithm.MLDSA44, ChildZone)], child),
                    [(Host, DnsResourceRecordType.A)] = () => SignedResponse(Host, DnsResourceRecordType.A,
                        [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))], ancestorOnly ? parent : child)
                });
                client.AddTrustAnchor(Zone, (DnsDSRecordData)Ds(parent).RDATA);
                client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(child, ChildZone).RDATA);
                bool rejected = false;
                try
                {
                    DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
                    Require(response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus == DnssecStatus.Secure, "Nested anchor did not authenticate the answer.");
                }
                catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException") { rejected = true; }
                Require(rejected == ancestorOnly, "Incorrect nested anchor outcome.");
            });
        }

        check("Forwarding hierarchy: strict parent permits authenticated unsigned delegation", () =>
        {
            DnsResourceRecord parent = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord child = Key(DnssecAlgorithm.ED25519, ChildZone);
            HierarchyClient client = new(new()
            {
                [(Zone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(Zone, DnsResourceRecordType.DNSKEY, [Key(DnssecAlgorithm.MLDSA44)], parent),
                [(ChildZone, DnsResourceRecordType.DS)] = () =>
                {
                    DnsResourceRecord soa = new(Zone, DnsResourceRecordType.SOA, DnsClass.IN, Ttl, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, Ttl));
                    DnsResourceRecord denial = new(ChildZone, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl, new DnsNSECRecordData("next.example.com", [DnsResourceRecordType.NS, DnsResourceRecordType.RRSIG, DnsResourceRecordType.NSEC]));
                    return DSResponse(DnsResponseCode.NoError, authority: [soa, Sign([soa], parent), denial, Sign([denial], parent)]);
                },
                [(Host, DnsResourceRecordType.A)] = () => SignedResponse(Host, DnsResourceRecordType.A,
                    [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))], child)
            });
            client.AddTrustAnchor(Zone, (DnsDSRecordData)Ds(parent).RDATA);
            DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
            Require(response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus == DnssecStatus.Insecure, "Authenticated unsigned delegation was not preserved.");
        });
    }

    private static void CacheAndProofQualification(Action<string, Action> check)
    {
        foreach (bool staleClassical in new[] { false, true })
        {
            check(staleClassical ? "Forwarding cache: classical authentication cannot override configured strict anchor" : "Forwarding cache: valid strict response reauthenticates without address query", () =>
            {
                DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
                DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
                DnsResourceRecord[] old = [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))];
                DnsResourceRecord signature = Sign(old, staleClassical ? parent : child);
                Validate(old, [signature], [parent, child], new(StringComparer.OrdinalIgnoreCase) { [Zone] = false, [ChildZone] = !staleClassical }, true);
                DnsCache cache = new();
                cache.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)], [.. old, signature]));
                Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> responses = new()
                {
                    [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [Key(DnssecAlgorithm.MLDSA44, ChildZone)], child),
                    [(Host, DnsResourceRecordType.A)] = () => SignedResponse(Host, DnsResourceRecordType.A,
                        [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.2")))], child)
                };
                HierarchyClient client = new(responses) { Cache = cache };
                client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(child, ChildZone).RDATA);
                for (int i = 0; i < 2; i++)
                {
                    DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
                    DnsResourceRecord answer = response.Answer.Single(r => r.Type == DnsResourceRecordType.A);
                    Require(answer.DnssecStatus == DnssecStatus.Secure && ((DnsARecordData)answer.RDATA).Address.ToString() == (staleClassical ? "192.0.2.2" : "192.0.2.1"), "Incorrect cached forwarding authentication.");
                    Require(client.AddressRequests == (staleClassical ? 1 : 0), "Unexpected network fallback or repeated address retrieval.");
                }
                Require(old[0].DnssecStatus == DnssecStatus.Secure && signature.DnssecStatus == DnssecStatus.Secure, "Original cache records were mutated.");
                if (!staleClassical)
                    Require(client.DnsKeyContext is not null && client.DnsKeyContext.MaxCryptoValidations < new DnsClient.ResolverContext().MaxCryptoValidations, "Cache reauthentication did not use shared validation accounting.");
            });
        }

        foreach (bool wildcardMl in new[] { false, true })
        {
            check(wildcardMl ? "Wildcard: accepted ML-DSA expansion still requires denial proof" : "Wildcard: rejected classical signature imposes no proof obligation", () =>
            {
                DnsResourceRecord child = Key(DnssecAlgorithm.MLDSA44, ChildZone);
                DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519, ChildZone);
                DnsResourceRecord[] records = [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))];
                byte labels = (byte)(DnsRRSIGRecordData.GetLabelCount(Host) - 1);
                Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> responses = new()
                {
                    [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [Key(DnssecAlgorithm.MLDSA44, ChildZone), Key(DnssecAlgorithm.ED25519, ChildZone)], child),
                    [(Host, DnsResourceRecordType.A)] = () => new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                        [new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)],
                        wildcardMl ? [.. records, Sign(records, child, labels: labels)] : [.. records, Sign(records, child), Sign(records, ed, labels: labels)])
                };
                HierarchyClient client = new(responses);
                client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(child, ChildZone).RDATA);
                bool rejected = false;
                try
                {
                    DnsDatagram response = client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN)).GetAwaiter().GetResult();
                    Require(response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus == DnssecStatus.Secure, "Unexpected wildcard response state.");
                }
                catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException") { rejected = true; }
                Require(rejected == wildcardMl, "Incorrect wildcard proof obligation.");
            });
        }

        foreach (bool optOut in new[] { false, true })
        {
            check(optOut ? "NSEC3: valid Opt-Out DS denial" : "NSEC3: valid strict denial", () =>
            {
                DnsResourceRecord parent = Key(DnssecAlgorithm.MLDSA44);
                // Independent SHA-1 over canonical wire names (RFC 5155, zero iterations and empty salt).
                const string childHash = "g0eulmkep4m2dkl2bg4poc72aco2jp6m";
                const string otherHash = "748m1n29pjobdd4tjv2qgb97pdp9doj0";
                const string apexHash = "onib9mgub9h0rml3cdf5bgrj59dkjhvk";
                DnsResourceRecord Nsec3(string hash, byte[] salt, ushort iterations, DnssecNSEC3Flags flags, DnsResourceRecordType[] types, string next)
                {
                    byte[] nextHash = Convert.FromHexString(next switch
                    {
                        childHash => "801deada8ec92c26d2a25c099c30e2533029e4d6",
                        otherHash => "391160dc49ccf0b6b49d9fc5a82d27cb7296e260",
                        apexHash => "c5e4b4da1e5a620ddaa3635e55c3732a5b49c7f4",
                        _ => throw new InvalidOperationException("Unknown test hash.")
                    });
                    DnsNSEC3RecordData data = new(DnssecNSEC3HashAlgorithm.SHA1, flags, iterations, salt, nextHash, types);
                    Require(data.NextHashedOwnerName.Equals(next, StringComparison.OrdinalIgnoreCase), "Independent next hash encoding differs: " + data.NextHashedOwnerName);
                    return new(hash + "." + Zone, DnsResourceRecordType.NSEC3, DnsClass.IN, Ttl, data);
                }
                DnsResourceRecord proof = optOut
                    ? Nsec3(apexHash, [], 0, DnssecNSEC3Flags.OptOut, [DnsResourceRecordType.SOA, DnsResourceRecordType.NS, DnsResourceRecordType.DNSKEY, DnsResourceRecordType.RRSIG], apexHash)
                    : Nsec3(childHash, [], 0, DnssecNSEC3Flags.None, [DnsResourceRecordType.NS], otherHash);
                DnsResourceRecord soa = new(Zone, DnsResourceRecordType.SOA, DnsClass.IN, Ttl, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, Ttl));
                List<DnsResourceRecord> authority = [soa, Sign([soa], parent)];
                authority.Add(proof);
                authority.Add(Sign([proof], parent));
                if (optOut)
                {
                    DnsNSEC3RecordData data = (DnsNSEC3RecordData)proof.RDATA;
                    Require(data.ComputeHashedOwnerName(Zone).Equals(apexHash, StringComparison.OrdinalIgnoreCase), "Independent apex hash differs: " + data.ComputeHashedOwnerName(Zone));
                    Require(data.ComputeHashedOwnerName(ChildZone).Equals(childHash, StringComparison.OrdinalIgnoreCase), "Independent child hash differs: " + data.ComputeHashedOwnerName(ChildZone));
                    Require(DnsNSECRecordData.IsDomainCovered(proof.Name, data.NextHashedOwnerName + "." + Zone, childHash + "." + Zone), "Singleton Opt-Out interval does not cover child.");
                    MethodInfo proofMethod = typeof(DnsNSEC3RecordData).GetMethod("GetValidatedProofOfNonExistenceAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
                    Task proofTask = (Task)proofMethod.Invoke(null, [authority.ToArray(), ChildZone, DnsResourceRecordType.DS, false, null, null, new DnsClient.ResolverContext()])!;
                    proofTask.GetAwaiter().GetResult();
                    object outcome = proofTask.GetType().GetProperty("Result")!.GetValue(proofTask)!;
                    Require(outcome.ToString() == "OptOut", "Expected Opt-Out proof, observed " + outcome);
                }
                FixtureClient client = new();
                ResponseCache cache = new(DSResponse(DnsResponseCode.NoError, authority: authority.ToArray()));
                IReadOnlyList<DnsResourceRecord> result = RetrieveDS([parent], client, cache, true, new());
                Require(result is null && client.Requests == 0, "Incorrect NSEC3 proof outcome.");
            });
        }

        check("NSEC: authenticated strict NXDOMAIN proves DS absence", () =>
        {
            DnsResourceRecord parent = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord soa = new(Zone, DnsResourceRecordType.SOA, DnsClass.IN, Ttl, new DnsSOARecordData("ns.example.com", "hostmaster.example.com", 1, 3600, 600, 86400, Ttl));
            DnsResourceRecord nsec = new(Zone, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl, new DnsNSECRecordData("zzz.example.com", [DnsResourceRecordType.SOA, DnsResourceRecordType.NS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG, DnsResourceRecordType.DNSKEY]));
            FixtureClient client = new();
            ResponseCache cache = new(DSResponse(DnsResponseCode.NxDomain, authority: [soa, Sign([soa], parent), nsec, Sign([nsec], parent)]));
            Require(RetrieveDS([parent], client, cache, true, new()) is null && client.Requests == 0, "Authenticated NXDOMAIN was not accepted.");
        });
    }

    private static void CacheLifetimeQualification(Action<string, Action> check)
    {
        foreach (bool strict in new[] { false, true })
        {
            check("Forwarding cache: remaining lifetime preserved, strict=" + strict, () =>
            {
                DnssecAlgorithm algorithm = strict ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519;
                DnsResourceRecord key = Key(algorithm, ChildZone);
                DnsResourceRecord[] records = [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(System.Net.IPAddress.Parse("192.0.2.1")))];
                DnsResourceRecord signature = Sign(records, key);
                DnsQuestionRecord question = new(Host, DnsResourceRecordType.A, DnsClass.IN);
                Validate(records, [signature], [key], new(StringComparer.OrdinalIgnoreCase) { [ChildZone] = strict }, true);
                DnsCache cache = new() { MaximumRecordTtl = 1800 };
                cache.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError, [question], [.. records, signature]));
                Require(records[0].TTL <= 1800 && signature.TTL <= 1800, "Cache maximum TTL was not applied.");

                // Model remaining cache lifetime without sleeping or changing the signature timestamps.
                records[0].ResetExpiry(600);
                signature.ResetExpiry(600);
                HierarchyClient client = new(new()
                {
                    [(ChildZone, DnsResourceRecordType.DNSKEY)] = () => SignedResponse(ChildZone, DnsResourceRecordType.DNSKEY, [Key(algorithm, ChildZone)], key)
                }) { Cache = cache };
                client.AddTrustAnchor(ChildZone, (DnsDSRecordData)Ds(key, ChildZone).RDATA);

                for (int i = 0; i < 2; i++)
                {
                    uint remaining = records[0].TTL;
                    uint remainingSignature = signature.TTL;
                    Require(remaining > 0 && remaining <= 600 && remainingSignature > 0 && remainingSignature <= 600, "Invalid remaining lifetime fixture.");
                    DnsDatagram response = client.ResolveAsync(question).GetAwaiter().GetResult();
                    DnsResourceRecord answer = response.Answer.Single(r => r.Type == DnsResourceRecordType.A);
                    DnsResourceRecord rrsig = response.Answer.Single(r => r.Type == DnsResourceRecordType.RRSIG);
                    Require(answer.DnssecStatus == DnssecStatus.Secure && rrsig.DnssecStatus == DnssecStatus.Secure, "Cached authentication was lost.");
                    Require(answer.TTL > 0 && answer.TTL <= remaining && rrsig.TTL > 0 && rrsig.TTL <= remainingSignature, "Cached lifetime changed during resolution.");
                    Require(records[0].TTL <= remaining && signature.TTL <= remainingSignature, "Source cache lifetime changed.");
                    Require(client.AddressRequests == 0, "Unexpected address retrieval.");
                }
            });
        }
    }

    internal static void Run(Action<string, Action> check)
    {
        CacheQualification(check);
        DSCacheQualification(check);
        ClassicalQualification(check);
        ForwardingQualification(check);
        AuthorityQualification(check);
        CacheAndProofQualification(check);
        TransitionQualification(check);
        CrossZoneQualification(check);
        RolloverQualification(check);
        CacheLifetimeQualification(check);
        check("DNSKEY diagnostics: strict DS has no matching ML-DSA key", () =>
        {
            DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519);
            FixtureClient client = new(KeyResponse([ed], Sign([ed], ed)));
            Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
            bool rejected = false;
            try { _ = RetrieveKeys([Ds(ml), Ds(ed)], client, new DnsCache(), policy, new()); }
            catch (Exception ex) when (ex.GetType().Name == "DnsClientResponseDnssecValidationException")
            {
                rejected = true;
                Require(ex.Message.Contains("No ML-DSA-44 DNSKEY matches the DS records"), "Missing ML-DSA-specific diagnostic.");
            }
            Require(rejected && !policy.ContainsKey(Zone), "Unmatched strict DS established policy.");
        });


        check("Policy: authenticated DS input eligibility", () =>
        {
            DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519);
            Require(Requires([Ds(ml)]), "ML-DSA DS did not activate policy.");
            Require(Requires([Ds(ed), Ds(ml, "EXAMPLE.COM")]), "Mixed DS did not activate policy.");
            Require(!Requires([Ds(ed)]), "Classical DS activated ML-DSA policy.");
            Require(!Requires([Ds(ed), UnsupportedDigestDs(ml)]), "Unsupported digest activated policy.");
            Require(!Requires([Ds(ml, "other.example.com")]), "Unrelated owner activated policy.");
            Require(!Requires([Ds(ml, cls: DnsClass.CH)]), "Unrelated class activated policy.");
        });

        check("DS matching: strict and classical selection", () =>
        {
            DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519);
            Require(Match([ed, ml], [Ds(ed), Ds(ml)], out _).SequenceEqual([ml]), "Strict policy selected wrong keys.");
            Require(Match([ml, ed], [Ds(ed)], out _).SequenceEqual([ed]), "Classical DS selected wrong keys.");
            Require(Match([ed, ml], [Ds(ed), UnsupportedDigestDs(ml)], out _).SequenceEqual([ed]), "Unsupported digest changed selection.");
            Require(Match([ed], [Ds(ed), Ds(ml)], out _).Count == 0, "Strict policy fell back to classical key.");
        });

        check("DS matching: key identity and revocation", () =>
        {
            DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord revoked = Key(DnssecAlgorithm.MLDSA44, flags: DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.Revoke);
            Require(Match([Key(DnssecAlgorithm.MLDSA44, "other.example.com"), Key(DnssecAlgorithm.MLDSA44, cls: DnsClass.CH), revoked, ml], [Ds(ml), Ds(revoked)], out _).SequenceEqual([ml]), "Wrong-owner, wrong-class or revoked key selected.");
        });

        check("DS matching: existing collision limit", () =>
        {
            DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
            DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)ml.RDATA;
            DnsResourceRecord[] wrong = Enumerable.Range(1, 4).Select(i => new DnsResourceRecord(Zone, DnsResourceRecordType.DS, DnsClass.IN, Ttl,
                new DnsDSRecordData(data.ComputedKeyTag, data.Algorithm, DnssecDigestType.SHA256, Enumerable.Repeat((byte)i, 32).ToArray()))).ToArray();
            Require(Match([ml], wrong, out bool collisions).Count == 0 && collisions, "Collision limit not reported.");
        });

        foreach (var scenario in new (string Name, bool Strict, bool Ml, bool Ed, bool CorruptMl, bool Secure)[]
        {
            ("strict ML-DSA only", true, true, false, false, true),
            ("strict classical only", true, false, true, false, false),
            ("strict mixed valid", true, true, true, false, true),
            ("strict invalid ML-DSA with valid classical", true, true, true, true, false),
            ("classical policy valid classical", false, false, true, false, true),
            ("classical policy invalid ML-DSA with valid classical", false, true, true, true, true)
        })
        {
            check("RRset policy: " + scenario.Name, () =>
            {
                DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
                DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519);
                DnsResourceRecord[] records = Mx();
                List<DnsResourceRecord> signatures = [];
                if (scenario.Ed) signatures.Add(Sign(records, ed));
                if (scenario.Ml) signatures.Add(Sign(records, ml, scenario.CorruptMl));
                Validate(records, signatures.ToArray(), [ml, ed], Policy(scenario.Strict), scenario.Secure);
            });
        }

        check("DNSKEY RRset: strict DS does not accept classical signature", () =>
        {
            DnsResourceRecord[] keys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            List<DnsResourceRecord> matched = Match(keys, [Ds(keys[0]), Ds(keys[1])], out _);
            Validate(keys, [Sign(keys, keys[1])], matched, Policy(true), false);
        });

        check("DNSKEY RRset: strict DS accepts ML-DSA signature", () =>
        {
            DnsResourceRecord[] keys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            List<DnsResourceRecord> matched = Match(keys, [Ds(keys[0]), Ds(keys[1])], out _);
            Validate(keys, [Sign(keys, keys[0])], matched, Policy(true), true);
        });

        check("DNSKEY RRset: classical DS accepts classical signature with ML-DSA key present", () =>
        {
            DnsResourceRecord[] keys = [Key(DnssecAlgorithm.MLDSA44), Key(DnssecAlgorithm.ED25519)];
            List<DnsResourceRecord> matched = Match(keys, [Ds(keys[1])], out _);
            Validate(keys, [Sign(keys, keys[1])], matched, Policy(false), true);
        });

        check("Parent-side DS: strict parent policy takes precedence over classical child policy", () =>
        {
            const string child = "child.example.com";
            DnsResourceRecord parent = Key(DnssecAlgorithm.ED25519);
            DnsResourceRecord[] records = [Ds(Key(DnssecAlgorithm.ED25519, child), child)];
            Dictionary<string, bool> policy = Policy(true);
            policy[child] = false;
            Validate(records, [Sign(records, parent)], [parent], policy, false, authority: true);
        });

        check("Parent-side DS: accepted ML-DSA signature despite classical child policy", () =>
        {
            const string child = "child.example.com";
            DnsResourceRecord parent = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord[] records = [Ds(Key(DnssecAlgorithm.ED25519, child), child)];
            Dictionary<string, bool> policy = Policy(true);
            policy[child] = false;
            Validate(records, [Sign(records, parent)], [parent], policy, true, authority: true);
        });

        check("RRset policy: unknown signer policy does not permit fallback", () =>
        {
            DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519);
            DnsResourceRecord[] records = Mx();
            Validate(records, [Sign(records, ed)], [ed], new(StringComparer.OrdinalIgnoreCase), false);
        });

        check("Resource accounting: policy-filtered signatures consume no verification budget", () =>
        {
            DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
            DnsResourceRecord ed = Key(DnssecAlgorithm.ED25519);
            DnsResourceRecord[] records = Mx();
            DnsClient.ResolverContext context = new();
            int before = context.MaxCryptoValidations;
            Validate(records, [Sign(records, ed), Sign(records, ml)], [ml, ed], Policy(true), true, context);
            Require(context.MaxCryptoValidations == before - 1, "Filtered signature consumed a validation slot.");
        });

        check("Resource accounting: invalid ML-DSA consumes shared failure budget", () =>
        {
            DnsResourceRecord ml = Key(DnssecAlgorithm.MLDSA44);
            DnsClient.ResolverContext context = new();
            int failures = context.MaxCryptoFailures;
            int validations = context.MaxCryptoValidations;
            for (int i = 0; i < 2; i++)
            {
                DnsResourceRecord[] records = Mx();
                Validate(records, [Sign(records, ml, true)], [ml], Policy(true), false, context);
            }
            Require(context.MaxCryptoFailures == failures - 2 && context.MaxCryptoValidations == validations - 2, "Shared counters did not accumulate across validations.");
        });
    }
}
