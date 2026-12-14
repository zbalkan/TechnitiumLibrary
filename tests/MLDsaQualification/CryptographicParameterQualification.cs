using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static partial class ResolverPolicyQualification
{
    // FIPS 204 parameter sets; DNSSEC algorithm 18 specifies pure ML-DSA-44, empty context.
    // Test expectations are protocol requirements, not CNSA inventory thresholds.
    private static byte[] ParameterSignature(ISigner signer, ICipherParameters key, byte[] input)
    {
        signer.Init(true, key);
        signer.BlockUpdate(input, 0, input.Length);
        return signer.GenerateSignature();
    }

    private static void AssertFixtureSignature(ISigner signer, ICipherParameters key, byte[] input, byte[] sig)
    {
        signer.Init(false, key);
        signer.BlockUpdate(input, 0, input.Length);
        Require(signer.VerifySignature(sig), "Invalid fixture signature under its own parameters.");
    }

    internal static void RunCryptographicParameters(Action<string, Action> check)
    {
        byte[] input = Convert.FromHexString("000F120200000E1055D4FC6055B94CE0E9B5076578616D706C6503636F6D00076578616D706C6503636F6D00000F000100000E100014000A046D61696C076578616D706C6503636F6D00");
        var sets = new (MLDsaParameters Parameters, int KeyBytes, int SignatureBytes)[]
        {
            (MLDsaParameters.ml_dsa_44, 1312, 2420),
            (MLDsaParameters.ml_dsa_65, 1952, 3309),
            (MLDsaParameters.ml_dsa_87, 2592, 4627)
        };
        var fixtures = sets.Select(s =>
        {
            MLDsaPrivateKeyParameters key = MLDsaPrivateKeyParameters.FromSeed(s.Parameters, Seed(Zone, s.Parameters.Name));
            byte[] raw = key.GetPublicKeyEncoded();
            byte[] sig = ParameterSignature(new MLDsaSigner(s.Parameters, true), key, input);
            return (s.Parameters, s.KeyBytes, s.SignatureBytes, Key: key, Raw: raw, Signature: sig);
        }).ToArray();

        foreach (var f in fixtures)
        {
            check("Parameter fixture: " + f.Parameters.Name, () =>
            {
                Require(f.Raw.Length == f.KeyBytes && f.Signature.Length == f.SignatureBytes, "Unexpected FIPS 204 lengths.");
                AssertFixtureSignature(new MLDsaSigner(f.Parameters, false), MLDsaPublicKeyParameters.FromEncoding(f.Parameters, f.Raw), input, f.Signature);
            });
        }
        foreach (var key in fixtures)
        foreach (var sig in fixtures)
        {
            check($"Parameter isolation: {key.Parameters.Name} / {sig.Parameters.Name}", () =>
            {
                DnssecPublicKey verifier = DnssecPublicKey.Parse(DnssecAlgorithm.MLDSA44, key.Raw);
                Require(verifier.IsAlgorithmSupported && verifier.RawPublicKey.SequenceEqual(key.Raw), "Wire key or support changed.");
                bool expected = key.KeyBytes == 1312 && sig.SignatureBytes == 2420;
                Require(verifier.IsSignatureValid(input, sig.Signature, default) == expected, "Wrong parameter acceptance.");
            });
        }

        var ml = fixtures[0];
        DnssecPublicKey verifier44 = DnssecPublicKey.Parse(DnssecAlgorithm.MLDSA44, ml.Raw);
        foreach (var f in fixtures.Skip(1))
        {
            check("Parameter isolation: truncated " + f.Parameters.Name, () =>
            {
                byte[] raw = f.Raw[..1312];
                byte[] sig = f.Signature[..2420];
                DnssecPublicKey verifier = DnssecPublicKey.Parse(DnssecAlgorithm.MLDSA44, raw);
                Require(verifier.RawPublicKey.SequenceEqual(raw) && verifier.IsAlgorithmSupported, "Truncated wire material was not preserved.");
                Require(!verifier.IsSignatureValid(input, sig, default), "Truncated different parameter set verified.");
            });
        }
        check("Parameter isolation: unrelated ML-DSA-44 key", () =>
        {
            MLDsaPrivateKeyParameters other = MlKey(Zone, 1);
            byte[] sig = ParameterSignature(new MLDsaSigner(ml.Parameters, true), other, input);
            AssertFixtureSignature(new MLDsaSigner(ml.Parameters, false), MLDsaPublicKeyParameters.FromEncoding(ml.Parameters, other.GetPublicKeyEncoded()), input, sig);
            Require(!verifier44.IsSignatureValid(input, sig, default), "Signature from unrelated key accepted.");
        });

        var publicKey = MLDsaPublicKeyParameters.FromEncoding(ml.Parameters, ml.Raw);
        foreach (bool deterministic in new[] { true, false })
        {
            check("Variant: pure empty context, deterministic=" + deterministic, () =>
            {
                byte[] sig = ParameterSignature(new MLDsaSigner(ml.Parameters, deterministic), ml.Key, input);
                AssertFixtureSignature(new MLDsaSigner(ml.Parameters, false), publicKey, input, sig);
                Require(verifier44.IsSignatureValid(input, sig, default), "Pure signature rejected.");
            });
        }
        foreach (int length in new[] { 1, 255 })
        {
            check("Variant: non-empty context length=" + length, () =>
            {
                byte[] context = Enumerable.Repeat((byte)0xA5, length).ToArray();
                byte[] sig = ParameterSignature(new MLDsaSigner(ml.Parameters, true), new ParametersWithContext(ml.Key, context), input);
                AssertFixtureSignature(new MLDsaSigner(ml.Parameters, false), new ParametersWithContext(publicKey, context), input, sig);
                Require(sig.Length == 2420 && !verifier44.IsSignatureValid(input, sig, default), "Wrong context accepted.");
            });
        }
        check("Variant: HashML-DSA SHA-512", () =>
        {
            MLDsaParameters prehash = MLDsaParameters.ml_dsa_44_with_sha512;
            byte[] sig = ParameterSignature(new HashMLDsaSigner(prehash, true), ml.Key, input);
            AssertFixtureSignature(new HashMLDsaSigner(prehash, false), publicKey, input, sig);
            Require(sig.Length == 2420 && !verifier44.IsSignatureValid(input, sig, default), "HashML-DSA signature accepted.");
        });
        foreach (var f in new (string Name, byte[] Input)[] { ("SHA-256", SHA256.HashData(input)), ("SHA-512", SHA512.HashData(input)) })
        {
            check("Variant: externally hashed " + f.Name, () =>
            {
                byte[] sig = ParameterSignature(new MLDsaSigner(ml.Parameters, true), ml.Key, f.Input);
                AssertFixtureSignature(new MLDsaSigner(ml.Parameters, false), publicKey, f.Input, sig);
                Require(!verifier44.IsSignatureValid(input, sig, default), "Externally prehashed signature accepted.");
            });
        }

        // Independently construct canonical owner + DNSKEY RDATA (zone flag, protocol 3, algorithm 18).
        foreach (DnssecDigestType type in new[] { DnssecDigestType.SHA1, DnssecDigestType.SHA256, DnssecDigestType.SHA384 })
        {
            check("DS digest independence: " + type, () =>
            {
                DnsResourceRecord key = Key(DnssecAlgorithm.MLDSA44);
                DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)key.RDATA;
                byte[] digestInput = [.. Convert.FromHexString("076578616D706C6503636F6D0001000312"), .. data.PublicKey.RawPublicKey];
                byte[] digest = type switch
                {
                    DnssecDigestType.SHA1 => SHA1.HashData(digestInput),
                    DnssecDigestType.SHA256 => SHA256.HashData(digestInput),
                    _ => SHA384.HashData(digestInput)
                };
                DnsDSRecordData ds = data.CreateDS(Zone, type);
                Require(ds.Digest.SequenceEqual(digest), "Digest differs from independent input.");
                DnsResourceRecord record = new(Zone, DnsResourceRecordType.DS, DnsClass.IN, Ttl,
                    new DnsDSRecordData(data.ComputedKeyTag, data.Algorithm, type, digest));
                Require(Requires([record]) && Match([key], [record], out _).SequenceEqual([key]), "Supported digest did not establish strict eligibility and matching.");
                Dictionary<string, bool> policy = new(StringComparer.OrdinalIgnoreCase);
                FixtureClient client = new(KeyResponse([key], Sign([key], key)));
                var keys = RetrieveKeys([record], client, new DnsCache(), policy, new());
                Require(policy.TryGetValue(Zone, out bool strict) && strict && keys.Any(r => r.Type == DnsResourceRecordType.DNSKEY && r.DnssecStatus == DnssecStatus.Secure), "Strict DNSKEY authentication failed.");
                digest[0] ^= 1;
                DnsResourceRecord corrupt = new(Zone, DnsResourceRecordType.DS, DnsClass.IN, Ttl,
                    new DnsDSRecordData(data.ComputedKeyTag, data.Algorithm, type, digest));
                Require(Requires([corrupt]) && Match([key], [corrupt], out _).Count == 0, "Corrupt digest matched or removed strict requirement.");
            });
        }

        check("Identity: DS algorithm mismatch", () =>
        {
            DnsResourceRecord key = Key(DnssecAlgorithm.MLDSA44);
            DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)key.RDATA;
            DnsDSRecordData ds = data.CreateDS(Zone, DnssecDigestType.SHA256);
            DnsResourceRecord wrong = new(Zone, DnsResourceRecordType.DS, DnsClass.IN, Ttl,
                new DnsDSRecordData(ds.KeyTag, DnssecAlgorithm.ED25519, ds.DigestType, ds.Digest));
            Require(!Requires([wrong]) && Match([key], [wrong], out _).Count == 0, "Cross-algorithm DS matched.");
        });
        check("Identity: unassigned algorithm", () =>
        {
            DnssecAlgorithm unknown = (DnssecAlgorithm)250;
            DnssecPublicKey key = DnssecPublicKey.Parse(unknown, ml.Raw);
            Require(!key.IsAlgorithmSupported && !DnsDSRecordData.IsDnssecAlgorithmSupported(unknown) && key.RawPublicKey.SequenceEqual(ml.Raw), "Unknown algorithm became supported or lost wire data.");
        });
        check("Identity: RRSIG algorithm mismatch", () =>
        {
            DnsResourceRecord key = Key(DnssecAlgorithm.MLDSA44);
            DnsDNSKEYRecordData data = (DnsDNSKEYRecordData)key.RDATA;
            foreach (bool strict in new[] { false, true })
            {
                DnsResourceRecord[] rrset = Mx();
                DnsRRSIGRecordData Header(byte[] sig) => new(DnsResourceRecordType.MX, DnssecAlgorithm.ED25519, 2, Ttl, Now + 86400, Now - 86400, data.ComputedKeyTag, Zone, sig);
                Require(DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[] message, out _), "Canonicalisation failed.");
                byte[] sig = ParameterSignature(new MLDsaSigner(MLDsaParameters.ml_dsa_44, true), MlKey(Zone), message);
                Require(data.PublicKey.IsSignatureValid(message, sig, default), "Cross-algorithm fixture is not cryptographically valid.");
                DnsRRSIGRecordData wrong = Header(sig);
                Require(!wrong.IsSignatureValid(rrset, [key], out _), "RRSIG accepted mismatching algorithm.");
                Validate(rrset, [new(Zone, DnsResourceRecordType.RRSIG, DnsClass.IN, Ttl, wrong)], [key], Policy(strict), false);
            }
        });

        foreach (bool strict in new[] { false, true })
        {
            check("Identity: unknown algorithm alongside valid path, strict=" + strict, () =>
            {
                DnsResourceRecord key = Key(strict ? DnssecAlgorithm.MLDSA44 : DnssecAlgorithm.ED25519);
                DnssecAlgorithm unknown = (DnssecAlgorithm)250;
                DnsDNSKEYRecordData unknownData = new(DnsDnsKeyFlag.ZoneKey, 3, unknown, DnssecPublicKey.Parse(unknown, ml.Raw));
                DnsResourceRecord unknownKey = new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl, unknownData);
                DnsResourceRecord[] rrset = Mx();
                DnsResourceRecord unknownSig = new(Zone, DnsResourceRecordType.RRSIG, DnsClass.IN, Ttl,
                    new DnsRRSIGRecordData(DnsResourceRecordType.MX, unknown, 2, Ttl, Now + 86400, Now - 86400, unknownData.ComputedKeyTag, Zone, ml.Signature));
                Validate(rrset, [unknownSig, Sign(rrset, key)], [unknownKey, key], Policy(strict), true);
            });
        }

        foreach (int bits in new[] { 3072, 4096 })
        foreach (DnssecAlgorithm algorithm in new[] { DnssecAlgorithm.RSASHA256, DnssecAlgorithm.RSASHA512 })
        {
            check($"Classical parameter: {algorithm} / {bits}", () =>
            {
                using RSA rsa = RSA.Create(bits);
                DnssecRsaPublicKey raw = new(rsa.ExportParameters(false));
                DnsDNSKEYRecordData data = new(DnsDnsKeyFlag.ZoneKey, 3, algorithm, DnssecPublicKey.Parse(algorithm, raw.RawPublicKey));
                DnsResourceRecord key = new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl, data);
                Require(Match([key], [Ds(key)], out _).SequenceEqual([key]), "Classical key did not match.");
                foreach (bool strict in new[] { false, true })
                {
                    DnsResourceRecord[] rrset = Mx();
                    DnsRRSIGRecordData Header(byte[] sig) => new(DnsResourceRecordType.MX, algorithm, 2, Ttl, Now + 86400, Now - 86400, data.ComputedKeyTag, Zone, sig);
                    Require(DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[] hash, out _), "Canonicalisation failed.");
                    byte[] sig = rsa.SignHash(hash, DnsRRSIGRecordData.GetHashAlgorithmName(algorithm), RSASignaturePadding.Pkcs1);
                    Validate(rrset, [new(Zone, DnsResourceRecordType.RRSIG, DnsClass.IN, Ttl, Header(sig))], [key], Policy(strict), !strict);
                }
            });
        }

        check("Classical parameter: ED448", () =>
        {
            Ed448PrivateKeyParameters privateKey = new(Enumerable.Range(1, 57).Select(i => (byte)i).ToArray(), 0);
            byte[] raw = privateKey.GeneratePublicKey().GetEncoded();
            DnsDNSKEYRecordData data = new(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED448, DnssecPublicKey.Parse(DnssecAlgorithm.ED448, raw));
            DnsResourceRecord key = new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl, data);
            Require(Match([key], [Ds(key)], out _).SequenceEqual([key]), "Ed448 DS match failed.");
            foreach (bool strict in new[] { false, true })
            {
                DnsResourceRecord[] rrset = Mx();
                DnsRRSIGRecordData Header(byte[] sig) => new(DnsResourceRecordType.MX, DnssecAlgorithm.ED448, 2, Ttl, Now + 86400, Now - 86400, data.ComputedKeyTag, Zone, sig);
                Require(DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[] message, out _), "Ed448 canonicalisation failed.");
                byte[] sig = ParameterSignature(new Ed448Signer([]), privateKey, message);
                Validate(rrset, [new(Zone, DnsResourceRecordType.RRSIG, DnsClass.IN, Ttl, Header(sig))], [key], Policy(strict), !strict);
            }
        });
    }
}
