using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumLibrary.UnitTests.Dns.Dnssec
{
    [TestClass]
    public class DsNegativeAuthenticationTests
    {
        private const string Parent = "example.com";
        private const string Child = "child.example.com";
        private const uint Ttl = 3600;

        private static Ed25519PrivateKeyParameters PrivateKey(string name) =>
            new(SHA256.HashData(Encoding.ASCII.GetBytes("negative-ds:" + name)), 0);

        private static DnsResourceRecord Key(string name) => new(name, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl,
            new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519,
                DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, PrivateKey(name).GeneratePublicKey().GetEncoded())));

        private static DnsResourceRecord Sign(DnsResourceRecord[] rrset, string signer, uint now, bool corrupt = false)
        {
            DnsResourceRecord first = rrset[0];
            var key = (DnsDNSKEYRecordData)Key(signer).RDATA;
            DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
                DnsRRSIGRecordData.GetLabelCount(first.Name), Ttl, now + 86400, now - 86400,
                key.ComputedKeyTag, signer, sig);
            if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[]? input, out _))
                throw new InvalidOperationException("Fixture canonicalisation failed.");
            Ed25519Signer signing = new();
            signing.Init(true, PrivateKey(signer));
            signing.BlockUpdate(input, 0, input.Length);
            byte[] signature = signing.GenerateSignature();
            if (corrupt)
                signature[0] ^= 1;
            return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, Ttl, Header(signature));
        }

        private static DnsDatagram Reply(string name, DnsResourceRecordType type, DnsResourceRecord[] answer,
            DnsResourceRecord[]? authority = null, DnsResponseCode code = DnsResponseCode.NoError) =>
            new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, code,
                [new DnsQuestionRecord(name, type, DnsClass.IN)], answer, authority);

        private static DnsResourceRecord Soa() => new(Parent, DnsResourceRecordType.SOA, DnsClass.IN, Ttl,
            new DnsSOARecordData("ns." + Parent, "hostmaster." + Parent, 1, 3600, 600, 86400, Ttl));

        private static DnsResourceRecord Nsec(string owner, string next, params DnsResourceRecordType[] types) =>
            new(owner, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl, new DnsNSECRecordData(next, types));

        private static DnsDatagram DsResponse(string scenario, uint now)
        {
            DnsResourceRecord soa = Soa();
            DnsResourceRecord[] authority = [soa, Sign([soa], Parent, now)];
            if (scenario == "positive")
            {
                DnsResourceRecord ds = new(Child, DnsResourceRecordType.DS, DnsClass.IN, Ttl,
                    ((DnsDNSKEYRecordData)Key(Child).RDATA).CreateDS(Child, DnssecDigestType.SHA256));
                return Reply(Child, DnsResourceRecordType.DS, [ds, Sign([ds], Parent, now)]);
            }

            if (scenario == "cname")
            {
                DnsResourceRecord cname = new(Child, DnsResourceRecordType.CNAME, DnsClass.IN, Ttl,
                    new DnsCNAMERecordData("alias." + Parent));
                return Reply(Child, DnsResourceRecordType.DS, [cname, Sign([cname], Parent, now)]);
            }

            if (scenario == "empty-nxdomain")
                return Reply(Child, DnsResourceRecordType.DS, [], [], DnsResponseCode.NxDomain);

            if (scenario == "soa-only-nxdomain")
                return Reply(Child, DnsResourceRecordType.DS, [], authority, DnsResponseCode.NxDomain);

            if (scenario == "soa-only-nodata")
                return Reply(Child, DnsResourceRecordType.DS, [], authority);

            if (scenario is "nxdomain" or "partial-nxdomain" or "corrupt-nxdomain")
            {
                // Parent apex -> a.example.com denies *.example.com.
                // a.example.com -> z.example.com denies child.example.com.
                DnsResourceRecord wildcard = Nsec(Parent, "a." + Parent,
                    DnsResourceRecordType.SOA, DnsResourceRecordType.NS, DnsResourceRecordType.DNSKEY,
                    DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);
                DnsResourceRecord cover = Nsec("a." + Parent, "z." + Parent,
                    DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG);
                authority = scenario == "partial-nxdomain"
                    ? [.. authority, cover, Sign([cover], Parent, now)]
                    : [.. authority, cover, Sign([cover], Parent, now, scenario == "corrupt-nxdomain"),
                        wildcard, Sign([wildcard], Parent, now)];
                return Reply(Child, DnsResourceRecordType.DS, [], authority, DnsResponseCode.NxDomain);
            }

            // SHA-1 over 05child07example03com00, no salt or iterations,
            // independently computed as 801deada8ec92c26d2a25c099c30e2533029e4d6.
            DnsResourceRecord proof = scenario == "nsec3-nodata"
                ? new("g0eulmkep4m2dkl2bg4poc72aco2jp6m." + Parent, DnsResourceRecordType.NSEC3, DnsClass.IN, Ttl,
                    new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, [],
                        Convert.FromHexString("801deada8ec92c26d2a25c099c30e2533029e4d6"), [DnsResourceRecordType.TXT, DnsResourceRecordType.RRSIG]))
                : Nsec(Child, "z." + Parent, scenario == "insecure-delegation"
                    ? [DnsResourceRecordType.NS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]
                    : [DnsResourceRecordType.TXT, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]);
            if (scenario == "unsigned-proof")
                authority = [.. authority, proof];
            else
                authority = [.. authority, proof, Sign([proof], Parent, now, scenario == "corrupt-proof")];

            return Reply(Child, DnsResourceRecordType.DS, [], authority);
        }

        // Test the dedicated forwarding DS acquisition contract with actual
        // signature verification and a fresh cache. Null means established
        // insecurity; an empty list means no new delegation was established.
        [TestMethod]
        [DataRow("positive", "positive")]
        [DataRow("cname", "empty")]
        [DataRow("insecure-delegation", "insecure")]
        [DataRow("nsec-nodata", "empty")]
        [DataRow("nsec3-nodata", "empty")]
        [DataRow("nxdomain", "empty")]
        [DataRow("empty-nxdomain", "reject")]
        [DataRow("soa-only-nxdomain", "reject")]
        [DataRow("partial-nxdomain", "reject")]
        [DataRow("corrupt-nxdomain", "reject")]
        [DataRow("soa-only-nodata", "reject")]
        [DataRow("unsigned-proof", "reject")]
        [DataRow("corrupt-proof", "reject")]
        public async Task AcquireDsWithAuthenticatedDenial(string scenario, string expected)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord parentKey = Key(Parent);
            DnsDatagram original = Reply("www." + Child, DnsResourceRecordType.A, []);
            FixtureClient client = new(new()
            {
                [(Child, DnsResourceRecordType.DS)] = () => DsResponse(scenario, now)
            });

            MethodInfo acquire = typeof(DnsClient).GetMethod("GetDSForAsync", BindingFlags.Static | BindingFlags.NonPublic)
                ?? throw new MissingMethodException("GetDSForAsync");
            DnsCache cache = new();
            try
            {
                var ds = await (Task<IReadOnlyList<DnsResourceRecord>?>)acquire.Invoke(null,
                    [Child, DnsClass.IN, new DnsResourceRecord[] { parentKey }, client, cache,
                        (ushort)1232, original, null, CancellationToken.None])!;
                Assert.AreNotEqual("reject", expected, "Insufficiently authenticated denial was accepted.");
                switch (expected)
                {
                    case "positive":
                        Assert.IsNotNull(ds);
                        Assert.AreEqual(1, ds.Count);
                        Assert.AreEqual(DnssecStatus.Secure, ds[0].DnssecStatus);
                        break;
                    case "empty":
                        Assert.IsNotNull(ds, "Absence of a DS alone does not establish an insecure delegation.");
                        Assert.AreEqual(0, ds.Count);
                        break;
                    case "insecure":
                        Assert.IsNull(ds);
                        break;
                }
            }
            catch (DnsClientResponseDnssecValidationException ex)
            {
                Assert.AreEqual("reject", expected, ex.Message);
                Assert.IsTrue(ex.Response.DnsClientExtendedErrors.Count > 0);
            }

            CollectionAssert.AreEqual(new[] { Child + ":DS" }, client.Queries.ToArray());
        }
    }
}
