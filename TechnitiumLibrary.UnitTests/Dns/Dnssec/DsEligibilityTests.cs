using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumLibrary.UnitTests.Dns.Dnssec
{
    [TestClass]
    public class DsEligibilityTests
    {
        private const string Parent = "example.com";
        private const string Child = "child.example.com";
        private const string Host = "www.child.example.com";
        private const uint Ttl = 3600;

        private static Ed25519PrivateKeyParameters PrivateKey(string name) =>
            new(SHA256.HashData(Encoding.ASCII.GetBytes("ds-eligibility:" + name)), 0);

        private static DnsResourceRecord Key(string name) =>
            new(name, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl,
                new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519,
                    DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, PrivateKey(name).GeneratePublicKey().GetEncoded())));

        private static DnsDSRecordData ValidDs(string name) =>
            ((DnsDNSKEYRecordData)Key(name).RDATA).CreateDS(name, DnssecDigestType.SHA256);

        private static DnsResourceRecord Ds(DnsDSRecordData data) =>
            new(Child, DnsResourceRecordType.DS, DnsClass.IN, Ttl, data);

        private static DnsResourceRecord[] Records(string scenario)
        {
            DnsDSRecordData valid = ValidDs(Child);
            DnsResourceRecord supportedAlgorithm = Ds(new DnsDSRecordData(valid.KeyTag, valid.Algorithm, DnssecDigestType.GOST_R_34_11_94, new byte[32]));
            DnsResourceRecord supportedDigest = Ds(new DnsDSRecordData(valid.KeyTag, (DnssecAlgorithm)253, DnssecDigestType.SHA256, new byte[32]));
            DnsResourceRecord neither = Ds(new DnsDSRecordData(valid.KeyTag, (DnssecAlgorithm)253, DnssecDigestType.GOST_R_34_11_94, new byte[32]));
            Assert.IsTrue(DnsDSRecordData.IsDnssecAlgorithmSupported(valid.Algorithm));
            Assert.IsTrue(DnsDSRecordData.IsDigestTypeSupported(valid.DigestType));
            Assert.IsFalse(DnsDSRecordData.IsDnssecAlgorithmSupported((DnssecAlgorithm)253));
            Assert.IsFalse(DnsDSRecordData.IsDigestTypeSupported(DnssecDigestType.GOST_R_34_11_94));
            return scenario switch
            {
                "crossed" => [supportedAlgorithm, supportedDigest],
                "crossed-reversed" => [supportedDigest, supportedAlgorithm],
                "algorithm-only" => [supportedAlgorithm],
                "digest-only" => [supportedDigest],
                "neither" => [neither],
                "supported" => [Ds(valid)],
                "mixed" => [supportedAlgorithm, supportedDigest, Ds(valid)],
                "mixed-reversed" => [Ds(valid), supportedDigest, supportedAlgorithm],
                _ => throw new ArgumentOutOfRangeException(nameof(scenario))
            };
        }

        private static DnsDatagram Reply(string name, DnsResourceRecordType type, DnsResourceRecord[] answer, DnsResourceRecord[]? authority = null) =>
            new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)], answer, authority);

        private static DnsResourceRecord Sign(DnsResourceRecord[] rrset, string signer, uint now)
        {
            DnsResourceRecord first = rrset[0];
            DnsDNSKEYRecordData key = (DnsDNSKEYRecordData)Key(signer).RDATA;
            DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
                DnsRRSIGRecordData.GetLabelCount(first.Name), Ttl, now + 86400, now - 86400, key.ComputedKeyTag, signer, sig);
            if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[]? input, out _))
                throw new InvalidOperationException("Fixture canonicalisation failed.");
            Ed25519Signer signing = new();
            signing.Init(true, PrivateKey(signer));
            signing.BlockUpdate(input, 0, input.Length);
            return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, Ttl, Header(signing.GenerateSignature()));
        }

        // Exercise both private extraction paths using records whose status models
        // the authenticated caller contract. The public resolution test below
        // independently establishes that the parent signature is actually verified.
        [TestMethod]
        [DataRow("crossed", false)]
        [DataRow("crossed", true)]
        [DataRow("crossed-reversed", false)]
        [DataRow("crossed-reversed", true)]
        [DataRow("algorithm-only", false)]
        [DataRow("algorithm-only", true)]
        [DataRow("digest-only", false)]
        [DataRow("digest-only", true)]
        [DataRow("neither", false)]
        [DataRow("neither", true)]
        [DataRow("supported", false)]
        [DataRow("supported", true)]
        [DataRow("mixed", false)]
        [DataRow("mixed", true)]
        [DataRow("mixed-reversed", false)]
        [DataRow("mixed-reversed", true)]
        public async Task AuthenticatedDsExtraction(string scenario, bool referral)
        {
            DnsResourceRecord[] records = Records(scenario);
            MethodInfo setStatus = typeof(DnsResourceRecord).GetMethod("SetDnssecStatus", BindingFlags.Instance | BindingFlags.NonPublic)
                ?? throw new MissingMethodException("SetDnssecStatus");
            foreach (DnsResourceRecord record in records)
                setStatus.Invoke(record, [DnssecStatus.Secure, false]);

            DnsDatagram response = referral
                ? Reply(Host, DnsResourceRecordType.A, [], records)
                : Reply(Child, DnsResourceRecordType.DS, records);
            MethodInfo extract = typeof(DnsClient).GetMethod("TryGetDSFromResponseAsync", BindingFlags.Static | BindingFlags.NonPublic)
                ?? throw new MissingMethodException("TryGetDSFromResponseAsync");
            var result = await (Task<Tuple<bool, IReadOnlyList<DnsResourceRecord>?>>)extract.Invoke(null, [response, Child, null])!;
            Assert.IsTrue(result.Item1, "Authenticated DS extraction must succeed.");

            bool usable = scenario is "supported" or "mixed" or "mixed-reversed";
            if (usable)
            {
                Assert.IsNotNull(result.Item2);
                Assert.IsTrue(result.Item2.Any(r => r.RDATA.Equals(ValidDs(Child))), "Valid DS must remain available.");
            }
            else
            {
                Assert.IsNull(result.Item2, "No individual DS record has both supported properties.");
                EDnsExtendedDnsErrorCode expected = scenario is "algorithm-only" or "neither"
                    ? EDnsExtendedDnsErrorCode.UnsupportedDsDigestType : EDnsExtendedDnsErrorCode.UnsupportedDnsKeyAlgorithm;
                Assert.IsTrue(response.DnsClientExtendedErrors.Any(e => e.InfoCode == expected));
            }
        }

        [TestMethod]
        [DataRow("crossed", false)]
        [DataRow("crossed-reversed", false)]
        [DataRow("algorithm-only", false)]
        [DataRow("digest-only", false)]
        [DataRow("neither", false)]
        [DataRow("supported", true)]
        [DataRow("mixed", true)]
        [DataRow("mixed-reversed", true)]
        public async Task AuthenticatedDelegationResolution(string scenario, bool secure)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] ds = Records(scenario);
            DnsDatagram dsResponse = Reply(Child, DnsResourceRecordType.DS, [.. ds, Sign(ds, Parent, now)]);

            DnsDatagram KeyReply(string name)
            {
                DnsResourceRecord[] keys = [Key(name)];
                return Reply(name, DnsResourceRecordType.DNSKEY, [.. keys, Sign(keys, name, now)]);
            }

            DnsResourceRecord[] address = [new(Host, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(IPAddress.Parse("192.0.2.1")))];
            FixtureClient client = new(new()
            {
                [(Parent, DnsResourceRecordType.DNSKEY)] = () => KeyReply(Parent),
                [(Child, DnsResourceRecordType.DS)] = () => dsResponse,
                [(Child, DnsResourceRecordType.DNSKEY)] = () => KeyReply(Child),
                [(Host, DnsResourceRecordType.A)] = () => Reply(Host, DnsResourceRecordType.A, [.. address, Sign(address, Child, now)])
            });
            client.AddTrustAnchor(Parent, ValidDs(Parent));

            DnsDatagram response = await client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN));
            Assert.IsTrue(ds.All(r => r.DnssecStatus == DnssecStatus.Secure), "The parent DS RRset must have been authenticated.");
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            DnsResourceRecord actual = response.Answer.Single(r => r.Type == DnsResourceRecordType.A);
            Assert.AreEqual(Host, actual.Name);
            Assert.AreEqual(IPAddress.Parse("192.0.2.1"), ((DnsARecordData)actual.RDATA).Address);
            Assert.AreEqual(secure ? DnssecStatus.Secure : DnssecStatus.Insecure, actual.DnssecStatus);
            Assert.AreEqual(secure, client.Queries.Contains(Child + ":DNSKEY"), "Only a supported path should require the child DNSKEY.");
        }
    }
}
