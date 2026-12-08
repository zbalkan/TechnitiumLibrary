using System;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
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
    public class SignerAuthorityInvestigationTests
    {
        private const string Parent = "authority.example.com";
        private const string Child = "child." + Parent;
        private const string First = "first." + Child;
        private const string Second = "second." + Child;
        private const string ParentHost = "ordinary." + Parent;
        private const uint Ttl = 3600;

        private static Ed25519PrivateKeyParameters PrivateKey(string name) =>
            new(SHA256.HashData(Encoding.ASCII.GetBytes("authority-investigation:" + name)), 0);

        private static DnsResourceRecord Key(string name) => new(name, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl,
            new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519,
                DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, PrivateKey(name).GeneratePublicKey().GetEncoded())));

        private static DnsDSRecordData Ds(string name) =>
            ((DnsDNSKEYRecordData)Key(name).RDATA).CreateDS(name, DnssecDigestType.SHA256);

        private static DnsResourceRecord Sign(DnsResourceRecord[] rrset, string signer)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            var key = (DnsDNSKEYRecordData)Key(signer).RDATA;
            DnsResourceRecord first = rrset[0];
            DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
                DnsRRSIGRecordData.GetLabelCount(first.Name), Ttl, now + 86400, now - 86400,
                key.ComputedKeyTag, signer, sig);
            if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[]? input, out _))
                throw new InvalidOperationException("Fixture canonicalisation failed.");
            Ed25519Signer signing = new();
            signing.Init(true, PrivateKey(signer));
            signing.BlockUpdate(input, 0, input.Length);
            return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, Ttl, Header(signing.GenerateSignature()));
        }

        private static DnsDatagram Reply(string name, DnsResourceRecordType type, DnsResourceRecord[] rrset, string signer) =>
            new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NoError,
                [new DnsQuestionRecord(name, type, DnsClass.IN)], [.. rrset, Sign(rrset, signer)]);

        private static DnsDatagram Address(string name, string signer) =>
            Reply(name, DnsResourceRecordType.A,
                [new(name, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(IPAddress.Parse("192.0.2.1")))], signer);

        // A locally defined parent/child hierarchy with independently generated
        // keys. The first lookup establishes authenticated delegation evidence.
        // Compare valid signer selection before and after the cache is warmed.
        [TestMethod]
        [DataRow("parent-ordinary", false, true)]
        [DataRow("child-authority", false, true)]
        [DataRow("child-authority", true, true)]
        [DataRow("parent-after-delegation", true, false)]
        public async Task KnownDelegationAuthority(string scenario, bool warm, bool expectedSecure)
        {
            string question = scenario == "parent-ordinary" ? ParentHost : Second;
            FixtureClient client = new(new()
            {
                [(Parent, DnsResourceRecordType.DNSKEY)] = () => Reply(Parent, DnsResourceRecordType.DNSKEY, [Key(Parent)], Parent),
                [(Child, DnsResourceRecordType.DNSKEY)] = () => Reply(Child, DnsResourceRecordType.DNSKEY, [Key(Child)], Child),
                [(Child, DnsResourceRecordType.DS)] = () => Reply(Child, DnsResourceRecordType.DS,
                    [new(Child, DnsResourceRecordType.DS, DnsClass.IN, Ttl, Ds(Child))], Parent),
                [(First, DnsResourceRecordType.A)] = () => Address(First, Child),
                [(Second, DnsResourceRecordType.A)] = () => Address(Second, scenario == "parent-after-delegation" ? Parent : Child),
                [(ParentHost, DnsResourceRecordType.A)] = () => Address(ParentHost, Parent)
            });
            client.Cache = new DnsCache();
            client.AddTrustAnchor(Parent, Ds(Parent));

            if (warm)
            {
                DnsDatagram first = await client.ResolveAsync(First, DnsResourceRecordType.A);
                Assert.AreEqual(DnssecStatus.Secure, first.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus);
                Assert.IsTrue(client.Queries.Contains(Child + ":DS"), "The warm-up must acquire authenticated child DS evidence.");
                DnsDatagram dsRequest = new(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false,
                    DnsResponseCode.NoError, [new DnsQuestionRecord(Child, DnsResourceRecordType.DS, DnsClass.IN)]);
                DnsDatagram? cachedDs = await client.Cache.QueryAsync(dsRequest);
                Assert.IsNotNull(cachedDs);
                Assert.IsTrue(cachedDs.Answer.Any(r => r.Type == DnsResourceRecordType.DS && r.DnssecStatus == DnssecStatus.Secure));
            }

            try
            {
                DnsDatagram response = await client.ResolveAsync(question, DnsResourceRecordType.A);
                Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
                bool secure = response.Answer.Any(r => r.Type == DnsResourceRecordType.A && r.DnssecStatus == DnssecStatus.Secure);
                Assert.AreEqual(expectedSecure, secure, "Signer authority must be consistent with established delegation evidence.");
            }
            catch (DnsClientResponseDnssecValidationException ex)
            {
                Assert.IsFalse(expectedSecure, ex.Message);
            }
        }

        // Keep unknown-cut observations separate from the already reproduced
        // known-cut conformance test. The server-side hierarchy is defined,
        // but the resolver has not yet acquired the child DS on the cold path.
        [TestMethod]
        [DataRow(false, false)]
        [DataRow(false, true)]
        [DataRow(true, false)]
        [DataRow(true, true)]
        public async Task ObserveColdAuthority(bool childSigner, bool childAnchor)
        {
            string signer = childSigner ? Child : Parent;
            FixtureClient client = new(new()
            {
                [(Parent, DnsResourceRecordType.DNSKEY)] = () => Reply(Parent, DnsResourceRecordType.DNSKEY, [Key(Parent)], Parent),
                [(Child, DnsResourceRecordType.DNSKEY)] = () => Reply(Child, DnsResourceRecordType.DNSKEY, [Key(Child)], Child),
                [(Child, DnsResourceRecordType.DS)] = () => Reply(Child, DnsResourceRecordType.DS,
                    [new(Child, DnsResourceRecordType.DS, DnsClass.IN, Ttl, Ds(Child))], Parent),
                [(Second, DnsResourceRecordType.A)] = () => Address(Second, signer)
            });
            client.Cache = new DnsCache();
            client.AddTrustAnchor(Parent, Ds(Parent));
            if (childAnchor)
                client.AddTrustAnchor(Child, Ds(Child));

            DnsDatagram response = await client.ResolveAsync(Second, DnsResourceRecordType.A);
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            DnsResourceRecord address = response.Answer.Single(r => r.Type == DnsResourceRecordType.A);
            Assert.AreEqual(Second, address.Name);
            Assert.AreEqual(IPAddress.Parse("192.0.2.1"), ((DnsARecordData)address.RDATA).Address);
            // Positive controls must remain secure. For the other cases,
            // record the actual outcome without selecting an anchor policy.
            if (childSigner)
                Assert.AreEqual(DnssecStatus.Secure, address.DnssecStatus);
            Console.WriteLine($"Cold authority signer={signer}, childAnchor={childAnchor}, status={address.DnssecStatus}, queries={string.Join(",", client.Queries)}");
        }

        // A delegation's DS belongs to the parent; the child apex A and
        // DNSKEY RRsets belong to the child. These are separate RRset roles.
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task ParentSideDsAndChildApexRemainValid(bool warm)
        {
            FixtureClient client = new(new()
            {
                [(Parent, DnsResourceRecordType.DNSKEY)] = () => Reply(Parent, DnsResourceRecordType.DNSKEY, [Key(Parent)], Parent),
                [(Child, DnsResourceRecordType.DNSKEY)] = () => Reply(Child, DnsResourceRecordType.DNSKEY, [Key(Child)], Child),
                [(Child, DnsResourceRecordType.DS)] = () => Reply(Child, DnsResourceRecordType.DS,
                    [new(Child, DnsResourceRecordType.DS, DnsClass.IN, Ttl, Ds(Child))], Parent),
                [(Child, DnsResourceRecordType.A)] = () => Address(Child, Child)
            });
            client.Cache = new DnsCache();
            client.AddTrustAnchor(Parent, Ds(Parent));
            if (warm)
            {
                DnsDatagram initial = await client.ResolveAsync(Child, DnsResourceRecordType.A);
                Assert.AreEqual(DnssecStatus.Secure, initial.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus);
            }

            DnsDatagram ds = await client.ResolveAsync(Child, DnsResourceRecordType.DS);
            Assert.AreEqual(DnsResponseCode.NoError, ds.RCODE);
            Assert.AreEqual(DnssecStatus.Secure, ds.Answer.Single(r => r.Type == DnsResourceRecordType.DS).DnssecStatus);
            Assert.IsTrue(ds.Answer.Any(r => r.RDATA is DnsRRSIGRecordData sig && sig.TypeCovered == DnsResourceRecordType.DS
                && sig.SignersName.Equals(Parent, StringComparison.OrdinalIgnoreCase) && r.DnssecStatus == DnssecStatus.Secure));

            DnsDatagram apex = await client.ResolveAsync(Child, DnsResourceRecordType.A);
            Assert.AreEqual(DnsResponseCode.NoError, apex.RCODE);
            Assert.AreEqual(DnssecStatus.Secure, apex.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus);
            Assert.IsTrue(apex.Answer.Any(r => r.RDATA is DnsRRSIGRecordData sig && sig.TypeCovered == DnsResourceRecordType.A
                && sig.SignersName.Equals(Child, StringComparison.OrdinalIgnoreCase) && r.DnssecStatus == DnssecStatus.Secure));
        }

        // Parent-side denial at an unsigned delegation and child-side NODATA
        // at a signed apex have different authority, despite matching owners.
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task DenialAuthorityAtDelegation(bool childSide)
        {
            string signer = childSide ? Child : Parent;
            DnsResourceRecordType queryType = childSide ? DnsResourceRecordType.AAAA : DnsResourceRecordType.DS;
            DnsDatagram Denial()
            {
                DnsResourceRecord soa = new(signer, DnsResourceRecordType.SOA, DnsClass.IN, Ttl,
                    new DnsSOARecordData("ns." + signer, "hostmaster." + signer, 1, 3600, 600, 86400, Ttl));
                DnsResourceRecord nsec = new(Child, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl,
                    new DnsNSECRecordData(childSide ? "zzz." + Child : "zzz." + Parent,
                        childSide
                            ? [DnsResourceRecordType.SOA, DnsResourceRecordType.NS, DnsResourceRecordType.DNSKEY, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]
                            : [DnsResourceRecordType.NS, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
                return new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                    DnsResponseCode.NoError, [new DnsQuestionRecord(Child, queryType, DnsClass.IN)], [],
                    [soa, Sign([soa], signer), nsec, Sign([nsec], signer)]);
            }

            FixtureClient client = new(new()
            {
                [(Parent, DnsResourceRecordType.DNSKEY)] = () => Reply(Parent, DnsResourceRecordType.DNSKEY, [Key(Parent)], Parent),
                [(Child, DnsResourceRecordType.DNSKEY)] = () => Reply(Child, DnsResourceRecordType.DNSKEY, [Key(Child)], Child),
                [(Child, queryType)] = Denial
            });
            client.Cache = new DnsCache();
            client.AddTrustAnchor(signer, Ds(signer));
            DnsDatagram response = await client.ResolveAsync(Child, queryType);
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            Assert.AreEqual(0, response.Answer.Count);
            Assert.AreEqual(DnssecStatus.Secure, response.Authority.Single(r => r.Type == DnsResourceRecordType.NSEC).DnssecStatus);
            Assert.IsTrue(response.Authority.Any(r => r.RDATA is DnsRRSIGRecordData sig && sig.TypeCovered == DnsResourceRecordType.NSEC
                && sig.SignersName == signer && r.DnssecStatus == DnssecStatus.Secure));
        }
    }
}
