using System;
using System.Collections.Generic;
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
    public class DnssecAuthenticatedTtlTests
    {
        private const string Zone = "ttl.example.com";
        private const string Host = "www.ttl.example.com";
        private const uint KeyTtl = 3600;

        private static Ed25519PrivateKeyParameters PrivateKey() =>
            new(SHA256.HashData(Encoding.ASCII.GetBytes("authenticated-ttl:" + Zone)), 0);

        private static DnsResourceRecord Key() =>
            new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, KeyTtl,
                new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519,
                    DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, PrivateKey().GeneratePublicKey().GetEncoded())));

        private static DnsResourceRecord Sign(DnsResourceRecord[] rrset, uint receivedTtl, uint originalTtl, uint expiration, uint now, bool corrupt = false)
        {
            DnsResourceRecord first = rrset[0];
            DnsDNSKEYRecordData key = (DnsDNSKEYRecordData)Key().RDATA;
            DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
                DnsRRSIGRecordData.GetLabelCount(first.Name), originalTtl, expiration, now - 86400,
                key.ComputedKeyTag, Zone, sig);
            if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[]? input, out _))
                throw new InvalidOperationException("Fixture canonicalisation failed.");
            Ed25519Signer signing = new();
            signing.Init(true, PrivateKey());
            signing.BlockUpdate(input, 0, input.Length);
            byte[] signature = signing.GenerateSignature();
            if (corrupt)
                signature[0] ^= 1;
            return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, receivedTtl, Header(signature));
        }

        private static DnsDatagram Reply(string name, DnsResourceRecordType type, DnsResourceRecord[] answer, DnsResourceRecord[]? authority = null) =>
            new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)], answer, authority);

        private static FixtureClient Client(uint now, Func<DnsDatagram> answer, DnsCache? cache = null)
        {
            DnsResourceRecord[] keys = [Key()];
            FixtureClient client = new(new()
            {
                [(Zone, DnsResourceRecordType.DNSKEY)] = () => Reply(Zone, DnsResourceRecordType.DNSKEY,
                    [.. keys, Sign(keys, KeyTtl, KeyTtl, now + 86400, now)]),
                [(Host, DnsResourceRecordType.A)] = answer
            });
            client.AddTrustAnchor(Zone, ((DnsDNSKEYRecordData)keys[0].RDATA).CreateDS(Zone, DnssecDigestType.SHA256));
            client.Cache = cache;
            return client;
        }

        private static DnsResourceRecord[] Addresses(uint ttl) =>
        [
            new(Host, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
            new(Host, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(IPAddress.Parse("192.0.2.2")))
        ];

        private static async Task<DnsDatagram> Resolve(FixtureClient client) =>
            await client.ResolveAsync(new DnsQuestionRecord(Host, DnsResourceRecordType.A, DnsClass.IN));

        private static void AssertBound(IEnumerable<DnsResourceRecord> records, uint bound)
        {
            foreach (DnsResourceRecord record in records)
            {
                Assert.AreEqual(DnssecStatus.Secure, record.DnssecStatus, "Fixture must authenticate before measuring TTL.");
                Assert.IsTrue(record.TTL <= bound, $"{record.Name}/{record.Type}: TTL {record.TTL} exceeds {bound}.");
            }
        }

        private static DnsResourceRecord[] AuthenticatedAnswer(DnsDatagram response)
        {
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            var addresses = response.Answer.Where(r => r.Type == DnsResourceRecordType.A).ToArray();
            CollectionAssert.AreEqual(new[] { "192.0.2.1", "192.0.2.2" },
                addresses.Select(r => ((DnsARecordData)r.RDATA).Address.ToString()).Order().ToArray());
            var signatures = response.Answer.Where(r => r.RDATA is DnsRRSIGRecordData sig &&
                sig.TypeCovered == DnsResourceRecordType.A && r.DnssecStatus == DnssecStatus.Secure).ToArray();
            Assert.IsTrue(signatures.Length > 0, "Expected a successfully verified covering signature.");
            return [.. addresses, .. signatures];
        }

        // Independently vary each RFC 4035 section 5.3.3 term, including zero.
        // Assert a ceiling, not equality: conservative lower values are permitted.
        [TestMethod]
        [DataRow(60, 600, 600, 3600, false, 60)]
        [DataRow(600, 60, 600, 3600, false, 60)]
        [DataRow(600, 600, 60, 3600, false, 60)]
        [DataRow(600, 600, 600, 60, false, 60)]
        [DataRow(0, 600, 600, 3600, false, 0)]
        [DataRow(600, 600, 600, 3600, false, 600)]
        [DataRow(60, 600, 600, 3600, true, 60)]
        [DataRow(600, 60, 600, 3600, true, 60)]
        [DataRow(600, 600, 60, 3600, true, 60)]
        [DataRow(600, 600, 600, 60, true, 60)]
        [DataRow(2, 600, 600, 3600, true, 2)]
        [DataRow(0, 600, 600, 3600, true, 0)]
        [DataRow(7200, 7200, 7200, 86400, true, 3600)]
        public async Task AuthenticatedLifetime(int rrTtl, int sigTtl, int originalTtl, int validity, bool cached, int bound)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] addresses = Addresses((uint)rrTtl);
            DnsResourceRecord signature = Sign(addresses, (uint)sigTtl, (uint)originalTtl, now + (uint)validity, now);
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [.. addresses, signature]),
                cached ? new DnsCache() : null);
            DnsDatagram response = await Resolve(client);
            AssertBound(AuthenticatedAnswer(response), (uint)bound);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task AuthenticatedDenialLifetime(bool cached)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord soa = new(Zone, DnsResourceRecordType.SOA, DnsClass.IN, 600,
                new DnsSOARecordData("ns." + Zone, "hostmaster." + Zone, 1, 3600, 600, 86400, 600));
            DnsResourceRecord proof = new(Host, DnsResourceRecordType.NSEC, DnsClass.IN, 600,
                new DnsNSECRecordData("zzz." + Zone, [DnsResourceRecordType.TXT, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [],
                [soa, Sign([soa], 60, 600, now + 3600, now), proof, Sign([proof], 60, 600, now + 3600, now)]),
                cached ? new DnsCache() : null);
            DnsDatagram response = await Resolve(client);
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            Assert.AreEqual(0, response.Answer.Count);
            Assert.IsTrue(response.Authority.Any(r => r.Type == DnsResourceRecordType.SOA));
            Assert.IsTrue(response.Authority.Any(r => r.Type == DnsResourceRecordType.NSEC));
            AssertBound(response.Authority.Where(r => r.Type is DnsResourceRecordType.SOA or DnsResourceRecordType.NSEC or DnsResourceRecordType.RRSIG), 60);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task AlternateSignatureLifetime(bool reverse)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] addresses = Addresses(600);
            DnsResourceRecord valid = Sign(addresses, 600, 60, now + 3600, now);
            DnsResourceRecord invalid = Sign(addresses, 600, 600, now + 3600, now, corrupt: true);
            DnsResourceRecord[] signatures = reverse ? [invalid, valid] : [valid, invalid];
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [.. addresses, .. signatures]));
            DnsDatagram response = await Resolve(client);
            AssertBound(AuthenticatedAnswer(response), 60);
        }

        [TestMethod]
        public async Task WarmCacheAndClonePreserveLifetime()
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] addresses = Addresses(600);
            DnsResourceRecord signature = Sign(addresses, 60, 600, now + 3600, now);
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [.. addresses, signature]), new DnsCache());
            DnsDatagram first = await Resolve(client);
            int queryCount = client.Queries.Count;
            DnsDatagram second = await Resolve(client);
            Assert.AreEqual(queryCount, client.Queries.Count, "Expected cache hit.");
            AssertBound(AuthenticatedAnswer(first), 60);
            DnsResourceRecord[] records = AuthenticatedAnswer(second);
            AssertBound(records, 60);
            foreach (DnsResourceRecord record in records)
            {
                DnsResourceRecord clone = record.CloneAs(record.Type);
                Assert.AreEqual(DnssecStatus.Secure, clone.DnssecStatus);
                Assert.IsTrue(clone.TTL <= 60);
            }
        }

        [TestMethod]
        public void NonAuthenticatedCacheMinimumRemainsUnchanged()
        {
            DnsResourceRecord record = Addresses(2)[0];
            record.SetExpiry(10, 3600, 0, 30);
            Assert.AreEqual(10u, record.OriginalTtlValue);
            Assert.AreNotEqual(DnssecStatus.Secure, record.DnssecStatus);
        }
    }
}
