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
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumLibrary.UnitTests.Dns.Dnssec
{
    internal static class AnchorFixture
    {
        internal const string Zone = "anchor.example.com";
        internal const string Host = "www." + Zone;
        internal const string SecondHost = "second." + Zone;
        private const uint Ttl = 3600;

        private static Ed25519PrivateKeyParameters PrivateKey(string id) =>
            new(SHA256.HashData(Encoding.ASCII.GetBytes("anchor-contract:" + id)), 0);

        internal static DnsResourceRecord Key(string id) => new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, Ttl,
            new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519,
                DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, PrivateKey(id).GeneratePublicKey().GetEncoded())));

        internal static DnsDSRecordData Ds(string id) =>
            ((DnsDNSKEYRecordData)Key(id).RDATA).CreateDS(Zone, DnssecDigestType.SHA256);

        internal static DnsResourceRecord Anchor(string id) =>
            new(Zone, DnsResourceRecordType.DS, DnsClass.IN, 0, Ds(id));

        internal static DnsResourceRecord Address(string name, string ip) =>
            new(name, DnsResourceRecordType.A, DnsClass.IN, Ttl, new DnsARecordData(IPAddress.Parse(ip)));

        private static DnsResourceRecord Sign(DnsResourceRecord[] rrset, string id)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            var key = (DnsDNSKEYRecordData)Key(id).RDATA;
            DnsResourceRecord first = rrset[0];
            DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
                DnsRRSIGRecordData.GetLabelCount(first.Name), Ttl, now + 86400, now - 86400,
                key.ComputedKeyTag, Zone, sig);
            if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[]? input, out _))
                throw new InvalidOperationException("Fixture canonicalisation failed.");
            Ed25519Signer signing = new();
            signing.Init(true, PrivateKey(id));
            signing.BlockUpdate(input, 0, input.Length);
            return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, Ttl, Header(signing.GenerateSignature()));
        }

        internal static DnsDatagram Reply(string name, DnsResourceRecordType type, DnsResourceRecord[] answer,
            DnsResourceRecord[]? authority = null, DnsResponseCode code = DnsResponseCode.NoError) =>
            new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, code,
                [new DnsQuestionRecord(name, type, DnsClass.IN)], answer, authority);

        internal static FixtureClient Client(Func<string> currentKey, Func<string> currentIp)
        {
            DnsDatagram KeyReply()
            {
                string id = currentKey();
                DnsResourceRecord[] records = [Key(id)];
                return Reply(Zone, DnsResourceRecordType.DNSKEY, [.. records, Sign(records, id)]);
            }

            DnsDatagram AddressReply(string name)
            {
                DnsResourceRecord[] records = [Address(name, currentIp())];
                return Reply(name, DnsResourceRecordType.A, [.. records, Sign(records, currentKey())]);
            }

            return new(new()
            {
                [(Zone, DnsResourceRecordType.DNSKEY)] = KeyReply,
                [(Host, DnsResourceRecordType.A)] = () => AddressReply(Host),
                [(SecondHost, DnsResourceRecordType.A)] = () => AddressReply(SecondHost)
            });
        }

        internal static DnsResourceRecord SecureAddress(DnsDatagram response, string name, string ip)
        {
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            DnsResourceRecord record = response.Answer.Single(r => r.Type == DnsResourceRecordType.A);
            Assert.AreEqual(name, record.Name);
            Assert.AreEqual(IPAddress.Parse(ip), ((DnsARecordData)record.RDATA).Address);
            Assert.AreEqual(DnssecStatus.Secure, record.DnssecStatus);
            return record;
        }
    }

    [TestClass]
    public class CacheAuthenticationInvestigationTests
    {
        [TestMethod]
        public async Task DisabledToEnabledPositive()
        {
            FixtureClient client = AnchorFixture.Client(() => "a", () => "192.0.2.1");
            client.Cache = new DnsCache();
            client.AddTrustAnchor(AnchorFixture.Zone, AnchorFixture.Ds("a"));
            client.DnssecValidation = false;
            DnsDatagram first = await client.ResolveAsync(AnchorFixture.Host, DnsResourceRecordType.A);
            Assert.AreEqual(DnssecStatus.Disabled, first.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus);
            int before = client.Queries.Count;
            client.DnssecValidation = true;
            DnsDatagram second = await client.ResolveAsync(AnchorFixture.Host, DnsResourceRecordType.A);
            AnchorFixture.SecureAddress(second, AnchorFixture.Host, "192.0.2.1");
            Assert.IsTrue(client.Queries.Count > before, "Disabled cache evidence must not substitute for validation.");
        }

        // Deliberately change an explicitly configured anchor rather than
        // simulate an ordinary rollover that may retain a valid old path.
        [TestMethod]
        [DataRow(false, false)]
        [DataRow(false, true)]
        [DataRow(true, false)]
        [DataRow(true, true)]
        public async Task ReplacedAnchorRequiresApplicableEvidence(bool shared, bool newQuestion)
        {
            string key = "a";
            string ip = "192.0.2.1";
            DnsCache cache = new();
            FixtureClient first = AnchorFixture.Client(() => key, () => ip);
            first.Cache = cache;
            first.AddTrustAnchor(AnchorFixture.Zone, AnchorFixture.Ds("a"));
            AnchorFixture.SecureAddress(await first.ResolveAsync(AnchorFixture.Host, DnsResourceRecordType.A),
                AnchorFixture.Host, ip);

            key = "b";
            ip = "192.0.2.2";
            FixtureClient second = shared ? AnchorFixture.Client(() => key, () => ip) : first;
            second.Cache = cache;
            second.TrustAnchors[AnchorFixture.Zone] = [AnchorFixture.Anchor("b")];
            string name = newQuestion ? AnchorFixture.SecondHost : AnchorFixture.Host;
            int before = second.Queries.Count;
            DnsDatagram response = await second.ResolveAsync(name, DnsResourceRecordType.A);
            AnchorFixture.SecureAddress(response, name, ip);
            Assert.IsTrue(second.Queries.Count > before, "New trust context must obtain applicable evidence.");
        }

        // Isolate AD reconstruction from signature verification by supplying
        // per-record authentication results directly at the cache boundary.
        [TestMethod]
        [DataRow(DnssecStatus.Secure, DnssecStatus.Secure, true)]
        [DataRow(DnssecStatus.Secure, DnssecStatus.Insecure, false)]
        [DataRow(DnssecStatus.Insecure, DnssecStatus.Secure, false)]
        [DataRow(DnssecStatus.Insecure, DnssecStatus.Insecure, false)]
        public async Task CachedCnameAdAggregatesAnswer(DnssecStatus aliasStatus, DnssecStatus targetStatus, bool expectedAd)
        {
            DnsResourceRecord alias = new(AnchorFixture.Host, DnsResourceRecordType.CNAME, DnsClass.IN, 600,
                new DnsCNAMERecordData(AnchorFixture.SecondHost));
            DnsResourceRecord target = AnchorFixture.Address(AnchorFixture.SecondHost, "192.0.2.1");
            AnchorFixture.Reply(AnchorFixture.Host, DnsResourceRecordType.A, [alias]).SetDnssecStatusForAllRecords(aliasStatus);
            AnchorFixture.Reply(AnchorFixture.SecondHost, DnsResourceRecordType.A, [target]).SetDnssecStatusForAllRecords(targetStatus);

            DnsCache cache = new();
            cache.CacheResponse(AnchorFixture.Reply(AnchorFixture.Host, DnsResourceRecordType.A, [alias, target]));
            DnsDatagram request = new(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false,
                DnsResponseCode.NoError, [new DnsQuestionRecord(AnchorFixture.Host, DnsResourceRecordType.A, DnsClass.IN)],
                udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram? response = await cache.QueryAsync(request);
            Assert.IsNotNull(response);
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            Assert.AreEqual(2, response.Answer.Count);
            Assert.AreEqual(aliasStatus, response.Answer.Single(r => r.Type == DnsResourceRecordType.CNAME).DnssecStatus);
            Assert.AreEqual(targetStatus, response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus);
            Assert.AreEqual(expectedAd, response.AuthenticData);
        }

        // Test a class mismatch without introducing foreign-class data into
        // the same RRset. Either a miss or an explicit refusal is acceptable.
        [TestMethod]
        [DataRow(DnsClass.IN, DnsClass.IN)]
        [DataRow(DnsClass.IN, DnsClass.CH)]
        [DataRow(DnsClass.CH, DnsClass.IN)]
        [DataRow(DnsClass.CH, DnsClass.CH)]
        public async Task CacheLookupClassAssociation(DnsClass storedClass, DnsClass requestedClass)
        {
            DnsResourceRecord record = new(AnchorFixture.Host, DnsResourceRecordType.A, storedClass, 600,
                new DnsARecordData(IPAddress.Parse("192.0.2.1")));
            DnsDatagram reply = new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                DnsResponseCode.NoError, [new DnsQuestionRecord(AnchorFixture.Host, DnsResourceRecordType.A, storedClass)], [record]);
            reply.SetDnssecStatusForAllRecords(DnssecStatus.Insecure);
            DnsCache cache = new();
            cache.CacheResponse(reply);
            DnsDatagram request = new(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false,
                DnsResponseCode.NoError, [new DnsQuestionRecord(AnchorFixture.Host, DnsResourceRecordType.A, requestedClass)],
                udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram? response = await cache.QueryAsync(request);
            if (storedClass == requestedClass)
            {
                Assert.IsNotNull(response);
                Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
                Assert.AreEqual(storedClass, response.Answer.Single(r => r.Type == DnsResourceRecordType.A).Class);
            }
            else
            {
                Assert.IsTrue(response is null || !response.Answer.Any(r => r.Type == DnsResourceRecordType.A),
                    "A cache entry from another DNS class must not satisfy this question.");
            }
        }

        // A cold-cache control distinguishes trust-context reuse from normal
        // TTL-based retention after an authoritative record change.
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task ChangedAnchorRejectsInapplicableOldEvidence(bool warm)
        {
            DnsCache cache = new();
            if (warm)
            {
                FixtureClient first = AnchorFixture.Client(() => "a", () => "192.0.2.1");
                first.Cache = cache;
                first.AddTrustAnchor(AnchorFixture.Zone, AnchorFixture.Ds("a"));
                AnchorFixture.SecureAddress(await first.ResolveAsync(AnchorFixture.Host, DnsResourceRecordType.A),
                    AnchorFixture.Host, "192.0.2.1");
            }

            FixtureClient second = AnchorFixture.Client(() => "a", () => "192.0.2.1");
            second.Cache = cache;
            second.AddTrustAnchor(AnchorFixture.Zone, AnchorFixture.Ds("b"));
            try
            {
                DnsDatagram response = await second.ResolveAsync(AnchorFixture.Host, DnsResourceRecordType.A);
                Assert.IsFalse(response.Answer.Any(r => r.Type == DnsResourceRecordType.A && r.DnssecStatus == DnssecStatus.Secure),
                    "Old evidence is not applicable under the replacement anchor.");
                Assert.IsFalse(response.AuthenticData);
            }
            catch (DnsClientResponseDnssecValidationException)
            {
                Assert.IsTrue(second.Queries.Count > 0);
            }
        }

        // Cache contract test, not a cryptographic qualification. Status is
        // supplied explicitly to isolate AD reconstruction from validation.
        [TestMethod]
        [DataRow(DnssecStatus.Insecure, false)]
        public async Task NegativeCacheAdRequiresAuthenticatedEvidence(DnssecStatus status, bool expectedAd)
        {
            DnsResourceRecord soa = new(AnchorFixture.Zone, DnsResourceRecordType.SOA, DnsClass.IN, 600,
                new DnsSOARecordData("ns." + AnchorFixture.Zone, "hostmaster." + AnchorFixture.Zone, 1, 3600, 600, 86400, 600));
            DnsDatagram reply = AnchorFixture.Reply(AnchorFixture.Host, DnsResourceRecordType.A, [], [soa]);
            reply.SetDnssecStatusForAllRecords(status);
            DnsCache cache = new();
            cache.CacheResponse(reply);
            DnsDatagram request = new(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false,
                DnsResponseCode.NoError, [new DnsQuestionRecord(AnchorFixture.Host, DnsResourceRecordType.A, DnsClass.IN)],
                udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram? response = await cache.QueryAsync(request);
            Assert.IsNotNull(response);
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            Assert.AreEqual(0, response.Answer.Count);
            Assert.AreEqual(status, response.Authority.Single(r => r.Type == DnsResourceRecordType.SOA).DnssecStatus);
            Assert.AreEqual(expectedAd, response.AuthenticData);
        }
    }
}
