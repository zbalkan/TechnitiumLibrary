using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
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

        private static DnsResourceRecord Sign(DnsResourceRecord[] rrset, uint receivedTtl, uint originalTtl, uint expiration, uint now, bool corrupt = false, uint? inception = null)
        {
            DnsResourceRecord first = rrset[0];
            DnsDNSKEYRecordData key = (DnsDNSKEYRecordData)Key().RDATA;
            DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
                DnsRRSIGRecordData.GetLabelCount(first.Name), originalTtl, expiration, inception ?? (now - 86400),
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


        // Set the clock state of a real authenticated cache record without a sleep.
        // This is fixture preparation only; all tested operations use public APIs.
        private static void AgeCacheRecord(DnsResourceRecord record, DateTime expiry)
        {
            foreach (string name in new[] { "_ttlExpires", "_serveStaleTtlExpires" })
            {
                FieldInfo field = typeof(DnsResourceRecord).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)
                    ?? throw new MissingFieldException(name);
                field.SetValue(record, expiry);
            }
        }

        private static DnsResourceRecord Persist(DnsResourceRecord record)
        {
            using MemoryStream stream = new();
            using BinaryWriter writer = new(stream, Encoding.UTF8, leaveOpen: true);
            record.WriteCacheRecordTo(writer, () => { });
            writer.Flush();
            stream.Position = 0;
            using BinaryReader reader = new(stream, Encoding.UTF8, leaveOpen: true);
            DnsResourceRecord restored = DnsResourceRecord.ReadCacheRecordFrom(reader, _ => { });
            Assert.AreEqual(stream.Length, stream.Position, "Cache record must round-trip completely.");
            return restored;
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task ReinsertAuthenticatedRecordDoesNotRestartLifetime(bool persisted)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] addresses = Addresses(600);
            DnsResourceRecord signature = Sign(addresses, 60, 600, now + 3600, now);
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [.. addresses, signature]), new DnsCache());
            DnsResourceRecord[] records = AuthenticatedAnswer(await Resolve(client));
            AssertBound(records, 60);
            DateTime expiry = DateTime.UtcNow.AddSeconds(5);
            foreach (DnsResourceRecord record in records)
                AgeCacheRecord(record, expiry);
            DnsResourceRecord[] input = persisted ? records.Select(Persist).ToArray() : records;
            AssertBound(input, 6);
            Assert.IsTrue(input.All(r => r.TTL > 0), "Ageing fixture must remain live.");
            DnsCache cache = new();
            cache.CacheResponse(Reply(Host, DnsResourceRecordType.A, input));
            AssertBound(input, 6);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task PersistencePreservesAuthenticationAndExpiry(bool expired)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] addresses = Addresses(600);
            DnsResourceRecord signature = Sign(addresses, 60, 600, now + 3600, now);
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [.. addresses, signature]), new DnsCache());
            DnsResourceRecord[] records = AuthenticatedAnswer(await Resolve(client));
            AssertBound(records, 60);
            DateTime expiry = DateTime.UtcNow.AddSeconds(expired ? -5 : 20);
            foreach (DnsResourceRecord record in records)
            {
                AgeCacheRecord(record, expiry);
                DnsResourceRecord restored = Persist(record);
                Assert.AreEqual(record.Name, restored.Name);
                Assert.AreEqual(record.Type, restored.Type);
                Assert.AreEqual(record.Class, restored.Class);
                Assert.AreEqual(record.RDATA, restored.RDATA);
                Assert.AreEqual(DnssecStatus.Secure, restored.DnssecStatus);
                Assert.AreEqual(record.OriginalTtlValue, restored.OriginalTtlValue);
                Assert.AreEqual(expired, restored.IsStale);
                Assert.AreEqual(expired, restored.IsExpired(false));
                Assert.IsTrue(restored.TTL <= (expired ? 0u : 21u));
            }
        }

        private sealed class ObservedCache : DnsCache
        {
            internal DnsResourceRecord? NegativeEntry { get; private set; }

            protected override void CacheRecords(IReadOnlyList<DnsResourceRecord> resourceRecords, NetworkAddress? eDnsClientSubnet, DnsDatagramMetadata? responseMetadata)
            {
                foreach (DnsResourceRecord record in resourceRecords)
                    if (record.RDATA is DnsSpecialCacheRecordData special && special.Type == DnsSpecialCacheRecordType.NegativeCache)
                        NegativeEntry = record;
                base.CacheRecords(resourceRecords, eDnsClientSubnet, responseMetadata);
            }
        }

        [TestMethod]
        [DataRow(2, 60)]
        [DataRow(60, 2)]
        [DataRow(60, 60)]
        [DataRow(0, 60)]
        [DataRow(60, 0)]
        public async Task NegativeCacheEntryCannotOutliveDenial(int soaTtl, int proofTtl)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord soa = new(Zone, DnsResourceRecordType.SOA, DnsClass.IN, 600,
                new DnsSOARecordData("ns." + Zone, "hostmaster." + Zone, 1, 3600, 600, 86400, 600));
            DnsResourceRecord proof = new(Host, DnsResourceRecordType.NSEC, DnsClass.IN, 600,
                new DnsNSECRecordData("zzz." + Zone, [DnsResourceRecordType.TXT, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
            ObservedCache cache = new();
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [],
                [soa, Sign([soa], (uint)soaTtl, 600, now + 3600, now), proof, Sign([proof], (uint)proofTtl, 600, now + 3600, now)]), cache);
            DnsDatagram response = await Resolve(client);
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            Assert.AreEqual(0, response.Answer.Count);
            Assert.AreEqual(DnssecStatus.Secure, soa.DnssecStatus);
            Assert.AreEqual(DnssecStatus.Secure, proof.DnssecStatus);
            uint bound = (uint)Math.Min(soaTtl, proofTtl);
            Assert.IsNotNull(cache.NegativeEntry, "Expected the actual negative cache entry.");
            Assert.IsTrue(cache.NegativeEntry.OriginalTtlValue <= bound,
                $"Negative-cache entry TTL {cache.NegativeEntry.OriginalTtlValue} exceeds authenticated denial lifetime {bound}.");
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task MultipleValidSignaturesUseConservativeBound(bool reverse)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] addresses = Addresses(600);
            DnsResourceRecord longSignature = Sign(addresses, 300, 600, now + 3600, now);
            DnsResourceRecord shortSignature = Sign(addresses, 60, 120, now + 3600, now);
            DnsResourceRecord[] signatures = reverse ? [shortSignature, longSignature] : [longSignature, shortSignature];
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [.. addresses, .. signatures]));
            DnsDatagram response = await Resolve(client);
            DnsResourceRecord[] authenticated = AuthenticatedAnswer(response);
            Assert.AreEqual(2, authenticated.Count(r => r.Type == DnsResourceRecordType.RRSIG));
            // The chosen conservative policy uses the shortest successful bound.
            AssertBound(authenticated, 60);
            Assert.IsTrue(authenticated.All(r => r.TTL > 0), "A live authenticated answer must not be needlessly discarded.");
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task InvalidShortSignatureDoesNotReduceValidLifetime(bool reverse)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] addresses = Addresses(600);
            DnsResourceRecord valid = Sign(addresses, 300, 600, now + 3600, now);
            DnsResourceRecord invalid = Sign(addresses, 1, 600, now + 3600, now, corrupt: true);
            DnsResourceRecord[] signatures = reverse ? [invalid, valid] : [valid, invalid];
            FixtureClient client = Client(now, () => Reply(Host, DnsResourceRecordType.A, [.. addresses, .. signatures]));
            DnsResourceRecord[] authenticated = AuthenticatedAnswer(await Resolve(client));
            AssertBound(authenticated, 300);
            Assert.IsTrue(authenticated.All(r => r.TTL > 1), "An invalid signature must not determine authenticated TTL.");
        }

        [TestMethod]
        [DataRow(-60, 60, true)]
        [DataRow(-120, -60, false)]
        [DataRow(60, 120, false)]
        [DataRow(60, -60, false)]
        public void SignatureTimeWindow(int inceptionOffset, int expirationOffset, bool expectedValid)
        {
            uint now = unchecked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord[] records = Addresses(600);
            uint inception = unchecked(now + (uint)inceptionOffset);
            uint expiration = unchecked(now + (uint)expirationOffset);
            var signature = (DnsRRSIGRecordData)Sign(records, 600, 600, expiration, now, inception: inception).RDATA;
            bool valid = signature.IsSignatureValid(records, [Key()], out EDnsExtendedDnsErrorCode error);
            Assert.AreEqual(expectedValid, valid, error.ToString());
            if (!expectedValid)
            {
                EDnsExtendedDnsErrorCode expected = inceptionOffset > expirationOffset
                    ? EDnsExtendedDnsErrorCode.SignatureExpiredBeforeValid
                    : expirationOffset < 0 ? EDnsExtendedDnsErrorCode.SignatureExpired : EDnsExtendedDnsErrorCode.SignatureNotYetValid;
                Assert.AreEqual(expected, error);
            }
        }

        [TestMethod]
        [DataRow(0u, 2147483647u, true)]
        [DataRow(2147483647u, 0u, false)]
        [DataRow(4294967295u, 0u, true)]
        [DataRow(0u, 4294967295u, false)]
        [DataRow(123u, 123u, false)]
        public void DefinedSerialComparison(uint current, uint next, bool newer)
        {
            // RFC 1982 defines ordering for these differences; exactly half the
            // serial space is deliberately excluded because its ordering is undefined.
            Assert.AreEqual(newer, DnsSOARecordData.IsZoneUpdateAvailable(current, next));
        }

        // A controlled clock exercises the actual signature verifier without changing
        // the operating-system clock. The internal seam is introduced with the fix.
        [TestMethod]
        [DataRow(4294967294L, 0, 4294967290u, 5u, true, EDnsExtendedDnsErrorCode.Other)]
        [DataRow(4294967295L, 0, 4294967295u, 5u, true, EDnsExtendedDnsErrorCode.Other)]
        [DataRow(4294967296L, 0, 4294967295u, 5u, true, EDnsExtendedDnsErrorCode.Other)]
        [DataRow(4294967297L, 0, 4294967295u, 0u, false, EDnsExtendedDnsErrorCode.SignatureExpired)]
        [DataRow(4294967296L, 0, 1u, 5u, false, EDnsExtendedDnsErrorCode.SignatureNotYetValid)]
        [DataRow(4294967295L, 0, 4294967290u, 4294967295u, true, EDnsExtendedDnsErrorCode.Other)]
        [DataRow(4294967296L, 0, 4294967290u, 4294967295u, false, EDnsExtendedDnsErrorCode.SignatureExpired)]
        [DataRow(4294967294L, 750, 4294967295u, 5u, false, EDnsExtendedDnsErrorCode.SignatureNotYetValid)]
        [DataRow(4294967295L, 750, 4294967290u, 4294967295u, true, EDnsExtendedDnsErrorCode.Other)]
        [DataRow(8589934592L, 0, 4294967295u, 0u, true, EDnsExtendedDnsErrorCode.Other)]
        public void SignatureTimestampRollover(long seconds, int milliseconds, uint inception, uint expiration,
            bool expectedValid, EDnsExtendedDnsErrorCode expectedError)
        {
            DateTimeOffset instant = DateTimeOffset.FromUnixTimeSeconds(seconds).AddMilliseconds(milliseconds);
            uint now = unchecked((uint)seconds);
            DnsResourceRecord[] records = Addresses(600);
            var signature = (DnsRRSIGRecordData)Sign(records, 600, 600, expiration, now, inception: inception).RDATA;

            MethodInfo method = typeof(DnsRRSIGRecordData).GetMethod("IsSignatureValidAt", BindingFlags.Instance | BindingFlags.NonPublic)
                ?? throw new MissingMethodException("Controlled-clock signature verifier requires the timestamp correction.");
            object?[] arguments = [records, new DnsResourceRecord[] { Key() }, instant, EDnsExtendedDnsErrorCode.Other, null];
            bool valid = (bool)method.Invoke(signature, arguments)!;
            Assert.AreEqual(expectedValid, valid, "Signature validity at " + instant.ToString("O"));
            Assert.AreEqual(expectedError, (EDnsExtendedDnsErrorCode)arguments[3]!);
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
