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
    public class TrustAnchorContractTests
    {
        // Do not prescribe whether malformed configuration is rejected in its
        // entirety or whether an independently valid DS remains usable.
        // Require controlled rejection, not an incidental cast/sort exception.
        [TestMethod]
        [DataRow("valid")]
        [DataRow("non-ds-only")]
        [DataRow("non-ds-first")]
        [DataRow("non-ds-last")]
        public async Task PublicTrustAnchorCollection(string scenario)
        {
            FixtureClient client = AnchorFixture.Client(() => "a", () => "192.0.2.1");
            DnsResourceRecord valid = AnchorFixture.Anchor("a");
            DnsResourceRecord invalid = AnchorFixture.Address(AnchorFixture.Zone, "192.0.2.10");
            bool hasValid = scenario != "non-ds-only";
            try
            {
                client.TrustAnchors[AnchorFixture.Zone] = scenario switch
                {
                    "valid" => [valid],
                    "non-ds-only" => [invalid],
                    "non-ds-first" => [invalid, valid],
                    _ => [valid, invalid]
                };
                DnsDatagram response = await client.ResolveAsync(AnchorFixture.Host, DnsResourceRecordType.A);
                Assert.IsTrue(hasValid, "A collection without a DS cannot authenticate the DNSKEY.");
                AnchorFixture.SecureAddress(response, AnchorFixture.Host, "192.0.2.1");
                Console.WriteLine(scenario + ": valid DS accepted");
            }
            catch (DnsClientResponseDnssecValidationException ex)
            {
                Assert.AreNotEqual("valid", scenario, ex.Message);
                Console.WriteLine(scenario + ": DNSSEC rejection");
            }
            catch (ArgumentException ex)
            {
                Assert.AreNotEqual("valid", scenario, ex.Message);
                Console.WriteLine(scenario + ": configuration rejected");
            }
        }
    }
}
