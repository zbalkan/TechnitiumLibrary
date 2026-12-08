using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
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
    public class ClassicalDnssecTests
    {
        // Adapted from tests/ClassicalDifferential/Program.cs at 3aba5544.
        // BouncyCastle signs fixture data; library canonicalisation is reused.
        // Independent wire interoperability is qualified separately.
        [TestMethod]
        [DataRow("positive")]
        [DataRow("corrupt")]
        [DataRow("expired")]
        [DataRow("wildcard")]
        [DataRow("wildcard-no-proof")]
        [DataRow("nsec-nodata")]
        [DataRow("nsec3-nodata")]
        [DataRow("delegation")]
        [DataRow("warm-cache")]
        public async Task ClassicalResolution(string scenario)
        {
            const string parent = "example.com";
            const string zone = "child.example.com";
            const string host = "www.child.example.com";
            const uint ttl = 3600;
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());

            Ed25519PrivateKeyParameters PrivateKey(string name) =>
                new(SHA256.HashData(Encoding.ASCII.GetBytes("classical-differential:" + name)), 0);

            DnsResourceRecord Key(string name) => new(name, DnsResourceRecordType.DNSKEY, DnsClass.IN, ttl,
                new DnsDNSKEYRecordData(DnsDnsKeyFlag.ZoneKey, 3, DnssecAlgorithm.ED25519,
                    DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, PrivateKey(name).GeneratePublicKey().GetEncoded())));

            DnsDSRecordData Ds(string name) => ((DnsDNSKEYRecordData)Key(name).RDATA).CreateDS(name, DnssecDigestType.SHA256);

            DnsResourceRecord Sign(DnsResourceRecord[] rrset, string signer, bool wildcard = false, bool corrupt = false, bool expired = false)
            {
                DnsDNSKEYRecordData key = (DnsDNSKEYRecordData)Key(signer).RDATA;
                DnsResourceRecord first = rrset[0];
                DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
                    DnsRRSIGRecordData.GetLabelCount(wildcard ? signer : first.Name), ttl,
                    expired ? now - 3600 : now + 86400, now - 86400, key.ComputedKeyTag, signer, sig);
                if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[]? input, out _))
                    throw new InvalidOperationException("Fixture canonicalisation failed.");
                Ed25519Signer signing = new();
                signing.Init(true, PrivateKey(signer));
                signing.BlockUpdate(input, 0, input.Length);
                byte[] signature = signing.GenerateSignature();
                if (corrupt)
                    signature[0] ^= 1;
                return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, ttl, Header(signature));
            }

            DnsDatagram Reply(string name, DnsResourceRecordType type, DnsResourceRecord[] answer, DnsResourceRecord[]? authority = null,
                DnsResponseCode rcode = DnsResponseCode.NoError) =>
                new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, rcode,
                    [new DnsQuestionRecord(name, type, DnsClass.IN)], answer, authority);

            DnsDatagram KeyReply(string name)
            {
                DnsResourceRecord[] keys = [Key(name)];
                return Reply(name, DnsResourceRecordType.DNSKEY, [.. keys, Sign(keys, name)]);
            }

            DnsDatagram AddressReply(string scenario)
            {
                if (scenario is "nsec-nodata" or "nsec3-nodata")
                {
                    DnsResourceRecord soa = new(zone, DnsResourceRecordType.SOA, DnsClass.IN, ttl,
                        new DnsSOARecordData("ns." + zone, "hostmaster." + zone, 1, 3600, 600, 86400, ttl));
                    // Independent SHA-1 over the canonical wire name www.child.example.com, no salt or iterations.
                    DnsResourceRecord denial = scenario == "nsec3-nodata"
                        ? new("u5bththujajdro40dqi051qcupkqs8l8." + zone, DnsResourceRecordType.NSEC3, DnsClass.IN, ttl,
                            new DnsNSEC3RecordData(DnssecNSEC3HashAlgorithm.SHA1, DnssecNSEC3Flags.None, 0, [],
                                Convert.FromHexString("f157d8f63e9aa6dde0806ea402874cf669ae22a8"), [DnsResourceRecordType.TXT, DnsResourceRecordType.RRSIG]))
                        : new(host, DnsResourceRecordType.NSEC, DnsClass.IN, ttl,
                            new DnsNSECRecordData("zzz." + zone, [DnsResourceRecordType.TXT, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
                    return Reply(host, DnsResourceRecordType.A, [], [soa, Sign([soa], zone), denial, Sign([denial], zone)]);
                }

                DnsResourceRecord[] records = [new(host, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(IPAddress.Parse("192.0.2.1")))];
                bool wildcard = scenario is "wildcard" or "wildcard-no-proof";
                DnsResourceRecord[] authority = [];
                if (scenario == "wildcard")
                {
                    DnsResourceRecord proof = new("a." + zone, DnsResourceRecordType.NSEC, DnsClass.IN, ttl,
                        new DnsNSECRecordData("zzz." + zone, [DnsResourceRecordType.A, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
                    authority = [proof, Sign([proof], zone)];
                }

                return Reply(host, DnsResourceRecordType.A,
                    [.. records, Sign(records, zone, wildcard, scenario == "corrupt", scenario == "expired")], authority);
            }

            bool hierarchy = scenario == "delegation";
            FixtureClient client = new(new()
            {
                [(parent, DnsResourceRecordType.DNSKEY)] = () => KeyReply(parent),
                [(zone, DnsResourceRecordType.DNSKEY)] = () => KeyReply(zone),
                [(zone, DnsResourceRecordType.DS)] = () =>
                {
                    DnsResourceRecord[] records = [new(zone, DnsResourceRecordType.DS, DnsClass.IN, ttl, Ds(zone))];
                    return Reply(zone, DnsResourceRecordType.DS, [.. records, Sign(records, parent)]);
                },
                [(host, DnsResourceRecordType.A)] = () => AddressReply(scenario)
            });
            client.AddTrustAnchor(hierarchy ? parent : zone, Ds(hierarchy ? parent : zone));
            if (scenario == "warm-cache")
                client.Cache = new DnsCache();
            bool expectRejection = scenario is "corrupt" or "expired" or "wildcard-no-proof";
            bool expectNoData = scenario is "nsec-nodata" or "nsec3-nodata";
            int iterations = scenario == "warm-cache" ? 2 : 1;
            int firstQueryCount = 0;

            for (int i = 0; i < iterations; i++)
            {
                DnsDatagram response;
                try
                {
                    response = await client.ResolveAsync(new DnsQuestionRecord(host, DnsResourceRecordType.A, DnsClass.IN));
                }
                catch (DnsClientResponseDnssecValidationException)
                {
                    Assert.IsTrue(expectRejection, "Unexpected DNSSEC validation rejection.");
                    return;
                }

                Assert.IsFalse(expectRejection, "Expected DNSSEC validation rejection.");
                Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);

                if (expectNoData)
                {
                    Assert.AreEqual(0, response.Answer.Count);
                    Assert.IsTrue(response.Authority.Any(r =>
                        (r.Type == DnsResourceRecordType.NSEC || r.Type == DnsResourceRecordType.NSEC3) &&
                        r.DnssecStatus == DnssecStatus.Secure));
                }
                else
                {
                    DnsResourceRecord address = response.Answer.Single(r => r.Type == DnsResourceRecordType.A);
                    Assert.AreEqual(DnssecStatus.Secure, address.DnssecStatus);
                    Assert.AreEqual(host, address.Name);
                }

                if (i == 0)
                    firstQueryCount = client.Queries.Count;
                else
                    Assert.AreEqual(firstQueryCount, client.Queries.Count, "Warm-cache lookup made an unexpected upstream query.");
            }
        }
    }

    internal sealed class FixtureClient : DnsClient
    {
        private readonly Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> _responses;
        internal List<string> Queries { get; } = new();

        internal FixtureClient(Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> responses) : base(IPAddress.Loopback)
        {
            _responses = responses;
            DnssecValidation = true;
        }

        protected override Task<DnsDatagram> InternalResolveAsync(DnsDatagram request,
            Func<DnsDatagram, CancellationToken, Task<DnsDatagram>>? getValidatedResponseAsync = null,
            bool doNotReorderNameServers = false, ResolverContext? context = null, CancellationToken cancellationToken = default)
        {
            DnsQuestionRecord question = request.Question[0];
            string name = question.Name.ToLowerInvariant();
            Queries.Add(name + ":" + question.Type);
            if (!_responses.TryGetValue((name, question.Type), out var make))
                throw new InvalidOperationException("Unexpected fixture query: " + question);
            DnsDatagram response = make();
            return getValidatedResponseAsync is null ? Task.FromResult(response) : getValidatedResponseAsync(response, cancellationToken);
        }
    }
}
