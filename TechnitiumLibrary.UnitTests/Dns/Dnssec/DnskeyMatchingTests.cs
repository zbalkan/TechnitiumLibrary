using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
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
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumLibrary.UnitTests.Dns.Dnssec
{
    [TestClass]
    public class DnskeyMatchingTests
    {
        private const string Zone = "keys.example.com";
        private const string OtherZone = "other.example.com";
        private const uint Ttl = 3600;

        private static Ed25519PrivateKeyParameters PrivateKey(string id) =>
            new(SHA256.HashData(Encoding.ASCII.GetBytes("dnskey-matching:" + id)), 0);

        private static DnsResourceRecord Key(string name = Zone, DnsClass dnsClass = DnsClass.IN,
            string id = "primary", byte protocol = 3, DnsDnsKeyFlag flags = DnsDnsKeyFlag.ZoneKey) =>
            new(name, DnsResourceRecordType.DNSKEY, dnsClass, Ttl,
                new DnsDNSKEYRecordData(flags, protocol, DnssecAlgorithm.ED25519,
                    DnssecPublicKey.Parse(DnssecAlgorithm.ED25519, PrivateKey(id).GeneratePublicKey().GetEncoded())));

        private static DnsResourceRecord Ds(DnsResourceRecord key, string owner = Zone, DnsClass dnsClass = DnsClass.IN,
            string? digestOwner = null, bool wrongDigest = false)
        {
            DnsDSRecordData ds = ((DnsDNSKEYRecordData)key.RDATA).CreateDS(digestOwner ?? owner, DnssecDigestType.SHA256);
            if (wrongDigest)
            {
                byte[] digest = (byte[])ds.Digest.Clone();
                digest[0] ^= 1;
                ds = new DnsDSRecordData(ds.KeyTag, ds.Algorithm, ds.DigestType, digest);
            }

            return new(owner, DnsResourceRecordType.DS, dnsClass, Ttl, ds);
        }

        private static DnsResourceRecord Sign(DnsResourceRecord[] rrset, DnsResourceRecord key, uint now,
            string id = "primary", bool corrupt = false)
        {
            DnsResourceRecord first = rrset[0];
            var keyData = (DnsDNSKEYRecordData)key.RDATA;
            DnsRRSIGRecordData Header(byte[] sig) => new(first.Type, DnssecAlgorithm.ED25519,
                DnsRRSIGRecordData.GetLabelCount(first.Name), Ttl, now + 86400, now - 86400,
                keyData.ComputedKeyTag, key.Name, sig);
            if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[]? input, out _))
                throw new InvalidOperationException("Fixture canonicalisation failed.");
            Ed25519Signer signing = new();
            signing.Init(true, PrivateKey(id));
            signing.BlockUpdate(input, 0, input.Length);
            byte[] signature = signing.GenerateSignature();
            if (corrupt)
                signature[0] ^= 1;
            return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, Ttl, Header(signature));
        }

        // Exercise the DS-to-DNSKEY acquisition boundary directly with a fresh
        // cache, a signed RRset and a controlled response source. This does not
        // model the wire transport or claim that all synthetic inputs reach it.
        [TestMethod]
        [DataRow("matching", true)]
        [DataRow("case-insensitive-owner", true)]
        [DataRow("no-sep-bit", true)]
        [DataRow("wrong-owner", false)]
        [DataRow("wrong-owner-digest", false)]
        [DataRow("wrong-key-class", false)]
        [DataRow("wrong-ds-class", false)]
        [DataRow("wrong-ds-owner", false)]
        [DataRow("wrong-digest", false)]
        [DataRow("wrong-protocol", false)]
        [DataRow("no-zone-flag", false)]
        [DataRow("revoked", false)]
        [DataRow("alternate-key", true)]
        [DataRow("invalid-signature", false)]
        public async Task AcquireDnskeyForDelegation(string scenario, bool expectedSuccess)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord key = scenario switch
            {
                "case-insensitive-owner" => Key("KEYS.EXAMPLE.COM"),
                "wrong-owner" or "wrong-owner-digest" => Key(OtherZone),
                "wrong-key-class" => Key(dnsClass: DnsClass.CH),
                "wrong-protocol" => Key(protocol: 2),
                "no-zone-flag" => Key(flags: DnsDnsKeyFlag.SecureEntryPoint),
                "revoked" => Key(flags: DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.Revoke),
                "no-sep-bit" => Key(flags: DnsDnsKeyFlag.ZoneKey),
                _ => Key(flags: DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.SecureEntryPoint)
            };

            DnsResourceRecord[] ds = scenario switch
            {
                "wrong-owner-digest" => [Ds(key, digestOwner: OtherZone)],
                "wrong-ds-class" => [Ds(key, wrongDigest: true), Ds(key, dnsClass: DnsClass.CH)],
                "wrong-ds-owner" => [Ds(key, wrongDigest: true), Ds(key, owner: OtherZone, digestOwner: Zone)],
                "wrong-digest" => [Ds(key, wrongDigest: true)],
                _ => [Ds(key)]
            };

            DnsResourceRecord[] rrset = scenario == "alternate-key" ? [key, Key(id: "alternate")] : [key];
            DnsResourceRecord signature = Sign(rrset, key, now, corrupt: scenario == "invalid-signature");
            DnsQuestionRecord question = new(Zone, DnsResourceRecordType.DNSKEY, DnsClass.IN);
            DnsDatagram response = new(0, true, DnsOpcode.StandardQuery, true, false, true, true, false, false,
                DnsResponseCode.NoError, [question], [.. rrset, signature]);

            FixtureClient client = new(new()
            {
                [(Zone, DnsResourceRecordType.DNSKEY)] = () => response
            });

            MethodInfo acquire = typeof(DnsClient).GetMethod("GetDnsKeyForAsync", BindingFlags.Static | BindingFlags.NonPublic)
                ?? throw new MissingMethodException("GetDnsKeyForAsync");

            try
            {
                var result = await (Task<IReadOnlyList<DnsResourceRecord>>)acquire.Invoke(null,
                    [ds, client, new DnsCache(), (ushort)1232, null, CancellationToken.None])!;
                Assert.IsTrue(expectedSuccess, "An ineligible DNSKEY or DS association was accepted.");
                var keys = result.Where(r => r.Type == DnsResourceRecordType.DNSKEY).ToArray();
                Assert.AreEqual(rrset.Length, keys.Length);
                Assert.IsTrue(keys.All(r => r.Name.Equals(Zone, StringComparison.OrdinalIgnoreCase) &&
                    r.Class == DnsClass.IN && r.DnssecStatus == DnssecStatus.Secure));
                Assert.AreEqual(DnssecStatus.Secure, signature.DnssecStatus);
            }
            catch (DnsClientResponseDnssecValidationException ex)
            {
                Assert.IsFalse(expectedSuccess, "Unexpected DNSKEY validation rejection: " + ex.Message);
                Assert.AreEqual(question, ex.Response.Question[0]);
                Assert.IsTrue(ex.Response.DnsClientExtendedErrors.Count > 0, "Expected an attributable DNSSEC diagnostic.");
            }
            CollectionAssert.AreEqual(new[] { Zone + ":DNSKEY" }, client.Queries.ToArray());
        }


        // Exercise the ordinary network connections and resolver, not FixtureClient.
        [TestMethod]
        [DataRow("matching")]
        [DataRow("unrelated-owner")]
        [DataRow("mixed-in-first")]
        [DataRow("mixed-ch-first")]
        public Task WireResponseClassIsolation(string scenario) =>
            WireClassIsolation(scenario, tcp: false, denial: false);

        [TestMethod]
        [DataRow("matching")]
        [DataRow("unrelated-owner")]
        [DataRow("mixed-in-first")]
        [DataRow("mixed-ch-first")]
        public Task WireTcpResponseClassIsolation(string scenario) =>
            WireClassIsolation(scenario, tcp: true, denial: false);

        [TestMethod]
        [DataRow("matching", false)]
        [DataRow("mixed-in-first", false)]
        [DataRow("mixed-ch-first", false)]
        [DataRow("mixed-nsec", false)]
        [DataRow("matching", true)]
        [DataRow("mixed-in-first", true)]
        [DataRow("mixed-ch-first", true)]
        [DataRow("mixed-nsec", true)]
        public Task WireAuthorityClassIsolation(string scenario, bool tcp) =>
            WireClassIsolation(scenario, tcp, denial: true);

        private static async Task WireClassIsolation(string scenario, bool tcp, bool denial)
        {
            const string host = "www." + Zone;
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord key = Key();
            DnsResourceRecord[] answer = [];
            DnsResourceRecord[] authority = [];

            if (!denial)
            {
                DnsResourceRecord[] rrset =
                [
                    new(host, DnsResourceRecordType.A, DnsClass.IN, Ttl,
                        new DnsARecordData(IPAddress.Parse("192.0.2.1")))
                ];
                DnsResourceRecord foreign = new(scenario == "unrelated-owner" ? "unrelated." + Zone : host,
                    DnsResourceRecordType.A, DnsClass.CH, Ttl, new DnsARecordData(IPAddress.Parse("192.0.2.2")));
                DnsResourceRecord signature = Sign(rrset, key, now);
                answer = scenario switch
                {
                    "matching" => [.. rrset, signature],
                    "mixed-ch-first" => [foreign, .. rrset, signature],
                    _ => [.. rrset, foreign, signature]
                };
            }
            else
            {
                DnsResourceRecord soa = new(Zone, DnsResourceRecordType.SOA, DnsClass.IN, Ttl,
                    new DnsSOARecordData("ns." + Zone, "hostmaster." + Zone, 1, 3600, 600, 86400, 600));
                DnsResourceRecord proof = new(host, DnsResourceRecordType.NSEC, DnsClass.IN, Ttl,
                    new DnsNSECRecordData("zzz." + Zone, [DnsResourceRecordType.TXT, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
                DnsResourceRecord foreignSoa = new(Zone, DnsResourceRecordType.SOA, DnsClass.CH, Ttl,
                    new DnsSOARecordData("ns." + Zone, "hostmaster." + Zone, 2, 3600, 600, 86400, 600));
                DnsResourceRecord foreignProof = new(host, DnsResourceRecordType.NSEC, DnsClass.CH, Ttl,
                    new DnsNSECRecordData("zzz." + Zone, [DnsResourceRecordType.TXT, DnsResourceRecordType.NSEC, DnsResourceRecordType.RRSIG]));
                DnsResourceRecord soaSig = Sign([soa], key, now);
                DnsResourceRecord proofSig = Sign([proof], key, now);
                authority = scenario switch
                {
                    "matching" => [soa, soaSig, proof, proofSig],
                    "mixed-ch-first" => [foreignSoa, soa, soaSig, proof, proofSig],
                    "mixed-nsec" => [soa, soaSig, proof, foreignProof, proofSig],
                    _ => [soa, foreignSoa, soaSig, proof, proofSig]
                };
            }

            using UdpClient? udp = tcp ? null : new(new IPEndPoint(IPAddress.Loopback, 0));
            using TcpListener? listener = tcp ? new(IPAddress.Loopback, 0) : null;
            listener?.Start();
            EndPoint endpoint = tcp ? listener!.LocalEndpoint : udp!.Client.LocalEndPoint!;
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(15));
            DnsClient client = new(new NameServerAddress(endpoint, tcp ? DnsTransportProtocol.Tcp : DnsTransportProtocol.Udp))
            {
                DnssecValidation = true,
                RandomizeName = false,
                Timeout = 2000,
                Retries = 1,
                Concurrency = 1
            };
            client.AddTrustAnchor(Zone, ((DnsDNSKEYRecordData)key.RDATA).CreateDS(Zone, DnssecDigestType.SHA256));

            List<DnsResourceRecordType> queries = new();
            DnsDatagram ReplyTo(DnsDatagram request)
            {
                if (request.ParsingException is not null)
                    throw new InvalidDataException("Invalid fixture request.", request.ParsingException);
                DnsQuestionRecord question = request.Question.Single();
                Assert.AreEqual(DnsClass.IN, question.Class);
                queries.Add(question.Type);
                DnsResourceRecord[] records = question.Type switch
                {
                    DnsResourceRecordType.A when question.Name.Equals(host, StringComparison.OrdinalIgnoreCase) => answer,
                    DnsResourceRecordType.DNSKEY when question.Name.Equals(Zone, StringComparison.OrdinalIgnoreCase) =>
                        [key, Sign([key], key, now)],
                    _ => throw new InvalidOperationException("Unexpected fixture request: " + question)
                };
                return new(request.Identifier, true, DnsOpcode.StandardQuery,
                    true, false, request.RecursionDesired, true, false, request.CheckingDisabled,
                    DnsResponseCode.NoError, request.Question, records,
                    question.Type == DnsResourceRecordType.A ? authority : null,
                    udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            }

            async Task ServeUdp()
            {
                while (!timeout.IsCancellationRequested)
                {
                    UdpReceiveResult packet = await udp!.ReceiveAsync(timeout.Token);
                    using MemoryStream input = new(packet.Buffer);
                    DnsDatagram reply = ReplyTo(DnsDatagram.ReadFrom(input));
                    using MemoryStream output = new();
                    reply.WriteTo(output);
                    await udp.SendAsync(output.ToArray(), packet.RemoteEndPoint, timeout.Token);
                }
            }

            async Task ServeTcp()
            {
                while (!timeout.IsCancellationRequested)
                {
                    using TcpClient peer = await listener!.AcceptTcpClientAsync(timeout.Token);
                    using NetworkStream stream = peer.GetStream();
                    while (!timeout.IsCancellationRequested)
                    {
                        DnsDatagram request;
                        try
                        {
                            request = await DnsDatagram.ReadFromTcpAsync(stream, cancellationToken: timeout.Token);
                        }
                        catch (EndOfStreamException)
                        {
                            break;
                        }

                        await ReplyTo(request).WriteToTcpAsync(stream, cancellationToken: timeout.Token);
                    }
                }
            }

            Task serving = tcp ? ServeTcp() : ServeUdp();
            DnsDatagram response;
            try
            {
                response = await client.ResolveAsync(new DnsQuestionRecord(host, DnsResourceRecordType.A, DnsClass.IN), timeout.Token);
            }
            finally
            {
                await timeout.CancelAsync();
                try
                {
                    await serving;
                }
                catch (OperationCanceledException) when (timeout.IsCancellationRequested)
                {
                }
            }

            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            if (denial)
            {
                Assert.AreEqual(0, response.Answer.Count);
                Assert.AreEqual(1, response.Authority.Count(r => r.Type == DnsResourceRecordType.SOA));
                Assert.AreEqual(1, response.Authority.Count(r => r.Type == DnsResourceRecordType.NSEC));
                Assert.AreEqual(2, response.Authority.Count(r => r.Type == DnsResourceRecordType.RRSIG));
                Assert.IsTrue(response.Authority.All(r => r.Class == DnsClass.IN && r.DnssecStatus == DnssecStatus.Secure));
            }
            else
            {
                DnsResourceRecord actual = response.Answer.Single(r => r.Type == DnsResourceRecordType.A);
                Assert.AreEqual(host, actual.Name);
                Assert.AreEqual(DnsClass.IN, actual.Class);
                Assert.AreEqual(DnssecStatus.Secure, actual.DnssecStatus);
                Assert.AreEqual(IPAddress.Parse("192.0.2.1"), ((DnsARecordData)actual.RDATA).Address);
                Assert.IsTrue(response.Answer.All(r => r.Class == DnsClass.IN));
            }
            Assert.IsTrue(queries.Contains(DnsResourceRecordType.A) && queries.Contains(DnsResourceRecordType.DNSKEY));
        }

        // Isolate key eligibility from DS acquisition. The A RRset and RRSIG
        // are unchanged; only the candidate DNSKEY association varies.
        [TestMethod]
        [DataRow("matching", true)]
        [DataRow("wrong-owner", false)]
        [DataRow("wrong-class", false)]
        [DataRow("wrong-protocol", false)]
        [DataRow("no-zone-flag", false)]
        [DataRow("revoked", false)]
        [DataRow("different-key", false)]
        public void SignatureKeyEligibility(string scenario, bool expectedValid)
        {
            uint now = checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            DnsResourceRecord signingKey = Key();
            DnsResourceRecord[] rrset =
            [
                new("www." + Zone, DnsResourceRecordType.A, DnsClass.IN, Ttl,
                    new DnsARecordData(IPAddress.Parse("192.0.2.1")))
            ];
            var signature = (DnsRRSIGRecordData)Sign(rrset, signingKey, now).RDATA;
            DnsResourceRecord candidate = scenario switch
            {
                "wrong-owner" => Key(OtherZone),
                "wrong-class" => Key(dnsClass: DnsClass.CH),
                "wrong-protocol" => Key(protocol: 2),
                "no-zone-flag" => Key(flags: DnsDnsKeyFlag.SecureEntryPoint),
                "revoked" => Key(flags: DnsDnsKeyFlag.ZoneKey | DnsDnsKeyFlag.Revoke),
                "different-key" => Key(id: "alternate"),
                _ => signingKey
            };
            Assert.AreEqual(expectedValid, signature.IsSignatureValid(rrset, [candidate], out var error), error.ToString());
        }
    }
}
