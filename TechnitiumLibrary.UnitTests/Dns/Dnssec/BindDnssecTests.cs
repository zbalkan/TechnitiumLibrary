using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumLibrary.UnitTests.Dns.Dnssec
{
    [TestClass]
    [DoNotParallelize]
    public class BindDnssecTests
    {
        private static DnsDSRecordData LoadDs(string directory, string name)
        {
            string[] fields = File.ReadAllText(Path.Combine(directory, name + ".ds"))
                .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            int i = Array.IndexOf(fields, "DS");
            Assert.IsTrue(i >= 0 && fields.Length >= i + 5, "Invalid BIND DS fixture.");
            return new DnsDSRecordData(ushort.Parse(fields[i + 1]), (DnssecAlgorithm)byte.Parse(fields[i + 2]),
                (DnssecDigestType)byte.Parse(fields[i + 3]), Convert.FromHexString(string.Concat(fields.Skip(i + 4))));
        }

        private static async Task<DnsDatagram> Resolve(string name, DnsResourceRecordType type, DnsCache? cache = null, List<DnsDatagram>? rawResponses = null)
        {
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
            return await DnsClient.RecursiveResolveAsync(new DnsQuestionRecord(name, type, DnsClass.IN),
                cache ?? new DnsCache(), udpPayloadSize: 1232, dnssecValidation: true, retries: 1,
                timeout: 2000, concurrency: 1, rawResponses: rawResponses, cancellationToken: timeout.Token);
        }

        private static bool HasSecureSignature(DnsDatagram response, string name, DnsResourceRecordType type)
            => response.Answer.Concat(response.Authority).Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)
                && r.DnssecStatus == DnssecStatus.Secure && r.RDATA is DnsRRSIGRecordData sig
                && sig.TypeCovered == type && sig.Algorithm == DnssecAlgorithm.ECDSAP256SHA256);

        private static void AssertAddresses(DnsDatagram response, string name, string[] addresses, DnssecStatus status)
        {
            Assert.AreEqual(DnsResponseCode.NoError, response.RCODE);
            var records = response.Answer.Where(r => r.Type == DnsResourceRecordType.A && r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToArray();
            CollectionAssert.AreEqual(addresses.Order().ToArray(), records.Select(r => ((DnsARecordData)r.RDATA).Address.ToString()).Order().ToArray());
            Assert.IsTrue(records.All(r => r.DnssecStatus == status));
            if (status == DnssecStatus.Secure)
                Assert.IsTrue(HasSecureSignature(response, name, DnsResourceRecordType.A));
        }

        [TestMethod]
        [TestCategory("BindIntegration")]
        public async Task IsolatedClassicalHierarchy()
        {
            string? directory = Environment.GetEnvironmentVariable("DNSSEC_BIND_FIXTURES");
            Assert.IsFalse(string.IsNullOrEmpty(directory), "Run only through the isolated BIND harness.");
            DnsDSRecordData rootDs = LoadDs(directory!, "root");
            Assert.AreEqual(DnssecAlgorithm.ECDSAP256SHA256, rootDs.Algorithm);
            Assert.AreEqual(DnssecDigestType.SHA256, rootDs.DigestType);
            Assert.AreEqual(32, rootDs.Digest.Length);
            // The test host is separate from the ordinary suite and has no external network route.
            string libraryDirectory = Path.GetDirectoryName(typeof(DnsClient).Assembly.Location)!;
            File.WriteAllText(Path.Combine(libraryDirectory, "named.root"), ". 300 IN NS root.\nroot. 300 IN A 192.0.2.53\n");
            File.WriteAllText(Path.Combine(libraryDirectory, "root-anchors.xml"),
                $"<TrustAnchor><Zone>.</Zone><KeyDigest><KeyTag>{rootDs.KeyTag}</KeyTag><Algorithm>{(byte)rootDs.Algorithm}</Algorithm><DigestType>{(byte)rootDs.DigestType}</DigestType><Digest>{Convert.ToHexString(rootDs.Digest)}</Digest></KeyDigest></TrustAnchor>");
            await DnsClient.ReloadRootHintsAsync();
            DnsClient.ReloadRootTrustAnchors();

            DnsCache cache = new();
            string[] expected = ["192.0.2.10", "192.0.2.11"];
            AssertAddresses(await Resolve("www.nsec.test", DnsResourceRecordType.A, cache), "www.nsec.test", expected, DnssecStatus.Secure);
            AssertAddresses(await Resolve("www.nsec.test", DnsResourceRecordType.A, cache), "www.nsec.test", expected, DnssecStatus.Secure);
            AssertAddresses(await Resolve("www.nsec3.test", DnsResourceRecordType.A), "www.nsec3.test", expected, DnssecStatus.Secure);
            AssertAddresses(await Resolve("random.wild.nsec.test", DnsResourceRecordType.A), "random.wild.nsec.test", ["192.0.2.30"], DnssecStatus.Secure);
            AssertAddresses(await Resolve("www.unsigned.test", DnsResourceRecordType.A), "www.unsigned.test", expected, DnssecStatus.Insecure);

            foreach (string zone in new[] { "nsec.test", "nsec3.test" })
            {
                DnsResourceRecordType proofType = zone.StartsWith("nsec3.") ? DnsResourceRecordType.NSEC3 : DnsResourceRecordType.NSEC;
                foreach (bool nx in new[] { false, true })
                {
                    string name = (nx ? "nonexistent." : "text.") + zone;
                    DnsDatagram denial = await Resolve(name, DnsResourceRecordType.A);
                    Assert.AreEqual(nx ? DnsResponseCode.NxDomain : DnsResponseCode.NoError, denial.RCODE);
                    Assert.IsFalse(denial.Answer.Any(r => r.Type == DnsResourceRecordType.A));
                    var proofs = denial.Authority.Where(r => r.Type == proofType).ToArray();
                    Assert.IsTrue(proofs.Length > 0 && proofs.All(r => r.DnssecStatus == DnssecStatus.Secure && HasSecureSignature(denial, r.Name, proofType)));
                }
            }

            // Independently signed parent-side DS responses. This establishes
            // direct recursive DS query behaviour, not the nested resolver stack
            // classification of contradictory or malformed referrals.
            foreach (var scenario in new[]
            {
                (Name: "nsec.test", Code: DnsResponseCode.NoError, HasDs: true),
                (Name: "unsigned.test", Code: DnsResponseCode.NoError, HasDs: false),
                (Name: "ns.test", Code: DnsResponseCode.NoError, HasDs: false),
                (Name: "missing.test", Code: DnsResponseCode.NxDomain, HasDs: false)
            })
            {
                DnsCache dsCache = new();
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    List<DnsDatagram> raw = new();
                    DnsDatagram dsResponse = await Resolve(scenario.Name, DnsResourceRecordType.DS, dsCache, raw);
                    Assert.AreEqual(scenario.Code, dsResponse.RCODE, scenario.Name);
                    var ds = dsResponse.Answer.Where(r => r.Type == DnsResourceRecordType.DS).ToArray();
                    Assert.AreEqual(scenario.HasDs, ds.Length > 0, scenario.Name);
                    if (scenario.HasDs)
                    {
                        Assert.IsTrue(ds.All(r => r.DnssecStatus == DnssecStatus.Secure));
                        Assert.IsTrue(HasSecureSignature(dsResponse, scenario.Name, DnsResourceRecordType.DS));
                    }
                    else
                    {
                        var proofs = dsResponse.Authority.Where(r => r.Type == DnsResourceRecordType.NSEC).ToArray();
                        Assert.IsTrue(proofs.Length > 0 && proofs.All(r => r.DnssecStatus == DnssecStatus.Secure
                            && HasSecureSignature(dsResponse, r.Name, DnsResourceRecordType.NSEC)), scenario.Name);
                    }
                    Console.WriteLine($"DS direct recursive {scenario.Name}: attempt={attempt}, rcode={dsResponse.RCODE}, rawResponses={raw.Count}");
                }
            }

            // Actual forwarding over the DNS wire against an independently anchored child.
            DnsClient forwarder = new(IPAddress.Parse("192.0.2.55"));
            forwarder.DnssecValidation = true;
            forwarder.AddTrustAnchor("nsec.test", LoadDs(directory!, "nsec"));
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
            AssertAddresses(await forwarder.ResolveAsync(new DnsQuestionRecord("www.nsec.test", DnsResourceRecordType.A, DnsClass.IN), timeout.Token),
                "www.nsec.test", expected, DnssecStatus.Secure);
        }
    }
}
