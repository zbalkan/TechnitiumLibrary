using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

// The identical source is compiled against each pinned library revision.
const string parent = "example.com";
const string zone = "child.example.com";
const string host = "www.child.example.com";
const uint ttl = 3600;
uint now = uint.Parse(args[0], System.Globalization.CultureInfo.InvariantCulture);
List<string> fingerprints = new();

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
    if (!DnsRRSIGRecordData.TryGetRRSetHash(Header([]), rrset, out byte[] input, out _))
        throw new InvalidOperationException("Fixture canonicalisation failed.");
    Ed25519Signer signing = new();
    signing.Init(true, PrivateKey(signer));
    signing.BlockUpdate(input, 0, input.Length);
    byte[] signature = signing.GenerateSignature();
    if (corrupt)
        signature[0] ^= 1;
    fingerprints.Add(Convert.ToHexString(SHA256.HashData(input)) + ":" + Convert.ToHexString(SHA256.HashData(signature)));
    return new(first.Name, DnsResourceRecordType.RRSIG, first.Class, ttl, Header(signature));
}

DnsDatagram Reply(string name, DnsResourceRecordType type, DnsResourceRecord[] answer, DnsResourceRecord[] authority = null,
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

string[] Describe(IReadOnlyList<DnsResourceRecord> records) =>
    records.Select(r => $"{r.Name.ToLowerInvariant()}:{r.Type}:{r.Class}:{r.DnssecStatus}").ToArray();

if (args.Contains("--anchor-scope"))
{
    const string targetZone = "other.example.net";
    const string target = "www." + targetZone;
    List<object> anchorResults = new();
    foreach (bool crossZone in new[] { false, true })
    foreach (bool mixedCase in new[] { false, true })
    foreach (bool viaProperty in new[] { false, true })
    {
        FixtureClient client = new(new()
        {
            [(zone, DnsResourceRecordType.DNSKEY)] = () => KeyReply(zone),
            [(targetZone, DnsResourceRecordType.DNSKEY)] = () => KeyReply(targetZone),
            [(host, DnsResourceRecordType.A)] = () =>
            {
                DnsResourceRecord address = new(crossZone ? target : host, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(IPAddress.Parse("192.0.2.1")));
                if (!crossZone)
                    return Reply(host, DnsResourceRecordType.A, [address, Sign([address], zone)]);
                DnsResourceRecord alias = new(host, DnsResourceRecordType.CNAME, DnsClass.IN, ttl, new DnsCNAMERecordData(target));
                return Reply(host, DnsResourceRecordType.A, [alias, Sign([alias], zone), address, Sign([address], targetZone)]);
            }
        });
        void Configure(string owner, bool upper)
        {
            string name = upper ? owner.ToUpperInvariant() : owner;
            DnsDSRecordData ds = ((DnsDNSKEYRecordData)Key(owner).RDATA).CreateDS(name, DnssecDigestType.SHA256);
            if (viaProperty)
                client.TrustAnchors.Add(name, [new(name, DnsResourceRecordType.DS, DnsClass.IN, 0, ds)]);
            else
                client.AddTrustAnchor(name, ds);
        }
        Configure(zone, mixedCase && !crossZone);
        if (crossZone)
            Configure(targetZone, mixedCase);
        string outcome;
        try
        {
            DnsDatagram response = await client.ResolveAsync(new DnsQuestionRecord(host, DnsResourceRecordType.A, DnsClass.IN));
            DnsResourceRecord[] answer = response.Answer.Where(r => r.Type != DnsResourceRecordType.RRSIG).ToArray();
            outcome = response.RCODE == DnsResponseCode.NoError && answer.Length == (crossZone ? 2 : 1)
                && answer.All(r => r.DnssecStatus == DnssecStatus.Secure) ? "Secure" : "UnexpectedResponse";
        }
        catch (InvalidOperationException ex) when (ex.Message.StartsWith("Unexpected fixture query:") && client.Queries.LastOrDefault() == ":DNSKEY")
        {
            // No root key in this fixture: observe path selection, not a DNSSEC verdict.
            outcome = "RootFallback";
        }
        anchorResults.Add(new { crossZone, mixedCase, viaProperty, outcome, queries = client.Queries.ToArray() });
    }

    foreach (bool viaProperty in new[] { false, true })
    {
        FixtureClient client = new(new());
        if (viaProperty)
            _ = client.TrustAnchors;
        client.AddTrustAnchor(zone, Ds(zone));
        client.AddTrustAnchor(zone.ToUpperInvariant(), Ds(zone));
        anchorResults.Add(new { viaProperty, outcome = client.TrustAnchors.Count == 2 ? "SplitAnchorIdentity" : "MergedAnchorIdentity" });
    }
    File.WriteAllText(args[1], JsonSerializer.Serialize(anchorResults, new JsonSerializerOptions { WriteIndented = true }));
    return;
}

List<object> results = new();
foreach (string scenario in new[] { "positive", "corrupt", "expired", "wildcard", "wildcard-no-proof", "nsec-nodata", "nsec3-nodata", "delegation", "warm-cache" })
{
    fingerprints.Clear();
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

    List<object> observations = new();
    for (int i = 0; i < (scenario == "warm-cache" ? 2 : 1); i++)
    {
        DnsDatagram response;
        bool rejected = false;
        try
        {
            response = await client.ResolveAsync(new DnsQuestionRecord(host, DnsResourceRecordType.A, DnsClass.IN));
        }
        catch (DnsClientResponseDnssecValidationException ex)
        {
            response = ex.Response;
            rejected = true;
        }

        string outcome = rejected ? "Rejected" : response.Answer.Count == 0 ? "NoData" :
            response.Answer.Single(r => r.Type == DnsResourceRecordType.A).DnssecStatus.ToString();
        string expected = scenario is "corrupt" or "expired" or "wildcard-no-proof" ? "Rejected" :
            scenario is "nsec-nodata" or "nsec3-nodata" ? "NoData" : "Secure";
        observations.Add(new
        {
            expected, outcome, rcode = response.RCODE.ToString(),
            errors = response.DnsClientExtendedErrors.Select(e => e.InfoCode.ToString()).Distinct().OrderBy(e => e).ToArray(),
            answer = Describe(response.Answer), authority = Describe(response.Authority),
            queries = client.Queries.ToArray()
        });
    }

    results.Add(new { scenario, observations, fingerprints = fingerprints.ToArray() });
}
File.WriteAllText(args[1], JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true }));

sealed class FixtureClient : DnsClient
{
    private readonly Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> _responses;
    internal List<string> Queries { get; } = new();

    internal FixtureClient(Dictionary<(string, DnsResourceRecordType), Func<DnsDatagram>> responses) : base(IPAddress.Loopback)
    {
        _responses = responses;
        DnssecValidation = true;
    }

    protected override Task<DnsDatagram> InternalResolveAsync(DnsDatagram request,
        Func<DnsDatagram, CancellationToken, Task<DnsDatagram>> getValidatedResponseAsync = null,
        bool doNotReorderNameServers = false, ResolverContext context = null, CancellationToken cancellationToken = default)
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
