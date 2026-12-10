using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 2)
    throw new ArgumentException("Usage: PublicDnssecInteroperability <profile> <evidence-directory>");

if (args[0] is "timeout-raw" or "timeout-recursive")
    return await TimeoutQualification.RunAsync(args[0], args[1]);

string profile = args[0];
string report = Path.GetFullPath(args[1]);
Directory.CreateDirectory(report);
Dictionary<string, string> providers = new()
{
    ["cloudflare"] = "1.1.1.1", ["google"] = "8.8.8.8",
    ["quad9"] = "9.9.9.9", ["adguard"] = "94.140.14.140"
};
bool classicalOnly = profile == "classical-recursive";
bool recursive = profile == "recursive" || classicalOnly;
if (!recursive && !providers.ContainsKey(profile))
    throw new ArgumentException("Unknown profile: " + profile);
IPAddress reference = IPAddress.Parse(providers[recursive ? "cloudflare" : profile]);
var cases = new (string Prefix, bool Secure, DnssecAlgorithm Algorithm, DnsResourceRecordType FailureType, bool Expired, bool Dual)[]
{
    ("valid.mldsa44", true, (DnssecAlgorithm)18, DnsResourceRecordType.A, false, false),
    ("invalid.mldsa44", false, (DnssecAlgorithm)18, DnsResourceRecordType.A, false, false),
    ("expired.mldsa44", false, (DnssecAlgorithm)18, DnsResourceRecordType.A, true, false),
    ("invalid-dnskey.mldsa44", false, (DnssecAlgorithm)18, DnsResourceRecordType.DNSKEY, false, false),
    ("expired-dnskey.mldsa44", false, (DnssecAlgorithm)18, DnsResourceRecordType.DNSKEY, true, false),
    ("dual-valid.mldsa44", true, (DnssecAlgorithm)18, DnsResourceRecordType.A, false, true),
    ("upgrade.mldsa44", true, (DnssecAlgorithm)18, DnsResourceRecordType.A, false, true),
    ("downgrade.mldsa44", false, (DnssecAlgorithm)18, DnsResourceRecordType.DNSKEY, false, true),
    ("valid.alg13", true, DnssecAlgorithm.ECDSAP256SHA256, DnsResourceRecordType.A, false, false),
    ("invalid.alg13", false, DnssecAlgorithm.ECDSAP256SHA256, DnsResourceRecordType.A, false, false)
};
if (classicalOnly)
    cases = cases.Where(s => s.Algorithm == DnssecAlgorithm.ECDSAP256SHA256).ToArray();
List<object> results = new();
Dictionary<string, int> counts = new();
int expected = cases.Length;

foreach (var scenario in cases)
{
    string name = scenario.Prefix + ".dnstest.dev";
    string directory = Path.Combine(report, scenario.Prefix);
    Directory.CreateDirectory(directory);
    Evidence evidence = new(directory);
    string outcome = "FAIL";
    string diagnostic = "";
    string referenceOutcome = "not-run";
    bool material = false;
    bool localSecure = false;
    bool localReject = false;
    bool fixtureSemantics = true;
    DnsClient.ResolverContext context = new();
    List<DnsDatagram> trace = new();
    DnsQuestionRecord question = new(name, DnsResourceRecordType.A, DnsClass.IN);
    try
    {
        // CD controls establish availability, not trust. Never import these DS records as anchors.
        DnsDatagram[] controls = new DnsDatagram[3];
        DnsResourceRecordType[] types = [DnsResourceRecordType.A, DnsResourceRecordType.DS, DnsResourceRecordType.DNSKEY];
        try
        {
            for (int i = 0; i < types.Length; i++)
            {
                controls[i] = await Probe(reference, name, types[i], true);
                evidence.Save("cd-" + types[i], controls[i]);
            }
            material = HasMaterial(controls, name, scenario.Algorithm, scenario.Dual);
            if (material && scenario.Prefix == "downgrade.mldsa44")
            {
                // Both classical signatures must verify; both ML-DSA signatures
                // must fail cryptographically with the corresponding DS-matched key.
                fixtureSemantics = VerifyDowngrade(controls, name);
                material &= fixtureSemantics;
            }
            DnsDatagram referenceResponse = await Probe(reference, name, DnsResourceRecordType.A, false);
            evidence.Save("reference", referenceResponse);
            referenceOutcome = referenceResponse.RCODE + (referenceResponse.AuthenticData ? "/AD" : "/no-AD");
        }
        catch (Exception ex) when (IsNetworkFailure(ex))
        {
            diagnostic = "Control unavailable: " + ex.Message;
            evidence.SaveException("control-exception", ex);
        }

        // A new client and cache are required for every scenario; no upstream AD is trusted.
        DnsDatagram response = null;
        Exception rejection = null;
        try
        {
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(60));
            if (recursive)
                response = await DnsClient.RecursiveResolveAsync(question, new ObservedCache(evidence),
                    udpPayloadSize: 1232, dnssecValidation: true, retries: 1, timeout: 3000,
                    concurrency: 1, rawResponses: trace, context: context, cancellationToken: timeout.Token);
            else
            {
                ObservedClient client = new(reference, evidence)
                {
                    DnssecValidation = true, Cache = new DnsCache(), UdpPayloadSize = 1232,
                    Timeout = profile == "quad9" ? 5000 : 3000, Retries = profile == "quad9" ? 2 : 1, Concurrency = 1
                };
                response = await client.ResolveAsync(question, timeout.Token);
            }
            evidence.Save("result", response);
            localSecure = SecureAnswer(response, name, scenario.Algorithm);
        }
        catch (DnsClientResponseDnssecValidationException ex)
        {
            rejection = ex;
            evidence.SaveException("validation-exception", ex);
            localReject = HasLocalRejection(ex, name, scenario.FailureType, scenario.Algorithm, scenario.Expired, evidence);
            diagnostic = ex.Message;
        }
        finally
        {
            for (int i = 0; i < trace.Count; i++)
                evidence.Save("recursive-" + i, trace[i]);
        }

        // A negative exception is not enough: require the intended bogus RRset,
        // relevant local EDE, and algorithm-specific signature evidence.
        bool actualData = evidence.Observed.Any(x => HasRecord(x, name, DnsResourceRecordType.A))
            || trace.Any(x => HasRecord(x, name, DnsResourceRecordType.A))
            || (response is not null && HasRecord(response, name, DnsResourceRecordType.A));
        if (scenario.Secure && localSecure && material)
            outcome = "PASS";
        else if (!scenario.Secure && localReject && material)
            outcome = "PASS";
        else if (!material)
        {
            outcome = "MATERIAL_UNAVAILABLE";
            diagnostic += "; required CD=1 fixture evidence absent or unverified";
        }
        else if (!recursive && !evidence.HasUsableUpstream)
        {
            outcome = "UPSTREAM_LIMITATION";
            diagnostic += "; no usable validation-path response from upstream";
        }
        else if (rejection is null && response is not null &&
                 response.RCODE == DnsResponseCode.ServerFailure && !actualData)
        {
            outcome = recursive ? "INCONCLUSIVE" : "UPSTREAM_LIMITATION";
            diagnostic += "; SERVFAIL without locally attributable authentication evidence";
        }
        else if (!scenario.Secure && rejection is not null && !localReject)
        {
            outcome = "INCONCLUSIVE";
            diagnostic += "; rejection not attributable to intended RRset and diagnostic";
        }
        else
        {
            outcome = "FAIL";
            diagnostic += "; unexpected local authentication outcome";
        }
    }
    catch (DnsClientNoResponseException ex)
    {
        evidence.SaveException("no-response", ex);
        // The resolver's outer exception can wrap authentication or other
        // failures, even after an authoritative answer arrived.
        bool answerReceived = trace.Any(x => HasRecord(x, name, DnsResourceRecordType.A));
        bool nonTransportCause = ex.InnerException is not null &&
            !IsNetworkFailure(ex.InnerException);
        outcome = answerReceived || nonTransportCause ? "INCONCLUSIVE" : "NETWORK_UNAVAILABLE";
        diagnostic += "; " + ex;
    }
    catch (Exception ex) when (IsNetworkFailure(ex))
    {
        evidence.SaveException("transport-exception", ex);
        outcome = "NETWORK_UNAVAILABLE";
        diagnostic += "; " + ex;
    }
    catch (Exception ex)
    {
        outcome = "FAIL";
        evidence.SaveException("unexpected-exception", ex);
        diagnostic += "; unexpected exception: " + ex;
    }

    counts[outcome] = counts.GetValueOrDefault(outcome) + 1;
    results.Add(new
    {
        name, expected = scenario.Secure ? "Secure" : "Rejected",
        algorithm = (byte)scenario.Algorithm, failureType = scenario.FailureType.ToString(),
        scenario.Expired, scenario.Dual, outcome, material, fixtureSemantics, localSecure, localReject,
        remainingCryptoFailures = recursive ? context.MaxCryptoFailures : (int?)null,
        remainingCryptoValidations = recursive ? context.MaxCryptoValidations : (int?)null,
        reference = referenceOutcome, diagnostic, utc = DateTimeOffset.UtcNow
    });
    Console.WriteLine($"{outcome} {profile} {name}: {diagnostic}");
}

if (results.Count != expected)
    throw new InvalidOperationException("Incomplete public scenario execution.");
File.WriteAllText(Path.Combine(report, "results.json"), JsonSerializer.Serialize(new
{
    profile, endpoint = recursive ? "public root hierarchy" : reference.ToString(),
    controlEndpoint = reference.ToString(), expected, executed = results.Count, counts, results,
    fullyQualified = counts.GetValueOrDefault("PASS") == expected
}, new JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine($"Public DNSSEC {profile}: {counts.GetValueOrDefault("PASS")}/{expected} passed; " +
    string.Join(", ", counts.Select(x => x.Key + "=" + x.Value)));
return counts.GetValueOrDefault("FAIL") == 0 ? 0 : 1;

static async Task<DnsDatagram> Probe(IPAddress address, string name, DnsResourceRecordType type, bool cd)
{
    DnsClient client = new(new NameServerAddress(address, DnsTransportProtocol.Tcp))
    { Timeout = 3000, Retries = 2, Concurrency = 1 };
    using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(15));
    DnsDatagram request = new(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, cd,
        DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)],
        udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
    return await client.RawResolveAsync(request, timeout.Token);
}

static bool IsNetworkFailure(Exception ex) =>
    ex is DnsClientNoResponseException or SocketException or IOException or TimeoutException or OperationCanceledException;

static bool HasRecord(DnsDatagram response, string name, DnsResourceRecordType type) =>
    response is not null && response.RCODE == DnsResponseCode.NoError && response.ParsingException is null &&
    response.Answer.Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && r.Type == type && r.Class == DnsClass.IN);

static bool HasSignature(DnsDatagram response, string name, DnsResourceRecordType type, DnssecAlgorithm algorithm, bool secure = false) =>
    response.Answer.Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && r.Class == DnsClass.IN &&
        (!secure || r.DnssecStatus == DnssecStatus.Secure) &&
        r.RDATA is DnsRRSIGRecordData sig && sig.TypeCovered == type && sig.Algorithm == algorithm &&
        (algorithm != (DnssecAlgorithm)18 || sig.Signature.Length == 2420));

static bool HasMaterial(DnsDatagram[] controls, string name, DnssecAlgorithm algorithm, bool dual)
{
    if (!HasRecord(controls[0], name, DnsResourceRecordType.A) ||
        !HasRecord(controls[1], name, DnsResourceRecordType.DS) ||
        !HasRecord(controls[2], name, DnsResourceRecordType.DNSKEY))
        return false;
    foreach (DnssecAlgorithm alg in dual ? new[] { algorithm, DnssecAlgorithm.ECDSAP256SHA256 } : new[] { algorithm })
    {
        if (!HasSignature(controls[0], name, DnsResourceRecordType.A, alg) ||
            !HasSignature(controls[2], name, DnsResourceRecordType.DNSKEY, alg))
            return false;
        var ds = controls[1].Answer.Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            .Select(r => r.RDATA).OfType<DnsDSRecordData>().Where(d => d.Algorithm == alg &&
                DnsDSRecordData.IsDigestTypeSupported(d.DigestType)).ToArray();
        if (ds.Length == 0 || !controls[2].Answer.Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
            r.RDATA is DnsDNSKEYRecordData key && key.Algorithm == alg &&
            (alg != (DnssecAlgorithm)18 || key.PublicKey.RawPublicKey.Length == 1312) &&
            ds.Any(d => d.KeyTag == key.ComputedKeyTag && key.IsDnsKeyValid(name, d))))
            return false;
    }
    return true;
}

static bool VerifyDowngrade(DnsDatagram[] controls, string name)
{
    var keys = controls[2].Answer.Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
        r.Type == DnsResourceRecordType.DNSKEY).ToArray();
    foreach (var algorithm in new[] { DnssecAlgorithm.ECDSAP256SHA256, (DnssecAlgorithm)18 })
    {
        var ds = controls[1].Answer.Select(r => r.RDATA).OfType<DnsDSRecordData>()
            .Where(d => d.Algorithm == algorithm && DnsDSRecordData.IsDigestTypeSupported(d.DigestType)).ToArray();
        var matched = keys.Where(r => r.RDATA is DnsDNSKEYRecordData key && key.Algorithm == algorithm &&
            ds.Any(d => d.KeyTag == key.ComputedKeyTag && key.IsDnsKeyValid(name, d))).ToArray();
        if (matched.Length == 0)
            return false;
        foreach (var type in new[] { DnsResourceRecordType.A, DnsResourceRecordType.DNSKEY })
        {
            var response = controls[type == DnsResourceRecordType.A ? 0 : 2];
            var rrset = response.Answer.Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
                r.Type == type).ToArray();
            var signatures = response.Answer.Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                .Select(r => r.RDATA).OfType<DnsRRSIGRecordData>()
                .Where(s => s.Algorithm == algorithm && s.TypeCovered == type).ToArray();
            if (rrset.Length == 0 || signatures.Length == 0)
                return false;
            var signingKeys = type == DnsResourceRecordType.DNSKEY ? matched : keys;
            foreach (var signature in signatures)
            {
                bool valid = signature.IsSignatureValid(rrset, signingKeys, out EDnsExtendedDnsErrorCode error);
                if (algorithm == DnssecAlgorithm.ECDSAP256SHA256 ? !valid : valid || error != EDnsExtendedDnsErrorCode.DnssecBogus)
                    return false;
            }
        }
    }
    return true;
}

static bool SecureAnswer(DnsDatagram response, string name, DnssecAlgorithm algorithm) =>
    HasRecord(response, name, DnsResourceRecordType.A) &&
    response.Answer.Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && r.Type == DnsResourceRecordType.A)
        .All(r => r.DnssecStatus == DnssecStatus.Secure) &&
    HasSignature(response, name, DnsResourceRecordType.A, algorithm, true);

static bool HasLocalRejection(DnsClientResponseDnssecValidationException exception, string name,
    DnsResourceRecordType type, DnssecAlgorithm algorithm, bool expired, Evidence evidence)
{
    int depth = 0;
    bool rejected = false;
    for (Exception current = exception; current is not null; current = current.InnerException)
    {
        if (current is not DnsClientResponseDnssecValidationException dns || dns.Response is null)
            continue;
        DnsDatagram response = dns.Response;
        evidence.Save("rejection-" + depth++, response);
        if (!HasRecord(response, name, type) || !HasSignature(response, name, type, algorithm))
            continue;
        var records = response.Answer.Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && r.Type == type).ToArray();
        if (records.All(r => r.DnssecStatus == DnssecStatus.Bogus) &&
            response.DnsClientExtendedErrors.Any(e => expired
                ? e.InfoCode == EDnsExtendedDnsErrorCode.SignatureExpired
                : e.InfoCode == EDnsExtendedDnsErrorCode.DnssecBogus))
            rejected = true;
    }
    return rejected;
}

sealed class Evidence(string directory)
{
    private int sequence;
    public List<DnsDatagram> Observed { get; } = new();
    public bool HasUsableUpstream => Observed.Any(r => r.RCODE == DnsResponseCode.NoError && r.Answer.Count > 0) &&
        !Observed.Any(r => r.RCODE == DnsResponseCode.ServerFailure || r.RCODE == DnsResponseCode.Refused || r.ParsingException is not null);

    public void SaveException(string label, Exception exception)
    {
        int id = Interlocked.Increment(ref sequence);
        File.WriteAllText(Path.Combine(directory, $"{id:D3}-{label}.txt"), exception.ToString());
        int depth = 0;
        for (Exception current = exception; current is not null; current = current.InnerException)
        {
            if (current is DnsClientResponseDnssecValidationException validation && validation.Response is not null)
                Save(label + "-nested-" + depth, validation.Response);
            depth++;
        }
    }

    public void Save(string label, DnsDatagram response)
    {
        if (response is null)
            return;
        int id = Interlocked.Increment(ref sequence);
        string file = Path.Combine(directory, $"{id:D3}-{label}");
        using MemoryStream wire = new();
        response.WriteTo(wire);
        File.WriteAllBytes(file + ".dns", wire.ToArray());
        var metadata = new
        {
            rcode = response.RCODE.ToString(), ad = response.AuthenticData, cd = response.CheckingDisabled,
            question = response.Question.Select(q => q.ToString()).ToArray(),
            protocol = response.Metadata?.Protocol.ToString(), server = response.Metadata?.NameServer?.ToString(),
            localErrors = response.DnsClientExtendedErrors.Select(e => e.InfoCode.ToString()).ToArray(),
            parsingException = response.ParsingException?.ToString(),
            answer = response.Answer.Select(r => new { r.Name, type = r.Type.ToString(), status = r.DnssecStatus.ToString() }).ToArray()
        };
        File.WriteAllText(file + ".json", JsonSerializer.Serialize(metadata));
    }
}

// Delegate every cache operation without changing its inputs, result or policy.
sealed class ObservedCache(Evidence evidence) : IDnsCache
{
    private readonly DnsCache cache = new();

    public async Task<DnsDatagram> QueryAsync(DnsDatagram request, bool serveStale = false,
        bool findClosestNameServers = false, bool resetExpiry = false)
    {
        evidence.Save("cache-query", request);
        var response = await cache.QueryAsync(request, serveStale, findClosestNameServers, resetExpiry);
        evidence.Save("cache-hit", response);
        return response;
    }

    public void CacheResponse(DnsDatagram response, bool isDnssecBadCache = false, string zoneCut = null)
    {
        evidence.Save(isDnssecBadCache ? "cache-store-bogus" : "cache-store", response);
        cache.CacheResponse(response, isDnssecBadCache, zoneCut);
    }
}

sealed class ObservedClient(IPAddress address, Evidence evidence) : DnsClient(address)
{
    protected override Task<DnsDatagram> InternalResolveAsync(DnsDatagram request,
        Func<DnsDatagram, CancellationToken, Task<DnsDatagram>> getValidatedResponseAsync = null,
        bool doNotReorderNameServers = false, ResolverContext context = null, CancellationToken cancellationToken = default)
    {
        if (!request.RecursionDesired || !request.DnssecOk || !request.CheckingDisabled)
            throw new InvalidOperationException("Forwarding validation must request RD=1, DO=1, CD=1.");
        evidence.Save("request", request);
        return base.InternalResolveAsync(request, async (response, token) =>
        {
            evidence.Observed.Add(response);
            evidence.Save("upstream", response);
            return getValidatedResponseAsync is null ? response : await getValidatedResponseAsync(response, token);
        }, doNotReorderNameServers, context, cancellationToken);
    }
}
