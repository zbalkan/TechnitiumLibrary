using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

string profile = args[0];
string fixtures = args[1];
string output = args[2];
List<object> results = new();
int failures = 0;
bool negative = args.Length == 4 && args[3] == "negative";
int expectedCases = negative ? 8 : 57;
HashSet<string> executedIds = new(StringComparer.Ordinal);
const DnssecAlgorithm Ml = DnssecAlgorithm.MLDSA44;
const DnssecAlgorithm Classical = DnssecAlgorithm.ECDSAP256SHA256;

void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

DnsDSRecordData LoadDS(string zoneFile)
{
    string[] fields = File.ReadAllText(Path.Combine(fixtures, zoneFile + ".ds"))
        .Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
    int index = Array.IndexOf(fields, "DS");
    Require(index >= 0 && fields.Length >= index + 5, "Invalid BIND DS fixture.");
    return new DnsDSRecordData(ushort.Parse(fields[index + 1]), (DnssecAlgorithm)byte.Parse(fields[index + 2]),
        (DnssecDigestType)byte.Parse(fields[index + 3]), Convert.FromHexString(string.Concat(fields.Skip(index + 4))));
}

DnsDSRecordData rootDS = LoadDS("root");
Require(rootDS.Algorithm == (profile == "pure" ? Ml : Classical), "Incorrect root algorithm.");
Require(rootDS.DigestType == DnssecDigestType.SHA256 && rootDS.Digest.Length == 32, "Incorrect root DS digest.");

// Install the fixture inputs before DnsClient's static constructor can start its background reload.
// Both the background reload and the awaited explicit reload must see the same local hints.
string libraryDirectory = Path.GetDirectoryName(typeof(DnsClient).Assembly.Location);
Require(libraryDirectory == Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory), "Expected dedicated integration build output.");
string rootHintsFile = Path.Combine(libraryDirectory, "named.root");
string rootAnchorsFile = Path.Combine(libraryDirectory, "root-anchors.xml");
File.WriteAllText(rootHintsFile, ". 300 IN NS root.\nroot. 300 IN A 192.0.2.53\n");
File.WriteAllText(rootAnchorsFile, $"<TrustAnchor><Zone>.</Zone><KeyDigest><KeyTag>{rootDS.KeyTag}</KeyTag><Algorithm>{(byte)rootDS.Algorithm}</Algorithm><DigestType>{(byte)rootDS.DigestType}</DigestType><Digest>{Convert.ToHexString(rootDS.Digest)}</Digest></KeyDigest></TrustAnchor>");
await DnsClient.ReloadRootHintsAsync();
DnsClient.ReloadRootTrustAnchors();
File.Copy(rootHintsFile, Path.Combine(Path.GetDirectoryName(output), "local-root-hints.txt"), true);
File.Copy(rootAnchorsFile, Path.Combine(Path.GetDirectoryName(output), "local-root-anchors.xml"), true);

async Task Check(string id, Func<Task> test)
{
    Require(executedIds.Add(id), "Duplicate scenario: " + id);
    try
    {
        await test();
        results.Add(new { id, outcome = "pass", utc = DateTimeOffset.UtcNow });
        Console.WriteLine("PASS " + id);
    }
    catch (Exception ex)
    {
        failures++;
        results.Add(new { id, outcome = "fail", utc = DateTimeOffset.UtcNow, diagnostic = ex.ToString() });
        Console.Error.WriteLine("FAIL " + id + ": " + ex);
    }
}

async Task<DnsDatagram> Resolve(string name, DnsResourceRecordType type, DnsCache cache = null,
    ushort udp = 1232, List<DnsDatagram> trace = null)
{
    using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
    return await DnsClient.RecursiveResolveAsync(new DnsQuestionRecord(name, type, DnsClass.IN),
        cache ?? new DnsCache(), udpPayloadSize: udp, dnssecValidation: true, retries: 1,
        timeout: 2000, concurrency: 1, rawResponses: trace, cancellationToken: timeout.Token);
}

bool HasSignature(IEnumerable<DnsResourceRecord> records, string owner, DnsResourceRecordType type, DnssecAlgorithm algorithm) =>
    records.Any(r => r.Type == DnsResourceRecordType.RRSIG && r.Name.Equals(owner, StringComparison.OrdinalIgnoreCase) &&
        r.DnssecStatus == DnssecStatus.Secure && r.RDATA is DnsRRSIGRecordData sig && sig.TypeCovered == type && sig.Algorithm == algorithm);

DnsResourceRecord[] Secure(DnsDatagram response, string name, DnsResourceRecordType type, DnssecAlgorithm algorithm)
{
    Require(response.RCODE == DnsResponseCode.NoError, "Unexpected RCODE: " + response.RCODE);
    DnsResourceRecord[] records = response.Answer.Where(r => r.Type == type && r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToArray();
    Require(records.Length > 0 && records.All(r => r.DnssecStatus == DnssecStatus.Secure), "Expected authenticated RRset.");
    Require(HasSignature(response.Answer, name, type, algorithm), "Expected authenticated algorithm " + algorithm);
    return records;
}

void Addresses(DnsDatagram response, string name, DnssecAlgorithm algorithm, params string[] expected)
{
    var records = Secure(response, name, DnsResourceRecordType.A, algorithm);
    Require(records.Select(r => ((DnsARecordData)r.RDATA).Address.ToString()).Order().SequenceEqual(expected.Order()), "Incorrect A RRset.");
}

async Task Denial(string zone, bool nsec3, string relative, DnsResourceRecordType type, bool nx)
{
    string name = relative + "." + zone;
    DnsDatagram response = await Resolve(name, type);
    Require(response.RCODE == (nx ? DnsResponseCode.NxDomain : DnsResponseCode.NoError), "Incorrect denial RCODE.");
    Require(!response.Answer.Any(r => r.Type == type), "Unexpected requested RRset.");
    DnsResourceRecordType proofType = nsec3 ? DnsResourceRecordType.NSEC3 : DnsResourceRecordType.NSEC;
    var proofs = response.Authority.Where(r => r.Type == proofType).ToArray();
    Require(proofs.Length > 0 && proofs.All(r => r.DnssecStatus == DnssecStatus.Secure &&
        HasSignature(response.Authority, r.Name, proofType, Ml)), "Missing authenticated denial evidence.");
}

async Task RejectAnswer(string name, EDnsExtendedDnsErrorCode expectedError, bool mlPresent, bool classicalPresent)
{
    try
    {
        await Resolve(name, DnsResourceRecordType.A);
        throw new InvalidOperationException("Expected DNSSEC rejection for " + name);
    }
    catch (DnsClientResponseDnssecValidationException ex)
    {
        DnsDatagram response = ex.Response;
        Require(response.RCODE == DnsResponseCode.NoError && response.Question.Count == 1 &&
            response.Question[0].Name == name && response.Question[0].Type == DnsResourceRecordType.A,
            "Rejection was not associated with the intended answer.");
        var records = response.Answer.Where(r => r.Name == name && r.Type == DnsResourceRecordType.A).ToArray();
        Require(records.Length == 2 && records.All(r => r.DnssecStatus == DnssecStatus.Bogus) &&
            records.Select(r => ((DnsARecordData)r.RDATA).Address.ToString()).Order().SequenceEqual(new[] { "192.0.2.10", "192.0.2.11" }),
            "The intended A RRset was not rejected.");
        var signatures = response.Answer.Where(r => r.Name == name && r.RDATA is DnsRRSIGRecordData sig &&
            sig.TypeCovered == DnsResourceRecordType.A).Select(r => (DnsRRSIGRecordData)r.RDATA).ToArray();
        Require(signatures.Any(sig => sig.Algorithm == Ml) == mlPresent &&
            signatures.Any(sig => sig.Algorithm == Classical) == classicalPresent,
            "Authority did not serve the expected signature snapshot.");
        Require(response.DnsClientExtendedErrors.Any(e => e.InfoCode == expectedError),
            "Unexpected DNSSEC failure diagnostic: " + ex.Message);
        Console.WriteLine($"Expected rejection {name}: {expectedError}; {ex.Message}");
    }
}

async Task AcceptMixedAnswer(string name, bool classicalPresent)
{
    List<DnsDatagram> trace = new();
    DnsDatagram response = await Resolve(name, DnsResourceRecordType.A, trace: trace);
    Addresses(response, name, Ml, "192.0.2.10", "192.0.2.11");
    DnsDatagram wire = trace.Last(r => r.Question.Count == 1 && r.Question[0].Name == name &&
        r.Question[0].Type == DnsResourceRecordType.A && r.Answer.Any(a => a.Name == name && a.Type == DnsResourceRecordType.A));
    var signatures = wire.Answer.Where(r => r.Name == name && r.RDATA is DnsRRSIGRecordData sig &&
        sig.TypeCovered == DnsResourceRecordType.A).Select(r => (DnsRRSIGRecordData)r.RDATA).ToArray();
    Require(signatures.Count(sig => sig.Algorithm == Ml) == 1 &&
        signatures.Count(sig => sig.Algorithm == Classical) == (classicalPresent ? 1 : 0),
        "Authority did not serve the expected mixed signature snapshot.");
    if (classicalPresent)
    {
        var keys = Secure(await Resolve("dual.test", DnsResourceRecordType.DNSKEY), "dual.test", DnsResourceRecordType.DNSKEY, Ml);
        var rrset = wire.Answer.Where(r => r.Name == name && r.Type == DnsResourceRecordType.A).ToArray();
        DnsRRSIGRecordData classical = signatures.Single(sig => sig.Algorithm == Classical);
        Require(!classical.IsSignatureValid(rrset, keys, out EDnsExtendedDnsErrorCode error) &&
            error == EDnsExtendedDnsErrorCode.DnssecBogus, "Expected independently generated classical signature to fail after corruption.");
    }
}

async Task RejectDnsKeys(string zone, int keyCount, EDnsExtendedDnsErrorCode expectedError, bool mlPresent)
{
    DnssecAlgorithm parentAlgorithm = profile == "pure" ? Ml : Classical;
    var ds = Secure(await Resolve(zone, DnsResourceRecordType.DS), zone, DnsResourceRecordType.DS, parentAlgorithm);
    Require(ds.Any(r => r.RDATA is DnsDSRecordData data && data.Algorithm == Ml),
        "Expected authenticated ML-DSA DS.");
    try
    {
        await Resolve(zone, DnsResourceRecordType.DNSKEY);
        throw new InvalidOperationException("Expected DNSKEY authentication rejection for " + zone);
    }
    catch (DnsClientResponseDnssecValidationException ex)
    {
        DnsDatagram response = ex.Response;
        Require(response.RCODE == DnsResponseCode.NoError && response.Question.Count == 1 &&
            response.Question[0].Name == zone && response.Question[0].Type == DnsResourceRecordType.DNSKEY,
            "Rejection was not associated with the intended DNSKEY response.");
        var keys = response.Answer.Where(r => r.Name == zone && r.Type == DnsResourceRecordType.DNSKEY).ToArray();
        Require(keys.Length == keyCount && keys.All(r => r.DnssecStatus == DnssecStatus.Bogus) &&
            keys.Count(r => ((DnsDNSKEYRecordData)r.RDATA).Algorithm == Ml) == 2,
            "Expected the intended DNSKEY RRset to be rejected.");
        var signatures = response.Answer.Where(r => r.Name == zone && r.RDATA is DnsRRSIGRecordData sig &&
            sig.TypeCovered == DnsResourceRecordType.DNSKEY).Select(r => (DnsRRSIGRecordData)r.RDATA).ToArray();
        Require(signatures.Any(sig => sig.Algorithm == Ml) == mlPresent &&
            signatures.Any(sig => sig.Algorithm == Classical) == !mlPresent,
            "Incorrect DNSKEY signature snapshot.");
        if (mlPresent)
        {
            var mlDS = ds.Select(r => (DnsDSRecordData)r.RDATA).Single(r => r.Algorithm == Ml);
            var matched = keys.Where(r => r.RDATA is DnsDNSKEYRecordData key &&
                key.Algorithm == Ml && key.ComputedKeyTag == mlDS.KeyTag && key.IsDnsKeyValid(zone, mlDS)).ToArray();
            Require(matched.Length == 1 && signatures.Length == 1 && signatures[0].KeyTag == mlDS.KeyTag,
                "Expected only the corrupted DS-matched ML-DSA signature.");
            Require(!signatures[0].IsSignatureValid(keys, matched, out EDnsExtendedDnsErrorCode error) &&
                error == EDnsExtendedDnsErrorCode.DnssecBogus, "Expected cryptographic failure of the DS-matched signature.");
        }
        else
        {
            var classicalDS = ds.Select(r => (DnsDSRecordData)r.RDATA).Single(r => r.Algorithm == Classical);
            var classicalKeys = keys.Where(r => r.RDATA is DnsDNSKEYRecordData key &&
                key.Algorithm == Classical && key.ComputedKeyTag == classicalDS.KeyTag).ToArray();
            Require(classicalKeys.Length == 1 && signatures.Any(sig => sig.Algorithm == Classical &&
                sig.IsSignatureValid(keys, classicalKeys, out _)), "Retained classical DNSKEY signature did not verify.");
        }
        Require(response.DnsClientExtendedErrors.Any(e => e.InfoCode == expectedError),
            "Unexpected DNSKEY failure diagnostic: " + ex.Message);
        Console.WriteLine($"Expected DNSKEY rejection {zone}: {expectedError}; {ex.Message}");
    }
}

async Task ClassicalDelegationWithMlKeys(bool mlSignaturePresent)
{
    const string zone = "classicalds.example";
    const string name = "www." + zone;
    var ds = Secure(await Resolve(zone, DnsResourceRecordType.DS), zone, DnsResourceRecordType.DS, Ml);
    Require(ds.Length == 1 && ds[0].RDATA is DnsDSRecordData delegation &&
        delegation.Algorithm == Classical && delegation.DigestType == DnssecDigestType.SHA256,
        "Expected an ML-DSA-authenticated classical-only DS RRset.");
    var keys = Secure(await Resolve(zone, DnsResourceRecordType.DNSKEY), zone, DnsResourceRecordType.DNSKEY, Classical);
    Require(keys.Length == 4 && keys.Count(r => ((DnsDNSKEYRecordData)r.RDATA).Algorithm == Ml) == 2 &&
        keys.Count(r => ((DnsDNSKEYRecordData)r.RDATA).Algorithm == Classical) == 2,
        "Expected both ML-DSA and classical DNSKEYs.");
    var classicalDS = (DnsDSRecordData)ds[0].RDATA;
    Require(keys.Any(r => r.RDATA is DnsDNSKEYRecordData key && key.Algorithm == Classical &&
        key.ComputedKeyTag == classicalDS.KeyTag && key.IsDnsKeyValid(zone, classicalDS)),
        "Expected an authenticated classical DS-matched DNSKEY.");
    List<DnsDatagram> trace = new();
    DnsDatagram response = await Resolve(name, DnsResourceRecordType.A, trace: trace);
    Addresses(response, name, Classical, "192.0.2.10", "192.0.2.11");
    DnsDatagram wire = trace.Last(r => r.Question.Count == 1 && r.Question[0].Name == name &&
        r.Question[0].Type == DnsResourceRecordType.A && r.Answer.Any(a => a.Name == name && a.Type == DnsResourceRecordType.A));
    var signatures = wire.Answer.Where(r => r.Name == name && r.RDATA is DnsRRSIGRecordData sig &&
        sig.TypeCovered == DnsResourceRecordType.A).Select(r => (DnsRRSIGRecordData)r.RDATA).ToArray();
    Require(signatures.Count(sig => sig.Algorithm == Classical) == 1 &&
        signatures.Count(sig => sig.Algorithm == Ml) == (mlSignaturePresent ? 1 : 0),
        "Authority did not serve the expected classical delegation snapshot.");
}

// Replay only independently authenticated BIND material. The TCP listener is
// unprivileged, ephemeral and confined to the existing isolated namespace.
async Task ReplayWildcard(string zone)
{
    string name = "random.wild." + zone;
    DnsDatagram original = await Resolve(name, DnsResourceRecordType.A);
    Addresses(original, name, Ml, "192.0.2.30");
    DnsDatagram dnskeys = await Resolve(zone, DnsResourceRecordType.DNSKEY);
    var keys = Secure(dnskeys, zone, DnsResourceRecordType.DNSKEY, Ml);
    var answer = original.Answer.Where(r => r.Type == DnsResourceRecordType.A).ToArray();
    var signature = original.Answer.Single(r => r.RDATA is DnsRRSIGRecordData sig &&
        sig.TypeCovered == DnsResourceRecordType.A && sig.Algorithm == Ml);
    Require(DnsRRSIGRecordData.IsWildcard(signature) &&
        ((DnsRRSIGRecordData)signature.RDATA).IsSignatureValid(answer, keys, out _),
        "Expected a cryptographically valid BIND wildcard signature.");
    Require(original.Authority.Any(r => r.Type is DnsResourceRecordType.NSEC or DnsResourceRecordType.NSEC3),
        "Original BIND response must contain denial evidence.");
    var withoutProof = original.Authority.Where(r =>
        r.Type is not (DnsResourceRecordType.NSEC or DnsResourceRecordType.NSEC3) &&
        !(r.RDATA is DnsRRSIGRecordData sig && sig.TypeCovered is DnsResourceRecordType.NSEC or DnsResourceRecordType.NSEC3)).ToArray();

    foreach (bool omit in new[] { false, true })
    {
        using CancellationTokenSource stop = new(TimeSpan.FromSeconds(30));
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int answerQueries = 0;
        int keyQueries = 0;
        List<Task> connections = new();

        async Task Serve(TcpClient connection)
        {
            using (connection)
            using (NetworkStream stream = connection.GetStream())
            {
                try
                {
                    while (!stop.IsCancellationRequested)
                    {
                        DnsDatagram request = await DnsDatagram.ReadFromTcpAsync(stream, cancellationToken: stop.Token);
                        DnsQuestionRecord question = request.Question.Single();
                        DnsDatagram source;
                        if (question.Name == name && question.Type == DnsResourceRecordType.A)
                        {
                            Interlocked.Increment(ref answerQueries);
                            source = original;
                        }
                        else if (question.Name == zone && question.Type == DnsResourceRecordType.DNSKEY)
                        {
                            Interlocked.Increment(ref keyQueries);
                            source = dnskeys;
                        }
                        else
                            throw new InvalidOperationException("Unexpected replay question: " + question);
                        DnsDatagram response = new(request.Identifier, true, DnsOpcode.StandardQuery, true, false,
                            request.RecursionDesired, false, false, request.CheckingDisabled, source.RCODE, request.Question,
                            source.Answer, omit && source == original ? withoutProof : source.Authority,
                            udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                        using MemoryStream evidence = new();
                        response.WriteTo(evidence);
                        File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(output),
                            $"replay-{zone}-{(omit ? "omitted" : "intact")}-{question.Type}.dns"), evidence.ToArray());
                        await response.WriteToTcpAsync(stream, cancellationToken: stop.Token);
                    }
                }
                catch (EndOfStreamException) { }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            }
        }

        async Task Accept()
        {
            try
            {
                while (!stop.IsCancellationRequested)
                    connections.Add(Serve(await listener.AcceptTcpClientAsync(stop.Token)));
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }

        Task server = Accept();
        try
        {
            DnsClient client = new(new NameServerAddress(listener.LocalEndpoint, DnsTransportProtocol.Tcp))
            { DnssecValidation = true, Timeout = 2000, Retries = 1, Concurrency = 1 };
            client.AddTrustAnchor(zone, LoadDS(zone.Split('.')[0]));
            try
            {
                DnsDatagram response = await client.ResolveAsync(new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN), stop.Token);
                Require(!omit, "Wildcard without denial proof was accepted.");
                Addresses(response, name, Ml, "192.0.2.30");
            }
            catch (DnsClientResponseDnssecValidationException ex) when (omit)
            {
                DnsDatagram response = ex.Response;
                Require(response.Question.Count == 1 && response.Question[0].Name == name &&
                    response.Question[0].Type == DnsResourceRecordType.A, "Wrong rejected question.");
                Addresses(response, name, Ml, "192.0.2.30");
                Require(!response.Authority.Any(r => r.Type is DnsResourceRecordType.NSEC or DnsResourceRecordType.NSEC3),
                    "Denial evidence was not removed.");
                Require(response.DnsClientExtendedErrors.Any(e => e.InfoCode == EDnsExtendedDnsErrorCode.NSECMissing),
                    "Expected missing wildcard denial diagnostic: " + ex.Message);
                Console.WriteLine("Expected wildcard rejection: " + ex.Message);
            }
            Require(answerQueries > 0 && keyQueries > 0, "Replay did not serve both answer and DNSKEY evidence.");
        }
        finally
        {
            stop.Cancel();
            await server;
            listener.Stop();
            await Task.WhenAll(connections);
        }
    }
}

// Encode a single RR without using an algorithm-specific public-key
// constructor, which would prevent malformed DNSKEY material reaching the parser.
DnsDatagram ParseSingleRecord(DnsResourceRecordType type, byte[] rdata, string evidenceId)
{
    using MemoryStream wire = new();
    wire.Write(Convert.FromHexString("000084000000000100000000"));
    wire.WriteByte(0); // root owner
    Span<byte> header = stackalloc byte[10];
    BinaryPrimitives.WriteUInt16BigEndian(header, (ushort)type);
    BinaryPrimitives.WriteUInt16BigEndian(header[2..], (ushort)DnsClass.IN);
    BinaryPrimitives.WriteUInt32BigEndian(header[4..], 300);
    BinaryPrimitives.WriteUInt16BigEndian(header[8..], checked((ushort)rdata.Length));
    wire.Write(header);
    wire.Write(rdata);
    File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(output), evidenceId + ".dns"), wire.ToArray());
    wire.Position = 0;
    return DnsDatagram.ReadFrom(wire);
}

async Task MalformedWire(string id, int delta, bool key)
{
    const string zone = "nsec.test";
    const string name = "www." + zone;
    DnsDatagram keyResponse = await Resolve(zone, DnsResourceRecordType.DNSKEY);
    var keys = Secure(keyResponse, zone, DnsResourceRecordType.DNSKEY, Ml);
    if (key)
    {
        // Use an independently generated, authenticated BIND DNSKEY signature
        // and the actual signing key as a positive cryptographic control.
        var keySignature = keyResponse.Answer.Where(r => r.DnssecStatus == DnssecStatus.Secure)
            .Select(r => r.RDATA).OfType<DnsRRSIGRecordData>()
            .First(s => s.TypeCovered == DnsResourceRecordType.DNSKEY && s.Algorithm == Ml);
        Require(DnsRRSIGRecordData.TryGetRRSetHash(keySignature, keys, out byte[] input, out _),
            "Could not reconstruct the BIND DNSKEY signing input.");
        var original = keys.Select(r => (DnsDNSKEYRecordData)r.RDATA)
            .First(k => k.Algorithm == Ml && k.ComputedKeyTag == keySignature.KeyTag &&
                k.PublicKey.IsSignatureValid(input, keySignature.Signature, default));
        byte[] raw = new byte[4 + 1312 + delta];
        BinaryPrimitives.WriteUInt16BigEndian(raw, (ushort)original.Flags);
        raw[2] = original.Protocol;
        raw[3] = (byte)Ml;
        original.PublicKey.RawPublicKey.AsSpan(0, Math.Min(1312, 1312 + delta)).CopyTo(raw.AsSpan(4));
        DnsDatagram parsed = ParseSingleRecord(DnsResourceRecordType.DNSKEY, raw, id);
        Require(parsed.ParsingException is null && parsed.Answer.Count == 1,
            "Structurally complete malformed DNSKEY was not decoded.");
        var receivedKey = (DnsDNSKEYRecordData)parsed.Answer.Single().RDATA;
        Require(receivedKey.Algorithm == Ml && receivedKey.PublicKey.IsAlgorithmSupported &&
            receivedKey.Flags == original.Flags && receivedKey.Protocol == original.Protocol &&
            receivedKey.PublicKey.RawPublicKey.SequenceEqual(raw[4..]),
            "Decoded DNSKEY did not preserve the received bytes or algorithm support.");
        using MemoryStream roundTrip = new();
        receivedKey.WriteTo(roundTrip);
        byte[] encoded = roundTrip.ToArray();
        Require(encoded.Length == raw.Length + 2 &&
            BinaryPrimitives.ReadUInt16BigEndian(encoded) == raw.Length &&
            encoded.AsSpan(2).SequenceEqual(raw), "Malformed DNSKEY RDATA changed during serialization.");
        Require(!receivedKey.PublicKey.IsSignatureValid(input, keySignature.Signature, default),
            "Malformed ML-DSA key authenticated an independently generated signature.");
        return;
    }
    DnsDatagram originalAnswer = await Resolve(name, DnsResourceRecordType.A);
    Addresses(originalAnswer, name, Ml, "192.0.2.10", "192.0.2.11");
    var rrset = originalAnswer.Answer.Where(r => r.Name == name && r.Type == DnsResourceRecordType.A).ToArray();
    var sig = originalAnswer.Answer.Select(r => r.RDATA).OfType<DnsRRSIGRecordData>()
        .Single(r => r.TypeCovered == DnsResourceRecordType.A && r.Algorithm == Ml);
    Require(sig.IsSignatureValid(rrset, keys, out _), "Original signature must verify.");
    byte[] modified = new byte[sig.Signature.Length + delta];
    sig.Signature.AsSpan(0, Math.Min(sig.Signature.Length, modified.Length)).CopyTo(modified);
    if (delta == 0)
        modified[0] ^= 1;
    // Serialize the modified signature with the existing DNS record writer.
    var record = new DnsResourceRecord(name, DnsResourceRecordType.RRSIG, DnsClass.IN, 300,
        new DnsRRSIGRecordData(sig.TypeCovered, sig.Algorithm, sig.Labels, sig.OriginalTtl,
            sig.SignatureExpiration, sig.SignatureInception, sig.KeyTag, sig.SignersName, modified));
    DnsDatagram packet = new(0, true, DnsOpcode.StandardQuery, true, false, false, false, false, false,
        DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [.. rrset, record]);
    using MemoryStream stream = new();
    packet.WriteTo(stream);
    File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(output), id + ".dns"), stream.ToArray());
    stream.Position = 0;
    DnsDatagram parsedSignature = DnsDatagram.ReadFrom(stream);
    Require(parsedSignature.ParsingException is null, "Expected structurally valid RRSIG wire encoding.");
    var received = parsedSignature.Answer.Select(r => r.RDATA).OfType<DnsRRSIGRecordData>().Single();
    Require(received.Signature.SequenceEqual(modified), "Incorrect received signature bytes.");
    Require(!received.IsSignatureValid(parsedSignature.Answer.Where(r => r.Type == DnsResourceRecordType.A).ToArray(), keys, out _),
        "Malformed or corrupted ML-DSA signature authenticated.");
}

if (negative)
{
    await Check("NEG01 modified ML-DSA answer signature", () => RejectAnswer("www.nsec.test", EDnsExtendedDnsErrorCode.DnssecBogus, true, false));
    await Check("NEG02 missing ML-DSA answer signature", () => RejectAnswer("missing.nsec.test", EDnsExtendedDnsErrorCode.RRSIGsMissing, false, false));
    await Check("NEG04 classical-only answer under ML-DSA requirement", () => RejectAnswer("www.dual.test", EDnsExtendedDnsErrorCode.RRSIGsMissing, false, true));
    await Check("NEG05 valid ML-DSA with invalid classical signature", () => AcceptMixedAnswer("badclassical.dual.test", true));
    await Check("NEG06 valid ML-DSA without classical signature", () => AcceptMixedAnswer("mlonly.dual.test", false));
    await Check("NEG03 corrupted DS-matched ML-DSA DNSKEY signature", () => RejectDnsKeys("nsec3.test", 2, EDnsExtendedDnsErrorCode.DnssecBogus, true));
    await Check("NEG07 missing ML-DSA DNSKEY authentication", () => RejectDnsKeys("keydual.test", 4, EDnsExtendedDnsErrorCode.RRSIGsMissing, false));
    await Check("NEG09 classical-only DS with ML-DSA DNSKEYs and classical-only answer", () => ClassicalDelegationWithMlKeys(false));
    return Complete();
}

await Check("root DNSKEY", async () =>
{
    var records = Secure(await Resolve("", DnsResourceRecordType.DNSKEY), "", DnsResourceRecordType.DNSKEY, rootDS.Algorithm);
    Require(records.Length == 2, "Expected two root keys.");
});
await Check("ML-DSA child DS", async () =>
{
    DnssecAlgorithm parentAlgorithm = profile == "pure" ? Ml : Classical;
    var records = Secure(await Resolve("nsec.test", DnsResourceRecordType.DS), "nsec.test", DnsResourceRecordType.DS, parentAlgorithm);
    Require(records.Length == 1 && ((DnsDSRecordData)records[0].RDATA).Algorithm == Ml &&
        ((DnsDSRecordData)records[0].RDATA).DigestType == DnssecDigestType.SHA256, "Incorrect BIND delegation.");
});
await Check("ML-DSA child DNSKEY", async () =>
{
    var records = Secure(await Resolve("nsec.test", DnsResourceRecordType.DNSKEY), "nsec.test", DnsResourceRecordType.DNSKEY, Ml);
    Require(records.Length == 2 && records.All(r => ((DnsDNSKEYRecordData)r.RDATA).Algorithm == Ml &&
        ((DnsDNSKEYRecordData)r.RDATA).PublicKey.RawPublicKey.Length == 1312), "Incorrect ML-DSA DNSKEY dimensions.");
});
foreach (var fixture in new[] { (Zone: "nsec3.test", Count: 2), (Zone: "keydual.test", Count: 4) })
    await Check("DNSKEY negative fixture baseline " + fixture.Zone, async () =>
    {
        var records = Secure(await Resolve(fixture.Zone, DnsResourceRecordType.DNSKEY), fixture.Zone, DnsResourceRecordType.DNSKEY, Ml);
        Require(records.Length == fixture.Count, "Incorrect baseline DNSKEY count.");
    });
foreach (string zone in new[] { "nsec.test", "nsec3.test", "dual.test", "legacy.example" })
{
    await Check("A " + zone, async () => Addresses(await Resolve("www." + zone, DnsResourceRecordType.A), "www." + zone,
        zone == "legacy.example" ? Classical : Ml, "192.0.2.10", "192.0.2.11"));
}
foreach (string name in new[] { "missing.nsec.test", "badclassical.dual.test", "mlonly.dual.test" })
    await Check("negative fixture baseline " + name, async () =>
        Addresses(await Resolve(name, DnsResourceRecordType.A), name, Ml, "192.0.2.10", "192.0.2.11"));
await Check("NEG09 mixed DNSKEY classical DS baseline", () => ClassicalDelegationWithMlKeys(true));
await Check("unsigned delegation", async () =>
{
    DnsDatagram response = await Resolve("www.unsigned.example", DnsResourceRecordType.A);
    var records = response.Answer.Where(r => r.Type == DnsResourceRecordType.A).ToArray();
    Require(response.RCODE == DnsResponseCode.NoError && records.Length == 2 &&
        records.All(r => r.DnssecStatus == DnssecStatus.Insecure), "Expected authenticated insecure delegation.");
    Require(records.Select(r => ((DnsARecordData)r.RDATA).Address.ToString()).Order().SequenceEqual(new[] { "192.0.2.10", "192.0.2.11" }), "Incorrect unsigned data.");
});
await Check("AAAA", async () =>
{
    var records = Secure(await Resolve("www.nsec.test", DnsResourceRecordType.AAAA), "www.nsec.test", DnsResourceRecordType.AAAA, Ml);
    Require(records.Length == 1 && ((DnsAAAARecordData)records[0].RDATA).Address.Equals(IPAddress.Parse("2001:db8::10")), "Incorrect AAAA.");
});
await Check("MX", async () =>
{
    var records = Secure(await Resolve("nsec.test", DnsResourceRecordType.MX), "nsec.test", DnsResourceRecordType.MX, Ml);
    Require(records.Length == 1 && records[0].RDATA is DnsMXRecordData mx && mx.Preference == 10 && mx.Exchange == "mail.nsec.test", "Incorrect MX.");
});
await Check("TXT", async () =>
{
    var records = Secure(await Resolve("text.nsec.test", DnsResourceRecordType.TXT), "text.nsec.test", DnsResourceRecordType.TXT, Ml);
    Require(records.Length == 1 && ((DnsTXTRecordData)records[0].RDATA).GetText() == "qualification", "Incorrect TXT.");
});
foreach (bool nsec3 in new[] { false, true })
{
    string zone = nsec3 ? "nsec3.test" : "nsec.test";
    foreach (var scenario in new (string Name, DnsResourceRecordType Type, bool Nx)[]
    {
        ("nonexistent", DnsResourceRecordType.A, true),
        ("text", DnsResourceRecordType.A, false),
        ("deep", DnsResourceRecordType.A, false),
        ("random.wild", DnsResourceRecordType.AAAA, false),
        ("exact.wild", DnsResourceRecordType.A, false),
        ("wild", DnsResourceRecordType.A, false)
    })
        await Check(zone + " denial " + scenario.Name + " " + scenario.Type, () => Denial(zone, nsec3, scenario.Name, scenario.Type, scenario.Nx));
    await Check(zone + " wildcard", async () =>
    {
        string name = "random.wild." + zone;
        DnsDatagram response = await Resolve(name, DnsResourceRecordType.A);
        Addresses(response, name, Ml, "192.0.2.30");
        var proofType = nsec3 ? DnsResourceRecordType.NSEC3 : DnsResourceRecordType.NSEC;
        Require(response.Authority.Any(r => r.Type == proofType && r.DnssecStatus == DnssecStatus.Secure &&
            HasSignature(response.Authority, r.Name, proofType, Ml)), "Missing authenticated wildcard denial.");
    });
}
foreach (var cross in new (string Source, string Target, DnssecAlgorithm SourceAlgorithm, DnssecAlgorithm TargetAlgorithm, string[] Addresses)[]
{
    ("alias.nsec.test", "www.legacy.example", Ml, Classical, ["192.0.2.10", "192.0.2.11"]),
    ("alias.legacy.example", "random.wild.nsec.test", Classical, Ml, ["192.0.2.30"])
})
    await Check("CNAME " + cross.Source, async () =>
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
        DnsDatagram response = await DnsClient.RecursiveResolveQueryAsync(new DnsQuestionRecord(cross.Source, DnsResourceRecordType.A, DnsClass.IN),
            new DnsCache(), dnssecValidation: true, retries: 1, timeout: 2000, concurrency: 1, cancellationToken: timeout.Token);
        var aliases = Secure(response, cross.Source, DnsResourceRecordType.CNAME, cross.SourceAlgorithm);
        Require(aliases.Length == 1 && ((DnsCNAMERecordData)aliases[0].RDATA).Domain == cross.Target, "Incorrect CNAME target.");
        Addresses(response, cross.Target, cross.TargetAlgorithm, cross.Addresses);
    });
foreach (ushort size in new ushort[] { 1232, 4096 })
    await Check("TCP fallback DNSKEY EDNS " + size, async () =>
    {
        List<DnsDatagram> trace = new();
        DnsDatagram response = await Resolve("nsec.test", DnsResourceRecordType.DNSKEY, udp: size, trace: trace);
        Require(Secure(response, "nsec.test", DnsResourceRecordType.DNSKEY, Ml).Length == 2, "Incomplete DNSKEY RRset.");
        Require(trace.Any(r => r.Metadata?.Protocol == DnsTransportProtocol.Tcp && r.Question.Count > 0 &&
            r.Question[0].Type == DnsResourceRecordType.DNSKEY && r.Question[0].Name == "nsec.test"), "No TCP DNSKEY retrieval observed.");
    });
foreach (string zone in new[] { "nsec.test", "nsec3.test" })
    await Check("NEG08 missing wildcard denial " + zone, () => ReplayWildcard(zone));

foreach (var scenario in new (string Name, DnsResourceRecordType Type, DnsResponseCode Code)[]
{
    ("www.nsec.test", DnsResourceRecordType.A, DnsResponseCode.NoError),
    ("classicalds.example", DnsResourceRecordType.DS, DnsResponseCode.NoError),
    ("nonexistent.nsec3.test", DnsResourceRecordType.A, DnsResponseCode.NxDomain)
})
    await Check("TCP fallback " + scenario.Name + " " + scenario.Type, async () =>
    {
        List<DnsDatagram> trace = new();
        DnsDatagram response = await Resolve(scenario.Name, scenario.Type, trace: trace);
        Require(response.RCODE == scenario.Code, "Unexpected response code.");
        if (scenario.Code == DnsResponseCode.NxDomain)
        {
            var proofs = response.Authority.Where(r => r.Type == DnsResourceRecordType.NSEC3).ToArray();
            Require(proofs.Length > 0 && proofs.All(r => r.DnssecStatus == DnssecStatus.Secure &&
                HasSignature(response.Authority, r.Name, r.Type, Ml)), "Expected authenticated denial.");
        }
        else
            Secure(response, scenario.Name, scenario.Type, Ml);
        Require(trace.Any(r => r.Metadata?.Protocol == DnsTransportProtocol.Tcp && r.Question.Count == 1 &&
            r.Question[0].Name == scenario.Name && r.Question[0].Type == scenario.Type && r.RCODE == scenario.Code),
            "No TCP retrieval of the intended response observed.");
    });
await Check("CA01 CA02 cold and warm authenticated answer", async () =>
{
    DnsCache cache = new();
    const string name = "www.nsec.test";
    List<DnsDatagram> cold = new();
    Addresses(await Resolve(name, DnsResourceRecordType.A, cache, trace: cold), name, Ml, "192.0.2.10", "192.0.2.11");
    Require(cold.Count > 0, "Cold resolution did not contact authority.");
    List<DnsDatagram> warm = new();
    Addresses(await Resolve(name, DnsResourceRecordType.A, cache, trace: warm), name, Ml, "192.0.2.10", "192.0.2.11");
    Require(warm.Count == 0, "Expected reuse of valid cached answer.");
});
await Check("MF01 truncated ML-DSA DNSKEY", () => MalformedWire("MF01", -1, true));
await Check("MF02 oversized ML-DSA DNSKEY", () => MalformedWire("MF02", 1, true));
await Check("MF03 truncated ML-DSA RRSIG", () => MalformedWire("MF03", -1, false));
await Check("MF04 oversized ML-DSA RRSIG", () => MalformedWire("MF04", 1, false));
await Check("MF05 corrupted fixed-length ML-DSA RRSIG", () => MalformedWire("MF05", 0, false));
await Check("MF06 valid resolution after malformed wire processing", async () =>
    Addresses(await Resolve("www.nsec.test", DnsResourceRecordType.A), "www.nsec.test", Ml, "192.0.2.10", "192.0.2.11"));
await Check("OP01 independently signed Opt-Out unsigned delegation", async () =>
{
    const string zone = "unsigned.example";
    DnsDatagram ds = await Resolve(zone, DnsResourceRecordType.DS);
    Require(ds.RCODE == DnsResponseCode.NoError && !ds.Answer.Any(r => r.Type == DnsResourceRecordType.DS),
        "Expected DS absence at unsigned delegation.");
    var proofs = ds.Authority.Where(r => r.Type == DnsResourceRecordType.NSEC3).ToArray();
    Require(proofs.Length > 0 && proofs.All(r => r.DnssecStatus == DnssecStatus.Secure &&
        HasSignature(ds.Authority, r.Name, r.Type, Ml)), "Expected ML-DSA authenticated NSEC3 proof.");
    Require(proofs.Any(r =>
    {
        var proof = (DnsNSEC3RecordData)r.RDATA;
        string hash = proof.ComputeHashedOwnerName(zone) + ".example";
        return (proof.Flags & DnssecNSEC3Flags.OptOut) != 0 && proof.Iterations == 0 &&
            proof.Salt.Length == 0 && DnsNSECRecordData.IsDomainCovered(r.Name,
                proof.NextHashedOwnerName + ".example", hash);
    }), "Expected Opt-Out interval covering unsigned delegation hash.");
    DnsDatagram response = await Resolve("www." + zone, DnsResourceRecordType.A);
    var records = response.Answer.Where(r => r.Name == "www." + zone && r.Type == DnsResourceRecordType.A).ToArray();
    Require(response.RCODE == DnsResponseCode.NoError && records.Length == 2 &&
        records.All(r => r.DnssecStatus == DnssecStatus.Insecure) &&
        records.Select(r => ((DnsARecordData)r.RDATA).Address.ToString()).Order().SequenceEqual(new[] { "192.0.2.10", "192.0.2.11" }),
        "Opt-Out unsigned delegation must remain insecure.");
});
await Check("OP02 signed child under Opt-Out parent", async () =>
{
    var ds = Secure(await Resolve("classicalds.example", DnsResourceRecordType.DS),
        "classicalds.example", DnsResourceRecordType.DS, Ml);
    Require(ds.Length == 1 && ((DnsDSRecordData)ds[0].RDATA).Algorithm == Classical,
        "Expected classical DS authenticated by ML-DSA Opt-Out parent.");
    Addresses(await Resolve("www.classicalds.example", DnsResourceRecordType.A),
        "www.classicalds.example", Classical, "192.0.2.10", "192.0.2.11");
});
await Check("OP02 ML-DSA child under Opt-Out parent", async () =>
{
    var ds = Secure(await Resolve("optout.example", DnsResourceRecordType.DS),
        "optout.example", DnsResourceRecordType.DS, Ml);
    Require(ds.Length == 1 && ((DnsDSRecordData)ds[0].RDATA).Algorithm == Ml, "Expected ML-DSA DS.");
    Addresses(await Resolve("www.optout.example", DnsResourceRecordType.A),
        "www.optout.example", Ml, "192.0.2.10", "192.0.2.11");
});
foreach (DnsTransportProtocol protocol in new[] { DnsTransportProtocol.Udp, DnsTransportProtocol.Tcp })
    await Check("TR06 IPv6 " + protocol, async () =>
    {
        IPAddress address = IPAddress.Parse("2001:db8::55");
        DnsClient client = new(new NameServerAddress(address, protocol))
        { DnssecValidation = true, Timeout = 2000, Retries = 1, Concurrency = 1, UdpPayloadSize = 1232 };
        client.AddTrustAnchor("nsec.test", LoadDS("nsec"));
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
        DnsDatagram response = await client.ResolveAsync(new DnsQuestionRecord("www.nsec.test", DnsResourceRecordType.A, DnsClass.IN), timeout.Token);
        Addresses(response, "www.nsec.test", Ml, "192.0.2.10", "192.0.2.11");
        Require(response.Metadata?.NameServer?.IPEndPoint?.Address.Equals(address) == true &&
            response.Metadata.Protocol == DnsTransportProtocol.Tcp, "Expected authenticated response over IPv6 TCP.");
    });
// Both KSKs and both ZSKs are independently generated and active.
await Check("KR overlap independently signed DS and DNSKEY RRsets", async () =>
{
    const string zone = "rollover.test";
    var ds = Secure(await Resolve(zone, DnsResourceRecordType.DS), zone,
        DnsResourceRecordType.DS, profile == "pure" ? Ml : Classical);
    var keys = Secure(await Resolve(zone, DnsResourceRecordType.DNSKEY), zone, DnsResourceRecordType.DNSKEY, Ml);
    Require(ds.Length == 2 && keys.Length == 4 && keys.All(r => ((DnsDNSKEYRecordData)r.RDATA).Algorithm == Ml),
        "Expected two ML-DSA DS and four ML-DSA DNSKEY records.");
    foreach (DnsDSRecordData delegation in ds.Select(r => (DnsDSRecordData)r.RDATA))
        Require(delegation.Algorithm == Ml && keys.Count(r => ((DnsDNSKEYRecordData)r.RDATA).IsDnsKeyValid(zone, delegation)) == 1,
            "Each overlapping DS must match a distinct DNSKEY.");
    Require(ds.Select(r => ((DnsDSRecordData)r.RDATA).KeyTag).Distinct().Count() == 2 &&
        keys.Select(r => ((DnsDNSKEYRecordData)r.RDATA).ComputedKeyTag).Distinct().Count() == 4,
        "Expected distinct rollover key tags.");
});
await Check("ZR overlapping independently signed answer", async () =>
{
    const string zone = "rollover.test";
    const string name = "www." + zone;
    var keys = Secure(await Resolve(zone, DnsResourceRecordType.DNSKEY), zone, DnsResourceRecordType.DNSKEY, Ml);
    List<DnsDatagram> trace = new();
    Addresses(await Resolve(name, DnsResourceRecordType.A, trace: trace), name, Ml, "192.0.2.10", "192.0.2.11");
    DnsDatagram wire = trace.Last(r => r.Question.Count == 1 && r.Question[0].Name == name &&
        r.Question[0].Type == DnsResourceRecordType.A && r.Answer.Any(a => a.Type == DnsResourceRecordType.A));
    var rrset = wire.Answer.Where(r => r.Name == name && r.Type == DnsResourceRecordType.A).ToArray();
    var signatures = wire.Answer.Where(r => r.Name == name).Select(r => r.RDATA).OfType<DnsRRSIGRecordData>()
        .Where(r => r.TypeCovered == DnsResourceRecordType.A && r.Algorithm == Ml).ToArray();
    Require(signatures.Length == 2 && signatures.Select(r => r.KeyTag).Distinct().Count() == 2 &&
        signatures.All(sig => sig.IsSignatureValid(rrset, keys, out _)), "Expected two independently valid ML-DSA answer signatures.");
});
await Check("KR each overlapping KSK independently anchors the DNSKEY RRset", async () =>
{
    const string zone = "rollover.test";
    var ds = Secure(await Resolve(zone, DnsResourceRecordType.DS), zone,
        DnsResourceRecordType.DS, profile == "pure" ? Ml : Classical);
    Require(ds.Length == 2, "Expected two KSK DS records.");
    foreach (var record in ds)
    {
        DnsClient client = new(new NameServerAddress(IPAddress.Parse("192.0.2.55"), DnsTransportProtocol.Tcp))
        { DnssecValidation = true, Timeout = 2000, Retries = 1, Concurrency = 1 };
        client.AddTrustAnchor(zone, (DnsDSRecordData)record.RDATA);
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
        Addresses(await client.ResolveAsync(new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN), timeout.Token),
            "www." + zone, Ml, "192.0.2.10", "192.0.2.11");
    }
});
await Check("CA warm referral and overlapping DNSKEY reuse", async () =>
{
    const string zone = "rollover.test";
    DnsCache cache = new();
    Addresses(await Resolve("www." + zone, DnsResourceRecordType.A, cache), "www." + zone, Ml, "192.0.2.10", "192.0.2.11");
    List<DnsDatagram> warm = new();
    Addresses(await Resolve("mail." + zone, DnsResourceRecordType.A, cache, trace: warm), "mail." + zone, Ml, "192.0.2.20");
    Require(warm.Any(r => r.Question.Count == 1 && r.Question[0].Name == "mail." + zone && r.Question[0].Type == DnsResourceRecordType.A),
        "Expected retrieval of the uncached answer.");
    Require(!warm.Any(r => r.Question.Count == 1 && r.Question[0].Type == DnsResourceRecordType.DNSKEY),
        "Expected reuse of authenticated overlapping DNSKEYs.");
});
await Check("direct TCP configured trust anchor", async () =>
{
    DnsClient client = new(new NameServerAddress(IPAddress.Parse("192.0.2.55"), DnsTransportProtocol.Tcp))
    { DnssecValidation = true, Timeout = 2000, Retries = 1, Concurrency = 1 };
    client.AddTrustAnchor("nsec.test", LoadDS("nsec"));
    using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
    DnsDatagram response = await client.ResolveAsync(new DnsQuestionRecord("www.nsec.test", DnsResourceRecordType.A, DnsClass.IN), timeout.Token);
    Addresses(response, "www.nsec.test", Ml, "192.0.2.10", "192.0.2.11");
});
return Complete();

int Complete()
{
    File.WriteAllText(output, JsonSerializer.Serialize(new { profile, suite = negative ? "negative-snapshot" : "baseline-response", expected = expectedCases, executed = results.Count, failures, results },
        new JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine($"BIND integration {profile} {(negative ? "negative-snapshot" : "baseline-response")}: {results.Count - failures} passed, {failures} failed.");
    Require(results.Count == expectedCases, $"Expected {expectedCases} scenarios, executed {results.Count}.");
    return failures == 0 ? 0 : 1;
}
