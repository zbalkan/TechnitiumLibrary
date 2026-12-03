using SharpFuzz;
using System.Text.Json;
using System.Diagnostics;
using DnsParserFuzz;
using TechnitiumLibrary.Net.Dns;

if (TryHandleFuzzCommand(args) || TryHandleUtilityCommand(args))
    return;

if (args.Length != 0)
{
    await Console.Error.WriteLineAsync("Usage: DnsParserFuzz [--test-escaped-name | --test-resource-bounds | --benchmark target file iterations | --inspect file | --target name | --replay-target name file | --replay file | --test-oracle | --verify-seeds directory]");
    Environment.ExitCode = 2;
    return;
}

Fuzzer.OutOfProcess.Run(Parse);

static bool TryHandleFuzzCommand(string[] arguments)
{
    if (arguments.Length == 2 && arguments[0] == "--target" &&
        SpecializedTargets.Exists(arguments[1]))
    {
        string target = arguments[1];
        Fuzzer.OutOfProcess.Run(input => SpecializedTargets.Run(target, input));
        return true;
    }

    if (arguments.Length == 3 && arguments[0] == "--replay-target" &&
        SpecializedTargets.Exists(arguments[1]))
    {
        using FileStream input = File.OpenRead(arguments[2]);
        SpecializedTargets.Run(arguments[1], input);
        return true;
    }

    if (arguments.Length == 2 && arguments[0] == "--replay")
    {
        using FileStream input = File.OpenRead(arguments[1]);
        Parse(input);
        return true;
    }

    return false;
}

static bool TryHandleUtilityCommand(string[] arguments)
{
    if (arguments.Length == 1 && arguments[0] == "--test-oracle")
    {
        TestOracle();
        return true;
    }

    if (arguments.Length == 1 && arguments[0] == "--test-escaped-name")
    {
        TestEscapedName();
        return true;
    }

    if (arguments.Length == 1 && arguments[0] == "--test-resource-bounds")
    {
        TestResourceBounds();
        return true;
    }

    if (TryHandleBenchmark(arguments))
        return true;

    if (arguments.Length == 2 && arguments[0] == "--inspect")
    {
        Inspect(arguments[1]);
        return true;
    }

    if (arguments.Length == 2 && arguments[0] == "--verify-seeds")
    {
        VerifySeeds(arguments[1]);
        return true;
    }

    return false;
}

static bool TryHandleBenchmark(string[] arguments)
{
    if (arguments.Length != 4 || arguments[0] != "--benchmark")
        return false;

    if (arguments[1] != "datagram" && !SpecializedTargets.Exists(arguments[1]))
        return false;

    if (!int.TryParse(arguments[3], out int iterations) || iterations < 1 || iterations > 1000000)
        return false;

    Benchmark(arguments[1], arguments[2], iterations);
    return true;
}

static void TestResourceBounds()
{
    foreach (int length in new[] { 0, 1, ushort.MaxValue })
    {
        using MemoryStream input = new(new byte[length], writable: false);
        byte[]? read = InputBudget.ReadCapped(input);
        if (read is null || read.Length != length)
            throw new InvalidOperationException($"Resource cap rejected {length} bytes.");
    }
    using MemoryStream tooLarge = new(new byte[ushort.MaxValue + 1], writable: false);
    if (InputBudget.ReadCapped(tooLarge) is not null)
        throw new InvalidOperationException("Resource cap permitted oversized input.");
    Console.WriteLine("Parser resource budget tests passed.");
}

static void Benchmark(string target, string path, int iterations)
{
    byte[] bytes = File.ReadAllBytes(path);
    void Execute()
    {
        using MemoryStream input = new(bytes, writable: false);
        if (target == "datagram")
            Parse(input);
        else
            SpecializedTargets.Run(target, input);
    }

    Execute(); // Warm up JIT and first-use initialization.
    long allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
    Stopwatch stopwatch = Stopwatch.StartNew();
    for (int iteration = 0; iteration < iterations; iteration++)
        Execute();
    stopwatch.Stop();
    long allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        target,
        mode = "in-process-clean-harness",
        iterations,
        elapsed_seconds = stopwatch.Elapsed.TotalSeconds,
        operations_per_second = iterations / Math.Max(stopwatch.Elapsed.TotalSeconds, 0.000001),
        allocated_bytes = allocated
    }));
}

static void Inspect(string path)
{
    using FileStream input = File.OpenRead(path);
    try
    {
        DnsDatagram parsed = DnsDatagram.ReadFrom(input);
        if (parsed.ParsingException is not null)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { accepted = false,
                error = "stored-parse-error" }));
            return;
        }
        Console.WriteLine(JsonSerializer.Serialize(new {
            accepted = true,
            id = parsed.Identifier,
            qr = parsed.IsResponse,
            opcode = (int)parsed.OPCODE,
            rcode = (int)parsed.RCODE,
            questions = parsed.Question.Count,
            answers = parsed.Answer.Count,
            authority = parsed.Authority.Count,
            additional = parsed.Additional.Count
        }));
    }
    catch (EndOfStreamException)
    {
        Console.WriteLine(JsonSerializer.Serialize(new { accepted = false,
            error = "truncated-header" }));
    }
}

static void Parse(Stream input)
{
    // Reject oversized input before allocating an unbounded MemoryStream.
    byte[]? bytes = InputBudget.ReadCapped(input);
    if (bytes is null)
        return;
    using MemoryStream buffer = new(bytes, writable: false);
    ParseDatagram(() => DnsDatagram.ReadFrom(buffer), buffer);
}

static void ParseDatagram(Func<DnsDatagram> reader, Stream? wire = null)
{
    DnsDatagram datagram;
    try
    {
        datagram = reader();
    }
    catch (EndOfStreamException)
    {
        // Only a truncated-header failure from ReadFrom is expected here.
        return;
    }

    // ReadFrom stores RR/EDNS errors in ParsingException; do not rethrow them.
    // Oracle failures must propagate, including EndOfStreamException.
    if (wire is not null && datagram.ParsingException is null)
        SemanticOracle.AssertWireHeaderMatches(datagram, wire);
}

static void TestOracle()
{
    // A complete, valid DNS query must parse without an error.
    byte[] query =
    [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
        1, (byte)'a', 0, 0, 1, 0, 1
    ];
    using (MemoryStream valid = new(query))
    {
        DnsDatagram parsed = DnsDatagram.ReadFrom(valid);
        if (parsed.ParsingException is not null)
            throw new InvalidOperationException("Valid DNS query failed parser baseline.");
        SemanticOracle.AssertWireHeaderMatches(parsed, valid);
        SemanticOracle.AssertRoundTrip(parsed);

        // Negative controls: prove the semantic oracle detects a corrupted
        // identifier and inconsistent section counts rather than merely
        // accepting every successfully parsed datagram.
        foreach (int index in new[] { 0, 5 })
        {
            byte[] tampered = (byte[])query.Clone();
            tampered[index] ^= 1;
            using MemoryStream changed = new(tampered);
            bool detected = false;
            try
            {
                SemanticOracle.AssertWireHeaderMatches(parsed, changed);
            }
            catch (InvalidOperationException)
            {
                detected = true;
            }
            if (!detected)
                throw new InvalidOperationException($"Semantic oracle missed header mutation at {index}.");
        }
    }

    // An RSA DNSKEY with no public-key bytes triggers an internal decoding
    // exception in the unmodified library. ReadFrom stores that exception,
    // instead of throwing it. The harness must preserve that contract.
    byte[] malformed =
    [
        0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0,
        0, 0, 48, 0, 1, 0, 0, 0, 60, 0, 4,
        1, 0, 3, 8
    ];
    using (MemoryStream rejected = new(malformed))
    {
        DnsDatagram datagram = DnsDatagram.ReadFrom(rejected);
        if (datagram.ParsingException is null)
            throw new InvalidOperationException("Malformed RSA DNSKEY was not rejected.");
        rejected.Position = 0;
        Parse(rejected);
    }

    // Truncated wire headers are expected to throw EndOfStreamException.
    using (MemoryStream truncated = new([0x12, 0x34, 0x01]))
        Parse(truncated);

    // A genuine escaping parser defect must not be swallowed.
    bool escapingDetected = false;
    try
    {
        ParseDatagram(() => throw new InvalidOperationException("synthetic unhandled failure"));
    }
    catch (InvalidOperationException)
    {
        escapingDetected = true;
    }
    if (!escapingDetected)
        throw new InvalidOperationException("Parser oracle hid an escaping exception.");

    // A short wire supplied *after* a successful parse is an oracle failure,
    // not the expected truncated-header rejection from ReadFrom.
    using (MemoryStream shortOracleWire = new([0x12, 0x34, 0x01]))
    {
        bool oracleEndOfStreamDetected = false;
        try
        {
            ParseDatagram(
                () => DnsDatagram.ReadFrom(new MemoryStream(query, writable: false)),
                shortOracleWire);
        }
        catch (EndOfStreamException)
        {
            oracleEndOfStreamDetected = true;
        }
        if (!oracleEndOfStreamDetected)
            throw new InvalidOperationException("Parser oracle hid post-parse EndOfStreamException.");
    }

    // 254 presentation characters can require 256 encoded octets.
    string oversizedName = string.Join(".", new[]
    {
        new string('a', 63), new string('b', 63),
        new string('c', 63), new string('d', 62)
    });
    bool oversizedRejected = false;
    try
    {
        SpecializedTargets.AssertNameWireLength(oversizedName);
    }
    catch (InvalidOperationException)
    {
        oversizedRejected = true;
    }
    if (!oversizedRejected)
        throw new InvalidOperationException("Name oracle missed the 256-octet encoded name.");

    using (MemoryStream validMax = BuildMaximumPeriodName())
    {
        string decoded = DnsDatagram.DeserializeDomainName(validMax);
        SpecializedTargets.AssertNameWireLength(decoded);
    }

    Console.WriteLine("Parser oracle regression tests passed.");
}

static MemoryStream BuildMaximumPeriodName()
{
    MemoryStream wire = new();
    foreach (int count in new[] { 63, 63, 63, 61 })
    {
        wire.WriteByte((byte)count);
        for (int i = 0; i < count; i++)
            wire.WriteByte((byte)'.');
    }
    wire.WriteByte(0);
    if (wire.Length != 255)
        throw new InvalidOperationException("Invalid 255-octet name test fixture.");
    wire.Position = 0;
    return wire;
}

static void TestEscapedName()
{
    // PR #73 expands each literal '.' octet into a reversible two-character
    // presentation escape. That does not increase encoded DNS wire length.
    using MemoryStream wire = BuildMaximumPeriodName();
    string decoded = DnsDatagram.DeserializeDomainName(wire);
    if (decoded.Length != 503)
        throw new InvalidOperationException($"Expected 503 escaped presentation characters; got {decoded.Length}.");
    SpecializedTargets.AssertNameWireLength(decoded);
    Console.WriteLine("Maximum-length escaped DNS name accepted.");
}

static void VerifySeeds(string directory)
{
    // Only the reviewed input shapes have a defined acceptance contract.
    string[] valid = [
        "query-a", "query-aaaa", "query-dnskey", "query-txt",
        "response-a", "response-aaaa", "response-cname",
        "response-txt", "response-mx", "response-soa",
        "query-edns", "response-ede", "nxdomain"
    ];
    string[] rejected = ["short-header", "compression-loop", "rr-truncated"];
    foreach (string name in valid)
        VerifyValidSeed(directory, name);
    foreach (string name in rejected)
        VerifyRejectedSeed(directory, name);
    Console.WriteLine($"Seed oracle passed: {valid.Length} valid, {rejected.Length} rejected.");
}

static void VerifyValidSeed(string directory, string name)
{
    using MemoryStream input = new(File.ReadAllBytes(Path.Combine(directory, name)), writable: false);
    DnsDatagram parsed = DnsDatagram.ReadFrom(input);
    if (parsed.ParsingException is not null)
        throw new InvalidOperationException($"Valid seed rejected: {name}", parsed.ParsingException);
    SemanticOracle.AssertWireHeaderMatches(parsed, input);
    SemanticOracle.AssertRoundTrip(parsed);
}

static void VerifyRejectedSeed(string directory, string name)
{
    using MemoryStream input = new(File.ReadAllBytes(Path.Combine(directory, name)), writable: false);
    bool rejected;
    try
    {
        rejected = DnsDatagram.ReadFrom(input).ParsingException is not null;
    }
    catch (EndOfStreamException)
    {
        rejected = true;
    }
    if (!rejected)
        throw new InvalidOperationException($"Malformed seed accepted: {name}");
}
