using System.Text.Json;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Exporters.Json;
using BenchmarkDotNet.Running;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.Dnssec;

if (args.Length == 5 && args[0] == "--memory")
{
    object result = ResourceMeasurements.Memory(args[1], int.Parse(args[2]), args[3] == "cache");
    string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
    File.WriteAllText(args[4], json);
    Console.WriteLine(json);
    return 0;
}
if (args.Length == 2 && args[0] == "--load")
{
    // One output line per case preserves evidence on failures.
    using StreamWriter report = new(args[1]);
    foreach (bool cold in new[] { false, true })
    foreach (string profile in new[] { "classical", "strict", "mixed" })
    foreach (bool rollover in profile == "classical" ? new[] { false } : new[] { false, true })
    foreach (int workers in new[] { 1, 2, 4, 8, 16, 32 })
    {
        object result = ResourceMeasurements.Load(profile, cold, rollover, workers, 256);
        string json = JsonSerializer.Serialize(result);
        report.WriteLine(json);
        report.Flush();
        Console.WriteLine(json);
    }
    return 0;
}
var summaries = BenchmarkSwitcher.FromAssembly(typeof(CryptoCostBenchmark).Assembly).Run(args).ToArray();
return summaries.SelectMany(s => s.Reports).Count() == 42 &&
    summaries.SelectMany(s => s.Reports).All(r => r.Success && r.ResultStatistics is not null) ? 0 : 1;

[MemoryDiagnoser]
[SimpleJob(launchCount: 1, warmupCount: 5, iterationCount: 8)]
[JsonExporterAttribute.Full]
public class CryptoCostBenchmark
{
    [Params("ED25519", "ECDSAP256SHA256", "MLDSA44")]
    public string Algorithm { get; set; }
    [Params(1, 8)]
    public int Records { get; set; }
    private CryptoCostFixture _fixture;
    [GlobalSetup]
    public void Setup() => _fixture = CryptoCostFixture.Create(Algorithm, Records);
    [Benchmark] public DnssecPublicKey Decode() => _fixture.Decode();
    [Benchmark] public void ProviderSetup() => _fixture.ProviderSetup();
    [Benchmark] public byte[] Canonicalise() => _fixture.Canonicalise();
    [Benchmark] public bool Verify() => _fixture.Verify();
    [Benchmark] public bool Reject() => _fixture.Reject();
    [Benchmark] public bool VerifyRrsig() => _fixture.VerifyRrsig();
    [Benchmark] public DnsDatagram ValidateResponse() => _fixture.ValidateResponse();
    [GlobalCleanup] public void Cleanup() => _fixture.Check();
}
