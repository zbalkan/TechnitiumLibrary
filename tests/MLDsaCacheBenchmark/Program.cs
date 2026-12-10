using System.Diagnostics;
using System.Text.Json;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Running;
using BenchmarkDotNet.Exporters.Json;

if (args.Length == 2 && args[0] == "--counts")
{
    const int iterations = 2000;
    List<object> results = new();
    foreach (string path in new[] { "DNSKEY", "DS", "Forwarding" })
    foreach (bool strict in new[] { false, true })
    {
        CacheBenchmarkFixture fixture = CacheBenchmarkFixture.Create(path, strict, true);
        for (int i = 0; i < 32; i++)
            fixture.Execute();
        long before = fixture.VerificationCalls();
        int expectedCalls = strict ? (path == "Forwarding" ? 2 : 1) : 0;
        for (int i = 0; i < iterations; i++)
            fixture.Execute();
        long calls = fixture.VerificationCalls() - before;
        if (calls != (long)expectedCalls * iterations || fixture.Requests() != 0)
            throw new InvalidOperationException($"Unexpected verification count or requests: {path}/{strict}, calls={calls}, requests={fixture.Requests()}");

        // Use uninstrumented keys for the individual invocation latency sample.
        CacheBenchmarkFixture timing = CacheBenchmarkFixture.Create(path, strict, false);
        for (int i = 0; i < 4096; i++)
            timing.Execute();
        double[] ns = new double[iterations];
        for (int i = 0; i < iterations; i++)
        {
            long start = Stopwatch.GetTimestamp();
            timing.Execute();
            ns[i] = Stopwatch.GetElapsedTime(start).TotalNanoseconds;
        }
        if (timing.Requests() != 0)
            throw new InvalidOperationException("Warm path issued an upstream request.");
        Array.Sort(ns);
        double Percentile(double p) => ns[(int)Math.Ceiling(p * iterations) - 1];
        results.Add(new { path, strict, iterations, verificationCalls = calls,
            callsPerOperation = (double)calls / iterations, resolverRequests = fixture.Requests(),
            meanNs = ns.Average(), p50Ns = Percentile(0.50), p95Ns = Percentile(0.95),
            p99Ns = Percentile(0.99), maxNs = ns[^1], samplesNs = ns });
        Console.WriteLine($"{path} strict={strict}: {calls} verifications/{iterations}, {fixture.Requests()} requests, p95={Percentile(0.95):F0} ns");
    }
    File.WriteAllText(args[1], JsonSerializer.Serialize(new { iterations, results },
        new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}

var summaries = BenchmarkSwitcher.FromAssembly(typeof(WarmCacheBenchmark).Assembly).Run(args).ToArray();
return summaries.Length != 0 && summaries.SelectMany(s => s.Reports).Count() == 6 &&
    summaries.SelectMany(s => s.Reports).All(r => r.Success && r.ResultStatistics is not null) ? 0 : 1;

[MemoryDiagnoser]
[SimpleJob(launchCount: 1, warmupCount: 5, iterationCount: 8)]
[JsonExporterAttribute.Full]
public class WarmCacheBenchmark
{
    [Params("DNSKEY", "DS", "Forwarding")]
    public string Path { get; set; } = "";

    [Params(false, true)]
    public bool Strict { get; set; }

    private CacheBenchmarkFixture _fixture;

    [GlobalSetup]
    public void Setup()
    {
        _fixture = CacheBenchmarkFixture.Create(Path, Strict, false);
        _fixture.Execute();
    }

    [Benchmark]
    public void Resolve() => _fixture.Execute();

    [GlobalCleanup]
    public void Cleanup()
    {
        if (_fixture.Requests() != 0)
            throw new InvalidOperationException("Warm benchmark issued an upstream request.");
    }
}
