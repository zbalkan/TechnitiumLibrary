using System.Diagnostics;
using System.Net;
using System.Text.Json;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

// Diagnostic experiment, deliberately separate from the mandatory qualification oracle.
internal static class TimeoutQualification
{
    internal static async Task<int> RunAsync(string profile, string output)
    {
        Directory.CreateDirectory(output);
        List<object> results = new();
        int[] budgets = [2000, 3000, 5000, 10000];
        const string parent = "mldsa44.dnstest.dev";
        const string valid = "valid." + parent;
        const string invalid = "invalid." + parent;
        const string classical = "valid.alg13.dnstest.dev";
        const string classicalParent = "alg13.dnstest.dev";
        int expected = 0;

        if (profile == "timeout-raw")
        {
            // Addresses observed in the previous recursive qualification artifact.
            // Compare fresh and sequential queries on explicitly unpooled TCP connections.
            string[] endpoints = ["173.245.59.122", "108.162.192.131"];
            expected = 2 * budgets.Length * endpoints.Length * 4;
            for (int repeat = 0; repeat < 2; repeat++)
            {
                foreach (int timeout in repeat == 0 ? budgets : budgets.Reverse())
                {
                    foreach (string endpoint in endpoints)
                    {
                        NameServerAddress server = new(IPAddress.Parse(endpoint), DnsTransportProtocol.Tcp);
                        using (TcpClientConnection connection = new(server, null))
                            await Raw(connection, endpoint, timeout, repeat, "fresh-dnskey", parent, DnsResourceRecordType.DNSKEY, (DnssecAlgorithm)18);
                        using (TcpClientConnection connection = new(server, null))
                        {
                            await Raw(connection, endpoint, timeout, repeat, "sequential-answer", valid, DnsResourceRecordType.A, (DnssecAlgorithm)18);
                            await Raw(connection, endpoint, timeout, repeat, "sequential-dnskey", parent, DnsResourceRecordType.DNSKEY, (DnssecAlgorithm)18);
                        }
                        using (TcpClientConnection connection = new(server, null))
                            await Raw(connection, endpoint, timeout, repeat, "classical-dnskey", classicalParent, DnsResourceRecordType.DNSKEY, DnssecAlgorithm.ECDSAP256SHA256);
                    }
                }
            }
        }
        else
        {
            // Hold retries and concurrency constant for the sensitivity sweep.
            // The production defaults are a separate control, not a timeout-only comparison.
            var settings = budgets.Select(t => (Timeout: t, Retries: 1, Concurrency: 1, Label: "sweep")).Append(
                (Timeout: 2000, Retries: 2, Concurrency: 2, Label: "library-default"));
            expected = 2 * 5 * 3;
            for (int repeat = 0; repeat < 2; repeat++)
            {
                foreach (var setting in repeat == 0 ? settings : settings.Reverse())
                {
                    foreach (string name in new[] { valid, invalid, classical })
                    {
                        int id = results.Count;
                        var evidence = new Evidence(Path.Combine(output, $"case-{id:D3}"));
                        Directory.CreateDirectory(Path.Combine(output, $"case-{id:D3}"));
                        var trace = new List<DnsDatagram>();
                        DnsClient.ResolverContext context = new();
                        Stopwatch clock = Stopwatch.StartNew();
                        string outcome = "UNEXPECTED";
                        string diagnostic = "";
                        try
                        {
                            // A fixed 75-second overall limit applies to every setting.
                            using CancellationTokenSource deadline = new(TimeSpan.FromSeconds(75));
                            DnsDatagram response = await DnsClient.RecursiveResolveAsync(
                                new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN),
                                new DnsCache(), udpPayloadSize: 1232, dnssecValidation: true,
                                retries: setting.Retries, timeout: setting.Timeout,
                                concurrency: setting.Concurrency, rawResponses: trace,
                                context: context, cancellationToken: deadline.Token);
                            evidence.Save("result", response);
                            var answers = response.Answer.Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
                                r.Type == DnsResourceRecordType.A && r.Class == DnsClass.IN).ToArray();
                            DnssecAlgorithm expectedAlgorithm = name == classical ? DnssecAlgorithm.ECDSAP256SHA256 : (DnssecAlgorithm)18;
                            bool secure = response.RCODE == DnsResponseCode.NoError && answers.Length > 0 &&
                                answers.All(r => r.DnssecStatus == DnssecStatus.Secure) &&
                                response.Answer.Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
                                    r.DnssecStatus == DnssecStatus.Secure && r.RDATA is DnsRRSIGRecordData sig &&
                                    sig.TypeCovered == DnsResourceRecordType.A && sig.Algorithm == expectedAlgorithm);
                            outcome = secure ? (name == invalid ? "UNEXPECTED_SECURE" : "SECURE") : "UNQUALIFIED_RESPONSE";
                            diagnostic = response.RCODE.ToString();
                        }
                        catch (DnsClientResponseDnssecValidationException ex)
                        {
                            outcome = name == invalid && ex.Response is not null &&
                                ex.Response.Answer.Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
                                    r.Type == DnsResourceRecordType.A && r.DnssecStatus == DnssecStatus.Bogus) &&
                                ex.Response.DnsClientExtendedErrors.Any(e => e.InfoCode == EDnsExtendedDnsErrorCode.DnssecBogus)
                                ? "EXPECTED_REJECTION" : "VALIDATION_REJECTION";
                            diagnostic = ex.ToString();
                            evidence.SaveException("exception", ex);
                        }
                        catch (OperationCanceledException ex)
                        {
                            outcome = "DEADLINE";
                            diagnostic = ex.ToString();
                            evidence.SaveException("exception", ex);
                        }
                        catch (Exception ex)
                        {
                            outcome = ex is DnsClientNoResponseException ? "NO_RESPONSE" : "EXCEPTION";
                            diagnostic = ex.ToString();
                            evidence.SaveException("exception", ex);
                        }
                        clock.Stop();
                        for (int i = 0; i < trace.Count; i++)
                            evidence.Save("trace-" + i, trace[i]);
                        results.Add(new { repeat, setting.Label, setting.Timeout, setting.Retries, setting.Concurrency,
                            name, outcome, elapsedMs = clock.Elapsed.TotalMilliseconds, diagnostic,
                            context.MaxCryptoFailures, context.MaxCryptoValidations, utc = DateTimeOffset.UtcNow });
                        Console.WriteLine($"{setting.Label} {setting.Timeout}ms {name}: {outcome} ({clock.ElapsedMilliseconds}ms)");
                    }
                }
            }
        }

        File.WriteAllText(Path.Combine(output, "timeout-results.json"), JsonSerializer.Serialize(
            new { profile, expected, executed = results.Count, results }, new JsonSerializerOptions { WriteIndented = true }));
        return results.Count == expected ? 0 : 1;

        async Task Raw(TcpClientConnection connection, string endpoint, int timeout, int repeat,
            string phase, string name, DnsResourceRecordType type, DnssecAlgorithm algorithm)
        {
            int id = results.Count;
            string directory = Path.Combine(output, $"case-{id:D3}");
            Directory.CreateDirectory(directory);
            Evidence evidence = new(directory);
            // Match the inherited nested DNSKEY query's RD/CD/DO flags.
            DnsDatagram request = new((ushort)(id + 1), false, DnsOpcode.StandardQuery, false, false,
                true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)],
                udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            evidence.Save("request", request);
            Stopwatch clock = Stopwatch.StartNew();
            string outcome = "EXCEPTION";
            string diagnostic = "";
            long? bytes = null;
            try
            {
                using CancellationTokenSource deadline = new(TimeSpan.FromMilliseconds(timeout * 2 + 1000));
                var response = await connection.QueryAsync(request, timeout, 1, deadline.Token);
                clock.Stop();
                evidence.Save("response", response);
                using MemoryStream wire = new();
                response.WriteTo(wire);
                bytes = wire.Length;
                bool records = response.Answer.Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
                    r.Type == type && (type != DnsResourceRecordType.DNSKEY ||
                        r.RDATA is DnsDNSKEYRecordData key && key.Algorithm == algorithm &&
                        ((byte)algorithm != 18 || key.PublicKey.RawPublicKey.Length == 1312)));
                bool signature = response.Answer.Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
                    r.RDATA is DnsRRSIGRecordData sig && sig.TypeCovered == type && sig.Algorithm == algorithm &&
                    ((byte)algorithm != 18 || sig.Signature.Length == 2420));
                outcome = response.RCODE == DnsResponseCode.NoError && response.AuthoritativeAnswer &&
                    !response.Truncation && response.ParsingException is null && records && signature
                    ? "MATERIAL_RECEIVED" : "UNEXPECTED_RESPONSE";
                diagnostic = response.RCODE.ToString();
            }
            catch (Exception ex)
            {
                clock.Stop();
                outcome = ex is OperationCanceledException ? "DEADLINE" :
                    ex is DnsClientNoResponseException ? "NO_RESPONSE" : "EXCEPTION";
                diagnostic = ex.ToString();
                evidence.SaveException("exception", ex);
            }
            results.Add(new { repeat, timeout, endpoint, phase, name, type = type.ToString(), outcome,
                elapsedMs = clock.Elapsed.TotalMilliseconds, bytes, diagnostic, utc = DateTimeOffset.UtcNow });
            Console.WriteLine($"{endpoint} {timeout}ms {phase}: {outcome} ({clock.ElapsedMilliseconds}ms)");
        }
    }
}
