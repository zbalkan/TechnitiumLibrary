using System.Reflection;
using TechnitiumLibrary.Net.Dns;

internal static partial class ResolverPolicyQualification
{
    internal static void RunZoneMembership(Action<string, Action> check)
    {
        check("Zone membership: equivalence with original ordinal suffix comparison", () =>
        {
            MethodInfo method = typeof(DnsClient).GetMethod("IsWithinZone", BindingFlags.Static | BindingFlags.NonPublic)!;
            var compare = method.CreateDelegate<Func<string, string, bool>>();

            // Exhaust short strings to cover exact match, short domain, separators and case.
            List<string> names = new() { "" };
            List<string> level = new() { "" };
            foreach (int length in Enumerable.Range(1, 4))
            {
                level = level.SelectMany(prefix => ".aAb".Select(ch => prefix + ch)).ToList();
                names.AddRange(level);
            }

            // Preserve existing string semantics rather than introduce new DNS normalisation.
            names.AddRange(new[] { "example.com", "EXAMPLE.COM", "www.example.com",
                "notexample.com", "example.com.", "www.EXAMPLE.COM.", "com", "xn--bcher-kva.example",
                "XN--BCHER-KVA.EXAMPLE", "bücher.example", "BÜCHER.EXAMPLE", "σ.example",
                "Σ.EXAMPLE", "ς.example", "\U00010400.example", "\U00010428.EXAMPLE",
                new string('a', 63), new string('A', 63),
                string.Join(".", Enumerable.Repeat(new string('a', 63), 3)) + "." + new string('b', 61) });

            int comparisons = 0;
            foreach (string zone in names)
            {
                Require(!compare(null, zone), "Null domain must not match.");
                comparisons++;
                foreach (string domain in names)
                {
                    bool expected = zone.Length == 0 || domain.Equals(zone, StringComparison.OrdinalIgnoreCase) ||
                        domain.EndsWith("." + zone, StringComparison.OrdinalIgnoreCase);
                    Require(compare(domain, zone) == expected, $"Zone membership changed for domain '{domain}', zone '{zone}'.");
                    comparisons++;
                }
            }

            Console.WriteLine($"Zone membership: {comparisons} differential comparisons passed.");
        });
    }
}
