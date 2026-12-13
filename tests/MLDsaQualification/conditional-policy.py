"""CI-only independent conditional-policy experiments. Never deploy these variants."""
from pathlib import Path
import sys
import difflib

variant = sys.argv[1]
source = Path("TechnitiumLibrary.Net/Dns/DnsClient.cs")
original = source.read_text(encoding="utf-8-sig")
candidate = original

def replace(old, new, count=1):
    global candidate
    if candidate.count(old) != count:
        raise RuntimeError(f"{variant}: expected {count} occurrences of {old!r}, found {candidate.count(old)}")
    candidate = candidate.replace(old, new)

if variant == "anchor-comparer":
    replace("_trustAnchors = new Dictionary<string, IReadOnlyList<DnsResourceRecord>>();",
            "_trustAnchors = new Dictionary<string, IReadOnlyList<DnsResourceRecord>>(StringComparer.OrdinalIgnoreCase);", 2)
elif variant == "algorithm-predicate":
    for old, new in [
        ("rrsig.Algorithm != DnssecAlgorithm.MLDSA44", "!IsDowngradeProtected(rrsig.Algorithm)"),
        ("ds.Algorithm == DnssecAlgorithm.MLDSA44", "IsDowngradeProtected(ds.Algorithm)"),
        ("dnsKey.Algorithm != DnssecAlgorithm.MLDSA44", "!IsDowngradeProtected(dnsKey.Algorithm)"),
        ("rrsig.Algorithm == DnssecAlgorithm.MLDSA44", "IsDowngradeProtected(rrsig.Algorithm)"),
    ]:
        replace(old, new)
    anchor = "        private static bool IsMldsaRequired("
    replace(anchor, "        private static bool IsDowngradeProtected(DnssecAlgorithm algorithm) => algorithm == DnssecAlgorithm.MLDSA44;\n\n" + anchor)
elif variant == "skip-dnskey-reauth":
    replace("IReadOnlyList<DnsResourceRecord>? authenticatedKeys = await TryAuthenticateCachedDnsKeysAsync(cacheDnsKeyResponse, lastDSRecords, dnsKeyQuestion, context);",
            "IReadOnlyList<DnsResourceRecord>? authenticatedKeys = cacheDnsKeyResponse.Answer.Count > 0 ? cacheDnsKeyResponse.Answer : null;")
elif variant == "skip-ds-reauth":
    replace("tupleCacheDSRecords = await AuthenticateStrictDSResponseAsync(cacheDSResponse, dsQuestion, currentDnsKeyRecords, context);",
            "tupleCacheDSRecords = await TryGetDSFromResponseAsync(cacheDSResponse, ownerName, context);")
elif variant == "skip-answer-reauth":
    replace("if (!_dnssecValidation || (GetApplicableMldsaTrustAnchors(cacheResponse) is null))", "if (cacheResponse is not null)")
elif variant != "baseline":
    raise ValueError(variant)

if variant != "baseline":
    source.write_text(candidate, encoding="utf-8")
print("".join(difflib.unified_diff(original.splitlines(True), candidate.splitlines(True),
    fromfile="baseline", tofile=variant)))
