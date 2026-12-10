"""Re-run the independent review's targeted mutations on an isolated checkout.

A build failure, missing test summary, or abnormal process exit is not a killed mutant.
The original production source is restored after every attempt. No network fixture is used.
"""
import json
import pathlib
import re
import subprocess
import sys

MUTATIONS = [
  [
    "N01-boundary-always-false",
    "        private static bool CrossesKnownMldsaBoundary(DnsResourceRecord record, string signer, Dictionary<string, bool> mldsaRequirements)\n        {\n",
    "        private static bool CrossesKnownMldsaBoundary(DnsResourceRecord record, string signer, Dictionary<string, bool> mldsaRequirements)\n        {\n            if (record is not null) return false;\n",
    []
  ],
  [
    "N02-no-boundary-in-signature-check",
    "                            if (CrossesKnownMldsaBoundary(rrset.Value[0], rrsig.SignersName, mldsaRequirements))\n                                continue;\n",
    "",
    []
  ],
  [
    "N03-no-boundary-in-signer-discovery",
    "                            if ((mldsaRequirements is not null) && CrossesKnownMldsaBoundary(record, signersName, mldsaRequirements))\n                                continue;\n",
    "",
    []
  ],
  [
    "N04-no-strict-anchor-preference",
    "            Dictionary<string, IReadOnlyList<DnsResourceRecord>>? anchors = GetApplicableMldsaTrustAnchors(response);\n            if (anchors is not null)\n            {\n                foreach (IReadOnlyList<DnsResourceRecord> anchor in anchors.Values)\n                    return anchor;\n            }\n",
    "",
    []
  ],
  [
    "N05-no-independent-anchor-auth",
    "Dictionary<string, IReadOnlyList<DnsResourceRecord>>? anchorKeys = dnsClient.GetApplicableMldsaTrustAnchors(response);",
    "Dictionary<string, IReadOnlyList<DnsResourceRecord>>? anchorKeys = null;",
    []
  ],
  [
    "N06-no-unsigned-guard",
    "                        if (policy.Value && IsWithinZone(domain, policy.Key) && IsWithinZone(policy.Key, unsignedZone))",
    "                        if (policy.Value && policy.Key.Length < 0)",
    [
      "Authority: strict zone remains protected within an unsigned ancestor"
    ]
  ],
  [
    "N07-digest-ignored-in-usable-ds",
    "                if (!DnsDSRecordData.IsDigestTypeSupported(ds.DigestType))\n                    continue;\n\n                hasSupportedDigest = true;",
    "                hasSupportedDigest = true;",
    []
  ],
  [
    "N08-wildcard-proofs-dropped-under-strict",
    "if ((rrsigRecord.DnssecStatus != DnssecStatus.Secure) &&\n                                    (IsMldsaRequiredForName(rrsig.SignersName, mldsaRequirements) || CrossesKnownMldsaBoundary(rrsigRecord, rrsig.SignersName, mldsaRequirements)))",
    "if (IsMldsaRequiredForName(rrsig.SignersName, mldsaRequirements) || CrossesKnownMldsaBoundary(rrsigRecord, rrsig.SignersName, mldsaRequirements))",
    []
  ],
  [
    "N09-no-forwarding-cache-revalidation",
    "if (!_dnssecValidation || (GetApplicableMldsaTrustAnchors(cacheResponse) is null))",
    "if (cacheResponse is not null)",
    []
  ],
  [
    "N10-ds-lookup-as-child",
    "            if (record.Type == DnsResourceRecordType.DS)\n                return DnsCache.GetParentZone(record.Name, true);\n",
    "",
    []
  ],
  [
    "N11-nsec3-rule-removed",
    "if ((!withinSigner || ((record.Type == DnsResourceRecordType.NSEC3) && !string.Equals(domain, signer, StringComparison.OrdinalIgnoreCase))) &&",
    "if (!withinSigner &&",
    [
      "Authority: NSEC3 owner must be immediately beneath the signing zone"
    ]
  ],
  [
    "N12-anchors-from-question-only",
    "            for (int sectionIndex = 0; sectionIndex < 2; sectionIndex++)",
    "            for (int sectionIndex = 0; sectionIndex < 0; sectionIndex++)",
    []
  ],
  [
    "N13-unfiltered-wildcard-proof",
    "                proofRecords = authenticatedProofs;",
    "                proofRecords = response.Authority;",
    [
      "Cross-zone wildcard: source strict=False, target proof=False, rejected wildcard=False, unrelated proof=True, NSEC3=False",
      "Cross-zone wildcard: source strict=False, target proof=False, rejected wildcard=False, unrelated proof=True, NSEC3=True"
    ]
  ],
  [
    "N14-no-cache-validation-context",
    "await DnssecValidateResponseAsync(candidate, GetTrustAnchorsFor(candidate), this, cache, _udpPayloadSize, new ResolverContext(), cancellationToken);",
    "await DnssecValidateResponseAsync(candidate, GetTrustAnchorsFor(candidate), this, cache, _udpPayloadSize, null, cancellationToken);",
    [
      "Forwarding cache: valid strict response reauthenticates without address query"
    ]
  ],
  [
    "N15-response-wide-wildcard-filter",
    "if ((rrsigRecord.DnssecStatus != DnssecStatus.Secure) &&\n                                    (IsMldsaRequiredForName(rrsig.SignersName, mldsaRequirements) || CrossesKnownMldsaBoundary(rrsigRecord, rrsig.SignersName, mldsaRequirements)))",
    "if ((rrsigRecord.DnssecStatus != DnssecStatus.Secure) && mldsaRequirements.ContainsValue(true))",
    [
      "Cross-zone wildcard: source strict=True, target proof=False, rejected wildcard=True, unrelated proof=False, NSEC3=False"
    ]
  ]
]

root = pathlib.Path(sys.argv[1]).resolve()
report = pathlib.Path(sys.argv[2]).resolve()
report.mkdir(parents=True, exist_ok=True)
source = root / "TechnitiumLibrary.Net/Dns/DnsClient.cs"
project = root / "tests/MLDsaQualification/MLDsaQualification.csproj"
assembly = project.parent / "bin/Release/net10.0/MLDsaQualification.dll"
original = source.read_bytes()
results = []


def run(command, log):
    completed = subprocess.run(command, cwd=root, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=300)
    log.write_text(completed.stdout, encoding="utf-8")
    return completed


def qualify(name, expected_failures, total=None):
    build = run(["dotnet", "build", str(project), "-c", "Release"],
                report / (name + ".build.log"))
    if build.returncode:
        return {"name": name, "status": "build-error", "exit": build.returncode}
    test = run(["dotnet", str(assembly)], report / (name + ".test.log"))
    summary = re.findall(r"^ML-DSA qualification: (\d+) passed, (\d+) failed\.$",
                         test.stdout, re.MULTILINE)
    failed = re.findall(r"^FAIL (.*?): (?:System|TechnitiumLibrary)\.", test.stdout, re.MULTILINE)
    # Test names can contain colons; the exception namespace marks the separator.
    if len(summary) != 1:
        return {"name": name, "status": "execution-error", "exit": test.returncode}
    passed, failures = map(int, summary[0])
    if (total is not None and passed + failures != total) or failures != len(failed):
        status = "incomplete"
    elif test.returncode == 0 and failures == 0:
        status = "baseline-pass" if name == "baseline" else "survived"
    elif test.returncode == 1 and failures > 0:
        status = "killed" if all(item in failed for item in expected_failures) else "unexpected-failure"
    else:
        status = "execution-error"
    return {"name": name, "status": status, "passed": passed, "failed": failures,
            "failures": failed, "expected_failures": expected_failures, "exit": test.returncode}


try:
    baseline = qualify("baseline", [])
    results.append(baseline)
    if baseline["status"] != "baseline-pass" or baseline["passed"] == 0:
        raise RuntimeError("Unmodified qualification failed")
    for name, old, new, expected in MUTATIONS:
        try:
            old_bytes, new_bytes = old.encode(), new.encode()
            if original.count(old_bytes) != 1:
                result = {"name": name, "status": "anchor-error"}
            else:
                source.write_bytes(original.replace(old_bytes, new_bytes))
                result = qualify(name, expected, baseline["passed"])
        except subprocess.TimeoutExpired as exc:
            result = {"name": name, "status": "timeout", "command": str(exc.cmd)}
        finally:
            source.write_bytes(original)
        results.append(result)
        print(name + ": " + result["status"], flush=True)
finally:
    source.write_bytes(original)
    (report / "mutations.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

killed = sum(result["status"] == "killed" for result in results)
print(f"Mutation qualification: {killed}/{len(MUTATIONS)} killed", flush=True)
sys.exit(0 if killed == len(MUTATIONS) else 1)
