"""Behavioural mutation qualification for the focused parameter tests.
Run only in a disposable worktree; every mutation restores the original file.
"""
import json
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1]).resolve()
report = pathlib.Path(sys.argv[2]).resolve()
report.mkdir(parents=True, exist_ok=True)
project = root / "tests/MLDsaQualification/MLDsaQualification.csproj"
assembly = project.parent / "bin/Release/net10.0/MLDsaQualification.dll"
ml = "TechnitiumLibrary.Net/Dns/Dnssec/DnssecMldsaPublicKey.cs"
client = "TechnitiumLibrary.Net/Dns/DnsClient.cs"
rrsig = "TechnitiumLibrary.Net/Dns/ResourceRecords/DnsRRSIGRecordData.cs"
mutations = [
    ("P01-accept-invalid-length", ml,
     "if ((_mldsaPublicKey is null) || (signature.Length != SIGNATURE_LENGTH))\n                return false;",
     "if ((_mldsaPublicKey is null) || (signature.Length != SIGNATURE_LENGTH))\n                return true;",
     ["Parameter isolation: ML-DSA-44 / ML-DSA-65", "Parameter isolation: ML-DSA-65 / ML-DSA-44"]),
    ("P02-wrong-context", ml,
     "verifier.Init(false, _mldsaPublicKey);",
     "verifier.Init(false, new ParametersWithContext(_mldsaPublicKey, new byte[] { 0xA5 }));",
     ["Variant: pure empty context, deterministic=True", "Variant: non-empty context length=1"]),
    ("P03-external-prehash", ml,
     "verifier.BlockUpdate(hash, 0, hash.Length);",
     "hash = SHA256.HashData(hash);\n            verifier.BlockUpdate(hash, 0, hash.Length);",
     ["Variant: pure empty context, deterministic=True", "Variant: externally hashed SHA-256"]),
    ("P04-hash-mldsa", ml,
     "MLDsaSigner verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_44, false);",
     "HashMLDsaSigner verifier = new HashMLDsaSigner(MLDsaParameters.ml_dsa_44_with_sha512, false);",
     ["Variant: pure empty context, deterministic=True", "Variant: HashML-DSA SHA-512"]),
    ("P05-sha256-only-policy", client,
     "(ds.Algorithm == DnssecAlgorithm.MLDSA44) && DnsDSRecordData.IsDigestTypeSupported(ds.DigestType)",
     "(ds.Algorithm == DnssecAlgorithm.MLDSA44) && ds.DigestType == DnssecDigestType.SHA256",
     ["DS digest independence: SHA1", "DS digest independence: SHA384"]),
    ("P06-ignore-ds-algorithm", client,
     "(ds.KeyTag == dnsKey.ComputedKeyTag) && (ds.Algorithm == dnsKey.Algorithm) && DnsDSRecordData.IsDigestTypeSupported(ds.DigestType)",
     "(ds.KeyTag == dnsKey.ComputedKeyTag) && DnsDSRecordData.IsDigestTypeSupported(ds.DigestType)",
     ["Identity: DS algorithm mismatch"]),
    ("P07-ignore-rrsig-algorithm", rrsig,
     "if (dnsKey.Algorithm != _algorithm)\n                    continue;",
     "if (false)\n                    continue;",
     ["Identity: RRSIG algorithm mismatch"]),
]

def run(command, log):
    completed = subprocess.run(command, cwd=root, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=180)
    log.write_text(completed.stdout, encoding="utf-8")
    return completed

def qualify(name, expected, total=None):
    build = run(["dotnet", "build", str(project), "-c", "Release"],
                report / (name + ".build.log"))
    if build.returncode:
        return {"name": name, "status": "build-error", "exit": build.returncode}
    test = run(["dotnet", str(assembly), "--crypto-parameter-qualification"],
               report / (name + ".test.log"))
    summaries = re.findall(r"^ML-DSA qualification: (\d+) passed, (\d+) failed\.$", test.stdout, re.MULTILINE)
    failed = re.findall(r"^FAIL (.*?): (?:System|TechnitiumLibrary)\.", test.stdout, re.MULTILINE)
    if len(summaries) != 1:
        return {"name": name, "status": "execution-error", "exit": test.returncode}
    passed, failures = map(int, summaries[0])
    if (total is not None and passed + failures != total) or failures != len(failed):
        status = "incomplete"
    elif test.returncode == 0 and failures == 0:
        status = "baseline-pass" if name == "baseline" else "survived"
    elif test.returncode == 1 and failures > 0 and all(case in failed for case in expected):
        status = "killed"
    else:
        status = "unexpected-failure"
    return {"name": name, "status": status, "passed": passed, "failed": failures,
            "failures": failed, "expected_failures": expected, "exit": test.returncode}

results = []
try:
    baseline = qualify("baseline", [])
    results.append(baseline)
    if baseline["status"] != "baseline-pass" or baseline["passed"] == 0:
        raise RuntimeError("Unmodified qualification failed")
    for name, file, old, new, expected in mutations:
        source = root / file
        original = source.read_bytes()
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
    (report / "mutations.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

killed = sum(r["status"] == "killed" for r in results)
print(f"Parameter mutation qualification: {killed}/{len(mutations)} killed", flush=True)
sys.exit(0 if killed == len(mutations) else 1)
