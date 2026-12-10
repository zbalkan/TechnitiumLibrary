"""Independent subtraction experiments, never an automatic production change."""
import difflib
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

root = pathlib.Path.cwd()
report = pathlib.Path(sys.argv[1]).resolve()
report.mkdir(parents=True, exist_ok=True)
here = root / "tests/MLDsaQualification"
source = root / "TechnitiumLibrary.Net/Dns/DnsClient.cs"
project = here / "MLDsaQualification.csproj"
assembly = here / "bin/Release/net10.0/MLDsaQualification.dll"
config = json.loads((here / "subtraction-variants.json").read_text())
original = source.read_bytes()
results = []
dotnet = shutil.which("dotnet")
user = subprocess.check_output(["id", "-un"], text=True).strip()
network = [
    "sudo", "unshare", "--net", "--fork", "bash", "-euc",
    """ip link set lo up
ip address add 192.0.2.53/32 dev lo
ip address add 192.0.2.54/32 dev lo
ip address add 192.0.2.55/32 dev lo
sysctl -qw net.ipv4.ip_unprivileged_port_start=0
exec runuser -u "$1" -- "$2" "$3" --network-qualification""",
    "_", user, dotnet, str(assembly),
]


def run(command, filename):
    p = subprocess.run(command, cwd=root, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, timeout=300)
    (report / filename).write_text(p.stdout, encoding="utf-8")
    return p


def suite(name, label, command, expected):
    p = run(command, name + "." + label + ".log")
    summary = re.findall(r"^ML-DSA qualification: (\d+) passed, (\d+) failed\.$",
                         p.stdout, re.MULTILINE)
    failed = re.findall(r"^FAIL (.*?): (?:System|TechnitiumLibrary)\.", p.stdout, re.MULTILINE)
    if len(summary) != 1:
        return {"status": "execution-error", "exit": p.returncode}
    passed, failures = map(int, summary[0])
    complete = passed + failures == expected and failures == len(failed)
    valid_exit = p.returncode == (1 if failures else 0)
    return {"status": ("failed" if failures else "passed") if complete and valid_exit else "execution-error",
            "passed": passed, "failed": failures, "failures": failed, "exit": p.returncode}


def qualify(name, candidate):
    source.write_bytes(candidate)
    patch = "".join(difflib.unified_diff(
        original.decode("utf-8").splitlines(keepends=True),
        candidate.decode("utf-8").splitlines(keepends=True),
        fromfile="qualified", tofile=name))
    (report / (name + ".diff")).write_text(patch, encoding="utf-8")
    entry = {"id": name, "sha256": hashlib.sha256(candidate).hexdigest(),
             "line_delta": len(candidate.splitlines()) - len(original.splitlines())}
    try:
        build = run([dotnet, "build", str(project), "-c", "Release"], name + ".build.log")
        if build.returncode:
            entry["status"] = "build-error"
            return entry
        entry["deterministic"] = suite(name, "deterministic", [dotnet, str(assembly)], 135)
        entry["network"] = suite(name, "network", network, 18)
        statuses = [entry[k]["status"] for k in ("deterministic", "network")]
        entry["status"] = ("execution-error" if "execution-error" in statuses else
                           "regression" if "failed" in statuses else "survived")
        return entry
    except subprocess.TimeoutExpired as exc:
        entry.update(status="timeout", command=str(exc.cmd))
        return entry
    finally:
        source.write_bytes(original)


try:
    baseline = qualify("baseline", original)
    results.append(baseline)
    if baseline["status"] != "survived":
        raise RuntimeError("Unmodified qualification failed")
    for variant in config["variants"]:
        candidate = original
        for old, new in variant["edits"]:
            old, new = old.encode(), new.encode()
            if candidate.count(old) != 1:
                raise RuntimeError("Nonunique or missing anchor: " + variant["id"])
            candidate = candidate.replace(old, new)
        result = qualify(variant["id"], candidate)
        results.append(result)
        print(variant["id"] + ": " + result["status"], flush=True)
finally:
    source.write_bytes(original)
    (report / "subtraction-results.json").write_text(json.dumps({
        "production_baseline": config["baseline"],
        "original_sha256": hashlib.sha256(original).hexdigest(),
        "results": results,
    }, indent=2) + "\n", encoding="utf-8")

# A regression is valid experimental evidence, not a harness failure.
# A surviving variant still requires manual standards and scope review.
sys.exit(0 if len(results) == 1 + len(config["variants"]) and
         all(r["status"] in ("survived", "regression") for r in results) else 1)
