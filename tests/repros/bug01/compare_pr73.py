#!/usr/bin/env python3
"""Compare archived BUG-01 failures using the same uninstrumented name target.

Passing the candidate means only that the previously escaping bounds exception
does not recur. It does not by itself prove every malformed name is rejected.
"""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path
import reproduce


def replay(dll: Path, payload: Path) -> dict:
    try:
        proc = subprocess.run(
            ["dotnet", str(dll), "--replay-target", "name", str(payload)],
            text=True, capture_output=True, timeout=20, check=False,
        )
        return {
            "exit_code": proc.returncode,
            "output": (proc.stdout + "\n" + proc.stderr)[:16384],
            "timeout": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {"exit_code": None, "output": str(exc), "timeout": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path)
    parser.add_argument("--parent", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    cases = [("valid-control", None, reproduce.CONTROL, [])]
    for name, digest, encoded, signatures in reproduce.CASES:
        payload = bytes.fromhex(encoded)
        if hashlib.sha256(payload).hexdigest() != digest:
            raise ValueError(f"Original SHA-256 mismatch for {name}")
        cases.append((name, digest, payload, signatures))
    records = []
    for name, expected_hash, payload, signatures in cases:
        path = args.output / f"{name}.bin"
        path.write_bytes(payload)
        baseline = replay(args.upstream, path)
        parent = replay(args.parent, path)
        candidate = replay(args.candidate, path)
        (args.output / f"{name}-upstream.log").write_text(baseline["output"])
        (args.output / f"{name}-parent.log").write_text(parent["output"])
        (args.output / f"{name}-pr73.log").write_text(candidate["output"])
        baseline_expected = (
            baseline["exit_code"] == 0 if name == "valid-control"
            else baseline["exit_code"] != 0 and not baseline["timeout"]
            and all(marker in baseline["output"] for marker in signatures)
        )
        parent_expected = (
            parent["exit_code"] == 0 if name == "valid-control"
            else parent["exit_code"] != 0 and not parent["timeout"]
            and all(marker in parent["output"] for marker in signatures)
        )
        candidate_expected = candidate["exit_code"] == 0 and not candidate["timeout"]
        records.append({
            "case": name,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
            "upstream_exit": baseline["exit_code"],
            "upstream_expected_historical_failure": baseline_expected,
            "parent_exit": parent["exit_code"],
            "parent_expected_historical_failure": parent_expected,
            "candidate_exit": candidate["exit_code"],
            "candidate_no_escaping_exception": candidate_expected,
        })
        print(json.dumps(records[-1]), flush=True)
    ok = all(
        item["upstream_expected_historical_failure"]
        and item["parent_expected_historical_failure"]
        and item["candidate_no_escaping_exception"]
        for item in records
    )
    report = {
        "upstream_revision": "13a68f567638ccca621534a1a1e58c4cfb56a3b5",
        "pr73_parent_revision": "4a5a530ac6c4114e72216e0b9c74208a7a5e3fa0",
        "candidate_revision": "c1b78c53d458e7fd5be301eb8557887c3c2a1b9a",
        "meaning": "Checks original escaping BUG-01 signatures, not complete DNS semantic validity",
        "status": "expected_comparison" if ok else "requires_investigation",
        "cases": records,
    }
    (args.output / "comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
