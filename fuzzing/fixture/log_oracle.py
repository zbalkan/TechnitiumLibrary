#!/usr/bin/env python3
"""Classify exceptions written during a Technitium DNS Server fuzz campaign."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ENTRY = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (UTC|Local)\] ")
# Scan a single identifier-like token, then filter the suffix in Python.
# No nested quantifiers or overlapping alternatives: linear in the line length.
EXCEPTION = re.compile(r"(?<![\w.])([A-Za-z_][A-Za-z_0-9.]*)[ \t]*:[ \t]*")
FRAME = re.compile(r"^\s*at\s+(.+)")
MAX_LOG_BYTES = 16 * 1024 * 1024


def added_text(now: Path, baseline: Path | None) -> str:
    data = now.read_bytes()
    if len(data) > MAX_LOG_BYTES:
        raise ValueError(f"Log exceeds safety limit: {now.name}")
    if baseline is None or not baseline.exists():
        return data.decode("utf-8", errors="replace")
    original = baseline.read_bytes()
    if not data.startswith(original):
        raise ValueError(f"Log changed before baseline boundary: {now.name}")
    delta = data[len(original):].decode("utf-8", errors="replace")
    if not original:
        return delta

    # A docker cp can snapshot the middle of a multi-line log entry. Ignore
    # any continuation of that pre-campaign entry, and resume at the first
    # complete NEW timestamped entry. Never classify the old tail as a case.
    offset = 0
    for line in delta.splitlines(keepends=True):
        if ENTRY.match(line):
            return delta[offset:]
        offset += len(line)
    return ""


def entries(text: str):
    record = []
    for line in text.splitlines():
        if ENTRY.match(line):
            if record:
                yield record
            record = [line]
        elif record:
            record.append(line)
        elif line.strip():
            raise ValueError("New log begins with an incomplete entry")
    if record:
        yield record


def validate_rules(rules: object) -> list[dict]:
    if not isinstance(rules, list):
        raise ValueError("Allowlist must be a JSON list")
    for rule in rules:
        required = {"type", "terminal_frame_regex", "reason"}
        optional = {"message_regex"}
        if (not isinstance(rule, dict) or
                not required.issubset(rule) or
                not set(rule).issubset(required | optional) or
                not all(isinstance(value, str) and value for value in rule.values())):
            raise ValueError("Each allowlist rule needs type, terminal_frame_regex and reason; message_regex is optional")
        re.compile(rule["terminal_frame_regex"])
        if "message_regex" in rule:
            re.compile(rule["message_regex"])
    return rules


def classify(kind: str, message: str, frames: list[str], rules: list[dict]) -> dict | None:
    if not frames:
        return None
    for rule in rules:
        if kind != rule["type"]:
            continue
        if re.fullmatch(rule["terminal_frame_regex"], frames[-1]) is None:
            continue
        if "message_regex" in rule and re.fullmatch(rule["message_regex"], message) is None:
            continue
        return rule
    return None


INNER_END = re.compile(r"^\s*--- End of inner exception stack trace ---\s*$")


def _has_inner_delimiter(line: str, position: int) -> bool:
    """Check preceding '--->' without copying a potentially long line prefix."""
    index = position - 1
    while index >= 0 and line[index] in " \t":
        index -= 1
    return index >= 3 and line[index - 3:index + 1] == "--->"


def _exception_headers(record: list[str]):
    """Recognize top-level headers and only explicitly delimited inner headers."""
    for index, line in enumerate(record):
        first = True
        for match in EXCEPTION.finditer(line):
            if match.group(1) == "Error" or not match.group(1).endswith(("Exception", "Error")):
                continue
            if first:
                first = False
                yield index, match
            elif _has_inner_delimiter(line, match.start()):
                yield index, match


def _header_message(record: list[str], headers: list[tuple], position: int) -> str:
    """Extract one message without swallowing a same-line nested header."""
    index, match = headers[position]
    next_header = headers[position + 1] if position + 1 < len(headers) else None
    end = next_header[1].start() if next_header and next_header[0] == index else len(record[index])
    message = record[index][match.end():end].rstrip()
    if next_header and next_header[0] == index and message.endswith("--->"):
        message = message[:-4].rstrip()
    return message


def _assign_stack_frames(record: list[str], headers: list[tuple], findings: list[dict]) -> None:
    """Track .NET nested stack sections and assign each frame to its owner."""
    stack: list[int] = []
    by_line: dict[int, list[tuple[int, bool]]] = {}
    for position, (index, match) in enumerate(headers):
        nested = _has_inner_delimiter(record[index], match.start())
        by_line.setdefault(index, []).append((position, nested))

    for index, line in enumerate(record):
        for position, nested in by_line.get(index, []):
            if nested and stack:
                stack.append(position)
            else:
                stack = [position]
        if INNER_END.match(line) and len(stack) > 1:
            stack.pop()
            continue
        frame = FRAME.match(line)
        if frame and stack:
            findings[stack[-1]]["frames"].append(frame.group(1))


def _finish_finding(finding: dict, rules: list[dict]) -> None:
    """Classify a finding after its owned frames have been assembled."""
    frames = finding["frames"]
    rule = classify(finding["type"], finding["message"], frames, rules)
    finding["terminal_frame"] = frames[-1] if frames else None
    finding["frames"] = frames[:5]
    finding["allowed"] = rule is not None
    finding["reason"] = rule["reason"] if rule else None


def _classify_record(record: list[str], source: str, rules: list[dict]) -> list[dict]:
    entry = ENTRY.match(record[0])
    if entry is None:
        raise ValueError(f"Invalid log record header in {source}")

    headers = list(_exception_headers(record))
    findings = [
        {"log": source, "timestamp": entry.group(1), "timezone": entry.group(2),
         "type": match.group(1), "message": _header_message(record, headers, position),
         "frames": []}
        for position, (_, match) in enumerate(headers)
    ]
    _assign_stack_frames(record, headers, findings)
    for finding in findings:
        _finish_finding(finding, rules)
    return findings


def _scan_log(path: Path, baseline_dir: Path, rules: list[dict]) -> tuple[int, list[dict]]:
    baseline = baseline_dir / path.name
    text = added_text(path, baseline if baseline.exists() else None)
    records = 0
    findings = []
    for record in entries(text):
        records += 1
        findings.extend(_classify_record(record, path.name, rules))
    return records, findings


def scan(log_dir: Path, baseline_dir: Path, allowlist: list[dict]) -> dict:
    rules = validate_rules(allowlist)
    if not baseline_dir.is_dir():
        raise ValueError(f"Missing pre-campaign log baseline: {baseline_dir}")
    if not log_dir.is_dir():
        raise ValueError(f"Server log directory missing: {log_dir}")
    files = sorted(log_dir.glob("*.log"))
    if not files:
        raise ValueError("No server log files found")
    missing = {p.name for p in baseline_dir.glob("*.log")} - {p.name for p in files}
    if missing:
        raise ValueError(f"Pre-campaign log file disappeared: {', '.join(sorted(missing))}")

    findings = []
    records = 0
    for path in files:
        count, exceptions = _scan_log(path, baseline_dir, rules)
        records += count
        findings.extend(exceptions)
    unexpected = sum(not item["allowed"] for item in findings)
    return {"status": "failed" if unexpected else "passed",
            "records_scanned": records, "exceptions": findings,
            "unexpected_exceptions": unexpected}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", required=True, type=Path)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--allowlist", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--copy-exit", type=int, default=0,
                        help="Exit status from docker cp; nonzero always fails the oracle")
    args = parser.parse_args()
    try:
        if args.copy_exit != 0:
            raise ValueError(f"Failed to copy server logs: docker cp exited {args.copy_exit}")
        rules = validate_rules(json.loads(args.allowlist.read_text()))
        result = scan(args.logs, args.baseline, rules)
    except (OSError, ValueError, re.error) as error:
        result = {"status": "error", "reason": str(error)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"Server log oracle: {result['status']}; unexpected={result.get('unexpected_exceptions', 'unknown')}")
    return int(result["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
