# Fuzzing fixture

Scripts that configure a Technitium DNS Server instance as a fuzzing target
through its HTTP API, check the result, and optionally save a backup.
Restoration remains disabled in CI until backup consistency is qualified. They use the Python standard library only (Python 3.11+).

This fixture lives in TechnitiumLibrary. The GitHub Actions workflow builds
this branch of the library alongside a pinned upstream DnsServer checkout,
using the sibling-directory layout expected by the server project references.

Scope for this phase: the server and TechnitiumLibrary over DNS-over-UDP and
DNS-over-TCP. DNS apps, the HTTP API as a target, DoT, DoH, DoQ, plain
DNS-over-HTTP and the PROXY protocol are out of scope and disabled by the
base profile.

## Layout

| Path | Purpose |
|---|---|
| `profiles/base.toml` | Authoritative zones with restricted recursion to exercise blocking, rate limits removed, full stack traces in the logs |
| `zones/*.zone` | RFC 1035 zone files imported into the four fixture zones |
| `tdns.py` | API client, profile loading, serialisation and comparison |
| `wait_ready.py` | Waits until the API accepts a login |
| `provision.py` | Applies a profile; `--backup` saves a settings backup zip |
| `verify.py` | Diffs settings and zone options against the profile, then queries each zone's SOA over UDP and TCP |
| `restore.py` | Restore utility; not used by fuzzing CI until backup consistency is resolved |
| `fuzz_dns.py` | Seeded malformed DNS packet campaign, UDP/TCP liveness oracle and JSON evidence |
| `stateful_tcp.py` | Stateful TCP framing probes: fragmented, sequential, pipelined and incomplete messages |
| `log_oracle.py` | Detect unexpected exception records added to server logs after provisioning; write JSON evidence and fail the job |
| `log_exception_allowlist.json` | Known parser-rejection types and terminal stack frames permitted by the server-log oracle |
| `network_negative_control.py` | Send a deterministic compression-loop DNS packet and verify the logged exception reaches the strict oracle |
| `tests/` | Unit and end-to-end tests against local fakes of the API and DNS listeners |

## Environment

| Variable | Used by | Meaning |
|---|---|---|
| `FIXTURE_API_URL` | `wait_ready.py`, `provision.py`, `verify.py`, `restore.py` | API base URL, default `http://127.0.0.1:5380` |
| `FIXTURE_API_USER` | `wait_ready.py`, `provision.py`, `verify.py`, `restore.py` | Default `admin` |
| `FIXTURE_API_PASSWORD_FILE` or `FIXTURE_API_PASSWORD` | `wait_ready.py`, `provision.py`, `verify.py`, `restore.py` | Admin password |
| `FIXTURE_TSIG_SECRET` | profiles | Base64 TSIG secret for `fuzz-key` |
| `FIXTURE_FUZZER_NET` | all profiles | Fuzzer subnet included only in the recursion ACL for blocked-domain testing |
| `FIXTURE_DNS_HOST`, `FIXTURE_DNS_PORT` | `verify.py` | DNS listener for the smoke queries, default `127.0.0.1:53` |

## Profiles

Values under `[settings]` use the shape that `/api/settings/get` returns, so
`verify.py` can compare them directly; `provision.py` converts them to the
form `/api/settings/set` expects. Settings that the server accepts but does
not report under the same key go in `[settings_write_only]`. A variant names
its parent with `extends` and changes inherited zones through
`[zone_options."<zone>"]`. Secrets are written as `${ENV:NAME}`.

Authoritative SOA probes use RD=0. Blocked-domain probes use RD=1 over
both UDP and TCP: Technitium checks blocked zones in its recursive path.
The base profile permits recursion only from loopback and the fuzzer subnet,
and disables the locally served special-use `.test` handler, which could
otherwise return NXDOMAIN without exercising blocking. CI creates an
`--internal` Docker network to prevent outbound traffic. Apply equivalent
network egress isolation when running the fixture manually.

## Running

```sh
python3 -m unittest discover -s tests -t . -v
python3 wait_ready.py
python3 provision.py --profile profiles/base.toml --backup out/fixture-backup.zip
python3 verify.py --profile profiles/base.toml
python3 fuzz_dns.py --output out/fuzz-evidence.json --seed 20261106 --count 80
python3 stateful_tcp.py --host 127.0.0.1 --output out/stateful-tcp-evidence.json
```

In CI the web service listens on `127.0.0.1` inside the server container, so
only the API-facing setup scripts run in a sidecar sharing its network
namespace. `fuzz_dns.py` and `stateful_tcp.py` run in a separate container on `fuzznet` without
API credentials and reaches the server only through its DNS listener
(see `.github/workflows/fuzz-fixture.yml`). The workflow runs on relevant pull requests and manual dispatches.
Signed UPDATE and AXFR/IXFR variants are deferred until the campaign
actually exercises those operations. The fixture sends 80 deterministic
malformed DNS inputs over UDP and TCP from a container on the isolated
Docker network. Response timeouts and disconnects are recorded rather
than automatically classified as server defects. A valid authoritative
SOA probe checks availability on both transports after every ten
inputs. Evidence includes the seed, outcome counts and, on a health
failure after at least one test input was sent, the last input in hexadecimal.
An initial baseline health failure has no triggering packet. This is a bounded
resilience campaign, not coverage-guided or DNS conformance testing.
Backup restoration remains disabled while consistency is unresolved.
Manual restoration requires the explicit `--delete-existing-files` flag because
it replaces existing zone data; `--flush-cache` additionally clears cache state.
The upstream server revision is pinned for reproducibility.

## Server exception oracle (Phase 1.1)

The fixture copies `/etc/dns/logs` after provisioning and after its network
campaigns. A byte-exact prefix is checked for each pre-existing log file;
a missing baseline file, modified prefix, unreadable logs, or failed `docker cp`
is a CI error. The final `docker cp` status is passed to the scanner, which
still writes `log-oracle-evidence.json` on errors. A baseline captured during
a multi-line record can end mid-record: the scanner ignores only that old
record's trailing continuation, then resumes at the first new timestamped
entry. Any new daily log file is scanned in full.

The allowlist currently has one rule: `DnsClientException` with its last
stack frame at `DnsDatagram.ReadFrom(Stream s)`. That pairing matches the
malformed domain-name rejection cases observed in fixture CI. It avoids an
unbounded list of rejection messages while still flagging unexpected parser
exceptions, including `IndexOutOfRangeException`, `NullReferenceException`,
and bare `Exception`. Inner exceptions are assessed independently. The
scanner records the exception type, message, timestamp, first five frames,
and terminal frame.

Each rule requires an exact exception type, a full-match regex for the
terminal stack frame, and a written reason; a full-match message regex is
optional for exceptional cases. No rule permits a stackless exception.
Additional rejection types such as `FormatException` or
`InvalidDataException` must be justified against observed server behavior
before being added. Type and location alone are conservative heuristics,
not a proof of semantic correctness, and the scanner only covers exceptions
actually written to server logs.

This is not a DNS response-semantics oracle or a definitive packet attribution
system. Phase 1.2 will isolate triggering inputs; Phase 1.6 will validate
responses to known-good requests.

## Live network-path negative control (Phase 1.5)

Before each fuzz campaign, the fixture snapshots the server logs and sends the
fixed malformed `compression-loop` DNS packet over UDP from its isolated fuzzer
container. It verifies that the server responds with matching query ID and
`FORMERR`, then polls the server logs for the pinned
`DnsClientException` / `DnsDatagram.ReadFrom(Stream s)` record.

The verifier runs the unchanged production allowlist and also runs the log
oracle with an **intentionally empty** allowlist. The production result must
accept this documented rejection, while the strict result must flag it as an
unexpected exception. The verifier writes its own JSON evidence and fails if
the packet is not processed, the log entry is missing, Docker copying fails,
the strict oracle misses it, or production classification reports a different
exception.

Only after a successful control does the workflow take a fresh baseline for
the normal 80-case campaign. The negative-control log entry is therefore not
included in the production campaign's exception count. A separate send report
records the exact packet and DNS response in hex.

**Scope limitation:** this control proves the end-to-end packet-to-log-to-oracle
path, but it uses an expected parser rejection deliberately made unexpected by
the strict configuration. It does not demonstrate that an arbitrary unexpected
exception is generated or caught over the network; those cases still require
the specialized parser regression corpus or an independently validated
network-reachable reproducer.
