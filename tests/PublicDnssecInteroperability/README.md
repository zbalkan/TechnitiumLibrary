# Public ML-DSA-44 resolver interoperability specification

This supplementary integration suite is deliberately separate from deterministic
qualification. It is not part of the upstream contribution. No production API,
trust anchor or validation policy is changed.

## Normative test contract

P01: Run the ten published dnstest.dev cases below with a fresh local cache,
DNSSEC enabled, ordinary root trust anchors and EDNS payload size 1232.
Direct recursion contacts the public hierarchy; forwarding uses a single
explicit IP endpoint. Each provider is tested independently. The provider
need not implement ML-DSA itself.

P02: Forwarding requests must set RD=1, DO=1 and CD=1. Assert these flags for
every request emitted by the candidate, including DS and DNSKEY acquisition.
Retain requests and received responses before local validation. The separate
raw TCP CD=1 controls request the target A, DS and DNSKEY RRsets. They confirm
the expected algorithm inventory, matching DS/key identifiers and ML-DSA
wire dimensions, but are never installed as trust anchors or treated as
authenticated. The CD=0 A probe records provider reference behaviour only.

P03: A successful result must be NOERROR with a nonempty IN A RRset at the
requested owner, every matching A record marked Secure by local validation,
and a locally Secure RRSIG of the specified algorithm. Neither AD nor
reachability alone qualifies a case.

P04: A negative result must throw a DNSSEC validation exception whose
response or nested DNSSEC exception contains the intended RRset, marked
Bogus, the expected algorithm's RRSIG and locally recorded DnssecBogus
or SignatureExpired as applicable. Upstream SERVFAIL, missing material,
unrelated exceptions, and transport failures never satisfy P04.
Order-dependent DNSKEY diagnostics are reported as inconclusive rather
than credited as successful rejection.

P05: A provider without usable CD=1 records is not a failing implementation
of Technitium; its interoperability result is incomplete. Fixture inventory
and signature availability are checked but fixture corruption semantics
are taken from the published descriptions. Unexpected fixture content
requires investigation, not automatic reinterpretation. No automatic
fallback to a different provider is permitted within a forwarding case.

P06: Capture DNS message reserializations (not packet captures), local
authentication statuses, EDE, endpoint/protocol where available, UTC,
candidate SHA and all results. The recursive raw trace covers responses
exposed by the existing API, not every nested DNSKEY/DS query.

## Scenarios

All names have the suffix .dnstest.dev. The published parent of the ML-DSA
cases uses algorithm 18 alone; the upgrade/downgrade cases are meaningful
only with established ML-DSA authentication.

| Prefix | Expected local outcome | Required algorithm | Failed RRset/reason |
|---|---|---|---|
| valid.mldsa44 | Secure | 18 | — |
| invalid.mldsa44 | Rejected | 18 | A, bogus |
| expired.mldsa44 | Rejected | 18 | A, expired |
| invalid-dnskey.mldsa44 | Rejected | 18 | DNSKEY, bogus |
| expired-dnskey.mldsa44 | Rejected | 18 | DNSKEY, expired |
| dual-valid.mldsa44 | Secure | 18 | — |
| upgrade.mldsa44 | Secure | 18 | valid PQ path |
| downgrade.mldsa44 | Rejected | 18 | DNSKEY, bogus (strict policy) |
| valid.alg13 | Secure | 13 | — |
| invalid.alg13 | Rejected | 13 | A, bogus |

Five profiles: recursive, cloudflare (1.1.1.1), google (8.8.8.8),
quad9 (9.9.9.9), adguard (94.140.14.140). Ten cases each. Provider support
and CD behaviour are measured, not assumed. No encrypted transport or
full server deployment is necessary for this resolver-only contribution.

PASS is credited only for the required observed outcome and available
control material. FAIL is an unexpected local outcome or unexpected
exception. MATERIAL_UNAVAILABLE means a CD control did not provide the
documented material (including possible fixture changes);
UPSTREAM_LIMITATION means the candidate did not receive usable upstream
responses; NETWORK_UNAVAILABLE means bounded transport/connectivity
failure; INCONCLUSIVE means the required rejection attribution is absent.
These four incomplete outcomes are never counted as passes. A job may
complete successfully with incomplete observations, but fullyQualified
is true only if all ten pass. CI fails on FAIL and incomplete execution.
Review the report, not only the workflow conclusion.

## Follow-up investigation (PI-F01–04)

- PI-F01: Run 48105897861, Cloudflare artifact 16186948412, showed two
  DS-matched keys (13 and 18). Independent OpenSSL 3.5.5 / dnspython
  verification established valid algorithm-13 and cryptographically invalid
  algorithm-18 signatures for both DNSKEY and A RRsets. The strict resolver
  must reject at DNSKEY authentication. The test also checks these semantics
  against live control material, using the candidate verifier as a fixture
  consistency check (not as an independent cryptographic oracle).
- PI-F02: Controls permit two attempts; Quad9 validation permits two attempts
  with a five-second timeout. No alternate provider is used. Retain all
  unresolved observations; retries do not prove a provider defect.
- PI-F03: Record full exception chains, nested DNSSEC responses, cache queries,
  hits and stores (including bad cache), and remaining validation budgets.
  A no-response wrapper after receipt of the requested answer or with a
  non-transport inner exception is inconclusive, not established network loss.
  Cache evidence is observational, not a complete outbound packet trace.
- PI-F04: The classical-recursive profile runs only valid.alg13 and
  invalid.alg13 against the pinned upstream and candidate in separate
  processes on the same runner. The same test source is compiled for both.
  Compare authentication status, EDE, exception and budget evidence. Public
  answers may change; a differing observation requires investigation, not an
  automatic regression claim. This differential is diagnostic, not a substitute
  for the existing deterministic classical differential.

Run: dotnet run --project tests/PublicDnssecInteroperability -c Release -- cloudflare /tmp/public-dnssec-evidence

References:
- https://dnstest.dev/
- https://dnstest.dev/post-quantum/
- https://blog.cloudflare.com/post-quantum-dnssec-1111/
- RFC 4035 sections 3.2 and 5.3; RFC 6840 section 5.11 (local strict policy is additional).

## Timeout sensitivity investigation (PI-F03)

No DNSSEC algorithm-specific timeout is specified by draft-westerbaan-dnssec-mldsa-04.
RFC 7766 and RFC 9210 define TCP transport/operational requirements, not a PQC
query deadline. The prior 3000 ms, one-attempt recursive profile failed in the
inherited TCP query wait. This experiment does not change library defaults.

T01: Compare 2000, 3000, 5000 and 10000 ms, one attempt, same two observed
authoritative IPv4 addresses. Repeat twice, reversing timeout order on the
second repetition. Test a fresh DNSKEY connection, an A query followed by a
DNSKEY query on the same connection object, and a classical DNSKEY control.
Capture elapsed time, response bytes (reserialised length), RRset and algorithm
inventory, exceptions and endpoint. No authentication is claimed by raw probes.
A peer may close and the connection object may reconnect, so the sequence does
not independently prove physical TCP socket reuse.

T02: Compile the identical raw probe against pinned upstream and candidate,
on the same runner. The upstream parser need not validate algorithm 18 to
test whether it can retrieve its records. Also run independent dig controls
when dig is installed. Nonresponses and absent dig are reported, not passes.

T03: Run fresh-cache recursive resolution of valid/invalid ML-DSA and valid
classical names with each timeout, plus the 2000 ms / two attempts / two
concurrent queries library defaults. Keep the 75-second overall deadline
constant, repeat twice, and retain all timings, exceptions, trace records and
budget observations. Only locally Secure records and required Secure RRSIG
satisfy positive authentication; invalid signature rejection requires Bogus
and DnssecBogus. The negative control is diagnostic, not a replacement for P04.

T04: Compare outcome counts and elapsed time by timeout, endpoint and phase.
A larger timeout alone is justified only by repeatable recovery of otherwise
timed-out valid queries, without accepting invalid data. Independent raw
timeouts suggest a transport/path/authority limitation; raw success with
recursive failure motivates examination of the recursive query sequence.
This is a bounded diagnostic experiment, not statistical latency qualification.
Successful workflow completion proves evidence collection only. An
UNEXPECTED_SECURE result in the negative control requires investigation.

Run: dotnet run --project tests/PublicDnssecInteroperability -c Release -- timeout-recursive /tmp/timeout-evidence
