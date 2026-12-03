# DNS fuzzing CI responsibilities

The CI workflows have independent ownership and execution. They do not use
cross-workflow dependencies or share mutable runtime state.

| Workflow | Responsibility | Trigger |
| --- | --- | --- |
| `fuzz-qualification.yml` | Python fixture and coverage tests, parser build, oracle and resource invariants, seed and regression replays, and dnspython differential checks | Every PR; manual |
| `fuzz-coverage.yml` | Coverage-guided datagram AFL++ campaigns, corpus snapshots and clean-harness crash triage | Relevant PR changes; schedule; manual |
| `fuzz-specialized.yml` | Independent AFL++ campaigns for name, RDATA, EDNS, DNSSEC and serialisation; separate artifacts for each matrix target | Relevant PR changes; schedule; manual |
| `fuzz-fixture.yml` | Live DNS Server provisioning, negative control, deterministic UDP/TCP campaign, log-oracle evidence | Fixture-related PR changes; manual |

The qualification workflow is the primary fast correctness signal. Campaign
workflows retain their own harness builds because jobs run on separate workers,
but no longer duplicate the unit-test and deterministic replay suite. The live
fixture preserves the ordering of provisioning, log baselines, negative control,
campaign and exception classification because those operations share server state.

The live fixture is an *independent compatibility check*, not a substitute for
library qualification. At the pinned upstream `develop` revisions, DNS Server
currently fails to compile against TechnitiumLibrary `develop` because of
upstream API differences. This is a known qualification limitation, not a passing
integration test. Do not select the fixture check as a required PR status until
upstream synchronisation is restored.

Scheduled workflows run from the repository default branch; their scheduled
triggers are not active solely because the files appear in a feature branch.
A failure in one workflow does not imply failure in another. No job should
silence errors to make the external integration check appear successful.

Run artifacts and evidence remain scoped to their respective workflows.

## Serialisation findings: qualification boundary

The focused `serialization` campaign remains **failing** on the
TechnitiumLibrary `develop` baseline. In
[workflow run 47216442543](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/47216442543),
AFL++ saved 55 candidates. The clean uninstrumented harness reproduced an
exception for all 55; triage grouped them into 16 **provisional** stack
signatures. Neither the candidate count nor signature count establishes
independent root causes or production exploitability.

The reproduced failures occur after an initial successful
`DnsDatagram.ReadFrom` in the `serialization` target, during
`SemanticOracle.AssertRoundTrip`, which serialises the accepted datagram
and attempts to read it again. Recorded inner symptoms include DNS label
length errors, inconsistent RDLENGTH, `EndOfStreamException`, and
`NotSupportedException`. These are **parse–serialise–reparse findings**,
not demonstrated first-pass network crashes.

A source-level explanation that warrants targeted testing is the loss of DNS
label boundaries when a label itself contains a period:
`DeserializeDomainName` appends periods to assemble a string, whereas
`SerializeDomainName` splits that string on periods. These transformations
are not necessarily reversible for a raw label containing `0x2e`.
That observation does not yet explain all 55 candidates; other record and
length-handling behaviours require separate investigation.

Existing test-only investigations provide independently maintained,
SHA-256-checked reproductions for related symptoms:
[PR #12 (BUG-04)](https://github.com/zbalkan/TechnitiumLibrary/pull/12),
[PR #13 (BUG-05)](https://github.com/zbalkan/TechnitiumLibrary/pull/13),
and [PR #14 (BUG-06)](https://github.com/zbalkan/TechnitiumLibrary/pull/14).
They are **not merged** into this branch, and their passing reproducer jobs
confirm known observations rather than corrected behaviour.

The serialisation and name matrix jobs are **investigatory, non-required PR
checks** until their existing exception findings are analysed and resolved.
They may appear red in the GitHub Actions UI and should not be configured
as branch-protection required status checks. This is a check-selection
policy, not an instruction to mark the jobs successful. The fast qualification
workflow remains the required correctness signal; the separate datagram,
RDATA, EDNS, and DNSSEC results retain their own pass/fail evidence.

Keep the serialisation campaign's nonzero exit status and preserve its
uploaded crash, clean-replay, and environment evidence. Do not blanket-catch
the round-trip exception, classify a stored parse error as an escaping crash,
or automatically promote a provisional signature to a confirmed defect.
Review representative raw inputs and their first semantic divergence before
any production correction. Maintain independent qualification for the other
four specialised targets.

## Focused name-parser findings

The focused `name` campaign in
[workflow run 47218254351](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/47218254351)
saved **four** crash candidates. All four replayed on the clean harness as
`System.IndexOutOfRangeException` in
`DnsDatagram.DeserializeDomainName(Stream, ...)`. The triage report
produced **two provisional stack signatures**, three cases in one group
and one case with an additional recursive decompression stack frame.

The four candidate SHA-256 digests are:

| Digest (SHA-256) | Input bytes | Observed call path |
| --- | ---: | --- |
| `fba5570777f996530d8d05a0a0a62ae34f185e773a89e7166fcc6cc8b697f5c5` | 306 | Direct name deserialisation |
| `3b3e21258effa49e7047a512d7a8915371c0fb2b924690ea1dc38146cb2ee86b` | 268 | Recursive name decompression |
| `7185772ebd5e14478b102f1d7c6dc8a02371a2e73a9e92a52eacce2a421b9421` | 186 | Direct name deserialisation |
| `7f57088ddac0e5eab4db93e74bc228060a5396a82782ca744441d45aff74450d` | 133 | Direct name deserialisation |

The upstream deserialiser writes delimiter characters into a fixed
256-character buffer while constructing its presentation name. Source
inspection identifies potential length-boundary risks around the delimiter
writes, particularly after appending a compressed suffix. That is a
**candidate mechanism**, not yet a demonstrated minimal cause for these
four exact inputs. The optimised release stack traces identify the method
but are not sufficient to locate a precise failing source expression.

The `name` target calls `DeserializeDomainName` on arbitrary raw bytes;
it is not equivalent to an externally reachable DNS packet using that same
byte sequence. No live-server exploitability, first-pass request crash,
or single shared root cause has been established. Preserve the crash evidence
and test a minimal bounded-name reproducer before proposing a library fix.
