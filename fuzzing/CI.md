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

Keep the serialisation campaign's nonzero exit status and preserve its
uploaded crash, clean-replay, and environment evidence. Do not blanket-catch
the round-trip exception, classify a stored parse error as an escaping crash,
or automatically promote a provisional signature to a confirmed defect.
Review representative raw inputs and their first semantic divergence before
any production correction. Maintain independent qualification for the other
four specialised targets.
