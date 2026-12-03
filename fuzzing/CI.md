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
