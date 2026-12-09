# ML-DSA-44 resolver — final qualification and evidence record

**Date:** 9 December 2026  
**Disposition:** Frozen develop-based B04 production tree. No further production changes established as necessary. Original feat/pqc submission work deferred by owner.

## Revisions and scope

| Role | Commit |
|---|---|
| Upstream/fork master | e977ca5c56e0eda080b17fcd6eb4291c108be7db |
| Develop B00 | 8d5afb7988f328dc9cafe5cad9e3c82834373536 |
| DNSSEC prerequisites B01 | 10b6d27b6676d3248ad68d098b52175bafe51e6b |
| B02 | ffb0015ccb972d412745e47a5f184033b57a7d7f |
| B03 | c7589147e3b0815b5591fd9a53970988a6baa1af |
| B04 production | 12ecc252ad92cc9ce20f8a141b6451434abcc524 |
| B04 qualification | c04fb1d7bd5d57e5558979253459f861fc5e386f |
| B03 resource qualification | 8e4961118ec78d4465e753a4f90c2051d2836fe8 |
| Original feat/pqc | 15e1e25f867c415d0cb103ae26b81ab6bc3effe1 |

Verified B04 is 7 ahead and 0 behind develop, and 5 ahead of B01. Six production files change relative to B01 (+645/-112). The B04 qualification branch adds only test/workflow/SDK configuration. B03→B04 changes only the traversal in DnsClient.cs (+4/-2). Resource evidence remains explicitly B03.

[Contribution-only diff](https://github.com/zbalkan/TechnitiumLibrary/compare/10b6d27b6676d3248ad68d098b52175bafe51e6b...12ecc252ad92cc9ce20f8a141b6451434abcc524).
[Develop-based PR draft](ML-DSA-44-RESOLVER-PR-DRAFT-DEVELOP.md). The historical master-based draft is preserved.

## Evidence verification

All 14 principal GitHub Actions artifact archives were downloaded and independently checked locally using a read-only Python standard-library verifier. ZIP CRC checks passed for all archives. Their recorded revisions, expected report counts, outcomes, dependency versions, benchmark SDK/BDN versions and iteration configuration were checked. Classical differential reports are identical and contain nine matching expected scenarios. All 15 mutation build logs report successful builds with zero errors, expected failing scenario names occur in their test logs, scenario totals remain 172 and the recorded failure exits are 1. The baseline mutation control passes all 172. Both isolated BIND profiles report 57 baseline and 8 negative outcomes, with zero failures and the exact pinned image digest. All sixteen matched benchmark JSON reports have the expected production SHA, SDK 10.0.404, BDN 0.15.8, five warmup/eight measured iterations and correct verification/retrieval counts. B03 load evidence covers 60 configurations on each operating system with 256 operations per worker; counts agree with the expected fixture workload. Twelve memory configurations per operating system have internally consistent retained-byte deltas and per-entry calculations.

The 18 isolated recursive outcomes and 129,960 zone-membership comparisons are corroborated by the principal CI job log. Archive validation checks recorded evidence, not an independent rerun or proof of the complete DNSSEC implementation. All 13 jobs in the four principal runs succeeded. Full mandatory functional qualification is Ubuntu-based; performance and resource qualification are cross-platform.

## Evidence index and SHA-256

Archive names below are local preservation names. Original artifacts remain linked by exact run and artifact IDs. SHA-256 values describe the retrieved ZIP bytes; checksums support later integrity checking, not independent attestation of the runner.

| Archive | Run | Artifact | SHA-256 |
|---|---:|---:|---|
| B04-classical-differential.zip | 48342679001 | 16302569058 | 52ebc2bb6865620f8bfd25a5248889793a19e5b0c6b5dcf4ab10c9c52d25ebfb |
| B04-mutation.zip | 48342679001 | 16304681138 | da68848885dab9064a086be5c53dafd4de1a93790a44b412c562c9e0b1e2062f |
| B04-bind-migration.zip | 48342679001 | 16302988627 | 8e961948690636dc4608c046640c83d6983d47ebd73958f6bb736111d7f1b641 |
| B04-bind-pure.zip | 48342679001 | 16304751025 | 34139817ac702cb1725ef2cd8b965bcfb10268cbf45fea0a07f246101062b6e7 |
| B04-classical-windows.zip | 48342679365 | 16306825035 | 81c89ee3bd3e93a58ea251ead91566c3366c359fc047eb7c3396e07a85486db6 |
| B04-classical-linux.zip | 48342679365 | 16306300526 | 70312f6e25237fff092694f6516f0f243a8937c689c93047a178ae4c3e7572e5 |
| B04-strict-linux.zip | 48342678908 | 16304926604 | 18ee960d28e3c46945ebef0b73b206b87365e7e87f1412b00e7e0217348822cb |
| B04-strict-windows.zip | 48342678908 | 16302929808 | 82a650d368bdfb8db622a077060fa690529b45eb59f7c89a9d9f82d4a8c3adf8 |
| B03-crypto-linux.zip | 48343287685 | 16306191240 | 5db2413edf27662710e15442e3c3ae71dcb9dec0a307211f765d9f3b096f8af9 |
| B03-crypto-windows.zip | 48343287685 | 16304597911 | 8022857b59f4a9ddb883a2bd3c094b25b60884a8ba184925755c856c504113e8 |
| B03-load-windows.zip | 48343287685 | 16304373631 | abc7a09c162151dbcc9953e2481e0135c6d4b72a4b52ba2dae64d038b3579176 |
| B03-load-linux.zip | 48343287685 | 16303934656 | 452103541650edeafa28d904e148f5dd789710469fc6ee8f99617212d64c32c0 |
| B03-memory-windows.zip | 48343287685 | 16302999130 | 27000e3c0189c482a6ada26306f300aa971a2e4f4065fc22b33c28dc7202825a |
| B03-memory-linux.zip | 48343287685 | 16302684232 | 3464bb47ba54e9968e89ddeeab0777493f67a7d54f2d95aedd66e745f919d4a8 |

Principal runs: [functional](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48342679001), [classical](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48342679365), [strict cache](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48342678908), [resources (B03)](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48343287685).

## Residual compiler diagnostics

Archive inspection established four nullable-reference warnings in the successful B04 mutation baseline build (zero errors). See the baseline.build.log inside the mutation artifact and the [pinned resolver source](https://github.com/zbalkan/TechnitiumLibrary/blob/12ecc252ad92cc9ce20f8a141b6451434abcc524/TechnitiumLibrary.Net/Dns/DnsClient.cs).

| Location | Diagnostic | Disposition |
|---|---|---|
| 3459 | CS8600, nullable DS result assigned to a nonnullable local | Annotation discrepancy; the inherited B01 local was nullable. No new runtime failure established. |
| 3538 | CS8602, nullable authority lookup name | Short-circuit guard protects the dereference when the name is absent. Compiler does not infer the helper's non-null postcondition. |
| 5727 | CS8604, nullable ECS configuration at second cache lookup | Mutable configuration field; no failure under the qualified stable-configuration workload. |
| 5729 | CS8604, nullable cache reference at second lookup | Mutable configuration field; no failure under the qualified stable-configuration workload. |

Record these diagnostics rather than describing the build as warning-free. Do not silently suppress warnings or change configuration observation semantics. The first two may be cleaned up when preparing the next production revision; the latter two require an explicit configuration-lifecycle decision if changed. A subsequent production revision requires full qualification. B04 remains unchanged.

## Closure and remaining gates

| Item | Disposition |
|---|---|
| P08.1–P08.7 technical review | Complete within documented scope |
| P08.8 library/server interface review | Complete at source level; combined runtime not qualified |
| P08.9 submission draft and evidence record | Prepared separately on documentation branch |
| Submission target | Deferred: PR #70 targets master; B04 is develop-based; a direct replacement would add unrelated changes |
| General DNSSEC prerequisites | Await owner/maintainer coordination |
| Strict policy acceptance, attribution and contribution terms | Await owner/maintainer decision |
| Server BouncyCastle alignment | Separate authoritative/server integration workstream; library 2.7.0 versus server PR 2.6.2 |
| Original feat/pqc and PR #70 | Deferred by owner; unchanged |
| Historical production and qualification branches | Preserve unchanged |

No new experiments, production commits, upstream PR changes, merges, tags or branch deletions were performed. Do not transfer the B04 result to a different production tree without qualification. This closes the develop-based workstream, not the upstream submission gates.
