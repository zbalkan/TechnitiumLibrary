# ML-DSA-44 DNSSEC resolver validation — develop-based submission draft

**Draft only; do not post to PR #70 or replace its branch until the owner authorises the submission target and prerequisite handling.**

## Scope and wire profile

Adds resolver-side ML-DSA-44 DNSSEC support (algorithm 18, MLDSA44) using BouncyCastle.Cryptography 2.7.0 and .NET 10. The wire profile follows [draft-westerbaan-dnssec-mldsa-04](https://datatracker.ietf.org/doc/html/draft-westerbaan-dnssec-mldsa-04) (work in progress) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The [IANA registry](https://www.iana.org/assignments/dns-sec-alg-numbers) references compatible revision 03.

| Property | Value |
|---|---|
| DNSKEY public-key encoding | 1,312 octets |
| RRSIG signature encoding | 2,420 octets |
| Signature profile | Pure ML-DSA-44, empty context |
| Message | RFC 4034 §3.1.8.1 canonical signing input |

Existing DNSSEC record handling, canonicalisation, cache infrastructure, transport and cryptographic resource limits are reused. Authoritative signing, key lifecycle management, HashML-DSA and MTL-ML-DSA remain outside scope.

## Authentication policy

An eligible authenticated ML-DSA DS for a delegation or an applicable configured ML-DSA trust anchor establishes a mandatory ML-DSA authentication requirement. A classical signature alone cannot satisfy that requirement. This is a deliberate local downgrade-protection policy informed by draft §7.2, beyond the default single-valid-path recommendation in RFC 6840 §5.11. It is not a universal algorithm requirement.

Structurally complete wrong-length ML-DSA public keys retain their wire representation in DNSKEY RRsets but cannot verify signatures. Wrong-length signatures fail verification. Cached authentication is rechecked when necessary to satisfy strict policy. Existing resource limits are retained; there is no separate ML-DSA cache format or validation budget.

## Prerequisites and production scope

Two separately maintained general DNSSEC corrections are [per-record DS eligibility](https://github.com/zbalkan/TechnitiumLibrary/commit/2ed9d1278f7b2e1cfb94378f022355aeb76c6116) and [DNSKEY/DS identity checks](https://github.com/zbalkan/TechnitiumLibrary/commit/10b6d27b6676d3248ad68d098b52175bafe51e6b). Their upstream integration must precede or accompany this contribution.

The develop-based production candidate is [12ecc25](https://github.com/zbalkan/TechnitiumLibrary/commit/12ecc252ad92cc9ce20f8a141b6451434abcc524), qualified through [c04fb1d](https://github.com/zbalkan/TechnitiumLibrary/commit/c04fb1d7bd5d57e5558979253459f861fc5e386f). The [contribution-only comparison](https://github.com/zbalkan/TechnitiumLibrary/compare/10b6d27b6676d3248ad68d098b52175bafe51e6b...12ecc252ad92cc9ce20f8a141b6451434abcc524) changes six production files and excludes unrelated develop changes and test infrastructure. If submission targets master before develop is integrated, prepare and qualify a target-specific stack instead of replacing the PR head directly.

## Qualification

[Mandatory qualification run 48342679001](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48342679001) verified production-tree correspondence, Release build and all 344 expected outcomes on Ubuntu.

| Family | Passed |
|---|---:|
| Deterministic | 172/172 |
| Isolated recursive | 18/18 |
| Classical differential | 9/9 |
| Targeted mutations | 15/15 killed |
| BIND migration | 65/65 |
| BIND pure ML-DSA | 65/65 |

The deterministic suite includes 129,960 successful zone-membership equivalence comparisons. Mutation qualification requires successful build and expected test failure, not abnormal termination. BIND integration uses a pinned image in an isolated environment. The build is successful but not warning-free; see the qualification evidence record.

## Performance

Matched [classical](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48342679365) and [strict-cache](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48342678908) measurements cover Linux and Windows with SDK 10.0.404. Small allocation reductions remove empty anchor dictionaries, suffix strings and temporary section traversal collections.

| Classical operation | Prerequisite baseline | Candidate allocation |
|---|---:|---:|
| Default forwarding | 1,312 B | 1,312 B |
| Configured classical anchor | 1,312 B | 1,376 B |
| Unrelated ML-DSA anchor | 1,312 B | 1,376 B |
| DNSKEY cache | 784 B | 1,008 B |
| DS cache | 1,680 B | 1,912 B |

DNSKEY and DS benchmark allocations include caller policy state. Strict warm-cache costs are dominated by cryptographic reauthentication; one verification for DNSKEY/DS and two for forwarding, with zero upstream requests. Final matched B03/B04 strict forwarding averaged 126.39 µs on Linux and 230.31 µs on Windows with approximately 132.65 KiB allocated per operation. These are synthetic benchmark results, not production throughput or latency promises.

[Resource qualification](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48343287685) used the immediate production predecessor [c758914](https://github.com/zbalkan/TechnitiumLibrary/commit/c7589147e3b0815b5591fd9a53970988a6baa1af). ML-DSA primitive verification allocated 58,720 B versus 5,928 B for Ed25519. Retained managed memory for 10,000 cached signed DNSKEY entries was approximately 73 MiB versus 13–14 MiB. Synthetic concurrency tests show rising tail latency at high worker counts. These measurements reflect the tested provider and fixtures, not universal algorithm or production-server costs. No dedicated scheduling or cache resource mechanism is introduced.

## Qualification boundaries

General DNSSEC cache provenance, TTL correctness, unknown delegation-boundary discovery, transport changes and authoritative signing remain separate workstreams. Historical public-network interoperability was largely inconclusive, including TCP retrieval failures. Isolated BIND qualification is distinct from live Internet coverage. The complete mandatory suite is Ubuntu-based, while separate resource and performance experiments cover both platforms. Combined DNS Server integration remains separate, including BouncyCastle alignment.

See [qualification evidence and handover](ML-DSA-44-RESOLVER-QUALIFICATION.md) for exact evidence identities, archive checksums, and outstanding integration decisions.
