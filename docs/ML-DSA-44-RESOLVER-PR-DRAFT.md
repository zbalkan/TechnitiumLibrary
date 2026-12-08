# ML-DSA-44 DNSSEC resolver validation — proposed PR description

**Submission draft — mandatory qualification passed; do not publish before owner approval and prerequisite/attribution confirmation.**

## Scope and wire profile

This contribution adds resolver-side DNSSEC validation for ML-DSA-44, algorithm 18 (MLDSA44), using BouncyCastle.Cryptography 2.7.0. It follows [draft-westerbaan-dnssec-mldsa-04](https://datatracker.ietf.org/doc/html/draft-westerbaan-dnssec-mldsa-04) (work in progress) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The [IANA algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml) references compatible draft revision 03.

| Property | Value |
|---|---|
| DNSKEY public-key encoding | 1,312 octets |
| RRSIG signature encoding | 2,420 octets |
| Signature profile | Pure ML-DSA-44; empty context |
| Message | RFC 4034 §3.1.8.1 canonical signing input |

No HashML-DSA prehash, authoritative signing, key generation, or separate cache format is introduced.

## Authentication policy

Algorithm support and mandatory ML-DSA authentication are distinct. An authenticated, eligible ML-DSA DS for the applicable delegation or an applicable configured ML-DSA trust anchor establishes the strict policy. Unauthenticated response signers cannot activate this policy. The DNSKEY must match the applicable DS; the SEP flag is not an eligibility requirement. A classical signature alone cannot satisfy an applicable mandatory ML-DSA authentication requirement. The policy is a deliberate downgrade-protection decision informed by draft §7.2, not a universal normative requirement of the draft.

Structurally complete wrong-length ML-DSA public keys retain their wire representation in DNSKEY RRsets, but cannot verify signatures. Wrong-length signatures fail verification. DNS message structural requirements remain unchanged. The existing UDP-to-TCP fallback and KeyTrap cryptographic resource limits are reused; there is no dedicated ML-DSA budget or DnssecMetrics API.

## Cache behaviour and measured overhead

Cached classical authentication cannot automatically establish a mandatory ML-DSA authentication path. Reauthenticate relevant cached evidence using the current cache architecture. Do not introduce a separate ML-DSA cache-provenance subsystem.

Historical [cache benchmark run 48156426853](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48156426853), [artifact 16212472614](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48156426853/artifacts/16212472614), BenchmarkDotNet 0.15.8 ShortRun, .NET 10.0.16, Linux, three measured iterations:

| Warm path | Ordinary mean | Strict mean | Ordinary allocation | Strict allocation | Ordinary / strict verifications per 2,000 operations |
|---|---:|---:|---:|---:|---:|
| DNSKEY | 290.9 ns | 74.5473 µs | 1.11 KiB | 68.60 KiB | 0 / 2,000 |
| DS | 726.2 ns | 69.2623 µs | 2.03 KiB | 62.67 KiB | 0 / 2,000 |
| Forwarding | 410.8 ns | 146.8551 µs | 1.48 KiB | 132.89 KiB | 0 / 4,000 |

All instrumented operations made zero upstream requests. These synthetic warm-cache measurements compare ordinary reuse with strict reauthentication; they are not production throughput estimates or isolated measurements of public-key decoding. The costs are retained for correctness pending general DNSSEC cache-provenance work.

## Prerequisites and qualification

The generic DS eligibility correction and DNSKEY/DS identity guards are separated into master-based commits [49a9091](https://github.com/zbalkan/TechnitiumLibrary/commit/49a9091f84d72c3f68a51c574bb3857eade42feb) and [0253190](https://github.com/zbalkan/TechnitiumLibrary/commit/02531900b4ecf4e33561ac86f14d4e8e0667492a). Their focused [qualification](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48163073426) passed 47/47 on each of Linux and Windows. Until these are integrated upstream, the complete stack against master necessarily includes them.

Consolidated implementation: [15c4c9d](https://github.com/zbalkan/TechnitiumLibrary/commit/15c4c9d7403644cbb66fe672a19a6b8cb466e47a). Qualification: [cc19ed9](https://github.com/zbalkan/TechnitiumLibrary/commit/cc19ed9b4474dbd929f0b7ba74f395bd36bf4215). [Mandatory qualification run 48163399689](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48163399689) completed successfully: 343/343, including production-tree equivalence verification and a successful Release build.

The historical production-equivalent candidate passed [343 mandatory scenarios](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48157996614): 171 deterministic, 18 isolated recursive, 9 classical differential, 15 targeted mutations, 65 BIND migration and 65 BIND pure ML-DSA. The current candidate adds an explanatory source comment and reorganises the commit ancestry. Repeat qualification confirmed all 343 required outcomes: 171/171 deterministic, 18/18 isolated recursive, 9/9 classical differential, 15/15 mutations killed, 65/65 BIND migration and 65/65 BIND pure ML-DSA.

Additional historical evidence: [malformed keys](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48151801257), [policy provenance](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48154146971), [controlled subtraction](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48154994943), [minimal candidate](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48155746284), [anchor ordering](https://github.com/zbalkan/TechnitiumLibrary/actions/runs/48157175640).

## Known limitations

Public recursive interoperability remains supplementary: historical direct recursive public testing produced 1 PASS and 9 INCONCLUSIVE outcomes, including TCP retrieval failures. Isolated BIND qualification is distinct from live public-network coverage. The historical classical public comparison also yielded identical inconclusive TooManyCryptoValidations diagnostics for an invalid classical fixture on upstream and candidate. Do not claim universal public interoperability or attribute the inherited transport path to ML-DSA. General cache provenance, TTL correctness, unknown delegation-boundary discovery, transport changes and authoritative signing remain separate workstreams.

## Submission gates (internal; remove before posting)

- Completed: final mandatory qualification and production-tree equivalence.
- Confirm prerequisite integration strategy with the owner.
- Confirm the contributor's authority to submit and acceptance of the upstream CONTRIBUTING.md copyright/IPR transfer terms. The existing GPL header is preserved pending that confirmation.
- Obtain owner approval before modifying PR #70 or its head branch.
