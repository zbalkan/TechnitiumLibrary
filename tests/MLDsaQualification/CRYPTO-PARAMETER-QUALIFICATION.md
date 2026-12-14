# Cryptographic parameter qualification

Baseline: b884266b97bb8a2e67ebde79b9652e8c4fa7f01a. Test-only branch.
The pqc-ready-dotnet catalogue (69b611f) motivates independent algorithm, parameter and policy checks; its CNSA policy is not a DNSSEC acceptance oracle.

- Q01: actual ML-DSA-44/65/87 keys and signatures, cross-set matrix, truncated controls and distinct same-set key.
- Q02: pure deterministic/hedged, contexts 1/255, HashML-DSA SHA-512, external SHA-256/512 prehash. BC 2.7.0 exposes no HashML-DSA SHAKE256 parameter set; do not fabricate one.
- Q03: SHA-1/256/384 DS matching and DNSKEY authentication, independent digest input, corrupt digest. Existing unsupported-digest tests retained. SHA-1 is a legacy compatibility test, not signing guidance.
- Q04: add RSA 3072/4096 and Ed448; retain RSA 2048, ECDSA P-256/P-384 and Ed25519 tests.
- Q05: DS and RRSIG algorithm mismatch (including cryptographically valid mislabelled signatures), unknown DNSKEY dispatch and unknown algorithms alongside a valid path; existing policy/provenance cases retained.
- Q06: seven isolated behavioural mutations, each requiring the complete focused suite to execute and specified assertions to fail. Compilation failures, timeouts, missing anchors and surviving mutants do not count as kills.

References: FIPS 204; RFC 4034; draft-westerbaan-dnssec-mldsa-04; existing resolver policy.
