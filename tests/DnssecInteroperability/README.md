# BIND interoperability qualification

The resolver is exercised against independent BIND 9.21.28 authoritative data.
The image is pinned to the published Linux/amd64 manifest from ISC's official
Docker Hub repository. The test runner checks the actual named version and
requires successful MLDSA44 key generation, signing, zone verification and
authoritative readiness. No signing code in TechnitiumLibrary is used.

The migration profile uses a classical root and test parent; the pure profile
uses MLDSA44 at both. Both profiles include classical and unsigned children
under an MLDSA44 parent. The root, parent and child authorities run separate
named processes in a single network-isolated container, using distinct
loopback IP addresses. The .NET test process joins only the network namespace
and runs without elevated privileges. Each profile is a separate process. Before the DNS client is initialised, the
harness installs local root hints and an anchor derived from BIND's root DS in
its dedicated build output, then invokes the existing reload APIs. This avoids
a race with the client's asynchronous initial root-hints load.

The independent matrix job in `mldsa-qualification.yml` runs both profiles.
Each profile must execute 57 distinct baseline/response-level cases and eight snapshot-suite cases;
image pull, runtime provider,
network routes and readiness of every zone are recorded before resolver tests.

The first increment covers positive authentication, denial, wildcard boundaries,
mixed algorithms, cross-zone CNAME, DNSKEY UDP truncation and TCP retrieval,
and direct TCP against an explicitly anchored authority. After the valid
baseline passes, a separate process validates controlled zone
snapshots served by the restarted child authority: NEG01 corrupts one ML-DSA
answer signature, NEG02 removes the only answer signature, and NEG04 removes
the ML-DSA signature while preserving the independently verified classical
signature. NEG05 corrupts only the classical signature and NEG06 removes it;
both must authenticate using ML-DSA. NEG03 corrupts the DS-matched ML-DSA DNSKEY signature in nsec3.test
and removes other DNSKEY signatures to isolate the cryptographic failure;
the complete DNSKEY RRset and authenticated DS remain unchanged. NEG07 removes all ML-DSA DNSKEY signatures in
keydual.test while retaining the authenticated DS records and valid classical
DNSKEY signature. Both must reject the intended DNSKEY RRset. NEG09 uses a dual-algorithm
child under the ML-DSA example parent with only its classical DS published.
The baseline must authenticate through the classical signature; removing the
ML-DSA answer signature must not change that result. Both algorithms remain
present in the authenticated DNSKEY RRset. NEG10 is covered by the existing
A legacy.example and unsigned delegation cases in both profiles. NEG08 runs
before zone mutation, using an ephemeral TCP replay of authenticated BIND
NSEC and NSEC3 wildcard responses and their DNSKEY RRsets. Each replay must
accept the intact response and reject the identical signed answer without
its denial records, with NSECMissing. Serialized replay datagrams are retained
for both variants. MF01-06 exercise malformed algorithm-18 DNSKEY and RRSIG
wire decoding and signature verification, followed by valid resolution.
MF01 and MF02 preserve structurally complete DNSKEY RDATA byte-for-byte,
retain algorithm support, and reject the malformed key against an independently
signed DNSKEY RRset whose original key verifies. These are parser/verification
tests, not malformed network-response tests. Additional cases require TCP retrieval
of the signed answer, DS and NSEC3 denial, independent UDP truncation probes
for the same questions, and reuse of a valid warm answer. JSON suite names
are baseline-response and negative-snapshot. Each modified RRset has an authenticated
positive baseline. Rejections require the intended bogus RRset and DNSSEC
diagnostic, not a timeout or unrelated failure. Acceptance requires the exact
secure A RRset, authenticated ML-DSA signature and expected wire signatures. Original signed zones and modified snapshots are
retained separately. The example parent is signed with BIND NSEC3 Opt-Out, zero iterations and
empty salt. OP01 requires an authenticated covering Opt-Out interval and an
insecure unsigned child. OP02 requires secure classical and ML-DSA children.
TR06 exercises direct anchored IPv6 UDP-to-TCP and direct TCP at the child,
with independent IPv6 truncation probes and endpoint assertions. General Opt-Out failure, recursive IPv6 and TCP failure are outside the
algorithm-specific contribution scope. The rollover.test zone has two
independently generated active ML-DSA KSK/ZSK pairs and two parent DS records.
Tests verify DS matching, both answer signatures, each KSK as an independent
anchor and warm DNSKEY reuse. Replacement snapshots and public Internet
qualification remain subsequent work. The pure profile is not a claim that every
zone in the fixture uses post-quantum signatures.

Artifacts contain public signed zones, DS records, logs, environment and test
results. Private keys are excluded. The tests must pass before this increment
is qualified. No production API or resolver implementation is modified.
