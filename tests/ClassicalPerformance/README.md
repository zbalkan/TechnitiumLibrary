# Develop-based performance qualification

P01/P02: compare the identical classical fixture and BenchmarkDotNet 0.15.8 executable source against pinned B00 (develop), B01 (DNSSEC prerequisite control) and B02 (qualified ML-DSA) on each runner. The three revisions execute sequentially on the same host; this is not a dedicated hardware benchmark or a statistical equivalence test. Repeated runs are needed for marginal effects.

The fixture uses deterministic Ed25519 keys, prebuilt signed records, real DnsCache entries and an in-process response provider. Warm paths must issue zero retrievals and zero signature verifications. Cold positive, negative and wildcard validation includes synthetic request dispatch, isolated cloning and transient-cache creation, not transport or signing. Delegate binding happens outside the measured operation; per-resolution context/policy allocations remain included. The unrelated algorithm-18 anchor is intentionally outside the answer's domain. No production changes or authentication bypasses are introduced.

Separate count/percentile samples validate request and verification counts; BenchmarkDotNet measures uninstrumented latency and managed allocations. Assertions are outside the timed operations. Compare absolute differences and uncertainty, not only ratios. A repeatable 5% regression is an investigation trigger, not an automatic failure. Historical cache benchmark sources are transferred unchanged for P04; their counts and absolute timings must be remeasured on B02.

Retained heap, provider cost decomposition and concurrent scaling are subsequent phases. CI artifacts contain complete JSON reports and environment metadata.

## O02 experiment

Compare B01, B02 and O02 using two passes on each runner (forward then reverse order), five warmup and eight measured iterations per benchmark, and 4096 untimed warmup operations before independent percentile sampling. SDK 10.0.404 is pinned at the experiment root and copied into each disposable worktree; verify SDK selection before measuring. The O02 candidate changes only empty trust-anchor collection allocation. Preserve verification/retrieval counts and the entire mandatory qualification suite. Historical B00 evidence remains available from run 48182375263; the new experiment focuses on B01/B02/O02. Timing results remain subject to shared-host variability.

## O03 experiment

Independently compare frozen B02 against the zone-membership-only O03 candidate; do not include O02 production changes. Retain the pinned SDK and two counter-ordered passes. A deterministic test compares the actual private helper with the original ordinal-ignore-case predicate over a bounded corpus of short strings, null domains, longer names, case variants and Unicode examples. Preserve the existing normalisation contract, including root represented by the empty string. O02's previous results remain historical evidence. No claim of performance improvement is made until the matched measurements complete.

## Consolidated experiment

B03 combines independently qualified O02 and O03 without any further production changes. Compare against B01 and B02 on the same hosts in forward/reverse order. Retest NSEC3 latency and verify that allocation savings are additive rather than assuming so. In parallel compare warm DNSKEY, DS and forwarding paths on B02/B03 with classical and strict ML-DSA keys using the historical cache fixtures. Strict authentication must retain 1, 1 and 2 signature verifications per operation respectively and zero retrievals. The strict harness includes its existing assertions and reflection adapters; compare matched revisions only, not its absolute values against ClassicalPerformance. No production authentication bypasses or changes to anchor selection across await boundaries.

## O01a bounded traversal experiment

Compare B03 with a candidate which removes the temporary answer/authority section array and interface enumeration in applicable-anchor discovery. The sequence, record eligibility checks, and discovery timing are unchanged. Reuse across the asynchronous DNSKEY retrieval boundary is not attempted. N12 remains a mutation that removes discovery from answer/authority sections, now targeting the equivalent loop. Accept only if the measured allocation or latency improvement justifies the change and all mandatory results remain intact.
