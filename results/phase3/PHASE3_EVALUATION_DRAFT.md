# PhantomTrace — Phase 3 Evaluation Report

**Project:** Blockchain-Based Log Integrity Anchoring System
**Course:** IT 440 — Blockchain Management
**Evaluation date:** December 3, 2026
**Status:** Draft for final review

## 1. Evaluation Objectives

Phase 3 evaluated whether PhantomTrace can preserve verifiable
integrity evidence for log batches, detect tampering, enforce
role-based permissions, and support practical blockchain-backed
verification.

The evaluation combines synthetic off-chain experiments, automated
contract tests, live Hyperledger Fabric transactions, and Caliper
benchmark measurements.

## 2. Experimental Environment

- Hardware: Apple Silicon MacBook Air
- Blockchain: Hyperledger Fabric 2.5 test network
- Organizations: three Fabric organizations
- Endorsement: 2-of-3 organizations
- Channel and chaincode: `phantomtrace`
- Benchmark tool: Hyperledger Caliper 0.7.1
- Off-chain evaluation: Python
- Dataset seed: 2026
- Batches: 50
- Events per batch: 1000
- Total simulated events:
  50,000

Off-chain measurements and Fabric transaction measurements were
performed separately and must not be interpreted as the same
latency metric.

## 3. Tampering Detection

Seven malicious scenarios were evaluated, along with an untampered
control scenario.

| Scenario | Observed result |
|---|---|
| Modify one byte in one event | 100/100 |
| Delete 15 consecutive events | 100/100 |
| Insert one forged event | 100/100 |
| Swap the order of two events | 100/100 |
| Rewrite a whole batch | 100/100 |
| Delete a whole batch | 100/100 |
| Delete the last 1-5 batches | 100/100 |
| No tampering (control) | 0/100 false positives |

**Total attack detection:** 700/700
(100.0%).

**Clean controls:** 0/100
false positives.

These results establish detection effectiveness for the tested
synthetic dataset and scenarios, not for every possible attack.

![Tampering detection results](figures/offchain-detection.svg)

## 4. Off-Chain Processing Performance

| Metric | Result |
|---|---:|
| Mean batch sealing and signing | 1.514 ms |
| p95 batch sealing and signing | 3.947 ms |
| Mean batch verification | 0.982 ms |
| p95 batch verification | 0.994 ms |
| Verification of all 50 batches | 49.1 ms |
| Merkle proof hashes | 10 |
| Merkle proof size | 320 bytes |
| Mean Merkle proof generation | 1.171 ms |
| Mean Merkle proof verification | 0.029 ms |

These are local off-chain operation measurements and exclude
blockchain submission and commitment.

![Off-chain processing latency](figures/offchain-latency.svg)

## 5. Metadata Size Comparison

| Data category | Measured size |
|---|---:|
| Original synthetic logs | 4,917,313 bytes |
| Serialized anchor metadata for 50 batches | 33,550 bytes |
| Difference | 4,883,763 bytes |
| Relative payload-size reduction | 99.32% |

Only cryptographic evidence and batch metadata need to be anchored;
the original logs remain off-chain.

The size comparison concerns serialized application payloads.
It does not measure total Fabric ledger disk usage, peer storage,
or blockchain replication overhead.

![Log and metadata size comparison](figures/offchain-storage.svg)

## 6. Hyperledger Caliper Results

### 6.1 Verification-write benchmark

All measurements below were obtained using one Caliper worker
on the local test network.

| Target load | Success | Failure | Observed throughput | Mean latency |
|---|---:|---:|---:|---:|
| 1 TPS | 5 | 0 | 1.0 TPS | 1.32 s |
| 2 TPS | 20 | 0 | 1.8 TPS | 1.25 s |
| 5 TPS | 30 | 0 | 5.1 TPS | 0.96 s |

Across the three runs, all 55 verification-write transactions
succeeded. The highest observed throughput was 5.1 TPS in the
30-transaction test targeting 5 TPS.

This is not a measurement of maximum blockchain capacity.

![Verification-write throughput](figures/caliper-throughput.svg)

![Verification-write latency](figures/caliper-latency.svg)

### 6.2 Read-only anchor benchmark

The existing-anchor query test completed 5 successful
queries with 0 failures.

- Average query latency: 0.03 seconds
- Observed query throughput: 1.2 TPS
- Sample size: 5 queries

### 6.3 Signed anchoring transaction

A separate source was registered for the signed anchoring test.
The authorized Org1 collector submitted a real signed batch.

- Successful transactions: 1
- Failed transactions: 0
- Observed anchoring latency: 2.20 seconds
- Anchor ID: `caliper-anchor-20261203163132:0000000001`
- Transaction ID: `d1c78ba1e6be7fadd7cdb31df9cf0979b140eca2deddce18aa336cd3a5612109`
- Merkle root: `780707a9c1b52fd1406100b84a1b2eaf9afa5b2803886d8aa841542497ed1047`

The committed anchor was retrieved from the ledger afterward.
Because this run contains only one anchoring transaction, it
demonstrates functional correctness and one latency observation,
but cannot establish sustained anchoring throughput.

## 7. Security and Functional Validation

Nineteen automated Go tests passed across the evaluated suites.

Additional live tests demonstrated:

- MATCH for unchanged log evidence
- MISMATCH for modified or deleted log evidence
- MISSING when the off-chain log store was unavailable
- Rejection of an unauthorized collector attempting source
  registration
- Successful signed anchoring by an authorized collector

The MISSING condition was identified and marked during the manual
test; it should not be described as automatic recovery or automatic
detection of all off-chain storage failures.

## 8. Limitations

The evaluation used generated logs rather than production traffic.
The live Caliper tests had small transaction counts and a single
worker. Results depend on the local test-network configuration,
hardware, endorsement policy, and workload characteristics.

Verification records were benchmarked at several submission
rates, whereas signed anchoring was demonstrated with a
single committed transaction.

The metadata-size comparison excludes Fabric storage overhead.
No claims are made about production scalability, long-term
availability, maximum throughput, or resistance to every
possible threat.

## 9. Conclusion

The Phase 3 results support the functional correctness of
PhantomTrace in the tested environment. Synthetic tampering was
detected in all 700 malicious trials, untampered controls
produced no false positives, and the system successfully
committed and retrieved a signed log anchor on Hyperledger Fabric.

The off-chain measurements indicate low local sealing and
verification costs per batch. The Caliper measurements provide
preliminary evidence of verification-write performance, while
the signed anchoring test confirms the end-to-end blockchain path.

Further work could include larger-scale, multi-worker tests,
long-running operational workloads, and explicit measurements
of total blockchain storage costs.

## 10. Supporting Evidence

- `offchain_mac.json` — synthetic evaluation dataset and timings
- `offchain-attacks.csv` — per-scenario outcomes
- `caliper/benchmark-summary.csv` — verification-write metrics
- `caliper/anchor-smoke.log` — signed anchoring benchmark
- `caliper/anchor-onchain-proof.json` — committed blockchain anchor
- `caliper/*-report.html` — original Caliper reports
- `unauthorized_cli_test.txt` — rejected unauthorized transaction
- `figures/` — five evaluation charts

This draft requires a final check against the assignment rubric,
presentation requirements, and submission instructions.
