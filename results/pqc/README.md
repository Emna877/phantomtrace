# Post-quantum collector signatures: cost

Anchors of a source registered with a hybrid key are signed with ECDSA P-256
**and** ML-DSA-65 (FIPS 204); the chaincode requires both signatures to
verify (`chaincode/core/collectorkey.go`). This page measures what that costs
compared with ECDSA P-256 alone.

Machine: Intel Core i9-13900H laptop, Windows 11. Python 3.10.11 with
cryptography 50.0.2 (OpenSSL); Go 1.27.4 with CIRCL v1.6.5.

## Results

| | ECDSA P-256 | ECDSA P-256 + ML-DSA-65 | overhead |
|---|---:|---:|---:|
| sign one batch (collector, Python, median) | 0.069 ms | 0.917 ms | +0.85 ms |
| verify one batch (chaincode, Go, median of 5 runs) | 0.25 ms | 0.44 ms | +0.19 ms |
| verify one batch (verifier, Python, median) | 0.189 ms | 0.317 ms | +0.13 ms |
| signature argument | 144 B | 6,759 B | +6.6 KB |
| registered public key (PEM) | 178 B | 2,895 B | +2.7 KB, once per source |
| stored Anchor record (JSON) | 632 B | 7,251 B | +6.6 KB per batch |

For scale: building the Merkle root of a 1,000-event batch takes 2.3 ms, and
committing one anchor on the Fabric test network took 2.20 s
(`results/phase3/caliper/anchor-onchain-proof.json`).

## Reading the numbers

- **Time is not the cost.** The extra signing time is below 1 ms per batch,
  and each endorsing peer spends about 0.2 ms more to verify. Next to a
  multi-second Fabric commit, neither changes anchoring latency or throughput.
- **Size is the cost.** Each anchor grows from about 0.6 KB to about 7.3 KB,
  because an ML-DSA-65 signature is 3,309 bytes (6,618 hex characters). With
  1,000-event batches that is about 7 bytes of ledger per log event, or
  about 7 MB per million events, replicated on every peer.
- If ledger size matters more than the security level, ML-DSA-44 (2,420-byte
  signatures, NIST category 2) would cut the overhead by about a quarter.
  ML-DSA-65 (category 3) was chosen because it is the parameter set paired
  with ECDSA P-256 in the IETF composite-signature drafts.

## Why hybrid and not ML-DSA alone

ML-DSA is new; ECDSA has decades of analysis. Requiring both means an
attacker must break both: a quantum computer that breaks ECDSA does not
help, and a flaw found later in ML-DSA or in its implementation does not
help either. The scheme is bound to the registered key, so a hybrid source
never accepts an ECDSA-only signature (no downgrade); sources registered
with ECDSA-only keys keep working as before.

## Files

- `signature_benchmark.json` — output of `clients/bench_signatures.py`
- `go_verify_bench.txt` — output of `go test -bench Verify` in `chaincode/core`.
  Laptop timings vary between runs (power states); the table uses the median.

## Reproduce

```bash
cd clients && python3 bench_signatures.py ../results/pqc/signature_benchmark.json
cd ../chaincode/core && go test -run '^$' -bench Verify -benchmem -count 5 .
```
