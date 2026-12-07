# PhantomTrace targeted Go smart-contract audit — December 7, 2026

## Scope

This is a targeted manual source-code security review of `chaincode/core/` and its Fabric adapter interfaces using uploaded `phantomtrace-main (3).zip`. This is **not** a comprehensive penetration test of the Fabric network.

## The five audit stages and evidence

1. **Identify:** Review SourceRegistry, Anchor, Verification, and shared authorization code.
2. **Confirm:** Add `TestAuditRolelessReadScope` and `TestAuditConflictFlagging` to the original unmodified implementation. The new tests fail, as recorded in `before-regression.txt`.
3. **Correct:** Validate the role in `registry.CanRead`; flag disagreements in `verification.RecordVerification` using `conflictDetected`, preserving append-only evidence.
4. **Retest:** See `after-regression.txt`, `after-full-core.txt`, `after-core-race.txt`, and `after-go-vet.txt`.
5. **Before/after:** Compare source patches in the handoff package and see `AUDIT_FINDINGS.md` for the observed behavior.

## Confirmed findings

- **PT-AUD-01: Unflagged verification disagreement.** Contradictory results for the same anchor+case previously had no explicit warning. The corrected contract marks newly stored conflicting records and events with `conflictDetected`; it does not overwrite historical records or reject the independent report.
- **PT-AUD-02: Role-less read access.** Before the fix, `CanRead` checked organization membership but not role. The corrected helper checks for approved application roles, inherited by source, anchor and verification queries.

## Scope and deployment limitations

- The original Phase 3 results (19/19 Go tests, 700/700 synthetic tampering trials, 61/61 Caliper operations) were measured **before** these changes and are not post-fix benchmarks.
- Initial sandbox testing used Go 1.23.2 for the standalone core module. Subsequent Mac testing used Go 1.27.4 and passed the updated core, chaincode, and UI suites.
- The original sandbox handoff had no live deployment. On 7 December 2026, the Mac development network was upgraded to v2.0/sequence 2 and both findings were successfully live-tested. See `docs/audit/LIVE_FABRIC_VALIDATION.md`.
- Old stored verification records do not retroactively gain `conflictDetected`; only new records have the flag.
- Smart-contract query permissions cannot by themselves guarantee confidentiality of replicated ledger data held by peer operators.
- Still unresolved: verifier-supplied roots, uncorroborated MISSING claims, ordering-node fault tolerance, peer-local clock dependency, off-chain trust.

## Local reproduction

```bash
(cd chaincode/core && go test -count=1 ./...)
(cd chaincode/core && go test -race -count=1 ./...)
(cd chaincode/core && go vet ./...)
```

Use Go 1.26.x for full chaincode/UI tests before any redeployment.
