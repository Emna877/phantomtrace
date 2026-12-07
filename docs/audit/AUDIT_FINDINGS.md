# PhantomTrace — Targeted Smart-Contract Security Audit

**Audited source:** `phantomtrace-main (3).zip` uploaded on 7 December 2026. This archive has no Git commit metadata, so its correspondence to GitHub HEAD is **not verified**.

**Scope:** Go rules in `chaincode/core/{registry,anchor,verification}` and the Fabric identity/ledger adapters in `chaincode/fabric.go`. This is **not** a complete penetration test, infrastructure audit, or formal verification.

## 0. What the existing `results/` folder already proves

The original `results/phase3/README.md` describes *Phase 3 evaluation*, not a post-audit smart-contract remediation:

| Historical evidence | Result | Where |
|---|---|---|
| Go testing | 11 core + 2 chaincode + 6 UI = **19/19 passed** | `results/phase3/go_*_tests.txt` |
| Synthetic tampering | **700/700** detected over seven scenarios | `results/phase3/offchain-attacks.csv` |
| Untampered controls | **0/100** false positives | `results/phase3/offchain_mac.json` |
| Caliper verification writes | **55/55** successful, up to **5.1 TPS observed** in tested runs | `results/phase3/caliper/` |
| Caliper read queries | **5/5** successful | `results/phase3/caliper/` |
| Caliper signed anchor | **1/1** successful, **2.20 s** for one operation | `results/phase3/caliper/anchor-onchain-proof.json` |
| Access control | Org1 collector's administrator-only registration denied | `results/phase3/unauthorized_cli_test.txt` |

Total Caliper operations: 55 + 5 + 1 = **61/61**. These are *historical pre-remediation tests*: do **not** cite them as post-fix results. The 5.1 TPS measure is verification-write throughput in a short single-worker benchmark, not maximum sustained anchoring throughput.

### Existing security-by-design controls (not fixes added during this audit)

- SourceRegistry: `RegisterLogSource`, `ProposeKeyRotation`, `ApproveKeyRotation`, `RevokeSource` restrict roles and protect key changes.
- Anchor: `AnchorBatch` checks collector role, source status, ECDSA signature, Merkle-root format, event range, batch number, and previous-root continuity.
- Verification: `RecordVerification` restricts writers to Org2/Org3 investigators, checks that the anchor exists and determines MATCH/MISMATCH from the submitted root.

These protections existed **before** the present audit; their tests validate existing rules, not newly patched vulnerabilities.

## 1. Actual targeted review and findings

| ID | Affected code | Finding | Reproduction | Fix | Status |
|---|---|---|---|---|---|
| **PT-AUD-01** | `chaincode/core/verification/verification.go` | Contradictory verification results for one anchor + case were stored with no conflict flag | `TestAuditConflictFlagging`: original fails | Add deterministic prior-record scan; set `conflictDetected`; preserve both records | **Fixed, deployed as v2.0/sequence 2, and live-validated on 7 December 2026** |
| **PT-AUD-02** | `chaincode/core/registry/registry.go` (`CanRead`) | Role-less/unrecognized-role members of permitted MSPs could query source/anchor/verification records | `TestAuditRolelessReadScope`: original fails on role-less reads | Enforce approved roles as well as organization scope on reads | **Fixed, deployed as v2.0/sequence 2, and live-validated on 7 December 2026** |

### PT-AUD-01 — Before and after

**Original:** The contract computed `result` and directly stored the record; nothing looked for existing results under the same anchor and `caseId`. The original `VerificationRecord` had no `conflictDetected` field.

**Fixed:** The contract reads existing `VER_<anchorId>|...` records through `GetStateByRange`; if an earlier result for the *same case* differs from the new result, the newly recorded result has `"conflictDetected": true`. A `VerificationRecorded` event carries that flag too. It **does not delete or reject** either investigator's report, because disagreements can be legitimate. Earlier stored records are not retroactively edited.

**Before-fix test:** `MATCH → MISMATCH` and `MATCH → MISSING` produced records lacking a conflict flag; the newly added regression test failed. **After-fix test:** contradictory pairs are flagged, consistent pairs and separate-case pairs are not; all four subtests passed.

**Limits:** The verifier supplies the recomputed root and `missing` flag, so a dishonest verifier can still submit misleading evidence. Conflict detection provides a review signal, not proof of which investigator is correct.

### PT-AUD-02 — Before and after

**Original:** `CanRead` permitted Org2 or Org3 MSP membership unconditionally and permitted the source's owning MSP unconditionally, even when `id.Role()` was empty or arbitrary. The Fabric adapter extracts `role` separately, but the read helper ignored it.

**Fixed:** `CanRead` now allows Org1 owner identities only as `orgadmin` or `collector`; Org2 as `investigator` or `orgadmin`; and Org3 as `investigator`, `orgadmin`, or `auditor`. Other roles, including default role-less Admin/User1 identities, receive `core.ErrDenied`. Anchor and Verification query methods call the same source read-scope helper indirectly.

**Before-fix test:** Role-less Org1/Org2/Org3 and unknown-role identities could query records, so six regression subtests failed. **After-fix test:** all six unauthorized query cases were denied and approved-role access still worked.

**Limits:** This is chaincode **query authorization**. A peer operator may still access replicated ledger data independently; stronger network-level confidentiality would require Fabric private data collections/channels and governance.

## 2. Retesting on the uploaded archive

Test sequence:

1. Extract the uploaded source and run its existing standalone core Go tests: **11 existing tests passed** (baseline suite).
2. Add just the two new regression test files to the **original, otherwise unchanged code**. Run `go test -run TestAudit`: **both regression suites fail**, revealing the findings. `results/audit/before-regression.txt` preserves the output.
3. Apply the two Go source corrections, leaving the new regression tests in place. Run `go test -run TestAudit`: **both pass**, including four verification cases and seven read-scope subtests.
4. Run all core tests: **13/13 passed** (11 original + 2 new Go test functions). `go vet ./...` passed; `go test -race -count=1 ./...` passed.

**Go environment:** The sandbox has Go 1.23.2. Standalone `chaincode/core` module declares Go 1.22, so it can be fully checked here. The `chaincode` wrapper module requires Go 1.26.4 and `ui` requires 1.26.0, so these two suites were **not re-run** here. The original 2+6 tests in `results/phase3` remain historical results, not validated against the new code.

**Subsequent Mac validation:** Using Go 1.27.4, the updated chaincode and UI suites were rerun successfully on 7 December 2026. The sandbox limitations above describe the earlier audit environment only.

## 3. What remains unresolved (not falsely marked fixed)

| Area | Status | What would be needed |
|---|---|---|
| Untrustworthy recomputed root | Open design limitation | Independent off-chain evidence collection/attestation and correlation between investigators |
| Unverified `MISSING` flag | Open design limitation | Evidence of failed retrieval or independently corroborated missing-data claims |
| Peer-local time comparisons | Review required | A deterministic, consensus-safe time policy; peer clock difference can affect endorsement outcomes |
| Single Raft orderer | Infrastructure limitation | Fault-tolerant multi-orderer setup and failure testing |
| Private-key compromise | Partly mitigated | Protect signing keys operationally, rotation/revocation, incident response |
| Tampering before anchoring | Outside anchoring guarantee | Harden log collection, reduce anchoring delay, trusted source controls |

**Important:** Applying these two fixes does not mean the smart contracts are completely secure, and neither fix automatically repairs old data.

## 4. Before / After summary to use in presentation

**Before:** Existing authorization/signature/sequence checks passed the baseline tests; code review found role-less read access and absent conflict warnings.

**During the manual audit:** We inspected contract functions, reproduced two weaknesses with added tests, and wrote corrections in Go.

**After (local):** Read-scope helpers deny role-less/unknown-role queries; new verification records flag same-case conflicting results. The patched standalone core passed 13 tests, Go race testing, and `go vet`.

**Live status (7 December 2026):** The corrected chaincode was deployed as version 2.0, sequence 2, with all three organizations approving. The Mac core, chaincode (2/2), and updated UI (6/6) suites passed. Both fixes passed live Fabric tests, along with authorization regression and normal signed-anchoring workflows. See `LIVE_FABRIC_VALIDATION.md`.
