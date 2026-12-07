# Historical Fabric audit handoff — completed 7 December 2026

> **Status update:** The audit code was committed as `4ab8a8d`, Fabric v2.0/sequence 2 was deployed, and live security tests passed. This document is retained as the original execution plan.
>
> **Do not rerun** `./scripts/deploy.sh 2.0 2` against the already-upgraded network.

This handoff is based on the uploaded GitHub ZIP; its commit hash and relationship to your online branch cannot be verified from the archive. Do not assume GitHub was modified by this handoff.

## 1. Apply in your actual Git clone (not in a ZIP folder)

Put `PhantomTrace_Audit_Current_Archive.patch` in `~/Downloads`, then:

```bash
cd ~/phantomtrace
git status --short
git log -1 --oneline
git switch -c audit/read-roles-verification-conflicts
git apply --check ~/Downloads/PhantomTrace_Audit_Current_Archive.patch
# Stop if --check fails; do not force it. Reconcile changed files with the current branch.
git apply ~/Downloads/PhantomTrace_Audit_Current_Archive.patch
git diff --check
git diff --stat
```

If `git switch -c` says the branch exists, select a different new branch name. Back up local changes before starting.

## 2. Run all Go modules and retain their new outputs

Make sure `go version` is >=1.26.4, because the `chaincode` module requires it.

```bash
(cd chaincode/core && go test -count=1 -v ./... | tee ../../results/audit/go_core_current.txt)
(cd chaincode/core && go test -race -count=1 ./...)
(cd chaincode/core && go vet ./...)
(cd chaincode && go test -count=1 -v ./... | tee ../results/audit/go_chaincode_current.txt)
(cd ui && go test -count=1 -v ./... | tee ../results/audit/go_ui_current.txt)
```

Review both test failures and `go test` exit codes (`set -o pipefail` before using `tee` in a bash shell). Do **not** reuse the historical 19/19 count as a new test count.

## 3. Commit after tests pass

```bash
git add chaincode/core README.md results/audit
git commit -m 'audit: enforce read roles and flag conflicting verifications'
git show --stat HEAD
```

Only commit test outputs that contain no passwords or private identity material. Never commit `ui/keys/`, Fabric MSP private keys, or CA credentials.

## 4. Verify a running development network and upgrade without resetting

**Back up the development ledger/configuration first.** `scripts/deploy.sh` has destructive behavior with default `sequence=1`: it runs `network.sh down` and recreates the network. Do not run it with no parameters against an environment you want to preserve.

Find the currently committed chaincode sequence/version via the project instructions and peer CLI. For example, if it is still **version 1.0, sequence 1**, and the three-organization test network is already running, the supplied upgrade script offers:

```bash
./scripts/deploy.sh 2.0 2
```

This is an **example, not a confirmed safe command for every environment**. Inspect the script and current channel definition first, choose a version and a sequence strictly higher than those already committed, then verify approvals and committed definition.

## 5. Live post-fix acceptance checks

Use a **test source** already anchored on the development network (e.g. `web-01`). Do not use production logs.

### PT-AUD-02 — Role-less reads

```bash
source scripts/as.sh org1 Admin
pt_query '{"function":"SourceRegistry:GetLogSource","Args":["web-01"]}'
# Expected after fix: access denied. In the original source, roleless Org1 MSP membership was sufficient.

source scripts/as.sh org1 orgadmin
pt_query '{"function":"SourceRegistry:GetLogSource","Args":["web-01"]}'
# Expected: permitted source returned.
```

Use actual identities that exist in the Fabric test network and record the role and query output. If `web-01` is not registered, first create a new authorized source using the documented UI flow.

### PT-AUD-01 — Disagreeing verification results

Retrieve the current anchored Merkle root for your test anchor (`Anchor:GetAnchor`) with an approved investigator/auditor identity, and replace `ACTUAL_64_HEX_ROOT` below. Use a unique `caseId` and verification IDs each time.

```bash
source scripts/as.sh org2 investigator
pt_invoke '{"function":"Verification:RecordVerification","Args":["audit-a1","audit-case-a","web-01:0000000001","ACTUAL_64_HEX_ROOT","false"]}'

source scripts/as.sh org3 investigator
pt_invoke '{"function":"Verification:RecordVerification","Args":["audit-a2","audit-case-a","web-01:0000000001","ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","false"]}'

source scripts/as.sh org3 auditor
pt_query '{"function":"Verification:GetVerifications","Args":["web-01:0000000001"]}'
```

If the real anchor root is all `f` characters (unlikely), choose a different valid 64-character root for the MISMATCH call. Expected: the second verification record in the **same case** has `"conflictDetected": true`. Both records remain in history. Since the UI may not display the new field prominently, use the returned CLI JSON for screenshots. For a non-conflicting comparison, use the same root twice in one case, or different `caseId` values.

Record exact transaction IDs, roles, chaincode committed version, timestamps, and screenshots (without signing keys).

## 6. Final presentation updates

- Rename the old threat tables **Potential Threat / Existing Protection**. These were development-phase protections, not post-audit fixes.
- Add **Manual Audit Findings:** PT-AUD-01 and PT-AUD-02, with exact vulnerable functions.
- Add **Code Before vs After:** the specific `CanRead` role check and `RecordVerification` prior-record comparison + `conflictDetected`.
- Add **Retesting:** original regression failures versus patched successes, 13/13 core tests; replace with complete new test counts once full suites run.
- State pending items as pending. A passed Go core test is not proof that a live Fabric upgrade succeeded.
