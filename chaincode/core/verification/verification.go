// Package verification is the Verification contract: it owns every
// VerificationRecord (key prefix VER_). It depends on the Anchor contract
// to read the anchored root (and, through it, the source's read scope).
package verification

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/phantomtrace/chaincode/core"
	"github.com/phantomtrace/chaincode/core/anchor"
)

// Verification results.
const (
	ResultMatch    = "MATCH"
	ResultMismatch = "MISMATCH"
	ResultMissing  = "MISSING"
)

type VerificationRecord struct {
	VerificationID string `json:"verificationId"`
	CaseID         string `json:"caseId"`
	AnchorID       string `json:"anchorId"`
	RecomputedRoot string `json:"recomputedRoot"`
	Result         string `json:"result"`
	// ConflictDetected flags a disagreement with an existing result for the
	// same anchor and investigation case. Both records remain append-only.
	ConflictDetected bool      `json:"conflictDetected"`
	VerifiedBy       string    `json:"verifiedBy"`
	Timestamp        time.Time `json:"timestamp"`
}

func verifKey(anchorID, vid string) string { return "VER_" + anchorID + "|" + vid }

// RecordVerification stores the outcome of a check. The verifier supplies
// the root it recomputed from the stored logs (or missing=true when the
// batch is absent from the log store). The chaincode itself compares that
// root with the anchored root and sets the result, so a verifier cannot
// record MATCH for a batch whose root differs.
func RecordVerification(c core.Ctx, verificationID, caseID, anchorID, recomputedRoot string, missing bool) (*VerificationRecord, error) {
	if err := core.Require(c.ID, []string{core.InvestigationMSP, core.LabMSP}, []string{core.RoleInvestigator}); err != nil {
		return nil, err
	}
	if !core.IDPattern.MatchString(verificationID) || !core.IDPattern.MatchString(caseID) {
		return nil, errors.New("invalid verificationId or caseId")
	}
	a, err := anchor.GetAnchor(c, anchorID)
	if err != nil {
		return nil, err
	}
	var dup VerificationRecord
	if found, err := core.GetJSON(c.L, verifKey(anchorID, verificationID), &dup); err != nil {
		return nil, err
	} else if found {
		return nil, fmt.Errorf("verification %s already exists", verificationID)
	}
	result := ResultMissing
	if !missing {
		if !core.RootPattern.MatchString(recomputedRoot) {
			return nil, errors.New("recomputedRoot must be 64 lowercase hex characters")
		}
		result = ResultMismatch
		if recomputedRoot == a.MerkleRoot {
			result = ResultMatch
		}
	} else {
		recomputedRoot = ""
	}
	// Audit finding PT-AUD-01: the original code silently stored conflicting
	// verification outcomes. Use a deterministic ledger range read to detect
	// disagreement within this anchor and case; never overwrite or suppress
	// independent forensic evidence.
	previous, err := c.L.GetStateByRange(verifKey(anchorID, ""), "VER_"+anchorID+"}")
	if err != nil {
		return nil, err
	}
	conflict := false
	for _, kv := range previous {
		var earlier VerificationRecord
		if err := json.Unmarshal(kv.Value, &earlier); err != nil {
			return nil, fmt.Errorf("corrupt verification %s: %w", kv.Key, err)
		}
		if earlier.CaseID == caseID && earlier.Result != result {
			conflict = true
			break
		}
	}
	ts, err := core.CheckTime(c)
	if err != nil {
		return nil, err
	}
	v := &VerificationRecord{
		VerificationID: verificationID, CaseID: caseID, AnchorID: anchorID,
		RecomputedRoot: recomputedRoot, Result: result, ConflictDetected: conflict,
		VerifiedBy: c.ID.MSPID() + "/" + c.ID.ID(), Timestamp: ts,
	}
	if err := core.PutJSON(c.L, verifKey(anchorID, verificationID), v); err != nil {
		return nil, err
	}
	ev, _ := json.Marshal(map[string]any{"anchorId": anchorID, "result": result, "conflictDetected": conflict})
	return v, c.L.SetEvent("VerificationRecorded", ev)
}

func GetVerifications(c core.Ctx, anchorID string) ([]VerificationRecord, error) {
	if _, err := anchor.GetAnchor(c, anchorID); err != nil {
		return nil, err
	}
	kvs, err := c.L.GetStateByRange(verifKey(anchorID, ""), "VER_"+anchorID+"}")
	if err != nil {
		return nil, err
	}
	out := make([]VerificationRecord, 0, len(kvs))
	for _, kv := range kvs {
		var v VerificationRecord
		if err := json.Unmarshal(kv.Value, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
