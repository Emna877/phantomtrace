package verification_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/phantomtrace/chaincode/core/anchor"
	. "github.com/phantomtrace/chaincode/core/coretest"
	"github.com/phantomtrace/chaincode/core/verification"
)

// Regression test for audit finding PT-AUD-01:
// contradictory verification outcomes for the same anchor and case
// were accepted without any conflict indication.
func TestAuditConflictFlagging(t *testing.T) {
	t.Run("same case contradictory results are flagged", func(t *testing.T) {
		e := Setup(t)
		e.AnchorFirst(1)
		id := anchor.ID("web-01", 1)
		root := e.V.Anchors[0]["merkleRoot"].(string)

		first, err := verification.RecordVerification(e.As(Invest, at), "audit-01", "case-audit", id, root, false)
		if err != nil || first.Result != verification.ResultMatch {
			t.Fatalf("first MATCH failed: %v %+v", err, first)
		}
		second, err := verification.RecordVerification(e.As(LabInv, at), "audit-02", "case-audit", id, strings.Repeat("f", 64), false)
		if err != nil || second.Result != verification.ResultMismatch {
			t.Fatalf("second MISMATCH failed: %v %+v", err, second)
		}
		data, err := json.Marshal(second)
		if err != nil {
			t.Fatal(err)
		}
		var exposed map[string]any
		if err := json.Unmarshal(data, &exposed); err != nil {
			t.Fatal(err)
		}
		if exposed["conflictDetected"] != true {
			t.Fatalf("expected conflictDetected=true for same-case contradictory results; got %s", data)
		}
		t.Logf("second verification record: %s", data)
		records, err := verification.GetVerifications(e.As(Auditor, at), id)
		if err != nil || len(records) != 2 {
			t.Fatalf("both append-only evidence records must remain readable, got %d: %v", len(records), err)
		}
	})

	t.Run("MISSING contradicts a previous MATCH", func(t *testing.T) {
		e := Setup(t)
		e.AnchorFirst(1)
		id := anchor.ID("web-01", 1)
		root := e.V.Anchors[0]["merkleRoot"].(string)
		if _, err := verification.RecordVerification(e.As(Invest, at), "audit-07", "case-audit", id, root, false); err != nil {
			t.Fatal(err)
		}
		missing, err := verification.RecordVerification(e.As(LabInv, at), "audit-08", "case-audit", id, "", true)
		if err != nil || missing.Result != verification.ResultMissing {
			t.Fatalf("missing result should be accepted: %v %+v", err, missing)
		}
		data, _ := json.Marshal(missing)
		var exposed map[string]any
		_ = json.Unmarshal(data, &exposed)
		if exposed["conflictDetected"] != true {
			t.Fatalf("MISSING after a MATCH in the same case must be flagged; got %s", data)
		}
	})

	t.Run("same result is not flagged", func(t *testing.T) {
		e := Setup(t)
		e.AnchorFirst(1)
		id := anchor.ID("web-01", 1)
		root := e.V.Anchors[0]["merkleRoot"].(string)
		_, err := verification.RecordVerification(e.As(Invest, at), "audit-03", "case-audit", id, root, false)
		if err != nil {
			t.Fatal(err)
		}
		again, err := verification.RecordVerification(e.As(LabInv, at), "audit-04", "case-audit", id, root, false)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(again)
		var exposed map[string]any
		_ = json.Unmarshal(data, &exposed)
		if exposed["conflictDetected"] != false {
			t.Fatalf("matching reports should not be flagged; got %s", data)
		}
	})

	t.Run("different cases are not compared", func(t *testing.T) {
		e := Setup(t)
		e.AnchorFirst(1)
		id := anchor.ID("web-01", 1)
		root := e.V.Anchors[0]["merkleRoot"].(string)
		_, err := verification.RecordVerification(e.As(Invest, at), "audit-05", "case-one", id, root, false)
		if err != nil {
			t.Fatal(err)
		}
		other, err := verification.RecordVerification(e.As(LabInv, at), "audit-06", "case-two", id, strings.Repeat("f", 64), false)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(other)
		var exposed map[string]any
		_ = json.Unmarshal(data, &exposed)
		if exposed["conflictDetected"] != false {
			t.Fatalf("different investigation cases should not be flagged; got %s", data)
		}
	})
}
