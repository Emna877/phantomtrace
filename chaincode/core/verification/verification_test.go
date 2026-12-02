package verification_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/phantomtrace/chaincode/core"
	"github.com/phantomtrace/chaincode/core/anchor"
	. "github.com/phantomtrace/chaincode/core/coretest"
	"github.com/phantomtrace/chaincode/core/verification"
)

const at = "2026-11-30T08:00:00Z"

func TestVerificationResultSetByChaincode(t *testing.T) {
	e := Setup(t)
	e.AnchorFirst(1)
	id := anchor.ID("web-01", 1)
	root := e.V.Anchors[0]["merkleRoot"].(string)

	r, err := verification.RecordVerification(e.As(Invest, at), "v1", "case-42", id, root, false)
	if err != nil || r.Result != verification.ResultMatch {
		t.Fatalf("want MATCH: %v %+v", err, r)
	}
	r, err = verification.RecordVerification(e.As(LabInv, at), "v2", "case-42", id, strings.Repeat("c", 64), false)
	if err != nil || r.Result != verification.ResultMismatch {
		t.Fatalf("want MISMATCH: %v %+v", err, r)
	}
	// missing=true ignores whatever root is passed
	r, err = verification.RecordVerification(e.As(Invest, at), "v3", "case-42", id, root, true)
	if err != nil || r.Result != verification.ResultMissing || r.RecomputedRoot != "" {
		t.Fatalf("want MISSING: %v %+v", err, r)
	}

	// duplicate id, monitored org, auditor, lab admin: refused
	_, err = verification.RecordVerification(e.As(Invest, at), "v1", "case-42", id, root, false)
	MustFail(t, err, "already exists")
	for _, who := range []Ident{MonAdmin, Auditor, LabAdmin} {
		_, err = verification.RecordVerification(e.As(who, at), "v9", "case-42", id, root, false)
		MustFail(t, err, "access denied")
	}
	// bad inputs
	_, err = verification.RecordVerification(e.As(Invest, at), "v9", "case 42", id, root, false)
	MustFail(t, err, "invalid")
	_, err = verification.RecordVerification(e.As(Invest, at), "v9", "case-42", id, "XYZ", false)
	MustFail(t, err, "64 lowercase hex")

	list, err := verification.GetVerifications(e.As(Auditor, at), id)
	if err != nil || len(list) != 3 {
		t.Fatalf("want 3 records: %v %d", err, len(list))
	}
	if e.L.Events[len(e.L.Events)-1] != "VerificationRecorded" {
		t.Fatalf("missing event: %v", e.L.Events)
	}
}

// The Verification contract depends on the Anchor contract: it can only
// verify anchors that exist and that the caller may read.
func TestVerificationDependsOnAnchor(t *testing.T) {
	e := Setup(t)
	e.AnchorFirst(2)
	root := e.V.Anchors[0]["merkleRoot"].(string)

	_, err := verification.RecordVerification(e.As(Invest, at), "v1", "case-42", anchor.ID("web-01", 7), root, false)
	MustFail(t, err, "not found")
	_, err = verification.RecordVerification(e.As(Invest, at), "v1", "case-42", anchor.ID("web-99", 1), root, false)
	MustFail(t, err, "not found")

	// records are kept per anchor: batch 1's checks do not show under batch 2
	if _, err := verification.RecordVerification(e.As(Invest, at), "v1", "case-42", anchor.ID("web-01", 1), root, false); err != nil {
		t.Fatal(err)
	}
	list, err := verification.GetVerifications(e.As(Auditor, at), anchor.ID("web-01", 2))
	if err != nil || len(list) != 0 {
		t.Fatalf("batch 2 must have no records: %v %d", err, len(list))
	}
	// reading inherits the source's scope
	if _, err := verification.GetVerifications(e.As(OtherOrg, at), anchor.ID("web-01", 1)); !errors.Is(err, core.ErrDenied) {
		t.Fatalf("other organization must be denied, got %v", err)
	}
	if list, err := verification.GetVerifications(e.As(MonAdmin, at), anchor.ID("web-01", 1)); err != nil || len(list) != 1 {
		t.Fatalf("owner must see checks of its own source: %v %d", err, len(list))
	}
}
