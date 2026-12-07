package registry_test

import (
	"errors"
	"testing"

	"github.com/phantomtrace/chaincode/core"
	"github.com/phantomtrace/chaincode/core/anchor"
	. "github.com/phantomtrace/chaincode/core/coretest"
	"github.com/phantomtrace/chaincode/core/registry"
	"github.com/phantomtrace/chaincode/core/verification"
)

// PT-AUD-02: Fabric MSP membership alone must not authorize application-level
// reads. A role-less but otherwise valid certificate may belong to Org1/2/3.
func TestAuditRolelessReadScope(t *testing.T) {
	e := Setup(t)
	e.AnchorFirst(1)
	const at = "2026-11-30T08:00:00Z"
	anchorID := anchor.ID("web-01", 1)
	root := e.V.Anchors[0]["merkleRoot"].(string)
	if _, err := verification.RecordVerification(e.As(Invest, at), "audit-verification-01", "audit-case", anchorID, root, false); err != nil {
		t.Fatal(err)
	}

	rolelessOwner := Ident{MSP: core.MonitoredOrgMSP, R: "", Name: "User1"}
	rolelessInvestigator := Ident{MSP: core.InvestigationMSP, R: "", Name: "User1"}
	rolelessLab := Ident{MSP: core.LabMSP, R: "", Name: "Admin"}
	unknownRole := Ident{MSP: core.LabMSP, R: "random", Name: "unexpected-role"}

	t.Run("roleless Org1 cannot read source", func(t *testing.T) {
		_, err := registry.GetLogSource(e.As(rolelessOwner, at), "web-01")
		if !errors.Is(err, core.ErrDenied) {
			t.Fatalf("roleless Org1 could read source: %v", err)
		}
	})
	t.Run("roleless Org2 cannot read source", func(t *testing.T) {
		_, err := registry.GetLogSource(e.As(rolelessInvestigator, at), "web-01")
		if !errors.Is(err, core.ErrDenied) {
			t.Fatalf("roleless Org2 could read source: %v", err)
		}
	})
	t.Run("roleless Org3 cannot read anchor", func(t *testing.T) {
		_, err := anchor.GetAnchor(e.As(rolelessLab, at), anchorID)
		if !errors.Is(err, core.ErrDenied) {
			t.Fatalf("roleless Org3 could read anchor: %v", err)
		}
	})
	t.Run("roleless Org2 cannot list anchors", func(t *testing.T) {
		_, err := anchor.GetAnchorsBySource(e.As(rolelessInvestigator, at), "web-01", 1, 1)
		if !errors.Is(err, core.ErrDenied) {
			t.Fatalf("roleless Org2 could list anchors: %v", err)
		}
	})
	t.Run("roleless Org2 cannot read verification records", func(t *testing.T) {
		_, err := verification.GetVerifications(e.As(rolelessInvestigator, at), anchorID)
		if !errors.Is(err, core.ErrDenied) {
			t.Fatalf("roleless Org2 could read verification records: %v", err)
		}
	})
	t.Run("unrecognized Org3 role cannot read", func(t *testing.T) {
		_, err := registry.GetLogSource(e.As(unknownRole, at), "web-01")
		if !errors.Is(err, core.ErrDenied) {
			t.Fatalf("unknown role could read source: %v", err)
		}
	})
	t.Run("approved roles retain read access", func(t *testing.T) {
		for _, id := range []Ident{MonAdmin, Collector, Invest, InvAdmin, LabInv, LabAdmin, Auditor} {
			if _, err := registry.GetLogSource(e.As(id, at), "web-01"); err != nil {
				t.Errorf("approved identity %s/%s was denied: %v", id.MSP, id.R, err)
			}
		}
		if records, err := verification.GetVerifications(e.As(Auditor, at), anchorID); err != nil || len(records) != 1 {
			t.Fatalf("auditor read should remain permitted, records=%d, err=%v", len(records), err)
		}
	})
}
