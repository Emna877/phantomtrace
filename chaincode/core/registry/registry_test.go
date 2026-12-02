package registry_test

import (
	"errors"
	"testing"

	"github.com/phantomtrace/chaincode/core"
	. "github.com/phantomtrace/chaincode/core/coretest"
	"github.com/phantomtrace/chaincode/core/registry"
)

const at = "2026-11-29T10:00:00Z"

func TestRegisterLogSource(t *testing.T) {
	e := Setup(t)
	s, err := registry.GetLogSource(e.As(Auditor, at), "web-01")
	if err != nil {
		t.Fatal(err)
	}
	if s.OwnerOrg != core.MonitoredOrgMSP || s.Status != registry.StatusActive || s.LastRoot != core.GenesisRoot || s.LastBatchNumber != 0 {
		t.Fatalf("bad new source: %+v", s)
	}

	_, err = registry.RegisterLogSource(e.As(MonAdmin, at), "web-01", "h", e.V.PublicKeyPem)
	MustFail(t, err, "already exists")
	_, err = registry.RegisterLogSource(e.As(Collector, at), "web-02", "h", e.V.PublicKeyPem)
	MustFail(t, err, "access denied")
	_, err = registry.RegisterLogSource(e.As(LabAdmin, at), "web-02", "h", e.V.PublicKeyPem)
	MustFail(t, err, "access denied")
	_, err = registry.RegisterLogSource(e.As(MonAdmin, at), "web 02/../x", "h", e.V.PublicKeyPem)
	MustFail(t, err, "invalid sourceId")
	_, err = registry.RegisterLogSource(e.As(MonAdmin, at), "web-02", "h", "not a key")
	MustFail(t, err, "not PEM")
}

func TestKeyRotationRules(t *testing.T) {
	e := Setup(t)
	// only the owner's orgadmin may propose
	MustFail(t, registry.ProposeKeyRotation(e.As(Collector, at), "web-01", e.V.RotatedKeyPem), "access denied")
	MustFail(t, registry.ProposeKeyRotation(e.As(LabAdmin, at), "web-01", e.V.RotatedKeyPem), "access denied")
	// nothing to approve yet
	MustFail(t, registry.ApproveKeyRotation(e.As(LabInv, at), "web-01"), "no pending key")

	if err := registry.ProposeKeyRotation(e.As(MonAdmin, at), "web-01", e.V.RotatedKeyPem); err != nil {
		t.Fatal(err)
	}
	s, _ := registry.GetLogSource(e.As(Auditor, at), "web-01")
	if s.CollectorPublicKey != e.V.PublicKeyPem || s.PendingKey != e.V.RotatedKeyPem {
		t.Fatal("proposal must not change the active key")
	}
	// the owner and the auditor cannot approve
	MustFail(t, registry.ApproveKeyRotation(e.As(MonAdmin, at), "web-01"), "access denied")
	MustFail(t, registry.ApproveKeyRotation(e.As(Auditor, at), "web-01"), "access denied")

	if err := registry.ApproveKeyRotation(e.As(InvAdmin, at), "web-01"); err != nil {
		t.Fatal(err)
	}
	s, _ = registry.GetLogSource(e.As(Auditor, at), "web-01")
	if s.CollectorPublicKey != e.V.RotatedKeyPem || s.PendingKey != "" {
		t.Fatalf("key not rotated: %+v", s)
	}
}

func TestRevokeRules(t *testing.T) {
	e := Setup(t)
	if err := registry.ProposeKeyRotation(e.As(MonAdmin, at), "web-01", e.V.RotatedKeyPem); err != nil {
		t.Fatal(err)
	}
	MustFail(t, registry.RevokeSource(e.As(Invest, at), "web-01"), "access denied")
	MustFail(t, registry.RevokeSource(e.As(OtherOrg, at), "web-01"), "access denied")
	if err := registry.RevokeSource(e.As(MonAdmin, at), "web-01"); err != nil {
		t.Fatal(err)
	}
	s, _ := registry.GetLogSource(e.As(Auditor, at), "web-01")
	if s.Status != registry.StatusRevoked || s.PendingKey != "" {
		t.Fatalf("revoke must clear the pending key: %+v", s)
	}
	MustFail(t, registry.ProposeKeyRotation(e.As(MonAdmin, at), "web-01", e.V.RotatedKeyPem), "revoked")
}

func TestReadScope(t *testing.T) {
	e := Setup(t)
	for _, id := range []Ident{MonAdmin, Collector, Invest, LabInv, Auditor} {
		if _, err := registry.GetLogSource(e.As(id, at), "web-01"); err != nil {
			t.Fatalf("%s must read: %v", id.MSP, err)
		}
	}
	if _, err := registry.GetLogSource(e.As(OtherOrg, at), "web-01"); !errors.Is(err, core.ErrDenied) {
		t.Fatalf("other organization must be denied, got %v", err)
	}
	_, err := registry.GetLogSource(e.As(Auditor, at), "nope")
	MustFail(t, err, "not found")
}
