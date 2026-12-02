package anchor_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/phantomtrace/chaincode/core"
	"github.com/phantomtrace/chaincode/core/anchor"
	. "github.com/phantomtrace/chaincode/core/coretest"
	"github.com/phantomtrace/chaincode/core/registry"
)

func TestAnchorChainSignedByPythonCollector(t *testing.T) {
	e := Setup(t)
	for i := 0; i < 3; i++ {
		got, err := e.Submit(Collector, e.V.Anchors[i])
		if err != nil {
			t.Fatalf("batch %d: %v", i+1, err)
		}
		if got.AnchorID != anchor.ID("web-01", uint64(i+1)) {
			t.Fatalf("bad id %s", got.AnchorID)
		}
	}
	// the Anchor contract moved the head kept by the SourceRegistry contract
	s, _ := registry.GetLogSource(e.As(Auditor, "2026-11-29T10:11:00Z"), "web-01")
	if s.LastBatchNumber != 3 || s.LastEvent != 2437 || s.LastRoot != e.V.Anchors[2]["merkleRoot"] {
		t.Fatalf("source head not updated: %+v", s)
	}
}

func TestAnchorRejections(t *testing.T) {
	e := Setup(t)
	a1, a2 := e.V.Anchors[0], e.V.Anchors[1]

	// wrong identity: investigator, auditor and the owner's admin cannot anchor
	for _, id := range []Ident{Invest, Auditor, MonAdmin} {
		_, err := e.Submit(id, a1)
		MustFail(t, err, "access denied")
	}
	// unknown source
	_, err := e.Submit(Collector, With(a1, "sourceId", "web-99"))
	MustFail(t, err, "not found")

	// skipping batch 1 (gap)
	_, err = e.Submit(Collector, a2)
	MustFail(t, err, "out of sequence")

	// event range that does not start right after the last event
	_, err = e.Submit(Collector, With(a1, "firstEvent", float64(2)))
	MustFail(t, err, "invalid event range")

	// tampered root: signature no longer matches
	_, err = e.Submit(Collector, With(a1, "merkleRoot", strings.Repeat("a", 64)))
	MustFail(t, err, "signature is invalid")

	// malformed root
	_, err = e.Submit(Collector, With(a1, "merkleRoot", "ABC"))
	MustFail(t, err, "64 lowercase hex")

	// proposal timestamp far from the endorser clock (backdating)
	c := e.As(Collector, a1["collectedAt"].(string))
	e.L.TxTime = e.L.TxTime.Add(-10 * time.Minute)
	_, err = e.SubmitCtx(c, a1)
	MustFail(t, err, "away from endorser clock")

	// collectedAt much older than the proposal (stale batch)
	_, err = e.SubmitCtx(e.As(Collector, "2026-11-29T10:20:00Z"), a1)
	MustFail(t, err, "outside the allowed window")

	// nothing was written by the rejected calls
	if len(e.L.Events) != 0 {
		t.Fatalf("unexpected events %v", e.L.Events)
	}

	// valid batch 1, then replay of batch 1
	if _, err = e.Submit(Collector, a1); err != nil {
		t.Fatal(err)
	}
	_, err = e.SubmitCtx(e.As(Collector, a2["collectedAt"].(string)), a1)
	MustFail(t, err, "out of sequence")

	// forked previousRoot for batch 2 (the chain check fires before the
	// signature check, so no re-signing is needed to reach it)
	_, err = e.Submit(Collector, With(a2, "previousRoot", strings.Repeat("b", 64)))
	MustFail(t, err, "previousRoot does not match")
}

func TestKeyRotationNeedsSecondOrganization(t *testing.T) {
	e := Setup(t)
	e.AnchorFirst(3)
	a4, at := e.V.Anchors[3], e.At(3)

	if err := registry.ProposeKeyRotation(e.As(MonAdmin, at), "web-01", e.V.RotatedKeyPem); err != nil {
		t.Fatal(err)
	}
	// proposed key is not active yet: batch 4 signed with it is refused
	_, err := e.Submit(Collector, a4)
	MustFail(t, err, "signature is invalid")

	// the monitored organization cannot approve its own rotation
	MustFail(t, registry.ApproveKeyRotation(e.As(MonAdmin, at), "web-01"), "access denied")

	if err := registry.ApproveKeyRotation(e.As(LabInv, at), "web-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Submit(Collector, a4); err != nil {
		t.Fatalf("after approval: %v", err)
	}
}

func TestReadScopeAndHistory(t *testing.T) {
	e := Setup(t)
	e.AnchorFirst(2)
	at := "2026-11-30T08:00:00Z"
	if _, err := anchor.GetAnchor(e.As(OtherOrg, at), anchor.ID("web-01", 1)); !errors.Is(err, core.ErrDenied) {
		t.Fatalf("other organization must be denied, got %v", err)
	}
	if _, err := anchor.GetAnchor(e.As(MonAdmin, at), anchor.ID("web-01", 1)); err != nil {
		t.Fatalf("owner must read its own anchors: %v", err)
	}
	_, err := anchor.GetAnchor(e.As(Auditor, at), anchor.ID("web-01", 9))
	MustFail(t, err, "not found")

	list, err := anchor.GetAnchorsBySource(e.As(Auditor, at), "web-01", 1, 2)
	if err != nil || len(list) != 2 || list[0].BatchNumber != 1 || list[1].BatchNumber != 2 {
		t.Fatalf("range query: %v %+v", err, list)
	}
	list, err = anchor.GetAnchorsBySource(e.As(Auditor, at), "web-01", 2, 2)
	if err != nil || len(list) != 1 {
		t.Fatalf("single-batch range: %v %d", err, len(list))
	}
	_, err = anchor.GetAnchorsBySource(e.As(Auditor, at), "web-01", 1, core.MaxRangeBatches+1)
	MustFail(t, err, "at most")
	_, err = anchor.GetAnchorsBySource(e.As(Auditor, at), "web-01", 2, 1)
	MustFail(t, err, "at most")
	_, err = anchor.GetAnchorsBySource(e.As(OtherOrg, at), "web-01", 1, 2)
	MustFail(t, err, "access denied")

	h, err := anchor.GetAnchorHistory(e.As(LabInv, at), anchor.ID("web-01", 1))
	if err != nil || len(h) != 1 {
		t.Fatalf("anchor must have exactly one version: %v %d", err, len(h))
	}
}

func TestRevokeStopsAnchoring(t *testing.T) {
	e := Setup(t)
	if err := registry.RevokeSource(e.As(LabAdmin, "2026-11-29T09:59:30Z"), "web-01"); err != nil {
		t.Fatal(err)
	}
	_, err := e.Submit(Collector, e.V.Anchors[0])
	MustFail(t, err, "revoked")
}
