package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

// ---------- in-memory ledger and identities ----------

type memLedger struct {
	state   map[string][]byte
	history map[string][]HistoryEntry
	txTime  time.Time
	txN     int
	events  []string
}

func newLedger() *memLedger {
	return &memLedger{state: map[string][]byte{}, history: map[string][]HistoryEntry{}}
}
func (m *memLedger) GetState(k string) ([]byte, error) { return m.state[k], nil }
func (m *memLedger) PutState(k string, v []byte) error {
	m.state[k] = v
	m.history[k] = append(m.history[k], HistoryEntry{TxID: m.TxID(), Timestamp: m.txTime, Value: v})
	return nil
}
func (m *memLedger) GetStateByRange(s, e string) ([]KV, error) {
	var keys []string
	for k := range m.state {
		if k >= s && k < e {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := []KV{}
	for _, k := range keys {
		out = append(out, KV{k, m.state[k]})
	}
	return out, nil
}
func (m *memLedger) GetHistoryForKey(k string) ([]HistoryEntry, error) { return m.history[k], nil }
func (m *memLedger) TxTimestamp() (time.Time, error)                  { return m.txTime, nil }
func (m *memLedger) TxID() string                                     { return fmt.Sprintf("tx%d", m.txN) }
func (m *memLedger) SetEvent(n string, _ []byte) error                { m.events = append(m.events, n); return nil }

type ident struct{ msp, role, id string }

func (i ident) MSPID() string { return i.msp }
func (i ident) Role() string  { return i.role }
func (i ident) ID() string    { return i.id }

var (
	monAdmin  = ident{MonitoredOrgMSP, RoleOrgAdmin, "mon-admin"}
	collector = ident{MonitoredOrgMSP, RoleCollector, "collector-web-01"}
	invest    = ident{InvestigationMSP, RoleInvestigator, "analyst1"}
	labInv    = ident{LabMSP, RoleInvestigator, "lab-analyst"}
	labAdmin  = ident{LabMSP, RoleOrgAdmin, "lab-admin"}
	auditor   = ident{AuditorMSP, RoleAuditor, "auditor1"}
	otherOrg  = ident{"OtherCompanyMSP", RoleOrgAdmin, "x"}
)

type vectors struct {
	PublicKeyPem  string           `json:"publicKeyPem"`
	RotatedKeyPem string           `json:"rotatedKeyPem"`
	Anchors       []map[string]any `json:"anchors"`
}

func loadVectors(t *testing.T) vectors {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// env runs transactions on one ledger with a controllable clock.
type env struct {
	t *testing.T
	l *memLedger
}

// as builds the context for one transaction. The proposal time equals the
// collector's collectedAt plus 2 s, and the endorser clock is 1 s later.
func (e *env) as(id Identity, at string) Ctx {
	ts, _ := time.Parse(time.RFC3339, at)
	e.l.txN++
	e.l.txTime = ts.Add(2 * time.Second)
	return Ctx{L: e.l, ID: id, Now: func() time.Time { return ts.Add(3 * time.Second) }}
}

func u(v any) uint64 { return uint64(v.(float64)) }

func anchorArgs(a map[string]any) (string, uint64, uint64, uint64, string, string, string, string) {
	return a["sourceId"].(string), u(a["batchNumber"]), u(a["firstEvent"]), u(a["lastEvent"]),
		a["merkleRoot"].(string), a["previousRoot"].(string), a["collectedAt"].(string), a["collectorSignature"].(string)
}

func anchor(c Ctx, a map[string]any) (*Anchor, error) {
	s, b, f, l, r, p, ca, sig := anchorArgs(a)
	return AnchorBatch(c, s, b, f, l, r, p, ca, sig)
}

func setup(t *testing.T) (*env, vectors) {
	v := loadVectors(t)
	e := &env{t, newLedger()}
	if _, err := RegisterLogSource(e.as(monAdmin, "2026-11-29T09:59:00Z"), "web-01", "web-01.corp.local", v.PublicKeyPem); err != nil {
		t.Fatal(err)
	}
	return e, v
}

func mustFail(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", contains)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("expected error containing %q, got %v", contains, err)
	}
}

// ---------- tests ----------

func TestAnchorChainSignedByPythonCollector(t *testing.T) {
	e, v := setup(t)
	for i := 0; i < 3; i++ {
		a := v.Anchors[i]
		got, err := anchor(e.as(collector, a["collectedAt"].(string)), a)
		if err != nil {
			t.Fatalf("batch %d: %v", i+1, err)
		}
		if got.AnchorID != AnchorID("web-01", uint64(i+1)) {
			t.Fatalf("bad id %s", got.AnchorID)
		}
	}
	s, _ := GetLogSource(e.as(auditor, "2026-11-29T10:11:00Z"), "web-01")
	if s.LastBatchNumber != 3 || s.LastEvent != 2437 {
		t.Fatalf("source head not updated: %+v", s)
	}
}

func TestAnchorRejections(t *testing.T) {
	e, v := setup(t)
	a1, a2 := v.Anchors[0], v.Anchors[1]

	// wrong identity: investigator and auditor cannot anchor
	_, err := anchor(e.as(invest, a1["collectedAt"].(string)), a1)
	mustFail(t, err, "access denied")

	// skipping batch 1 (gap)
	_, err = anchor(e.as(collector, a2["collectedAt"].(string)), a2)
	mustFail(t, err, "out of sequence")

	// tampered root: signature no longer matches
	bad := map[string]any{}
	for k, x := range a1 {
		bad[k] = x
	}
	bad["merkleRoot"] = strings.Repeat("a", 64)
	_, err = anchor(e.as(collector, a1["collectedAt"].(string)), bad)
	mustFail(t, err, "signature is invalid")

	// proposal timestamp far from the endorser clock (backdating)
	c := e.as(collector, a1["collectedAt"].(string))
	e.l.txTime = e.l.txTime.Add(-10 * time.Minute)
	_, err = anchor(c, a1)
	mustFail(t, err, "away from endorser clock")

	// valid batch 1, then replay of batch 1
	if _, err = anchor(e.as(collector, a1["collectedAt"].(string)), a1); err != nil {
		t.Fatal(err)
	}
	_, err = anchor(e.as(collector, a2["collectedAt"].(string)), a1)
	mustFail(t, err, "out of sequence")

	// forked previousRoot for batch 2 (re-signed fields would also be needed,
	// but the chain check fires before the signature check)
	fork := map[string]any{}
	for k, x := range a2 {
		fork[k] = x
	}
	fork["previousRoot"] = strings.Repeat("b", 64)
	_, err = anchor(e.as(collector, a2["collectedAt"].(string)), fork)
	mustFail(t, err, "previousRoot does not match")
}

func TestKeyRotationNeedsSecondOrganization(t *testing.T) {
	e, v := setup(t)
	for i := 0; i < 3; i++ {
		if _, err := anchor(e.as(collector, v.Anchors[i]["collectedAt"].(string)), v.Anchors[i]); err != nil {
			t.Fatal(err)
		}
	}
	a4 := v.Anchors[3]
	at := a4["collectedAt"].(string)

	if err := ProposeKeyRotation(e.as(monAdmin, at), "web-01", v.RotatedKeyPem); err != nil {
		t.Fatal(err)
	}
	// proposed key is not active yet: batch 4 signed with it is refused
	_, err := anchor(e.as(collector, at), a4)
	mustFail(t, err, "signature is invalid")

	// the monitored organization cannot approve its own rotation
	mustFail(t, ApproveKeyRotation(e.as(monAdmin, at), "web-01"), "access denied")

	if err := ApproveKeyRotation(e.as(labInv, at), "web-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := anchor(e.as(collector, at), a4); err != nil {
		t.Fatalf("after approval: %v", err)
	}
}

func TestVerificationResultSetByChaincode(t *testing.T) {
	e, v := setup(t)
	a1 := v.Anchors[0]
	if _, err := anchor(e.as(collector, a1["collectedAt"].(string)), a1); err != nil {
		t.Fatal(err)
	}
	id := AnchorID("web-01", 1)
	at := "2026-11-30T08:00:00Z"

	r, err := RecordVerification(e.as(invest, at), "v1", "case-42", id, a1["merkleRoot"].(string), false)
	if err != nil || r.Result != ResultMatch {
		t.Fatalf("want MATCH: %v %+v", err, r)
	}
	r, err = RecordVerification(e.as(labInv, at), "v2", "case-42", id, strings.Repeat("c", 64), false)
	if err != nil || r.Result != ResultMismatch {
		t.Fatalf("want MISMATCH: %v %+v", err, r)
	}
	r, err = RecordVerification(e.as(invest, at), "v3", "case-42", id, "", true)
	if err != nil || r.Result != ResultMissing {
		t.Fatalf("want MISSING: %v %+v", err, r)
	}
	// duplicate id, monitored org, auditor: refused
	_, err = RecordVerification(e.as(invest, at), "v1", "case-42", id, a1["merkleRoot"].(string), false)
	mustFail(t, err, "already exists")
	_, err = RecordVerification(e.as(monAdmin, at), "v9", "case-42", id, a1["merkleRoot"].(string), false)
	mustFail(t, err, "access denied")
	_, err = RecordVerification(e.as(auditor, at), "v9", "case-42", id, a1["merkleRoot"].(string), false)
	mustFail(t, err, "access denied")

	list, err := GetVerifications(e.as(auditor, at), id)
	if err != nil || len(list) != 3 {
		t.Fatalf("want 3 records: %v %d", err, len(list))
	}
}

func TestReadScopeAndHistory(t *testing.T) {
	e, v := setup(t)
	for i := 0; i < 2; i++ {
		if _, err := anchor(e.as(collector, v.Anchors[i]["collectedAt"].(string)), v.Anchors[i]); err != nil {
			t.Fatal(err)
		}
	}
	at := "2026-11-30T08:00:00Z"
	if _, err := GetAnchor(e.as(otherOrg, at), AnchorID("web-01", 1)); !errors.Is(err, ErrDenied) {
		t.Fatalf("other organization must be denied, got %v", err)
	}
	list, err := GetAnchorsBySource(e.as(auditor, at), "web-01", 1, 2)
	if err != nil || len(list) != 2 {
		t.Fatalf("range query: %v %d", err, len(list))
	}
	h, err := GetAnchorHistory(e.as(labInv, at), AnchorID("web-01", 1))
	if err != nil || len(h) != 1 {
		t.Fatalf("anchor must have exactly one version: %v %d", err, len(h))
	}
}

func TestRevokeStopsAnchoring(t *testing.T) {
	e, v := setup(t)
	a1 := v.Anchors[0]
	if err := RevokeSource(e.as(labAdmin, "2026-11-29T09:59:30Z"), "web-01"); err != nil {
		t.Fatal(err)
	}
	_, err := anchor(e.as(collector, a1["collectedAt"].(string)), a1)
	mustFail(t, err, "revoked")
	mustFail(t, RevokeSource(e.as(invest, "2026-11-29T10:01:00Z"), "web-01"), "access denied")
}
