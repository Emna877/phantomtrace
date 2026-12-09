// Package coretest provides the in-memory ledger, identities and test
// vectors shared by the tests of the three contracts. The chaincode never
// imports it.
package coretest

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/phantomtrace/chaincode/core"
	"github.com/phantomtrace/chaincode/core/anchor"
	"github.com/phantomtrace/chaincode/core/registry"
)

// ---------- in-memory ledger and identities ----------

type MemLedger struct {
	State   map[string][]byte
	History map[string][]core.HistoryEntry
	TxTime  time.Time
	TxN     int
	Events  []string
}

func NewLedger() *MemLedger {
	return &MemLedger{State: map[string][]byte{}, History: map[string][]core.HistoryEntry{}}
}
func (m *MemLedger) GetState(k string) ([]byte, error) { return m.State[k], nil }
func (m *MemLedger) PutState(k string, v []byte) error {
	m.State[k] = v
	m.History[k] = append(m.History[k], core.HistoryEntry{TxID: m.TxID(), Timestamp: m.TxTime, Value: v})
	return nil
}
func (m *MemLedger) GetStateByRange(s, e string) ([]core.KV, error) {
	var keys []string
	for k := range m.State {
		if k >= s && k < e {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := []core.KV{}
	for _, k := range keys {
		out = append(out, core.KV{Key: k, Value: m.State[k]})
	}
	return out, nil
}
func (m *MemLedger) GetHistoryForKey(k string) ([]core.HistoryEntry, error) { return m.History[k], nil }
func (m *MemLedger) TxTimestamp() (time.Time, error)                        { return m.TxTime, nil }
func (m *MemLedger) TxID() string                                           { return fmt.Sprintf("tx%d", m.TxN) }
func (m *MemLedger) SetEvent(n string, _ []byte) error                      { m.Events = append(m.Events, n); return nil }

type Ident struct{ MSP, R, Name string }

func (i Ident) MSPID() string { return i.MSP }
func (i Ident) Role() string  { return i.R }
func (i Ident) ID() string    { return i.Name }

var (
	MonAdmin  = Ident{core.MonitoredOrgMSP, core.RoleOrgAdmin, "mon-admin"}
	Collector = Ident{core.MonitoredOrgMSP, core.RoleCollector, "collector-web-01"}
	Invest    = Ident{core.InvestigationMSP, core.RoleInvestigator, "analyst1"}
	InvAdmin  = Ident{core.InvestigationMSP, core.RoleOrgAdmin, "inv-admin"}
	LabInv    = Ident{core.LabMSP, core.RoleInvestigator, "lab-analyst"}
	LabAdmin  = Ident{core.LabMSP, core.RoleOrgAdmin, "lab-admin"}
	Auditor   = Ident{core.LabMSP, core.RoleAuditor, "auditor1"}
	OtherOrg  = Ident{"OtherCompanyMSP", core.RoleOrgAdmin, "x"}
)

// ---------- vectors signed by the Python collector ----------

type Vectors struct {
	PublicKeyPem  string           `json:"publicKeyPem"`
	RotatedKeyPem string           `json:"rotatedKeyPem"`
	Anchors       []map[string]any `json:"anchors"`
	// source pq-01: hybrid ECDSA P-256 + ML-DSA-65 key and anchors
	HybridKeyPem  string           `json:"hybridKeyPem"`
	HybridAnchors []map[string]any `json:"hybridAnchors"`
}

// LoadVectors reads core/testdata/vectors.json; tests run from a
// subpackage directory of core, hence the "..".
func LoadVectors(t *testing.T) Vectors {
	t.Helper()
	b, err := os.ReadFile("../testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v Vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// ---------- environment ----------

// Env runs transactions on one ledger with a controllable clock.
type Env struct {
	T *testing.T
	L *MemLedger
	V Vectors
}

// As builds the context for one transaction. The proposal time equals
// `at` plus 2 s, and the endorser clock is 1 s later.
func (e *Env) As(id core.Identity, at string) core.Ctx {
	ts, err := time.Parse(time.RFC3339, at)
	if err != nil {
		e.T.Fatal(err)
	}
	e.L.TxN++
	e.L.TxTime = ts.Add(2 * time.Second)
	return core.Ctx{L: e.L, ID: id, Now: func() time.Time { return ts.Add(3 * time.Second) }}
}

// Setup registers source web-01 with the vectors' collector key.
func Setup(t *testing.T) *Env {
	e := &Env{T: t, L: NewLedger(), V: LoadVectors(t)}
	if _, err := registry.RegisterLogSource(e.As(MonAdmin, "2026-11-29T09:59:00Z"), "web-01", "web-01.corp.local", e.V.PublicKeyPem); err != nil {
		t.Fatal(err)
	}
	return e
}

// At returns the collectedAt of vector anchor i (0-based).
func (e *Env) At(i int) string { return e.V.Anchors[i]["collectedAt"].(string) }

// Submit sends anchor a through the Anchor contract as id, at the time of a.
func (e *Env) Submit(id core.Identity, a map[string]any) (*anchor.Anchor, error) {
	return e.SubmitCtx(e.As(id, a["collectedAt"].(string)), a)
}

func (e *Env) SubmitCtx(c core.Ctx, a map[string]any) (*anchor.Anchor, error) {
	u := func(v any) uint64 { return uint64(v.(float64)) }
	return anchor.AnchorBatch(c, a["sourceId"].(string), u(a["batchNumber"]), u(a["firstEvent"]), u(a["lastEvent"]),
		a["merkleRoot"].(string), a["previousRoot"].(string), a["collectedAt"].(string), a["collectorSignature"].(string))
}

// AnchorFirst anchors the first n vector batches, failing the test on error.
func (e *Env) AnchorFirst(n int) {
	e.T.Helper()
	for i := 0; i < n; i++ {
		if _, err := e.Submit(Collector, e.V.Anchors[i]); err != nil {
			e.T.Fatalf("batch %d: %v", i+1, err)
		}
	}
}

// With returns a copy of vector anchor a with field k set to v.
func With(a map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for key, x := range a {
		out[key] = x
	}
	out[k] = v
	return out
}

func MustFail(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", contains)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("expected error containing %q, got %v", contains, err)
	}
}
