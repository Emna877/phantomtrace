package main

// Demo backend: runs the real chaincode rules (chaincode/core) against an
// in-memory ledger, so the page works without a Fabric network. Like
// Fabric, a transaction's writes are applied only if it succeeds, and a
// query never writes.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/phantomtrace/chaincode/core"
	"github.com/phantomtrace/chaincode/core/anchor"
	"github.com/phantomtrace/chaincode/core/registry"
	"github.com/phantomtrace/chaincode/core/verification"
)

type demoBackend struct {
	mu      sync.Mutex
	state   map[string][]byte
	history map[string][]core.HistoryEntry
	ids     []Identity
}

func newDemoBackend() *demoBackend {
	id := func(name, msp, role, peer string) Identity { return Identity{name, msp, role, peer} }
	return &demoBackend{
		state: map[string][]byte{}, history: map[string][]core.HistoryEntry{},
		// the users scripts/register_identities.sh creates, plus one without a role
		ids: []Identity{
			id("collector@org1", "Org1MSP", core.RoleCollector, "peer0.org1.example.com:7051"),
			id("orgadmin@org1", "Org1MSP", core.RoleOrgAdmin, "peer0.org1.example.com:7051"),
			id("User1@org1", "Org1MSP", "", "peer0.org1.example.com:7051"),
			id("investigator@org2", "Org2MSP", core.RoleInvestigator, "peer0.org2.example.com:9051"),
			id("auditor@org3", "Org3MSP", core.RoleAuditor, "peer0.org3.example.com:11051"),
			id("investigator@org3", "Org3MSP", core.RoleInvestigator, "peer0.org3.example.com:11051"),
			id("orgadmin@org3", "Org3MSP", core.RoleOrgAdmin, "peer0.org3.example.com:11051"),
		},
	}
}

func (d *demoBackend) Describe() string {
	return "in-memory ledger running the chaincode rules"
}
func (d *demoBackend) Identities() ([]Identity, error) { return d.ids, nil }

func (d *demoBackend) Evaluate(name, fn string, args ...string) ([]byte, error) {
	return d.run(false, name, fn, args)
}
func (d *demoBackend) Submit(name, fn string, args ...string) ([]byte, error) {
	return d.run(true, name, fn, args)
}

type demoIdent struct{ msp, role, id string }

func (i demoIdent) MSPID() string { return i.msp }
func (i demoIdent) Role() string  { return i.role }
func (i demoIdent) ID() string    { return i.id }

// demoTx is one transaction: it reads the committed state and buffers writes.
type demoTx struct {
	d      *demoBackend
	id     string
	ts     time.Time
	writes map[string][]byte
}

func (t *demoTx) GetState(k string) ([]byte, error) { return t.d.state[k], nil }
func (t *demoTx) PutState(k string, v []byte) error { t.writes[k] = v; return nil }
func (t *demoTx) TxTimestamp() (time.Time, error)   { return t.ts, nil }
func (t *demoTx) TxID() string                      { return t.id }
func (t *demoTx) SetEvent(string, []byte) error     { return nil }
func (t *demoTx) GetHistoryForKey(k string) ([]core.HistoryEntry, error) {
	return t.d.history[k], nil
}
func (t *demoTx) GetStateByRange(s, e string) ([]core.KV, error) {
	var keys []string
	for k := range t.d.state {
		if k >= s && k < e {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := []core.KV{}
	for _, k := range keys {
		out = append(out, core.KV{Key: k, Value: t.d.state[k]})
	}
	return out, nil
}

func (d *demoBackend) run(write bool, name, fn string, args []string) ([]byte, error) {
	var who *Identity
	for i := range d.ids {
		if d.ids[i].Name == name {
			who = &d.ids[i]
		}
	}
	if who == nil {
		return nil, fmt.Errorf("unknown identity %q", name)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	b := make([]byte, 32)
	rand.Read(b)
	tx := &demoTx{d: d, id: hex.EncodeToString(b), ts: time.Now().UTC(), writes: map[string][]byte{}}
	c := core.Ctx{L: tx, ID: demoIdent{who.MSP, who.Role, "x509::CN=" + name}, Now: time.Now}

	result, err := dispatch(c, fn, args)
	if err != nil {
		return nil, err
	}
	if write {
		for k, v := range tx.writes {
			d.state[k] = v
			d.history[k] = append(d.history[k], core.HistoryEntry{TxID: tx.id, Timestamp: tx.ts, Value: v})
		}
	}
	return json.Marshal(result)
}

// dispatch maps "Contract:Function" and its string arguments onto the
// core rules, the way the Fabric adapter in chaincode/ does.
func dispatch(c core.Ctx, fn string, a []string) (any, error) {
	want := map[string]int{
		"SourceRegistry:RegisterLogSource": 3, "SourceRegistry:GetLogSource": 1,
		"Anchor:AnchorBatch": 8, "Anchor:GetAnchor": 1, "Anchor:GetAnchorsBySource": 3, "Anchor:GetAnchorHistory": 1,
		"Verification:RecordVerification": 5, "Verification:GetVerifications": 1,
	}
	n, ok := want[fn]
	if !ok {
		return nil, fmt.Errorf("function %s is not available in demo mode", fn)
	}
	if len(a) != n {
		return nil, fmt.Errorf("%s takes %d arguments, got %d", fn, n, len(a))
	}
	u := func(s string) (uint64, error) { return strconv.ParseUint(s, 10, 64) }

	switch fn {
	case "SourceRegistry:RegisterLogSource":
		return registry.RegisterLogSource(c, a[0], a[1], a[2])
	case "SourceRegistry:GetLogSource":
		return registry.GetLogSource(c, a[0])
	case "Anchor:AnchorBatch":
		var nums [3]uint64
		for i := range nums {
			v, err := u(a[1+i])
			if err != nil {
				return nil, fmt.Errorf("argument %d: %w", 2+i, err)
			}
			nums[i] = v
		}
		return anchor.AnchorBatch(c, a[0], nums[0], nums[1], nums[2], a[4], a[5], a[6], a[7])
	case "Anchor:GetAnchor":
		return anchor.GetAnchor(c, a[0])
	case "Anchor:GetAnchorsBySource":
		from, err1 := u(a[1])
		to, err2 := u(a[2])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("fromBatch and toBatch must be numbers")
		}
		return anchor.GetAnchorsBySource(c, a[0], from, to)
	case "Anchor:GetAnchorHistory":
		return anchor.GetAnchorHistory(c, a[0])
	case "Verification:RecordVerification":
		missing, err := strconv.ParseBool(a[4])
		if err != nil {
			return nil, fmt.Errorf("missing must be true or false")
		}
		return verification.RecordVerification(c, a[0], a[1], a[2], a[3], missing)
	default: // Verification:GetVerifications
		return verification.GetVerifications(c, a[0])
	}
}
