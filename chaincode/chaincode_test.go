package main

// These tests drive the real contractapi router with a fake peer stub, so
// they cover what the core tests cannot: "Contract:Function" routing,
// argument parsing (uint64, bool), the X.509 "role" attribute read by
// ctxOf, and the three contracts sharing one world state.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/hyperledger/fabric-protos-go-apiv2/ledger/queryresult"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/phantomtrace/chaincode/core"
)

// ---------- fake peer ----------

// world is the committed state shared by every transaction.
type world struct {
	state   map[string][]byte
	history map[string][]*queryresult.KeyModification
	n       int
}

// stub is one transaction. Like Fabric, writes are buffered and become
// visible only when the transaction succeeds. Methods the contracts never
// call are left to the embedded (nil) interface.
type stub struct {
	shim.ChaincodeStubInterface
	w       *world
	fn      string
	args    []string
	creator []byte
	txTime  time.Time
	writes  map[string][]byte
	events  []string
}

func (s *stub) GetFunctionAndParameters() (string, []string) { return s.fn, s.args }
func (s *stub) GetCreator() ([]byte, error)                  { return s.creator, nil }
func (s *stub) GetTxID() string                              { return fmt.Sprintf("tx%d", s.w.n) }
func (s *stub) GetTxTimestamp() (*timestamppb.Timestamp, error) {
	return timestamppb.New(s.txTime), nil
}
func (s *stub) GetState(k string) ([]byte, error) { return s.w.state[k], nil }
func (s *stub) PutState(k string, v []byte) error { s.writes[k] = v; return nil }
func (s *stub) SetEvent(n string, _ []byte) error { s.events = append(s.events, n); return nil }
func (s *stub) GetStateByRange(a, b string) (shim.StateQueryIteratorInterface, error) {
	var keys []string
	for k := range s.w.state {
		if k >= a && k < b {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	it := &kvIter{}
	for _, k := range keys {
		it.items = append(it.items, &queryresult.KV{Key: k, Value: s.w.state[k]})
	}
	return it, nil
}
func (s *stub) GetHistoryForKey(k string) (shim.HistoryQueryIteratorInterface, error) {
	return &histIter{items: s.w.history[k]}, nil
}

type kvIter struct{ items []*queryresult.KV }

func (i *kvIter) HasNext() bool { return len(i.items) > 0 }
func (i *kvIter) Close() error  { return nil }
func (i *kvIter) Next() (*queryresult.KV, error) {
	x := i.items[0]
	i.items = i.items[1:]
	return x, nil
}

type histIter struct {
	items []*queryresult.KeyModification
}

func (i *histIter) HasNext() bool { return len(i.items) > 0 }
func (i *histIter) Close() error  { return nil }
func (i *histIter) Next() (*queryresult.KeyModification, error) {
	x := i.items[0]
	i.items = i.items[1:]
	return x, nil
}

// creator builds a serialized Fabric identity whose certificate carries the
// "role" attribute the way Fabric CA does (OID 1.2.3.4.5.6.7.8.1).
func creator(t *testing.T, mspID, cn, role string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn, OrganizationalUnit: []string{"client"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	if role != "" {
		tmpl.ExtraExtensions = []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7, 8, 1},
			Value: []byte(`{"attrs":{"role":"` + role + `"}}`),
		}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := proto.Marshal(&msp.SerializedIdentity{
		Mspid:   mspID,
		IdBytes: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---------- harness ----------

type net struct {
	t  *testing.T
	cc *contractapi.ContractChaincode
	w  *world
	id map[string][]byte
}

func newNet(t *testing.T) *net {
	cc, err := newChaincode()
	if err != nil {
		t.Fatal(err)
	}
	return &net{t: t, cc: cc,
		w: &world{state: map[string][]byte{}, history: map[string][]*queryresult.KeyModification{}},
		id: map[string][]byte{
			"monAdmin":  creator(t, core.MonitoredOrgMSP, "mon-admin", core.RoleOrgAdmin),
			"collector": creator(t, core.MonitoredOrgMSP, "collector-web-01", core.RoleCollector),
			"invest":    creator(t, core.InvestigationMSP, "analyst1", core.RoleInvestigator),
			"labInv":    creator(t, core.LabMSP, "lab-analyst", core.RoleInvestigator),
			"auditor":   creator(t, core.AuditorMSP, "auditor1", core.RoleAuditor),
			"noRole":    creator(t, core.MonitoredOrgMSP, "User1", ""),
		}}
}

// call submits fn as who at time at (proposal = at + 2 s, peer clock =
// at + 3 s) and returns the status, payload and error message.
func (n *net) call(who, at, fn string, args ...string) (int32, string, string) {
	n.t.Helper()
	ts, err := time.Parse(time.RFC3339, at)
	if err != nil {
		n.t.Fatal(err)
	}
	now = func() time.Time { return ts.Add(3 * time.Second) }
	n.w.n++
	s := &stub{w: n.w, fn: fn, args: args, creator: n.id[who], txTime: ts.Add(2 * time.Second), writes: map[string][]byte{}}
	r := n.cc.Invoke(s)
	if r.Status == shim.OK {
		for k, v := range s.writes {
			n.w.state[k] = v
			n.w.history[k] = append(n.w.history[k], &queryresult.KeyModification{TxId: s.GetTxID(), Value: v, Timestamp: timestamppb.New(s.txTime)})
		}
	}
	return r.Status, string(r.Payload), r.Message
}

func (n *net) ok(who, at, fn string, args ...string) string {
	n.t.Helper()
	st, payload, msg := n.call(who, at, fn, args...)
	if st != shim.OK {
		n.t.Fatalf("%s: status %d: %s", fn, st, msg)
	}
	return payload
}

func (n *net) fails(contains, who, at, fn string, args ...string) {
	n.t.Helper()
	st, _, msg := n.call(who, at, fn, args...)
	if st == shim.OK || !strings.Contains(msg, contains) {
		n.t.Fatalf("%s: want error containing %q, got status %d %q", fn, contains, st, msg)
	}
}

type vectors struct {
	PublicKeyPem string           `json:"publicKeyPem"`
	Anchors      []map[string]any `json:"anchors"`
}

func loadVectors(t *testing.T) vectors {
	b, err := os.ReadFile("core/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// anchorArgs renders a vector as the string arguments a client sends.
func anchorArgs(a map[string]any) []string {
	s := func(k string) string { return fmt.Sprint(a[k]) }
	return []string{s("sourceId"), s("batchNumber"), s("firstEvent"), s("lastEvent"),
		s("merkleRoot"), s("previousRoot"), s("collectedAt"), s("collectorSignature")}
}

// ---------- tests ----------

func TestThreeContractsRegistered(t *testing.T) {
	cc, err := newChaincode()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"SourceRegistry": {"ApproveKeyRotation", "GetLogSource", "ProposeKeyRotation", "RegisterLogSource", "RevokeSource"},
		"Anchor":         {"AnchorBatch", "GetAnchor", "GetAnchorHistory", "GetAnchorsBySource"},
		"Verification":   {"GetVerifications", "RecordVerification"},
	}
	if cc.DefaultContract != "SourceRegistry" {
		t.Fatalf("default contract %q", cc.DefaultContract)
	}
	n := newNet(t)
	_, payload, _ := n.call("auditor", "2026-11-29T10:00:00Z", "org.hyperledger.fabric:GetMetadata")
	var meta struct {
		Contracts map[string]struct {
			Transactions []struct{ Name string } `json:"transactions"`
		} `json:"contracts"`
	}
	if err := json.Unmarshal([]byte(payload), &meta); err != nil {
		t.Fatalf("metadata: %v", err)
	}
	for contract, fns := range want {
		var got []string
		for _, tx := range meta.Contracts[contract].Transactions {
			got = append(got, tx.Name)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(fns, ",") {
			t.Fatalf("%s exposes %v, want %v", contract, got, fns)
		}
	}
}

func TestEndToEndThroughFabricRouter(t *testing.T) {
	v := loadVectors(t)
	n := newNet(t)
	t0 := "2026-11-29T09:59:00Z"

	// SourceRegistry
	n.fails("access denied", "noRole", t0, "SourceRegistry:RegisterLogSource", "web-01", "web-01.corp.local", v.PublicKeyPem)
	n.ok("monAdmin", t0, "SourceRegistry:RegisterLogSource", "web-01", "web-01.corp.local", v.PublicKeyPem)
	n.fails("already exists", "monAdmin", t0, "RegisterLogSource", "web-01", "h", v.PublicKeyPem) // default contract

	// Anchor: three batches; numbers arrive as strings and are parsed to uint64
	for i := 0; i < 3; i++ {
		a := v.Anchors[i]
		out := n.ok("collector", a["collectedAt"].(string), "Anchor:AnchorBatch", anchorArgs(a)...)
		if !strings.Contains(out, fmt.Sprintf(`"anchorId":"web-01:%010d"`, i+1)) {
			t.Fatalf("batch %d: %s", i+1, out)
		}
	}
	n.fails("out of sequence", "collector", v.Anchors[2]["collectedAt"].(string), "Anchor:AnchorBatch", anchorArgs(v.Anchors[0])...)
	n.fails("Function AnchorBatch not found in contract SourceRegistry", "collector", t0, "AnchorBatch", anchorArgs(v.Anchors[0])...)
	n.fails("Contract not found", "collector", t0, "Anchors:AnchorBatch", anchorArgs(v.Anchors[0])...)
	bad := anchorArgs(v.Anchors[3])
	bad[1] = "four"
	n.fails("", "collector", v.Anchors[3]["collectedAt"].(string), "Anchor:AnchorBatch", bad...)

	// the Anchor contract advanced the head held by SourceRegistry
	at := "2026-11-30T08:00:00Z"
	var src struct {
		LastBatchNumber uint64 `json:"lastBatchNumber"`
		LastRoot        string `json:"lastRoot"`
	}
	json.Unmarshal([]byte(n.ok("auditor", at, "SourceRegistry:GetLogSource", "web-01")), &src)
	if src.LastBatchNumber != 3 || src.LastRoot != v.Anchors[2]["merkleRoot"] {
		t.Fatalf("head %+v", src)
	}

	var list []map[string]any
	json.Unmarshal([]byte(n.ok("auditor", at, "Anchor:GetAnchorsBySource", "web-01", "1", "3")), &list)
	if len(list) != 3 {
		t.Fatalf("range returned %d anchors", len(list))
	}
	var hist []map[string]any
	json.Unmarshal([]byte(n.ok("labInv", at, "Anchor:GetAnchorHistory", "web-01:0000000001")), &hist)
	if len(hist) != 1 {
		t.Fatalf("history has %d versions", len(hist))
	}

	// Verification reads the root anchored by the Anchor contract; bool is parsed from text
	root := v.Anchors[0]["merkleRoot"].(string)
	if out := n.ok("invest", at, "Verification:RecordVerification", "v1", "case-42", "web-01:0000000001", root, "false"); !strings.Contains(out, `"result":"MATCH"`) {
		t.Fatal(out)
	}
	if out := n.ok("labInv", at, "Verification:RecordVerification", "v2", "case-42", "web-01:0000000001", strings.Repeat("c", 64), "false"); !strings.Contains(out, `"result":"MISMATCH"`) {
		t.Fatal(out)
	}
	if out := n.ok("invest", at, "Verification:RecordVerification", "v3", "case-42", "web-01:0000000002", "", "true"); !strings.Contains(out, `"result":"MISSING"`) {
		t.Fatal(out)
	}
	n.fails("access denied", "auditor", at, "Verification:RecordVerification", "v4", "case-42", "web-01:0000000001", root, "false")
	n.fails("not found", "invest", at, "Verification:RecordVerification", "v4", "case-42", "web-01:0000000009", root, "false")

	var recs []map[string]any
	json.Unmarshal([]byte(n.ok("auditor", at, "Verification:GetVerifications", "web-01:0000000001")), &recs)
	if len(recs) != 2 {
		t.Fatalf("want 2 records for batch 1, got %d", len(recs))
	}

	// a failed transaction leaves no trace (writes are discarded)
	before := len(n.w.state)
	n.fails("access denied", "noRole", at, "SourceRegistry:RevokeSource", "web-01")
	if len(n.w.state) != before {
		t.Fatal("failed transaction changed the state")
	}
}
