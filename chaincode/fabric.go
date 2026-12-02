// Fabric adapter shared by the three PhantomTrace contracts.
// All rules live in ./core; these files only map the Fabric transaction
// context onto core.Ledger and core.Identity and expose the functions.
// Results are returned as JSON strings to keep contract metadata simple.
package main

import (
	"encoding/json"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/phantomtrace/chaincode/core"
)

type fabricLedger struct {
	ctx contractapi.TransactionContextInterface
}

func (f fabricLedger) GetState(k string) ([]byte, error) { return f.ctx.GetStub().GetState(k) }
func (f fabricLedger) PutState(k string, v []byte) error { return f.ctx.GetStub().PutState(k, v) }
func (f fabricLedger) TxID() string                      { return f.ctx.GetStub().GetTxID() }
func (f fabricLedger) SetEvent(n string, p []byte) error { return f.ctx.GetStub().SetEvent(n, p) }

func (f fabricLedger) TxTimestamp() (time.Time, error) {
	ts, err := f.ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return time.Time{}, err
	}
	return ts.AsTime(), nil
}

func (f fabricLedger) GetStateByRange(s, e string) ([]core.KV, error) {
	it, err := f.ctx.GetStub().GetStateByRange(s, e)
	if err != nil {
		return nil, err
	}
	defer it.Close()
	var out []core.KV
	for it.HasNext() {
		kv, err := it.Next()
		if err != nil {
			return nil, err
		}
		out = append(out, core.KV{Key: kv.Key, Value: kv.Value})
	}
	return out, nil
}

func (f fabricLedger) GetHistoryForKey(k string) ([]core.HistoryEntry, error) {
	it, err := f.ctx.GetStub().GetHistoryForKey(k)
	if err != nil {
		return nil, err
	}
	defer it.Close()
	var out []core.HistoryEntry
	for it.HasNext() {
		m, err := it.Next()
		if err != nil {
			return nil, err
		}
		out = append(out, core.HistoryEntry{TxID: m.TxId, Timestamp: m.Timestamp.AsTime(), IsDelete: m.IsDelete, Value: m.Value})
	}
	return out, nil
}

type fabricIdentity struct{ msp, role, id string }

func (i fabricIdentity) MSPID() string { return i.msp }
func (i fabricIdentity) Role() string  { return i.role }
func (i fabricIdentity) ID() string    { return i.id }

// now is the endorsing peer's clock; tests replace it.
var now = time.Now

func ctxOf(ctx contractapi.TransactionContextInterface) (core.Ctx, error) {
	cid := ctx.GetClientIdentity()
	msp, err := cid.GetMSPID()
	if err != nil {
		return core.Ctx{}, err
	}
	role, _, err := cid.GetAttributeValue("role")
	if err != nil {
		return core.Ctx{}, err
	}
	id, err := cid.GetID()
	if err != nil {
		return core.Ctx{}, err
	}
	return core.Ctx{L: fabricLedger{ctx}, ID: fabricIdentity{msp, role, id}, Now: now}, nil
}

func toJSON(v any, err error) (string, error) {
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(v)
	return string(b), err
}
