// Fabric adapter for the PhantomTrace chaincode.
// All rules live in ./core; this file only maps the Fabric transaction
// context onto core.Ledger and core.Identity and exposes the functions.
// Results are returned as JSON strings to keep contract metadata simple.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/phantomtrace/chaincode/core"
)

type SmartContract struct {
	contractapi.Contract
}

// ---------- adapters ----------

type fabricLedger struct{ ctx contractapi.TransactionContextInterface }

func (f fabricLedger) GetState(k string) ([]byte, error)   { return f.ctx.GetStub().GetState(k) }
func (f fabricLedger) PutState(k string, v []byte) error   { return f.ctx.GetStub().PutState(k, v) }
func (f fabricLedger) TxID() string                        { return f.ctx.GetStub().GetTxID() }
func (f fabricLedger) SetEvent(n string, p []byte) error   { return f.ctx.GetStub().SetEvent(n, p) }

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
	return core.Ctx{L: fabricLedger{ctx}, ID: fabricIdentity{msp, role, id}, Now: time.Now}, nil
}

func toJSON(v any, err error) (string, error) {
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// ---------- exposed functions ----------

func (s *SmartContract) RegisterLogSource(ctx contractapi.TransactionContextInterface, sourceID, hostname, publicKeyPEM string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(core.RegisterLogSource(c, sourceID, hostname, publicKeyPEM))
}

func (s *SmartContract) ProposeKeyRotation(ctx contractapi.TransactionContextInterface, sourceID, newKeyPEM string) error {
	c, err := ctxOf(ctx)
	if err != nil {
		return err
	}
	return core.ProposeKeyRotation(c, sourceID, newKeyPEM)
}

func (s *SmartContract) ApproveKeyRotation(ctx contractapi.TransactionContextInterface, sourceID string) error {
	c, err := ctxOf(ctx)
	if err != nil {
		return err
	}
	return core.ApproveKeyRotation(c, sourceID)
}

func (s *SmartContract) RevokeSource(ctx contractapi.TransactionContextInterface, sourceID string) error {
	c, err := ctxOf(ctx)
	if err != nil {
		return err
	}
	return core.RevokeSource(c, sourceID)
}

func (s *SmartContract) AnchorBatch(ctx contractapi.TransactionContextInterface, sourceID string, batchNumber, firstEvent, lastEvent uint64, merkleRoot, previousRoot, collectedAt, signature string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(core.AnchorBatch(c, sourceID, batchNumber, firstEvent, lastEvent, merkleRoot, previousRoot, collectedAt, signature))
}

func (s *SmartContract) RecordVerification(ctx contractapi.TransactionContextInterface, verificationID, caseID, anchorID, recomputedRoot string, missing bool) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(core.RecordVerification(c, verificationID, caseID, anchorID, recomputedRoot, missing))
}

func (s *SmartContract) GetLogSource(ctx contractapi.TransactionContextInterface, sourceID string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(core.GetLogSource(c, sourceID))
}

func (s *SmartContract) GetAnchor(ctx contractapi.TransactionContextInterface, anchorID string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(core.GetAnchor(c, anchorID))
}

func (s *SmartContract) GetAnchorsBySource(ctx contractapi.TransactionContextInterface, sourceID string, fromBatch, toBatch uint64) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	if toBatch < fromBatch || toBatch-fromBatch > 500 {
		return "", fmt.Errorf("query at most 500 batches at a time")
	}
	return toJSON(core.GetAnchorsBySource(c, sourceID, fromBatch, toBatch))
}

func (s *SmartContract) GetAnchorHistory(ctx contractapi.TransactionContextInterface, anchorID string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(core.GetAnchorHistory(c, anchorID))
}

func (s *SmartContract) GetVerifications(ctx contractapi.TransactionContextInterface, anchorID string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(core.GetVerifications(c, anchorID))
}

func main() {
	cc, err := contractapi.NewChaincode(&SmartContract{})
	if err != nil {
		log.Fatalf("create chaincode: %v", err)
	}
	if err := cc.Start(); err != nil {
		log.Fatalf("start chaincode: %v", err)
	}
}
