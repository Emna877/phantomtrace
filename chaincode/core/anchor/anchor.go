// Package anchor is the Anchor contract: it owns every Anchor record (key
// prefix ANC_). It depends on the SourceRegistry contract for the source
// status, the collector key and the chain head, and moves that head forward
// through registry.AdvanceHead after each accepted batch.
package anchor

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/phantomtrace/chaincode/core"
	"github.com/phantomtrace/chaincode/core/registry"
)

type Anchor struct {
	AnchorID           string    `json:"anchorId"`
	SourceID           string    `json:"sourceId"`
	BatchNumber        uint64    `json:"batchNumber"`
	FirstEvent         uint64    `json:"firstEvent"`
	LastEvent          uint64    `json:"lastEvent"`
	MerkleRoot         string    `json:"merkleRoot"`
	PreviousRoot       string    `json:"previousRoot"`
	CollectedAt        string    `json:"collectedAt"`
	CollectorSignature string    `json:"collectorSignature"`
	SubmittedBy        string    `json:"submittedBy"`
	Timestamp          time.Time `json:"timestamp"`
	TxID               string    `json:"txId"`
}

// ID combines the source ID and the zero-padded batch number.
func ID(sourceID string, batch uint64) string {
	return fmt.Sprintf("%s:%010d", sourceID, batch)
}
func anchorKey(anchorID string) string { return "ANC_" + anchorID }

// SigningMessage is the exact byte string the collector signs.
func SigningMessage(sourceID string, batch, first, last uint64, root, prev, collectedAt string) []byte {
	return []byte(fmt.Sprintf("%s|%d|%d|%d|%s|%s|%s", sourceID, batch, first, last, root, prev, collectedAt))
}

// AnchorBatch records the signed Merkle root of one closed batch.
// It enforces, on every endorsing peer:
//   - the caller is the owner's collector identity and the source is ACTIVE;
//   - batchNumber = last + 1, firstEvent = lastEvent + 1, previousRoot = last root
//     (no gap, no fork, no reordering of anchors);
//   - the collector signature verifies with the registered key;
//   - the proposal time is within 30 s of the endorser clock and not earlier
//     than the previous anchor.
func AnchorBatch(c core.Ctx, sourceID string, batch, first, last uint64, root, prev, collectedAt, sigHex string) (*Anchor, error) {
	s, err := registry.Load(c, sourceID)
	if err != nil {
		return nil, err
	}
	if c.ID.MSPID() != s.OwnerOrg || c.ID.Role() != core.RoleCollector {
		return nil, fmt.Errorf("%w: only the owner's collector can anchor", core.ErrDenied)
	}
	if s.Status != registry.StatusActive {
		return nil, errors.New("source is revoked")
	}
	if batch != s.LastBatchNumber+1 {
		return nil, fmt.Errorf("batch %d out of sequence: expected %d", batch, s.LastBatchNumber+1)
	}
	if first != s.LastEvent+1 || last < first || last-first+1 > core.MaxBatchEvents {
		return nil, fmt.Errorf("invalid event range %d-%d: expected start %d, at most %d events", first, last, s.LastEvent+1, core.MaxBatchEvents)
	}
	if !core.RootPattern.MatchString(root) || !core.RootPattern.MatchString(prev) {
		return nil, errors.New("roots must be 64 lowercase hex characters")
	}
	if prev != s.LastRoot {
		return nil, errors.New("previousRoot does not match the last anchored root")
	}
	ts, err := core.CheckTime(c)
	if err != nil {
		return nil, err
	}
	if ts.Before(s.LastAnchoredAt) {
		return nil, errors.New("timestamp earlier than previous anchor")
	}
	ca, err := time.Parse(time.RFC3339, collectedAt)
	if err != nil {
		return nil, errors.New("collectedAt must be RFC 3339")
	}
	if ca.After(ts.Add(core.MaxClockSkew)) || ts.Sub(ca) > core.MaxCollectionAge {
		return nil, errors.New("collectedAt outside the allowed window")
	}
	pub, err := core.ParsePublicKey(s.CollectorPublicKey)
	if err != nil {
		return nil, err
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return nil, errors.New("signature is not hex")
	}
	digest := sha256.Sum256(SigningMessage(sourceID, batch, first, last, root, prev, collectedAt))
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return nil, errors.New("collector signature is invalid")
	}

	a := &Anchor{
		AnchorID: ID(sourceID, batch), SourceID: sourceID, BatchNumber: batch,
		FirstEvent: first, LastEvent: last, MerkleRoot: root, PreviousRoot: prev,
		CollectedAt: collectedAt, CollectorSignature: sigHex,
		SubmittedBy: c.ID.MSPID() + "/" + c.ID.ID(), Timestamp: ts, TxID: c.L.TxID(),
	}
	if err := core.PutJSON(c.L, anchorKey(a.AnchorID), a); err != nil {
		return nil, err
	}
	if err := registry.AdvanceHead(c, s, batch, last, root, ts); err != nil {
		return nil, err
	}
	ev, _ := json.Marshal(map[string]any{"anchorId": a.AnchorID, "merkleRoot": root})
	return a, c.L.SetEvent("AnchorCommitted", ev)
}

// GetAnchor returns one anchor if the caller may read its source.
// The Verification contract uses it to read the anchored root.
func GetAnchor(c core.Ctx, anchorID string) (*Anchor, error) {
	sourceID := strings.SplitN(anchorID, ":", 2)[0]
	s, err := registry.Load(c, sourceID)
	if err != nil {
		return nil, err
	}
	if err := registry.CanRead(c.ID, s); err != nil {
		return nil, err
	}
	var a Anchor
	found, err := core.GetJSON(c.L, anchorKey(anchorID), &a)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("anchor %s not found", anchorID)
	}
	return &a, nil
}

// GetAnchorsBySource returns the anchors of batches [from, to] of a source.
func GetAnchorsBySource(c core.Ctx, sourceID string, from, to uint64) ([]Anchor, error) {
	if to < from || to-from >= core.MaxRangeBatches {
		return nil, fmt.Errorf("query at most %d batches at a time", core.MaxRangeBatches)
	}
	s, err := registry.Load(c, sourceID)
	if err != nil {
		return nil, err
	}
	if err := registry.CanRead(c.ID, s); err != nil {
		return nil, err
	}
	kvs, err := c.L.GetStateByRange(anchorKey(ID(sourceID, from)), anchorKey(ID(sourceID, to+1)))
	if err != nil {
		return nil, err
	}
	out := make([]Anchor, 0, len(kvs))
	for _, kv := range kvs {
		var a Anchor
		if err := json.Unmarshal(kv.Value, &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// GetAnchorHistory returns every write ever made to an anchor key.
// An untouched anchor has exactly one entry; the contract has no update
// or delete function, so any second entry would reveal tampering.
func GetAnchorHistory(c core.Ctx, anchorID string) ([]core.HistoryEntry, error) {
	if _, err := GetAnchor(c, anchorID); err != nil {
		return nil, err
	}
	return c.L.GetHistoryForKey(anchorKey(anchorID))
}
