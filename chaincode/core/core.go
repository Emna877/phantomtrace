// Package core holds every business rule of the PhantomTrace chaincode.
// It depends only on the Go standard library so it can be unit tested
// without a Fabric network. The Fabric adapter in ../contract.go maps the
// Fabric transaction context onto the Ledger and Identity interfaces below.
package core

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Organizations (Fabric MSP IDs) of the consortium.
const (
	MonitoredOrgMSP  = "MonitoredOrgMSP"
	InvestigationMSP = "InvestigationMSP"
	LabMSP           = "LabMSP"
	AuditorMSP       = "AuditorMSP"
)

// Roles carried as the "role" attribute in each client certificate.
const (
	RoleCollector    = "collector"
	RoleOrgAdmin     = "orgadmin"
	RoleInvestigator = "investigator"
	RoleAuditor      = "auditor"
)

const (
	MaxBatchEvents   = 1000
	GenesisRoot      = "0000000000000000000000000000000000000000000000000000000000000000"
	MaxClockSkew     = 30 * time.Second // allowed gap between proposal time and endorser clock
	MaxCollectionAge = 10 * time.Minute // batch window (5 min) plus margin
)

// Source status values.
const (
	StatusActive  = "ACTIVE"
	StatusRevoked = "REVOKED"
)

// Verification results.
const (
	ResultMatch    = "MATCH"
	ResultMismatch = "MISMATCH"
	ResultMissing  = "MISSING"
)

// KV is one key/value pair returned by a range query.
type KV struct {
	Key   string
	Value []byte
}

// HistoryEntry is one past version of a key.
type HistoryEntry struct {
	TxID      string    `json:"txId"`
	Timestamp time.Time `json:"timestamp"`
	IsDelete  bool      `json:"isDelete"`
	Value     []byte    `json:"value"`
}

// Ledger is the subset of the Fabric stub the contract needs.
type Ledger interface {
	GetState(key string) ([]byte, error)
	PutState(key string, value []byte) error
	GetStateByRange(startKey, endKey string) ([]KV, error)
	GetHistoryForKey(key string) ([]HistoryEntry, error)
	TxTimestamp() (time.Time, error) // proposal time chosen by the client
	TxID() string
	SetEvent(name string, payload []byte) error
}

// Identity is the subset of the client identity the contract needs.
type Identity interface {
	MSPID() string
	Role() string // value of the "role" certificate attribute
	ID() string
}

// Ctx bundles what one transaction sees. Now is the endorsing peer's clock.
type Ctx struct {
	L   Ledger
	ID  Identity
	Now func() time.Time
}

// ---------- assets ----------

type LogSource struct {
	SourceID           string    `json:"sourceId"`
	OwnerOrg           string    `json:"ownerOrg"`
	Hostname           string    `json:"hostname"`
	CollectorPublicKey string    `json:"collectorPublicKey"`
	Status             string    `json:"status"`
	RegisteredAt       time.Time `json:"registeredAt"`
	LastBatchNumber    uint64    `json:"lastBatchNumber"`
	LastEvent          uint64    `json:"lastEvent"`
	LastRoot           string    `json:"lastRoot"`
	LastAnchoredAt     time.Time `json:"lastAnchoredAt"`
	PendingKey         string    `json:"pendingKey,omitempty"`
}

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

type VerificationRecord struct {
	VerificationID string    `json:"verificationId"`
	CaseID         string    `json:"caseId"`
	AnchorID       string    `json:"anchorId"`
	RecomputedRoot string    `json:"recomputedRoot"`
	Result         string    `json:"result"`
	VerifiedBy     string    `json:"verifiedBy"`
	Timestamp      time.Time `json:"timestamp"`
}

// ---------- keys ----------

var idPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var rootPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func sourceKey(id string) string { return "SRC_" + id }

// AnchorID combines the source ID and the zero-padded batch number.
func AnchorID(sourceID string, batch uint64) string {
	return fmt.Sprintf("%s:%010d", sourceID, batch)
}
func anchorKey(anchorID string) string   { return "ANC_" + anchorID }
func verifKey(anchorID, vid string) string { return "VER_" + anchorID + "|" + vid }

// SigningMessage is the exact byte string the collector signs.
func SigningMessage(sourceID string, batch, first, last uint64, root, prev, collectedAt string) []byte {
	return []byte(fmt.Sprintf("%s|%d|%d|%d|%s|%s|%s", sourceID, batch, first, last, root, prev, collectedAt))
}

// ---------- helpers ----------

var ErrDenied = errors.New("access denied")

func require(id Identity, msps []string, roles []string) error {
	okMSP := false
	for _, m := range msps {
		if id.MSPID() == m {
			okMSP = true
		}
	}
	okRole := false
	for _, r := range roles {
		if id.Role() == r {
			okRole = true
		}
	}
	if !okMSP || !okRole {
		return fmt.Errorf("%w: %s/%s", ErrDenied, id.MSPID(), id.Role())
	}
	return nil
}

func parsePublicKey(p string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(p))
	if block == nil {
		return nil, errors.New("collector key is not PEM")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok || ek.Curve.Params().Name != "P-256" {
		return nil, errors.New("collector key must be ECDSA P-256")
	}
	return ek, nil
}

func getJSON(l Ledger, key string, v any) (bool, error) {
	b, err := l.GetState(key)
	if err != nil {
		return false, err
	}
	if b == nil {
		return false, nil
	}
	return true, json.Unmarshal(b, v)
}

func putJSON(l Ledger, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return l.PutState(key, b)
}

// checkTime returns the proposal timestamp after checking it against the
// endorsing peer's clock. Fabric stores the client's proposal time; each
// endorser refuses to sign if that time is more than MaxClockSkew away
// from its own clock, so a collector cannot backdate or postdate anchors.
func checkTime(c Ctx) (time.Time, error) {
	ts, err := c.L.TxTimestamp()
	if err != nil {
		return time.Time{}, err
	}
	d := c.Now().Sub(ts)
	if d < 0 {
		d = -d
	}
	if d > MaxClockSkew {
		return time.Time{}, fmt.Errorf("proposal timestamp %s is %s away from endorser clock", ts.Format(time.RFC3339), d)
	}
	return ts.UTC(), nil
}

func readSource(c Ctx, sourceID string) (*LogSource, error) {
	var s LogSource
	found, err := getJSON(c.L, sourceKey(sourceID), &s)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("log source %s not found", sourceID)
	}
	return &s, nil
}

// canRead applies the read scope of section 6.2: the monitored organization
// sees only its own sources; investigators, the lab and the auditor see all.
func canRead(id Identity, s *LogSource) error {
	switch id.MSPID() {
	case InvestigationMSP, LabMSP, AuditorMSP:
		return nil
	case s.OwnerOrg:
		return nil
	}
	return fmt.Errorf("%w: %s cannot read source %s", ErrDenied, id.MSPID(), s.SourceID)
}

// ---------- transactions: log sources ----------

func RegisterLogSource(c Ctx, sourceID, hostname, publicKeyPEM string) (*LogSource, error) {
	if err := require(c.ID, []string{MonitoredOrgMSP}, []string{RoleOrgAdmin}); err != nil {
		return nil, err
	}
	if !idPattern.MatchString(sourceID) {
		return nil, errors.New("invalid sourceId")
	}
	if _, err := parsePublicKey(publicKeyPEM); err != nil {
		return nil, err
	}
	var existing LogSource
	if found, err := getJSON(c.L, sourceKey(sourceID), &existing); err != nil {
		return nil, err
	} else if found {
		return nil, fmt.Errorf("log source %s already exists", sourceID)
	}
	ts, err := checkTime(c)
	if err != nil {
		return nil, err
	}
	s := &LogSource{
		SourceID: sourceID, OwnerOrg: c.ID.MSPID(), Hostname: hostname,
		CollectorPublicKey: publicKeyPEM, Status: StatusActive, RegisteredAt: ts,
		LastRoot: GenesisRoot,
	}
	return s, putJSON(c.L, sourceKey(sourceID), s)
}

// ProposeKeyRotation is step 1: the owner proposes a new collector key.
// It has no effect until another organization approves it.
func ProposeKeyRotation(c Ctx, sourceID, newKeyPEM string) error {
	s, err := readSource(c, sourceID)
	if err != nil {
		return err
	}
	if c.ID.MSPID() != s.OwnerOrg || c.ID.Role() != RoleOrgAdmin {
		return fmt.Errorf("%w: only the owner's orgadmin can propose a key", ErrDenied)
	}
	if s.Status != StatusActive {
		return errors.New("source is revoked")
	}
	if _, err := parsePublicKey(newKeyPEM); err != nil {
		return err
	}
	s.PendingKey = newKeyPEM
	return putJSON(c.L, sourceKey(sourceID), s)
}

// ApproveKeyRotation is step 2: the investigation team or the laboratory
// approves the pending key. The monitored organization cannot approve its
// own rotation, so an attacker holding its admin rights cannot swap keys.
func ApproveKeyRotation(c Ctx, sourceID string) error {
	if err := require(c.ID, []string{InvestigationMSP, LabMSP}, []string{RoleOrgAdmin, RoleInvestigator}); err != nil {
		return err
	}
	s, err := readSource(c, sourceID)
	if err != nil {
		return err
	}
	if s.PendingKey == "" {
		return errors.New("no pending key")
	}
	s.CollectorPublicKey, s.PendingKey = s.PendingKey, ""
	if err := putJSON(c.L, sourceKey(sourceID), s); err != nil {
		return err
	}
	return c.L.SetEvent("CollectorKeyRotated", []byte(sourceID))
}

// RevokeSource stops all future anchoring for a source. Revocation is final.
func RevokeSource(c Ctx, sourceID string) error {
	s, err := readSource(c, sourceID)
	if err != nil {
		return err
	}
	owner := c.ID.MSPID() == s.OwnerOrg && c.ID.Role() == RoleOrgAdmin
	lab := c.ID.MSPID() == LabMSP && c.ID.Role() == RoleOrgAdmin
	if !owner && !lab {
		return fmt.Errorf("%w: cannot revoke", ErrDenied)
	}
	s.Status, s.PendingKey = StatusRevoked, ""
	if err := putJSON(c.L, sourceKey(sourceID), s); err != nil {
		return err
	}
	return c.L.SetEvent("SourceRevoked", []byte(sourceID))
}

// ---------- transactions: anchors ----------

// AnchorBatch records the signed Merkle root of one closed batch.
// It enforces, on every endorsing peer:
//   - the caller is the owner's collector identity and the source is ACTIVE;
//   - batchNumber = last + 1, firstEvent = lastEvent + 1, previousRoot = last root
//     (no gap, no fork, no reordering of anchors);
//   - the collector signature verifies with the registered key;
//   - the proposal time is within 30 s of the endorser clock and not earlier
//     than the previous anchor.
func AnchorBatch(c Ctx, sourceID string, batch, first, last uint64, root, prev, collectedAt, sigHex string) (*Anchor, error) {
	s, err := readSource(c, sourceID)
	if err != nil {
		return nil, err
	}
	if c.ID.MSPID() != s.OwnerOrg || c.ID.Role() != RoleCollector {
		return nil, fmt.Errorf("%w: only the owner's collector can anchor", ErrDenied)
	}
	if s.Status != StatusActive {
		return nil, errors.New("source is revoked")
	}
	if batch != s.LastBatchNumber+1 {
		return nil, fmt.Errorf("batch %d out of sequence: expected %d", batch, s.LastBatchNumber+1)
	}
	if first != s.LastEvent+1 || last < first || last-first+1 > MaxBatchEvents {
		return nil, fmt.Errorf("invalid event range %d-%d: expected start %d, at most %d events", first, last, s.LastEvent+1, MaxBatchEvents)
	}
	if !rootPattern.MatchString(root) || !rootPattern.MatchString(prev) {
		return nil, errors.New("roots must be 64 lowercase hex characters")
	}
	if prev != s.LastRoot {
		return nil, errors.New("previousRoot does not match the last anchored root")
	}
	ts, err := checkTime(c)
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
	if ca.After(ts.Add(MaxClockSkew)) || ts.Sub(ca) > MaxCollectionAge {
		return nil, errors.New("collectedAt outside the allowed window")
	}
	pub, err := parsePublicKey(s.CollectorPublicKey)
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
		AnchorID: AnchorID(sourceID, batch), SourceID: sourceID, BatchNumber: batch,
		FirstEvent: first, LastEvent: last, MerkleRoot: root, PreviousRoot: prev,
		CollectedAt: collectedAt, CollectorSignature: sigHex,
		SubmittedBy: c.ID.MSPID() + "/" + c.ID.ID(), Timestamp: ts, TxID: c.L.TxID(),
	}
	if err := putJSON(c.L, anchorKey(a.AnchorID), a); err != nil {
		return nil, err
	}
	s.LastBatchNumber, s.LastEvent, s.LastRoot, s.LastAnchoredAt = batch, last, root, ts
	if err := putJSON(c.L, sourceKey(sourceID), s); err != nil {
		return nil, err
	}
	ev, _ := json.Marshal(map[string]any{"anchorId": a.AnchorID, "merkleRoot": root})
	return a, c.L.SetEvent("AnchorCommitted", ev)
}

func GetLogSource(c Ctx, sourceID string) (*LogSource, error) {
	s, err := readSource(c, sourceID)
	if err != nil {
		return nil, err
	}
	return s, canRead(c.ID, s)
}

func GetAnchor(c Ctx, anchorID string) (*Anchor, error) {
	sourceID := strings.SplitN(anchorID, ":", 2)[0]
	s, err := readSource(c, sourceID)
	if err != nil {
		return nil, err
	}
	if err := canRead(c.ID, s); err != nil {
		return nil, err
	}
	var a Anchor
	found, err := getJSON(c.L, anchorKey(anchorID), &a)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("anchor %s not found", anchorID)
	}
	return &a, nil
}

// GetAnchorsBySource returns the anchors of batches [from, to] of a source.
func GetAnchorsBySource(c Ctx, sourceID string, from, to uint64) ([]Anchor, error) {
	s, err := readSource(c, sourceID)
	if err != nil {
		return nil, err
	}
	if err := canRead(c.ID, s); err != nil {
		return nil, err
	}
	kvs, err := c.L.GetStateByRange(anchorKey(AnchorID(sourceID, from)), anchorKey(AnchorID(sourceID, to+1)))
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
func GetAnchorHistory(c Ctx, anchorID string) ([]HistoryEntry, error) {
	if _, err := GetAnchor(c, anchorID); err != nil {
		return nil, err
	}
	return c.L.GetHistoryForKey(anchorKey(anchorID))
}

// ---------- transactions: verification ----------

// RecordVerification stores the outcome of a check. The verifier supplies
// the root it recomputed from the stored logs (or missing=true when the
// batch is absent from the log store). The chaincode itself compares that
// root with the anchored root and sets the result, so a verifier cannot
// record MATCH for a batch whose root differs.
func RecordVerification(c Ctx, verificationID, caseID, anchorID, recomputedRoot string, missing bool) (*VerificationRecord, error) {
	if err := require(c.ID, []string{InvestigationMSP, LabMSP}, []string{RoleInvestigator}); err != nil {
		return nil, err
	}
	if !idPattern.MatchString(verificationID) || !idPattern.MatchString(caseID) {
		return nil, errors.New("invalid verificationId or caseId")
	}
	a, err := GetAnchor(c, anchorID)
	if err != nil {
		return nil, err
	}
	var dup VerificationRecord
	if found, err := getJSON(c.L, verifKey(anchorID, verificationID), &dup); err != nil {
		return nil, err
	} else if found {
		return nil, fmt.Errorf("verification %s already exists", verificationID)
	}
	result := ResultMissing
	if !missing {
		if !rootPattern.MatchString(recomputedRoot) {
			return nil, errors.New("recomputedRoot must be 64 lowercase hex characters")
		}
		result = ResultMismatch
		if recomputedRoot == a.MerkleRoot {
			result = ResultMatch
		}
	} else {
		recomputedRoot = ""
	}
	ts, err := checkTime(c)
	if err != nil {
		return nil, err
	}
	v := &VerificationRecord{
		VerificationID: verificationID, CaseID: caseID, AnchorID: anchorID,
		RecomputedRoot: recomputedRoot, Result: result,
		VerifiedBy: c.ID.MSPID() + "/" + c.ID.ID(), Timestamp: ts,
	}
	if err := putJSON(c.L, verifKey(anchorID, verificationID), v); err != nil {
		return nil, err
	}
	ev, _ := json.Marshal(map[string]string{"anchorId": anchorID, "result": result})
	return v, c.L.SetEvent("VerificationRecorded", ev)
}

func GetVerifications(c Ctx, anchorID string) ([]VerificationRecord, error) {
	if _, err := GetAnchor(c, anchorID); err != nil {
		return nil, err
	}
	kvs, err := c.L.GetStateByRange(verifKey(anchorID, ""), "VER_"+anchorID+"}")
	if err != nil {
		return nil, err
	}
	out := make([]VerificationRecord, 0, len(kvs))
	for _, kv := range kvs {
		var v VerificationRecord
		if err := json.Unmarshal(kv.Value, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
