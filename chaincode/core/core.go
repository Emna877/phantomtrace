// Package core holds what the three PhantomTrace contracts share: the
// ledger and identity interfaces, the consortium constants and small
// helpers. The rules themselves live in the subpackages, one per contract:
//
//	registry      SourceRegistry contract (log sources, collector keys)
//	anchor        Anchor contract        (signed Merkle roots); uses registry
//	verification  Verification contract  (investigator checks); uses anchor
//
// Everything depends only on the Go standard library so it can be unit
// tested without a Fabric network. The Fabric adapter in .. maps the
// Fabric transaction context onto the Ledger and Identity interfaces below.
package core

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Organizations (Fabric MSP IDs) of the consortium, named as in the
// fabric-samples test network. The auditor has no organization of its own:
// auditor identities are issued by the laboratory's CA (LabMSP) with the
// "auditor" role, which reads everything and can write nothing.
const (
	MonitoredOrgMSP  = "Org1MSP"
	InvestigationMSP = "Org2MSP"
	LabMSP           = "Org3MSP"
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
	MaxRangeBatches  = 500 // largest range GetAnchorsBySource returns
	GenesisRoot      = "0000000000000000000000000000000000000000000000000000000000000000"
	MaxClockSkew     = 30 * time.Second // allowed gap between proposal time and endorser clock
	MaxCollectionAge = 10 * time.Minute // batch window (5 min) plus margin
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

// Ledger is the subset of the Fabric stub the contracts need. All three
// contracts run in one chaincode, so they share this world state.
type Ledger interface {
	GetState(key string) ([]byte, error)
	PutState(key string, value []byte) error
	GetStateByRange(startKey, endKey string) ([]KV, error)
	GetHistoryForKey(key string) ([]HistoryEntry, error)
	TxTimestamp() (time.Time, error) // proposal time chosen by the client
	TxID() string
	SetEvent(name string, payload []byte) error
}

// Identity is the subset of the client identity the contracts need.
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

// ---------- helpers ----------

var ErrDenied = errors.New("access denied")

var IDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var RootPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Require checks that the caller belongs to one of msps and holds one of roles.
func Require(id Identity, msps []string, roles []string) error {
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

func ParsePublicKey(p string) (*ecdsa.PublicKey, error) {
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

func GetJSON(l Ledger, key string, v any) (bool, error) {
	b, err := l.GetState(key)
	if err != nil {
		return false, err
	}
	if b == nil {
		return false, nil
	}
	return true, json.Unmarshal(b, v)
}

func PutJSON(l Ledger, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return l.PutState(key, b)
}

// CheckTime returns the proposal timestamp after checking it against the
// endorsing peer's clock. Fabric stores the client's proposal time; each
// endorser refuses to sign if that time is more than MaxClockSkew away
// from its own clock, so a collector cannot backdate or postdate anchors.
func CheckTime(c Ctx) (time.Time, error) {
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
