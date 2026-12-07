// Package registry is the SourceRegistry contract: it owns every LogSource
// record (key prefix SRC_). Other contracts never touch those keys
// directly; they go through Load, CanRead and AdvanceHead below.
package registry

import (
	"errors"
	"fmt"
	"time"

	"github.com/phantomtrace/chaincode/core"
)

// Source status values.
const (
	StatusActive  = "ACTIVE"
	StatusRevoked = "REVOKED"
)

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

func sourceKey(id string) string { return "SRC_" + id }

// ---------- used by the other contracts ----------

// Load reads a source without an access check. The calling contract applies
// its own rules (AnchorBatch checks the collector, reads call CanRead).
func Load(c core.Ctx, sourceID string) (*LogSource, error) {
	var s LogSource
	found, err := core.GetJSON(c.L, sourceKey(sourceID), &s)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("log source %s not found", sourceID)
	}
	return &s, nil
}

// CanRead applies the read scope of section 6.2: the monitored organization
// sees only its own sources; investigators and the lab (which also issues
// the auditor identities) see all. Anchors and verifications inherit the
// scope of their source.
func CanRead(id core.Identity, s *LogSource) error {
	// PT-AUD-02: MSP membership is necessary, but an unrecognized or absent
	// certificate role must not grant access to application-level ledger data.
	switch id.MSPID() {
	case s.OwnerOrg:
		if id.Role() == core.RoleOrgAdmin || id.Role() == core.RoleCollector {
			return nil
		}
	case core.InvestigationMSP:
		if id.Role() == core.RoleInvestigator || id.Role() == core.RoleOrgAdmin {
			return nil
		}
	case core.LabMSP:
		if id.Role() == core.RoleInvestigator || id.Role() == core.RoleOrgAdmin || id.Role() == core.RoleAuditor {
			return nil
		}
	}
	return fmt.Errorf("%w: %s/%s cannot read source %s", core.ErrDenied, id.MSPID(), id.Role(), s.SourceID)
}

// AdvanceHead moves the chain head of s after the Anchor contract has
// accepted batch. It is the only write another contract makes to a source.
func AdvanceHead(c core.Ctx, s *LogSource, batch, lastEvent uint64, root string, at time.Time) error {
	s.LastBatchNumber, s.LastEvent, s.LastRoot, s.LastAnchoredAt = batch, lastEvent, root, at
	return core.PutJSON(c.L, sourceKey(s.SourceID), s)
}

// ---------- transactions ----------

func RegisterLogSource(c core.Ctx, sourceID, hostname, publicKeyPEM string) (*LogSource, error) {
	if err := core.Require(c.ID, []string{core.MonitoredOrgMSP}, []string{core.RoleOrgAdmin}); err != nil {
		return nil, err
	}
	if !core.IDPattern.MatchString(sourceID) {
		return nil, errors.New("invalid sourceId")
	}
	if _, err := core.ParsePublicKey(publicKeyPEM); err != nil {
		return nil, err
	}
	var existing LogSource
	if found, err := core.GetJSON(c.L, sourceKey(sourceID), &existing); err != nil {
		return nil, err
	} else if found {
		return nil, fmt.Errorf("log source %s already exists", sourceID)
	}
	ts, err := core.CheckTime(c)
	if err != nil {
		return nil, err
	}
	s := &LogSource{
		SourceID: sourceID, OwnerOrg: c.ID.MSPID(), Hostname: hostname,
		CollectorPublicKey: publicKeyPEM, Status: StatusActive, RegisteredAt: ts,
		LastRoot: core.GenesisRoot,
	}
	return s, core.PutJSON(c.L, sourceKey(sourceID), s)
}

// ProposeKeyRotation is step 1: the owner proposes a new collector key.
// It has no effect until another organization approves it.
func ProposeKeyRotation(c core.Ctx, sourceID, newKeyPEM string) error {
	s, err := Load(c, sourceID)
	if err != nil {
		return err
	}
	if c.ID.MSPID() != s.OwnerOrg || c.ID.Role() != core.RoleOrgAdmin {
		return fmt.Errorf("%w: only the owner's orgadmin can propose a key", core.ErrDenied)
	}
	if s.Status != StatusActive {
		return errors.New("source is revoked")
	}
	if _, err := core.ParsePublicKey(newKeyPEM); err != nil {
		return err
	}
	s.PendingKey = newKeyPEM
	return core.PutJSON(c.L, sourceKey(sourceID), s)
}

// ApproveKeyRotation is step 2: the investigation team or the laboratory
// approves the pending key. The monitored organization cannot approve its
// own rotation, so an attacker holding its admin rights cannot swap keys.
func ApproveKeyRotation(c core.Ctx, sourceID string) error {
	if err := core.Require(c.ID, []string{core.InvestigationMSP, core.LabMSP}, []string{core.RoleOrgAdmin, core.RoleInvestigator}); err != nil {
		return err
	}
	s, err := Load(c, sourceID)
	if err != nil {
		return err
	}
	if s.PendingKey == "" {
		return errors.New("no pending key")
	}
	s.CollectorPublicKey, s.PendingKey = s.PendingKey, ""
	if err := core.PutJSON(c.L, sourceKey(sourceID), s); err != nil {
		return err
	}
	return c.L.SetEvent("CollectorKeyRotated", []byte(sourceID))
}

// RevokeSource stops all future anchoring for a source. Revocation is final.
func RevokeSource(c core.Ctx, sourceID string) error {
	s, err := Load(c, sourceID)
	if err != nil {
		return err
	}
	owner := c.ID.MSPID() == s.OwnerOrg && c.ID.Role() == core.RoleOrgAdmin
	lab := c.ID.MSPID() == core.LabMSP && c.ID.Role() == core.RoleOrgAdmin
	if !owner && !lab {
		return fmt.Errorf("%w: cannot revoke", core.ErrDenied)
	}
	s.Status, s.PendingKey = StatusRevoked, ""
	if err := core.PutJSON(c.L, sourceKey(sourceID), s); err != nil {
		return err
	}
	return c.L.SetEvent("SourceRevoked", []byte(sourceID))
}

func GetLogSource(c core.Ctx, sourceID string) (*LogSource, error) {
	s, err := Load(c, sourceID)
	if err != nil {
		return nil, err
	}
	return s, CanRead(c.ID, s)
}
