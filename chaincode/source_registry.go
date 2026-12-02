package main

import (
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/phantomtrace/chaincode/core/registry"
)

// SourceRegistry owns the log sources: collector keys, status and the
// chain head that the Anchor contract reads and advances.
// Clients call its functions as "SourceRegistry:<Function>".
type SourceRegistry struct {
	contractapi.Contract
}

func (s *SourceRegistry) RegisterLogSource(ctx contractapi.TransactionContextInterface, sourceID, hostname, publicKeyPEM string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(registry.RegisterLogSource(c, sourceID, hostname, publicKeyPEM))
}

func (s *SourceRegistry) ProposeKeyRotation(ctx contractapi.TransactionContextInterface, sourceID, newKeyPEM string) error {
	c, err := ctxOf(ctx)
	if err != nil {
		return err
	}
	return registry.ProposeKeyRotation(c, sourceID, newKeyPEM)
}

func (s *SourceRegistry) ApproveKeyRotation(ctx contractapi.TransactionContextInterface, sourceID string) error {
	c, err := ctxOf(ctx)
	if err != nil {
		return err
	}
	return registry.ApproveKeyRotation(c, sourceID)
}

func (s *SourceRegistry) RevokeSource(ctx contractapi.TransactionContextInterface, sourceID string) error {
	c, err := ctxOf(ctx)
	if err != nil {
		return err
	}
	return registry.RevokeSource(c, sourceID)
}

func (s *SourceRegistry) GetLogSource(ctx contractapi.TransactionContextInterface, sourceID string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(registry.GetLogSource(c, sourceID))
}
