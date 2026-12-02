package main

import (
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/phantomtrace/chaincode/core/anchor"
)

// Anchor owns the anchored Merkle roots. AnchorBatch reads the source
// status, collector key and chain head from SourceRegistry and writes the
// anchor plus the new head. Clients call it as "Anchor:<Function>".
type Anchor struct {
	contractapi.Contract
}

func (a *Anchor) AnchorBatch(ctx contractapi.TransactionContextInterface, sourceID string, batchNumber, firstEvent, lastEvent uint64, merkleRoot, previousRoot, collectedAt, signature string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(anchor.AnchorBatch(c, sourceID, batchNumber, firstEvent, lastEvent, merkleRoot, previousRoot, collectedAt, signature))
}

func (a *Anchor) GetAnchor(ctx contractapi.TransactionContextInterface, anchorID string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(anchor.GetAnchor(c, anchorID))
}

func (a *Anchor) GetAnchorsBySource(ctx contractapi.TransactionContextInterface, sourceID string, fromBatch, toBatch uint64) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(anchor.GetAnchorsBySource(c, sourceID, fromBatch, toBatch))
}

func (a *Anchor) GetAnchorHistory(ctx contractapi.TransactionContextInterface, anchorID string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(anchor.GetAnchorHistory(c, anchorID))
}
