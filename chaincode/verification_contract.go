package main

import (
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/phantomtrace/chaincode/core/verification"
)

// Verification owns the investigators' check results. RecordVerification
// reads the anchored root from the Anchor contract and writes the record.
// Clients call it as "Verification:<Function>".
type Verification struct {
	contractapi.Contract
}

func (v *Verification) RecordVerification(ctx contractapi.TransactionContextInterface, verificationID, caseID, anchorID, recomputedRoot string, missing bool) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(verification.RecordVerification(c, verificationID, caseID, anchorID, recomputedRoot, missing))
}

func (v *Verification) GetVerifications(ctx contractapi.TransactionContextInterface, anchorID string) (string, error) {
	c, err := ctxOf(ctx)
	if err != nil {
		return "", err
	}
	return toJSON(verification.GetVerifications(c, anchorID))
}
