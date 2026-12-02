package main

import (
	"log"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// newChaincode bundles the three contracts into one chaincode. They share
// one world state, so Anchor reads what SourceRegistry wrote and
// Verification reads what Anchor wrote. SourceRegistry is the default
// contract: a call without a "Contract:" prefix goes to it.
func newChaincode() (*contractapi.ContractChaincode, error) {
	return contractapi.NewChaincode(&SourceRegistry{}, &Anchor{}, &Verification{})
}

func main() {
	cc, err := newChaincode()
	if err != nil {
		log.Fatalf("create chaincode: %v", err)
	}
	if err := cc.Start(); err != nil {
		log.Fatalf("start chaincode: %v", err)
	}
}
