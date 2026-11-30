module github.com/phantomtrace/chaincode

go 1.22

require github.com/phantomtrace/chaincode/core v0.0.0

replace github.com/phantomtrace/chaincode/core => ./core

// Run `go mod tidy` once (with internet access) to add
// github.com/hyperledger/fabric-contract-api-go/v2 and its dependencies.
