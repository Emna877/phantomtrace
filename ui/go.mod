module github.com/phantomtrace/ui

go 1.26.0

require (
	github.com/cloudflare/circl v1.6.5
	github.com/hyperledger/fabric-gateway v1.13.0
	github.com/hyperledger/fabric-protos-go-apiv2 v0.3.7
	github.com/phantomtrace/chaincode/core v0.0.0
	google.golang.org/grpc v1.84.0
)

require (
	github.com/miekg/pkcs11 v1.1.2 // indirect
	golang.org/x/net v0.61.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260706201446-f0a921348800 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/phantomtrace/chaincode/core => ../chaincode/core
