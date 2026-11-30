# PhantomTrace

Blockchain-based log integrity anchoring on Hyperledger Fabric (IT 440 Blockchain Management).

## Layout

```
chaincode/
  core/            all contract rules, Go standard library only
    core.go        assets, access control, AnchorBatch, RecordVerification, key rotation
    core_test.go   unit tests (in-memory ledger)
    testdata/      anchors signed by the Python collector
  contract.go      Fabric adapter (fabric-contract-api-go v2)
clients/
  phantomtrace_client.py   collector (RFC 6962 Merkle tree, ECDSA P-256 signing) and verifier
  gen_vectors.py           writes chaincode/core/testdata/vectors.json
  evaluate.py              tamper-detection experiment (Phase 3)
results/
  offchain_results.json    output of evaluate.py
  chaincode_tests.txt      output of go test
```

## Run the tests

```bash
pip install -r requirements.txt
cd clients && python3 gen_vectors.py ../chaincode/core/testdata/vectors.json
cd ../chaincode/core && go test -v ./...
cd ../../clients && python3 evaluate.py ../results/offchain_results.json
```

## Deploy on the Fabric test network

The adapter `chaincode/contract.go` was written against fabric-contract-api-go v2
but has not been compiled or deployed yet. Steps:

```bash
cd chaincode && go mod tidy && go build ./...
# fabric-samples/test-network
./network.sh up createChannel -c phantomtrace -ca
cd addOrg3 && ./addOrg3.sh up -c phantomtrace -ca && cd ..
./network.sh deployCC -c phantomtrace -ccn phantomtrace -ccp <path-to-repo>/chaincode -ccl go \
  -ccep "OutOf(2,'Org1MSP.peer','Org2MSP.peer','Org3MSP.peer')"
```

The test network names its organizations Org1MSP, Org2MSP and Org3MSP. Either rename
the constants in `core/core.go` (MonitoredOrgMSP, InvestigationMSP, LabMSP) to match,
or generate the crypto material with the PhantomTrace names. Register client
identities with a `role` attribute, for example:

```bash
fabric-ca-client register --id.name collector-web-01 --id.secret pw --id.type client \
  --id.attrs 'role=collector:ecert'
```

Roles: `collector`, `orgadmin`, `investigator`, `auditor`.

The ledger KPIs (commit latency, throughput, behaviour with one orderer down) are
measured with Hyperledger Caliper against this deployment.
