# PhantomTrace

Blockchain-based log integrity anchoring on Hyperledger Fabric (IT 440 Blockchain Management).

## Layout

```
chaincode/                     one Go chaincode holding three contracts
  main.go                      NewChaincode(&SourceRegistry{}, &Anchor{}, &Verification{})
  source_registry.go           SourceRegistry contract (Fabric adapter)
  anchor_contract.go           Anchor contract (Fabric adapter)
  verification_contract.go     Verification contract (Fabric adapter)
  fabric.go                    maps the Fabric stub and client identity onto core
  chaincode_test.go            end-to-end tests through the contractapi router
  core/                        all contract rules, Go standard library only
    core.go                    shared interfaces, constants, access and time checks
    registry/                  log sources, collector keys, chain head
    anchor/                    AnchorBatch and anchor queries (uses registry)
    verification/              RecordVerification and queries (uses anchor)
    coretest/                  in-memory ledger and identities for the tests
    testdata/                  anchors signed by the Python collector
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
cd .. && go test -v .
cd ../clients && python3 evaluate.py ../results/offchain_results.json
```

## Contracts

The three contracts share one world state. Each owns one key prefix and
reaches the others' data only through their Go functions:

| Contract | Owns | Functions | Depends on |
|---|---|---|---|
| `SourceRegistry` | `SRC_` | RegisterLogSource, ProposeKeyRotation, ApproveKeyRotation, RevokeSource, GetLogSource | none |
| `Anchor` | `ANC_` | AnchorBatch, GetAnchor, GetAnchorsBySource, GetAnchorHistory | SourceRegistry: source status, collector key, chain head (read and advance) |
| `Verification` | `VER_` | RecordVerification, GetVerifications | Anchor: anchored root and read scope |

Clients name the contract in the function: `Anchor:AnchorBatch`,
`Verification:RecordVerification`. A call without a prefix goes to
`SourceRegistry`, the default contract.

## Deploy on the Fabric test network

The chaincode builds and passes its tests against fabric-contract-api-go v2.2.4,
but has not been deployed yet. Its dependencies need Go 1.26.7 or later, so the
peer's chaincode build image must provide that version. Steps:

```bash
cd chaincode && go build ./...
# fabric-samples/test-network
./network.sh up createChannel -c phantomtrace -ca
cd addOrg3 && ./addOrg3.sh up -c phantomtrace -ca && cd ..
./network.sh deployCC -c phantomtrace -ccn phantomtrace -ccp <path-to-repo>/chaincode -ccl go \
  -ccep "OutOf(2,'Org1MSP.peer','Org2MSP.peer','Org3MSP.peer')"
```

The chaincode uses the test network's organization names
(`chaincode/core/core.go`):

| MSP ID | PhantomTrace organization | Roles to register |
|---|---|---|
| `Org1MSP` | Monitored organization | `orgadmin`, `collector` (one per log source) |
| `Org2MSP` | Investigation team | `orgadmin`, `investigator` |
| `Org3MSP` | Forensic laboratory, also issues the auditor identities | `orgadmin`, `investigator`, `auditor` |

Register client identities with the `role` attribute in the certificate (`:ecert`),
using the CA of the organization in the table, for example:

```bash
fabric-ca-client register --id.name collector-web-01 --id.secret pw --id.type client \
  --id.attrs 'role=collector:ecert'          # Org1 CA
fabric-ca-client register --id.name auditor1 --id.secret pw --id.type client \
  --id.attrs 'role=auditor:ecert'            # Org3 CA
```

The test network's default users (User1, Admin) carry no `role` attribute, so the
chaincode refuses every call they make.

The ledger KPIs (commit latency, throughput, behaviour with one orderer down) are
measured with Hyperledger Caliper against this deployment.
