# PhantomTrace

Blockchain-based log integrity anchoring on Hyperledger Fabric (IT 440 Blockchain Management).

![An investigator re-verifies an anchored batch after one log line was edited: the chaincode recomputes the Merkle root and records a MISMATCH](docs/images/console-tamper-detected.png)

*The web console in demo mode: one log line of an anchored batch was edited, and
the Merkle root no longer matches the one on the ledger.*

**[▶ Try it in your browser](https://emna877.github.io/phantomtrace/)**: nothing to
install. The console, the demo ledger and the chaincode rules are compiled to
WebAssembly and run in the page. Register a source, anchor a few batches, tamper
with a line and verify. The ledger resets when the page reloads. To run the same
demo locally: `cd ui && go run . -demo`, then open http://127.0.0.1:8080.

## Layout

```
chaincode/                     one Go chaincode holding three contracts
  main.go                      NewChaincode(&SourceRegistry{}, &Anchor{}, &Verification{})
  source_registry.go           SourceRegistry contract (Fabric adapter)
  anchor_contract.go           Anchor contract (Fabric adapter)
  verification_contract.go     Verification contract (Fabric adapter)
  fabric.go                    maps the Fabric stub and client identity onto core
  chaincode_test.go            end-to-end tests through the contractapi router
  core/                        all contract rules: Go standard library, plus CIRCL for ML-DSA
    core.go                    shared interfaces, constants, access and time checks
    collectorkey.go            collector keys and signatures: ECDSA P-256, or hybrid with ML-DSA-65
    registry/                  log sources, collector keys, chain head
    anchor/                    AnchorBatch and anchor queries (uses registry)
    verification/              RecordVerification and queries (uses anchor)
    coretest/                  in-memory ledger and identities for the tests
    testdata/                  anchors signed by the Python collector
clients/
  phantomtrace_client.py   collector (RFC 6962 Merkle tree, ECDSA P-256 + ML-DSA-65 signing) and verifier
  gen_vectors.py           writes chaincode/core/testdata/vectors.json
  evaluate.py              tamper-detection experiment (Phase 3)
  bench_signatures.py      cost of the post-quantum signatures
results/
  offchain_results.json    output of evaluate.py
  chaincode_tests.txt      output of go test
  pqc/                     post-quantum signature benchmark
scripts/                   run inside WSL/Linux, next to fabric-samples
  deploy.sh                test network + channel + Org3, chaincode on all three orgs
  register_identities.sh   CA users with a "role" attribute in their certificate
  as.sh                    switch the terminal to one identity; pt_query / pt_invoke
  build_web_demo.sh        builds the browser demo (WebAssembly) into site/
ui/                        web console (Go, Fabric Gateway), one page
  static/index.html        the page: identity dropdown, actions, chain view, terminal
  server.go                JSON API the page calls; computes roots and signs batches
  fabric.go                live backend: enrolled users, Gateway connections
  demo.go                  -demo backend: in-memory ledger running chaincode/core
  wasm.go                  browser build: the server and demo ledger run in the page
  web/wasm-loader.js       starts the WebAssembly module and routes the page's API calls to it
.github/workflows/         builds the browser demo and publishes it on GitHub Pages
SETUP.md                   what to do after scripts/deploy.sh, step by step
```

## Run the tests

```bash
pip install -r requirements.txt
cd clients && python3 gen_vectors.py ../chaincode/core/testdata/vectors.json
cd ../chaincode/core && go test -v ./...
cd .. && go test -v .
cd ../ui && go test -v .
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

## Post-quantum signatures

Logs are evidence that may have to hold up for years. An ECDSA signature
recorded today could be forged later by a quantum computer running Shor's
algorithm, which would let an attacker anchor fake batches under a stolen
identity. A collector can therefore use a **hybrid key**: its ECDSA P-256 key
plus an **ML-DSA-65** key (FIPS 204, NIST's lattice-based signature
standard), registered as one PEM with two blocks:

```
-----BEGIN PUBLIC KEY-----            ECDSA P-256, as before
-----BEGIN ML-DSA-65 PUBLIC KEY-----  raw FIPS 204 public key (1952 bytes)
```

Each anchor of such a source is signed with both, `<ecdsa hex>.<ml-dsa hex>`,
and `AnchorBatch` accepts it only if **both** verify. A forger has to break
ECDSA and ML-DSA, so the anchors stay secure if either one holds. ML-DSA
signs with the context string `phantomtrace/anchor/v1`, which keeps the key
from being used to sign anything else. The scheme is bound to the registered key: a hybrid
source rejects an ECDSA-only signature (no downgrade), and sources with
ECDSA-only keys work as before. Key rotation works the same for both kinds.

The chaincode verifies with Cloudflare's CIRCL library, because the peers
build it with Go 1.26 and `crypto/mldsa` arrived in Go 1.27. The tests check
that three independent implementations agree: Python `cryptography`
(OpenSSL) signs the test vectors, CIRCL verifies them, and Go 1.27's
standard library cross-checks CIRCL. The cost is under 1 ms to sign and
about 0.2 ms more to verify per batch, plus about 6.6 KB more per anchor on
the ledger ([results/pqc/](results/pqc/README.md)). In the web console,
"post-quantum collector key" is ticked by default when registering a source.

## Deploy on the Fabric test network

The chaincode uses fabric-contract-api-go v2.2.2, whose Go 1.26.4 requirement
matches the Go version of the peer's chaincode build image (fabric-ccenv 2.5.16).

The scripts run in WSL or Linux with Docker and the fabric-samples binaries.
They expect the test network at `~/fabric/fabric-samples/test-network`; set
`FABRIC_TN` to use another location.

```bash
./scripts/deploy.sh                  # fresh network, channel phantomtrace, Org3, chaincode v1.0
./scripts/register_identities.sh     # users with a role attribute
source scripts/as.sh org1 collector  # act as one user in this terminal
pt_query '{"function":"SourceRegistry:GetLogSource","Args":["web-01"]}'
```

`deploy.sh` brings the network down and up again, then installs and approves the
chaincode on all three organizations with the endorsement policy
`OutOf(2,'Org1MSP.peer','Org2MSP.peer','Org3MSP.peer')`. To upgrade the chaincode
on the running network, pass a new version and sequence: `./scripts/deploy.sh 2.0 2`.

The chaincode uses the test network's organization names
(`chaincode/core/core.go`). `register_identities.sh` creates these users, named
`<user>-<org>` (for example `collector-org1`):

| MSP ID | PhantomTrace organization | Users created |
|---|---|---|
| `Org1MSP` | Monitored organization | `orgadmin`, `collector` |
| `Org2MSP` | Investigation team | `investigator` |
| `Org3MSP` | Forensic laboratory, also issues the auditor identities | `orgadmin`, `investigator`, `auditor` |

The role is stored in the certificate (`--id.attrs 'role=collector:ecert'`). The
test network's default users (User1, Admin) carry no `role` attribute.
After the targeted smart-contract audit (PT-AUD-02), the chaincode checks the
application role **for reads as well as writes**: role-less and unrecognized-role
identities are denied source, anchor and verification queries. Authorized roles
still follow the source/organization read scope. The audit evidence is in
`results/audit/`.

`as.sh` sets the peer CLI to one user and defines `pt_query` and `pt_invoke`;
`pt_invoke` collects endorsements from Org1 and Org2 (two of three, as the
policy requires) and waits until the transaction is committed.

[SETUP.md](SETUP.md) walks through everything after `deploy.sh`: identities, a
first query, the web console, and troubleshooting.

## Web console

`ui/` serves one page from which you act as any enrolled user: pick an identity,
then register a source, view it, anchor a batch of log lines, walk the chain of
anchors, or verify a batch (with buttons that tamper with the stored lines to show
a MISMATCH). A terminal pane prints the `pt_query` / `pt_invoke` command matching
every call.

![The chain of anchors seen by an Org3 auditor: each batch stores its Merkle root and the previous one, with the verification results recorded for it](docs/images/console-chain.png)

```bash
cd ui
go run . -demo       # no Fabric needed: in-memory ledger running the chaincode rules
go run .             # the test network deployed by scripts/deploy.sh
```

The demo also builds as a static site that runs entirely in the browser:
`./scripts/build_web_demo.sh` compiles the console to WebAssembly into `site/`
(serve it with `python3 -m http.server -d site 8000`). The `web demo` GitHub
Actions workflow publishes it on GitHub Pages on every push to `main`.

Then open http://127.0.0.1:8080. Flags: `-addr`, `-tn` (or `FABRIC_TN`),
`-channel`, `-chaincode`, `-keys`.

The console computes Merkle roots exactly like `clients/phantomtrace_client.py`.
When a source is registered without a pasted public key, the console creates the
collector's key pair and keeps the private key in `ui/keys/` so it can sign that
source's batches; in production that key stays on the collector host. The server
listens on 127.0.0.1 only, since anyone who can open the page can act as every
enrolled user.

The ledger KPIs (commit latency, throughput, behaviour with one orderer down) are
measured with Hyperledger Caliper against this deployment.
