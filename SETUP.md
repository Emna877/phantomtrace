# After `deploy.sh`: setup and first run

This guide starts where `./scripts/deploy.sh` ends: the test network is up, the
channel `phantomtrace` exists, and the chaincode is committed. It takes you to
a working ledger you can use from the command line and from the web console.

Everything runs **inside WSL** (Ubuntu) from the repository clone, for example
`~/phantomtrace`. Only the browser runs on Windows.

## 1. Check the deployment

```bash
docker ps --format '{{.Names}}' | sort
```

You should see the orderer, three peers and three CAs:

```
ca_org1  ca_org2  ca_org3  ca_orderer
orderer.example.com
peer0.org1.example.com  peer0.org2.example.com  peer0.org3.example.com
```

`deploy.sh` ends by printing the committed definition. All three organizations
must have approved it:

```
Version: 1.0, Sequence: 1, ... Approvals: [Org1MSP: true, Org2MSP: true, Org3MSP: true]
```

If Org3 shows `false`, the Org3 step failed; run `./scripts/deploy.sh` again.

## 2. Create the users

The chaincode checks the `role` attribute inside each user's certificate. The
test network's own users (Admin, User1) have none, so create PhantomTrace users:

```bash
./scripts/register_identities.sh
```

Each user prints the role found in its new certificate:

```
==> orgadmin-org1  (role=orgadmin)
"role":"orgadmin"
==> collector-org1  (role=collector)
"role":"collector"
...
```

| Organization | Users | What they can do |
|---|---|---|
| Org1MSP, monitored organization | `orgadmin`, `collector` | register sources, anchor batches |
| Org2MSP, investigation team | `investigator` | record verifications |
| Org3MSP, forensic lab | `orgadmin`, `investigator`, `auditor` | verify, approve key rotations, revoke, read all |

Run the script again whenever the network is recreated: `deploy.sh` with
sequence 1 deletes all crypto material, these users included.

## 3. First calls from the command line

`as.sh` switches the terminal to one user. It must be **sourced**, not run:

```bash
source scripts/as.sh org1 orgadmin
pt_query '{"function":"SourceRegistry:GetLogSource","Args":["web-01"]}'
```

Expected, because nothing is registered yet:

```
Error: endorsement failure during query. response: status:500 message:"log source web-01 not found"
```

That error comes from the chaincode, so the whole path works: CLI, peer,
chaincode container, world state.

Now check that roles are enforced. A collector may not register sources:

```bash
source scripts/as.sh org1 collector
pt_invoke '{"function":"SourceRegistry:RegisterLogSource","Args":["web-01","web-01.corp.local","x"]}'
```

```
... message:"access denied: Org1MSP/collector"
```

Registering and anchoring by hand needs a key pair, a Merkle root and a
signature. The web console does that for you.

## 4. Start the web console

The console is a small Go program. Use the same Go you used for `deploy.sh`
(1.26 or later; an older Go 1.21+ downloads the right version by itself).

```bash
cd ui
go run .
```

```
PhantomTrace UI · Fabric test network · channel phantomtrace · chaincode phantomtrace
open http://127.0.0.1:8080
```

Open http://127.0.0.1:8080 in your Windows browser (WSL forwards localhost).
The badge at the top right shows `LIVE`. If the test network is not at
`~/fabric/fabric-samples/test-network`, start with `go run . -tn /path/to/test-network`
or set `FABRIC_TN`.

The identity dropdown lists every enrolled user with its role. Each panel says
which role it needs; pick another identity and the chaincode refuses with its
reason, which is part of the demonstration.

## 5. Walk through the full story

| Step | Identity | Panel | What happens |
|---|---|---|---|
| 1 | `orgadmin@org1` | register source | `web-01` becomes ACTIVE; the console creates its collector key in `ui/keys/` |
| 2 | `collector@org1` | anchor batch | *generate sample logs*, then *anchor batch*: root signed and committed as batch #1 |
| 3 | `collector@org1` | anchor batch | repeat once or twice; each block links to the previous root |
| 4 | `auditor@org3` | view anchors | the chain of anchors, every link checked; click a batch for details |
| 5 | `investigator@org2` | verify batch | *load from log store*, *verify*: **MATCH** |
| 6 | `investigator@org2` | verify batch | *tamper 1 line* or *delete 1 line*, *verify*: **MISMATCH** |
| 7 | `auditor@org3` | verify batch | refused: auditors read, they do not record verifications |

The log lines never go on the ledger. The console keeps them in your browser
(the "log store") so you can reload them for step 5. The terminal pane on the
right prints every call as the `pt_query` / `pt_invoke` command that does the
same thing from the shell.

What the ledger now holds can be checked from the command line too:

```bash
source scripts/as.sh org3 auditor
pt_query '{"function":"Anchor:GetAnchorsBySource","Args":["web-01","1","10"]}'
pt_query '{"function":"Verification:GetVerifications","Args":["web-01:0000000001"]}'
```

## 6. Everyday operations

| Task | Command |
|---|---|
| Upgrade the chaincode after changing it | `./scripts/deploy.sh 2.0 2` (next time `3.0 3`, ...) |
| Start over with an empty ledger | `./scripts/deploy.sh`, then `./scripts/register_identities.sh` |
| Stop the network | `cd ~/fabric/fabric-samples/test-network && ./network.sh down` |
| After a reboot | nothing: the Fabric containers restart by themselves |
| Run the console on another port | `go run . -addr 127.0.0.1:9090` |
| Try the console without Fabric | `go run . -demo` |

`network.sh down` and a fresh `deploy.sh` erase the ledger. The keys in
`ui/keys/` survive; registering a source again with the same id reuses its key.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `access denied: Org1MSP/` (no role after the slash) | You are acting as Admin or User1, or a certificate was enrolled without `:ecert`. Run `register_identities.sh` and pick a PhantomTrace user. |
| `proposal timestamp ... away from endorser clock` or `collectedAt outside the allowed window` | The WSL clock drifted, usually after the laptop slept. Compare `date -u` with Windows. Fix with `wsl --shutdown` in PowerShell, then reopen WSL; Docker restarts the network. |
| `chaincode definition for 'phantomtrace' exists, but chaincode is not installed` | The peer of that organization lacks the package. Run `./scripts/deploy.sh` again. |
| `connection refused` on `localhost:7051` / `9051` / `11051` | The network is down. Check `docker ps`; run `./scripts/deploy.sh`. |
| Console: `no test network crypto material under ...` | Wrong test network path. Use `-tn` or `FABRIC_TN`. |
| Console: `no collector key for web-01` | The source was registered with a pasted public key, or `ui/keys/` was deleted. Anchor it from its own collector, or register a new source id. |
| Console: the dropdown is empty | No users enrolled yet. Run `register_identities.sh` and reload the page. |
| `bash\r: No such file or directory` | The scripts have Windows line endings. Run them from the WSL clone, or `sed -i 's/\r$//' scripts/*.sh`. |
| `address already in use` when starting the console | Port 8080 is taken. Use `-addr 127.0.0.1:9090`. |
