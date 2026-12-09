"""Off-chain evaluation of PhantomTrace: tamper detection and client performance.

Runs the real collector and verifier on 50 batches x 1,000 synthetic syslog
events, injects each attack type in 100 independent trials, and measures
detection rate, localization, false positives and timings.

The ledger is simulated by the list of anchors the collector produced; the
on-chain rules (sequence, signature, timestamp, access control) are tested
separately by the Go chaincode tests.

Usage: python3 evaluate.py [results.json]
"""
import copy
import json
import platform
import random
import statistics
import sys
import time
from dataclasses import asdict

from phantomtrace_client import Collector, merkle_proof, merkle_root, verify_batch, verify_proof

SEED, N_BATCHES, BATCH_SIZE, TRIALS = 2026, 50, 1000, 100
rng = random.Random(SEED)

USERS = ["root", "admin", "deploy", "alice", "bob", "svc_backup", "www-data"]
PROCS = ["sshd[811]", "sudo", "cron[402]", "systemd[1]", "kernel", "nginx[1290]"]
MSGS = [
    "Accepted publickey for {u} from 10.0.{a}.{b} port {p} ssh2",
    "Failed password for {u} from 185.220.{a}.{b} port {p} ssh2",
    "{u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
    "pam_unix(cron:session): session opened for user {u}",
    "GET /api/v1/orders?id={p} HTTP/1.1 200 {b}",
    "audit: type=EXECVE argc=3 a0=\"curl\" a1=\"-s\" a2=\"http://10.0.{a}.{b}/x.sh\"",
]


def make_event(i: int) -> bytes:
    t = 1764410400 + i // 4
    ts = time.strftime("%b %d %H:%M:%S", time.gmtime(t))
    m = rng.choice(MSGS).format(u=rng.choice(USERS), a=rng.randint(0, 255), b=rng.randint(1, 254), p=rng.randint(1024, 65535))
    return f"{ts} web-01 {rng.choice(PROCS)}: {m}".encode()


# ---------------- build and anchor ----------------
collector = Collector("web-01", hybrid=False)  # Phase 3 measured ECDSA-only collectors
store, anchors, collect_ms = {}, [], []
ev = 0
for b in range(1, N_BATCHES + 1):
    events = [make_event(ev + k) for k in range(BATCH_SIZE)]
    ev += BATCH_SIZE
    t0 = time.perf_counter()
    req = collector.close_batch(events, collected_at="2026-11-29T10:00:00Z")
    collect_ms.append((time.perf_counter() - t0) * 1000)
    store[b] = events
    anchors.append(asdict(req))
# an open (not yet anchored) batch of 400 events
open_batch = [make_event(ev + k) for k in range(400)]


def verify_all(st):
    """Return the set of batch numbers whose check is not MATCH."""
    flagged = set()
    for a in anchors:
        res, _ = verify_batch(a, st.get(a["batchNumber"]))
        if res != "MATCH":
            flagged.add(a["batchNumber"])
    return flagged


# ---------------- attacks ----------------
def a_modify(st):
    b = rng.randint(1, N_BATCHES); i = rng.randrange(BATCH_SIZE)
    e = bytearray(st[b][i]); e[rng.randrange(len(e))] ^= 0x01; st[b][i] = bytes(e)
    return {b}

def a_delete_lines(st):
    b = rng.randint(1, N_BATCHES); i = rng.randrange(BATCH_SIZE - 15)
    del st[b][i:i + 15]
    return {b}

def a_insert(st):
    b = rng.randint(1, N_BATCHES)
    st[b].insert(rng.randrange(BATCH_SIZE), b"Nov 29 10:00:00 web-01 sshd[811]: Accepted password for root from 10.0.0.5")
    return {b}

def a_reorder(st):
    b = rng.randint(1, N_BATCHES); i, j = rng.sample(range(BATCH_SIZE), 2)
    while st[b][i] == st[b][j]:
        i, j = rng.sample(range(BATCH_SIZE), 2)
    st[b][i], st[b][j] = st[b][j], st[b][i]
    return {b}

def a_delete_batch(st):
    b = rng.randint(1, N_BATCHES); del st[b]
    return {b}

def a_truncate_tail(st):
    k = rng.randint(1, 5)
    for b in range(N_BATCHES - k + 1, N_BATCHES + 1):
        del st[b]
    return set(range(N_BATCHES - k + 1, N_BATCHES + 1))

def a_rewrite_batch(st):
    """Attacker rebuilds a whole batch and recomputes its root (no collector key)."""
    b = rng.randint(1, N_BATCHES)
    st[b] = [e.replace(b"185.220", b"10.0") for e in st[b]]
    if st[b] == store[b]:
        st[b][0] = st[b][0] + b" "
    return {b}

def a_none(st):
    return set()


ATTACKS = [
    ("Modify one byte in one event", a_modify),
    ("Delete 15 consecutive events", a_delete_lines),
    ("Insert one forged event", a_insert),
    ("Swap the order of two events", a_reorder),
    ("Rewrite a whole batch", a_rewrite_batch),
    ("Delete a whole batch", a_delete_batch),
    ("Delete the last 1-5 batches", a_truncate_tail),
    ("No tampering (control)", a_none),
]

rows = []
for name, fn in ATTACKS:
    detected = localized = false_pos = 0
    for _ in range(TRIALS):
        st = {k: list(v) for k, v in store.items()}
        target = fn(st)
        flagged = verify_all(st)
        if target:
            detected += bool(flagged & target)
            localized += flagged == target
        false_pos += len(flagged - target)
    rows.append({"attack": name, "trials": TRIALS,
                 "detected": detected if name != "No tampering (control)" else None,
                 "localized": localized if name != "No tampering (control)" else None,
                 "falsePositiveBatches": false_pos})

# Note: events in the open (not yet anchored) batch have no anchor to compare
# against, so tampering with them before the batch closes is not detectable.
# This is a documented limit (report section 4.3), not a measured result.

# ---------------- timings ----------------
verify_ms = []
for a in anchors:
    t0 = time.perf_counter(); verify_batch(a, store[a["batchNumber"]]); verify_ms.append((time.perf_counter() - t0) * 1000)

proof_gen, proof_ver = [], []
for _ in range(200):
    b = rng.randint(1, N_BATCHES); i = rng.randrange(BATCH_SIZE)
    t0 = time.perf_counter(); p = merkle_proof(store[b], i); proof_gen.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter(); ok = verify_proof(store[b][i], i, BATCH_SIZE, p, anchors[b - 1]["merkleRoot"]); proof_ver.append((time.perf_counter() - t0) * 1000)
    assert ok

raw_bytes = sum(len(e) + 1 for v in store.values() for e in v)
anchor_json = json.dumps({**anchors[0], "anchorId": "web-01:0000000001", "submittedBy": "MonitoredOrgMSP/x509::CN=collector-web-01,OU=client::CN=ca.monitored.example.com",
                          "timestamp": "2026-11-29T10:00:02Z", "txId": "f" * 64}, separators=(",", ":"))

def stats(xs):
    xs = sorted(xs)
    return {"mean": round(statistics.mean(xs), 3), "p95": round(xs[int(0.95 * (len(xs) - 1))], 3), "max": round(xs[-1], 3)}

results = {
    "setup": {"batches": N_BATCHES, "eventsPerBatch": BATCH_SIZE, "trialsPerAttack": TRIALS, "seed": SEED,
              "cpu": platform.processor() or platform.machine(), "python": platform.python_version()},
    "attacks": rows,
    "collectorMsPerBatch": stats(collect_ms),
    "verifyMsPerBatch": stats(verify_ms),
    "verifyAll50BatchesMs": round(sum(verify_ms), 1),
    "proofHashes": len(merkle_proof(store[1], 0)),
    "proofBytes": 32 * len(merkle_proof(store[1], 0)),
    "proofGenMs": stats(proof_gen),
    "proofVerifyMs": stats(proof_ver),
    "rawLogBytes": raw_bytes,
    "anchorBytes": len(anchor_json),
    "onChainBytesFor50Batches": len(anchor_json) * N_BATCHES,
}
print(json.dumps(results, indent=2))
if len(sys.argv) > 1:
    with open(sys.argv[1], "w") as f:
        json.dump(results, f, indent=2)
