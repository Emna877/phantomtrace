"""Cost of the post-quantum hybrid signatures: ECDSA P-256 vs ECDSA P-256 + ML-DSA-65.

Measures, with the collector code itself (phantomtrace_client.Collector):
  - collector side: key generation and signing time per batch;
  - verifier side: verification time (Python; the chaincode's Go timings come
    from `go test -bench Verify` in chaincode/core);
  - ledger side: size of the registered public key, of the signature argument
    and of one stored Anchor record.

Usage: python3 bench_signatures.py ../results/pqc/signature_benchmark.json
"""
from __future__ import annotations

import json
import platform
import statistics
import sys
import time

import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from phantomtrace_client import MLDSA_CONTEXT, Collector, merkle_root, signing_message

RUNS = 300
EVENTS = [f"Nov 29 10:00:{i % 60:02d} web-01 sshd[811]: event {i}".encode() for i in range(1000)]


def ms(samples: list[float]) -> dict:
    return {"median_ms": round(statistics.median(samples) * 1000, 4),
            "p95_ms": round(sorted(samples)[int(len(samples) * 0.95)] * 1000, 4)}


def timed(fn, runs=RUNS) -> list[float]:
    out = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return out


def verify(c: Collector, msg: bytes, sig: str) -> None:
    ec_hex, _, pq_hex = sig.partition(".")
    c.key.public_key().verify(bytes.fromhex(ec_hex), msg, ec.ECDSA(hashes.SHA256()))
    if pq_hex:
        c.pq_key.public_key().verify(bytes.fromhex(pq_hex), msg, MLDSA_CONTEXT)


def anchor_record(req) -> int:
    """Bytes of the Anchor JSON the chaincode stores for this request."""
    rec = {"anchorId": f"{req.sourceId}:{req.batchNumber:010d}", "sourceId": req.sourceId,
           "batchNumber": req.batchNumber, "firstEvent": req.firstEvent, "lastEvent": req.lastEvent,
           "merkleRoot": req.merkleRoot, "previousRoot": req.previousRoot, "collectedAt": req.collectedAt,
           "collectorSignature": req.collectorSignature, "submittedBy": "Org1MSP/x509::CN=collector@org1",
           "timestamp": "2026-11-29T10:00:03.123456789Z", "txId": "f" * 64}
    return len(json.dumps(rec, separators=(",", ":")))


def measure(hybrid: bool) -> dict:
    c = Collector("web-01", hybrid=hybrid)
    root = merkle_root(EVENTS)
    msg = signing_message("web-01", 1, 1, 1000, root, "0" * 64, "2026-11-29T10:00:00Z")
    sig = c.sign(msg)
    req = c.close_batch(EVENTS, collected_at="2026-11-29T10:00:00Z")
    return {
        "scheme": "ECDSA-P256+ML-DSA-65" if hybrid else "ECDSA-P256",
        "keygen": ms(timed(lambda: Collector("web-01", hybrid=hybrid), runs=100)),
        "sign": ms(timed(lambda: c.sign(msg))),
        "verify_python": ms(timed(lambda: verify(c, msg, sig))),
        "merkle_root_1000_events": ms(timed(lambda: merkle_root(EVENTS), runs=50)),
        "public_key_pem_bytes": len(c.public_key_pem()),
        "signature_arg_bytes": len(sig),
        "anchor_record_bytes": anchor_record(req),
    }


if __name__ == "__main__":
    classic, hybrid = measure(False), measure(True)
    out = {
        "environment": {"python": platform.python_version(), "cryptography": cryptography.__version__,
                        "machine": platform.machine(), "system": platform.system(), "runs": RUNS},
        "classic": classic, "hybrid": hybrid,
        "overhead": {
            "sign_ms": round(hybrid["sign"]["median_ms"] - classic["sign"]["median_ms"], 4),
            "signature_arg_bytes": hybrid["signature_arg_bytes"] - classic["signature_arg_bytes"],
            "anchor_record_bytes": hybrid["anchor_record_bytes"] - classic["anchor_record_bytes"],
            "public_key_pem_bytes": hybrid["public_key_pem_bytes"] - classic["public_key_pem_bytes"],
        },
    }
    with open(sys.argv[1], "w") as f:
        json.dump(out, f, indent=2)
    for k in ("classic", "hybrid"):
        r = out[k]
        print(f"{r['scheme']:22} sign {r['sign']['median_ms']:7.3f} ms  verify {r['verify_python']['median_ms']:7.3f} ms  "
              f"sig {r['signature_arg_bytes']:5} B  key {r['public_key_pem_bytes']:5} B  anchor record {r['anchor_record_bytes']:5} B")
    print(f"(Merkle root of 1000 events: {classic['merkle_root_1000_events']['median_ms']:.3f} ms)")
