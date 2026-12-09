"""Generate test vectors signed by the Python collector for the Go chaincode tests.

Usage: python3 gen_vectors.py ../chaincode/core/testdata/vectors.json

web-01 uses classic ECDSA P-256 keys; pq-01 uses a hybrid ECDSA P-256 +
ML-DSA-65 key, so the Go tests check that both implementations agree.
"""
import json
import sys
from dataclasses import asdict

from phantomtrace_client import Collector

c = Collector("web-01", hybrid=False)
c2 = Collector("web-01", hybrid=False)  # holds the rotated key
anchors = []
for i, t in enumerate(["2026-11-29T10:00:00Z", "2026-11-29T10:05:00Z", "2026-11-29T10:10:00Z"]):
    events = [f"Nov 29 10:0{i}:{s:02d} web-01 sshd[811]: event {s}".encode() for s in range(1000 if i < 2 else 437)]
    anchors.append(asdict(c.close_batch(events, collected_at=t)))

# batch 4 signed with the rotated key, continuing the same chain
c2.batch_number, c2.last_event, c2.last_root = c.batch_number, c.last_event, c.last_root
anchors.append(asdict(c2.close_batch([b"after rotation"], collected_at="2026-11-29T10:15:00Z")))

pq = Collector("pq-01")
pq_anchors = []
for i, t in enumerate(["2026-11-29T11:00:00Z", "2026-11-29T11:05:00Z"]):
    events = [f"Nov 29 11:0{i}:{s:02d} pq-01 sshd[811]: event {s}".encode() for s in range(500)]
    pq_anchors.append(asdict(pq.close_batch(events, collected_at=t)))

out = {"publicKeyPem": c.public_key_pem(), "rotatedKeyPem": c2.public_key_pem(), "anchors": anchors,
       "hybridKeyPem": pq.public_key_pem(), "hybridAnchors": pq_anchors}
with open(sys.argv[1], "w") as f:
    json.dump(out, f, indent=2)
print("wrote", len(anchors), "classic and", len(pq_anchors), "hybrid anchors")
