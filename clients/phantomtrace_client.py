"""PhantomTrace collector and verifier (off-chain clients).

Merkle tree: RFC 6962 (Certificate Transparency) construction.
  leaf hash  = SHA-256(0x00 || event bytes)
  node hash  = SHA-256(0x01 || left || right)
  split point for n leaves = largest power of two smaller than n
The 0x00 / 0x01 prefixes stop an attacker from passing an inner node off as
a leaf (second-preimage attack). Odd counts need no padding with this split.

Event bytes: one log line, UTF-8, without the trailing newline.

Signature: ECDSA P-256 over SHA-256 of
  "sourceId|batchNumber|firstEvent|lastEvent|merkleRoot|previousRoot|collectedAt"
DER-encoded, hex. The chaincode (anchor.SigningMessage) checks the same string.

Hybrid (post-quantum) collectors also sign that message with ML-DSA-65
(FIPS 204, context "phantomtrace/anchor/v1"); the signature is
"<ecdsa hex>.<ml-dsa hex>" and the public key PEM carries a second
"ML-DSA-65 PUBLIC KEY" block with the raw key. The chaincode requires both
halves to verify (core/collectorkey.go).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

import base64
import textwrap

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

GENESIS_ROOT = "0" * 64
MAX_BATCH_EVENTS = 1000
MLDSA_PEM_TYPE = "ML-DSA-65 PUBLIC KEY"
MLDSA_CONTEXT = b"phantomtrace/anchor/v1"


# ---------------- Merkle tree (RFC 6962) ----------------

def leaf_hash(event: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + event).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def _mth(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def merkle_root(events: list[bytes]) -> str:
    if not events:
        raise ValueError("empty batch")
    return _mth([leaf_hash(e) for e in events]).hex()


def merkle_proof(events: list[bytes], index: int) -> list[str]:
    """Audit path for events[index] (RFC 6962 section 2.1.1)."""
    def path(m: int, leaves: list[bytes]) -> list[bytes]:
        n = len(leaves)
        if n == 1:
            return []
        k = _split(n)
        if m < k:
            return path(m, leaves[:k]) + [_mth(leaves[k:])]
        return path(m - k, leaves[k:]) + [_mth(leaves[:k])]
    return [h.hex() for h in path(index, [leaf_hash(e) for e in events])]


def verify_proof(event: bytes, index: int, size: int, proof: list[str], root: str) -> bool:
    """Check that `event` is leaf `index` of a tree of `size` leaves with `root`."""
    def rec(m: int, n: int, h: bytes, p: list[bytes]) -> bytes | None:
        if n == 1:
            return h if not p else None
        if not p:
            return None
        k = _split(n)
        if m < k:
            left = rec(m, k, h, p[:-1])
            return None if left is None else node_hash(left, p[-1])
        right = rec(m - k, n - k, h, p[:-1])
        return None if right is None else node_hash(p[-1], right)
    out = rec(index, size, leaf_hash(event), [bytes.fromhex(x) for x in proof])
    return out is not None and out.hex() == root


# ---------------- collector ----------------

def signing_message(source_id, batch, first, last, root, prev, collected_at) -> bytes:
    return f"{source_id}|{batch}|{first}|{last}|{root}|{prev}|{collected_at}".encode()


@dataclass
class AnchorRequest:
    sourceId: str
    batchNumber: int
    firstEvent: int
    lastEvent: int
    merkleRoot: str
    previousRoot: str
    collectedAt: str
    collectorSignature: str

    def args(self) -> list[str]:
        """Arguments in the order of the Anchor:AnchorBatch chaincode function."""
        return [self.sourceId, str(self.batchNumber), str(self.firstEvent), str(self.lastEvent),
                self.merkleRoot, self.previousRoot, self.collectedAt, self.collectorSignature]


class Collector:
    """Builds batches from a stream of log lines and produces signed anchors.

    hybrid=True adds an ML-DSA-65 key next to the ECDSA one, so every anchor
    also carries a post-quantum signature.
    """

    def __init__(self, source_id: str, key: ec.EllipticCurvePrivateKey | None = None,
                 hybrid: bool = True, pq_key: mldsa.MLDSA65PrivateKey | None = None):
        self.source_id = source_id
        self.key = key or ec.generate_private_key(ec.SECP256R1())
        self.pq_key = (pq_key or mldsa.MLDSA65PrivateKey.generate()) if hybrid else None
        self.batch_number = 0
        self.last_event = 0
        self.last_root = GENESIS_ROOT

    def public_key_pem(self) -> str:
        pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        if self.pq_key is None:
            return pem
        b64 = "\n".join(textwrap.wrap(base64.b64encode(self.pq_key.public_key().public_bytes_raw()).decode(), 64))
        return pem + f"-----BEGIN {MLDSA_PEM_TYPE}-----\n{b64}\n-----END {MLDSA_PEM_TYPE}-----\n"

    def sign(self, msg: bytes) -> str:
        sig = self.key.sign(msg, ec.ECDSA(hashes.SHA256())).hex()
        if self.pq_key is not None:
            sig += "." + self.pq_key.sign(msg, MLDSA_CONTEXT).hex()
        return sig

    def close_batch(self, events: list[bytes], collected_at: str | None = None) -> AnchorRequest:
        if not 1 <= len(events) <= MAX_BATCH_EVENTS:
            raise ValueError("batch must hold 1 to 1000 events")
        collected_at = collected_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        root = merkle_root(events)
        batch = self.batch_number + 1
        first, last = self.last_event + 1, self.last_event + len(events)
        msg = signing_message(self.source_id, batch, first, last, root, self.last_root, collected_at)
        sig = self.sign(msg)
        req = AnchorRequest(self.source_id, batch, first, last, root, self.last_root, collected_at, sig)
        self.batch_number, self.last_event, self.last_root = batch, last, root
        return req


# ---------------- verifier ----------------

def verify_batch(anchor: dict, stored_events: list[bytes] | None) -> tuple[str, str]:
    """Return (result, recomputed_root) for one anchored batch.

    stored_events is None when the batch is absent from the log store.
    The returned root is what the verifier submits to RecordVerification;
    the chaincode makes the final MATCH/MISMATCH decision itself.
    """
    if stored_events is None or len(stored_events) == 0:
        return "MISSING", ""
    root = merkle_root(stored_events)
    return ("MATCH" if root == anchor["merkleRoot"] else "MISMATCH"), root


if __name__ == "__main__":
    c = Collector("web-01")
    req = c.close_batch([f"event {i}".encode() for i in range(1, 6)])
    print(json.dumps(asdict(req), indent=2))
