package core

// Collector keys and batch signatures.
//
// A collector key is either
//   - classic: one PEM "PUBLIC KEY" block holding an ECDSA P-256 key, or
//   - hybrid: that block followed by an "ML-DSA-65 PUBLIC KEY" block holding
//     the raw FIPS 204 ML-DSA-65 public key (1952 bytes).
//
// A classic signature is the hex of the ASN.1 DER ECDSA signature over
// SHA-256(message). A hybrid signature is "<ecdsa hex>.<ml-dsa hex>", where
// the ML-DSA-65 signature covers the message itself with the context string
// MLDSAContext. Both halves must verify, so forging an anchor of a hybrid
// source needs a break of ECDSA P-256 and of ML-DSA-65: the anchors stay
// unforgeable even against a quantum computer able to run Shor's algorithm.
// The scheme is fixed by the registered key, so a hybrid source never
// accepts a classic signature (no downgrade).

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	MLDSAPEMType = "ML-DSA-65 PUBLIC KEY"
	// MLDSAContext separates PhantomTrace anchor signatures from any other
	// use of the same ML-DSA key (FIPS 204 context string).
	MLDSAContext = "phantomtrace/anchor/v1"
)

// CollectorKey is the parsed public key of a log source's collector.
type CollectorKey struct {
	ECDSA *ecdsa.PublicKey
	MLDSA *mldsa65.PublicKey // nil for a classic key
}

// Hybrid reports whether the key carries a post-quantum ML-DSA-65 half.
func (k *CollectorKey) Hybrid() bool { return k.MLDSA != nil }

// Scheme names the signature scheme for messages and records.
func (k *CollectorKey) Scheme() string {
	if k.Hybrid() {
		return "ECDSA-P256+ML-DSA-65"
	}
	return "ECDSA-P256"
}

func ParsePublicKey(p string) (*CollectorKey, error) {
	block, rest := pem.Decode([]byte(p))
	if block == nil {
		return nil, errors.New("collector key is not PEM")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, errors.New("collector key must start with an ECDSA P-256 PUBLIC KEY block")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok || ek.Curve.Params().Name != "P-256" {
		return nil, errors.New("collector key must be ECDSA P-256")
	}
	key := &CollectorKey{ECDSA: ek}
	if strings.TrimSpace(string(rest)) == "" {
		return key, nil
	}
	pq, rest := pem.Decode(rest)
	if pq == nil || pq.Type != MLDSAPEMType || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("after the ECDSA key, only one %s block is allowed", MLDSAPEMType)
	}
	key.MLDSA = new(mldsa65.PublicKey)
	if err := key.MLDSA.UnmarshalBinary(pq.Bytes); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-65 public key: %w", err)
	}
	return key, nil
}

// Verify checks a collector signature (classic or hybrid, as described
// above) over msg.
func (k *CollectorKey) Verify(msg []byte, sigHex string) error {
	ecHex, pqHex, hybridSig := strings.Cut(sigHex, ".")
	if hybridSig != k.Hybrid() {
		return fmt.Errorf("the source's key is %s: the signature must use the same scheme", k.Scheme())
	}
	ecSig, err := hex.DecodeString(ecHex)
	if err != nil {
		return errors.New("signature is not hex")
	}
	digest := sha256.Sum256(msg)
	if !ecdsa.VerifyASN1(k.ECDSA, digest[:], ecSig) {
		return errors.New("collector signature is invalid (ECDSA)")
	}
	if !k.Hybrid() {
		return nil
	}
	pqSig, err := hex.DecodeString(pqHex)
	if err != nil {
		return errors.New("signature is not hex")
	}
	if !mldsa65.Verify(k.MLDSA, msg, []byte(MLDSAContext), pqSig) {
		return errors.New("collector signature is invalid (ML-DSA-65)")
	}
	return nil
}
