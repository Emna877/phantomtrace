package main

// Collector signing keys created by the UI. In production each collector
// keeps its private key on its own host; the UI holds them only so one
// person can run the whole flow (register, anchor, verify) from a browser.
//
// A key is ECDSA P-256, optionally with an ML-DSA-65 key next to it (hybrid,
// post-quantum; see chaincode/core/collectorkey.go). On disk: the PKCS #8
// ECDSA key, then an "ML-DSA-65 PRIVATE KEY" block holding the 32-byte seed.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/phantomtrace/chaincode/core"
)

const mldsaPrivatePEMType = "ML-DSA-65 PRIVATE KEY"

// collectorKey is the private key of one source's collector.
type collectorKey struct {
	ec     *ecdsa.PrivateKey
	pq     *mldsa65.PrivateKey // nil for a classic key
	pqSeed []byte
}

// Sign returns the collector signature the chaincode expects for msg:
// ECDSA hex, or "<ecdsa hex>.<ml-dsa hex>" for a hybrid key.
func (k *collectorKey) Sign(msg []byte) (string, error) {
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, k.ec, digest[:])
	if err != nil {
		return "", err
	}
	if k.pq == nil {
		return hex.EncodeToString(sig), nil
	}
	pqSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.pq, msg, []byte(core.MLDSAContext), true, pqSig); err != nil {
		return "", err
	}
	return hex.EncodeToString(sig) + "." + hex.EncodeToString(pqSig), nil
}

func (k *collectorKey) publicPEM() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&k.ec.PublicKey)
	if err != nil {
		return "", err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if k.pq != nil {
		raw, err := k.pq.Public().(*mldsa65.PublicKey).MarshalBinary()
		if err != nil {
			return "", err
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: core.MLDSAPEMType, Bytes: raw})...)
	}
	return string(out), nil
}

type keystore struct {
	dir string // "" keeps the keys in memory (demo mode)
	mu  sync.Mutex
	mem map[string]*collectorKey
}

func newKeystore(dir string) *keystore {
	return &keystore{dir: dir, mem: map[string]*collectorKey{}}
}

func (k *keystore) path(sourceID string) string { return filepath.Join(k.dir, sourceID+".key") }

// Private returns the collector key of a source, or an error when the UI
// did not create one (the source was registered with an external key).
func (k *keystore) Private(sourceID string) (*collectorKey, error) {
	if !core.IDPattern.MatchString(sourceID) {
		return nil, errors.New("invalid sourceId")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if key, ok := k.mem[sourceID]; ok {
		return key, nil
	}
	if k.dir == "" {
		return nil, fmt.Errorf("no collector key for %s in this UI", sourceID)
	}
	b, err := os.ReadFile(k.path(sourceID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no collector key for %s in %s: anchor this source from its collector", sourceID, k.dir)
	}
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", k.path(sourceID))
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an ECDSA key", k.path(sourceID))
	}
	key := &collectorKey{ec: ec}
	if pq, _ := pem.Decode(rest); pq != nil {
		if pq.Type != mldsaPrivatePEMType || len(pq.Bytes) != mldsa65.SeedSize {
			return nil, fmt.Errorf("%s: bad %s block", k.path(sourceID), mldsaPrivatePEMType)
		}
		key.setSeed(pq.Bytes)
	}
	k.mem[sourceID] = key
	return key, nil
}

func (key *collectorKey) setSeed(seed []byte) {
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	_, key.pq = mldsa65.NewKeyFromSeed(&s)
	key.pqSeed = s[:]
}

// PublicPEM returns the public key of the source's collector key, creating
// the key pair first (hybrid or ECDSA only) if the UI has none for this
// source. An existing key is returned as it is.
func (k *keystore) PublicPEM(sourceID string, hybrid bool) (string, error) {
	key, err := k.Private(sourceID)
	if err != nil {
		if !core.IDPattern.MatchString(sourceID) {
			return "", err
		}
		if key, err = k.create(sourceID, hybrid); err != nil {
			return "", err
		}
	}
	return key.publicPEM()
}

func (k *keystore) create(sourceID string, hybrid bool) (*collectorKey, error) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	key := &collectorKey{ec: ec}
	if hybrid {
		seed := make([]byte, mldsa65.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		key.setSeed(seed)
	}
	if k.dir != "" {
		der, err := x509.MarshalPKCS8PrivateKey(ec)
		if err != nil {
			return nil, err
		}
		out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if key.pq != nil {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: mldsaPrivatePEMType, Bytes: key.pqSeed})...)
		}
		if err := os.MkdirAll(k.dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(k.path(sourceID), out, 0o600); err != nil {
			return nil, err
		}
	}
	k.mu.Lock()
	k.mem[sourceID] = key
	k.mu.Unlock()
	return key, nil
}
