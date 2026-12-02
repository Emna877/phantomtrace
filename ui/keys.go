package main

// Collector signing keys created by the UI. In production each collector
// keeps its private key on its own host; the UI holds them only so one
// person can run the whole flow (register, anchor, verify) from a browser.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/phantomtrace/chaincode/core"
)

type keystore struct {
	dir string // "" keeps the keys in memory (demo mode)
	mu  sync.Mutex
	mem map[string]*ecdsa.PrivateKey
}

func newKeystore(dir string) *keystore {
	return &keystore{dir: dir, mem: map[string]*ecdsa.PrivateKey{}}
}

func (k *keystore) path(sourceID string) string { return filepath.Join(k.dir, sourceID+".key") }

// Private returns the collector key of a source, or an error when the UI
// did not create one (the source was registered with an external key).
func (k *keystore) Private(sourceID string) (*ecdsa.PrivateKey, error) {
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
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", k.path(sourceID))
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an ECDSA key", k.path(sourceID))
	}
	k.mem[sourceID] = key
	return key, nil
}

// PublicPEM returns the public key of the source's collector key,
// creating the key pair first if the UI has none for this source.
func (k *keystore) PublicPEM(sourceID string) (string, error) {
	key, err := k.Private(sourceID)
	if err != nil {
		if !core.IDPattern.MatchString(sourceID) {
			return "", err
		}
		if key, err = k.create(sourceID); err != nil {
			return "", err
		}
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func (k *keystore) create(sourceID string) (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if k.dir != "" {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(k.dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(k.path(sourceID), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
	}
	k.mu.Lock()
	k.mem[sourceID] = key
	k.mu.Unlock()
	return key, nil
}
