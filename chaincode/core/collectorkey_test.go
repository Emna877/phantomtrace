package core_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/phantomtrace/chaincode/core"
)

// hybridKey returns a fresh hybrid key pair: the public PEM and a signer
// producing "<ecdsa hex>.<ml-dsa hex>" signatures.
func hybridKey(t testing.TB) (string, func(msg []byte) string) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPub, pqPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	raw, _ := pqPub.MarshalBinary()
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})) +
		string(pem.EncodeToMemory(&pem.Block{Type: core.MLDSAPEMType, Bytes: raw}))
	sign := func(msg []byte) string {
		d := sha256.Sum256(msg)
		ecSig, err := ecdsa.SignASN1(rand.Reader, ec, d[:])
		if err != nil {
			t.Fatal(err)
		}
		pqSig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(pqPriv, msg, []byte(core.MLDSAContext), true, pqSig); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(ecSig) + "." + hex.EncodeToString(pqSig)
	}
	return pemKey, sign
}

func TestParsePublicKey(t *testing.T) {
	pemKey, _ := hybridKey(t)
	k, err := core.ParsePublicKey(pemKey)
	if err != nil || !k.Hybrid() || k.Scheme() != "ECDSA-P256+ML-DSA-65" {
		t.Fatalf("hybrid key: %v %+v", err, k)
	}
	classic := pemKey[:strings.Index(pemKey, "-----BEGIN "+core.MLDSAPEMType)]
	if k, err := core.ParsePublicKey(classic); err != nil || k.Hybrid() {
		t.Fatalf("classic key: %v", err)
	}

	pqBlock := pemKey[len(classic):]
	for name, bad := range map[string]string{
		"ML-DSA block only":    pqBlock,
		"two ML-DSA blocks":    pemKey + pqBlock,
		"trailing text":        pemKey + "junk",
		"unknown second block": classic + strings.ReplaceAll(pqBlock, core.MLDSAPEMType, "ML-DSA-44 PUBLIC KEY"),
		"short ML-DSA key":     classic + string(pem.EncodeToMemory(&pem.Block{Type: core.MLDSAPEMType, Bytes: make([]byte, 100)})),
	} {
		if _, err := core.ParsePublicKey(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHybridVerify(t *testing.T) {
	pemKey, sign := hybridKey(t)
	k, _ := core.ParsePublicKey(pemKey)
	msg := []byte("web-01|1|1|1000|" + strings.Repeat("a", 64))
	sig := sign(msg)
	if err := k.Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
	if err := k.Verify(append(msg, '!'), sig); err == nil {
		t.Fatal("signature verified for another message")
	}
	// the context string is part of the signature: ML-DSA signatures made
	// for another purpose with the same key do not verify as anchors
	_, pqPriv, _ := mldsa65.GenerateKey(rand.Reader)
	other := make([]byte, mldsa65.SignatureSize)
	mldsa65.SignTo(pqPriv, msg, []byte("other/v1"), true, other)
	ecHex, _, _ := strings.Cut(sig, ".")
	if err := k.Verify(msg, ecHex+"."+hex.EncodeToString(other)); err == nil {
		t.Fatal("foreign ML-DSA signature accepted")
	}
}

// Cost of verifying one anchor signature on an endorsing peer.
func BenchmarkVerifyECDSA(b *testing.B) {
	pemKey, sign := hybridKey(b)
	classic := pemKey[:strings.Index(pemKey, "-----BEGIN "+core.MLDSAPEMType)]
	k, _ := core.ParsePublicKey(classic)
	msg := []byte("web-01|1|1|1000|" + strings.Repeat("a", 64))
	ecHex, _, _ := strings.Cut(sign(msg), ".")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := k.Verify(msg, ecHex); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyHybrid(b *testing.B) {
	pemKey, sign := hybridKey(b)
	k, _ := core.ParsePublicKey(pemKey)
	msg := []byte("web-01|1|1|1000|" + strings.Repeat("a", 64))
	sig := sign(msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := k.Verify(msg, sig); err != nil {
			b.Fatal(err)
		}
	}
}
