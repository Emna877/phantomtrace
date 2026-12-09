//go:build go1.27

package core_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/phantomtrace/chaincode/core"
)

// The chaincode verifies with CIRCL because the peers build it with Go 1.26;
// Go 1.27's standard library crypto/mldsa must produce and accept the same
// FIPS 204 signatures, so collectors may use either.
func TestMLDSAMatchesStandardLibrary(t *testing.T) {
	msg := []byte("pq-01|1|1|500")
	opts := &mldsa.Options{Context: core.MLDSAContext}

	std, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	stdSig, err := std.Sign(rand.Reader, msg, opts)
	if err != nil {
		t.Fatal(err)
	}
	var pub mldsa65.PublicKey
	if err := pub.UnmarshalBinary(std.PublicKey().Bytes()); err != nil {
		t.Fatal(err)
	}
	if !mldsa65.Verify(&pub, msg, []byte(core.MLDSAContext), stdSig) {
		t.Fatal("CIRCL rejects a standard library signature")
	}

	cPub, cPriv, _ := mldsa65.GenerateKey(rand.Reader)
	cSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(cPriv, msg, []byte(core.MLDSAContext), true, cSig); err != nil {
		t.Fatal(err)
	}
	raw, _ := cPub.MarshalBinary()
	stdPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(stdPub, msg, cSig, opts); err != nil {
		t.Fatalf("standard library rejects a CIRCL signature: %v (%s…)", err, hex.EncodeToString(cSig[:8]))
	}
}
