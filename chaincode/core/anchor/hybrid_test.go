package anchor_test

import (
	"strings"
	"testing"

	"github.com/phantomtrace/chaincode/core/anchor"
	. "github.com/phantomtrace/chaincode/core/coretest"
	"github.com/phantomtrace/chaincode/core/registry"
)

// setupHybrid registers source pq-01 with the Python collector's hybrid
// ECDSA P-256 + ML-DSA-65 key, next to the classic web-01 of Setup.
func setupHybrid(t *testing.T) *Env {
	e := Setup(t)
	if _, err := registry.RegisterLogSource(e.As(MonAdmin, "2026-11-29T10:59:00Z"), "pq-01", "pq-01.corp.local", e.V.HybridKeyPem); err != nil {
		t.Fatal(err)
	}
	return e
}

// flip changes one hex digit of s at index i.
func flip(s string, i int) string {
	c := byte('0')
	if s[i] == '0' {
		c = '1'
	}
	return s[:i] + string(c) + s[i+1:]
}

func TestHybridAnchorsSignedByPythonCollector(t *testing.T) {
	e := setupHybrid(t)
	for i, a := range e.V.HybridAnchors {
		got, err := e.Submit(Collector, a)
		if err != nil {
			t.Fatalf("batch %d: %v", i+1, err)
		}
		if got.AnchorID != anchor.ID("pq-01", uint64(i+1)) || got.CollectorSignature != a["collectorSignature"] {
			t.Fatalf("bad anchor %+v", got)
		}
	}
}

func TestHybridSignatureRejections(t *testing.T) {
	e := setupHybrid(t)
	a1 := e.V.HybridAnchors[0]
	sig := a1["collectorSignature"].(string)
	ecHex, pqHex, _ := strings.Cut(sig, ".")

	// downgrade: the ECDSA half alone is valid, but the source is hybrid
	_, err := e.Submit(Collector, With(a1, "collectorSignature", ecHex))
	MustFail(t, err, "must use the same scheme")

	// a forged post-quantum half fails even with a valid ECDSA half:
	// breaking ECDSA (e.g. with Shor's algorithm) is not enough
	_, err = e.Submit(Collector, With(a1, "collectorSignature", ecHex+"."+flip(pqHex, 100)))
	MustFail(t, err, "invalid (ML-DSA-65)")

	// and a forged ECDSA half fails even with a valid ML-DSA half
	_, err = e.Submit(Collector, With(a1, "collectorSignature", flip(ecHex, 20)+"."+pqHex))
	MustFail(t, err, "invalid (ECDSA)")

	// the ML-DSA signature of another batch does not transfer
	_, pq2, _ := strings.Cut(e.V.HybridAnchors[1]["collectorSignature"].(string), ".")
	_, err = e.Submit(Collector, With(a1, "collectorSignature", ecHex+"."+pq2))
	MustFail(t, err, "invalid (ML-DSA-65)")

	// tampered root: both halves cover it
	_, err = e.Submit(Collector, With(a1, "merkleRoot", strings.Repeat("a", 64)))
	MustFail(t, err, "signature is invalid")

	_, err = e.Submit(Collector, With(a1, "collectorSignature", ecHex+".zz"))
	MustFail(t, err, "not hex")

	// a classic source refuses hybrid signatures
	c1 := e.V.Anchors[0]
	_, err = e.Submit(Collector, With(c1, "collectorSignature", c1["collectorSignature"].(string)+"."+pqHex))
	MustFail(t, err, "must use the same scheme")

	// nothing above was recorded: the genuine batch 1 still anchors
	if _, err := e.Submit(Collector, a1); err != nil {
		t.Fatal(err)
	}
}

func TestHybridKeyRotation(t *testing.T) {
	e := setupHybrid(t)
	// a hybrid source can rotate to a new hybrid key like any other
	if err := registry.ProposeKeyRotation(e.As(MonAdmin, "2026-11-29T11:01:00Z"), "pq-01", e.V.HybridKeyPem); err != nil {
		t.Fatal(err)
	}
	if err := registry.ApproveKeyRotation(e.As(InvAdmin, "2026-11-29T11:02:00Z"), "pq-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Submit(Collector, e.V.HybridAnchors[0]); err != nil {
		t.Fatal(err)
	}
}
