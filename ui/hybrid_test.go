package main

import (
	"strings"
	"testing"

	"github.com/phantomtrace/chaincode/core"
)

// A source registered from the console with a hybrid key is anchored with
// ECDSA P-256 + ML-DSA-65 signatures, which the chaincode rules verify.
func TestHybridKeyFromConsole(t *testing.T) {
	c := newClient(t, "")
	reg := c.ok("POST", "/api/register", map[string]any{"identity": "orgadmin@org1", "sourceId": "pq-01", "hostname": "h", "hybrid": true})
	src := reg["source"].(map[string]any)
	if k, err := core.ParsePublicKey(src["collectorPublicKey"].(string)); err != nil || !k.Hybrid() {
		t.Fatalf("registered key is not hybrid: %v", err)
	}
	a := c.ok("POST", "/api/anchor", map[string]string{"identity": "collector@org1", "sourceId": "pq-01", "logs": fiveEvents})
	ecHex, pqHex, hybrid := strings.Cut(a["collectorSignature"].(string), ".")
	if !hybrid || len(ecHex) == 0 || len(pqHex) != 2*3309 {
		t.Fatalf("signature is not ECDSA + ML-DSA-65: %d hex chars after the dot", len(pqHex))
	}
	v := c.ok("POST", "/api/verify", map[string]any{"identity": "investigator@org2", "anchorId": a["anchorId"], "caseId": "c", "logs": fiveEvents})
	if v["record"].(map[string]any)["result"] != "MATCH" {
		t.Fatalf("verify %v", v)
	}
	// without the flag the console creates an ECDSA-only key, as before
	reg = c.ok("POST", "/api/register", map[string]any{"identity": "orgadmin@org1", "sourceId": "ec-01", "hostname": "h"})
	if strings.Contains(reg["source"].(map[string]any)["collectorPublicKey"].(string), core.MLDSAPEMType) {
		t.Fatal("classic registration produced a hybrid key")
	}
}

func TestHybridKeyPersistsOnDisk(t *testing.T) {
	dir := t.TempDir()
	k := newKeystore(dir)
	pub, err := k.PublicPEM("pq-01", true)
	if err != nil {
		t.Fatal(err)
	}
	// a fresh keystore reads the ML-DSA seed back and signs with the same key
	key, err := newKeystore(dir).Private("pq-01")
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := key.publicPEM(); again != pub {
		t.Fatal("reloaded key differs")
	}
	parsed, _ := core.ParsePublicKey(pub)
	msg := []byte("pq-01|1|1|5")
	sig, err := key.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
}
