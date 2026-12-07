package main

// End-to-end tests of the HTTP API in demo mode: every call goes through
// the real chaincode rules in chaincode/core.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type apiClient struct {
	t   *testing.T
	srv *httptest.Server
}

func newClient(t *testing.T, keysDir string) *apiClient {
	s := &server{b: newDemoBackend(), keys: newKeystore(keysDir), demo: true}
	srv := httptest.NewServer(s.routes())
	t.Cleanup(srv.Close)
	return &apiClient{t, srv}
}

// do sends a request and returns the decoded reply and HTTP status.
func (c *apiClient) do(method, path string, body any) (map[string]any, int) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.srv.URL+path, rd)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	return out, res.StatusCode
}

func (c *apiClient) ok(method, path string, body any) map[string]any {
	c.t.Helper()
	out, code := c.do(method, path, body)
	if code != 200 {
		c.t.Fatalf("%s %s: %d %v", method, path, code, out["error"])
	}
	d, _ := out["data"].(map[string]any)
	return d
}

func (c *apiClient) fails(contains, method, path string, body any) {
	c.t.Helper()
	out, code := c.do(method, path, body)
	msg, _ := out["error"].(string)
	if code == 200 || !strings.Contains(msg, contains) {
		c.t.Fatalf("%s %s: want error containing %q, got %d %q", method, path, contains, code, msg)
	}
}

func q(kv ...string) string {
	v := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return "?" + v.Encode()
}

const fiveEvents = "event 1\nevent 2\nevent 3\nevent 4\nevent 5\n"

func TestPageAndInfo(t *testing.T) {
	c := newClient(t, "")
	res, err := http.Get(c.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !bytes.Contains(body, []byte(`src="wordmark.png"`)) {
		t.Fatalf("index page: %d", res.StatusCode)
	}
	for _, img := range []string{"mark.png", "wordmark.png", "favicon.png"} {
		res, err := http.Get(c.srv.URL + "/" + img)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/png" {
			t.Fatalf("%s: %d %s", img, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}
	info := c.ok("GET", "/api/info", nil)
	if info["demo"] != true || len(info["identities"].([]any)) != 7 {
		t.Fatalf("info %v", info)
	}
}

func TestFullFlowThroughTheAPI(t *testing.T) {
	c := newClient(t, "")

	// register: only the monitored organization's admin may
	c.fails("access denied", "POST", "/api/register", map[string]string{"identity": "collector@org1", "sourceId": "web-01", "hostname": "h"})
	c.fails("access denied", "POST", "/api/register", map[string]string{"identity": "User1@org1", "sourceId": "web-01", "hostname": "h"})
	reg := c.ok("POST", "/api/register", map[string]string{"identity": "orgadmin@org1", "sourceId": "web-01", "hostname": "web-01.corp.local"})
	if reg["uiKey"] != true || reg["source"].(map[string]any)["status"] != "ACTIVE" {
		t.Fatalf("register %v", reg)
	}

	// anchor: only the collector; the root equals the Python collector's
	c.fails("access denied", "POST", "/api/anchor", map[string]string{"identity": "auditor@org3", "sourceId": "web-01", "logs": fiveEvents})
	c.fails("1 to 1000", "POST", "/api/anchor", map[string]string{"identity": "collector@org1", "sourceId": "web-01", "logs": ""})
	a1 := c.ok("POST", "/api/anchor", map[string]string{"identity": "collector@org1", "sourceId": "web-01", "logs": fiveEvents})
	if a1["anchorId"] != "web-01:0000000001" || a1["merkleRoot"] != pythonRoots[5] || a1["lastEvent"] != 5.0 {
		t.Fatalf("anchor 1 %v", a1)
	}
	a2 := c.ok("POST", "/api/anchor", map[string]string{"identity": "collector@org1", "sourceId": "web-01", "logs": "event 6\nevent 7"})
	if a2["batchNumber"] != 2.0 || a2["firstEvent"] != 6.0 || a2["previousRoot"] != pythonRoots[5] {
		t.Fatalf("anchor 2 must continue the chain: %v", a2)
	}

	// view source and anchors
	src := c.ok("GET", "/api/source"+q("identity", "investigator@org2", "id", "web-01"), nil)
	if src["lastBatchNumber"] != 2.0 || src["lastEvent"] != 7.0 {
		t.Fatalf("source head %v", src)
	}
	list := c.ok("GET", "/api/anchors"+q("identity", "auditor@org3", "source", "web-01"), nil)
	if n := len(list["anchors"].([]any)); n != 2 {
		t.Fatalf("want 2 anchors, got %d", n)
	}

	// verify: the chaincode decides the result
	verify := func(identity, logs string, missing bool) map[string]any {
		return c.ok("POST", "/api/verify", map[string]any{"identity": identity, "anchorId": "web-01:0000000001", "caseId": "case-001", "logs": logs, "missing": missing})
	}
	result := func(d map[string]any) any { return d["record"].(map[string]any)["result"] }
	if r := verify("investigator@org2", fiveEvents, false); result(r) != "MATCH" || r["lines"] != 5.0 {
		t.Fatalf("intact logs: %v", r)
	}
	if r := verify("investigator@org3", strings.Replace(fiveEvents, "event 3", "event 3 ", 1), false); result(r) != "MISMATCH" {
		t.Fatalf("tampered logs: %v", r)
	}
	if r := verify("investigator@org2", "event 1\nevent 2\nevent 4\nevent 5", false); result(r) != "MISMATCH" {
		t.Fatalf("deleted line: %v", r)
	}
	if r := verify("investigator@org2", "", true); result(r) != "MISSING" {
		t.Fatalf("missing batch: %v", r)
	}
	c.fails("access denied", "POST", "/api/verify", map[string]any{"identity": "auditor@org3", "anchorId": "web-01:0000000001", "caseId": "c", "logs": fiveEvents})
	c.fails("access denied", "POST", "/api/verify", map[string]any{"identity": "collector@org1", "anchorId": "web-01:0000000001", "caseId": "c", "logs": fiveEvents})
	c.fails("not found", "POST", "/api/verify", map[string]any{"identity": "investigator@org2", "anchorId": "web-01:0000000009", "caseId": "c", "logs": fiveEvents})

	out, _ := c.do("GET", "/api/verifications"+q("identity", "auditor@org3", "anchor", "web-01:0000000001"), nil)
	if n := len(out["data"].([]any)); n != 4 {
		t.Fatalf("want 4 verification records, got %d", n)
	}
	// every chaincode call is reported for the terminal pane
	if steps := out["steps"].([]any); len(steps) != 1 || steps[0].(map[string]any)["function"] != "Verification:GetVerifications" {
		t.Fatalf("steps %v", steps)
	}
}

func TestPastedKeyCannotBeAnchoredFromTheUI(t *testing.T) {
	c := newClient(t, "")
	pem := strings.TrimSpace(`-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb/VQ2xSN1W59D8vdWkmxT3v+q6WW
obbBjhUi9YzDV4H7MlYr4i0cCF1TXz5tFxHvxrmLbCyyGN2ANkTX+DNQFQ==
-----END PUBLIC KEY-----`)
	reg := c.ok("POST", "/api/register", map[string]string{"identity": "orgadmin@org1", "sourceId": "db-01", "hostname": "h", "publicKeyPem": pem})
	if reg["uiKey"] != false {
		t.Fatalf("register %v", reg)
	}
	c.fails("no collector key", "POST", "/api/anchor", map[string]string{"identity": "collector@org1", "sourceId": "db-01", "logs": fiveEvents})
	// Post-audit: a role-less identity must be denied read access.
	c.fails("access denied", "GET", "/api/source"+q("identity", "User1@org1", "id", "db-01"), nil)

	// An authorized administrator must still be able to read the source.
	if src := c.ok("GET", "/api/source"+q("identity", "orgadmin@org1", "id", "db-01"), nil); src["ownerOrg"] != "Org1MSP" {
		t.Fatalf("source %v", src)
	}
	c.fails("required", "GET", "/api/source"+q("identity", "auditor@org3"), nil)
}

func TestKeysPersistOnDisk(t *testing.T) {
	dir := t.TempDir()
	c := newClient(t, dir)
	c.ok("POST", "/api/register", map[string]string{"identity": "orgadmin@org1", "sourceId": "web-01", "hostname": "h"})
	if _, err := os.Stat(filepath.Join(dir, "web-01.key")); err != nil {
		t.Fatal(err)
	}
	// a fresh keystore on the same directory signs for the same source
	k := newKeystore(dir)
	if _, err := k.Private("web-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Private("../etc/passwd"); err == nil {
		t.Fatal("path-like source ids must be refused")
	}
}
