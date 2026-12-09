//go:build js && wasm

package main

// The demo console compiled to WebAssembly: the same server, demo ledger and
// chaincode rules, run inside the page. The page's api() calls ptServe
// instead of fetch, so nothing leaves the browser. Built by
// scripts/build_web_demo.sh.

import (
	"io"
	"net/http/httptest"
	"strings"
	"syscall/js"
)

// browserBackend is the demo ledger, described as running in the browser.
type browserBackend struct{ *demoBackend }

func (browserBackend) Describe() string {
	return "in-browser ledger (WebAssembly) running the chaincode rules"
}

func main() {
	s := &server{b: browserBackend{newDemoBackend()}, keys: newKeystore(""), demo: true}
	h := s.routes()
	// ptServe(method, path, body) -> {status, body}: one API request, served in-process
	js.Global().Set("ptServe", js.FuncOf(func(_ js.Value, a []js.Value) any {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(a[0].String(), a[1].String(), strings.NewReader(a[2].String())))
		body, _ := io.ReadAll(rec.Result().Body)
		return map[string]any{"status": rec.Code, "body": string(body)}
	}))
	select {}
}
