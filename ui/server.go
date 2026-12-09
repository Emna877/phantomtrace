package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"time"

	"github.com/phantomtrace/chaincode/core"
	"github.com/phantomtrace/chaincode/core/anchor"
	"github.com/phantomtrace/chaincode/core/registry"
	"github.com/phantomtrace/chaincode/core/verification"
)

//go:embed static
var static embed.FS

type server struct {
	b    Backend
	keys *keystore
	demo bool
}

// step is one chaincode call, shown in the page's terminal.
type step struct {
	Identity string          `json:"identity"`
	Kind     string          `json:"kind"` // query or invoke
	Function string          `json:"function"`
	Args     []string        `json:"args"`
	Result   json.RawMessage `json:"result,omitempty"`
	Error    string          `json:"error,omitempty"`
}

// reply is what every API endpoint returns.
type reply struct {
	Steps []step `json:"steps"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

func mustSub(f fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(mustSub(static, "static")))
	mux.HandleFunc("GET /api/info", s.handle(s.info))
	mux.HandleFunc("POST /api/register", s.handle(s.register))
	mux.HandleFunc("GET /api/source", s.handle(s.source))
	mux.HandleFunc("POST /api/anchor", s.handle(s.anchorBatch))
	mux.HandleFunc("GET /api/anchors", s.handle(s.anchors))
	mux.HandleFunc("POST /api/verify", s.handle(s.verify))
	mux.HandleFunc("GET /api/verifications", s.handle(s.verifications))
	return mux
}

// handle runs an endpoint and writes its reply as JSON.
func (s *server) handle(fn func(*http.Request, *reply) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rep := &reply{Steps: []step{}}
		data, err := fn(r, rep)
		code := http.StatusOK
		if err != nil {
			rep.Error, code = err.Error(), http.StatusBadRequest
		} else {
			rep.Data = data
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(rep)
	}
}

// call runs one chaincode function, records it as a step and decodes the
// JSON result into out (when out is not nil).
func (s *server) call(rep *reply, write bool, id, fn string, out any, args ...string) error {
	st := step{Identity: id, Kind: "query", Function: fn, Args: args}
	run := s.b.Evaluate
	if write {
		st.Kind, run = "invoke", s.b.Submit
	}
	res, err := run(id, fn, args...)
	if err != nil {
		st.Error = err.Error()
	} else if json.Valid(res) {
		st.Result = res
	}
	rep.Steps = append(rep.Steps, st)
	if err != nil {
		return err
	}
	if out != nil {
		return json.Unmarshal(res, out)
	}
	return nil
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20)).Decode(v); err != nil {
		return fmt.Errorf("bad request body: %w", err)
	}
	return nil
}

func required(r *http.Request, keys ...string) (map[string]string, error) {
	out := map[string]string{}
	for _, k := range keys {
		v := r.URL.Query().Get(k)
		if v == "" {
			return nil, fmt.Errorf("%s is required", k)
		}
		out[k] = v
	}
	return out, nil
}

// ---------- endpoints ----------

func (s *server) info(r *http.Request, rep *reply) (any, error) {
	ids, err := s.b.Identities()
	if err != nil {
		return nil, err
	}
	return map[string]any{"demo": s.demo, "backend": s.b.Describe(), "identities": ids}, nil
}

func (s *server) register(r *http.Request, rep *reply) (any, error) {
	var in struct {
		Identity, SourceID, Hostname, PublicKeyPem string
		Hybrid                                     bool // UI-created key: add ML-DSA-65 (post-quantum)
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	// no key pasted: the UI acts as the collector and keeps its private key
	uiKey := in.PublicKeyPem == ""
	if uiKey {
		var err error
		if in.PublicKeyPem, err = s.keys.PublicPEM(in.SourceID, in.Hybrid); err != nil {
			return nil, err
		}
	}
	var src registry.LogSource
	if err := s.call(rep, true, in.Identity, "SourceRegistry:RegisterLogSource", &src, in.SourceID, in.Hostname, in.PublicKeyPem); err != nil {
		return nil, err
	}
	return map[string]any{"source": src, "uiKey": uiKey}, nil
}

func (s *server) source(r *http.Request, rep *reply) (any, error) {
	q, err := required(r, "identity", "id")
	if err != nil {
		return nil, err
	}
	var src registry.LogSource
	if err := s.call(rep, false, q["identity"], "SourceRegistry:GetLogSource", &src, q["id"]); err != nil {
		return nil, err
	}
	return src, nil
}

func (s *server) anchorBatch(r *http.Request, rep *reply) (any, error) {
	var in struct{ Identity, SourceID, Logs string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	events := SplitEvents(in.Logs)
	if len(events) == 0 || len(events) > core.MaxBatchEvents {
		return nil, fmt.Errorf("a batch holds 1 to %d log lines, got %d", core.MaxBatchEvents, len(events))
	}
	key, err := s.keys.Private(in.SourceID)
	if err != nil {
		return nil, err
	}
	// the chain head tells the collector which batch and event numbers come next
	var src registry.LogSource
	if err := s.call(rep, false, in.Identity, "SourceRegistry:GetLogSource", &src, in.SourceID); err != nil {
		return nil, err
	}
	root, _ := MerkleRoot(events)
	batch, first := src.LastBatchNumber+1, src.LastEvent+1
	last := first + uint64(len(events)) - 1
	collectedAt := time.Now().UTC().Format(time.RFC3339)
	sig, err := key.Sign(anchor.SigningMessage(in.SourceID, batch, first, last, root, src.LastRoot, collectedAt))
	if err != nil {
		return nil, err
	}
	var a anchor.Anchor
	if err := s.call(rep, true, in.Identity, "Anchor:AnchorBatch", &a,
		in.SourceID, strconv.FormatUint(batch, 10), strconv.FormatUint(first, 10), strconv.FormatUint(last, 10),
		root, src.LastRoot, collectedAt, sig); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *server) anchors(r *http.Request, rep *reply) (any, error) {
	q, err := required(r, "identity", "source")
	if err != nil {
		return nil, err
	}
	var src registry.LogSource
	if err := s.call(rep, false, q["identity"], "SourceRegistry:GetLogSource", &src, q["source"]); err != nil {
		return nil, err
	}
	list := []anchor.Anchor{}
	if src.LastBatchNumber > 0 {
		// the most recent batches, at most one query's worth
		to := src.LastBatchNumber
		from := uint64(1)
		if to > core.MaxRangeBatches {
			from = to - core.MaxRangeBatches + 1
		}
		if err := s.call(rep, false, q["identity"], "Anchor:GetAnchorsBySource", &list,
			q["source"], strconv.FormatUint(from, 10), strconv.FormatUint(to, 10)); err != nil {
			return nil, err
		}
	}
	return map[string]any{"source": src, "anchors": list}, nil
}

func (s *server) verify(r *http.Request, rep *reply) (any, error) {
	var in struct {
		Identity, AnchorID, CaseID, Logs string
		Missing                          bool
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	var a anchor.Anchor
	if err := s.call(rep, false, in.Identity, "Anchor:GetAnchor", &a, in.AnchorID); err != nil {
		return nil, err
	}
	root, lines := "", 0
	if !in.Missing {
		events := SplitEvents(in.Logs)
		if len(events) == 0 {
			return nil, errors.New("paste the stored log lines of this batch, or tick \"missing\"")
		}
		root, _ = MerkleRoot(events)
		lines = len(events)
	}
	// time for readability, random suffix so two checks in the same instant differ
	suffix := make([]byte, 3)
	rand.Read(suffix)
	vid := "v-" + time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(suffix)
	var v verification.VerificationRecord
	if err := s.call(rep, true, in.Identity, "Verification:RecordVerification", &v,
		vid, in.CaseID, in.AnchorID, root, strconv.FormatBool(in.Missing)); err != nil {
		return nil, err
	}
	return map[string]any{"record": v, "anchor": a, "lines": lines}, nil
}

func (s *server) verifications(r *http.Request, rep *reply) (any, error) {
	q, err := required(r, "identity", "anchor")
	if err != nil {
		return nil, err
	}
	list := []verification.VerificationRecord{}
	if err := s.call(rep, false, q["identity"], "Verification:GetVerifications", &list, q["anchor"]); err != nil {
		return nil, err
	}
	return list, nil
}
