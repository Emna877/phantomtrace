// Starts the console's Go server compiled to WebAssembly (ui/wasm.go) and
// routes the page's API calls to it, so the demo needs no server at all.
(() => {
  const go = new Go();
  const ready = WebAssembly.instantiateStreaming(fetch("phantomtrace.wasm"), go.importObject)
    .then((r) => { go.run(r.instance); }); // main registers ptServe, then waits
  window.ptFetch = async (method, path, body) => {
    await ready;
    const r = ptServe(method, path, body);
    return new Response(r.body, { status: r.status, headers: { "Content-Type": "application/json" } });
  };
})();
