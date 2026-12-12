/* QorHub /check page wiring: DOM only. All pass/fail decisions live in check-core.js. */
(function () {
  "use strict";
  var Q = globalThis.QorCheck;
  var $ = function (id) { return document.getElementById(id); };
  var verifier = null;
  var IDLE_TEXT = "No check run yet.";
  /* Exact decoded file text, kept in JS because a textarea's value normalizes CRLF/CR to LF. */
  var rawFile = { log: null, pins: null, side: null };
  var pending = {};

  function show(box, detail, rawEl, v) {
    box.textContent = v.label;
    box.className = "verdict " + (v.tone || (v.pass ? "pass" : "fail"));
    // Alternate animation names so successive checks of the same kind replay.
    box.dataset.pulse = box.dataset.pulse === "a" ? "b" : "a";
    detail.textContent = v.explanation || "";
    if (rawEl) rawEl.textContent = v.raw || "";
  }

  function clearVerdict() {
    var v = $("verdict");
    v.textContent = IDLE_TEXT;
    v.className = "verdict idle";
    delete v.dataset.pulse;
    $("explain").textContent = "";
    $("raw").textContent = "";
  }

  function readInto(file, key, target) {
    onEdit(key);
    target.value = "";
    var reader = new FileReader();
    pending[key] = reader;
    reader.onload = function () {
      if (pending[key] !== reader) return;
      pending[key] = null;
      var d = Q.decodeFileBytes(new Uint8Array(reader.result));
      clearVerdict();
      if (d.ok) {
        rawFile[key] = d.text;
        target.value = d.text;
      } else {
        rawFile[key] = null;
        target.value = "";
        show($("verdict"), $("explain"), $("raw"), { pass: false, label: "FAIL CLOSED: " + d.code, explanation: Q.explain(d.code) });
      }
    };
    reader.readAsArrayBuffer(file);
  }

  /* Text to verify: the exact file text if the box is untouched since the load, else what is in the box. */
  function inputText(key, target) {
    return rawFile[key] !== null ? rawFile[key] : target.value;
  }

  function onEdit(key) {
    pending[key] = null;
    rawFile[key] = null;
    clearVerdict();
  }

  function base64Bytes(b64) {
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  try {
    if (typeof globalThis.QOR_WASM_BASE64 !== "string") throw new Error("missing generated/qor-verify-wasm.js; run scripts/build_check_page.sh");
    verifier = Q.loadVerifierChecked(base64Bytes(globalThis.QOR_WASM_BASE64), globalThis.QOR_WASM_SHA256);
    $("engine").textContent = "Kernel: qor-verify-wasm loaded locally. Runtime sha256 of the loaded bytes " + verifier.wasmSha256 +
      " (equals the digest recorded with them; both ship in the same staged script)";
    $("run").disabled = false;
    $("side-run").disabled = false;
    $("self").disabled = typeof globalThis.QOR_CONFORMANCE_V0 !== "string";
  } catch (e) {
    $("engine").textContent = "Kernel: not loaded (" + e.message + (e.digest ? "; runtime sha256 " + e.digest : "") + ")";
    $("engine").className = "engine bad";
  }

  // Keep example output separate so trying a sample never replaces a user's files or pins.
  if (verifier && globalThis.QOR_STAGE01) {
    var previous = null;
    ["pr", "match"].forEach(function (track) {
      var sample = globalThis.QOR_STAGE01[track];
      var match = track === "match";
      ["valid", "tampered"].forEach(function (variant) {
        var button = $(track + "-" + variant);
        button.disabled = false;
        button.setAttribute("aria-pressed", "false");
        button.addEventListener("click", function () {
          $("selection").textContent = (match ? "Track B · Match" : "Track A · Agent review") +
            (variant === "valid" ? " / Original" : " / Edited");
          if (previous) previous.setAttribute("aria-pressed", "false");
          button.setAttribute("aria-pressed", "true");
          previous = button;
          var input = sample[variant];
          var result = match
            ? Q.sidecarVerdict(verifier, input, sample.parent, sample.pub)
            : Q.pinnedVerdict(verifier, input, sample.pins);
          show($("pilot-verdict"), $("pilot-explain"), $("pilot-raw"), result);
          $("pilot-explain").textContent += match
            ? " This checks the sidecar, not the parent receipt or the match winner."
            : " This checks the chain, not operational approval or whether tests ran.";
          $("pilot-key").textContent = "Example key SHA-256: " + sample.fp +
            (match ? "\nExpected receipt SHA-256: " + sample.parent : "");
          $("pilot-input").textContent = input;
        });
      });
    });
  }

  $("log-file").addEventListener("change", function (e) { if (e.target.files[0]) readInto(e.target.files[0], "log", $("log-text")); });
  $("pin-file").addEventListener("change", function (e) { if (e.target.files[0]) readInto(e.target.files[0], "pins", $("pin-text")); });
  $("mode").addEventListener("change", function () {
    var side = $("mode").value === "sidecar";
    $("log-panel").hidden = $("pin-panel").hidden = $("log-scope").hidden = side;
    $("side-panel").hidden = $("trust-panel").hidden = !side;
    pending = {};
    clearVerdict();
  });
  $("side-file").addEventListener("change", function (e) {
    if (e.target.files[0]) readInto(e.target.files[0], "side", $("side-text"));
    e.target.value = "";
  });
  $("side-text").addEventListener("input", function () { onEdit("side"); });
  $("parent").addEventListener("input", clearVerdict);
  $("pubkey").addEventListener("input", clearVerdict);
  $("side-run").addEventListener("click", function () {
    show($("verdict"), $("explain"), $("raw"),
      Q.sidecarVerdict(verifier, inputText("side", $("side-text")), $("parent").value, $("pubkey").value));
  });
  var drop = $("drop");
  ["dragenter", "dragover"].forEach(function (t) { drop.addEventListener(t, function (e) { e.preventDefault(); drop.classList.add("over"); }); });
  ["dragleave", "drop"].forEach(function (t) { drop.addEventListener(t, function (e) { e.preventDefault(); drop.classList.remove("over"); }); });
  drop.addEventListener("drop", function (e) { var f = e.dataTransfer && e.dataTransfer.files[0]; if (f) readInto(f, "log", $("log-text")); });

  $("log-text").addEventListener("input", function () { onEdit("log"); });
  $("pin-text").addEventListener("input", function () { onEdit("pins"); });

  $("run").addEventListener("click", function () {
    show($("verdict"), $("explain"), $("raw"),
      Q.pinnedVerdict(verifier, inputText("log", $("log-text")), inputText("pins", $("pin-text"))));
  });
  $("self").addEventListener("click", function () {
    var v = Q.conformanceVerdict(verifier, globalThis.QOR_CONFORMANCE_V0);
    show($("self-verdict"), $("self-detail"), null, v);
    var detail = v.explanation || "";
    if (Number.isInteger(v.passed) && Number.isInteger(v.failed) && Number.isInteger(v.total)) {
      detail += " passed " + v.passed + " / failed " + v.failed + " / total " + v.total;
      if (typeof v.digest === "string") detail += "; digest " + v.digest;
    }
    $("self-detail").textContent = detail;
  });
})();
