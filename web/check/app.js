/* QorHub /check page wiring: DOM only. All pass/fail decisions live in check-core.js. */
(function () {
  "use strict";
  var Q = globalThis.QorCheck;
  var $ = function (id) { return document.getElementById(id); };
  var verifier = null;
  var IDLE_TEXT = "No check run yet.";
  /* Exact decoded file text, kept in JS because a textarea's value normalizes CRLF/CR to LF. */
  var rawFile = { log: null, pins: null, side: null, receipt: null, receiptPins: null, bundle: null, manifest: null };
  var pending = {};
  var pinSource = "simple";
  var simpleTouched = false;
  var extraRows = [];
  var receiptPinSource = "simple";
  var receiptSimpleTouched = false;
  var extraReceiptPlayers = [];
  var lastReport = "";
  var lastCardMarkdown = "";
  var lastCardSvg = "";
  var lastCardMode = "log";
  var digestSeq = 0;

  function setPressed(el, val) {
    if (el && typeof el.setAttribute === "function") el.setAttribute("aria-pressed", String(Boolean(val)));
  }

  function show(box, detail, rawEl, v) {
    box.textContent = v.label;
    box.className = "verdict " + (v.tone || (v.pass ? "pass" : "fail"));
    // Alternate animation names so successive checks of the same kind replay.
    box.dataset.pulse = box.dataset.pulse === "a" ? "b" : "a";
    detail.textContent = v.explanation || "";
    if (rawEl) rawEl.textContent = v.raw || "";
  }

  function setActionButton(id, active) {
    var btn = $(id);
    if (!btn) return;
    btn.hidden = !active;
    btn.disabled = !active;
  }

  function clearCopyReport() {
    lastReport = "";
    lastCardMarkdown = "";
    lastCardSvg = "";
    setActionButton("copy-report", false);
    setActionButton("copy-card-md", false);
    setActionButton("download-card-svg", false);
    var copyStatus = $("copy-status");
    if (copyStatus) copyStatus.textContent = "";
  }

  function enableResultActions(opts) {
    lastReport = Q.formatPlainReport(opts) || "";
    lastCardMode = opts && (opts.mode === "sidecar" || opts.mode === "receipt" || opts.mode === "bundle") ? opts.mode : "log";
    lastCardMarkdown = "";
    lastCardSvg = "";
    setActionButton("copy-report", Boolean(lastReport));
    try {
      var report = Q.buildScopeReport(opts);
      lastCardMarkdown = Q.formatScopeCardMarkdown(report);
      lastCardSvg = Q.renderScopeCardSvg(report);
      setActionButton("copy-card-md", Boolean(lastCardMarkdown));
      setActionButton("download-card-svg", Boolean(lastCardSvg));
    } catch (e) {
      lastCardMarkdown = "";
      lastCardSvg = "";
      setActionButton("copy-card-md", false);
      setActionButton("download-card-svg", false);
    }
    var copyStatus = $("copy-status");
    if (copyStatus) copyStatus.textContent = "";
  }

  function copyTextWithStatus(text, successMsg) {
    if (!text) return;
    var statusEl = $("copy-status");
    var clip = globalThis.navigator && globalThis.navigator.clipboard;
    if (!clip || typeof clip.writeText !== "function") {
      if (statusEl) statusEl.textContent = "Clipboard unavailable in this browser context.";
      return;
    }
    try {
      Promise.resolve(clip.writeText(text))
        .then(function () {
          if (statusEl) statusEl.textContent = successMsg;
        })
        .catch(function () {
          if (statusEl) statusEl.textContent = "Clipboard copy blocked by browser permissions.";
        });
    } catch (e) {
      if (statusEl) statusEl.textContent = "Clipboard copy blocked by browser permissions.";
    }
  }

  function downloadSvgCard(svgText, mode) {
    if (!svgText) return;
    var statusEl = $("copy-status");
    var BlobCtor = globalThis.Blob;
    var UrlApi = globalThis.URL;
    if (typeof BlobCtor !== "function" || !UrlApi || typeof UrlApi.createObjectURL !== "function" ||
        typeof document.createElement !== "function") {
      if (statusEl) statusEl.textContent = "SVG card download unavailable in this browser context.";
      return;
    }
    var url = null;
    var link = null;
    try {
      var blob = new BlobCtor([svgText], { type: "image/svg+xml;charset=utf-8" });
      url = UrlApi.createObjectURL(blob);
      link = document.createElement("a");
      if (!link || typeof link.click !== "function") {
        if (statusEl) statusEl.textContent = "SVG card download unavailable in this browser context.";
        return;
      }
      link.href = url;
      link.download = mode === "sidecar"
        ? "qorhub-sidecar-card.svg"
        : mode === "receipt"
          ? "qorhub-receipt-card.svg"
          : mode === "bundle"
            ? "qorhub-bundle-card.svg"
            : "qorhub-log-card.svg";
      if (document.body && typeof document.body.appendChild === "function") {
        document.body.appendChild(link);
      }
      link.click();
      if (statusEl) statusEl.textContent = "Downloaded SVG card.";
    } catch (e) {
      if (statusEl) statusEl.textContent = "SVG card download failed in this browser context.";
    } finally {
      if (link && link.parentNode && typeof link.parentNode.removeChild === "function") {
        link.parentNode.removeChild(link);
      }
      if (url && typeof UrlApi.revokeObjectURL === "function") {
        if (typeof globalThis.setTimeout === "function") {
          globalThis.setTimeout(function () { UrlApi.revokeObjectURL(url); }, 0);
        } else {
          UrlApi.revokeObjectURL(url);
        }
      }
    }
  }

  function updateManifestFingerprint(text) {
    var targetEl = $("manifest-fp");
    if (!targetEl) return;
    var seq = String(++digestSeq);
    if (targetEl.dataset) targetEl.dataset.fpSeq = seq;
    if (typeof text !== "string" || !text.trim()) {
      targetEl.textContent = "";
      return;
    }
    var mf = Q.computeManifestFingerprint(verifier, text, Q.sha256Hex);
    if (!mf.ok) {
      targetEl.textContent = "Invalid manifest (" + mf.code + "): " + mf.error;
      return;
    }
    var suffix = mf.label ? " (" + mf.label + ")" : "";
    targetEl.textContent = "Trust-Root SHA-256: " + mf.fingerprint + suffix;
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (subtle && typeof subtle.digest === "function" && typeof TextEncoder === "function") {
      var bytes = new TextEncoder().encode(mf.canonical);
      Promise.resolve(subtle.digest("SHA-256", bytes))
        .then(function (buf) {
          if (targetEl.dataset && targetEl.dataset.fpSeq !== seq) return;
          var arr = new Uint8Array(buf);
          var hex = "";
          for (var i = 0; i < arr.length; i++) hex += ("00" + arr[i].toString(16)).slice(-2);
          targetEl.textContent = "Trust-Root SHA-256: " + hex + suffix;
        })
        .catch(function () {});
    }
  }

  function clearVerdict() {
    var v = $("verdict");
    v.textContent = IDLE_TEXT;
    v.className = "verdict idle";
    delete v.dataset.pulse;
    $("explain").textContent = "";
    $("raw").textContent = "";
    clearCopyReport();
  }

  function computeCryptoDigestInto(pubkeyHex, targetEl, prefix) {
    if (!targetEl) return;
    var seq = String(++digestSeq);
    if (targetEl.dataset) targetEl.dataset.fpSeq = seq;
    var fp = Q.pubkeyFingerprintHex(pubkeyHex);
    if (!fp) {
      targetEl.textContent = pubkeyHex ? "Invalid key: expected 64 lowercase hex characters." : "";
      return;
    }
    targetEl.textContent = prefix + fp;
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    var bytes = Q.hexToBytes(pubkeyHex);
    if (subtle && typeof subtle.digest === "function" && bytes) {
      Promise.resolve(subtle.digest("SHA-256", bytes))
        .then(function (buf) {
          if (targetEl.dataset && targetEl.dataset.fpSeq !== seq) return;
          var arr = new Uint8Array(buf);
          var hex = "";
          for (var i = 0; i < arr.length; i++) hex += ("00" + arr[i].toString(16)).slice(-2);
          targetEl.textContent = prefix + hex;
        })
        .catch(function () {});
    }
  }

  function getRowRecords() {
    var out = [];
    var r0Role = $("simple-role-0");
    var r0Key = $("simple-key-0");
    var r0Fp = $("simple-fp-0");
    if (r0Role && r0Key) {
      out.push({ roleEl: r0Role, keyEl: r0Key, fpEl: r0Fp });
    }
    for (var i = 0; i < extraRows.length; i++) out.push(extraRows[i]);
    return out;
  }

  function readSimpleRows() {
    var recs = getRowRecords();
    var out = [];
    for (var i = 0; i < recs.length; i++) {
      out.push({ role: recs[i].roleEl.value, pubkey: recs[i].keyEl.value });
    }
    return out;
  }

  function updateRowFingerprintsAndSync() {
    var recs = getRowRecords();
    for (var i = 0; i < recs.length; i++) {
      var rawKey = String(recs[i].keyEl.value || "");
      computeCryptoDigestInto(rawKey, recs[i].fpEl, "SHA-256 fingerprint: ");
    }
    var built = Q.buildPinnedKeysJson(readSimpleRows());
    var errEl = $("simple-err");
    if (errEl) errEl.textContent = built.ok ? "" : built.error;
    var pinText = $("pin-text");
    if (built.ok) {
      rawFile.pins = null;
      if (pinText) pinText.value = built.pinsJson;
    } else if (simpleTouched) {
      rawFile.pins = null;
      if (pinText) pinText.value = "";
    }
  }

  function bindRowEvents(rec) {
    var onRowChange = function () {
      pinSource = "simple";
      simpleTouched = true;
      updateRowFingerprintsAndSync();
      clearVerdict();
    };
    rec.roleEl.addEventListener("input", onRowChange);
    rec.keyEl.addEventListener("input", onRowChange);
  }

  function createExtraRow(roleVal, keyVal) {
    var container = $("simple-rows");
    if (!container || typeof document.createElement !== "function") return null;
    var row = document.createElement("div");
    row.className = "pin-row";

    var lblRole = document.createElement("label");
    lblRole.textContent = "Role";
    var roleEl = document.createElement("input");
    roleEl.type = "text";
    roleEl.value = roleVal || "";
    roleEl.spellcheck = false;
    roleEl.autocomplete = "off";
    roleEl.placeholder = "REVIEWER";
    lblRole.appendChild(roleEl);

    var lblKey = document.createElement("label");
    lblKey.textContent = "Ed25519 public key (64 lowercase hex)";
    var keyEl = document.createElement("input");
    keyEl.type = "text";
    keyEl.value = keyVal || "";
    keyEl.spellcheck = false;
    keyEl.autocomplete = "off";
    keyEl.placeholder = "64 lowercase hex characters";
    lblKey.appendChild(keyEl);

    var fpEl = document.createElement("p");
    fpEl.className = "fp-line hint";

    var removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "secondary";
    removeBtn.textContent = "Remove key";

    row.appendChild(lblRole);
    row.appendChild(lblKey);
    row.appendChild(fpEl);
    row.appendChild(removeBtn);
    container.appendChild(row);

    var rec = { roleEl: roleEl, keyEl: keyEl, fpEl: fpEl, rowEl: row };
    extraRows.push(rec);
    bindRowEvents(rec);
    removeBtn.addEventListener("click", function () {
      var idx = extraRows.indexOf(rec);
      if (idx !== -1) extraRows.splice(idx, 1);
      if (row.parentNode) row.parentNode.removeChild(row);
      pinSource = "simple";
      simpleTouched = true;
      updateRowFingerprintsAndSync();
      clearVerdict();
    });
    return rec;
  }

  function syncJsonIntoSimpleForm(text) {
    var parsed = Q.parsePinnedKeysJson(text);
    if (!parsed.ok) return;
    while (extraRows.length > 0) {
      var extra = extraRows.pop();
      if (extra.rowEl && extra.rowEl.parentNode) extra.rowEl.parentNode.removeChild(extra.rowEl);
    }
    var r0 = parsed.rows[0];
    if ($("simple-role-0")) $("simple-role-0").value = r0.role;
    if ($("simple-key-0")) $("simple-key-0").value = r0.pubkey;
    computeCryptoDigestInto(r0.pubkey, $("simple-fp-0"), "SHA-256 fingerprint: ");
    for (var i = 1; i < parsed.rows.length; i++) {
      var created = createExtraRow(parsed.rows[i].role, parsed.rows[i].pubkey);
      if (created) computeCryptoDigestInto(parsed.rows[i].pubkey, created.fpEl, "SHA-256 fingerprint: ");
    }
    if ($("simple-err")) $("simple-err").textContent = "";
  }

  function setPinMode(mode) {
    pinSource = mode === "json" ? "json" : "simple";
    var simpleBox = $("simple-pin-box");
    var jsonBox = $("json-pin-box");
    if (simpleBox) simpleBox.hidden = pinSource !== "simple";
    if (jsonBox) jsonBox.hidden = pinSource !== "json";
    setPressed($("pin-mode-simple"), pinSource === "simple");
    setPressed($("pin-mode-json"), pinSource === "json");
    clearVerdict();
  }

  function getReceiptPlayerRecords() {
    var out = [];
    var h0 = $("receipt-player-handle-0");
    var k0 = $("receipt-player-key-0");
    var fp0 = $("receipt-player-fp-0");
    if (h0 && k0) {
      out.push({ handleEl: h0, keyEl: k0, fpEl: fp0 });
    }
    for (var i = 0; i < extraReceiptPlayers.length; i++) out.push(extraReceiptPlayers[i]);
    return out;
  }

  function readReceiptPlayerRows(includeBlank) {
    var recs = getReceiptPlayerRecords();
    var out = [];
    for (var i = 0; i < recs.length; i++) {
      var h = String(recs[i].handleEl.value || "");
      var k = String(recs[i].keyEl.value || "");
      if (includeBlank || h !== "" || k !== "") {
        out.push({ handle: h, pubkey: k });
      }
    }
    return out;
  }

  function updateReceiptFingerprintsAndSync() {
    var refEl = $("receipt-referee");
    var refHex = refEl ? String(refEl.value || "") : "";
    computeCryptoDigestInto(refHex, $("receipt-referee-fp"), "SHA-256 fingerprint: ");
    var recs = getReceiptPlayerRecords();
    for (var i = 0; i < recs.length; i++) {
      var pk = String(recs[i].keyEl.value || "");
      computeCryptoDigestInto(pk, recs[i].fpEl, "SHA-256 fingerprint: ");
    }
    var built = Q.buildReceiptPinsJson(refHex, readReceiptPlayerRows(false));
    var errEl = $("receipt-simple-err");
    if (errEl) errEl.textContent = built.ok ? "" : built.error;
    var pinsJsonEl = $("receipt-pins-json");
    if (built.ok) {
      rawFile.receiptPins = null;
      if (pinsJsonEl) pinsJsonEl.value = built.pinsJson;
    } else if (receiptSimpleTouched) {
      rawFile.receiptPins = null;
      if (pinsJsonEl) pinsJsonEl.value = "";
    }
  }

  function bindReceiptPlayerEvents(rec) {
    var onPlayerChange = function () {
      receiptPinSource = "simple";
      receiptSimpleTouched = true;
      updateReceiptFingerprintsAndSync();
      clearVerdict();
    };
    rec.handleEl.addEventListener("input", onPlayerChange);
    rec.keyEl.addEventListener("input", onPlayerChange);
  }

  function createExtraReceiptPlayerRow(handleVal, keyVal) {
    var container = $("receipt-players-rows");
    if (!container || typeof document.createElement !== "function") return null;
    var row = document.createElement("div");
    row.className = "pin-row";

    var lblHandle = document.createElement("label");
    lblHandle.textContent = "Player handle (role, e.g. home or away)";
    var handleEl = document.createElement("input");
    handleEl.type = "text";
    handleEl.value = handleVal || "";
    handleEl.spellcheck = false;
    handleEl.autocomplete = "off";
    handleEl.placeholder = "away";
    lblHandle.appendChild(handleEl);

    var lblKey = document.createElement("label");
    lblKey.textContent = "Player Ed25519 public key (64 lowercase hex)";
    var keyEl = document.createElement("input");
    keyEl.type = "text";
    keyEl.value = keyVal || "";
    keyEl.spellcheck = false;
    keyEl.autocomplete = "off";
    keyEl.placeholder = "64 lowercase hex characters";
    lblKey.appendChild(keyEl);

    var fpEl = document.createElement("p");
    fpEl.className = "fp-line hint";

    var removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "secondary";
    removeBtn.textContent = "Remove player";

    row.appendChild(lblHandle);
    row.appendChild(lblKey);
    row.appendChild(fpEl);
    row.appendChild(removeBtn);
    container.appendChild(row);

    var rec = { handleEl: handleEl, keyEl: keyEl, fpEl: fpEl, rowEl: row };
    extraReceiptPlayers.push(rec);
    bindReceiptPlayerEvents(rec);
    removeBtn.addEventListener("click", function () {
      var idx = extraReceiptPlayers.indexOf(rec);
      if (idx !== -1) extraReceiptPlayers.splice(idx, 1);
      if (row.parentNode) row.parentNode.removeChild(row);
      receiptPinSource = "simple";
      receiptSimpleTouched = true;
      updateReceiptFingerprintsAndSync();
      clearVerdict();
    });
    return rec;
  }

  function syncReceiptJsonIntoSimpleForm(text) {
    var parsed = Q.parseReceiptPinsJson(text);
    if (!parsed.ok) return;
    while (extraReceiptPlayers.length > 0) {
      var extra = extraReceiptPlayers.pop();
      if (extra.rowEl && extra.rowEl.parentNode) extra.rowEl.parentNode.removeChild(extra.rowEl);
    }
    if ($("receipt-referee")) $("receipt-referee").value = parsed.referee || "";
    computeCryptoDigestInto(parsed.referee || "", $("receipt-referee-fp"), "SHA-256 fingerprint: ");
    if (parsed.players.length > 0) {
      if ($("receipt-player-handle-0")) $("receipt-player-handle-0").value = parsed.players[0].handle;
      if ($("receipt-player-key-0")) $("receipt-player-key-0").value = parsed.players[0].pubkey;
      computeCryptoDigestInto(parsed.players[0].pubkey, $("receipt-player-fp-0"), "SHA-256 fingerprint: ");
      for (var i = 1; i < parsed.players.length; i++) {
        var created = createExtraReceiptPlayerRow(parsed.players[i].handle, parsed.players[i].pubkey);
        if (created) computeCryptoDigestInto(parsed.players[i].pubkey, created.fpEl, "SHA-256 fingerprint: ");
      }
    } else {
      if ($("receipt-player-handle-0")) $("receipt-player-handle-0").value = "";
      if ($("receipt-player-key-0")) $("receipt-player-key-0").value = "";
      computeCryptoDigestInto("", $("receipt-player-fp-0"), "SHA-256 fingerprint: ");
    }
    if ($("receipt-simple-err")) $("receipt-simple-err").textContent = "";
  }

  function setReceiptPinMode(mode) {
    receiptPinSource = mode === "json" ? "json" : "simple";
    var simpleBox = $("receipt-simple-box");
    var jsonBox = $("receipt-json-box");
    if (simpleBox) simpleBox.hidden = receiptPinSource !== "simple";
    if (jsonBox) jsonBox.hidden = receiptPinSource !== "json";
    setPressed($("receipt-pin-mode-simple"), receiptPinSource === "simple");
    setPressed($("receipt-pin-mode-json"), receiptPinSource === "json");
    clearVerdict();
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
        if (key === "pins") {
          pinSource = "json";
          syncJsonIntoSimpleForm(d.text);
        } else if (key === "receiptPins") {
          receiptPinSource = "json";
          syncReceiptJsonIntoSimpleForm(d.text);
        } else if (key === "manifest") {
          updateManifestFingerprint(d.text);
        }
      } else {
        rawFile[key] = null;
        target.value = "";
        if (key === "manifest") updateManifestFingerprint("");
        var failRes = { pass: false, code: d.code, label: "FAIL CLOSED: " + d.code, explanation: Q.explain(d.code) };
        show($("verdict"), $("explain"), $("raw"), failRes);
        enableResultActions({
          mode: $("mode").value,
          verdict: failRes,
          fingerprints: [],
          keyFingerprint: null,
          expectedParent: $("mode").value === "sidecar" ? String($("parent").value || "") : null,
          wasmSha256: verifier ? verifier.wasmSha256 : null
        });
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
    if ($("receipt-run")) $("receipt-run").disabled = false;
    if ($("bundle-run")) $("bundle-run").disabled = false;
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

  if ($("pin-mode-simple")) $("pin-mode-simple").addEventListener("click", function () { setPinMode("simple"); });
  if ($("pin-mode-json")) $("pin-mode-json").addEventListener("click", function () { setPinMode("json"); });
  if ($("simple-role-0") && $("simple-key-0")) {
    bindRowEvents({ roleEl: $("simple-role-0"), keyEl: $("simple-key-0"), fpEl: $("simple-fp-0") });
  }
  if ($("add-key")) {
    $("add-key").addEventListener("click", function () {
      pinSource = "simple";
      simpleTouched = true;
      createExtraRow("", "");
      updateRowFingerprintsAndSync();
      clearVerdict();
    });
  }

  $("log-file").addEventListener("change", function (e) { if (e.target.files[0]) readInto(e.target.files[0], "log", $("log-text")); });
  $("pin-file").addEventListener("change", function (e) { if (e.target.files[0]) readInto(e.target.files[0], "pins", $("pin-text")); });
  $("mode").addEventListener("change", function () {
    var mode = $("mode").value;
    var isLog = mode !== "sidecar" && mode !== "receipt" && mode !== "bundle";
    var isSide = mode === "sidecar";
    var isReceipt = mode === "receipt";
    var isBundle = mode === "bundle";
    $("log-panel").hidden = $("pin-panel").hidden = $("log-scope").hidden = !isLog;
    $("side-panel").hidden = $("trust-panel").hidden = !isSide;
    if ($("receipt-panel")) $("receipt-panel").hidden = !isReceipt;
    if ($("receipt-trust-panel")) $("receipt-trust-panel").hidden = !isReceipt;
    if ($("receipt-scope")) $("receipt-scope").hidden = !isReceipt;
    if ($("bundle-panel")) $("bundle-panel").hidden = !isBundle;
    if ($("manifest-panel")) $("manifest-panel").hidden = !isBundle;
    if ($("bundle-scope")) $("bundle-scope").hidden = !isBundle;
    pending = {};
    clearVerdict();
  });
  $("side-file").addEventListener("change", function (e) {
    if (e.target.files[0]) readInto(e.target.files[0], "side", $("side-text"));
    e.target.value = "";
  });
  $("side-text").addEventListener("input", function () { onEdit("side"); });
  $("parent").addEventListener("input", clearVerdict);
  $("pubkey").addEventListener("input", function () {
    computeCryptoDigestInto(String($("pubkey").value || ""), $("side-key-fp"), "SHA-256 fingerprint: ");
    clearVerdict();
  });
  $("side-run").addEventListener("click", function () {
    var pubVal = $("pubkey").value;
    var parentVal = $("parent").value;
    var res = Q.sidecarVerdict(verifier, inputText("side", $("side-text")), parentVal, pubVal);
    show($("verdict"), $("explain"), $("raw"), res);
    enableResultActions({
      mode: "sidecar",
      verdict: res,
      keyFingerprint: Q.pubkeyFingerprintHex(String(pubVal || "")),
      expectedParent: String(parentVal || ""),
      wasmSha256: verifier ? verifier.wasmSha256 : null
    });
  });
  var drop = $("drop");
  ["dragenter", "dragover"].forEach(function (t) { drop.addEventListener(t, function (e) { e.preventDefault(); drop.classList.add("over"); }); });
  ["dragleave", "drop"].forEach(function (t) { drop.addEventListener(t, function (e) { e.preventDefault(); drop.classList.remove("over"); }); });
  drop.addEventListener("drop", function (e) { var f = e.dataTransfer && e.dataTransfer.files[0]; if (f) readInto(f, "log", $("log-text")); });

  $("log-text").addEventListener("input", function () { onEdit("log"); });
  $("pin-text").addEventListener("input", function () {
    pinSource = "json";
    onEdit("pins");
    syncJsonIntoSimpleForm($("pin-text").value);
  });

  $("run").addEventListener("click", function () {
    var logTxt = inputText("log", $("log-text"));
    var pinsRaw = inputText("pins", $("pin-text"));
    var simpleRows = readSimpleRows();
    var allEmptySimple = simpleRows.length > 0 && simpleRows.every(function (r) { return !String(r.pubkey || "").trim(); });
    var useSimple = pinSource === "simple" && (simpleTouched || !pinsRaw);
    if (pinSource === "simple" && !simpleTouched && allEmptySimple && pinsRaw) {
      useSimple = false;
    }

    var res;
    var fingerprints = [];
    if (useSimple && simpleRows.length > 0) {
      var built = Q.buildPinnedKeysJson(simpleRows);
      if (!built.ok) {
        if ($("simple-err")) $("simple-err").textContent = built.error;
        res = { pass: false, code: built.code, label: "FAIL CLOSED: " + built.code, explanation: built.error, raw: null };
        show($("verdict"), $("explain"), $("raw"), res);
        enableResultActions({
          mode: "log",
          verdict: res,
          fingerprints: [],
          wasmSha256: verifier ? verifier.wasmSha256 : null
        });
        return;
      }
      if ($("simple-err")) $("simple-err").textContent = "";
      fingerprints = built.fingerprints;
      res = Q.pinnedVerdict(verifier, logTxt, built.pinsJson);
    } else {
      res = Q.pinnedVerdict(verifier, logTxt, pinsRaw);
      var parsedPins = Q.parsePinnedKeysJson(pinsRaw);
      if (parsedPins.ok) fingerprints = parsedPins.rows;
    }
    show($("verdict"), $("explain"), $("raw"), res);
    enableResultActions({
      mode: "log",
      verdict: res,
      fingerprints: fingerprints,
      wasmSha256: verifier ? verifier.wasmSha256 : null
    });
  });

  if ($("receipt-pin-mode-simple")) $("receipt-pin-mode-simple").addEventListener("click", function () { setReceiptPinMode("simple"); });
  if ($("receipt-pin-mode-json")) $("receipt-pin-mode-json").addEventListener("click", function () { setReceiptPinMode("json"); });
  if ($("receipt-referee")) {
    $("receipt-referee").addEventListener("input", function () {
      receiptPinSource = "simple";
      receiptSimpleTouched = true;
      updateReceiptFingerprintsAndSync();
      clearVerdict();
    });
  }
  if ($("receipt-player-handle-0") && $("receipt-player-key-0")) {
    bindReceiptPlayerEvents({
      handleEl: $("receipt-player-handle-0"),
      keyEl: $("receipt-player-key-0"),
      fpEl: $("receipt-player-fp-0")
    });
  }
  if ($("add-receipt-player")) {
    $("add-receipt-player").addEventListener("click", function () {
      receiptPinSource = "simple";
      receiptSimpleTouched = true;
      createExtraReceiptPlayerRow("", "");
      updateReceiptFingerprintsAndSync();
      clearVerdict();
    });
  }
  if ($("receipt-file")) {
    $("receipt-file").addEventListener("change", function (e) {
      if (e.target.files[0]) readInto(e.target.files[0], "receipt", $("receipt-text"));
      e.target.value = "";
    });
  }
  if ($("receipt-pins-file")) {
    $("receipt-pins-file").addEventListener("change", function (e) {
      if (e.target.files[0]) readInto(e.target.files[0], "receiptPins", $("receipt-pins-json"));
      e.target.value = "";
    });
  }
  if ($("receipt-text")) {
    $("receipt-text").addEventListener("input", function () { onEdit("receipt"); });
  }
  if ($("receipt-pins-json")) {
    $("receipt-pins-json").addEventListener("input", function () {
      receiptPinSource = "json";
      onEdit("receiptPins");
      syncReceiptJsonIntoSimpleForm($("receipt-pins-json").value);
    });
  }
  if ($("receipt-run")) {
    $("receipt-run").addEventListener("click", function () {
      var receiptTxt = inputText("receipt", $("receipt-text"));
      var pinsRaw = inputText("receiptPins", $("receipt-pins-json"));
      var refVal = $("receipt-referee") ? String($("receipt-referee").value || "") : "";
      var allPlayerRows = readReceiptPlayerRows(true);
      var activePlayerRows = readReceiptPlayerRows(false);
      var allEmptySimple = !refVal && allPlayerRows.every(function (r) { return !r.handle && !r.pubkey; });
      var useSimple = receiptPinSource === "simple" && (receiptSimpleTouched || !pinsRaw);
      if (receiptPinSource === "simple" && !receiptSimpleTouched && allEmptySimple && pinsRaw) {
        useSimple = false;
      }

      var res;
      var fingerprints = [];
      if (useSimple) {
        var built = Q.buildReceiptPinsJson(refVal, activePlayerRows);
        if (!built.ok) {
          if ($("receipt-simple-err")) $("receipt-simple-err").textContent = built.error;
          res = { pass: false, code: built.code, label: "FAIL CLOSED: " + built.code, explanation: built.error, raw: null };
          show($("verdict"), $("explain"), $("raw"), res);
          enableResultActions({
            mode: "receipt",
            verdict: res,
            fingerprints: [],
            wasmSha256: verifier ? verifier.wasmSha256 : null
          });
          return;
        }
        if ($("receipt-simple-err")) $("receipt-simple-err").textContent = "";
        fingerprints = built.fingerprints;
        res = Q.verifyReceiptV0WithKernel(verifier, receiptTxt, built.pinsJson);
      } else {
        res = Q.verifyReceiptV0WithKernel(verifier, receiptTxt, pinsRaw);
        var parsedPins = Q.parseReceiptPinsJson(pinsRaw);
        if (parsedPins.ok) fingerprints = parsedPins.fingerprints;
      }
      show($("verdict"), $("explain"), $("raw"), res);
      enableResultActions({
        mode: "receipt",
        verdict: res,
        fingerprints: fingerprints,
        wasmSha256: verifier ? verifier.wasmSha256 : null
      });
    });
  }

  if ($("bundle-file")) {
    $("bundle-file").addEventListener("change", function (e) {
      if (e.target.files[0]) readInto(e.target.files[0], "bundle", $("bundle-text"));
      e.target.value = "";
    });
  }
  if ($("manifest-file")) {
    $("manifest-file").addEventListener("change", function (e) {
      if (e.target.files[0]) readInto(e.target.files[0], "manifest", $("manifest-text"));
      e.target.value = "";
    });
  }
  var bundleDrop = $("bundle-drop");
  if (bundleDrop) {
    ["dragenter", "dragover"].forEach(function (t) { bundleDrop.addEventListener(t, function (e) { e.preventDefault(); bundleDrop.classList.add("over"); }); });
    ["dragleave", "drop"].forEach(function (t) { bundleDrop.addEventListener(t, function (e) { e.preventDefault(); bundleDrop.classList.remove("over"); }); });
    bundleDrop.addEventListener("drop", function (e) { var f = e.dataTransfer && e.dataTransfer.files[0]; if (f) readInto(f, "bundle", $("bundle-text")); });
  }
  if ($("bundle-text")) {
    $("bundle-text").addEventListener("input", function () { onEdit("bundle"); });
  }
  if ($("manifest-text")) {
    $("manifest-text").addEventListener("input", function () {
      onEdit("manifest");
      updateManifestFingerprint($("manifest-text").value);
    });
  }
  if ($("bundle-run")) {
    $("bundle-run").addEventListener("click", function () {
      var bundleTxt = inputText("bundle", $("bundle-text"));
      var manifestTxt = inputText("manifest", $("manifest-text"));
      var res = Q.verifyBundleV1WithKernel(verifier, bundleTxt, manifestTxt);
      var mf = Q.computeManifestFingerprint(verifier, manifestTxt, Q.sha256Hex);
      var forbiddenSecret = res.code === "PRIVATE_KEY_FORBIDDEN" || mf.code === "PRIVATE_KEY_FORBIDDEN";
      if (forbiddenSecret && $("manifest-fp") && !mf.ok) {
        $("manifest-fp").textContent = "Invalid manifest (" + mf.code + "): " + mf.error;
      }
      var safeManifestFp = forbiddenSecret ? null : (res.manifestSha256 || (mf.ok ? mf.fingerprint : null));
      show($("verdict"), $("explain"), $("raw"), res);
      enableResultActions({
        mode: "bundle",
        verdict: res,
        manifestFingerprint: safeManifestFp,
        fingerprints: safeManifestFp ? [{ role: "MANIFEST", fingerprint: safeManifestFp }] : [],
        wasmSha256: verifier ? verifier.wasmSha256 : null
      });
    });
  }

  clearCopyReport();

  if ($("copy-report")) {
    $("copy-report").addEventListener("click", function () {
      copyTextWithStatus(lastReport, "Copied plain-text result.");
    });
  }

  if ($("copy-card-md")) {
    $("copy-card-md").addEventListener("click", function () {
      copyTextWithStatus(lastCardMarkdown, "Copied Markdown card.");
    });
  }

  if ($("download-card-svg")) {
    $("download-card-svg").addEventListener("click", function () {
      downloadSvgCard(lastCardSvg, lastCardMode);
    });
  }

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
