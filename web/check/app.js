/* QorHub /check page wiring: DOM only. All pass/fail decisions live in check-core.js. */
(function () {
  "use strict";
  var Q = globalThis.QorCheck;
  var $ = function (id) { return document.getElementById(id); };
  var verifier = null;
  var IDLE_TEXT = "No check run yet.";
  /* Exact decoded file text, kept in JS because a textarea's value normalizes CRLF/CR to LF. */
  var rawFile = { log: null, pins: null, side: null, receipt: null, receiptPins: null, bundle: null, manifest: null, session: null, bundleV2: null };
  var pending = {};
  var pinSource = "simple";
  var simpleTouched = false;
  var extraRows = [];
  var receiptPinSource = "simple";
  var receiptSimpleTouched = false;
  var extraReceiptPlayers = [];
  var manifestSource = "json";
  var manifestSimpleTouched = false;
  var manifestExtraPlayers = [];
  var manifestExtraRoles = [];
  var manifestTailPlayers = [];
  var manifestTailRoles = [];
  var activeSample = null;
  var lastReport = "";
  var lastCardMarkdown = "";
  var lastCardSvg = "";
  var lastCardMode = "log";
  var evidenceChecks = { log: null, sidecar: null, receipt: null, bundle: null };
  var evidenceDiffCounts = null;
  var evidenceDiffError = null;
  var lastEvidenceMarkdown = "";
  var digestSeq = 0;

  /* Query/fragment key-pin transport policy, enforced before the kernel loads:
   * query-string key pins are refused outright; the #k= URL fragment is
   * the client-only pin (fragments are never sent to any server — and this
   * page makes no requests at all). */
  var locationRef = typeof location !== "undefined" ? location : null;
  var pinPolicy = Q.checkKeyPinPolicy(
    locationRef ? locationRef.search : "",
    locationRef ? locationRef.hash : ""
  );
  var keyPin = pinPolicy.keyid;
  if (!pinPolicy.ok) {
    var refusalEl = $("pin-refusal");
    if (refusalEl) {
      var mainEl = typeof document.querySelector === "function" ? document.querySelector("main") : null;
      if (mainEl && typeof mainEl.querySelectorAll === "function") {
        var secs = mainEl.querySelectorAll("section");
        for (var si = 0; si < secs.length; si++) {
          if (secs[si].id !== "pin-refusal") secs[si].hidden = true;
        }
      }
      var footEl = typeof document.querySelector === "function" ? document.querySelector("footer") : null;
      if (footEl) footEl.hidden = true;
      refusalEl.hidden = false;
      $("pin-refusal-verdict").textContent = "FAIL CLOSED: " + pinPolicy.code;
      $("pin-refusal-explain").textContent = Q.explain(pinPolicy.code);
    }
    return;
  }

  function setPressed(el, val) {
    if (el && typeof el.setAttribute === "function") el.setAttribute("aria-pressed", String(Boolean(val)));
  }

  function setAttrSafe(el, name, val) {
    if (el && typeof el.setAttribute === "function") el.setAttribute(name, val);
  }

  function setSvgHidden(el, shouldHide) {
    if (!el) return;
    if (shouldHide) {
      if (typeof el.setAttribute === "function") el.setAttribute("hidden", "");
      if (!("ownerSVGElement" in el) && typeof el.removeAttribute !== "function") el.hidden = true;
    } else {
      if (typeof el.removeAttribute === "function") el.removeAttribute("hidden");
      if (!("ownerSVGElement" in el) && typeof el.removeAttribute !== "function") el.hidden = false;
    }
  }

  function applyAlignmentStage(prefix, badgeId, mode, verdict) {
    if (typeof Q.computeAlignmentModel !== "function") return;
    var model = Q.computeAlignmentModel(mode, verdict);
    var stage = $(prefix === "pilot" ? "pilot-align-stage" : "align-stage");
    if (stage && stage.dataset) {
      stage.dataset.state = model.state;
      stage.dataset.seam = model.seam;
      if (model.state === "idle") {
        delete stage.dataset.pulse;
      } else {
        stage.dataset.pulse = stage.dataset.pulse === "a" ? "b" : "a";
      }
    }
    if (badgeId && $(badgeId)) {
      var badgeEl = $(badgeId);
      badgeEl.textContent = model.badge;
      if (badgeEl.dataset) badgeEl.dataset.state = model.state;
    }
    var count = model.layers.length;
    setAttrSafe(stage, "viewBox", count === 3 ? "0 0 606 118" : "0 0 820 118");
    setAttrSafe($(prefix + "-stage-bg"), "width", count === 3 ? "604" : "818");
    setAttrSafe($(prefix + "-stage-dial"), "cx", count === 3 ? "303" : "410");
    for (var i = 0; i < 4; i++) {
      var nodeEl = $(prefix + "-node-" + i);
      var railEl = i > 0 ? $(prefix + "-rail-" + (i - 1)) : null;
      var hasLayer = i < count;
      setSvgHidden(nodeEl, !hasLayer);
      setSvgHidden(railEl, !hasLayer);
      if (!hasLayer) continue;
      var layer = model.layers[i];
      if (nodeEl) setAttrSafe(nodeEl, "data-status", layer.status);
      var tEl = $(prefix + "-node-" + i + "-title");
      var sEl = $(prefix + "-node-" + i + "-sub");
      var pEl = $(prefix + "-node-" + i + "-pill");
      if (tEl) tEl.textContent = layer.title;
      if (sEl) sEl.textContent = layer.sub;
      if (pEl) {
        pEl.textContent = layer.status === "pass"
          ? "LOCKED"
          : layer.status === "uncertain"
            ? "UNCERTAIN"
            : layer.status === "fail"
              ? "FAULT"
              : layer.status === "inactive"
                ? "OMITTED"
                : "READY";
      }
      if (railEl) {
        var prevLayer = model.layers[i - 1];
        var railStatus = layer.status === "fail" || prevLayer.status === "fail"
          ? "fail"
          : layer.status === "uncertain" || prevLayer.status === "uncertain"
            ? "uncertain"
            : layer.status === "inactive"
              ? "inactive"
              : layer.status === "pass" && prevLayer.status === "pass"
                ? "pass"
                : "idle";
        setAttrSafe(railEl, "data-status", railStatus);
      }
    }
  }

  function show(box, detail, rawEl, v) {
    box.textContent = v.label;
    box.className = "verdict " + (v.tone || (v.pass ? "pass" : "fail"));
    // Alternate animation names so successive checks of the same kind replay.
    box.dataset.pulse = box.dataset.pulse === "a" ? "b" : "a";
    detail.textContent = v.explanation || "";
    if (rawEl) rawEl.textContent = v.raw || "";
    var limits = $("honest-limits");
    if (limits) {
      limits.textContent = v.honestLimits ? "Honest limits: " + v.honestLimits : "";
      limits.hidden = !v.honestLimits;
    }
  }

  function setActionButton(id, active) {
    var btn = $(id);
    if (!btn) return;
    btn.hidden = !active;
    btn.disabled = !active;
  }

  function renderEvidenceCard() {
    var linesEl = $("evidence-lines");
    var mdEl = $("evidence-md");
    var copyBtn = $("copy-evidence");
    lastEvidenceMarkdown = "";
    var card = null;
    try {
      card = Q.buildEvidenceCard({
        wasmSha256: verifier ? verifier.wasmSha256 : "",
        checks: evidenceChecks,
        diffCounts: evidenceDiffCounts,
        diffError: evidenceDiffError
      });
    } catch (e) {
      card = null;
    }
    if (!card) {
      if (linesEl) linesEl.textContent = "Evidence card unavailable until the checker is ready.";
      if (mdEl) mdEl.value = "";
      if (copyBtn) { copyBtn.hidden = true; copyBtn.disabled = true; }
      return;
    }
    var md = "";
    try { md = Q.formatEvidenceCardMarkdown(card); } catch (e) { md = ""; }
    lastEvidenceMarkdown = md;
    if (linesEl) linesEl.textContent = md;
    if (mdEl) mdEl.value = md;
    var hasEvidence = Boolean(evidenceChecks.log || evidenceChecks.sidecar || evidenceChecks.receipt ||
      evidenceChecks.bundle || evidenceDiffCounts || evidenceDiffError);
    if (copyBtn) { copyBtn.hidden = !hasEvidence; copyBtn.disabled = !hasEvidence; }
  }

  function recordEvidenceCheck(mode, report) {
    if (mode === "log" || mode === "sidecar" || mode === "receipt" || mode === "bundle") {
      evidenceChecks[mode] = report || null;
    }
    renderEvidenceCard();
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
    evidenceChecks = { log: null, sidecar: null, receipt: null, bundle: null };
    renderEvidenceCard();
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
      recordEvidenceCheck(lastCardMode, report);
    } catch (e) {
      lastCardMarkdown = "";
      lastCardSvg = "";
      setActionButton("copy-card-md", false);
      setActionButton("download-card-svg", false);
      recordEvidenceCheck(lastCardMode, null);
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
    var limits = $("honest-limits");
    if (limits) { limits.textContent = ""; limits.hidden = true; }
    clearCopyReport();
    var m = $("mode") ? $("mode").value : "log";
    applyAlignmentStage("align", "align-badge", m, null);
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
    setAttrSafe(fpEl, "role", "status");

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
    setAttrSafe(fpEl, "role", "status");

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

  function clearManifestExtraRows() {
    while (manifestExtraPlayers.length > 0) {
      var ep = manifestExtraPlayers.pop();
      if (ep.rowEl && ep.rowEl.parentNode) ep.rowEl.parentNode.removeChild(ep.rowEl);
    }
    while (manifestExtraRoles.length > 0) {
      var er = manifestExtraRoles.pop();
      if (er.rowEl && er.rowEl.parentNode) er.rowEl.parentNode.removeChild(er.rowEl);
    }
  }

  function createExtraManifestPairRow(kind, firstVal, secondVal) {
    var container = $("manifest-extra-rows");
    if (!container || typeof document.createElement !== "function") return null;
    var row = document.createElement("div");
    row.className = "pin-row split-row";

    var lbl1 = document.createElement("label");
    lbl1.textContent = kind === "player" ? "Extra player handle" : "Extra agent role";
    var in1 = document.createElement("input");
    in1.type = "text";
    in1.value = firstVal || "";
    in1.spellcheck = false;
    in1.autocomplete = "off";
    lbl1.appendChild(in1);

    var lbl2 = document.createElement("label");
    lbl2.textContent = kind === "player" ? "Extra player pubkey (64 hex)" : "Extra role key_id";
    var in2 = document.createElement("input");
    in2.type = "text";
    in2.value = secondVal || "";
    in2.spellcheck = false;
    in2.autocomplete = "off";
    lbl2.appendChild(in2);

    row.appendChild(lbl1);
    row.appendChild(lbl2);
    container.appendChild(row);

    var onExtraEdit = function () {
      manifestSource = "simple";
      manifestSimpleTouched = true;
      updateManifestBuilderAndSync();
      clearVerdict();
    };
    in1.addEventListener("input", onExtraEdit);
    in2.addEventListener("input", onExtraEdit);

    var rec = { firstEl: in1, secondEl: in2, rowEl: row };
    if (kind === "player") manifestExtraPlayers.push(rec);
    else manifestExtraRoles.push(rec);
    return rec;
  }

  function readManifestSimpleFields() {
    var label = $("manifest-label") ? String($("manifest-label").value || "") : "";
    var referee = $("manifest-referee") ? String($("manifest-referee").value || "") : "";
    var pHandle = $("manifest-player-handle") ? String($("manifest-player-handle").value || "") : "";
    var pKey = $("manifest-player-key") ? String($("manifest-player-key").value || "") : "";
    var sidecar = $("manifest-sidecar") ? String($("manifest-sidecar").value || "") : "";
    var stamp = $("manifest-stamp") ? String($("manifest-stamp").value || "") : "";
    var roleName = $("manifest-role-name") ? String($("manifest-role-name").value || "") : "";
    var roleKey = $("manifest-role-key") ? String($("manifest-role-key").value || "") : "";

    var players = [];
    if (pHandle || pKey) players.push({ handle: pHandle, pubkey: pKey });
    if (manifestExtraPlayers.length > 0) {
      for (var i = 0; i < manifestExtraPlayers.length; i++) {
        var ph = String(manifestExtraPlayers[i].firstEl.value || "");
        var pk = String(manifestExtraPlayers[i].secondEl.value || "");
        if (ph || pk) players.push({ handle: ph, pubkey: pk });
      }
    } else {
      for (var ti = 0; ti < manifestTailPlayers.length; ti++) {
        players.push(manifestTailPlayers[ti]);
      }
    }

    var roles = [];
    if (roleName || roleKey) roles.push({ role: roleName, key_id: roleKey });
    if (manifestExtraRoles.length > 0) {
      for (var j = 0; j < manifestExtraRoles.length; j++) {
        var rn = String(manifestExtraRoles[j].firstEl.value || "");
        var rk = String(manifestExtraRoles[j].secondEl.value || "");
        if (rn || rk) roles.push({ role: rn, key_id: rk });
      }
    } else {
      for (var tj = 0; tj < manifestTailRoles.length; tj++) {
        roles.push(manifestTailRoles[tj]);
      }
    }

    return {
      label: label,
      referee: referee,
      players: players,
      sidecarPubkey: sidecar,
      stampPubkey: stamp,
      roles: roles
    };
  }

  function updateManifestBuilderAndSync() {
    if (typeof Q.buildKeyManifestJson !== "function") return;
    var built = Q.buildKeyManifestJson(readManifestSimpleFields());
    var errEl = $("manifest-simple-err");
    if (errEl) errEl.textContent = built.ok ? "" : built.error;
    var mfText = $("manifest-text");
    if (built.ok) {
      rawFile.manifest = null;
      if (mfText) mfText.value = built.manifestJson;
      updateManifestFingerprint(built.manifestJson);
    } else if (manifestSimpleTouched) {
      rawFile.manifest = null;
      if (mfText) mfText.value = "";
      updateManifestFingerprint("");
    }
  }

  function syncManifestJsonIntoSimpleForm(text) {
    if (typeof Q.parseKeyManifestJson !== "function") return;
    var parsed = Q.parseKeyManifestJson(text);
    if (!parsed.ok) return;
    clearManifestExtraRows();
    manifestTailPlayers = parsed.players.slice(1);
    manifestTailRoles = parsed.roles.slice(1).map(function (r) { return { role: r.role, key_id: r.key_id }; });
    if ($("manifest-label")) $("manifest-label").value = parsed.label;
    if ($("manifest-referee")) $("manifest-referee").value = parsed.referee;
    if ($("manifest-player-handle")) $("manifest-player-handle").value = parsed.players[0] ? parsed.players[0].handle : "";
    if ($("manifest-player-key")) $("manifest-player-key").value = parsed.players[0] ? parsed.players[0].pubkey : "";
    if ($("manifest-sidecar")) $("manifest-sidecar").value = parsed.sidecarPubkey;
    if ($("manifest-stamp")) $("manifest-stamp").value = parsed.stampPubkey;
    if ($("manifest-role-name")) $("manifest-role-name").value = parsed.roles[0] ? parsed.roles[0].role : "";
    if ($("manifest-role-key")) $("manifest-role-key").value = parsed.roles[0] ? parsed.roles[0].key_id : "";
    for (var pi = 1; pi < parsed.players.length; pi++) {
      createExtraManifestPairRow("player", parsed.players[pi].handle, parsed.players[pi].pubkey);
    }
    for (var ri = 1; ri < parsed.roles.length; ri++) {
      createExtraManifestPairRow("role", parsed.roles[ri].role, parsed.roles[ri].key_id);
    }
    if ($("manifest-simple-err")) $("manifest-simple-err").textContent = "";
  }

  function setManifestMode(mode) {
    manifestSource = mode === "simple" ? "simple" : "json";
    if ($("manifest-simple-box")) $("manifest-simple-box").hidden = manifestSource !== "simple";
    if ($("manifest-json-box")) $("manifest-json-box").hidden = manifestSource !== "json";
    setPressed($("manifest-mode-simple"), manifestSource === "simple");
    setPressed($("manifest-mode-json"), manifestSource === "json");
    if (manifestSource === "simple" && $("manifest-text") && $("manifest-text").value) {
      syncManifestJsonIntoSimpleForm($("manifest-text").value);
    }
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
          manifestSource = "json";
          syncManifestJsonIntoSimpleForm(d.text);
          updateManifestFingerprint(d.text);
        }
      } else {
        rawFile[key] = null;
        target.value = "";
        if (key === "manifest") updateManifestFingerprint("");
        var failRes = { pass: false, code: d.code, label: "FAIL CLOSED: " + d.code, explanation: Q.explain(d.code) };
        show($("verdict"), $("explain"), $("raw"), failRes);
        applyAlignmentStage("align", "align-badge", $("mode").value, failRes);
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

  function applyModeChange() {
    var mode = $("mode").value;
    var isLog = mode !== "sidecar" && mode !== "receipt" && mode !== "bundle" && mode !== "session" && mode !== "bundle-v2";
    var isSide = mode === "sidecar";
    var isReceipt = mode === "receipt";
    var isBundle = mode === "bundle";
    var isSession = mode === "session";
    var isBundleV2 = mode === "bundle-v2";
    $("log-panel").hidden = $("pin-panel").hidden = $("log-scope").hidden = !isLog;
    $("side-panel").hidden = $("trust-panel").hidden = !isSide;
    if ($("receipt-panel")) $("receipt-panel").hidden = !isReceipt;
    if ($("receipt-trust-panel")) $("receipt-trust-panel").hidden = !isReceipt;
    if ($("receipt-scope")) $("receipt-scope").hidden = !isReceipt;
    if ($("bundle-panel")) $("bundle-panel").hidden = !isBundle;
    if ($("manifest-panel")) $("manifest-panel").hidden = !isBundle;
    if ($("bundle-scope")) $("bundle-scope").hidden = !isBundle;
    if ($("session-panel")) $("session-panel").hidden = !isSession;
    if ($("verdict-panel")) $("verdict-panel").hidden = !isSession;
    if ($("session-scope")) $("session-scope").hidden = !isSession;
    if ($("bundle-v2-panel")) $("bundle-v2-panel").hidden = !isBundleV2;
    if ($("bundle-v2-scope")) $("bundle-v2-scope").hidden = !isBundleV2;
    setPressed($("mode-tab-log"), isLog);
    setPressed($("mode-tab-sidecar"), isSide);
    setPressed($("mode-tab-receipt"), isReceipt);
    setPressed($("mode-tab-bundle"), isBundle);
    if ($("mode-tab-session")) setPressed($("mode-tab-session"), isSession);
    if ($("mode-tab-bundle-v2")) setPressed($("mode-tab-bundle-v2"), isBundleV2);
    pending = {};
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
    if ($("blast-run")) $("blast-run").disabled = false;
    if ($("session-run")) $("session-run").disabled = false;
    if ($("verdict-run")) $("verdict-run").disabled = false;
    if ($("bundle-v2-run")) $("bundle-v2-run").disabled = false;
    if ($("bundle-v2-sample") && typeof globalThis.QOR_BUNDLE_V2 === "string") $("bundle-v2-sample").disabled = false;
    if (globalThis.QOR_SAMPLES_V2) {
      if ($("session-sample")) $("session-sample").disabled = false;
      if ($("verdict-sample-unanchored")) $("verdict-sample-unanchored").disabled = false;
      if ($("verdict-sample-inflated")) $("verdict-sample-inflated").disabled = false;
    }
    if ($("session-pin")) {
      $("session-pin").textContent = keyPin
        ? "#k= key pin active: " + keyPin + " — the session must be signed under this key. The fragment never leaves this page."
        : "No #k= URL-fragment key pin — the session key is whatever the file carries.";
    }
    if ($("bundle-v2-pin")) {
      $("bundle-v2-pin").textContent = keyPin
        ? "#k= key pin active: " + keyPin + " — the bundle session must use this key. The fragment never leaves this page."
        : "No #k= URL-fragment key pin — the session key is whatever the file carries.";
    }
    $("self").disabled = typeof globalThis.QOR_CONFORMANCE_V0 !== "string";
    renderEvidenceCard();
  } catch (e) {
    $("engine").textContent = "Kernel: not loaded (" + e.message + (e.digest ? "; runtime sha256 " + e.digest : "") + ")";
    $("engine").className = "engine bad";
    $("pilot-verdict").textContent = "Checker unavailable. See the engine details below.";
    $("selection").textContent = "No result";
  }

  applyAlignmentStage("pilot", null, "bundle", null);
  applyAlignmentStage("align", "align-badge", $("mode") ? $("mode").value : "log", null);

  // Keep example output separate so trying a sample never replaces a user's files or pins unless clicked Load.
  if (verifier && globalThis.QOR_STAGE01) {
    var previous = null;
    function selectPilotButton(btn, label, sampleMode, result, keyInfo, rawInput, loadConfig) {
      $("selection").textContent = label + (sampleMode === "log" && result.pass ? " · PASS" : "");
      if (previous) previous.setAttribute("aria-pressed", "false");
      btn.setAttribute("aria-pressed", "true");
      previous = btn;
      $("sample-note").textContent = sampleMode === "log" && result.code === "BAD_SIGNATURE"
        ? "The edited copy no longer matches the signature. Check the original again to compare."
        : "Compare the original log with an edited copy. Both use the same example key. No files are changed.";
      $("sample-note").hidden = sampleMode !== "log";
      show($("pilot-verdict"), $("pilot-explain"), $("pilot-raw"), result);
      applyAlignmentStage("pilot", null, sampleMode, result);
      $("pilot-key").textContent = keyInfo;
      $("pilot-input").textContent = rawInput;
      activeSample = loadConfig;
      if ($("pilot-load")) {
        $("pilot-load").hidden = false;
        $("pilot-load").disabled = false;
      }
    }

    ["pr", "match"].forEach(function (track) {
      var sample = globalThis.QOR_STAGE01[track];
      if (!sample) return;
      var match = track === "match";
      ["valid", "tampered"].forEach(function (variant) {
        var button = $(track + "-" + variant);
        if (!button) return;
        button.disabled = false;
        button.setAttribute("aria-pressed", "false");
        function runLogOrSidecarSample() {
          var input = sample[variant];
          var result = match
            ? Q.sidecarVerdict(verifier, input, sample.parent, sample.pub)
            : Q.pinnedVerdict(verifier, input, sample.pins);
          result.explanation += match
            ? " This checks the sidecar, not the parent receipt or the match winner."
            : " This checks the chain, not operational approval or whether tests ran.";
          var keyInfo = "Example key SHA-256: " + sample.fp +
            (match ? "\nExpected receipt SHA-256: " + sample.parent : "");
          selectPilotButton(
            button,
            (match ? "Track B · Match" : "Track A · Log") + (variant === "valid" ? " / Original" : " / Edited"),
            match ? "sidecar" : "log",
            result,
            keyInfo,
            input,
            match
              ? { mode: "sidecar", sideText: input, parent: sample.parent, pub: sample.pub }
              : { mode: "log", logText: input, pins: sample.pins }
          );
        }
        button.addEventListener("click", runLogOrSidecarSample);
        if (!match && variant === "valid") runLogOrSidecarSample();
      });
    });

    if (globalThis.QOR_STAGE01.receipt) {
      var rSample = globalThis.QOR_STAGE01.receipt;
      [["receipt-sample-valid", "valid", "Original signed"], ["receipt-sample-tampered", "tampered", "Edited score"]].forEach(function (spec) {
        var btn = $(spec[0]);
        if (!btn) return;
        btn.disabled = false;
        btn.setAttribute("aria-pressed", "false");
        btn.addEventListener("click", function () {
          var input = rSample[spec[1]];
          var res = Q.verifyReceiptV0WithKernel(verifier, input, rSample.pins);
          selectPilotButton(
            btn,
            "Track C · Receipt / " + spec[2],
            "receipt",
            res,
            "Referee key SHA-256: " + rSample.refFp + "\nReceipt JCS SHA-256: " + rSample.digest,
            input,
            { mode: "receipt", receiptText: input, pinsJson: rSample.pins }
          );
        });
      });
    }

    if (globalThis.QOR_STAGE01.bundle) {
      var bSample = globalThis.QOR_STAGE01.bundle;
      [
        ["bundle-sample-pass", "pass", "3-Layer PASS"],
        ["bundle-sample-abstain", "abstain", "ABSTAIN_UNCERTAIN"],
        ["bundle-sample-tampered", "tampered", "Tampered Hash Stamp"]
      ].forEach(function (spec) {
        var btn = $(spec[0]);
        if (!btn) return;
        btn.disabled = false;
        btn.setAttribute("aria-pressed", "false");
        btn.addEventListener("click", function () {
          var input = bSample[spec[1]];
          var res = Q.verifyBundleV1WithKernel(verifier, input, bSample.manifest);
          selectPilotButton(
            btn,
            "Track D · Coupled Bundle / " + spec[2],
            "bundle",
            res,
            "Trust-Root Manifest SHA-256: " + bSample.manifestFp + "\nCoupled Receipt SHA-256: " + bSample.receiptDigest,
            input,
            { mode: "bundle", bundleText: input, manifestText: bSample.manifest }
          );
        });
      });
    }
  }

  if ($("pilot-load")) {
    $("pilot-load").addEventListener("click", function () {
      if (!activeSample) return;
      $("mode").value = activeSample.mode;
      applyModeChange();
      if (activeSample.mode === "log") {
        setPinMode("json");
        rawFile.log = null;
        rawFile.pins = null;
        $("log-text").value = activeSample.logText;
        $("pin-text").value = activeSample.pins;
        syncJsonIntoSimpleForm(activeSample.pins);
        $("run").click();
      } else if (activeSample.mode === "sidecar") {
        rawFile.side = null;
        $("side-text").value = activeSample.sideText;
        $("parent").value = activeSample.parent;
        $("pubkey").value = activeSample.pub;
        computeCryptoDigestInto(activeSample.pub, $("side-key-fp"), "SHA-256 fingerprint: ");
        $("side-run").click();
      } else if (activeSample.mode === "receipt") {
        setReceiptPinMode("json");
        rawFile.receipt = null;
        rawFile.receiptPins = null;
        $("receipt-text").value = activeSample.receiptText;
        $("receipt-pins-json").value = activeSample.pinsJson;
        syncReceiptJsonIntoSimpleForm(activeSample.pinsJson);
        $("receipt-run").click();
      } else if (activeSample.mode === "bundle") {
        setManifestMode("json");
        rawFile.bundle = null;
        rawFile.manifest = null;
        $("bundle-text").value = activeSample.bundleText;
        $("manifest-text").value = activeSample.manifestText;
        syncManifestJsonIntoSimpleForm(activeSample.manifestText);
        updateManifestFingerprint(activeSample.manifestText);
        $("bundle-run").click();
      }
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

  [
    ["mode-tab-log", "log"],
    ["mode-tab-sidecar", "sidecar"],
    ["mode-tab-receipt", "receipt"],
    ["mode-tab-bundle", "bundle"],
    ["mode-tab-session", "session"],
    ["mode-tab-bundle-v2", "bundle-v2"]
  ].forEach(function (pair) {
    var tab = $(pair[0]);
    if (!tab) return;
    tab.addEventListener("click", function () {
      $("mode").value = pair[1];
      applyModeChange();
    });
  });

  $("log-file").addEventListener("change", function (e) { if (e.target.files[0]) readInto(e.target.files[0], "log", $("log-text")); });
  $("pin-file").addEventListener("change", function (e) { if (e.target.files[0]) readInto(e.target.files[0], "pins", $("pin-text")); });
  $("mode").addEventListener("change", applyModeChange);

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
    applyAlignmentStage("align", "align-badge", "sidecar", res);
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
        applyAlignmentStage("align", "align-badge", "log", res);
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
    applyAlignmentStage("align", "align-badge", "log", res);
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
          applyAlignmentStage("align", "align-badge", "receipt", res);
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
      applyAlignmentStage("align", "align-badge", "receipt", res);
      enableResultActions({
        mode: "receipt",
        verdict: res,
        fingerprints: fingerprints,
        wasmSha256: verifier ? verifier.wasmSha256 : null
      });
    });
  }

  if ($("manifest-mode-simple")) $("manifest-mode-simple").addEventListener("click", function () { setManifestMode("simple"); });
  if ($("manifest-mode-json")) $("manifest-mode-json").addEventListener("click", function () { setManifestMode("json"); });
  [
    "manifest-label", "manifest-referee", "manifest-player-handle",
    "manifest-player-key", "manifest-sidecar", "manifest-stamp",
    "manifest-role-name", "manifest-role-key"
  ].forEach(function (fieldId) {
    var el = $(fieldId);
    if (!el) return;
    el.addEventListener("input", function () {
      manifestSource = "simple";
      manifestSimpleTouched = true;
      updateManifestBuilderAndSync();
      clearVerdict();
    });
  });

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
      manifestSource = "json";
      onEdit("manifest");
      syncManifestJsonIntoSimpleForm($("manifest-text").value);
      updateManifestFingerprint($("manifest-text").value);
    });
  }
  if ($("bundle-run")) {
    $("bundle-run").addEventListener("click", function () {
      var bundleTxt = inputText("bundle", $("bundle-text"));
      var manifestTxt = inputText("manifest", $("manifest-text"));
      var useGuided = manifestSource === "simple" && manifestSimpleTouched;
      if (useGuided && typeof Q.buildKeyManifestJson === "function") {
        var builtMf = Q.buildKeyManifestJson(readManifestSimpleFields());
        if (!builtMf.ok) {
          if ($("manifest-simple-err")) $("manifest-simple-err").textContent = builtMf.error;
          var failMfRes = { pass: false, code: builtMf.code, label: "FAIL CLOSED: " + builtMf.code, explanation: builtMf.error, raw: null };
          show($("verdict"), $("explain"), $("raw"), failMfRes);
          applyAlignmentStage("align", "align-badge", "bundle", failMfRes);
          enableResultActions({
            mode: "bundle",
            verdict: failMfRes,
            manifestFingerprint: null,
            fingerprints: [],
            wasmSha256: verifier ? verifier.wasmSha256 : null
          });
          return;
        }
        manifestTxt = builtMf.manifestJson;
        if ($("manifest-text")) $("manifest-text").value = manifestTxt;
      }

      var res = Q.verifyBundleV1WithKernel(verifier, bundleTxt, manifestTxt);
      var mf = Q.computeManifestFingerprint(verifier, manifestTxt, Q.sha256Hex);
      var forbiddenSecret = res.code === "PRIVATE_KEY_FORBIDDEN" || mf.code === "PRIVATE_KEY_FORBIDDEN";
      if (forbiddenSecret && $("manifest-fp") && !mf.ok) {
        $("manifest-fp").textContent = "Invalid manifest (" + mf.code + "): " + mf.error;
      }
      var safeManifestFp = forbiddenSecret ? null : (res.manifestSha256 || (mf.ok ? mf.fingerprint : null));
      show($("verdict"), $("explain"), $("raw"), res);
      applyAlignmentStage("align", "align-badge", "bundle", res);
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

  if ($("copy-evidence")) {
    $("copy-evidence").addEventListener("click", function () {
      var statusEl = $("evidence-copy-status");
      var mdEl = $("evidence-md");
      var clip = globalThis.navigator && globalThis.navigator.clipboard;
      if (!lastEvidenceMarkdown) return;
      if (!clip || typeof clip.writeText !== "function") {
        if (mdEl && typeof mdEl.select === "function") mdEl.select();
        if (statusEl) statusEl.textContent = "Clipboard unavailable. The card text below is ready to select and copy manually.";
        return;
      }
      Promise.resolve(clip.writeText(lastEvidenceMarkdown)).then(function () {
        if (statusEl) statusEl.textContent = "Copied evidence card.";
      }).catch(function () {
        if (mdEl && typeof mdEl.select === "function") mdEl.select();
        if (statusEl) statusEl.textContent = "Clipboard copy blocked. The card text below is ready to select and copy manually.";
      });
    });
  }

  if ($("download-card-svg")) {
    $("download-card-svg").addEventListener("click", function () {
      downloadSvgCard(lastCardSvg, lastCardMode);
    });
  }


  function createEl(tag) {
    if (typeof document !== "undefined" && typeof document.createElement === "function") {
      return document.createElement(tag);
    }
    return {
      tagName: tag,
      textContent: "",
      children: [],
      appendChild: function (c) { this.children.push(c); }
    };
  }

  // Change counts (unified diff) panel
  var blastRun = $("blast-run");
  var blastText = $("blast-text");
  var blastDrop = $("blast-drop");
  var blastFile = $("blast-file");
  var blastSample = $("blast-sample");
  var blastClear = $("blast-clear");
  var blastStatus = $("blast-status");
  var blastResults = $("blast-results");
  var blastCountsBody = $("blast-counts-body");
  var blastFilesBody = $("blast-files-body");

  // Embed for file:// use. Tests compare the bytes with samples/changes.diff.
  var SAMPLE_DIFF = [
    "diff --git a/Cargo.toml b/Cargo.toml",
    "index 1111111..2222222 100644",
    "--- a/Cargo.toml",
    "+++ b/Cargo.toml",
    "@@ -1,2 +1,3 @@",
    " [dependencies]",
    "-serde = \"1.0\"",
    "+serde = \"1.0.200\"",
    "+reqwest = \"0.12\"",
    "diff --git a/src/server.rs b/src/server.rs",
    "index 3333333..4444444 100644",
    "--- a/src/server.rs",
    "+++ b/src/server.rs",
    "@@ -1,2 +1,4 @@",
    " fn init() {",
    "+    app.get(\"/status\", status_handler);",
    "+    std::process::Command::new(\"whoami\");",
    " }"
  ].join("\n") + "\n";

  var selection = 0;
  function clearBlastResults() {
    evidenceDiffCounts = null; evidenceDiffError = null; renderEvidenceCard();
    selection++;
    if (blastStatus) blastStatus.textContent = "";
    if (blastResults) blastResults.hidden = true;
    if (blastCountsBody) blastCountsBody.textContent = "";
    if (blastFilesBody) blastFilesBody.textContent = "";
  }

  function runBlastCounts() {
    if (!blastText) return;
    clearBlastResults();
    var text = blastText.value;
    var res = Q.blastRadiusCountsVerdict(verifier, text);
    if (!res.ok) {
      evidenceDiffCounts = null; evidenceDiffError = res.code || "UNKNOWN"; renderEvidenceCard();
      if (blastStatus) blastStatus.textContent = "Fail closed: " + res.code + (res.error ? " (" + res.error + ")" : "");
      return;
    }
    evidenceDiffCounts = res.counts; evidenceDiffError = null; renderEvidenceCard();
    if (blastResults) blastResults.hidden = false;
    if (blastCountsBody) {
      var keys = Object.keys(res.counts).sort();
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        var tr = createEl("tr");
        var tdK = createEl("td");
        tdK.textContent = k;
        var tdV = createEl("td");
        tdV.textContent = String(res.counts[k]);
        tr.appendChild(tdK);
        tr.appendChild(tdV);
        if (typeof blastCountsBody.appendChild === "function") blastCountsBody.appendChild(tr);
      }
    }
    if (blastFilesBody) {
      for (var j = 0; j < res.files.length; j++) {
        var f = res.files[j];
        var ftr = createEl("tr");
        var tdPath = createEl("td");
        tdPath.textContent = f.path;
        var tdStatus = createEl("td");
        tdStatus.textContent = f.status;
        var tdAdd = createEl("td");
        tdAdd.textContent = String(f.lines_added);
        var tdRem = createEl("td");
        tdRem.textContent = String(f.lines_removed);
        var tdTest = createEl("td");
        tdTest.textContent = f.is_test ? "yes" : "no";
        var tdFrozen = createEl("td");
        tdFrozen.textContent = f.frozen_surface ? "yes" : "no";
        ftr.appendChild(tdPath);
        ftr.appendChild(tdStatus);
        ftr.appendChild(tdAdd);
        ftr.appendChild(tdRem);
        ftr.appendChild(tdTest);
        ftr.appendChild(tdFrozen);
        if (typeof blastFilesBody.appendChild === "function") blastFilesBody.appendChild(ftr);
      }
    }
  }

  if (blastRun) blastRun.addEventListener("click", runBlastCounts);
  if (blastText) blastText.addEventListener("input", clearBlastResults);
  if (blastClear) {
    blastClear.addEventListener("click", function () {
      if (blastText) blastText.value = "";
      clearBlastResults();
    });
  }
  if (blastSample) {
    blastSample.addEventListener("click", function () {
      if (blastText) blastText.value = SAMPLE_DIFF;
      runBlastCounts();
    });
  }
  function readDiff(files) {
    clearBlastResults();
    var id = selection;
    blastText.value = "";
    function fail(message) {
      if (selection !== id) return;
      clearBlastResults();
      blastStatus.textContent = "Could not read diff. " + message;
    }
    if (!files || files.length !== 1) return fail("Choose one file.");
    var file = files[0];
    if (!Number.isSafeInteger(file.size) || file.size < 0 || file.size > Q.DIFF_LIMIT) {
      return fail(Q.explain("INPUT_TOO_LARGE"));
    }
    var reader = new FileReader();
    reader.onerror = reader.onabort = function () { fail("Try choosing the file again."); };
    reader.onload = function () {
      if (selection !== id) return;
      if (!reader.result || reader.result.byteLength !== file.size) return fail("Incomplete read.");
      var decoded = Q.decodeFileBytes(new Uint8Array(reader.result));
      if (!decoded.ok) return fail(Q.explain(decoded.code));
      blastText.value = decoded.text;
      runBlastCounts();
    };
    try { reader.readAsArrayBuffer(file); }
    catch (_) { fail("Try choosing the file again."); }
  }
  if (blastFile) {
    blastFile.addEventListener("change", function (e) {
      readDiff(e.target.files);
      e.target.value = "";
    });
  }
  if (blastDrop) {
    ["dragenter", "dragover"].forEach(function (t) {
      blastDrop.addEventListener(t, function (e) { e.preventDefault(); blastDrop.classList.add("hover"); });
    });
    ["dragleave", "drop"].forEach(function (t) {
      blastDrop.addEventListener(t, function (e) { e.preventDefault(); blastDrop.classList.remove("hover"); });
    });
    blastDrop.addEventListener("drop", function (e) {
      readDiff(e.dataTransfer && e.dataTransfer.files);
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

  /* ---- qor.session.v2 / qor.verdict.v2 wiring ---- */
  var verdictTextEl = $("verdict-text");
  var sessionTextEl = $("session-text");
  var sessionDrop = $("session-drop");
  if (sessionTextEl) sessionTextEl.addEventListener("input", function () { onEdit("session"); });
  if ($("session-file")) {
    $("session-file").addEventListener("change", function (e) {
      if (e.target.files[0]) readInto(e.target.files[0], "session", sessionTextEl);
      e.target.value = "";
    });
  }
  if (sessionDrop) {
    ["dragenter", "dragover"].forEach(function (t) {
      sessionDrop.addEventListener(t, function (e) { e.preventDefault(); sessionDrop.classList.add("over"); });
    });
    ["dragleave", "drop"].forEach(function (t) {
      sessionDrop.addEventListener(t, function (e) { e.preventDefault(); sessionDrop.classList.remove("over"); });
    });
    sessionDrop.addEventListener("drop", function (e) {
      var f = e.dataTransfer && e.dataTransfer.files[0];
      if (f) readInto(f, "session", sessionTextEl);
    });
  }
  function runSessionCheck() {
    var res = Q.sessionV2Verdict(verifier, inputText("session", sessionTextEl), keyPin);
    show($("verdict"), $("explain"), $("raw"), res);
  }
  function runVerdictCheck() {
    var res = Q.verdictV2Verdict(verifier, String(verdictTextEl.value || ""));
    show($("verdict"), $("explain"), $("raw"), res);
  }
  if ($("session-run")) $("session-run").addEventListener("click", runSessionCheck);
  if ($("session-sample")) {
    $("session-sample").addEventListener("click", function () {
      if (!globalThis.QOR_SAMPLES_V2 || typeof globalThis.QOR_SAMPLES_V2.session128 !== "string") return;
      rawFile.session = null;
      sessionTextEl.value = globalThis.QOR_SAMPLES_V2.session128;
      runSessionCheck();
    });
  }
  var verdictTextEl = $("verdict-text");
  if (verdictTextEl) verdictTextEl.addEventListener("input", clearVerdict);
  if ($("verdict-run")) $("verdict-run").addEventListener("click", runVerdictCheck);
  [["verdict-sample-unanchored", "verdictUnanchored"], ["verdict-sample-inflated", "verdictInflated"]].forEach(function (pair) {
    var btn = $(pair[0]);
    if (!btn) return;
    btn.addEventListener("click", function () {
      if (!globalThis.QOR_SAMPLES_V2 || typeof globalThis.QOR_SAMPLES_V2[pair[1]] !== "string") return;
      verdictTextEl.value = globalThis.QOR_SAMPLES_V2[pair[1]];
      runVerdictCheck();
    });
  });

  var bundleV2TextEl = $("bundle-v2-text");
  var bundleV2Drop = $("bundle-v2-drop");
  if (bundleV2TextEl) bundleV2TextEl.addEventListener("input", function () { onEdit("bundleV2"); });
  if ($("bundle-v2-file")) {
    $("bundle-v2-file").addEventListener("change", function (e) {
      if (e.target.files[0]) readInto(e.target.files[0], "bundleV2", bundleV2TextEl);
      e.target.value = "";
    });
  }
  if (bundleV2Drop) {
    ["dragenter", "dragover"].forEach(function (t) {
      bundleV2Drop.addEventListener(t, function (e) { e.preventDefault(); bundleV2Drop.classList.add("over"); });
    });
    ["dragleave", "drop"].forEach(function (t) {
      bundleV2Drop.addEventListener(t, function (e) { e.preventDefault(); bundleV2Drop.classList.remove("over"); });
    });
    bundleV2Drop.addEventListener("drop", function (e) {
      var f = e.dataTransfer && e.dataTransfer.files[0];
      if (f) readInto(f, "bundleV2", bundleV2TextEl);
    });
  }
  function bundleV2FragmentPins() {
    var hash = locationRef && typeof locationRef.hash === "string" ? locationRef.hash : "";
    var head = "";
    var tree = "";
    if (hash.indexOf("#") === 0) {
      hash.slice(1).split("&").forEach(function (part) {
        if (part.indexOf("head=") === 0) head = part.slice(5);
        if (part.indexOf("tree=") === 0) tree = part.slice(5);
      });
    }
    return { head: head, tree: tree };
  }
  function fillBundleV2PinsFromFragment() {
    var pins = bundleV2FragmentPins();
    if (pins.head && $("bundle-v2-head") && !$("bundle-v2-head").value) $("bundle-v2-head").value = pins.head;
    if (pins.tree && $("bundle-v2-tree") && !$("bundle-v2-tree").value) $("bundle-v2-tree").value = pins.tree;
  }
  fillBundleV2PinsFromFragment();
  function runBundleV2Check() {
    fillBundleV2PinsFromFragment();
    var head = $("bundle-v2-head") ? $("bundle-v2-head").value : "";
    var tree = $("bundle-v2-tree") ? $("bundle-v2-tree").value : "";
    var policy = $("bundle-v2-policy") ? $("bundle-v2-policy").value : "";
    var res = Q.bundleV2Verdict(verifier, inputText("bundleV2", bundleV2TextEl), keyPin, head, tree, policy);
    show($("verdict"), $("explain"), $("raw"), res);
  }
  if ($("bundle-v2-run")) $("bundle-v2-run").addEventListener("click", runBundleV2Check);
  if ($("bundle-v2-sample")) {
    $("bundle-v2-sample").addEventListener("click", function () {
      if (typeof globalThis.QOR_BUNDLE_V2 !== "string") return;
      rawFile.bundleV2 = null;
      bundleV2TextEl.value = globalThis.QOR_BUNDLE_V2;
      if ($("bundle-v2-head") && typeof globalThis.QOR_BUNDLE_V2_HEAD === "string") {
        $("bundle-v2-head").value = globalThis.QOR_BUNDLE_V2_HEAD;
      }
      if ($("bundle-v2-tree") && typeof globalThis.QOR_BUNDLE_V2_TREE === "string") {
        $("bundle-v2-tree").value = globalThis.QOR_BUNDLE_V2_TREE;
      }
      if ($("bundle-v2-policy") && typeof globalThis.QOR_BUNDLE_V2_POLICY === "string") {
        $("bundle-v2-policy").value = globalThis.QOR_BUNDLE_V2_POLICY;
      }
      runBundleV2Check();
    });
  }
})();
