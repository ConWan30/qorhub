/*
 * QorHub /check core: the single shared gate for the static check page.
 * Loads the qor-verify-wasm module from in-memory bytes, calls its exports, and maps
 * each kernel result to one display verdict. app.js (DOM) and the Node tests both use
 * this file; no other file decides pass or fail.
 *
 * No network: this file opens no requests of any kind.
 * The Wasm bytes and the conformance vectors arrive as staged in-page scripts.
 */
(function (root) {
  "use strict";

  var PINNED_PASS_LABEL = "CRYPTOGRAPHIC CHAIN VALID (caller-pinned; no rollback/high-water check)";
  var CONFORMANCE_PASS_LABEL = "CONFORMANCE VECTORS MATCH";
  var EXPECTED_VECTORS = 34;
  var VECTORS_DIGEST_PIN = "3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110";
  // wasm-bindgen is pinned to =0.2.105 in crates/qor-verify-wasm/Cargo.toml; this loader
  // binds the raw rustc export ABI of that version (return slot pointer, then ptr/len pairs).
  var REQUIRED_EXPORTS = [
    "memory", "__wbindgen_malloc", "__wbindgen_free",
    "verify_log_chain_pinned", "verify_sidecar_v1", "run_conformance_vectors", "canonicalize_jcs"
  ];

  var EXPLAIN = {
    PINNED_PARENT_INVALID: "Use 64 lowercase hex characters for the expected receipt digest.",
    PINNED_PUBKEY_INVALID: "Enter a valid Ed25519 public key as 64 lowercase hex characters.",
    PARENT_HASH_MISMATCH: "The sidecar names a different parent receipt.",
    RAW_BIOMETRIC_FORBIDDEN: "Raw motion samples are not allowed in a sidecar.",
    BAD_SIGNATURE: "A signature does not match its entry bytes and key.",
    INTERFACE_ROLE_KEY_MISMATCH: "An entry is signed by a role/key pair that is not in your pinned set.",
    BAD_KEY_ID: "A pinned key is not ed25519: followed by 64 lowercase hex characters.",
    SEQ_GAP: "Entry sequence numbers skip or repeat.",
    PREV_HASH_MISMATCH: "An entry does not link to the hash of the entry before it.",
    NO_TRUST_ROOT: "The log does not open with a trust root entry.",
    TRUNCATED_LOG: "The log is empty or its last line is cut off.",
    NON_CANONICAL_LINE: "A line is not in strict canonical JSON form.",
    NON_CANONICAL_BYTES: "The input is not in strict canonical JSON form.",
    CR_IN_LOG: "The log contains carriage returns; only LF line endings are allowed.",
    CR_FORBIDDEN: "Carriage returns are not allowed.",
    BOM_FORBIDDEN: "A byte order mark is not allowed.",
    DUPLICATE_KEY: "A JSON object repeats a key.",
    FLOAT_FORBIDDEN: "Floating point numbers are not allowed.",
    JSON_PARSE_ERROR: "The input is not valid JSON.",
    PARSE_ERROR: "A log line is not valid JSON.",
    SCHEMA_ERROR: "The input does not have the expected shape (pins must be a JSON array of {role, key_id}).",
    VECTORS_MISMATCH: "At least one conformance vector did not match its expected result.",
    CONTRACT_SCHEMA_INVALID: "The vector document is empty or not a qorhub.vectors.v0 document.",
    INPUT_NOT_UTF8: "The file is not valid UTF-8 text.",
    INPUT_LONE_SURROGATE: "The text contains an unpaired UTF-16 surrogate and cannot be encoded exactly.",
    RESULT_SHAPE_INVALID: "The verifier returned an unexpected result shape.",
    VECTORS_DIGEST_MISMATCH: "Vector counts matched but the result digest differs from the pinned digest.",
    LOADER_ABI_MISMATCH: "The Wasm module does not expose the expected qor-verify-wasm exports.",
    WASM_DIGEST_MISMATCH: "The SHA-256 of the loaded Wasm bytes does not equal the digest recorded with them, so the kernel was not started.",
    WASM_DIGEST_MISSING: "No valid SHA-256 was recorded with the Wasm bytes, so the kernel was not started."
  };

  function explain(code) {
    return EXPLAIN[code] || "The check failed closed with this code.";
  }

  function failClosed(code, raw) {
    return { pass: false, code: code, label: "FAIL CLOSED: " + code, explanation: explain(code), raw: raw || null };
  }

  /* Gate: text handed to the kernel must encode to UTF-8 without replacement (PR #2 N1). */
  function checkWellFormed(text) {
    if (typeof text !== "string") return "INPUT_NOT_UTF8";
    for (var i = 0; i < text.length; i++) {
      var c = text.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        var d = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
        if (d >= 0xdc00 && d <= 0xdfff) { i++; continue; }
        return "INPUT_LONE_SURROGATE";
      }
      if (c >= 0xdc00 && c <= 0xdfff) return "INPUT_LONE_SURROGATE";
    }
    return null;
  }

  /* Gate: decode local file bytes strictly; keep any BOM so the kernel rejects it. */
  function decodeFileBytes(bytes) {
    try {
      return { ok: true, text: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes) };
    } catch (e) {
      return { ok: false, code: "INPUT_NOT_UTF8" };
    }
  }

  function loadVerifier(wasmBytes) {
    var imports = {
      __wbindgen_placeholder__: { __wbindgen_describe: function () {} },
      __wbindgen_externref_xform__: {
        __wbindgen_externref_table_grow: function () { return -1; },
        __wbindgen_externref_table_set_null: function () {}
      }
    };
    var instance = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), imports);
    var ex = instance.exports;
    for (var i = 0; i < REQUIRED_EXPORTS.length; i++) {
      if (!(REQUIRED_EXPORTS[i] in ex)) throw new Error("LOADER_ABI_MISMATCH");
    }
    var enc = new TextEncoder();
    var dec = new TextDecoder("utf-8", { fatal: true });

    function put(text) {
      var bytes = enc.encode(text);
      var len = bytes.length;
      var ptr = ex.__wbindgen_malloc(len, 1) >>> 0;
      new Uint8Array(ex.memory.buffer, ptr, len).set(bytes);
      return [ptr, len];
    }

    function call(name, args) {
      var ret = ex.__wbindgen_malloc(16, 4) >>> 0;
      var flat = [ret];
      for (var i = 0; i < args.length; i++) {
        var pl = put(args[i]);
        flat.push(pl[0], pl[1]);
      }
      ex[name].apply(null, flat);
      var view = new DataView(ex.memory.buffer);
      var p = view.getUint32(ret, true);
      var n = view.getUint32(ret + 4, true);
      var text = dec.decode(new Uint8Array(ex.memory.buffer, p, n).slice());
      ex.__wbindgen_free(p, n, 1);
      ex.__wbindgen_free(ret, 16, 4);
      return text;
    }

    return {
      verifySidecarV1: function (json, parent, key) { return call("verify_sidecar_v1", [json, parent, key]); },
      verifyLogChainPinned: function (log, pins) { return call("verify_log_chain_pinned", [log, pins]); },
      runConformanceVectors: function (doc) { return call("run_conformance_vectors", [doc]); },
      canonicalizeJcs: function (text) { return call("canonicalize_jcs", [text]); }
    };
  }

  /* Pure-JS SHA-256 (FIPS 180-4) so the digest works offline and under file:// without crypto.subtle. */
  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function sha256Hex(bytes) {
    var len = bytes.length;
    var total = (((len + 9 + 63) >>> 6) << 6);
    var buf = new Uint8Array(total);
    buf.set(bytes);
    buf[len] = 0x80;
    var bitsHi = Math.floor(len / 0x20000000);
    var bitsLo = (len << 3) >>> 0;
    var dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, bitsHi, false);
    dv.setUint32(total - 4, bitsLo, false);
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var w = new Array(64);
    for (var off = 0; off < total; off += 64) {
      var t;
      for (t = 0; t < 16; t++) w[t] = dv.getUint32(off + t * 4, false);
      for (t = 16; t < 64; t++) {
        var x = w[t - 15], y = w[t - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (t = 0; t < 64; t++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var t1 = (hh + S1 + ch + K256[t] + w[t]) >>> 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
    }
    var out = "";
    for (var i = 0; i < 8; i++) out += ("00000000" + h[i].toString(16)).slice(-8);
    return out;
  }

  /* Gate: the bytes about to be instantiated must hash to the digest recorded with them. */
  function checkWasmDigest(bytes, expected) {
    var digest = sha256Hex(bytes);
    if (typeof expected !== "string" || !/^[0-9a-f]{64}$/.test(expected)) return { ok: false, code: "WASM_DIGEST_MISSING", digest: digest };
    if (digest !== expected) return { ok: false, code: "WASM_DIGEST_MISMATCH", digest: digest };
    return { ok: true, code: null, digest: digest };
  }

  /* Single entry point for the page: check the digest, then instantiate. Throws Error(code). */
  function loadVerifierChecked(wasmBytes, expectedSha256) {
    var c = checkWasmDigest(wasmBytes, expectedSha256);
    if (!c.ok) { var err = new Error(c.code); err.digest = c.digest; throw err; }
    var v = loadVerifier(wasmBytes);
    v.wasmSha256 = c.digest;
    return v;
  }

  function parseResult(text) {
    try {
      var v = JSON.parse(text);
      return v && typeof v === "object" && !Array.isArray(v) ? v : null;
    } catch (e) {
      return null;
    }
  }

  /* Gate: pinned chain verdict. Only this function can produce PINNED_PASS_LABEL. */
  function pinnedVerdict(verifier, log, pins) {
    var bad = checkWellFormed(log) || checkWellFormed(pins);
    if (bad) return failClosed(bad);
    var raw = verifier.verifyLogChainPinned(log, pins);
    var r = parseResult(raw);
    if (!r) return failClosed("RESULT_SHAPE_INVALID", raw);
    if (r.ok === false && typeof r.code === "string") return failClosed(r.code, raw);
    if (r.ok === true && r.trust === "caller-pinned" && r.scope === "cryptographic-chain-only" &&
        Number.isInteger(r.entries) && r.entries > 0 && Array.isArray(r.hashes) && r.hashes.length === r.entries) {
      return {
        pass: true, code: null, label: PINNED_PASS_LABEL, entries: r.entries, hashes: r.hashes,
        explanation: "Every line is strict canonical JSON, sequence and hash links are intact, and every " +
          "signature checks against your pinned keys. This does not check rollback, high-water marks, " +
          "timestamps, the full entry schema, or the v0.6 interface gate.",
        raw: raw
      };
    }
    return failClosed("RESULT_SHAPE_INVALID", raw);
  }

  function sidecarVerdict(verifier, json, parent, key) {
    var bad = checkWellFormed(json) || checkWellFormed(parent) || checkWellFormed(key);
    if (bad) return failClosed(bad);
    var raw = verifier.verifySidecarV1(json, parent, key);
    var r = parseResult(raw);
    if (r && r.ok === false && typeof r.error_code === "string") return failClosed(r.error_code, raw);
    var s = r && r.summary;
    var counts = s && [s.pass_count, s.fail_count, s.abstain_count, s.not_scorable_count];
    if (!s || r.ok !== true || r.verdict !== s.verdict ||
        !["PASS", "PARTIAL", "ABSTAIN_UNCERTAIN", "FAIL"].includes(r.verdict) ||
        s.parent_receipt_jcs_sha256 !== parent || s.key_id !== "ed25519:" + key ||
        !/^[a-f0-9]{64}$/.test(s.sidecar_jcs_sha256) ||
        !counts.every(function (n) { return Number.isInteger(n) && n >= 0; }) ||
        counts.reduce(function (a, b) { return a + b; }) !== 6 ||
        (r.verdict === "PASS") !== (s.pass_count === 6)) {
      return failClosed("RESULT_SHAPE_INVALID", raw);
    }
    return {
      pass: r.verdict === "PASS", code: null, raw: raw,
      tone: r.verdict === "PARTIAL" || r.verdict === "ABSTAIN_UNCERTAIN" ? "idle" : null,
      label: "QorTrio: " + r.verdict + " (caller-pinned)",
      explanation: "Signature and parent digest match your pins. Correlations: PASS " + s.pass_count +
        " · FAIL " + s.fail_count + " · ABSTAIN_UNCERTAIN " + s.abstain_count +
        " · NOT_SCORABLE " + s.not_scorable_count
    };
  }

  /* Gate: built-in conformance self-test verdict. */
  function conformanceVerdict(verifier, doc) {
    var bad = checkWellFormed(doc);
    if (bad) return failClosed(bad);
    var raw = verifier.runConformanceVectors(doc);
    var r = parseResult(raw);
    if (!r) return failClosed("RESULT_SHAPE_INVALID", raw);
    var counts = { passed: r.passed, failed: r.failed, total: r.total, digest: r.digest };
    if (r.ok === true && r.passed === EXPECTED_VECTORS && r.failed === 0 && r.total === EXPECTED_VECTORS) {
      if (r.digest !== VECTORS_DIGEST_PIN) return Object.assign(failClosed("VECTORS_DIGEST_MISMATCH", raw), counts);
      return Object.assign({ pass: true, code: null, label: CONFORMANCE_PASS_LABEL,
        explanation: "All " + EXPECTED_VECTORS + " vectors matched and the digest equals the pinned digest.", raw: raw }, counts);
    }
    var code = typeof r.code === "string" ? r.code : "VECTORS_MISMATCH";
    return Object.assign(failClosed(code, raw), counts);
  }

  var ROLE_RE = /^[A-Za-z0-9_-]{1,64}$/;
  var PUBKEY_HEX_RE = /^[0-9a-f]{64}$/;
  var KEY_ID_HEX_RE = /^ed25519:([0-9a-f]{64})$/;
  var LOG_SCOPE_BOUNDARY = "Scope boundary: checks canonical JSON formatting, sequence continuity, hash links, and Ed25519 signatures against the caller-pinned keys only. Chain validity does not establish that tests ran, that all events were recorded, that no rollback occurred, or who operated any machine.";
  var SIDECAR_SCOPE_BOUNDARY = "Scope boundary: checks sidecar canonical JSON formatting, privacy invariants, Ed25519 signature against the caller-pinned key, and match against the caller-supplied parent receipt digest only. It does not check the parent receipt itself, does not decide a match winner, does not establish who operated a controller, and an ABSTAIN_UNCERTAIN or PARTIAL outcome is not an operational PASS.";

  function hexToBytes(hex) {
    if (typeof hex !== "string" || !PUBKEY_HEX_RE.test(hex)) return null;
    var out = new Uint8Array(32);
    for (var i = 0; i < 32; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function pubkeyFingerprintHex(pubkeyHex) {
    var bytes = hexToBytes(pubkeyHex);
    if (!bytes) return null;
    return sha256Hex(bytes);
  }

  function buildPinnedKeysJson(rows) {
    if (!Array.isArray(rows) || rows.length === 0) {
      return { ok: false, code: "SCHEMA_ERROR", error: "Add at least one role and 64-hex public key." };
    }
    var normalized = [];
    var fingerprints = [];
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i] || {};
      var role = typeof row.role === "string" ? row.role : "";
      var pubkey = typeof row.pubkey === "string" ? row.pubkey : "";
      if (!ROLE_RE.test(role)) {
        return { ok: false, code: "SCHEMA_ERROR", error: "Each row needs a valid role (for example RUNNER)." };
      }
      var fp = pubkeyFingerprintHex(pubkey);
      if (!fp) {
        return { ok: false, code: "BAD_KEY_ID", error: "Public key must be exactly 64 lowercase hex characters." };
      }
      normalized.push({ role: role, key_id: "ed25519:" + pubkey });
      fingerprints.push({ role: role, pubkey: pubkey, fingerprint: fp });
    }
    return {
      ok: true,
      pinsJson: JSON.stringify(normalized),
      fingerprints: fingerprints
    };
  }

  function parsePinnedKeysJson(pinsText) {
    if (typeof pinsText !== "string") return { ok: false, rows: [] };
    var parsed;
    try {
      parsed = JSON.parse(pinsText);
    } catch (e) {
      return { ok: false, rows: [] };
    }
    if (!Array.isArray(parsed) || parsed.length === 0) return { ok: false, rows: [] };
    var rows = [];
    for (var i = 0; i < parsed.length; i++) {
      var item = parsed[i];
      if (!item || typeof item !== "object" || Array.isArray(item)) return { ok: false, rows: [] };
      var keys = Object.keys(item);
      if (keys.length !== 2) return { ok: false, rows: [] };
      var role = typeof item.role === "string" ? item.role : "";
      var m = typeof item.key_id === "string" ? KEY_ID_HEX_RE.exec(item.key_id) : null;
      if (!ROLE_RE.test(role) || !m) return { ok: false, rows: [] };
      rows.push({ role: role, pubkey: m[1], fingerprint: pubkeyFingerprintHex(m[1]) });
    }
    return { ok: true, rows: rows };
  }

  function formatPlainReport(opts) {
    var mode = opts && opts.mode === "sidecar" ? "sidecar" : "log";
    var verdict = (opts && opts.verdict) || { pass: false, code: "UNKNOWN", label: "FAIL CLOSED: UNKNOWN" };
    var lines = [
      "QorHub Offline Check (" + (mode === "sidecar" ? "QorTrio Sidecar v1" : "Log Chain v0.6") + ")",
      "Result: " + String(verdict.label || "")
    ];
    if (!verdict.pass && verdict.code) {
      lines.push("Error code: " + String(verdict.code));
    }
    if (mode === "sidecar") {
      var fp = opts && typeof opts.keyFingerprint === "string" && PUBKEY_HEX_RE.test(opts.keyFingerprint)
        ? opts.keyFingerprint
        : "NONE (invalid or missing key)";
      lines.push("Caller-pinned key SHA-256: " + fp);
      if (opts && typeof opts.expectedParent === "string" && opts.expectedParent.length > 0) {
        var parentText = PUBKEY_HEX_RE.test(opts.expectedParent)
          ? opts.expectedParent
          : "NONE (invalid or missing digest)";
        lines.push("Expected parent receipt SHA-256: " + parentText);
      }
      lines.push(SIDECAR_SCOPE_BOUNDARY);
    } else {
      var list = opts && Array.isArray(opts.fingerprints) ? opts.fingerprints : [];
      if (list.length === 0) {
        lines.push("Caller-pinned key SHA-256: NONE (invalid or missing pins)");
      } else {
        for (var i = 0; i < list.length; i++) {
          lines.push("Caller-pinned key SHA-256 (" + list[i].role + "): " + list[i].fingerprint);
        }
      }
      lines.push(LOG_SCOPE_BOUNDARY);
    }
    return lines.join("\n");
  }

  root.QorCheck = {
    PINNED_PASS_LABEL: PINNED_PASS_LABEL,
    CONFORMANCE_PASS_LABEL: CONFORMANCE_PASS_LABEL,
    EXPECTED_VECTORS: EXPECTED_VECTORS,
    VECTORS_DIGEST_PIN: VECTORS_DIGEST_PIN,
    explain: explain,
    checkWellFormed: checkWellFormed,
    decodeFileBytes: decodeFileBytes,
    loadVerifier: loadVerifier,
    sha256Hex: sha256Hex,
    hexToBytes: hexToBytes,
    pubkeyFingerprintHex: pubkeyFingerprintHex,
    buildPinnedKeysJson: buildPinnedKeysJson,
    parsePinnedKeysJson: parsePinnedKeysJson,
    formatPlainReport: formatPlainReport,
    checkWasmDigest: checkWasmDigest,
    loadVerifierChecked: loadVerifierChecked,
    pinnedVerdict: pinnedVerdict,
    sidecarVerdict: sidecarVerdict,
    conformanceVerdict: conformanceVerdict
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
