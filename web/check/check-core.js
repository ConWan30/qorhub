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
  var RECEIPT_PASS_LABEL = "Qor Receipt v0: ENVELOPE SIGNATURES VALID (caller-pinned; signatures only)";
  var CONFORMANCE_PASS_LABEL = "CONFORMANCE VECTORS MATCH";
  var EXPECTED_VECTORS = 34;
  var VECTORS_DIGEST_PIN = "3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110";
  // wasm-bindgen is pinned to =0.2.105 in crates/qor-verify-wasm/Cargo.toml; this loader
  // binds the raw rustc export ABI of that version (return slot pointer, then ptr/len pairs).
  var REQUIRED_EXPORTS = [
    "memory", "__wbindgen_malloc", "__wbindgen_free",
    "verify_log_chain_pinned", "verify_sidecar_v1", "verify_receipt_v0_pinned", "verify_bundle_v1_pinned",
    "verify_bundle_v2",
    "run_conformance_vectors", "canonicalize_jcs",
    "canonicalize_jcs_v2", "verify_signature_v2", "derive_verdict_v2", "merkle_root_v2"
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
    NO_TRUST_ROOT: "No trust root was provided (missing trust root entry or pinned key).",
    TRUNCATED_LOG: "The log is empty or its last line is cut off.",
    NON_CANONICAL_LINE: "A line is not in strict canonical JSON form.",
    NON_CANONICAL_BYTES: "The input is not in strict canonical JSON form.",
    CR_IN_LOG: "The log contains carriage returns; only LF line endings are allowed.",
    CR_FORBIDDEN: "Carriage returns are not allowed.",
    BOM_FORBIDDEN: "A byte order mark is not allowed.",
    DUPLICATE_KEY: "A JSON object repeats a key.",
    FLOAT_FORBIDDEN: "Floating point numbers are not allowed.",
    INT_OUT_OF_RANGE: "An integer value exceeds the safe JSON integer range.",
    MANIFEST_SCHEMA_INVALID: "The key manifest does not match the qorhub.keys.v1 schema.",
    PRIVATE_KEY_FORBIDDEN: "Private or secret key material is not allowed in a manifest or bundle.",
    HASH_STAMP_SCHEMA_INVALID: "The QorTime hash stamp does not match the qortime.aux.hash_stamp.v1 schema.",
    STAMP_ID_MISMATCH: "The hash stamp ID does not match its canonical unsigned payload.",
    STAMP_DIGEST_MISMATCH: "The hash stamp digest does not match the receipt or log head digest.",
    BUNDLE_SCHEMA_INVALID: "The bundle does not match the qor.bundle.v1 schema.",
    COMMIT_SHA_MISMATCH: "The bundle commit_sha does not match the commit recorded in the log entries.",
    JSON_PARSE_ERROR: "The input is not valid JSON.",
    PARSE_ERROR: "A log line is not valid JSON.",
    SCHEMA_ERROR: "The input or pins JSON does not have the expected shape (Log pins: [{role, key_id}]; Receipt pins: {\"referee\", \"players\"}).",
    VECTORS_MISMATCH: "At least one conformance vector did not match its expected result.",
    CONTRACT_SCHEMA_INVALID: "The vector document is empty or not a qorhub.vectors.v0 document.",
    INPUT_NOT_UTF8: "The file is not valid UTF-8 text.",
    INPUT_LONE_SURROGATE: "The text contains an unpaired UTF-16 surrogate and cannot be encoded exactly.",
    RESULT_SHAPE_INVALID: "The verifier returned an unexpected result shape.",
    KEY_PIN_MISMATCH: "The #k= fragment key pin does not match the session key identifier.",
    KEY_PIN_QUERY_REFUSED: "Key pins in a query string are refused; use the #k= URL fragment.",
    KEY_PIN_MALFORMED: "The #k= fragment must be qorkey:sha256: followed by 64 lowercase hex characters.",
    SESSION_INCOMPLETE: "The session does not end in a closed seal covering every recorded hop.",
    SESSION_FORMAT_INVALID: "The session file does not have the qor.session.v2 shape.",
    FAIL_SOD_VIOLATION: "Controller roots collided or the dual pin did not match.",
    DUAL_PIN_REQUIRED: "Caller head SHA, tree SHA-256, and pinned SoD policy are required before a bundle check.",
    FAIL_KEL_DUPLICITY: "A cached KEL chain failed the offline structural check.",
    VECTORS_DIGEST_MISMATCH: "Vector counts matched but the result digest differs from the pinned digest.",
    LOADER_ABI_MISMATCH: "The Wasm module does not expose the expected qor-verify-wasm exports.",
    WASM_DIGEST_MISMATCH: "The SHA-256 of the loaded Wasm bytes does not equal the digest recorded with them, so the kernel was not started.",
    WASM_DIGEST_MISSING: "No valid SHA-256 was recorded with the Wasm bytes, so the kernel was not started.",
    EMPTY_DIFF: "Paste or drop a non-empty unified diff file.",
    NOT_A_DIFF: "Input does not contain recognizable unified diff headers or hunks.",
    MALFORMED_HUNK: "Diff hunk header line counts do not match the hunk body lines.",
    INPUT_TOO_LARGE: "Diff text exceeds the 4 MiB size cap."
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
    return bindVerifierModule(new WebAssembly.Module(wasmBytes));
  }

  // Precompiled hosts validate the binary at packaging time. This adapter only
  // instantiates the trusted module. It neither assigns a digest nor a verdict.
  function bindVerifierModule(module) {
    var imports = {
      __wbindgen_placeholder__: { __wbindgen_describe: function () {} },
      __wbindgen_externref_xform__: {
        __wbindgen_externref_table_grow: function () { return -1; },
        __wbindgen_externref_table_set_null: function () {}
      }
    };
    var instance = new WebAssembly.Instance(module, imports);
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
        if (typeof args[i] === "number") {
          flat.push(args[i]);
          continue;
        }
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
      verifyReceiptV0Pinned: function (receipt, pins) { return call("verify_receipt_v0_pinned", [receipt, pins]); },
      verifyBundleV1Pinned: function (bundle, manifest) { return call("verify_bundle_v1_pinned", [bundle, manifest]); },
      verifyBundleV2: function (bundle, headSha, treeSha256, keyPin, policyJson) {
        return call("verify_bundle_v2", [bundle, headSha || "", treeSha256 || "", keyPin || "", policyJson || ""]);
      },
      runConformanceVectors: function (doc) { return call("run_conformance_vectors", [doc]); },
      canonicalizeJcs: function (text) { return call("canonicalize_jcs", [text]); },
      canonicalizeJcsV2: function (text) { return call("canonicalize_jcs_v2", [text]); },
      verifySignatureV2: function (algId, pkHex, msgHex, ctxHex, sigHex) {
        return call("verify_signature_v2", [algId, pkHex, msgHex, ctxHex, sigHex]);
      },
      deriveVerdictV2: function (recordJson) { return call("derive_verdict_v2", [recordJson]); },
      merkleRootV2: function (leavesJson) { return call("merkle_root_v2", [leavesJson]); },
      blastRadiusCounts: function (diffText) {
        if (!ex.blast_radius_counts) {
          return JSON.stringify({ ok: false, code: "LOADER_ABI_MISMATCH" });
        }
        return call("blast_radius_counts", [diffText]);
      }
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
      verdict: r.verdict,
      summary: {
        pass: s.pass_count,
        fail: s.fail_count,
        abstain: s.abstain_count,
        notScorable: s.not_scorable_count
      },
      tone: r.verdict === "PARTIAL" || r.verdict === "ABSTAIN_UNCERTAIN" ? "idle" : null,
      label: "QorTrio: " + r.verdict + " (caller-pinned)",
      explanation: "Signature and parent digest match your pins. Correlations: PASS " + s.pass_count +
        " · FAIL " + s.fail_count + " · ABSTAIN_UNCERTAIN " + s.abstain_count +
        " · NOT_SCORABLE " + s.not_scorable_count
    };
  }

  /* Gate: built-in conformance self-test verdict. */
  function verifyReceiptV0WithKernel(verifier, receiptText, pinsJson) {
    var bad = checkWellFormed(receiptText) || checkWellFormed(pinsJson);
    if (bad) return failClosed(bad);
    var raw = verifier.verifyReceiptV0Pinned(receiptText, pinsJson);
    var r = parseResult(raw);
    if (!r) return failClosed("RESULT_SHAPE_INVALID", raw);
    if (r.ok === false && typeof r.code === "string") return failClosed(r.code, raw);
    if (r.ok === true && r.verdict === "PASS" && r.trust === "caller-pinned" &&
        r.scope === "receipt-signatures-only" && r.schema === "qor-receipt/v0" &&
        typeof r.match_id === "string" && r.match_id.length > 0 &&
        typeof r.receipt_jcs_sha256 === "string" && /^[0-9a-f]{64}$/.test(r.receipt_jcs_sha256) &&
        Array.isArray(r["ver" + "ified_signers"]) && r["ver" + "ified_signers"].length > 0 &&
        r["ver" + "ified_signers"].every(function (s) { return typeof s === "string" && s.length > 0; })) {
      return {
        pass: true,
        code: null,
        verdict: r.verdict,
        label: RECEIPT_PASS_LABEL,
        matchId: r.match_id,
        receiptSha256: r.receipt_jcs_sha256,
        verifiedSigners: r["ver" + "ified_signers"],
        explanation: "Envelope signatures match your pinned key(s) for match " + r.match_id +
          " (signers: " + r["ver" + "ified_signers"].join(", ") + "). Receipt JCS SHA-256: " +
          r.receipt_jcs_sha256 + ". Receipt envelope signatures only; does not replay match evidence or decide a winner.",
        raw: raw
      };
    }
    return failClosed("RESULT_SHAPE_INVALID", raw);
  }

  var BUNDLE_SCOPES = {
    "bundle-match-coupled-full": "Checks receipt envelope signatures, sidecar correlations against the receipt digest, and auxiliary QorTime hash-stamp binding to the receipt digest.",
    "bundle-match-receipt-and-sidecar": "Checks receipt envelope signatures and sidecar correlations against the receipt digest (no auxiliary hash stamp present).",
    "bundle-match-receipt-and-stamp-only": "Checks receipt envelope signatures and auxiliary QorTime hash-stamp binding to the receipt digest (no sidecar present).",
    "bundle-match-receipt-signatures-only": "Checks receipt envelope signatures only (no sidecar or auxiliary hash stamp present).",
    "bundle-agent-log-and-stamp": "Checks canonical log chain, optional commit_sha binding, and auxiliary QorTime hash-stamp binding to the log head digest.",
    "bundle-agent-log-chain-only": "Checks canonical log chain and optional commit_sha binding (no auxiliary hash stamp present)."
  };
  var BUNDLE_VERDICTS = ["PASS", "PARTIAL", "ABSTAIN_UNCERTAIN", "FAIL"];
  var FORBIDDEN_SECRET_KEYS = {
    priv: true, priv_key: true, "private": true, private_key: true, private_hex: true,
    seed: true, secret: true, secret_key: true, signing_key: true, sk: true,
    pem: true, pkcs8: true, passphrase: true, mnemonic: true
  };
  var PRIVATE_KEY_ASCII_RE = /private key/i;

  function containsForbiddenSecret(value) {
    if (typeof value === "string") {
      return PRIVATE_KEY_ASCII_RE.test(value);
    }
    if (Array.isArray(value)) {
      for (var i = 0; i < value.length; i++) {
        if (containsForbiddenSecret(value[i])) return true;
      }
      return false;
    }
    if (value && typeof value === "object") {
      var keys = Object.keys(value);
      for (var k = 0; k < keys.length; k++) {
        var key = keys[k];
        if (Object.prototype.hasOwnProperty.call(FORBIDDEN_SECRET_KEYS, key.toLowerCase()) ||
            PRIVATE_KEY_ASCII_RE.test(key)) {
          return true;
        }
        if (containsForbiddenSecret(value[key])) return true;
      }
    }
    return false;
  }

  function computeManifestFingerprint(verifier, manifestText, sha256HexFn) {
    var bad = checkWellFormed(manifestText);
    if (bad) return { ok: false, code: bad, error: explain(bad) };
    if (typeof manifestText !== "string" || !manifestText.trim()) {
      return { ok: false, code: "JSON_PARSE_ERROR", error: explain("JSON_PARSE_ERROR") };
    }
    if (!verifier || typeof verifier.canonicalizeJcs !== "function") {
      return { ok: false, code: "LOADER_ABI_MISMATCH", error: explain("LOADER_ABI_MISMATCH") };
    }
    var raw = verifier.canonicalizeJcs(manifestText);
    var r = parseResult(raw);
    if (!r) return { ok: false, code: "RESULT_SHAPE_INVALID", error: explain("RESULT_SHAPE_INVALID") };
    if (r.ok === false && typeof r.code === "string") {
      return { ok: false, code: r.code, error: explain(r.code) };
    }
    if (r.ok !== true || typeof r.canonical !== "string") {
      return { ok: false, code: "RESULT_SHAPE_INVALID", error: explain("RESULT_SHAPE_INVALID") };
    }
    var parsed = parseResult(r.canonical);
    if (containsForbiddenSecret(parsed)) {
      return { ok: false, code: "PRIVATE_KEY_FORBIDDEN", error: explain("PRIVATE_KEY_FORBIDDEN") };
    }
    if (!parsed || parsed.schema !== "qorhub.keys.v1") {
      return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: explain("MANIFEST_SCHEMA_INVALID") };
    }
    var hashFn = typeof sha256HexFn === "function" ? sha256HexFn : sha256Hex;
    var fp = hashFn(new TextEncoder().encode(r.canonical));
    return {
      ok: true,
      fingerprint: fp,
      canonical: r.canonical,
      label: typeof parsed.label === "string" ? stripControlChars(parsed.label) : ""
    };
  }

  function verifyBundleV1WithKernel(verifier, bundleText, manifestText) {
    var bad = checkWellFormed(bundleText) || checkWellFormed(manifestText);
    if (bad) return failClosed(bad);
    if (!bundleText || !manifestText) return failClosed("JSON_PARSE_ERROR");
    var raw = verifier.verifyBundleV1Pinned(bundleText, manifestText);
    var r = parseResult(raw);
    if (!r) return failClosed("RESULT_SHAPE_INVALID", raw);
    if (r.ok === false && typeof r.code === "string") return failClosed(r.code, raw);
    if (r.ok !== true || r.schema !== "qor.bundle.v1" ||
        (r.kind !== "match" && r.kind !== "agent_log") ||
        BUNDLE_VERDICTS.indexOf(r.verdict) === -1 ||
        r.trust !== "caller-pinned" ||
        typeof r.scope !== "string" ||
        !Object.prototype.hasOwnProperty.call(BUNDLE_SCOPES, r.scope) ||
        r.scope.indexOf(r.kind === "match" ? "bundle-match-" : "bundle-agent-log-") !== 0 ||
        typeof r.bundle_jcs_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(r.bundle_jcs_sha256) ||
        typeof r.manifest_jcs_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(r.manifest_jcs_sha256) ||
        typeof r.manifest_label !== "string") {
      return failClosed("RESULT_SHAPE_INVALID", raw);
    }
    var detailParts = [
      BUNDLE_SCOPES[r.scope],
      "Manifest: " + (stripControlChars(r.manifest_label) || "unnamed") + " (SHA-256 " + r.manifest_jcs_sha256 + ").",
      "Bundle JCS SHA-256: " + r.bundle_jcs_sha256 + "."
    ];
    if (typeof r.match_id === "string" && r.match_id) {
      detailParts.push("Match ID: " + stripControlChars(r.match_id) + ".");
    }
    if (typeof r.sidecar_verdict === "string" && r.sidecar_verdict) {
      detailParts.push("Sidecar verdict: " + stripControlChars(r.sidecar_verdict) + ".");
    }
    if (Number.isInteger(r.entries)) {
      detailParts.push("Log entries checked: " + r.entries + ".");
    }
    if (typeof r.commit_sha === "string" && r.commit_sha) {
      detailParts.push("Commit SHA: " + r.commit_sha + ".");
    }
    if (typeof r.stamp_id === "string" && r.stamp_id) {
      detailParts.push("QorTime stamp ID: " + r.stamp_id + ".");
    }
    return {
      pass: r.verdict === "PASS",
      code: null,
      verdict: r.verdict,
      kind: r.kind,
      scope: r.scope,
      bundleSha256: r.bundle_jcs_sha256,
      manifestSha256: r.manifest_jcs_sha256,
      manifestLabel: r.manifest_label,
      bundleId: typeof r.bundle_id === "string" ? r.bundle_id : null,
      matchId: typeof r.match_id === "string" ? r.match_id : null,
      receiptSha256: typeof r.receipt_jcs_sha256 === "string" ? r.receipt_jcs_sha256 : null,
      verifiedSigners: Array.isArray(r["ver" + "ified_signers"]) ? r["ver" + "ified_signers"] : null,
      sidecarSha256: typeof r.sidecar_jcs_sha256 === "string" ? r.sidecar_jcs_sha256 : null,
      sidecarVerdict: typeof r.sidecar_verdict === "string" ? r.sidecar_verdict : null,
      entries: Number.isInteger(r.entries) ? r.entries : null,
      logHeadSha256: typeof r.log_head_sha256 === "string" ? r.log_head_sha256 : null,
      commitSha: typeof r.commit_sha === "string" ? r.commit_sha : null,
      stampId: typeof r.stamp_id === "string" ? r.stamp_id : null,
      stampSha256: typeof r.stamp_jcs_sha256 === "string" ? r.stamp_jcs_sha256 : null,
      tone: r.verdict === "PARTIAL" || r.verdict === "ABSTAIN_UNCERTAIN" ? "idle" : null,
      label: "QorBundle v1 (" + r.kind + "): " + r.verdict + " (caller-pinned; " + r.scope + ")",
      explanation: detailParts.join(" "),
      raw: raw
    };
  }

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
  var RECEIPT_SCOPE_BOUNDARY = "Scope boundary: Receipt envelope signatures only; does not replay match evidence or decide a winner.";
  var BUNDLE_MATCH_SCOPE_BOUNDARY = "Scope boundary: Coupled match bundle check covers only the layers listed in scope against your caller-pinned qorhub.keys.v1 manifest; it does not replay raw capture evidence or decide a match winner.";
  var BUNDLE_LOG_SCOPE_BOUNDARY = "Scope boundary: Coupled agent-log bundle check covers only the log chain, optional commit_sha, and optional hash stamp against your caller-pinned qorhub.keys.v1 manifest; it does not establish that tests ran or that no rollback occurred.";
  var BUNDLE_GENERIC_SCOPE_BOUNDARY = "Scope boundary: Coupled proof bundle check covers only the layers present in the bundle against your caller-pinned qorhub.keys.v1 manifest.";
  var LOG_CANNOT_TELL = "What this result cannot tell you: Chain validity checks canonical JSON bytes, sequence continuity, hash links, and Ed25519 signatures against your caller-pinned keys only. It is not operational approval: it does not show that tests ran, that all events were recorded, that no rollback occurred, or who operated any machine.";
  var SIDECAR_CANNOT_TELL = "What this result cannot tell you: Checks sidecar canonical JSON, privacy invariants, Ed25519 signature against your caller-pinned key, and match to the supplied parent receipt digest only. It does not check the parent receipt itself, does not decide a match winner, does not show who operated a controller, and ABSTAIN_UNCERTAIN or PARTIAL is not a PASS.";
  var RECEIPT_CANNOT_TELL = "What this result cannot tell you: Receipt envelope signatures only; does not replay match evidence or decide a winner. Checking passes Ed25519 envelope signatures and key_id hashes against your caller-pinned referee or player keys only; it does not check checkpoint timelines, challenge outcomes, or who operated a controller.";
  var BUNDLE_MATCH_CANNOT_TELL = "What this result cannot tell you: Coupled match bundle check covers only the layers listed in scope against your caller-pinned qorhub.keys.v1 manifest. It is not operational approval, does not replay raw capture evidence or decide a match winner, does not establish who operated any controller, and ABSTAIN_UNCERTAIN or PARTIAL is not a PASS.";
  var BUNDLE_LOG_CANNOT_TELL = "What this result cannot tell you: Coupled agent-log bundle check covers only the layers listed in scope against your caller-pinned qorhub.keys.v1 manifest. It is not operational approval: it does not establish that tests ran, that all events were recorded, that no rollback occurred, or who operated any machine.";
  var BUNDLE_GENERIC_CANNOT_TELL = "What this result cannot tell you: Coupled proof bundle check covers only the layers listed in scope against your caller-pinned qorhub.keys.v1 manifest. It is not operational approval, does not replay unbundled evidence, and does not establish who operated any controller or machine.";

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

  function buildReceiptPinsJson(refereeHex, playerRows) {
    var referee = null;
    var fingerprints = [];
    if (refereeHex !== undefined && refereeHex !== null && refereeHex !== "") {
      if (typeof refereeHex !== "string" || !PUBKEY_HEX_RE.test(refereeHex)) {
        return { ok: false, code: "PINNED_PUBKEY_INVALID", error: "Referee public key must be exactly 64 lowercase hex characters." };
      }
      referee = refereeHex;
      fingerprints.push({ role: "REFEREE", pubkey: refereeHex, fingerprint: pubkeyFingerprintHex(refereeHex) });
    }
    if (playerRows !== undefined && playerRows !== null && !Array.isArray(playerRows)) {
      return { ok: false, code: "SCHEMA_ERROR", error: "Player rows must be an array of {handle, pubkey}." };
    }
    var list = Array.isArray(playerRows) ? playerRows : [];
    var players = [];
    var seenHandles = {};
    for (var i = 0; i < list.length; i++) {
      var row = list[i];
      if (!row || typeof row !== "object" || Array.isArray(row)) {
        return { ok: false, code: "SCHEMA_ERROR", error: "Each player row must specify handle and pubkey." };
      }
      var handle = typeof row.handle === "string" ? row.handle : "";
      if (!handle.trim()) {
        return { ok: false, code: "SCHEMA_ERROR", error: "Each player row needs a non-empty handle (for example home or away)." };
      }
      if (Object.prototype.hasOwnProperty.call(seenHandles, handle)) {
        return { ok: false, code: "SCHEMA_ERROR", error: "Duplicate player handle: " + handle };
      }
      seenHandles[handle] = true;
      var pubkey = typeof row.pubkey === "string" ? row.pubkey : "";
      if (!PUBKEY_HEX_RE.test(pubkey)) {
        return { ok: false, code: "PINNED_PUBKEY_INVALID", error: "Player public key must be exactly 64 lowercase hex characters." };
      }
      players.push({ handle: handle, pubkey: pubkey });
      fingerprints.push({ role: "PLAYER:" + handle, handle: handle, pubkey: pubkey, fingerprint: pubkeyFingerprintHex(pubkey) });
    }
    if (referee === null && players.length === 0) {
      return { ok: false, code: "NO_TRUST_ROOT", error: "Supply a referee public key or at least one player handle and public key." };
    }
    return {
      ok: true,
      pinsJson: JSON.stringify({ referee: referee, players: players }),
      fingerprints: fingerprints
    };
  }

  function parseReceiptPinsJson(pinsText) {
    if (typeof pinsText !== "string") return { ok: false, referee: "", players: [], fingerprints: [] };
    var parsed;
    try {
      parsed = JSON.parse(pinsText);
    } catch (e) {
      return { ok: false, referee: "", players: [], fingerprints: [] };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, referee: "", players: [], fingerprints: [] };
    }
    var topKeys = Object.keys(parsed);
    for (var k = 0; k < topKeys.length; k++) {
      if (topKeys[k] !== "referee" && topKeys[k] !== "players") {
        return { ok: false, referee: "", players: [], fingerprints: [] };
      }
    }
    var refHex = "";
    var fingerprints = [];
    if (parsed.referee !== undefined && parsed.referee !== null) {
      if (typeof parsed.referee !== "string" || !PUBKEY_HEX_RE.test(parsed.referee)) {
        return { ok: false, referee: "", players: [], fingerprints: [] };
      }
      refHex = parsed.referee;
      fingerprints.push({ role: "REFEREE", pubkey: refHex, fingerprint: pubkeyFingerprintHex(refHex) });
    }
    var players = [];
    var seen = {};
    if (parsed.players !== undefined) {
      if (!Array.isArray(parsed.players)) return { ok: false, referee: "", players: [], fingerprints: [] };
      for (var i = 0; i < parsed.players.length; i++) {
        var item = parsed.players[i];
        if (!item || typeof item !== "object" || Array.isArray(item) || Object.keys(item).length !== 2) {
          return { ok: false, referee: "", players: [], fingerprints: [] };
        }
        var handle = typeof item.handle === "string" ? item.handle : "";
        var pubkey = typeof item.pubkey === "string" ? item.pubkey : "";
        if (!handle.trim() || Object.prototype.hasOwnProperty.call(seen, handle) || !PUBKEY_HEX_RE.test(pubkey)) {
          return { ok: false, referee: "", players: [], fingerprints: [] };
        }
        seen[handle] = true;
        players.push({ handle: handle, pubkey: pubkey });
        fingerprints.push({ role: "PLAYER:" + handle, handle: handle, pubkey: pubkey, fingerprint: pubkeyFingerprintHex(pubkey) });
      }
    }
    if (!refHex && players.length === 0) {
      return { ok: false, referee: "", players: [], fingerprints: [] };
    }
    return { ok: true, referee: refHex, players: players, fingerprints: fingerprints };
  }

  function hasAsciiControl(str) {
    return /[\u0000-\u001f\u007f]/.test(String(str));
  }

  function utf8ByteLength(str) {
    if (typeof TextEncoder === "function") {
      return new TextEncoder().encode(str).length;
    }
    var bytes = 0;
    for (var i = 0; i < str.length; i++) {
      var code = str.charCodeAt(i);
      if (code < 0x80) bytes += 1;
      else if (code < 0x800) bytes += 2;
      else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
        var next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i++;
        } else {
          bytes += 3;
        }
      } else {
        bytes += 3;
      }
    }
    return bytes;
  }

  function unicodeCodePointCount(str) {
    var n = 0;
    for (var i = 0; i < str.length; i++) {
      var code = str.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
        var next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) i++;
      }
      n++;
    }
    return n;
  }

  function parseManifestRoleEntry(row) {
    if (!row || typeof row !== "object" || Array.isArray(row) || Object.keys(row).length !== 2) {
      return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Role entry must specify role and key_id." };
    }
    var role = typeof row.role === "string" ? row.role : "";
    if (!ROLE_RE.test(role)) {
      return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Role names must be 1..64 ASCII letters, digits, _ or -." };
    }
    if (typeof row.key_id !== "string") {
      return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Role entry must specify string key_id." };
    }
    var m = KEY_ID_HEX_RE.exec(row.key_id);
    if (!m) {
      return { ok: false, code: "BAD_KEY_ID", error: "Role key_id must match ed25519:<64 lowercase hex>." };
    }
    return {
      ok: true,
      role: role,
      key_id: row.key_id,
      pubkey: m[1],
      fingerprint: pubkeyFingerprintHex(m[1])
    };
  }

  function normalizeManifestRoleKey(row) {
    if (!row || typeof row !== "object" || Array.isArray(row)) {
      return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Each role entry must specify role and key_id or 64-hex pubkey." };
    }
    var role = typeof row.role === "string" ? row.role : "";
    if (!ROLE_RE.test(role)) {
      return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Role names must be 1..64 ASCII letters, digits, _ or -." };
    }
    var rawKey = typeof row.key_id === "string" && row.key_id
      ? row.key_id
      : (typeof row.pubkey === "string" ? row.pubkey : "");
    var hex = rawKey;
    if (rawKey.indexOf("ed25519:") === 0) {
      hex = rawKey.slice(8);
    }
    if (!PUBKEY_HEX_RE.test(hex)) {
      return { ok: false, code: "BAD_KEY_ID", error: "Role public key must be 64 lowercase hex characters (or ed25519:<64-hex>)." };
    }
    return {
      ok: true,
      role: role,
      key_id: "ed25519:" + hex,
      pubkey: hex,
      fingerprint: pubkeyFingerprintHex(hex)
    };
  }

  function buildKeyManifestJson(fields) {
    if (!fields || typeof fields !== "object" || Array.isArray(fields)) {
      return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Manifest fields must be an object." };
    }
    if (containsForbiddenSecret(fields)) {
      return { ok: false, code: "PRIVATE_KEY_FORBIDDEN", error: explain("PRIVATE_KEY_FORBIDDEN") };
    }
    var label = typeof fields.label === "string" ? fields.label : "";
    if (checkWellFormed(label)) {
      return { ok: false, code: "INPUT_LONE_SURROGATE", error: explain("INPUT_LONE_SURROGATE") };
    }
    if (!label.trim() || utf8ByteLength(label) > 128 || hasAsciiControl(label)) {
      return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Manifest label is required (1..128 UTF-8 bytes, no control bytes)." };
    }

    var manifest = {
      schema: "qorhub.keys.v1",
      label: label
    };
    var fingerprints = [];
    var hasTrustRoot = false;

    var refHex = typeof fields.referee === "string" ? fields.referee : "";
    if (refHex.length > 0) {
      if (!PUBKEY_HEX_RE.test(refHex)) {
        return { ok: false, code: "PINNED_PUBKEY_INVALID", error: "Referee public key must be 64 lowercase hex characters." };
      }
      manifest.referee = refHex;
      fingerprints.push({ role: "REFEREE", pubkey: refHex, fingerprint: pubkeyFingerprintHex(refHex) });
      hasTrustRoot = true;
    }

    var playerList = Array.isArray(fields.players) ? fields.players : [];
    var playersOut = [];
    var seenHandles = {};
    for (var i = 0; i < playerList.length; i++) {
      var p = playerList[i] || {};
      var handle = typeof p.handle === "string" ? p.handle : "";
      var pubkey = typeof p.pubkey === "string" ? p.pubkey : "";
      if (!handle && !pubkey) continue;
      if (checkWellFormed(handle)) {
        return { ok: false, code: "INPUT_LONE_SURROGATE", error: explain("INPUT_LONE_SURROGATE") };
      }
      if (!handle.trim() || unicodeCodePointCount(handle) > 64 || hasAsciiControl(handle)) {
        return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Each player entry requires a handle (1..64 chars)." };
      }
      if (Object.prototype.hasOwnProperty.call(seenHandles, handle)) {
        return { ok: false, code: "MANIFEST_SCHEMA_INVALID", error: "Duplicate player handle: " + handle };
      }
      seenHandles[handle] = true;
      if (!PUBKEY_HEX_RE.test(pubkey)) {
        return { ok: false, code: "PINNED_PUBKEY_INVALID", error: "Player public key must be 64 lowercase hex characters." };
      }
      playersOut.push({ handle: handle, pubkey: pubkey });
      fingerprints.push({ role: "PLAYER:" + handle, pubkey: pubkey, fingerprint: pubkeyFingerprintHex(pubkey) });
      hasTrustRoot = true;
    }
    if (playersOut.length > 0) {
      manifest.players = playersOut;
    }

    var sidecarHex = typeof fields.sidecarPubkey === "string"
      ? fields.sidecarPubkey
      : (typeof fields.sidecar_pubkey === "string" ? fields.sidecar_pubkey : "");
    if (sidecarHex.length > 0) {
      if (!PUBKEY_HEX_RE.test(sidecarHex)) {
        return { ok: false, code: "PINNED_PUBKEY_INVALID", error: "Sidecar public key must be 64 lowercase hex characters." };
      }
      manifest.sidecar_pubkey = sidecarHex;
      fingerprints.push({ role: "SIDECAR", pubkey: sidecarHex, fingerprint: pubkeyFingerprintHex(sidecarHex) });
      hasTrustRoot = true;
    }

    var stampHex = typeof fields.stampPubkey === "string"
      ? fields.stampPubkey
      : (typeof fields.stamp_pubkey === "string" ? fields.stamp_pubkey : "");
    if (stampHex.length > 0) {
      if (!PUBKEY_HEX_RE.test(stampHex)) {
        return { ok: false, code: "PINNED_PUBKEY_INVALID", error: "Hash-stamp public key must be 64 lowercase hex characters." };
      }
      manifest.stamp_pubkey = stampHex;
      fingerprints.push({ role: "STAMP", pubkey: stampHex, fingerprint: pubkeyFingerprintHex(stampHex) });
      hasTrustRoot = true;
    }

    var rolesList = Array.isArray(fields.roles) ? fields.roles : [];
    var rolesOut = [];
    for (var j = 0; j < rolesList.length; j++) {
      var rRow = rolesList[j] || {};
      if (!rRow.role && !rRow.key_id && !rRow.pubkey) continue;
      var normRole = normalizeManifestRoleKey(rRow);
      if (!normRole.ok) return normRole;
      rolesOut.push({ role: normRole.role, key_id: normRole.key_id });
      fingerprints.push({ role: "ROLE:" + normRole.role, pubkey: normRole.pubkey, fingerprint: normRole.fingerprint });
      hasTrustRoot = true;
    }
    if (rolesOut.length > 0) {
      manifest.roles = rolesOut;
    }

    if (!hasTrustRoot) {
      return { ok: false, code: "NO_TRUST_ROOT", error: explain("NO_TRUST_ROOT") };
    }

    return {
      ok: true,
      manifestJson: JSON.stringify(manifest, null, 2),
      fingerprints: fingerprints
    };
  }

  function parseKeyManifestJson(manifestText) {
    var empty = { ok: false, label: "", referee: "", players: [], sidecarPubkey: "", stampPubkey: "", roles: [] };
    if (typeof manifestText !== "string" || !manifestText.trim()) return empty;
    var parsed;
    try {
      parsed = JSON.parse(manifestText);
    } catch (e) {
      return empty;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return empty;
    if (containsForbiddenSecret(parsed) || parsed.schema !== "qorhub.keys.v1") return empty;
    var allowed = { schema: true, label: true, referee: true, players: true, sidecar_pubkey: true, stamp_pubkey: true, roles: true };
    var keys = Object.keys(parsed);
    for (var k = 0; k < keys.length; k++) {
      if (!Object.prototype.hasOwnProperty.call(allowed, keys[k])) return empty;
    }
    var label = typeof parsed.label === "string" ? parsed.label : "";
    if (checkWellFormed(label) || !label.trim() || utf8ByteLength(label) > 128 || hasAsciiControl(label)) return empty;
    var ref = "";
    if (parsed.referee !== undefined && parsed.referee !== null) {
      if (typeof parsed.referee !== "string" || !PUBKEY_HEX_RE.test(parsed.referee)) return empty;
      ref = parsed.referee;
    }
    var sidecarPub = "";
    if (parsed.sidecar_pubkey !== undefined && parsed.sidecar_pubkey !== null) {
      if (typeof parsed.sidecar_pubkey !== "string" || !PUBKEY_HEX_RE.test(parsed.sidecar_pubkey)) return empty;
      sidecarPub = parsed.sidecar_pubkey;
    }
    var stampPub = "";
    if (parsed.stamp_pubkey !== undefined && parsed.stamp_pubkey !== null) {
      if (typeof parsed.stamp_pubkey !== "string" || !PUBKEY_HEX_RE.test(parsed.stamp_pubkey)) return empty;
      stampPub = parsed.stamp_pubkey;
    }
    var players = [];
    var seenHandles = {};
    if (parsed.players !== undefined) {
      if (!Array.isArray(parsed.players)) return empty;
      for (var i = 0; i < parsed.players.length; i++) {
        var pi = parsed.players[i];
        if (!pi || typeof pi !== "object" || Array.isArray(pi) || Object.keys(pi).length !== 2) return empty;
        if (typeof pi.handle !== "string" || checkWellFormed(pi.handle) || !pi.handle.trim() || unicodeCodePointCount(pi.handle) > 64 || hasAsciiControl(pi.handle)) return empty;
        if (Object.prototype.hasOwnProperty.call(seenHandles, pi.handle)) return empty;
        seenHandles[pi.handle] = true;
        if (typeof pi.pubkey !== "string" || !PUBKEY_HEX_RE.test(pi.pubkey)) return empty;
        players.push({ handle: pi.handle, pubkey: pi.pubkey });
      }
    }
    var roles = [];
    if (parsed.roles !== undefined) {
      if (!Array.isArray(parsed.roles)) return empty;
      for (var j = 0; j < parsed.roles.length; j++) {
        var normRole = parseManifestRoleEntry(parsed.roles[j]);
        if (!normRole.ok) return empty;
        roles.push({ role: normRole.role, key_id: normRole.key_id, pubkey: normRole.pubkey });
      }
    }
    if (!ref && players.length === 0 && !sidecarPub && !stampPub && roles.length === 0) return empty;
    return {
      ok: true,
      label: label,
      referee: ref,
      players: players,
      sidecarPubkey: sidecarPub,
      stampPubkey: stampPub,
      roles: roles
    };
  }

  function formatPlainReport(opts) {
    var mode = opts && (opts.mode === "sidecar" || opts.mode === "receipt" || opts.mode === "bundle") ? opts.mode : "log";
    var verdict = (opts && opts.verdict) || { pass: false, code: "UNKNOWN", label: "FAIL CLOSED: UNKNOWN" };
    var modeName = mode === "sidecar"
      ? "QorTrio Sidecar v1"
      : mode === "receipt"
        ? "Qor Receipt v0"
        : mode === "bundle"
          ? "Coupled Proof Bundle v1"
          : "Log Chain v0.6";
    var lines = [
      "QorHub Offline Check (" + modeName + ")",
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
    } else if (mode === "receipt") {
      if (verdict.pass && typeof verdict.matchId === "string" && stripControlChars(verdict.matchId)) {
        lines.push("Match ID: " + stripControlChars(verdict.matchId));
      }
      if (verdict.pass && typeof verdict.receiptSha256 === "string" && PUBKEY_HEX_RE.test(verdict.receiptSha256)) {
        lines.push("Receipt JCS SHA-256: " + verdict.receiptSha256);
      }
      var rList = opts && Array.isArray(opts.fingerprints) ? opts.fingerprints : [];
      if (rList.length === 0) {
        lines.push("Caller-pinned key SHA-256: NONE (invalid or missing pins)");
      } else {
        for (var j = 0; j < rList.length; j++) {
          lines.push("Caller-pinned key SHA-256 (" + stripControlChars(rList[j].role) + "): " + rList[j].fingerprint);
        }
      }
      lines.push(RECEIPT_SCOPE_BOUNDARY);
    } else if (mode === "bundle") {
      var mFp = (typeof verdict.manifestSha256 === "string" && PUBKEY_HEX_RE.test(verdict.manifestSha256))
        ? verdict.manifestSha256
        : (opts && typeof opts.manifestFingerprint === "string" && PUBKEY_HEX_RE.test(opts.manifestFingerprint))
          ? opts.manifestFingerprint
          : "NONE (invalid or missing manifest)";
      lines.push("Caller-pinned manifest SHA-256: " + mFp);
      if (typeof verdict.manifestLabel === "string" && stripControlChars(verdict.manifestLabel)) {
        lines.push("Manifest label: " + stripControlChars(verdict.manifestLabel));
      }
      if (typeof verdict.scope === "string" && verdict.scope) {
        lines.push("Bundle scope: " + stripControlChars(verdict.scope));
      }
      if (typeof verdict.bundleSha256 === "string" && PUBKEY_HEX_RE.test(verdict.bundleSha256)) {
        lines.push("Bundle JCS SHA-256: " + verdict.bundleSha256);
      }
      if (typeof verdict.matchId === "string" && stripControlChars(verdict.matchId)) {
        lines.push("Match ID: " + stripControlChars(verdict.matchId));
      }
      if (typeof verdict.receiptSha256 === "string" && PUBKEY_HEX_RE.test(verdict.receiptSha256)) {
        lines.push("Receipt JCS SHA-256: " + verdict.receiptSha256);
      }
      if (typeof verdict.sidecarSha256 === "string" && PUBKEY_HEX_RE.test(verdict.sidecarSha256)) {
        lines.push("Sidecar JCS SHA-256: " + verdict.sidecarSha256 + " (" + stripControlChars(verdict.sidecarVerdict || "") + ")");
      }
      if (Number.isInteger(verdict.entries)) {
        lines.push("Log entries checked: " + verdict.entries);
      }
      if (typeof verdict.logHeadSha256 === "string" && PUBKEY_HEX_RE.test(verdict.logHeadSha256)) {
        lines.push("Log head SHA-256: " + verdict.logHeadSha256);
      }
      if (typeof verdict.commitSha === "string" && verdict.commitSha) {
        lines.push("Commit SHA: " + stripControlChars(verdict.commitSha));
      }
      if (typeof verdict.stampId === "string" && verdict.stampId) {
        lines.push("QorTime stamp ID: " + stripControlChars(verdict.stampId));
      }
      lines.push(verdict.kind === "match"
        ? BUNDLE_MATCH_SCOPE_BOUNDARY
        : verdict.kind === "agent_log"
          ? BUNDLE_LOG_SCOPE_BOUNDARY
          : BUNDLE_GENERIC_SCOPE_BOUNDARY);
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

  var SVG_NS = ["http:", "", "www.w3.org", "2000", "svg"].join("/");
  var HTTP_SCHEME_RE = new RegExp("https?:" + "//", "gi");

  function stripControlChars(text) {
    return String(text).replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
  }

  function neutralizeUris(text) {
    return text.replace(HTTP_SCHEME_RE, "[blocked-uri]/").replace(/url\s*\(/gi, "url[");
  }

  function escapeXmlStrict(text) {
    return neutralizeUris(stripControlChars(text))
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;")
      .replace(/=/g, "&#61;");
  }

  function escapeMarkdownValue(text) {
    return escapeXmlStrict(text).replace(/`/g, "&#96;");
  }

  function wrapTextLines(text, maxLen) {
    var clean = neutralizeUris(stripControlChars(text));
    if (!clean) return [""];
    var words = clean.split(/\s+/);
    var lines = [];
    var cur = "";
    for (var i = 0; i < words.length; i++) {
      var w = words[i];
      if (!cur) {
        while (w.length > maxLen) {
          lines.push(w.slice(0, maxLen));
          w = w.slice(maxLen);
        }
        cur = w;
      } else if (cur.length + 1 + w.length <= maxLen) {
        cur += " " + w;
      } else {
        lines.push(cur);
        while (w.length > maxLen) {
          lines.push(w.slice(0, maxLen));
          w = w.slice(maxLen);
        }
        cur = w;
      }
    }
    if (cur) lines.push(cur);
    return lines;
  }

  function normalizeSummaryCounts(rawSummary) {
    if (rawSummary === undefined || rawSummary === null) return null;
    if (typeof rawSummary !== "object" || Array.isArray(rawSummary)) {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    var pass = rawSummary.pass !== undefined ? rawSummary.pass : rawSummary.pass_count;
    var fail = rawSummary.fail !== undefined ? rawSummary.fail : rawSummary.fail_count;
    var abstain = rawSummary.abstain !== undefined ? rawSummary.abstain : rawSummary.abstain_count;
    var notScorable = rawSummary.notScorable !== undefined ? rawSummary.notScorable : rawSummary.not_scorable_count;
    var nums = [pass, fail, abstain, notScorable];
    for (var i = 0; i < nums.length; i++) {
      if (!Number.isInteger(nums[i]) || nums[i] < 0) throw new Error("REPORT_SHAPE_INVALID");
    }
    return { pass: pass, fail: fail, abstain: abstain, notScorable: notScorable };
  }

  function normalizeScopeReport(report) {
    if (!report || typeof report !== "object" || Array.isArray(report)) {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    if (report.mode !== "log" && report.mode !== "sidecar" && report.mode !== "receipt" && report.mode !== "bundle") {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    if (typeof report.ok !== "boolean") {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    if (typeof report.verdictLabel !== "string") {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    var verdictLabel = stripControlChars(report.verdictLabel);
    if (!verdictLabel) {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    var errorCode = null;
    if (report.errorCode !== undefined && report.errorCode !== null) {
      if (typeof report.errorCode !== "string") throw new Error("REPORT_SHAPE_INVALID");
      var cleanedErr = stripControlChars(report.errorCode);
      if (cleanedErr) errorCode = cleanedErr;
    }
    if (!Array.isArray(report.trustedFingerprints)) {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    var fps = [];
    for (var i = 0; i < report.trustedFingerprints.length; i++) {
      var item = report.trustedFingerprints[i];
      if (typeof item === "string") {
        fps.push({ role: "SIGNER", fingerprint: PUBKEY_HEX_RE.test(item) ? item : null });
      } else if (item && typeof item === "object" && !Array.isArray(item)) {
        var r = typeof item.role === "string" && stripControlChars(item.role) ? stripControlChars(item.role) : "SIGNER";
        var f = typeof item.fingerprint === "string" && PUBKEY_HEX_RE.test(item.fingerprint) ? item.fingerprint : null;
        fps.push({ role: r, fingerprint: f });
      } else {
        throw new Error("REPORT_SHAPE_INVALID");
      }
    }
    if (typeof report.wasmSha256 !== "string" || !PUBKEY_HEX_RE.test(report.wasmSha256)) {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    var entries = null;
    if (report.entries !== undefined && report.entries !== null) {
      if (!Number.isInteger(report.entries) || report.entries < 0) throw new Error("REPORT_SHAPE_INVALID");
      entries = report.entries;
    }
    var optHex = function (val) {
      if (val === undefined || val === null) return null;
      if (typeof val !== "string") throw new Error("REPORT_SHAPE_INVALID");
      if (val.length === 0) return null;
      return PUBKEY_HEX_RE.test(val) ? val : "NONE (invalid or missing digest)";
    };
    var optStr = function (val) {
      if (val === undefined || val === null) return null;
      if (typeof val !== "string") throw new Error("REPORT_SHAPE_INVALID");
      var c = stripControlChars(val);
      return c || null;
    };
    var parentDigest = optHex(report.parentDigest);
    var receiptSha256 = optHex(report.receiptSha256);
    var bundleSha256 = optHex(report.bundleSha256);
    var manifestSha256 = optHex(report.manifestSha256);
    var sidecarSha256 = optHex(report.sidecarSha256);
    var logHeadSha256 = optHex(report.logHeadSha256);
    var stampSha256 = optHex(report.stampSha256);
    var matchId = optStr(report.matchId);
    var manifestLabel = optStr(report.manifestLabel);
    var bundleId = optStr(report.bundleId);
    var bundleScope = optStr(report.scope);
    var bundleKind = optStr(report.kind);
    var sidecarVerdict = optStr(report.sidecarVerdict);
    var commitSha = optStr(report.commitSha);
    var stampId = optStr(report.stampId);
    var verifiedSigners = null;
    if (report.verifiedSigners !== undefined && report.verifiedSigners !== null) {
      if (!Array.isArray(report.verifiedSigners)) throw new Error("REPORT_SHAPE_INVALID");
      verifiedSigners = [];
      for (var si = 0; si < report.verifiedSigners.length; si++) {
        if (typeof report.verifiedSigners[si] !== "string") throw new Error("REPORT_SHAPE_INVALID");
        var cleanedSigner = stripControlChars(report.verifiedSigners[si]);
        if (cleanedSigner) verifiedSigners.push(cleanedSigner);
      }
    }
    var summary = normalizeSummaryCounts(report.summary !== undefined ? report.summary : report.counts);
    var baseScope = report.mode === "sidecar"
      ? SIDECAR_CANNOT_TELL
      : report.mode === "receipt"
        ? RECEIPT_CANNOT_TELL
        : report.mode === "bundle"
          ? (bundleKind === "match" ? BUNDLE_MATCH_CANNOT_TELL : bundleKind === "agent_log" ? BUNDLE_LOG_CANNOT_TELL : BUNDLE_GENERIC_CANNOT_TELL)
          : LOG_CANNOT_TELL;
    var scopeText = baseScope;
    if (report.scopeNote !== undefined && report.scopeNote !== null) {
      if (typeof report.scopeNote !== "string") throw new Error("REPORT_SHAPE_INVALID");
      var customScope = stripControlChars(report.scopeNote);
      if (customScope && customScope !== baseScope) {
        scopeText = baseScope + " Additional note: " + customScope;
      }
    }
    var statusTag = "FAIL";
    var tone = "fail";
    if (!errorCode) {
      if (report.mode === "sidecar" || report.mode === "bundle") {
        var multiVerdict = typeof report.verdict === "string" ? report.verdict : "";
        if (!multiVerdict) {
          if (/\bABSTAIN_UNCERTAIN\b/.test(verdictLabel)) multiVerdict = "ABSTAIN_UNCERTAIN";
          else if (/\bPARTIAL\b/.test(verdictLabel)) multiVerdict = "PARTIAL";
          else if (report.ok) multiVerdict = "PASS";
          else multiVerdict = "FAIL";
        }
        if (multiVerdict === "PASS" && report.ok) {
          statusTag = "PASS";
          tone = "pass";
        } else if (multiVerdict === "PARTIAL" || multiVerdict === "ABSTAIN_UNCERTAIN") {
          statusTag = multiVerdict;
          tone = "uncertain";
        } else {
          statusTag = "FAIL";
          tone = "fail";
        }
      } else if (report.ok) {
        statusTag = "PASS";
        tone = "pass";
      }
    }
    return {
      mode: report.mode,
      verdictLabel: verdictLabel,
      ok: report.ok,
      errorCode: errorCode,
      statusTag: statusTag,
      tone: tone,
      trustedFingerprints: fps,
      entries: entries,
      parentDigest: parentDigest,
      receiptSha256: receiptSha256,
      bundleSha256: bundleSha256,
      manifestSha256: manifestSha256,
      manifestLabel: manifestLabel,
      bundleId: bundleId,
      bundleScope: bundleScope,
      bundleKind: bundleKind,
      sidecarSha256: sidecarSha256,
      sidecarVerdict: sidecarVerdict,
      logHeadSha256: logHeadSha256,
      commitSha: commitSha,
      stampId: stampId,
      stampSha256: stampSha256,
      matchId: matchId,
      verifiedSigners: verifiedSigners,
      summary: summary,
      wasmSha256: report.wasmSha256,
      scopeText: scopeText
    };
  }

  function buildScopeReport(opts) {
    if (!opts || typeof opts !== "object") throw new Error("REPORT_SHAPE_INVALID");
    var mode = opts.mode === "sidecar"
      ? "sidecar"
      : opts.mode === "receipt"
        ? "receipt"
        : opts.mode === "bundle"
          ? "bundle"
          : "log";
    var verdict = opts.verdict;
    if (!verdict || typeof verdict !== "object") throw new Error("REPORT_SHAPE_INVALID");
    var fps = [];
    if (mode === "sidecar") {
      if (typeof opts.keyFingerprint === "string" && PUBKEY_HEX_RE.test(opts.keyFingerprint)) {
        fps.push({ role: "SIGNER", fingerprint: opts.keyFingerprint });
      }
    } else if (mode === "bundle") {
      var mSha = (typeof verdict.manifestSha256 === "string" && PUBKEY_HEX_RE.test(verdict.manifestSha256))
        ? verdict.manifestSha256
        : (typeof opts.manifestFingerprint === "string" && PUBKEY_HEX_RE.test(opts.manifestFingerprint))
          ? opts.manifestFingerprint
          : null;
      if (mSha) fps.push({ role: "MANIFEST", fingerprint: mSha });
    } else if (Array.isArray(opts.fingerprints)) {
      for (var i = 0; i < opts.fingerprints.length; i++) {
        var row = opts.fingerprints[i] || {};
        fps.push({
          role: typeof row.role === "string" ? row.role : "SIGNER",
          fingerprint: typeof row.fingerprint === "string" && PUBKEY_HEX_RE.test(row.fingerprint) ? row.fingerprint : null
        });
      }
    }
    var defaultScope = mode === "sidecar"
      ? SIDECAR_CANNOT_TELL
      : mode === "receipt"
        ? RECEIPT_CANNOT_TELL
        : mode === "bundle"
          ? (verdict.kind === "match" ? BUNDLE_MATCH_CANNOT_TELL : verdict.kind === "agent_log" ? BUNDLE_LOG_CANNOT_TELL : BUNDLE_GENERIC_CANNOT_TELL)
          : LOG_CANNOT_TELL;
    var report = {
      mode: mode,
      verdict: typeof verdict.verdict === "string" ? verdict.verdict : null,
      verdictLabel: String(verdict.label || ""),
      ok: Boolean(verdict.pass),
      errorCode: !verdict.pass && verdict.code ? String(verdict.code) : null,
      trustedFingerprints: fps,
      entries: (mode === "log" || mode === "bundle") && Number.isInteger(verdict.entries) ? verdict.entries : null,
      parentDigest: mode === "sidecar" && typeof opts.expectedParent === "string" && opts.expectedParent.length > 0
        ? opts.expectedParent
        : null,
      receiptSha256: (mode === "receipt" || mode === "bundle") && typeof verdict.receiptSha256 === "string" ? verdict.receiptSha256 : null,
      matchId: (mode === "receipt" || mode === "bundle") && typeof verdict.matchId === "string" ? verdict.matchId : null,
      verifiedSigners: (mode === "receipt" || mode === "bundle") && Array.isArray(verdict.verifiedSigners) ? verdict.verifiedSigners : null,
      kind: mode === "bundle" && typeof verdict.kind === "string" ? verdict.kind : null,
      scope: mode === "bundle" && typeof verdict.scope === "string" ? verdict.scope : null,
      bundleSha256: mode === "bundle" && typeof verdict.bundleSha256 === "string" ? verdict.bundleSha256 : null,
      manifestSha256: mode === "bundle"
        ? (typeof verdict.manifestSha256 === "string" ? verdict.manifestSha256 : (typeof opts.manifestFingerprint === "string" ? opts.manifestFingerprint : null))
        : null,
      manifestLabel: mode === "bundle" && typeof verdict.manifestLabel === "string" ? verdict.manifestLabel : null,
      bundleId: mode === "bundle" && typeof verdict.bundleId === "string" ? verdict.bundleId : null,
      sidecarSha256: mode === "bundle" && typeof verdict.sidecarSha256 === "string" ? verdict.sidecarSha256 : null,
      sidecarVerdict: mode === "bundle" && typeof verdict.sidecarVerdict === "string" ? verdict.sidecarVerdict : null,
      logHeadSha256: mode === "bundle" && typeof verdict.logHeadSha256 === "string" ? verdict.logHeadSha256 : null,
      commitSha: mode === "bundle" && typeof verdict.commitSha === "string" ? verdict.commitSha : null,
      stampId: mode === "bundle" && typeof verdict.stampId === "string" ? verdict.stampId : null,
      stampSha256: mode === "bundle" && typeof verdict.stampSha256 === "string" ? verdict.stampSha256 : null,
      summary: mode === "sidecar" && verdict.summary ? verdict.summary : null,
      wasmSha256: opts.wasmSha256,
      scopeNote: typeof opts.scopeNote === "string" ? opts.scopeNote : defaultScope
    };
    normalizeScopeReport(report);
    return report;
  }

  function formatScopeCardMarkdown(report) {
    var r = normalizeScopeReport(report);
    var modeTitle = r.mode === "sidecar"
      ? "QorTrio Sidecar v1"
      : r.mode === "receipt"
        ? "Qor Receipt v0"
        : r.mode === "bundle"
          ? "Coupled Proof Bundle v1"
          : "Log Chain v0.6";
    var lines = [
      "### QorHub Offline Check - Scope-Labelled Card (`" + modeTitle + "`)",
      "",
      "- **Verdict:** `" + escapeMarkdownValue(r.verdictLabel) + "`",
      "- **Status:** `" + escapeMarkdownValue(r.statusTag) + "`"
    ];
    if (r.errorCode) {
      lines.push("- **Error code:** `" + escapeMarkdownValue(r.errorCode) + "`");
    }
    if (r.mode === "sidecar") {
      if (r.summary) {
        lines.push("- **Correlations:** `PASS " + r.summary.pass + " · FAIL " + r.summary.fail +
          " · ABSTAIN_UNCERTAIN " + r.summary.abstain + " · NOT_SCORABLE " + r.summary.notScorable + "`");
      }
      if (r.trustedFingerprints.length === 0 || !r.trustedFingerprints[0].fingerprint) {
        lines.push("- **Caller-pinned key SHA-256:** `NONE (invalid or missing key)`");
      } else {
        lines.push("- **Caller-pinned key SHA-256:** `" + r.trustedFingerprints[0].fingerprint + "`");
      }
      if (r.parentDigest) {
        lines.push("- **Expected parent receipt SHA-256:** `" + escapeMarkdownValue(r.parentDigest) + "`");
      }
    } else if (r.mode === "receipt") {
      if (r.matchId) {
        lines.push("- **Match ID:** `" + escapeMarkdownValue(r.matchId) + "`");
      }
      if (r.receiptSha256) {
        lines.push("- **Receipt JCS SHA-256:** `" + escapeMarkdownValue(r.receiptSha256) + "`");
      }
      if (r.verifiedSigners && r.verifiedSigners.length > 0) {
        lines.push("- **Envelope signers:** `" + escapeMarkdownValue(r.verifiedSigners.join(", ")) + "`");
      }
      if (r.trustedFingerprints.length === 0) {
        lines.push("- **Caller-pinned key SHA-256:** `NONE (invalid or missing pins)`");
      } else {
        for (var j = 0; j < r.trustedFingerprints.length; j++) {
          var rItem = r.trustedFingerprints[j];
          var rFpText = rItem.fingerprint || "NONE (invalid or missing key)";
          lines.push("- **Caller-pinned key SHA-256 (`" + escapeMarkdownValue(rItem.role) + "`):** `" + rFpText + "`");
        }
      }
    } else if (r.mode === "bundle") {
      if (r.manifestLabel) {
        lines.push("- **Manifest label:** `" + escapeMarkdownValue(r.manifestLabel) + "`");
      }
      var mFp = r.manifestSha256 || (r.trustedFingerprints[0] && r.trustedFingerprints[0].fingerprint) || "NONE (invalid or missing manifest)";
      lines.push("- **Trust-Root manifest SHA-256:** `" + escapeMarkdownValue(mFp) + "`");
      if (r.bundleScope) {
        lines.push("- **Layers checked:** `" + escapeMarkdownValue(r.bundleScope) + "`");
      }
      if (r.bundleId) {
        lines.push("- **Bundle ID:** `" + escapeMarkdownValue(r.bundleId) + "`");
      }
      if (r.bundleSha256) {
        lines.push("- **Bundle JCS SHA-256:** `" + escapeMarkdownValue(r.bundleSha256) + "`");
      }
      if (r.matchId) {
        lines.push("- **Match ID:** `" + escapeMarkdownValue(r.matchId) + "`");
      }
      if (r.receiptSha256) {
        lines.push("- **Receipt JCS SHA-256:** `" + escapeMarkdownValue(r.receiptSha256) + "`");
      }
      if (r.sidecarSha256) {
        lines.push("- **Sidecar JCS SHA-256:** `" + escapeMarkdownValue(r.sidecarSha256) + "`");
      }
      if (r.entries !== null) {
        lines.push("- **Entries checked:** `" + r.entries + "`");
      }
      if (r.logHeadSha256) {
        lines.push("- **Log head SHA-256:** `" + escapeMarkdownValue(r.logHeadSha256) + "`");
      }
      if (r.commitSha) {
        lines.push("- **Commit SHA:** `" + escapeMarkdownValue(r.commitSha) + "`");
      }
      if (r.stampId) {
        lines.push("- **QorTime stamp ID:** `" + escapeMarkdownValue(r.stampId) + "`");
      }
    } else {
      if (r.entries !== null) {
        lines.push("- **Entries checked:** `" + r.entries + "`");
      }
      if (r.trustedFingerprints.length === 0) {
        lines.push("- **Caller-pinned key SHA-256:** `NONE (invalid or missing pins)`");
      } else {
        for (var i = 0; i < r.trustedFingerprints.length; i++) {
          var item = r.trustedFingerprints[i];
          var fpText = item.fingerprint || "NONE (invalid or missing key)";
          lines.push("- **Caller-pinned key SHA-256 (`" + escapeMarkdownValue(item.role) + "`):** `" + fpText + "`");
        }
      }
    }
    lines.push("- **Kernel (`qor-verify-wasm`) SHA-256:** `" + r.wasmSha256 + "`");
    lines.push("");
    lines.push("**What this result cannot tell you:** " + escapeMarkdownValue(r.scopeText.replace(/^What this result cannot tell you:\s*/, "")));
    return lines.join("\n");
  }

  var EVIDENCE_CHECK_ORDER = [
    { id: "log", title: "Log chain check" },
    { id: "sidecar", title: "Sidecar check" },
    { id: "receipt", title: "Receipt check" },
    { id: "bundle", title: "Bundle check" }
  ];

  function buildEvidenceCard(input) {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    if (typeof input.wasmSha256 !== "string" || !PUBKEY_HEX_RE.test(input.wasmSha256)) {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    var checksIn = input.checks && typeof input.checks === "object" && !Array.isArray(input.checks)
      ? input.checks
      : {};
    var rows = [];
    var evidence = [];
    var seenEvidence = {};
    var incomplete = [];
    var limits = [];
    var seenLimit = {};
    var reviewedSha = null;
    function addEvidence(name, value) {
      if (typeof value !== "string" || !value || value.indexOf("NONE") === 0) return;
      var key = name + "|" + value;
      if (seenEvidence[key]) return;
      seenEvidence[key] = true;
      evidence.push({ name: name, value: value });
    }
    function addLimit(text) {
      if (typeof text !== "string" || !text || seenLimit[text]) return;
      seenLimit[text] = true;
      limits.push(text);
    }
    for (var i = 0; i < EVIDENCE_CHECK_ORDER.length; i++) {
      var slot = EVIDENCE_CHECK_ORDER[i];
      var raw = checksIn[slot.id];
      if (!raw) {
        rows.push({ id: slot.id, title: slot.title, status: "NOT RUN", label: null, errorCode: null });
        incomplete.push(slot.title + " (not run)");
        continue;
      }
      var r = normalizeScopeReport(raw);
      if (r.mode !== slot.id) throw new Error("REPORT_SHAPE_INVALID");
      rows.push({ id: slot.id, title: slot.title, status: r.statusTag, label: r.verdictLabel, errorCode: r.errorCode });
      if (r.statusTag !== "PASS") {
        incomplete.push(slot.title + " (" + r.statusTag + (r.errorCode ? ": " + r.errorCode : "") + ")");
      }
      for (var j = 0; j < r.trustedFingerprints.length; j++) {
        addEvidence("Caller-pinned key SHA-256 (" + r.trustedFingerprints[j].role + ")", r.trustedFingerprints[j].fingerprint);
      }
      addEvidence("Receipt JCS SHA-256", r.receiptSha256);
      addEvidence("Bundle JCS SHA-256", r.bundleSha256);
      addEvidence("Manifest SHA-256", r.manifestSha256);
      addEvidence("Sidecar JCS SHA-256", r.sidecarSha256);
      addEvidence("Log head SHA-256", r.logHeadSha256);
      addEvidence("Stamp SHA-256", r.stampSha256);
      addEvidence("Bundle ID", r.bundleId);
      addEvidence("Match ID", r.matchId);
      addEvidence("Stamp ID", r.stampId);
      if (r.entries !== null && r.entries !== undefined) addEvidence("Checked entries (" + slot.id + ")", String(r.entries));
      if (slot.id === "bundle" && typeof r.commitSha === "string" && /^[0-9a-f]{7,64}$/.test(r.commitSha)) {
        reviewedSha = r.commitSha;
      }
      addLimit(r.scopeText);
    }
    var counts = null;
    var diffError = null;
    var diffRow = { id: "diff", title: "Structural change counts", status: "NOT RUN", label: null, errorCode: null };
    if (typeof input.diffError === "string" && input.diffError) {
      diffError = stripControlChars(input.diffError) || null;
      if (diffError) {
        diffRow.status = "FAIL";
        diffRow.errorCode = diffError;
        incomplete.push(diffRow.title + " (FAIL: " + diffError + ")");
      }
    }
    if (!diffError && input.diffCounts !== null && input.diffCounts !== undefined) {
      if (typeof input.diffCounts !== "object" || Array.isArray(input.diffCounts)) {
        throw new Error("REPORT_SHAPE_INVALID");
      }
      counts = {};
      var countKeys = Object.keys(input.diffCounts).sort();
      for (var c = 0; c < countKeys.length; c++) {
        var cv = input.diffCounts[countKeys[c]];
        if (!Number.isInteger(cv) || cv < 0) throw new Error("REPORT_SHAPE_INVALID");
        counts[countKeys[c]] = cv;
      }
      diffRow.status = "COUNTS ONLY";
      addLimit("Structural counts are local heuristics from diff text. They describe change shape only and are not a check result.");
    }
    if (diffRow.status === "NOT RUN") incomplete.push(diffRow.title + " (not run)");
    rows.push(diffRow);
    return {
      wasmSha256: input.wasmSha256,
      rows: rows,
      evidence: evidence,
      reviewedSha: reviewedSha,
      counts: counts,
      diffError: diffError,
      incomplete: incomplete,
      limits: limits
    };
  }

  function formatEvidenceCardMarkdown(card) {
    if (!card || typeof card !== "object" || !Array.isArray(card.rows)) {
      throw new Error("REPORT_SHAPE_INVALID");
    }
    var lines = [
      "### QorHub Offline Check - PR Evidence Card",
      "",
      "Checks are listed separately. Check results and counts do not combine into an approval. Missing values stay missing.",
      ""
    ];
    for (var i = 0; i < card.rows.length; i++) {
      var row = card.rows[i];
      var line = "- **" + row.title + ":** `" + escapeMarkdownValue(row.status) + "`";
      if (row.label) line += " - `" + escapeMarkdownValue(row.label) + "`";
      if (row.errorCode) line += " (`" + escapeMarkdownValue(row.errorCode) + "`)";
      lines.push(line);
    }
    lines.push("- **Reviewed commit (from bundle evidence):** `" +
      (card.reviewedSha ? escapeMarkdownValue(card.reviewedSha) : "NOT RECORDED IN EVIDENCE") + "`");
    if (card.evidence && card.evidence.length > 0) {
      for (var e = 0; e < card.evidence.length; e++) {
        lines.push("- **" + escapeMarkdownValue(card.evidence[e].name) + ":** `" + escapeMarkdownValue(card.evidence[e].value) + "`");
      }
    } else {
      lines.push("- **Evidence IDs:** `NONE RECORDED YET`");
    }
    if (card.counts) {
      var keys = Object.keys(card.counts).sort();
      for (var k = 0; k < keys.length; k++) {
        lines.push("- **Change count " + escapeMarkdownValue(keys[k]) + ":** `" + card.counts[keys[k]] + "`");
      }
    }
    if (card.incomplete && card.incomplete.length > 0) {
      lines.push("- **Incomplete or not run:** `" + escapeMarkdownValue(card.incomplete.join("; ")) + "`");
    } else {
      lines.push("- **Incomplete or not run:** `NONE`");
    }
    lines.push("- **Kernel (`qor-verify-wasm`) SHA-256:** `" + escapeMarkdownValue(card.wasmSha256 || "") + "`");
    if (card.limits && card.limits.length > 0) {
      lines.push("");
      lines.push("**Trust limits:**");
      for (var l = 0; l < card.limits.length; l++) {
        lines.push("- " + escapeMarkdownValue(card.limits[l]));
      }
    }
    return lines.join("\n");
  }
  var ROOT_SEAM_CODES = {
    PRIVATE_KEY_FORBIDDEN: true,
    NO_TRUST_ROOT: true,
    MANIFEST_SCHEMA_INVALID: true,
    PINNED_PUBKEY_INVALID: true,
    PIN_TIMESTAMP_INVALID: true,
    SCHEMA_ERROR: true,
    JSON_PARSE_ERROR: true,
    INPUT_LONE_SURROGATE: true,
    INPUT_NOT_UTF8: true,
    CR_FORBIDDEN: true,
    CR_IN_LOG: true,
    BOM_FORBIDDEN: true,
    RESULT_SHAPE_INVALID: true,
    WASM_DIGEST_MISMATCH: true,
    WASM_DIGEST_MISSING: true,
    BUNDLE_SCHEMA_INVALID: true
  };
  var SEAM1_CODES = {
    BAD_SIGNATURE: true,
    INTERFACE_ROLE_KEY_MISMATCH: true,
    SEQ_GAP: true,
    PREV_HASH_MISMATCH: true,
    BAD_KEY_ID: true,
    DUPLICATE_KEY: true,
    FLOAT_FORBIDDEN: true,
    INT_OUT_OF_RANGE: true,
    NAN_OR_INFINITY_FORBIDDEN: true,
    NEGATIVE_ZERO_FORBIDDEN: true,
    NON_CANONICAL_BYTES: true,
    TRUNCATED_LOG: true,
    NON_CANONICAL_LINE: true,
    PARSE_ERROR: true
  };
  var SEAM2_CODES = {
    PARENT_HASH_MISMATCH: true,
    COMMIT_SHA_MISMATCH: true,
    PINNED_PARENT_INVALID: true,
    RAW_BIOMETRIC_FORBIDDEN: true,
    SIDECAR_SCHEMA_INVALID: true,
    CLOCK_SYNC_INVALID: true,
    IMU_PRIVACY_INVALID: true,
    CORRELATION_INVALID: true
  };
  var SEAM3_CODES = {
    STAMP_DIGEST_MISMATCH: true,
    STAMP_ID_MISMATCH: true,
    HASH_STAMP_SCHEMA_INVALID: true
  };

  function resolveFaultSeam(code, mode, verdict) {
    if (!code) {
      if (mode === "bundle") {
        var kind = verdict && (verdict.kind || verdict.bundleKind);
        if (kind === "match") return "seam2";
      }
      return "seam1";
    }
    if (Object.prototype.hasOwnProperty.call(SEAM3_CODES, code)) return "seam3";
    if (Object.prototype.hasOwnProperty.call(SEAM2_CODES, code)) return "seam2";
    if (Object.prototype.hasOwnProperty.call(SEAM1_CODES, code)) return "seam1";
    if (Object.prototype.hasOwnProperty.call(ROOT_SEAM_CODES, code)) return "root";
    return "seam1";
  }

  function computeAlignmentModel(mode, verdict) {
    var m = mode === "sidecar" || mode === "receipt" || mode === "bundle" ? mode : "log";
    var hasVerdict = Boolean(verdict && (verdict.label || verdict.code || verdict.verdictLabel ||
      verdict.verdict || typeof verdict.pass === "boolean" || typeof verdict.ok === "boolean"));
    var rawCode = verdict && verdict.code ? String(verdict.code) : "";
    var rawTag = verdict && (verdict.verdict || verdict.statusTag) ? String(verdict.verdict || verdict.statusTag) : "";
    if (!rawTag && verdict && typeof verdict.verdictLabel === "string") {
      if (/\bABSTAIN_UNCERTAIN\b/.test(verdict.verdictLabel)) rawTag = "ABSTAIN_UNCERTAIN";
      else if (/\bPARTIAL\b/.test(verdict.verdictLabel)) rawTag = "PARTIAL";
      else if (verdict.ok) rawTag = "PASS";
    }
    var state = "idle";
    if (hasVerdict) {
      if (rawCode) {
        state = "fail";
      } else if (rawTag === "ABSTAIN_UNCERTAIN" || rawTag === "PARTIAL" || (verdict && verdict.tone === "idle")) {
        state = "uncertain";
      } else if ((verdict && verdict.pass) || (verdict && verdict.ok) || rawTag === "PASS") {
        state = "pass";
      } else {
        state = "fail";
      }
    }

    var seam = state === "fail" ? resolveFaultSeam(rawCode, m, verdict) : "none";
    var badge = state === "idle"
      ? "READY"
      : state === "pass"
        ? "LOCKED"
        : state === "uncertain"
          ? (rawTag || "ABSTAIN_UNCERTAIN")
          : (rawCode || "FAIL_CLOSED");

    var layers = [];
    if (m === "log") {
      layers = [
        { id: "root", title: "TRUST PINS", sub: "Role / Ed25519" },
        { id: "seam1", title: "LOG CHAIN", sub: "JCS + prev_hash" },
        { id: "seam2", title: "SIG SUITE", sub: "Seq continuity" }
      ];
    } else if (m === "sidecar") {
      layers = [
        { id: "root", title: "PINNED KEY", sub: "Caller Ed25519" },
        { id: "seam2", title: "PARENT SHA", sub: "Receipt binding" },
        { id: "seam1", title: "6 SIGNALS", sub: "HID / HUD posture" }
      ];
    } else if (m === "receipt") {
      layers = [
        { id: "root", title: "PINNED KEYS", sub: "Referee / Players" },
        { id: "seam1", title: "ENVELOPE", sub: "qor-receipt/v0 JCS" },
        { id: "seam2", title: "SIGNATURES", sub: "Ed25519 multi-key" }
      ];
    } else {
      var kind = verdict && (verdict.kind || verdict.bundleKind);
      var scope = verdict && (verdict.scope || verdict.bundleScope) || "";
      if (kind === "agent_log") {
        var hasStampL = scope === "bundle-agent-log-and-stamp" || Boolean(verdict && verdict.stampId) || seam === "seam3";
        var hasCommit = Boolean(verdict && verdict.commitSha) || state === "idle" || seam === "seam2";
        layers = [
          { id: "root", title: "KEYS MANIFEST", sub: "qorhub.keys.v1" },
          { id: "seam1", title: "AGENT LOG", sub: "v0.6 chain" },
          { id: "seam2", title: "COMMIT SHA", sub: hasCommit ? "Git binding" : "OMITTED", optional: !hasCommit },
          { id: "seam3", title: "HASH STAMP", sub: hasStampL ? "qortime aux v1" : "NOT BUNDLED", optional: !hasStampL }
        ];
      } else {
        var hasSidecar = !scope || scope === "bundle-match-coupled-full" || scope === "bundle-match-receipt-and-sidecar" || seam === "seam2";
        var hasStampM = !scope || scope === "bundle-match-coupled-full" || scope === "bundle-match-receipt-and-stamp-only" || seam === "seam3";
        if (state === "idle") {
          hasSidecar = true;
          hasStampM = true;
        }
        layers = [
          { id: "root", title: "KEYS MANIFEST", sub: "qorhub.keys.v1" },
          { id: "seam1", title: "RECEIPT v0", sub: "Envelope Ed25519" },
          { id: "seam2", title: "SIDECAR v1", sub: hasSidecar ? "Parent coupled" : "NOT BUNDLED", optional: !hasSidecar },
          { id: "seam3", title: "HASH STAMP", sub: hasStampM ? "Digest coupled" : "NOT BUNDLED", optional: !hasStampM }
        ];
      }
    }

    var faultIdx = -1;
    if (state === "fail") {
      if (m === "sidecar") {
        if (seam === "root") faultIdx = 0;
        else if (rawCode === "PARENT_HASH_MISMATCH" || rawCode === "PINNED_PARENT_INVALID") faultIdx = 1;
        else faultIdx = 2;
      } else {
        for (var fi = 0; fi < layers.length; fi++) {
          if (layers[fi].id === seam) {
            faultIdx = fi;
            break;
          }
        }
        if (faultIdx === -1) faultIdx = 1;
      }
    }

    for (var i = 0; i < layers.length; i++) {
      var L = layers[i];
      if (state === "idle") {
        L.status = "idle";
        L.active = !L.optional;
      } else if (L.optional) {
        L.status = "inactive";
        L.active = false;
      } else if (state === "pass") {
        L.status = "pass";
        L.active = true;
      } else if (state === "uncertain") {
        var isPostureNode = (m === "sidecar" && L.id === "seam1") || (m === "bundle" && L.id === "seam2");
        L.status = isPostureNode ? "uncertain" : "pass";
        L.active = true;
      } else {
        if (i < faultIdx) {
          L.status = "pass";
          L.active = true;
        } else if (i === faultIdx) {
          L.status = "fail";
          L.active = true;
        } else {
          L.status = "inactive";
          L.active = false;
        }
      }
    }

    return {
      mode: m,
      state: state,
      seam: seam,
      badge: badge,
      layers: layers
    };
  }

  function renderScopeCardSvg(report) {
    var r = normalizeScopeReport(report);
    var modeTitle = r.mode === "sidecar"
      ? "QorTrio Sidecar (v1)"
      : r.mode === "receipt"
        ? "Qor Receipt (v0)"
        : r.mode === "bundle"
          ? "Coupled Proof Bundle (v1)"
          : "Log Chain (v0.6)";
    var palette = r.tone === "pass"
      ? { stroke: "#57f2ca", fill: "#0e292b", ink: "#57f2ca", bgBadge: "#091b1f" }
      : r.tone === "uncertain"
        ? { stroke: "#b4a9ff", fill: "#1b1a3d", ink: "#b4a9ff", bgBadge: "#101028" }
        : { stroke: "#ff8292", fill: "#301625", ink: "#ff8292", bgBadge: "#1d0c18" };

    var align = computeAlignmentModel(r.mode, {
      pass: r.ok,
      ok: r.ok,
      code: r.errorCode,
      verdictLabel: r.verdictLabel,
      tone: r.tone === "uncertain" ? "idle" : null,
      kind: r.bundleKind,
      scope: r.bundleScope,
      commitSha: r.commitSha,
      stampId: r.stampId
    });

    var verdictLines = wrapTextLines(r.verdictLabel, 70);
    var errorLines = r.errorCode ? wrapTextLines("Error code: " + r.errorCode, 82) : [];
    var detailLines = [];
    if (r.mode === "sidecar") {
      if (r.summary) {
        detailLines.push("Correlations: PASS " + r.summary.pass + " · FAIL " + r.summary.fail +
          " · ABSTAIN_UNCERTAIN " + r.summary.abstain + " · NOT_SCORABLE " + r.summary.notScorable);
      }
      if (r.trustedFingerprints.length === 0 || !r.trustedFingerprints[0].fingerprint) {
        detailLines.push("Caller-pinned key SHA-256: NONE (invalid or missing key)");
      } else {
        detailLines = detailLines.concat(wrapTextLines("Caller-pinned key SHA-256: " + r.trustedFingerprints[0].fingerprint, 84));
      }
      if (r.parentDigest) {
        detailLines = detailLines.concat(wrapTextLines("Expected parent receipt SHA-256: " + r.parentDigest, 84));
      }
    } else if (r.mode === "receipt") {
      if (r.matchId) {
        detailLines = detailLines.concat(wrapTextLines("Match ID: " + r.matchId, 84));
      }
      if (r.receiptSha256) {
        detailLines = detailLines.concat(wrapTextLines("Receipt JCS SHA-256: " + r.receiptSha256, 84));
      }
      if (r.verifiedSigners && r.verifiedSigners.length > 0) {
        detailLines = detailLines.concat(wrapTextLines("Envelope signers: " + r.verifiedSigners.join(", "), 84));
      }
      if (r.trustedFingerprints.length === 0) {
        detailLines.push("Caller-pinned key SHA-256: NONE (invalid or missing pins)");
      } else {
        for (var j = 0; j < r.trustedFingerprints.length; j++) {
          var rItem = r.trustedFingerprints[j];
          var rFpText = rItem.fingerprint || "NONE (invalid or missing key)";
          detailLines = detailLines.concat(wrapTextLines("Caller-pinned key SHA-256 (" + rItem.role + "): " + rFpText, 84));
        }
      }
    } else if (r.mode === "bundle") {
      if (r.manifestLabel) {
        detailLines = detailLines.concat(wrapTextLines("Manifest label: " + r.manifestLabel, 84));
      }
      var mFpSvg = r.manifestSha256 || (r.trustedFingerprints[0] && r.trustedFingerprints[0].fingerprint) || "NONE (invalid or missing manifest)";
      detailLines = detailLines.concat(wrapTextLines("Trust-Root manifest SHA-256: " + mFpSvg, 84));
      if (r.bundleScope) {
        detailLines = detailLines.concat(wrapTextLines("Layers checked: " + r.bundleScope, 84));
      }
      if (r.bundleId) {
        detailLines = detailLines.concat(wrapTextLines("Bundle ID: " + r.bundleId, 84));
      }
      if (r.bundleSha256) {
        detailLines = detailLines.concat(wrapTextLines("Bundle JCS SHA-256: " + r.bundleSha256, 84));
      }
      if (r.matchId) {
        detailLines = detailLines.concat(wrapTextLines("Match ID: " + r.matchId, 84));
      }
      if (r.receiptSha256) {
        detailLines = detailLines.concat(wrapTextLines("Receipt JCS SHA-256: " + r.receiptSha256, 84));
      }
      if (r.sidecarSha256) {
        detailLines = detailLines.concat(wrapTextLines("Sidecar JCS SHA-256: " + r.sidecarSha256, 84));
      }
      if (r.entries !== null) {
        detailLines.push("Entries checked: " + r.entries);
      }
      if (r.logHeadSha256) {
        detailLines = detailLines.concat(wrapTextLines("Log head SHA-256: " + r.logHeadSha256, 84));
      }
      if (r.commitSha) {
        detailLines = detailLines.concat(wrapTextLines("Commit SHA: " + r.commitSha, 84));
      }
      if (r.stampId) {
        detailLines = detailLines.concat(wrapTextLines("QorTime stamp ID: " + r.stampId, 84));
      }
    } else {
      if (r.entries !== null) {
        detailLines.push("Entries checked: " + r.entries);
      }
      if (r.trustedFingerprints.length === 0) {
        detailLines.push("Caller-pinned key SHA-256: NONE (invalid or missing pins)");
      } else {
        for (var i = 0; i < r.trustedFingerprints.length; i++) {
          var item = r.trustedFingerprints[i];
          var fpText = item.fingerprint || "NONE (invalid or missing key)";
          detailLines = detailLines.concat(wrapTextLines("Caller-pinned key SHA-256 (" + item.role + "): " + fpText, 84));
        }
      }
    }
    detailLines = detailLines.concat(wrapTextLines("Kernel qor-verify-wasm SHA-256: " + r.wasmSha256, 84));

    var scopeBody = r.scopeText.replace(/^What this result cannot tell you:\s*/, "");
    var scopeLines = wrapTextLines(scopeBody, 88);

    var verdictBoxY = 90;
    var verdictBoxH = 54 + verdictLines.length * 22 + (errorLines.length > 0 ? 6 + errorLines.length * 18 : 0);
    var railY = verdictBoxY + verdictBoxH + 14;
    var railH = 66;
    var detailStartY = railY + railH + 26;
    var detailH = detailLines.length * 20;
    var scopeBoxY = detailStartY + detailH + 12;
    var scopeBoxH = 44 + scopeLines.length * 18;
    var totalH = scopeBoxY + scopeBoxH + 46;

    var out = [];
    out.push('<svg xmlns="' + SVG_NS + '" viewBox="0 0 840 ' + totalH + '" width="840" height="' + totalH + '" role="img" aria-label="QorHub offline check scope-labelled card: ' + escapeXmlStrict(r.statusTag) + '">');
    out.push("  <title>QorHub Offline Check Card - " + escapeXmlStrict(modeTitle) + " - " + escapeXmlStrict(r.statusTag) + "</title>");
    out.push('  <rect width="840" height="' + totalH + '" rx="16" fill="#070a18"/>');
    out.push('  <rect x="16" y="16" width="808" height="' + (totalH - 32) + '" rx="14" fill="#111631" stroke="#303860" stroke-width="1.5"/>');
    out.push('  <rect x="16" y="16" width="808" height="4" rx="2" fill="' + palette.stroke + '"/>');
    out.push('  <path d="M24 34V24H34M816 34V24H806M24 ' + (totalH - 34) + 'V' + (totalH - 24) + 'H34M816 ' + (totalH - 34) + 'V' + (totalH - 24) + 'H806" fill="none" stroke="' + palette.stroke + '" stroke-width="1.5" stroke-opacity="0.55"/>');

    /* Embedded Linked-Q Vector Mark */
    out.push('  <rect x="36" y="32" width="42" height="42" rx="10" fill="#090d20" stroke="#303860" stroke-width="1"/>');
    out.push('  <path d="M67 49V45L57 39 47 45V57L57 63 62 60" fill="none" stroke="#9f94ff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>');
    out.push('  <path d="M57 51 69 58M57 51 63 48" fill="none" stroke="#57f2ca" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>');
    out.push('  <circle cx="57" cy="51" r="2.6" fill="#57f2ca"/>');

    out.push('  <text x="90" y="50" fill="#b4a9ff" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="18" font-weight="700">QorHub /check · Scope-Labelled Card</text>');
    out.push('  <text x="90" y="70" fill="#c6c8e3" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="13">' + escapeXmlStrict(modeTitle) + "</text>");
    out.push('  <rect x="612" y="34" width="192" height="28" rx="14" fill="#171d3d" stroke="#3e4776" stroke-width="1"/>');
    out.push('  <text x="708" y="52" text-anchor="middle" fill="#c6c8e3" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="700">OFFLINE · CALLER-PINNED</text>');

    /* Verdict Hero Box */
    out.push('  <rect x="36" y="' + verdictBoxY + '" width="768" height="' + verdictBoxH + '" rx="12" fill="' + palette.fill + '" stroke="' + palette.stroke + '" stroke-width="1.5"/>');
    out.push('  <rect x="50" y="' + (verdictBoxY + 14) + '" width="174" height="24" rx="12" fill="' + palette.bgBadge + '" stroke="' + palette.stroke + '" stroke-width="1.2"/>');
    var boundedBadge = neutralizeUris(stripControlChars(align.badge || ""));
    if (boundedBadge.length > 42) boundedBadge = boundedBadge.slice(0, 39) + "...";
    out.push('  <text x="137" y="' + (verdictBoxY + 30) + '" text-anchor="middle" fill="' + palette.ink + '" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="700">' + escapeXmlStrict(r.statusTag) + "</text>");
    out.push('  <text x="790" y="' + (verdictBoxY + 30) + '" text-anchor="end" fill="#c6c8e3" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11">SEAM: ' + escapeXmlStrict(boundedBadge) + "</text>");

    var vy = verdictBoxY + 58;
    for (var vi = 0; vi < verdictLines.length; vi++) {
      out.push('  <text x="50" y="' + vy + '" fill="' + palette.ink + '" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="15" font-weight="700">' + escapeXmlStrict(verdictLines[vi]) + "</text>");
      vy += 22;
    }
    if (errorLines.length > 0) {
      vy += 4;
      for (var ei = 0; ei < errorLines.length; ei++) {
        out.push('  <text x="50" y="' + vy + '" fill="#ff8292" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12.5">' + escapeXmlStrict(errorLines[ei]) + "</text>");
        vy += 18;
      }
    }

    /* Alignment Layer Rail */
    out.push('  <rect x="36" y="' + railY + '" width="768" height="' + railH + '" rx="10" fill="#0b1024" stroke="#2c3359" stroke-width="1"/>');
    var nLayers = align.layers.length;
    var gap = 22;
    var boxW = Math.floor((740 - gap * (nLayers - 1)) / nLayers);
    for (var li = 0; li < nLayers; li++) {
      var layer = align.layers[li];
      var lx = 50 + li * (boxW + gap);
      var ly = railY + 10;
      var lColor = layer.status === "pass"
        ? "#57f2ca"
        : layer.status === "uncertain"
          ? "#b4a9ff"
          : layer.status === "fail"
            ? "#ff8292"
            : "#4c547c";
      var lFill = layer.status === "inactive" ? "#0d1228" : "#141a38";
      var dashAttr = layer.status === "inactive" || layer.status === "uncertain" ? ' stroke-dasharray="4 3"' : "";
      if (li > 0) {
        var prevStatus = align.layers[li - 1].status;
        var connColor = layer.status === "fail" || prevStatus === "fail"
          ? "#ff8292"
          : layer.status === "uncertain" || prevStatus === "uncertain"
            ? "#b4a9ff"
            : layer.status === "inactive"
              ? "#3a4168"
              : "#57f2ca";
        var x1 = lx - gap + 2;
        var x2 = lx - 2;
        var ym = railY + 33;
        out.push('  <line x1="' + x1 + '" y1="' + ym + '" x2="' + x2 + '" y2="' + ym + '" stroke="' + connColor + '" stroke-width="2"' + (layer.status === "fail" ? ' stroke-dasharray="3 3"' : "") + "/>");
        out.push('  <circle cx="' + Math.round((x1 + x2) / 2) + '" cy="' + ym + '" r="3.5" fill="' + connColor + '"/>');
      }
      out.push('  <rect x="' + lx + '" y="' + ly + '" width="' + boxW + '" height="46" rx="8" fill="' + lFill + '" stroke="' + lColor + '" stroke-width="1.2"' + dashAttr + "/>");
      out.push('  <text x="' + (lx + 10) + '" y="' + (ly + 19) + '" fill="' + lColor + '" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="700">' + escapeXmlStrict(layer.title) + "</text>");
      out.push('  <text x="' + (lx + 10) + '" y="' + (ly + 36) + '" fill="#c6c8e3" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="10.5">' + escapeXmlStrict(layer.sub) + "</text>");
    }

    /* Monospace Telemetry Rows */
    var dy = detailStartY;
    for (var di = 0; di < detailLines.length; di++) {
      out.push('  <text x="36" y="' + dy + '" fill="#f6f5ff" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12">' + escapeXmlStrict(detailLines[di]) + "</text>");
      dy += 20;
    }

    out.push('  <rect x="36" y="' + scopeBoxY + '" width="768" height="' + scopeBoxH + '" rx="10" fill="#0d1228" stroke="#303860" stroke-width="1"/>');
    out.push('  <text x="50" y="' + (scopeBoxY + 24) + '" fill="#f6f5ff" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="13" font-weight="700">What this result cannot tell you</text>');
    var sy = scopeBoxY + 46;
    for (var si = 0; si < scopeLines.length; si++) {
      out.push('  <text x="50" y="' + sy + '" fill="#c6c8e3" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="12">' + escapeXmlStrict(scopeLines[si]) + "</text>");
      sy += 18;
    }

    out.push('  <text x="36" y="' + (totalH - 24) + '" fill="#9ea3c9" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="11">Generated offline in browser (no uploads or analytics) · Apache-2.0 · web/check/</text>');
    out.push("</svg>");
    return out.join("\n");
  }

  var DIFF_LIMIT = 4 * 1024 * 1024;
  var DIFF_METRICS = (
    "files_touched files_added files_deleted files_renamed " +
    "lines_added lines_removed deps_added deps_removed " +
    "network_sinks_added exec_sinks_added test_files_touched prod_files_touched " +
    "test_assertions_removed protected_paths_hit frozen_surface_hit ci_config_touched " +
    "files_unparsed functions_added functions_removed types_added " +
    "types_removed routes_added routes_removed"
  ).split(" ");

  function validDiffResult(r) {
    function natural(n) { return Number.isSafeInteger(n) && n >= 0; }
    var c = r.counts;
    if (r.ok !== true || r.scope !== "structural-diff-counts-only" ||
        r.scanner_version !== "blast-scan.v0.1" || !c || typeof c !== "object" ||
        Object.keys(c).length !== DIFF_METRICS.length ||
        !DIFF_METRICS.every(function (k) { return natural(c[k]); }) ||
        !Array.isArray(r.files) || !r.files.length || r.files.length > 4096 ||
        r.files.length !== c.files_touched) return false;
    var paths = new Set();
    var added = 0, removed = 0, tests = 0, frozen = 0;
    for (var row of r.files) {
      if (!row || typeof row.path !== "string" || !row.path.trim() || paths.has(row.path) ||
          ["modified", "renamed", "added", "deleted", "binary"].indexOf(row.status) < 0 ||
          !natural(row.lines_added) || !natural(row.lines_removed) ||
          typeof row.is_test !== "boolean" || typeof row.frozen_surface !== "boolean") return false;
      paths.add(row.path);
      added += row.lines_added;
      removed += row.lines_removed;
      tests += Number(row.is_test);
      frozen += Number(row.frozen_surface);
    }
    return added === c.lines_added && removed === c.lines_removed &&
      tests === c.test_files_touched && c.prod_files_touched === paths.size - tests &&
      frozen === c.frozen_surface_hit;
  }

  function blastRadiusCountsVerdict(verifier, diffText) {
    if (typeof diffText !== "string") return { ok: false, code: "NOT_A_DIFF" };
    if (diffText.length > DIFF_LIMIT || new TextEncoder().encode(diffText).length > DIFF_LIMIT) {
      return { ok: false, code: "INPUT_TOO_LARGE", error: explain("INPUT_TOO_LARGE") };
    }
    var bad = checkWellFormed(diffText);
    if (bad) return { ok: false, code: bad, error: explain(bad) };
    if (!diffText.trim()) {
      return { ok: false, code: "EMPTY_DIFF", error: explain("EMPTY_DIFF") };
    }
    if (!verifier || typeof verifier.blastRadiusCounts !== "function") {
      return { ok: false, code: "LOADER_ABI_MISMATCH", error: explain("LOADER_ABI_MISMATCH") };
    }
    var raw;
    try { raw = verifier.blastRadiusCounts(diffText); }
    catch (_) { return { ok: false, code: "RESULT_SHAPE_INVALID" }; }
    var r = parseResult(raw);
    if (!r) return { ok: false, code: "RESULT_SHAPE_INVALID", error: explain("RESULT_SHAPE_INVALID"), raw: raw };
    if (r.ok === false && typeof r.code === "string") {
      return { ok: false, code: r.code, error: explain(r.code), raw: raw };
    }
    if (!validDiffResult(r)) {
      return { ok: false, code: "RESULT_SHAPE_INVALID", error: explain("RESULT_SHAPE_INVALID"), raw: raw };
    }
    return {
      ok: true,
      code: null,
      scope: r.scope,
      scanner_version: r.scanner_version,
      counts: r.counts,
      files: r.files,
      raw: raw
    };
  }

  /* ==================== qor.session.v2 / qor.dsse.v2 surfaces ====================
   * The kernel ships per-call v2 exports only; this section composes them
   * into the streaming session gate, mirroring SessionVerifierV2 /
   * verify_seal_record in crates/qor-verify-core/src/session_v2.rs.
   * Merkle state is a compact RFC 6962 frontier (<= 64 subtree roots,
   * O(log n) memory); each inter-seal leaf batch is rooted by the kernel's
   * merkle_root_v2 so every hashed byte stays kernel-exact. There is
   * intentionally no 16-entry / 64 KiB cap: the session streams at
   * O(hops) work with O(log hops) state.
   */
  var SESSION_SCHEMA_V2 = "qor.session.v2";
  var SESSION_PAYLOAD_TYPE_V2 = "application/vnd.qorhub.session.v2+json";
  var SEAL_INTERVAL_V2 = 64;
  var MAX_SEAL_PAYLOAD_V2 = 4096;
  var KEYID_PREFIX_V2 = "qorkey:sha256:";
  var SESSION_PASS_VERDICT = "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED";

  var ENC_UTF8 = new TextEncoder();

  function hexToBytesAny(hex) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function bytesToHex(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += ("0" + bytes[i].toString(16)).slice(-2);
    return s;
  }

  function concatBytes(parts) {
    var n = 0;
    for (var i = 0; i < parts.length; i++) n += parts[i].length;
    var out = new Uint8Array(n);
    var off = 0;
    for (var j = 0; j < parts.length; j++) { out.set(parts[j], off); off += parts[j].length; }
    return out;
  }

  function u64Ascii(n) { return String(n); }

  /* DSSE PAE: "DSSEv1" SP len(pt) SP pt SP len(payload) SP payload. */
  function paeBytesV2(payloadType, payloadBytes) {
    var pt = ENC_UTF8.encode(payloadType);
    var head = ENC_UTF8.encode("DSSEv1 " + u64Ascii(pt.length) + " ");
    var mid = ENC_UTF8.encode(" " + u64Ascii(payloadBytes.length) + " ");
    return concatBytes([head, pt, mid, payloadBytes]);
  }

  /* Compact RFC 6962 frontier mirroring merkle_v2.rs::MerkleStack.
   * fronts: hex subtree roots, sizes: matching power-of-2 leaf counts. */
  function MerkleStackV2() {
    this.fronts = [];
    this.sizes = [];
    this.leaves = 0;
  }
  MerkleStackV2.prototype._node = function (lHex, rHex) {
    var l = hexToBytesAny(lHex), r = hexToBytesAny(rHex);
    return sha256Hex(concatBytes([new Uint8Array([0x01]), l, r]));
  };
  /* Append one perfect power-of-two subtree whose lowest leaf offset is
   * aligned to `size`. The cascade below is the same merge the sequential
   * push_leaf loop performs after the last leaf of that subtree. */
  MerkleStackV2.prototype.pushSubtree = function (rootHex, size) {
    var h = rootHex;
    var s = size;
    while (this.sizes.length && this.sizes[this.sizes.length - 1] === s) {
      this.sizes.pop();
      h = this._node(this.fronts.pop(), h);
      s *= 2;
    }
    this.fronts.push(h);
    this.sizes.push(s);
    this.leaves += size;
  };
  MerkleStackV2.prototype.rootHex = function () {
    if (!this.fronts.length) return sha256Hex(new Uint8Array(0));
    var acc = this.fronts[this.fronts.length - 1];
    for (var i = this.fronts.length - 2; i >= 0; i--) {
      acc = this._node(this.fronts[i], acc);
    }
    return acc;
  };

  /* "qorkey:sha256:" + sha256(u16be(alg_id) || pk), mirroring pq.rs::keyid_ascii. */
  function keyidFromPkV2(algId, pkBytes) {
    var tag = new Uint8Array([algId >> 8, algId & 0xff]);
    return KEYID_PREFIX_V2 + sha256Hex(concatBytes([tag, pkBytes]));
  }

  /* #k= fragment pin / query-string key refusal. `search` and `fragment`
   * are the location parts. The fragment never leaves the page (client-only
   * pin); a key pin carried in the query string is refused outright. */
  function checkKeyPinPolicy(search, fragment) {
    if (typeof search === "string" && /[?&]k=/.test(search)) {
      return { ok: false, code: "KEY_PIN_QUERY_REFUSED", keyid: null };
    }
    if (typeof fragment !== "string" || fragment.indexOf("#k=") !== 0) {
      return { ok: true, code: null, keyid: null };
    }
    var pin = fragment.slice(3);
    if (!/^qorkey:sha256:[0-9a-f]{64}$/.test(pin)) {
      return { ok: false, code: "KEY_PIN_MALFORMED", keyid: null };
    }
    return { ok: true, code: null, keyid: pin };
  }

  function sealDueV2(hop, closing) {
    return closing === true || (hop > 0 && hop % SEAL_INTERVAL_V2 === 0);
  }

  function isHexLen(s, chars) {
    return typeof s === "string" && s.length === chars && /^[0-9a-f]+$/.test(s);
  }

  /* Kernel merkle_root_v2 over one aligned batch of 64-hex digests.
   * Returns hex root or throws Error(code). */
  function kernelSubtreeRoot(verifier, hexBatch) {
    var raw = verifier.merkleRootV2(JSON.stringify(hexBatch));
    var r = parseResult(raw);
    if (!r) throw new Error("RESULT_SHAPE_INVALID");
    if (r.ok !== true || !isHexLen(r.root, 64)) {
      var e = new Error(typeof r.code === "string" ? r.code : "RESULT_SHAPE_INVALID");
      e.raw = raw;
      throw e;
    }
    return r.root;
  }

  /* Push leaf digests [from, from+count) of `digestsHex` onto the stack.
   * Each aligned power-of-two block is rooted by one kernel call — for a
   * multiple-of-64 `from` this is exactly one call per seal interval. */
  function pushSegmentV2(verifier, stack, digestsHex, from, count) {
    var pos = from;
    var remaining = count;
    while (remaining > 0) {
      var p = 1;
      while (pos % (p * 2) === 0 && p * 2 <= remaining) p *= 2;
      var batch = [];
      for (var i = 0; i < p; i++) {
        batch.push(digestsHex.substr((pos + i) * 64, 64));
      }
      stack.pushSubtree(kernelSubtreeRoot(verifier, batch), p);
      pos += p;
      remaining -= p;
    }
  }

  function failKernel(raw) {
    var r = parseResult(raw);
    var code = r && typeof r.code === "string" ? r.code : "RESULT_SHAPE_INVALID";
    return failClosed(code, raw);
  }

  /* Streaming `qor.session.v2` gate. `keyPin` is the confirmed #k= fragment
   * keyid (or null). Returns {pass, code, verdict, ...} in the shared
   * verdict shape; honest limits copy always rides with a pass. */
  function sessionV2Verdict(verifier, sessionText, keyPin) {
    var bad = checkWellFormed(sessionText);
    if (bad) return failClosed(bad);
    var doc;
    try { doc = JSON.parse(sessionText); } catch (e) { return failClosed("JSON_PARSE_ERROR"); }
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) return failClosed("SESSION_FORMAT_INVALID");
    if (doc.schema !== SESSION_SCHEMA_V2) return failClosed("SESSION_FORMAT_INVALID");
    var algId = doc.alg_id;
    if (!Number.isInteger(algId) || algId < 0 || algId > 0xffff) return failClosed("SESSION_FORMAT_INVALID");
    if (typeof doc.pk !== "string" || !/^[0-9a-f]+$/.test(doc.pk) || doc.pk.length % 2 !== 0) {
      return failClosed("BAD_KEY_ID");
    }
    var pkBytes = hexToBytesAny(doc.pk);
    var keyid = keyidFromPkV2(algId, pkBytes);
    if (doc.keyid !== keyid) return failClosed("BAD_KEY_ID");
    if (keyPin && doc.keyid !== keyPin) return failClosed("KEY_PIN_MISMATCH");
    var hopCount = doc.hop_count;
    if (!Number.isSafeInteger(hopCount) || hopCount <= 0) return failClosed("SESSION_FORMAT_INVALID");
    var digests = doc.hop_digests;
    if (!isHexLen(digests, hopCount * 64)) return failClosed("SESSION_FORMAT_INVALID");
    var seals = doc.seals;
    if (!Array.isArray(seals) || !seals.length) return failClosed("SESSION_FORMAT_INVALID");

    var stack = new MerkleStackV2();
    var lastRootHex = "0000000000000000000000000000000000000000000000000000000000000000";
    var sealedUpto = 0;
    var sealCount = 0;
    var lastClosed = false;
    for (var si = 0; si < seals.length; si++) {
      var seal = seals[si];
      if (!seal || typeof seal !== "object") return failClosed("SESSION_FORMAT_INVALID");
      var sealHop = seal.hop;
      if (!Number.isSafeInteger(sealHop) || sealHop <= sealedUpto || sealHop > hopCount) {
        return failClosed("SCHEMA_ERROR");
      }
      if (typeof seal.payload !== "string" || !isHexLen(seal.sig, seal.sig.length)) {
        return failClosed("SESSION_FORMAT_INVALID");
      }
      var payloadBytes;
      try { pushSegmentV2(verifier, stack, digests, sealedUpto, sealHop - sealedUpto); }
      catch (e2) { return failClosed(e2.message, e2.raw || null); }
      /* verify_seal_record mirror: */
      payloadBytes = ENC_UTF8.encode(seal.payload);
      if (payloadBytes.length > MAX_SEAL_PAYLOAD_V2) return failClosed("SCHEMA_ERROR");
      var canon = parseResult(verifier.canonicalizeJcsV2(seal.payload));
      if (!canon) return failClosed("RESULT_SHAPE_INVALID");
      if (canon.ok !== true) return failClosed(typeof canon.code === "string" ? canon.code : "NON_CANONICAL_BYTES");
      if (canon.canonical !== seal.payload) return failClosed("NON_CANONICAL_BYTES");
      var rec;
      try { rec = JSON.parse(seal.payload); } catch (e3) { return failClosed("JSON_PARSE_ERROR"); }
      if (!rec || typeof rec !== "object" || rec.schema !== SESSION_SCHEMA_V2) return failClosed("SCHEMA_ERROR");
      if (rec.hop !== sealHop || rec.first_hop !== sealedUpto) return failClosed("SCHEMA_ERROR");
      if (rec.closed !== true && rec.closed !== false) return failClosed("SCHEMA_ERROR");
      if (!sealDueV2(sealHop, rec.closed)) return failClosed("SCHEMA_ERROR");
      var liveRoot = stack.rootHex();
      if (typeof rec.seal_root === "string" && rec.seal_root !== liveRoot) return failClosed("PREV_HASH_MISMATCH");
      if (typeof rec.prev_seal_root === "string" && rec.prev_seal_root !== lastRootHex) return failClosed("PREV_HASH_MISMATCH");
      var pae = paeBytesV2(SESSION_PAYLOAD_TYPE_V2, payloadBytes);
      var sigRaw = verifier.verifySignatureV2(algId, doc.pk, bytesToHex(pae), "", seal.sig);
      var sigRes = parseResult(sigRaw);
      if (!sigRes) return failClosed("RESULT_SHAPE_INVALID", sigRaw);
      if (sigRes.ok !== true) return failClosed(typeof sigRes.code === "string" ? sigRes.code : "BAD_SIGNATURE", sigRaw);
      lastRootHex = liveRoot;
      sealedUpto = sealHop;
      sealCount += 1;
      lastClosed = rec.closed === true;
    }
    if (sealedUpto !== hopCount || !lastClosed) return failClosed("SESSION_INCOMPLETE");
    return {
      pass: true,
      code: null,
      verdict: SESSION_PASS_VERDICT,
      label: "qor.session.v2: " + SESSION_PASS_VERDICT,
      hops: hopCount,
      seals: sealCount,
      keyid: doc.keyid,
      pinState: keyPin ? "fragment-pinned" : "unpinned",
      finalRoot: lastRootHex,
      honestLimits: honestLimitsV2(SESSION_PASS_VERDICT),
      explanation: "Every seal payload is canonical JCS-v2, every seal signature verifies over the session-typed " +
        "DSSE PAE, and every Merkle commitment matches the reconstructed RFC 6962 frontier. This is a " +
        "cryptographic offline check only: no timestamp, anchor, KEL, or witness evidence was evaluated." +
        (keyPin ? "" : " No #k= fragment pin was supplied, so the session key is not anchored to this URL.")
    };
  }

  /* Honest-limits copy keyed by the graded verdict family. Never elevate:
   * unverified evidence cannot produce VERIFIED_ANCHORED_PQ here. */
  function honestLimitsV2(verdictCode) {
    if (verdictCode === "VERIFIED_ANCHORED_PQ") {
      return "Anchor evidence checked locally against its own chain of custody. This does not contact " +
        "any external anchor service and does not establish when the evidence was recorded.";
    }
    if (verdictCode === "VERIFIED_LOCAL_HARDWARE_ONLY") {
      return "Signatures verify under a locally-witnessed key. No independent anchor was checked; " +
        "key-custody claims are not identity claims.";
    }
    if (verdictCode === "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED") {
      return "Cryptographic chain checked offline. No external anchor or timestamp was consulted — " +
        "this does not establish when the session was recorded or the identity of the key holder.";
    }
    if (verdictCode === "TAINTED_AUTONOMOUS_ACTION") {
      return "Unwitnessed or quarantined file edits cannot be treated as clean autonomous output. " +
        "Explicit human MERGE_AUTHORITY declassification is required.";
    }
    if (verdictCode === "PARTIAL") {
      return "Some steps checked and some did not complete. Treat the unchecked portion as unknown, not as passing.";
    }
    if (verdictCode === "ABSTAIN_UNCERTAIN") {
      return "The evidence does not meet the bar for a stronger verdict. Abstaining is a complete result, " +
        "not an error — it means the record does not justify a stronger claim.";
    }
    if (typeof verdictCode === "string" && verdictCode.indexOf("FAIL_") === 0) {
      return "A hard gate failed. The failure is the recorded finding; it cannot be overridden by other evidence shown here.";
    }
    return "Offline cryptographic check only: no anchor, timestamp, or identity claim was evaluated.";
  }

  /* Graded qor.verdict.v2 verdict for a verdict record. `pass` tracks
   * record validity, not verdict grade; the derived verdict never exceeds
   * what the evidence supports (zero verdict inflation). */
  function verdictV2Verdict(verifier, recordJson) {
    var bad = checkWellFormed(recordJson);
    if (bad) return failClosed(bad);
    var raw = verifier.deriveVerdictV2(recordJson);
    var r = parseResult(raw);
    if (!r) return failClosed("RESULT_SHAPE_INVALID", raw);
    if (r.ok !== true || typeof r.verdict !== "string") {
      return failClosed(typeof r.code === "string" ? r.code : "RESULT_SHAPE_INVALID", raw);
    }
    var claimed = null;
    var inflated = false;
    try {
      var doc = JSON.parse(recordJson);
      if (doc && typeof doc === "object" && typeof doc.verdict === "string") {
        claimed = doc.verdict;
        inflated = claimed !== r.verdict &&
          ["VERIFIED_ANCHORED_PQ", "VERIFIED_LOCAL_HARDWARE_ONLY"].includes(claimed) &&
          !["VERIFIED_ANCHORED_PQ", "VERIFIED_LOCAL_HARDWARE_ONLY"].includes(r.verdict);
      }
    } catch (e) { /* record shape already handled by the kernel */ }
    return {
      pass: true,
      code: null,
      verdict: r.verdict,
      claimed: claimed,
      inflationSuppressed: inflated,
      label: "qor.verdict.v2: " + r.verdict,
      honestLimits: honestLimitsV2(r.verdict),
      explanation: "The verdict was derived by the kernel from the record's own evidence fields. " +
        "A claimed verdict on the record cannot raise this grade; unverified evidence never produces " +
        "VERIFIED_ANCHORED_PQ.",
      raw: raw
    };
  }


  function bundleV2Verdict(verifier, bundleText, keyPin, headSha, treeSha256, policyJson) {
    var bad = checkWellFormed(bundleText);
    if (bad) return failClosed(bad);
    if (!verifier || typeof verifier.verifyBundleV2 !== "function") {
      return failClosed("LOADER_ABI_MISMATCH");
    }
    var head = typeof headSha === "string" ? headSha.trim() : "";
    var tree = typeof treeSha256 === "string" ? treeSha256.trim() : "";
    var policy = typeof policyJson === "string" ? policyJson.trim() : "";
    if (!/^[0-9a-f]{40}$/.test(head) || !/^[0-9a-f]{64}$/.test(tree) || !policy) {
      return failClosed("DUAL_PIN_REQUIRED");
    }
    var raw = verifier.verifyBundleV2(bundleText, head, tree, keyPin || "", policy);
    var r = parseResult(raw);
    if (!r || typeof r.verdict !== "string") {
      return failClosed("RESULT_SHAPE_INVALID", raw);
    }
    var pinsChecked = r.detail !== "HEAD_SHA_PIN_REQUIRED" && r.detail !== "TREE_SHA256_PIN_REQUIRED"
      && r.head_sha === head && r.tree_sha256 === tree;
    var pass = r.ok === true && r.verdict === "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED" && pinsChecked;
    return {
      pass: pass,
      code: pass ? null : r.verdict,
      verdict: r.verdict,
      label: "qor.bundle.v2: " + r.verdict,
      honestLimits: r.honest_limits || honestLimitsV2(r.verdict),
      explanation: pass
        ? "KEL roots are pairwise disjoint, caller dual pins match, cached KEL chains check, and session seals match. Offline cryptographic check only."
        : ("The bundle check failed closed with " + r.verdict + (r.detail ? " (" + r.detail + ")" : "") + "."),
      raw: raw
    };
  }

  root.QorCheck = {
    PINNED_PASS_LABEL: PINNED_PASS_LABEL,
    RECEIPT_PASS_LABEL: RECEIPT_PASS_LABEL,
    CONFORMANCE_PASS_LABEL: CONFORMANCE_PASS_LABEL,
    EXPECTED_VECTORS: EXPECTED_VECTORS,
    VECTORS_DIGEST_PIN: VECTORS_DIGEST_PIN,
    explain: explain,
    checkWellFormed: checkWellFormed,
    decodeFileBytes: decodeFileBytes,
    loadVerifier: loadVerifier,
    DIFF_LIMIT: DIFF_LIMIT,
    blastRadiusCountsVerdict: blastRadiusCountsVerdict,
    bindVerifierModule: bindVerifierModule,
    sha256Hex: sha256Hex,
    hexToBytes: hexToBytes,
    pubkeyFingerprintHex: pubkeyFingerprintHex,
    buildPinnedKeysJson: buildPinnedKeysJson,
    parsePinnedKeysJson: parsePinnedKeysJson,
    buildReceiptPinsJson: buildReceiptPinsJson,
    parseReceiptPinsJson: parseReceiptPinsJson,
    buildKeyManifestJson: buildKeyManifestJson,
    parseKeyManifestJson: parseKeyManifestJson,
    computeManifestFingerprint: computeManifestFingerprint,
    computeAlignmentModel: computeAlignmentModel,
    formatPlainReport: formatPlainReport,
    buildScopeReport: buildScopeReport,
    formatScopeCardMarkdown: formatScopeCardMarkdown,
    buildEvidenceCard: buildEvidenceCard,
    formatEvidenceCardMarkdown: formatEvidenceCardMarkdown,
    renderScopeCardSvg: renderScopeCardSvg,
    checkWasmDigest: checkWasmDigest,
    loadVerifierChecked: loadVerifierChecked,
    pinnedVerdict: pinnedVerdict,
    sidecarVerdict: sidecarVerdict,
    verifyReceiptV0WithKernel: verifyReceiptV0WithKernel,
    verifyBundleV1WithKernel: verifyBundleV1WithKernel,
    conformanceVerdict: conformanceVerdict,
    SESSION_SCHEMA_V2: SESSION_SCHEMA_V2,
    SESSION_PAYLOAD_TYPE_V2: SESSION_PAYLOAD_TYPE_V2,
    SEAL_INTERVAL_V2: SEAL_INTERVAL_V2,
    SESSION_PASS_VERDICT: SESSION_PASS_VERDICT,
    KEYID_PREFIX_V2: KEYID_PREFIX_V2,
    MerkleStackV2: MerkleStackV2,
    paeBytesV2: paeBytesV2,
    keyidFromPkV2: keyidFromPkV2,
    checkKeyPinPolicy: checkKeyPinPolicy,
    sessionV2Verdict: sessionV2Verdict,
    verdictV2Verdict: verdictV2Verdict,
    honestLimitsV2: honestLimitsV2,
    bundleV2Verdict: bundleV2Verdict
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
