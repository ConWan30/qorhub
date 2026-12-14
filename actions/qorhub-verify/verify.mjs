#!/usr/bin/env node
/*
 * QorHub Stage 02 portable verifier (single source of truth for GitHub Action and local CLI).
 * Runs strictly offline against the compiled qor-verify-wasm kernel via web/check/check-core.js.
 * No network calls, no external npm packages, no secrets, no telemetry.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const MAX_ARTIFACT_BYTES = 16 * 1024 * 1024;
const HEX64_RE = /^[0-9a-f]{64}$/;
const ROLE_RE = /^[A-Za-z0-9_-]{1,64}$/;

const LOG_SCOPE_BOUNDARY =
  "Scope boundary: checks canonical JSON formatting, sequence continuity, hash links, and Ed25519 signatures against the caller-pinned key only. Chain validity does not establish that tests ran, that all events were recorded, that no rollback occurred, or who operated any machine.";

const SIDECAR_SCOPE_BOUNDARY =
  "Scope boundary: checks sidecar canonical JSON formatting, privacy invariants, Ed25519 signature against the caller-pinned key, and match against the caller-supplied parent receipt digest only. It does not check the parent receipt itself, does not decide a match winner, does not establish who operated a controller, and an ABSTAIN_UNCERTAIN or PARTIAL outcome is not an operational PASS.";

const RECEIPT_SCOPE_BOUNDARY =
  "Scope boundary: Receipt envelope signatures only; does not replay match evidence or decide a winner. Does not check checkpoints, challenges, or who held the controller.";

const BUNDLE_SCOPE_BOUNDARY =
  "Scope boundary: checks coupled qor.bundle.v1 artifact digests and Ed25519 signatures against the caller-pinned qorhub.keys.v1 manifest only. It does not establish who held a controller or machine, and an ABSTAIN_UNCERTAIN or PARTIAL verdict is not an operational PASS.";

const BUNDLE_VALID_SCOPES = new Set([
  "bundle-match-coupled-full",
  "bundle-match-receipt-and-sidecar",
  "bundle-match-receipt-and-stamp-only",
  "bundle-match-receipt-signatures-only",
  "bundle-agent-log-and-stamp",
  "bundle-agent-log-chain-only",
]);

const BUNDLE_VERDICTS = new Set(["PASS", "PARTIAL", "ABSTAIN_UNCERTAIN", "FAIL"]);

const RECEIPT_EXPLAIN = {
  NO_TRUST_ROOT: "At least one caller-pinned referee or player public key is required.",
  PINNED_PUBKEY_INVALID: "Pinned public key must be exactly 64 lowercase hex characters.",
  SCHEMA_ERROR: "Receipt or pins JSON does not match the strict qor-receipt/v0 schema.",
  BAD_KEY_ID: "A key_id does not match the SHA-256 prefix of its Ed25519 public key.",
  BAD_SIGNATURE: "A receipt signature does not match its canonical payload and public key.",
  INTERFACE_ROLE_KEY_MISMATCH: "A pinned referee or player public key does not match the receipt.",
};

const BUNDLE_EXPLAIN = {
  ...RECEIPT_EXPLAIN,
  NO_TRUST_ROOT: "Manifest does not supply the required caller-pinned key(s) for this bundle.",
  MANIFEST_SCHEMA_INVALID: "Key manifest does not match the strict qorhub.keys.v1 schema.",
  PRIVATE_KEY_FORBIDDEN: "Secret or private key material is forbidden in manifests and bundles.",
  HASH_STAMP_SCHEMA_INVALID: "Hash stamp does not match the strict qortime.aux.hash_stamp.v1 schema.",
  STAMP_ID_MISMATCH: "Hash stamp stamp_id does not match its canonical unsigned_payload.",
  STAMP_DIGEST_MISMATCH: "Hash stamp receipt_sha256 does not match the coupled receipt or log head digest.",
  BUNDLE_SCHEMA_INVALID: "Bundle does not match the strict qor.bundle.v1 schema.",
  COMMIT_SHA_MISMATCH: "Agent log commit binding does not match the bundle commit_sha.",
  PARENT_HASH_MISMATCH: "Sidecar parent_receipt_jcs_sha256 does not match the bundled receipt digest.",
  SIDECAR_CORRELATION_FAIL: "Coupled sidecar reported a FAIL correlation verdict.",
};

export function computeKeyFingerprint(pubkeyHex) {
  if (typeof pubkeyHex !== "string" || !HEX64_RE.test(pubkeyHex)) {
    return null;
  }
  return crypto.createHash("sha256").update(Buffer.from(pubkeyHex, "hex")).digest("hex");
}

export function loadCheckCore(repoRoot) {
  const corePath = path.join(repoRoot, "web", "check", "check-core.js");
  const code = fs.readFileSync(corePath, "utf8");
  const ctx = vm.createContext({
    WebAssembly,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    DataView,
    JSON,
    Number,
    Array,
    Object,
    String,
    Error,
  });
  ctx.globalThis = ctx;
  vm.runInContext(code, ctx, { filename: "check-core.js" });
  return ctx.QorCheck;
}

function bindWasmExport(wasmBytes, fnName) {
  const imports = {
    __wbindgen_placeholder__: { __wbindgen_describe() {} },
    __wbindgen_externref_xform__: {
      __wbindgen_externref_table_grow() { return -1; },
      __wbindgen_externref_table_set_null() {},
    },
  };
  const instance = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), imports);
  const ex = instance.exports;
  if (!(fnName in ex)) {
    throw new Error("LOADER_ABI_MISMATCH");
  }
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });
  return (...args) => {
    const ret = ex.__wbindgen_malloc(16, 4) >>> 0;
    const flat = [ret];
    for (const arg of args) {
      const bytes = enc.encode(arg);
      const len = bytes.length;
      const ptr = ex.__wbindgen_malloc(len, 1) >>> 0;
      new Uint8Array(ex.memory.buffer, ptr, len).set(bytes);
      flat.push(ptr, len);
    }
    ex[fnName].apply(null, flat);
    const view = new DataView(ex.memory.buffer);
    const p = view.getUint32(ret, true);
    const n = view.getUint32(ret + 4, true);
    const text = dec.decode(new Uint8Array(ex.memory.buffer, p, n).slice());
    ex.__wbindgen_free(p, n, 1);
    ex.__wbindgen_free(ret, 16, 4);
    return text;
  };
}

export function loadWasmVerifier(repoRoot, wasmPath) {
  const Q = loadCheckCore(repoRoot);
  if (!wasmPath || !fs.existsSync(wasmPath)) {
    throw new Error("WASM_KERNEL_MISSING");
  }
  const wasmBytes = new Uint8Array(fs.readFileSync(wasmPath));
  const verifier = Q.loadVerifier(wasmBytes);
  if (typeof verifier.verifyReceiptV0Pinned !== "function") {
    verifier.verifyReceiptV0Pinned = bindWasmExport(wasmBytes, "verify_receipt_v0_pinned");
  }
  if (typeof verifier.verifyBundleV1Pinned !== "function") {
    verifier.verifyBundleV1Pinned = bindWasmExport(wasmBytes, "verify_bundle_v1_pinned");
  }
  return { Q, verifier };
}

function scopeBoundaryForMode(mode) {
  if (mode === "sidecar") return SIDECAR_SCOPE_BOUNDARY;
  if (mode === "receipt") return RECEIPT_SCOPE_BOUNDARY;
  if (mode === "bundle") return BUNDLE_SCOPE_BOUNDARY;
  return LOG_SCOPE_BOUNDARY;
}

function makeFailure({ mode, artifactPath, keyFingerprint, expectedReceiptSha256, errorCode, detail, pinnedFingerprints }) {
  const failure = {
    ok: false,
    exit_code: 1,
    mode: mode || "",
    artifact_path: artifactPath || "",
    result: "FAIL CLOSED",
    verdict: "FAIL",
    error_code: errorCode,
    key_fingerprint_sha256: keyFingerprint || "",
    expected_receipt_sha256: mode === "sidecar" ? (expectedReceiptSha256 || "") : "",
    detail: detail || "",
    scope_boundary: scopeBoundaryForMode(mode),
  };
  if (mode === "receipt" && Array.isArray(pinnedFingerprints) && pinnedFingerprints.length > 0) {
    failure.pinned_fingerprints = pinnedFingerprints;
  }
  return failure;
}

function extractReceiptPinFingerprints(pinsJson) {
  const entries = [];
  try {
    const parsed = JSON.parse(pinsJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { primary: "", entries };
    }
    if (typeof parsed.referee === "string") {
      const fp = computeKeyFingerprint(parsed.referee);
      if (fp) entries.push({ label: "referee", fingerprint: fp });
    }
    if (Array.isArray(parsed.players)) {
      for (const p of parsed.players) {
        if (p && typeof p === "object" && !Array.isArray(p) && typeof p.pubkey === "string") {
          const fp = computeKeyFingerprint(p.pubkey);
          if (fp) {
            const label = typeof p.handle === "string" && p.handle ? `player:${p.handle}` : "player";
            entries.push({ label, fingerprint: fp });
          }
        }
      }
    }
    return { primary: entries.length > 0 ? entries[0].fingerprint : "", entries };
  } catch {
    return { primary: "", entries };
  }
}

function inspectOptionalInputFile(rawValue, prefix) {
  let lstat;
  try {
    lstat = fs.lstatSync(rawValue);
  } catch (err) {
    if (err && (err.code === "ENOENT" || err.code === "ENAMETOOLONG")) {
      return { ok: true, isFile: false, text: rawValue };
    }
    return {
      ok: false,
      errorCode: `${prefix}_MISSING`,
      detail: `${prefix} file could not be inspected.`,
    };
  }
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    return {
      ok: false,
      errorCode: `${prefix}_NOT_FILE`,
      detail: `${prefix} path must be a regular file (symlinks forbidden).`,
    };
  }
  if (lstat.size === 0 || lstat.size > MAX_ARTIFACT_BYTES) {
    return {
      ok: false,
      errorCode: `${prefix}_SIZE_INVALID`,
      detail: `${prefix} file must be between 1 byte and 16 MiB.`,
    };
  }
  return { ok: true, isFile: true, path: rawValue };
}

function resolveFileOrInlineText(Q, inspected, explainMap) {
  if (!inspected.isFile) {
    return { ok: true, text: inspected.text };
  }
  const rawBytes = new Uint8Array(fs.readFileSync(inspected.path));
  const decoded = Q.decodeFileBytes(rawBytes);
  if (!decoded.ok) {
    return {
      ok: false,
      errorCode: decoded.code,
      detail: explainMap[decoded.code] || Q.explain(decoded.code),
    };
  }
  return { ok: true, text: decoded.text };
}

function extractManifestPinFingerprints(manifestJson) {
  const entries = [];
  try {
    const parsed = JSON.parse(manifestJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { primary: "", entries };
    }
    if (typeof parsed.referee === "string") {
      const fp = computeKeyFingerprint(parsed.referee);
      if (fp) entries.push({ label: "referee", fingerprint: fp });
    }
    if (Array.isArray(parsed.players)) {
      for (const p of parsed.players) {
        if (p && typeof p === "object" && !Array.isArray(p) && typeof p.pubkey === "string") {
          const fp = computeKeyFingerprint(p.pubkey);
          if (fp) {
            const label = typeof p.handle === "string" && p.handle ? `player:${p.handle}` : "player";
            entries.push({ label, fingerprint: fp });
          }
        }
      }
    }
    if (typeof parsed.sidecar_pubkey === "string") {
      const fp = computeKeyFingerprint(parsed.sidecar_pubkey);
      if (fp) entries.push({ label: "sidecar", fingerprint: fp });
    }
    if (typeof parsed.stamp_pubkey === "string") {
      const fp = computeKeyFingerprint(parsed.stamp_pubkey);
      if (fp) entries.push({ label: "stamp", fingerprint: fp });
    }
    if (Array.isArray(parsed.roles)) {
      for (const r of parsed.roles) {
        if (r && typeof r === "object" && !Array.isArray(r) && typeof r.key_id === "string" && r.key_id.startsWith("ed25519:")) {
          const fp = computeKeyFingerprint(r.key_id.slice(8));
          if (fp) {
            const label = typeof r.role === "string" && r.role ? `role:${r.role}` : "role";
            entries.push({ label, fingerprint: fp });
          }
        }
      }
    }
    return { primary: entries.length > 0 ? entries[0].fingerprint : "", entries };
  } catch {
    return { primary: "", entries };
  }
}

export function evaluateArtifact({
  repoRoot,
  wasmPath,
  mode,
  artifactPath,
  pinnedPubkeyHex = "",
  expectedReceiptSha256 = "",
  pinnedRole = "RUNNER",
  pins = "",
  manifest = "",
}) {
  if (mode !== "log" && mode !== "sidecar" && mode !== "receipt" && mode !== "bundle") {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint: "",
      expectedReceiptSha256,
      errorCode: "INVALID_MODE",
      detail: "mode must be 'log', 'sidecar', 'receipt', or 'bundle'.",
    });
  }

  let keyFingerprint = "";
  let receiptInlinePins = "";
  let receiptPinsInspected = null;
  let receiptFingerprints = [];
  let manifestInspected = null;
  let bundleFingerprints = [];

  if (mode !== "bundle" && typeof manifest === "string" && manifest.length > 0) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint: "",
      expectedReceiptSha256: "",
      errorCode: "SCHEMA_ERROR",
      detail: "--manifest is only valid when mode is 'bundle'.",
    });
  }

  if (mode === "bundle") {
    if (typeof manifest !== "string" || typeof pins !== "string" || typeof pinnedPubkeyHex !== "string") {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint: "",
        expectedReceiptSha256: "",
        errorCode: "SCHEMA_ERROR",
        detail: "manifest, pins, and pinned_pubkey_hex must be strings.",
      });
    }
    if (pins.length > 0 || pinnedPubkeyHex.length > 0) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint: "",
        expectedReceiptSha256: "",
        errorCode: "SCHEMA_ERROR",
        detail: "In bundle mode, provide --manifest only (do not combine with --pins or --pubkey).",
      });
    }
    if (manifest.length === 0) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint: "",
        expectedReceiptSha256: "",
        errorCode: "NO_TRUST_ROOT",
        detail: BUNDLE_EXPLAIN.NO_TRUST_ROOT,
      });
    }
    manifestInspected = inspectOptionalInputFile(manifest, "MANIFEST");
    if (!manifestInspected.ok) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint: "",
        expectedReceiptSha256: "",
        errorCode: manifestInspected.errorCode,
        detail: manifestInspected.detail,
      });
    }
    if (!manifestInspected.isFile) {
      const extracted = extractManifestPinFingerprints(manifestInspected.text);
      keyFingerprint = extracted.primary;
      bundleFingerprints = extracted.entries;
    }
  } else if (mode === "receipt") {
    if (typeof pins !== "string" || typeof pinnedPubkeyHex !== "string") {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint: "",
        expectedReceiptSha256: "",
        errorCode: "SCHEMA_ERROR",
        detail: "pins and pinned_pubkey_hex must be strings.",
      });
    }
    if (pins.length > 0 && pinnedPubkeyHex.length > 0) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint: "",
        expectedReceiptSha256: "",
        errorCode: "SCHEMA_ERROR",
        detail: "Provide either --pins or --pubkey in receipt mode, not both.",
      });
    }
    if (pins.length > 0) {
      receiptPinsInspected = inspectOptionalInputFile(pins, "PINS");
      if (!receiptPinsInspected.ok) {
        return makeFailure({
          mode,
          artifactPath,
          keyFingerprint: "",
          expectedReceiptSha256: "",
          errorCode: receiptPinsInspected.errorCode,
          detail: receiptPinsInspected.detail,
        });
      }
      if (!receiptPinsInspected.isFile) {
        receiptInlinePins = receiptPinsInspected.text;
        const extracted = extractReceiptPinFingerprints(receiptInlinePins);
        keyFingerprint = extracted.primary;
        receiptFingerprints = extracted.entries;
      }
    } else if (pinnedPubkeyHex.length > 0) {
      keyFingerprint = computeKeyFingerprint(pinnedPubkeyHex) || "";
      if (!keyFingerprint) {
        return makeFailure({
          mode,
          artifactPath,
          keyFingerprint: "",
          expectedReceiptSha256: "",
          errorCode: "PINNED_PUBKEY_INVALID",
          detail: "pinned_pubkey_hex must be exactly 64 lowercase hex characters.",
        });
      }
      receiptInlinePins = JSON.stringify({ referee: pinnedPubkeyHex });
      receiptFingerprints = [{ label: "referee", fingerprint: keyFingerprint }];
    } else {
      receiptInlinePins = "{}";
    }
  } else {
    keyFingerprint = computeKeyFingerprint(pinnedPubkeyHex) || "";
    if (!keyFingerprint) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint: "",
        expectedReceiptSha256,
        errorCode: "PINNED_PUBKEY_INVALID",
        detail: "pinned_pubkey_hex must be exactly 64 lowercase hex characters.",
      });
    }
  }

  if (mode === "sidecar" && (typeof expectedReceiptSha256 !== "string" || !HEX64_RE.test(expectedReceiptSha256))) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: "PINNED_PARENT_INVALID",
      detail: "expected_receipt_sha256 must be exactly 64 lowercase hex characters in sidecar mode.",
    });
  }

  if (mode === "log" && (typeof pinnedRole !== "string" || !ROLE_RE.test(pinnedRole))) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: "INVALID_ROLE",
      detail: "pinned_role must match ^[A-Za-z0-9_-]{1,64}$.",
    });
  }

  if (typeof artifactPath !== "string" || artifactPath.length === 0) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: "ARTIFACT_MISSING",
      detail: "artifact_path is required.",
    });
  }

  let stat;
  try {
    stat = fs.lstatSync(artifactPath);
  } catch {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: "ARTIFACT_MISSING",
      detail: "Artifact file does not exist.",
    });
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: "ARTIFACT_NOT_FILE",
      detail: "Artifact path must be a regular file (symlinks forbidden).",
    });
  }
  if (stat.size === 0 || stat.size > MAX_ARTIFACT_BYTES) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: "ARTIFACT_SIZE_INVALID",
      detail: "Artifact must be between 1 byte and 16 MiB.",
    });
  }

  let Q;
  let verifier;
  try {
    ({ Q, verifier } = loadWasmVerifier(repoRoot, wasmPath));
  } catch (err) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: err && err.message ? err.message : "WASM_KERNEL_ERROR",
      detail: "Failed to load offline qor-verify-wasm kernel.",
    });
  }

  const rawBytes = new Uint8Array(fs.readFileSync(artifactPath));
  const decoded = Q.decodeFileBytes(rawBytes);
  if (!decoded.ok) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: decoded.code,
      detail: Q.explain(decoded.code),
    });
  }

  if (mode === "log") {
    const pinsJson = JSON.stringify([{ role: pinnedRole, key_id: "ed25519:" + pinnedPubkeyHex }]);
    const v = Q.pinnedVerdict(verifier, decoded.text, pinsJson);
    if (!v.pass) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: v.code || "VERIFY_FAILED",
        detail: v.explanation || Q.explain(v.code),
      });
    }
    return {
      ok: true,
      exit_code: 0,
      mode,
      artifact_path: artifactPath,
      result: "PASS",
      verdict: "PASS",
      error_code: "",
      key_fingerprint_sha256: keyFingerprint,
      expected_receipt_sha256: "",
      entries: v.entries,
      detail: v.label,
      scope_boundary: LOG_SCOPE_BOUNDARY,
    };
  }

  if (mode === "receipt") {
    let pinsText = receiptInlinePins;
    if (receiptPinsInspected && receiptPinsInspected.isFile) {
      const resolvedPins = resolveFileOrInlineText(Q, receiptPinsInspected, RECEIPT_EXPLAIN);
      if (!resolvedPins.ok) {
        return makeFailure({
          mode,
          artifactPath,
          keyFingerprint,
          expectedReceiptSha256: "",
          errorCode: resolvedPins.errorCode,
          detail: resolvedPins.detail,
          pinnedFingerprints: receiptFingerprints,
        });
      }
      pinsText = resolvedPins.text;
      const extracted = extractReceiptPinFingerprints(pinsText);
      keyFingerprint = extracted.primary;
      receiptFingerprints = extracted.entries;
    }

    const bad = Q.checkWellFormed(decoded.text) || Q.checkWellFormed(pinsText);
    if (bad) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: bad,
        detail: RECEIPT_EXPLAIN[bad] || Q.explain(bad),
        pinnedFingerprints: receiptFingerprints,
      });
    }

    const raw = verifier.verifyReceiptV0Pinned(decoded.text, pinsText);
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = null;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: "RESULT_SHAPE_INVALID",
        detail: Q.explain("RESULT_SHAPE_INVALID"),
        pinnedFingerprints: receiptFingerprints,
      });
    }
    if (parsed.ok === false && typeof parsed.code === "string") {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: parsed.code,
        detail: RECEIPT_EXPLAIN[parsed.code] || Q.explain(parsed.code),
        pinnedFingerprints: receiptFingerprints,
      });
    }
    if (
      parsed.ok !== true ||
      parsed.verdict !== "PASS" ||
      parsed.scope !== "receipt-signatures-only" ||
      parsed.trust !== "caller-pinned" ||
      parsed.schema !== "qor-receipt/v0" ||
      typeof parsed.match_id !== "string" ||
      parsed.match_id.length === 0 ||
      !HEX64_RE.test(parsed.receipt_jcs_sha256) ||
      !Array.isArray(parsed.verified_signers) ||
      parsed.verified_signers.length < 2 ||
      !parsed.verified_signers.every((s) => typeof s === "string" && s.length > 0)
    ) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: "RESULT_SHAPE_INVALID",
        detail: Q.explain("RESULT_SHAPE_INVALID"),
        pinnedFingerprints: receiptFingerprints,
      });
    }
    return {
      ok: true,
      exit_code: 0,
      mode,
      artifact_path: artifactPath,
      result: "PASS",
      verdict: "PASS",
      error_code: "",
      key_fingerprint_sha256: keyFingerprint,
      expected_receipt_sha256: "",
      receipt_jcs_sha256: parsed.receipt_jcs_sha256,
      schema: parsed.schema,
      match_id: parsed.match_id,
      verified_signers: parsed.verified_signers,
      pinned_fingerprints: receiptFingerprints,
      detail: "Receipt envelope signatures checked against caller-pinned key(s).",
      scope_boundary: RECEIPT_SCOPE_BOUNDARY,
    };
  }

  if (mode === "bundle") {
    const resolvedManifest = resolveFileOrInlineText(Q, manifestInspected, BUNDLE_EXPLAIN);
    if (!resolvedManifest.ok) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: resolvedManifest.errorCode,
        detail: resolvedManifest.detail,
      });
    }
    const manifestText = resolvedManifest.text;
    if (manifestInspected.isFile) {
      const extracted = extractManifestPinFingerprints(manifestText);
      keyFingerprint = extracted.primary;
      bundleFingerprints = extracted.entries;
    }

    const bad = Q.checkWellFormed(decoded.text) || Q.checkWellFormed(manifestText);
    if (bad) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: bad,
        detail: BUNDLE_EXPLAIN[bad] || Q.explain(bad),
      });
    }

    const raw = verifier.verifyBundleV1Pinned(decoded.text, manifestText);
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = null;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: "RESULT_SHAPE_INVALID",
        detail: Q.explain("RESULT_SHAPE_INVALID"),
      });
    }
    if (parsed.ok === false && typeof parsed.code === "string") {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: parsed.code,
        detail: BUNDLE_EXPLAIN[parsed.code] || Q.explain(parsed.code),
      });
    }

    if (!isValidBundleResultShape(parsed)) {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint,
        expectedReceiptSha256: "",
        errorCode: "RESULT_SHAPE_INVALID",
        detail: Q.explain("RESULT_SHAPE_INVALID"),
      });
    }

    if (parsed.verdict === "FAIL") {
      return makeFailure({
        mode,
        artifactPath,
        keyFingerprint: parsed.manifest_jcs_sha256,
        expectedReceiptSha256: "",
        errorCode: "SIDECAR_CORRELATION_FAIL",
        detail: BUNDLE_EXPLAIN.SIDECAR_CORRELATION_FAIL,
      });
    }

    const isPass = parsed.verdict === "PASS";
    return {
      ok: true,
      exit_code: 0,
      mode,
      artifact_path: artifactPath,
      result: isPass ? "PASS" : parsed.verdict,
      verdict: parsed.verdict,
      error_code: "",
      key_fingerprint_sha256: parsed.manifest_jcs_sha256,
      expected_receipt_sha256: "",
      schema: parsed.schema,
      bundle_kind: parsed.kind,
      bundle_scope: parsed.scope,
      bundle_jcs_sha256: parsed.bundle_jcs_sha256,
      manifest_jcs_sha256: parsed.manifest_jcs_sha256,
      manifest_label: parsed.manifest_label,
      bundle_id: typeof parsed.bundle_id === "string" ? parsed.bundle_id : "",
      match_id: typeof parsed.match_id === "string" ? parsed.match_id : "",
      receipt_jcs_sha256: typeof parsed.receipt_jcs_sha256 === "string" ? parsed.receipt_jcs_sha256 : "",
      verified_signers: Array.isArray(parsed.verified_signers) ? parsed.verified_signers : [],
      sidecar_jcs_sha256: typeof parsed.sidecar_jcs_sha256 === "string" ? parsed.sidecar_jcs_sha256 : "",
      entries: Number.isInteger(parsed.entries) ? parsed.entries : 0,
      log_head_sha256: typeof parsed.log_head_sha256 === "string" ? parsed.log_head_sha256 : "",
      commit_sha: typeof parsed.commit_sha === "string" ? parsed.commit_sha : "",
      stamp_id: typeof parsed.stamp_id === "string" ? parsed.stamp_id : "",
      stamp_jcs_sha256: typeof parsed.stamp_jcs_sha256 === "string" ? parsed.stamp_jcs_sha256 : "",
      pinned_fingerprints: bundleFingerprints,
      detail: `Coupled ${parsed.kind} bundle checked (${parsed.scope}).`,
      scope_boundary: BUNDLE_SCOPE_BOUNDARY,
    };
  }

  // mode === "sidecar"
  const sv = Q.sidecarVerdict(verifier, decoded.text, expectedReceiptSha256, pinnedPubkeyHex);
  if (sv.code) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: sv.code,
      detail: sv.explanation || Q.explain(sv.code),
    });
  }

  const parsed = JSON.parse(sv.raw);
  const verdict = parsed.verdict;
  if (verdict === "FAIL") {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: "SIDECAR_CORRELATION_FAIL",
      detail: sv.explanation,
    });
  }

  const isPass = verdict === "PASS";
  return {
    ok: true,
    exit_code: 0,
    mode,
    artifact_path: artifactPath,
    result: isPass ? "PASS" : verdict,
    verdict,
    error_code: "",
    key_fingerprint_sha256: keyFingerprint,
    expected_receipt_sha256: expectedReceiptSha256,
    sidecar_jcs_sha256: parsed.summary.sidecar_jcs_sha256,
    detail: sv.explanation,
    scope_boundary: SIDECAR_SCOPE_BOUNDARY,
  };
}

export function isValidBundleResultShape(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return false;
  }
  const kindValid = parsed.kind === "match" || parsed.kind === "agent_log";
  if (!kindValid) {
    return false;
  }
  const expectedScopePrefix = parsed.kind === "match" ? "bundle-match-" : "bundle-agent-log-";
  const scopeOk = typeof parsed.scope === "string" &&
    BUNDLE_VALID_SCOPES.has(parsed.scope) &&
    parsed.scope.startsWith(expectedScopePrefix);
  const matchShapeOk = parsed.kind !== "match" || (
    typeof parsed.match_id === "string" &&
    parsed.match_id.length > 0 &&
    HEX64_RE.test(parsed.receipt_jcs_sha256) &&
    Array.isArray(parsed.verified_signers) &&
    parsed.verified_signers.length >= 2 &&
    parsed.verified_signers.every((s) => typeof s === "string" && s.length > 0)
  );
  const logShapeOk = parsed.kind !== "agent_log" || (
    Number.isInteger(parsed.entries) &&
    parsed.entries > 0 &&
    HEX64_RE.test(parsed.log_head_sha256)
  );
  return (
    parsed.ok === true &&
    parsed.schema === "qor.bundle.v1" &&
    BUNDLE_VERDICTS.has(parsed.verdict) &&
    scopeOk &&
    parsed.trust === "caller-pinned" &&
    HEX64_RE.test(parsed.bundle_jcs_sha256) &&
    HEX64_RE.test(parsed.manifest_jcs_sha256) &&
    typeof parsed.manifest_label === "string" &&
    parsed.manifest_label.length > 0 &&
    matchShapeOk &&
    logShapeOk
  );
}

export function sanitizeMarkdownInline(value) {
  return String(value ?? "")
    .replace(/[\r\n]+/g, " ")
    .replace(/[\x00-\x1f\x7f]/g, "")
    .replace(/`/g, "'");
}

export function formatStepSummary(report) {
  const safeResult = sanitizeMarkdownInline(report.result);
  const safeMode = sanitizeMarkdownInline(report.mode || "unknown");
  const safeArtifact = sanitizeMarkdownInline(report.artifact_path || "(none)");
  const safeError = sanitizeMarkdownInline(report.error_code);
  const safeDetail = sanitizeMarkdownInline(report.detail);
  const safeKeyFp = sanitizeMarkdownInline(report.key_fingerprint_sha256 || "NONE (invalid or missing pin)");
  const safeParent = sanitizeMarkdownInline(report.expected_receipt_sha256 || "NONE (invalid or missing digest)");
  const safeMatchId = sanitizeMarkdownInline(report.match_id);
  const safeReceiptSha = sanitizeMarkdownInline(report.receipt_jcs_sha256);
  const safeSigners = Array.isArray(report.verified_signers)
    ? report.verified_signers.map((s) => sanitizeMarkdownInline(s)).join(", ")
    : "";
  const safeBundleKind = sanitizeMarkdownInline(report.bundle_kind);
  const safeBundleScope = sanitizeMarkdownInline(report.bundle_scope);
  const safeBundleSha = sanitizeMarkdownInline(report.bundle_jcs_sha256);
  const safeManifestSha = sanitizeMarkdownInline(report.manifest_jcs_sha256);
  const safeManifestLabel = sanitizeMarkdownInline(report.manifest_label);
  const safeBundleId = sanitizeMarkdownInline(report.bundle_id);
  const safeLogHead = sanitizeMarkdownInline(report.log_head_sha256);
  const safeCommitSha = sanitizeMarkdownInline(report.commit_sha);
  const safeStampId = sanitizeMarkdownInline(report.stamp_id);

  const lines = [
    "### QorHub Offline Check",
    "",
    "#### 1. Cryptographic check result",
    `- **Result:** \`${safeResult}\``,
    `- **Mode:** \`${safeMode}\``,
    `- **Artifact:** \`${safeArtifact}\``,
  ];
  if (report.error_code) {
    lines.push(`- **Error code:** \`${safeError}\``);
  }
  if (report.mode === "receipt" && report.ok) {
    lines.push(`- **Match ID:** \`${safeMatchId}\``);
    lines.push(`- **Receipt JCS SHA-256:** \`${safeReceiptSha}\``);
    lines.push(`- **Envelope signers checked:** \`${safeSigners}\``);
    lines.push("- **Operational note:** Receipt envelope signatures only; does not replay match evidence or decide a winner.");
  }
  if (report.mode === "bundle" && report.ok) {
    lines.push(`- **Bundle kind:** \`${safeBundleKind}\``);
    lines.push(`- **Bundle scope:** \`${safeBundleScope}\``);
    if (safeBundleId) {
      lines.push(`- **Bundle ID:** \`${safeBundleId}\``);
    }
    lines.push(`- **Bundle JCS SHA-256:** \`${safeBundleSha}\``);
    if (safeMatchId) {
      lines.push(`- **Match ID:** \`${safeMatchId}\``);
    }
    if (safeReceiptSha) {
      lines.push(`- **Receipt JCS SHA-256:** \`${safeReceiptSha}\``);
    }
    if (safeSigners) {
      lines.push(`- **Envelope signers checked:** \`${safeSigners}\``);
    }
    if (safeLogHead) {
      lines.push(`- **Log head SHA-256:** \`${safeLogHead}\``);
    }
    if (safeCommitSha) {
      lines.push(`- **Commit SHA:** \`${safeCommitSha}\``);
    }
    if (safeStampId) {
      lines.push(`- **Hash stamp ID:** \`${safeStampId}\``);
    }
  }
  if (report.result === "ABSTAIN_UNCERTAIN" || report.result === "PARTIAL") {
    lines.push("- **Operational note:** Cryptographic signature and parent digest match caller pins, but this is **NOT** an operational PASS.");
  } else if ((report.mode === "sidecar" || report.mode === "bundle") && report.result === "PASS") {
    lines.push("- **Operational note:** Cryptographic checks passed against caller pins, but this does not imply operational or controller certainty.");
  }
  if (report.detail) {
    lines.push(`- **Detail:** ${safeDetail}`);
  }
  lines.push(
    "",
    "#### 2. Caller-pinned key fingerprint",
    `- **Ed25519 raw pubkey SHA-256:** \`${safeKeyFp}\``,
  );
  if (report.mode === "bundle" && report.ok) {
    lines.push(`- **Manifest label:** \`${safeManifestLabel}\``);
    lines.push(`- **Manifest JCS SHA-256:** \`${safeManifestSha}\``);
  }
  if ((report.mode === "receipt" || report.mode === "bundle") && Array.isArray(report.pinned_fingerprints)) {
    for (const entry of report.pinned_fingerprints) {
      const safeLabel = sanitizeMarkdownInline(entry.label);
      const safeFp = sanitizeMarkdownInline(entry.fingerprint);
      lines.push(`- **Pinned ${safeLabel} SHA-256:** \`${safeFp}\``);
    }
  }
  if (report.mode === "sidecar") {
    lines.push(`- **Expected parent receipt SHA-256:** \`${safeParent}\``);
  }
  lines.push(
    "",
    "#### 3. Explicit scope boundary",
    report.scope_boundary,
    "",
  );
  return lines.join("\n");
}

function writeGitHubOutputs(report, outputPath) {
  if (!outputPath) return;
  const clean = (v) => String(v ?? "").replace(/[\r\n]/g, " ");
  const body = [
    `result=${clean(report.result)}`,
    `verdict=${clean(report.verdict)}`,
    `error_code=${clean(report.error_code)}`,
    `key_fingerprint_sha256=${clean(report.key_fingerprint_sha256)}`,
  ].join("\n") + "\n";
  fs.appendFileSync(outputPath, body, "utf8");
}

function parseArgs(argv, env) {
  const opts = {
    mode: env.QORHUB_MODE || "",
    artifactPath: env.QORHUB_ARTIFACT_PATH || "",
    pinnedPubkeyHex: env.QORHUB_PINNED_PUBKEY_HEX || "",
    expectedReceiptSha256: env.QORHUB_EXPECTED_RECEIPT_SHA256 || "",
    pinnedRole: env.QORHUB_PINNED_ROLE || "RUNNER",
    pins: env.QORHUB_PINS || "",
    manifest: env.QORHUB_MANIFEST || "",
    wasmPath: env.QORHUB_WASM_PATH || "",
    json: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--mode") opts.mode = argv[++i] ?? "";
    else if (a === "--artifact") opts.artifactPath = argv[++i] ?? "";
    else if (a === "--pubkey") opts.pinnedPubkeyHex = argv[++i] ?? "";
    else if (a === "--expected-receipt-sha256") opts.expectedReceiptSha256 = argv[++i] ?? "";
    else if (a === "--role") opts.pinnedRole = argv[++i] ?? "";
    else if (a === "--pins") opts.pins = argv[++i] ?? "";
    else if (a === "--manifest") opts.manifest = argv[++i] ?? "";
    else if (a === "--wasm") opts.wasmPath = argv[++i] ?? "";
    else if (a === "--json") opts.json = true;
    else if (a === "-h" || a === "--help") {
      opts.help = true;
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return opts;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isMainModule()) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(here, "..", "..");
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2), process.env);
  } catch (err) {
    const failReport = makeFailure({
      mode: process.env.QORHUB_MODE || "",
      artifactPath: process.env.QORHUB_ARTIFACT_PATH || "",
      keyFingerprint: "",
      expectedReceiptSha256: "",
      errorCode: "UNKNOWN_ARGUMENT",
      detail: err && err.message ? err.message : "Unknown CLI argument.",
    });
    if (process.env.GITHUB_STEP_SUMMARY) {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, formatStepSummary(failReport), "utf8");
    }
    if (process.env.GITHUB_OUTPUT) {
      writeGitHubOutputs(failReport, process.env.GITHUB_OUTPUT);
    }
    console.error(failReport.detail);
    process.exit(1);
  }
  if (opts.help) {
    console.log(
      "Usage: verify.mjs --mode <log|sidecar|receipt|bundle> --artifact <path> [--pubkey <64-hex>] [--pins <json-or-file>] [--manifest <json-or-file>] [--expected-receipt-sha256 <64-hex>] [--role <ROLE>] [--wasm <path>] [--json]"
    );
    process.exit(0);
  }

  const report = evaluateArtifact({
    repoRoot,
    wasmPath: opts.wasmPath,
    mode: opts.mode,
    artifactPath: opts.artifactPath,
    pinnedPubkeyHex: opts.pinnedPubkeyHex,
    expectedReceiptSha256: opts.expectedReceiptSha256,
    pinnedRole: opts.pinnedRole,
    pins: opts.pins,
    manifest: opts.manifest,
  });

  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, formatStepSummary(report), "utf8");
  }
  if (process.env.GITHUB_OUTPUT) {
    writeGitHubOutputs(report, process.env.GITHUB_OUTPUT);
  }

  if (opts.json) {
    console.log(JSON.stringify(report));
  } else {
    const errPart = report.error_code ? ` (${report.error_code})` : "";
    console.log(`QorHub check [${report.mode}]: ${report.result}${errPart}`);
    console.log(`Caller-pinned key SHA-256: ${report.key_fingerprint_sha256 || "NONE"}`);
    if (report.mode === "sidecar") {
      console.log(`Expected parent receipt SHA-256: ${report.expected_receipt_sha256 || "NONE"}`);
    } else if (report.mode === "receipt" && report.receipt_jcs_sha256) {
      console.log(`Receipt JCS SHA-256: ${sanitizeMarkdownInline(report.receipt_jcs_sha256)}`);
      console.log(`Match ID: ${sanitizeMarkdownInline(report.match_id)}`);
    } else if (report.mode === "bundle" && report.bundle_jcs_sha256) {
      console.log(`Bundle JCS SHA-256: ${sanitizeMarkdownInline(report.bundle_jcs_sha256)}`);
      console.log(`Bundle scope: ${sanitizeMarkdownInline(report.bundle_scope)}`);
    }
    console.log(report.scope_boundary);
  }
  process.exit(report.exit_code);
}
