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

export function loadWasmVerifier(repoRoot, wasmPath) {
  const Q = loadCheckCore(repoRoot);
  if (!wasmPath || !fs.existsSync(wasmPath)) {
    throw new Error("WASM_KERNEL_MISSING");
  }
  const wasmBytes = new Uint8Array(fs.readFileSync(wasmPath));
  const verifier = Q.loadVerifier(wasmBytes);
  return { Q, verifier };
}

function makeFailure({ mode, artifactPath, keyFingerprint, expectedReceiptSha256, errorCode, detail }) {
  return {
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
    scope_boundary: mode === "sidecar" ? SIDECAR_SCOPE_BOUNDARY : LOG_SCOPE_BOUNDARY,
  };
}

export function evaluateArtifact({
  repoRoot,
  wasmPath,
  mode,
  artifactPath,
  pinnedPubkeyHex,
  expectedReceiptSha256 = "",
  pinnedRole = "RUNNER",
}) {
  if (mode !== "log" && mode !== "sidecar") {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint: "",
      expectedReceiptSha256,
      errorCode: "INVALID_MODE",
      detail: "mode must be 'log' or 'sidecar'.",
    });
  }

  const keyFingerprint = computeKeyFingerprint(pinnedPubkeyHex);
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
    stat = fs.statSync(artifactPath);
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
  if (!stat.isFile()) {
    return makeFailure({
      mode,
      artifactPath,
      keyFingerprint,
      expectedReceiptSha256,
      errorCode: "ARTIFACT_NOT_FILE",
      detail: "Artifact path must be a regular file.",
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
  if (report.result === "ABSTAIN_UNCERTAIN" || report.result === "PARTIAL") {
    lines.push("- **Operational note:** Cryptographic signature and parent digest match caller pins, but this is **NOT** an operational PASS.");
  } else if (report.mode === "sidecar" && report.result === "PASS") {
    lines.push("- **Operational note:** Cryptographic signature, parent digest, and correlation thresholds passed, but this does not imply operational or controller certainty.");
  }
  if (report.detail) {
    lines.push(`- **Detail:** ${safeDetail}`);
  }
  lines.push(
    "",
    "#### 2. Caller-pinned key fingerprint",
    `- **Ed25519 raw pubkey SHA-256:** \`${safeKeyFp}\``,
  );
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
      "Usage: verify.mjs --mode <log|sidecar> --artifact <path> --pubkey <64-hex> [--expected-receipt-sha256 <64-hex>] [--role <ROLE>] [--wasm <path>] [--json]"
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
    }
    console.log(report.scope_boundary);
  }
  process.exit(report.exit_code);
}
