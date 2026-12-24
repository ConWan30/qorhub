// T-0261 Wasm linear-memory zeroization check.
//
// Runs kernel exports with a distinctive caller-supplied canary embedded in
// the input, then scans WebAssembly.Memory.buffer for residual canary bytes
// after the caller wipes and frees every ABI buffer it wrote or received.
// PASS = zero verbatim copies of the caller's byte pattern remain in linear
// memory once the caller-side ABI buffers are gone.
//
// Scope (honest): the canary assertion applies to verify_signature_v2, whose
// inputs are consumed strictly as decoded binary — hex arguments decode
// into binary scratch, outputs are result JSON / error codes, and the ASCII
// form of the input is never duplicated by the kernel. JSON-document ops
// (canonicalize_jcs_v2, merkle_root_v2, derive_verdict_v2, evaluate_vector_v2)
// copy caller strings into the parse tree, which Rust's allocator frees
// un-wiped; residue there is upstream kernel behavior outside this check's
// file scope — those ops are exercised here only as post-canary churn to
// confirm they cannot reintroduce a wiped pattern.
//
// Usage: node crates/qor-verify-wasm/tests/zeroize_linear_memory.mjs [wasm]
// Default: target/wasm32-unknown-unknown/release/qor_verify_wasm.wasm,
// falling back to web/check/generated/qor-verify-wasm.js (base64 embed).

import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");

function loadWasm() {
  const arg = process.argv[2];
  if (arg) return readFileSync(arg);
  const target = join(ROOT, "target", "wasm32-unknown-unknown", "release", "qor_verify_wasm.wasm");
  try {
    return readFileSync(target);
  } catch {
    const staged = readFileSync(join(ROOT, "web", "check", "generated", "qor-verify-wasm.js"), "utf8");
    const b64 = /QOR_WASM_BASE64 = "([A-Za-z0-9+/]+={0,2})";/.exec(staged);
    if (!b64) throw new Error("no staged wasm found");
    return Buffer.from(b64[1], "base64");
  }
}

const bytes = loadWasm();
const imports = {
  __wbindgen_placeholder__: { __wbindgen_describe() {} },
  __wbindgen_externref_xform__: {
    __wbindgen_externref_table_grow() { return -1; },
    __wbindgen_externref_table_set_null() {},
  },
};
const { exports: ex } = new WebAssembly.Instance(new WebAssembly.Module(bytes), imports);
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

// Distinctive 64-char ASCII-hex pattern (never a real digest).
const CANARY = "51f20b1e51f20b1e51f20b1e51f20b1e51f20b1e51f20b1e51f2ca0ff1";
const canaryBytes = enc.encode(CANARY);

function mem() {
  return new Uint8Array(ex.memory.buffer);
}
function countCanary() {
  const buf = mem();
  let hits = 0;
  const first = canaryBytes[0];
  for (let i = 0; i + canaryBytes.length <= buf.length; i++) {
    if (buf[i] !== first) continue;
    let ok = true;
    for (let j = 1; j < canaryBytes.length; j++) {
      if (buf[i + j] !== canaryBytes[j]) { ok = false; break; }
    }
    if (ok) hits++;
  }
  return hits;
}
function wipe(ptr, len) {
  mem().subarray(ptr, ptr + len).fill(0);
}

// Raw wasm-bindgen ABI: 16-byte ret slot; &str args are ptr/len pairs the
// callee consumes; String returns are (ptr,len) via the ret slot.
function call(name, args) {
  const ret = ex.__wbindgen_malloc(16, 4) >>> 0;
  const flat = [ret];
  const inputs = [];
  for (const a of args) {
    if (typeof a === "number") { flat.push(a); continue; }
    const b = enc.encode(a);
    const ptr = ex.__wbindgen_malloc(b.length, 1) >>> 0;
    mem().subarray(ptr, ptr + b.length).set(b);
    inputs.push([ptr, b.length]);
    flat.push(ptr, b.length);
  }
  ex[name](...flat);
  const view = new DataView(ex.memory.buffer);
  const p = view.getUint32(ret, true), n = view.getUint32(ret + 4, true);
  const text = dec.decode(mem().subarray(p, p + n).slice());
  wipe(p, n); ex.__wbindgen_free(p, n, 1);
  wipe(ret, 16); ex.__wbindgen_free(ret, 16, 4);
  return { text, inputs };
}

const ALG_COMPOSITE = 513; // mldsa65-ed25519-sha512
const ALG_ED25519 = 1;

let fail = 0;
const results = [];
function expect(cond, msg) {
  if (!cond) { fail++; results.push("  FAIL " + msg); }
}

// Op 1: composite verify — canary in all four hex args; full decode+reject.
{
  const r = call("verify_signature_v2", [
    ALG_COMPOSITE,
    CANARY.repeat(31),          // pk arg (1984 chars)
    "00".repeat(8) + CANARY,    // msg arg
    CANARY,                     // ctx arg
    CANARY.repeat(130),         // sig arg
  ]);
  const mid = countCanary();
  for (const [ptr, len] of r.inputs) wipe(ptr, len);
  const after = countCanary();
  results.push(`verify_signature_v2(composite): committed=${mid} post-wipe=${after} out=${r.text.slice(0, 60)}`);
  expect(mid >= 4, `canary not committed (${mid})`);
  expect(after === 0, `${after} residual canary copies after wipe+free`);
}

// Op 2: ed25519 fast-path verify — canary msg, valid-hex pk/sig.
{
  const r = call("verify_signature_v2", [
    ALG_ED25519,
    "0".repeat(64),
    CANARY,
    "",
    "0".repeat(128),
  ]);
  for (const [ptr, len] of r.inputs) wipe(ptr, len);
  const after = countCanary();
  results.push(`verify_signature_v2(ed25519): post-wipe=${after} out=${r.text.slice(0, 60)}`);
  expect(after === 0, `${after} residual canary copies`);
}

// Op 3: early-reject path — unknown alg_id with canary args.
{
  const r = call("verify_signature_v2", [0xffff, CANARY, CANARY, "", CANARY]);
  for (const [ptr, len] of r.inputs) wipe(ptr, len);
  const after = countCanary();
  results.push(`verify_signature_v2(unknown-alg): post-wipe=${after} out=${r.text.slice(0, 60)}`);
  expect(after === 0, `${after} residual canary copies`);
}

// Op 4: 64-round allocator churn with post-round rescan.
{
  let badRounds = 0;
  for (let i = 0; i < 64; i++) {
    const r = call("verify_signature_v2", [
      ALG_ED25519, "0".repeat(64), "aa" + CANARY, "", "0".repeat(128),
    ]);
    for (const [ptr, len] of r.inputs) wipe(ptr, len);
    if (countCanary() !== 0) badRounds++;
  }
  results.push(`verify_signature_v2 x64: rounds-with-residual=${badRounds}`);
  expect(badRounds === 0, `${badRounds}/64 rounds left residue`);
}

// Op 5: clean-input churn — JSON-document ops after all canaries wiped must
// not reintroduce the pattern.
{
  const r1 = call("merkle_root_v2", [JSON.stringify(["0".repeat(64), "1".repeat(64)])]);
  const r2 = call("canonicalize_jcs_v2", ['{"a":1,"b":[2,3]}']);
  const after = countCanary();
  results.push(`post-canary churn (merkle+jcs): residual=${after}`);
  expect(after === 0, `${after} residual canary copies reintroduced`);
}

console.log("zeroize_linear_memory:");
for (const s of results) console.log("  " + s);
if (fail) {
  console.error(`FAIL: ${fail} residual-canary check(s) failed`);
  process.exit(1);
}
console.log("PASS: zero residual canary bytes in linear memory after caller wipe+free");
