#!/usr/bin/env node
/**
 * Wave W5 (W5-SC-01): Wasm backend driver for qor.adversarial.v1 (36 vectors).
 * Instantiates the compiled wasm32-unknown-unknown binary directly in Node.js
 * WebAssembly.Instance and measures per-vector CPU and linear-memory budgets.
 */

import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const CORPUS_PATH = path.join(ROOT, "docs/specs/v2/vectors/adversarial.v1.json");
const WASM_JS = path.join(ROOT, "web/check/generated/qor-verify-wasm.js");

const ctx = { console, TextEncoder, TextDecoder, Uint8Array, WebAssembly, atob };
ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(WASM_JS, "utf8"), ctx, { filename: "qor-verify-wasm.js" });

const wasmBytes = Uint8Array.from(Buffer.from(ctx.QOR_WASM_BASE64, "base64"));
const mod = new WebAssembly.Module(wasmBytes);
const imports = {
  __wbindgen_placeholder__: { __wbindgen_describe: () => {} },
  __wbindgen_externref_xform__: {
    __wbindgen_externref_table_grow: () => -1,
    __wbindgen_externref_table_set_null: () => {},
  },
};
const instance = new WebAssembly.Instance(mod, imports);
const ex = instance.exports;
const enc = new TextEncoder();
const dec = new TextDecoder();

function call1Str(fnName, s) {
  const ret = ex.__wbindgen_malloc(16, 4) >>> 0;
  const bytes = enc.encode(s);
  const ptr = ex.__wbindgen_malloc(bytes.length, 1) >>> 0;
  new Uint8Array(ex.memory.buffer, ptr, bytes.length).set(bytes);
  ex[fnName](ret, ptr, bytes.length);
  const view = new DataView(ex.memory.buffer);
  const rPtr = view.getUint32(ret, true);
  const rLen = view.getUint32(ret + 4, true);
  const out = dec.decode(new Uint8Array(ex.memory.buffer, rPtr, rLen).slice());
  ex.__wbindgen_free(rPtr, rLen, 1);
  ex.__wbindgen_free(ret, 16, 4);
  return { out, ioBytes: bytes.length + rLen + 16 };
}

const corpus = JSON.parse(fs.readFileSync(CORPUS_PATH, "utf8"));
const vectors = corpus.vectors;
const lines = [];
let maxCpu = 0;
let maxMem = 0;

for (const vec of vectors) {
  const single = JSON.stringify({ schema: "qor.adversarial.v1", vectors: [vec] });
  const linearBefore = ex.memory.buffer.byteLength;
  const t0 = process.hrtime.bigint();
  const { out, ioBytes } = call1Str("run_adversarial_vectors_v1", single);
  const cpuUs = Number((process.hrtime.bigint() - t0) / 1000n);
  const linearDelta = Math.max(0, ex.memory.buffer.byteLength - linearBefore);
  const memBytes = linearDelta + ioBytes;

  const doc = JSON.parse(out);
  if (!doc.ok) {
    console.error("Wasm adversarial vector failed:", out);
    process.exit(1);
  }
  const r = doc.results[0];
  if (!r.passed) {
    console.error("Wasm vector failed:", r);
    process.exit(1);
  }
  if (cpuUs > r.max_cpu_us) {
    console.error(`Wasm cpu budget exceeded on ${r.id}: ${cpuUs}us > ${r.max_cpu_us}us`);
    process.exit(1);
  }
  if (memBytes > r.max_mem_bytes) {
    console.error(`Wasm mem budget exceeded on ${r.id}: ${memBytes}B > ${r.max_mem_bytes}B`);
    process.exit(1);
  }
  maxCpu = Math.max(maxCpu, cpuUs);
  maxMem = Math.max(maxMem, memBytes);
  lines.push(JSON.stringify({
    backend: "wasm",
    id: r.id,
    name: r.name,
    verdict: r.verdict,
    error: r.error,
    cpu_us: cpuUs,
    mem_bytes: memBytes,
  }));
}

const outPath = (process.env.QOR_ADVERSARIAL_OUT || "").trim();
if (outPath) {
  fs.writeFileSync(outPath, lines.join("\n") + "\n", "utf8");
}
console.log(`wasm qor.adversarial.v1: ${vectors.length}/${vectors.length} PASS (max_cpu_us=${maxCpu}, max_mem_bytes=${maxMem})`);
