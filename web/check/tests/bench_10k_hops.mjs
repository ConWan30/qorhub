// T-0260 timing gate: stream-verify the 10,000-hop golden session
// (157 hybrid PQ seals at 1/64 cadence) and report wall-time percentiles.
// Gate: p50 < 500 ms. No crypto.subtle delegation — all signature checks go
// through the Wasm kernel exports; Merkle batching uses kernel
// merkle_root_v2; frontier merges use the in-page pure-JS SHA-256.
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CHECK = path.resolve(HERE, "..");

const ctx = vm.createContext({ WebAssembly, TextEncoder, TextDecoder, atob, Uint8Array, DataView, JSON, Number, Array, Object, String });
ctx.globalThis = ctx;
for (const f of ["generated/qor-verify-wasm.js", "check-core.js"]) {
  vm.runInContext(fs.readFileSync(path.join(CHECK, f), "utf8"), ctx, { filename: f });
}
const Q = ctx.QorCheck;
const wasmBytes = Uint8Array.from(Buffer.from(ctx.QOR_WASM_BASE64, "base64"));
const V = Q.loadVerifierChecked(wasmBytes, ctx.QOR_WASM_SHA256);

const sessionText = fs.readFileSync(path.join(CHECK, "samples/v2/session-10k.json"), "utf8");
const doc = JSON.parse(sessionText);
if (doc.hop_count !== 10000 || doc.seals.length !== 157) {
  console.error("fixture drift: expected 10000 hops / 157 seals");
  process.exit(1);
}

// Warmup: JIT + wasm table init.
let warm = Q.sessionV2Verdict(V, sessionText, null);
if (!warm.pass || warm.seals !== 157 || warm.hops !== 10000) {
  console.error("warmup verify failed:", JSON.stringify(warm));
  process.exit(1);
}

const RUNS = 9;
const times = [];
for (let i = 0; i < RUNS; i++) {
  const t0 = performance.now();
  const r = Q.sessionV2Verdict(V, sessionText, null);
  const ms = performance.now() - t0;
  if (!r.pass || r.seals !== 157 || r.hops !== 10000 || r.verdict !== "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED") {
    console.error(`run ${i} verify failed:`, JSON.stringify(r));
    process.exit(1);
  }
  times.push(ms);
}
times.sort((a, b) => a - b);
const p50 = times[Math.floor(RUNS / 2)];
const p95 = times[Math.floor((RUNS - 1) * 0.95)];
const min = times[0];
const max = times[times.length - 1];
console.log(`bench_10k_hops: runs=${RUNS} min=${min.toFixed(1)}ms p50=${p50.toFixed(1)}ms p95=${p95.toFixed(1)}ms max=${max.toFixed(1)}ms seals=157 hops=10000`);
if (!(p50 < 500)) {
  console.error(`FAIL: p50 ${p50.toFixed(1)}ms >= 500ms budget`);
  process.exit(1);
}
console.log(`PASS: p50 ${p50.toFixed(1)}ms < 500ms`);
