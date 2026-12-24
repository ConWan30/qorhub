// Cross-target differential leg: Wasm (Node).
// Usage: node cross_target_dump.mjs <wasm_path> <v2_corpus> <v0_corpus> <jobs_dir>
// Binds the raw rustc export ABI (return-slot pointer + ptr/len pairs), same
// contract as web/check/check-core.js.

import { readFileSync } from "node:fs";
import { join } from "node:path";

const [wasmPath, v2Path, v0Path, jobsDir] = process.argv.slice(2);
const bytes = readFileSync(wasmPath);

const imports = {
  __wbindgen_placeholder__: { __wbindgen_describe() {} },
  __wbindgen_externref_xform__: {
    __wbindgen_externref_table_grow() { return -1; },
    __wbindgen_externref_table_set_null() {},
  },
};
const { exports: ex } = new WebAssembly.Instance(
  new WebAssembly.Module(bytes),
  imports
);

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function put(text) {
  const b = enc.encode(text);
  const ptr = ex.__wbindgen_malloc(b.length, 1) >>> 0;
  new Uint8Array(ex.memory.buffer, ptr, b.length).set(b);
  return [ptr, b.length];
}

function call(name, args) {
  const ret = ex.__wbindgen_malloc(16, 4) >>> 0;
  const flat = [ret];
  for (const a of args) {
    if (typeof a === "number") {
      flat.push(a);
    } else {
      const [p, n] = put(a);
      flat.push(p, n);
    }
  }
  ex[name](...flat);
  const view = new DataView(ex.memory.buffer);
  const p = view.getUint32(ret, true);
  const n = view.getUint32(ret + 4, true);
  const text = dec.decode(new Uint8Array(ex.memory.buffer, p, n).slice());
  ex.__wbindgen_free(p, n, 1);
  ex.__wbindgen_free(ret, 16, 4);
  return text;
}

const v2 = readFileSync(v2Path, "utf8");
const v0 = readFileSync(v0Path, "utf8");
const rd = (f) => readFileSync(join(jobsDir, f), "utf8");

const out = (id, json) => console.log(`${id} ${json}`);

out("canonicalize", call("canonicalize_jcs_v2", [rd("canon.txt")]));

const sigLines = rd("sigvecs.txt").split("\n").filter((l) => l.length);
sigLines.forEach((line, i) => {
  const f = line.split("|");
  out("verify" + i, call("verify_signature_v2", [Number(f[0]), f[1], f[2], f[3], f[4]]));
});

out("verdict", call("derive_verdict_v2", [rd("verdict.json")]));
out("merkle", call("merkle_root_v2", [rd("leaves.json")]));

for (const name of rd("names.txt").split("\n").filter((l) => l.length)) {
  out("eval:" + name, call("evaluate_vector_v2", [name, v2]));
}

out("run_v2", call("run_conformance_vectors_v2", [v2]));
out("run_v0", call("run_conformance_vectors", [v0]));
