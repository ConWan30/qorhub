#!/usr/bin/env node
/**
 * T-0294 Gate 1 executed wasm32 parity adapter.
 *
 * Instantiates the compiled wasm32-unknown-unknown binary
 * (qor_verify_wasm.wasm) directly in Node.js WebAssembly.Instance and
 * executes all 166 cases of tests/phase4_parity/corpus_manifest.json:
 *   - 112 conf:* via wasm export evaluate_vector_v2
 *   -  54 sdjwt:* via wasm export verify_sd_jwt_v2
 *
 * Usage:
 *   node scripts/phase4_parity/wasm_adapter.mjs \
 *     --wasm target/wasm32-unknown-unknown/release/qor_verify_wasm.wasm \
 *     --signed-sdjwt results/sdjwt_signed_replay.json \
 *     --out results/wasm32.jsonl
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "../..");

function parseArgs(argv) {
  const args = {};
  for (let i = 2; i < argv.length; i++) {
    if (argv[i].startsWith("--") && i + 1 < argv.length) {
      args[argv[i].slice(2)] = argv[++i];
    }
  }
  return args;
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function loadWasmVerifier(wasmBytes) {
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
  for (const req of [
    "memory",
    "__wbindgen_malloc",
    "__wbindgen_free",
    "evaluate_vector_v2",
    "verify_sd_jwt_v2",
  ]) {
    if (!(req in ex)) {
      throw new Error(`missing wasm export: ${req}`);
    }
  }
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });

  function put(text) {
    const bytes = enc.encode(text);
    const len = bytes.length;
    const ptr = ex.__wbindgen_malloc(len, 1) >>> 0;
    new Uint8Array(ex.memory.buffer, ptr, len).set(bytes);
    return [ptr, len];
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
    ex[name].apply(null, flat);
    const view = new DataView(ex.memory.buffer);
    const p = view.getUint32(ret, true);
    const n = view.getUint32(ret + 4, true);
    const text = dec.decode(new Uint8Array(ex.memory.buffer, p, n).slice());
    ex.__wbindgen_free(p, n, 1);
    ex.__wbindgen_free(ret, 16, 4);
    return JSON.parse(text);
  }

  return {
    evaluateVectorV2: (name, corpusJson) =>
      call("evaluate_vector_v2", [name, corpusJson]),
    verifySdJwtV2: (presentation, issuerAlgId, issuerPkHex, kbJson) =>
      call("verify_sd_jwt_v2", [presentation, issuerAlgId, issuerPkHex, kbJson]),
  };
}

function main() {
  const args = parseArgs(process.argv);
  const wasmPath =
    args.wasm ||
    path.join(
      ROOT,
      "target/wasm32-unknown-unknown/release/qor_verify_wasm.wasm"
    );
  const sdjwtPath = args["signed-sdjwt"] || process.env.PHASE4_PARITY_SDJWT;
  const outPath = args.out || process.env.PHASE4_PARITY_OUT;
  if (!sdjwtPath) {
    console.error("ERROR: --signed-sdjwt or PHASE4_PARITY_SDJWT is required");
    process.exit(2);
  }

  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmSha = sha256Hex(wasmBytes);
  const verifier = loadWasmVerifier(wasmBytes);

  const manifest = JSON.parse(
    fs.readFileSync(
      path.join(ROOT, "tests/phase4_parity/corpus_manifest.json"),
      "utf8"
    )
  );
  const conformance = fs.readFileSync(
    path.join(ROOT, "docs/specs/v2/vectors/conformance.v2.json"),
    "utf8"
  );
  const sdDoc = JSON.parse(fs.readFileSync(sdjwtPath, "utf8"));
  const sdByName = new Map(sdDoc.vectors.map((v) => [v.name, v]));

  const rows = [];
  for (const c of manifest.cases) {
    const cid = c.case_id;
    let verdict;
    if (cid.startsWith("conf:")) {
      const res = verifier.evaluateVectorV2(c.source_name, conformance);
      verdict = res.actual;
    } else if (cid.startsWith("sdjwt:")) {
      const sv = sdByName.get(c.source_name);
      if (!sv) throw new Error(`missing signed SD-JWT fixture: ${c.source_name}`);
      const res = verifier.verifySdJwtV2(
        sv.presentation,
        sv.issuer_alg_id,
        sv.issuer_pk_hex,
        sv.kb_json
      );
      verdict = res.code;
    } else {
      throw new Error(`unknown case prefix: ${cid}`);
    }
    if (verdict !== c.expected_verdict) {
      throw new Error(
        `wasm32 mismatch on ${cid}: got ${verdict} != expected ${c.expected_verdict}`
      );
    }
    const outputSha = sha256Hex(`${cid}|${verdict}|${c.input_sha256}`);
    rows.push({
      case_id: cid,
      input_sha256: c.input_sha256,
      output_sha256: outputSha,
      reason: "",
      status: "ok",
      verdict,
    });
  }

  const toolchain =
    process.env.PHASE4_PARITY_TOOLCHAIN ||
    `node ${process.version} + wasm32-unknown-unknown`;
  const header = {
    backend: "wasm32",
    corpus_sha256: manifest.corpus_sha256,
    execution: `node ${process.version} WebAssembly.Instance (wasm32-unknown-unknown sha256=${wasmSha.slice(0, 16)})`,
    toolchain,
    type: "header",
  };
  const lines = [
    JSON.stringify(header),
    ...rows.map((r) => JSON.stringify(r)),
  ].join("\n") + "\n";

  if (outPath) {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, lines, "utf8");
  }
  console.log(`wasm32 backend: ${rows.length}/${manifest.cases.length} executed (wasm_sha256=${wasmSha.slice(0, 16)})`);
}

main();
