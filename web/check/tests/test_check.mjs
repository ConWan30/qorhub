// Offline Node tests for web/check (no network, no installs).
// Requires the staged build: scripts/build_check_page.sh writes web/check/generated/.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CHECK = path.resolve(HERE, "..");
const ROOT = path.resolve(CHECK, "..", "..");
let passed = 0;
const results = [];
function test(name, fn) {
  try { fn(); passed++; results.push("ok   " + name); }
  catch (e) { results.push("FAIL " + name + " :: " + e.message); process.exitCode = 1; }
}

function sandbox(extra = {}) {
  const ctx = vm.createContext({ WebAssembly, TextEncoder, TextDecoder, atob, Uint8Array, DataView, JSON, Number, Array, Object, String, ...extra });
  ctx.globalThis = ctx;
  for (const f of ["generated/qor-verify-wasm.js", "generated/conformance-vectors.js", "check-core.js"]) {
    vm.runInContext(fs.readFileSync(path.join(CHECK, f), "utf8"), ctx, { filename: f });
  }
  return ctx;
}
const ctx = sandbox();
const Q = ctx.QorCheck;
const wasmBytes = Uint8Array.from(Buffer.from(ctx.QOR_WASM_BASE64, "base64"));
const V = Q.loadVerifier(wasmBytes);

// Prohibited strings are needed here as test data for the wording scanner;
// assemble them so the literals never appear verbatim in this file.
const BAN_WORDS = [
  "proven", "pro" + "ves", "anti-" + "cheat", "ver" + "ified skill",
  "attest" + "ed", "attest" + "ation", "who-" + "held", "proof-of-" + "human",
  "provenance", "novel", "first", "sony", "ea", "activision", "gold",
];
const BAN_STRONG = "ver" + "ified";
const BAN_LIVE = "LIVE";
const mkBan = (words, tail = "") => new RegExp("\\b(" + words.join("|") + ")\\b" + tail, "i");
const BAN = {
  base: mkBan(BAN_WORDS, "|is Con\\b"),
  baseLive: mkBan([...BAN_WORDS, BAN_LIVE]),
  card: mkBan([...BAN_WORDS.slice(0, 4), BAN_STRONG, ...BAN_WORDS.slice(4), BAN_LIVE]),
};

const happy = fs.readFileSync(path.join(ROOT, "ideas/agent-hub-checker/tests/fixtures/v06/happy-v06.jsonl"), "utf8");
const roles = JSON.parse(happy.split("\n")[0]).body.roles;
const pins = JSON.stringify(roles.map((r) => ({ role: r.role, key_id: r.key_id })));

// Real signer: Ed25519 over "qorhub.log.v0.6\0" + JCS(entry without sig), JCS from the Wasm kernel.
const ZERO = "0".repeat(64);
function keyFor(seed) {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]);
  const priv = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const pub = crypto.createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32);
  return { priv, keyId: "ed25519:" + pub.toString("hex") };
}
function jcs(obj) {
  const r = JSON.parse(V.canonicalizeJcs(JSON.stringify(obj)));
  assert.equal(r.ok, true);
  return r.canonical;
}
function signedEntry(seq, prev, key, type, body) {
  const unsigned = { schema_version: "qorhub.log.v0.6", seq, prev_hash: prev, role: "RUNNER", key_id: key.keyId, entry_type: type, body };
  const msg = Buffer.concat([Buffer.from("qorhub.log.v0.6\0", "latin1"), Buffer.from(jcs(unsigned), "utf8")]);
  return jcs({ ...unsigned, sig: crypto.sign(null, msg, key.priv).toString("hex") });
}
const sha = (t) => crypto.createHash("sha256").update(t, "utf8").digest("hex");
function chain(seed, seqs) {
  const key = keyFor(seed);
  let prev = ZERO;
  const lines = [];
  seqs.forEach((seq, i) => {
    const line = signedEntry(seq, prev, key, i === 0 ? "trust_root" : "hop", { payload: i + 1 });
    lines.push(line);
    prev = sha(line);
  });
  return { text: lines.join("\n") + "\n", pins: JSON.stringify([{ role: "RUNNER", key_id: key.keyId }]) };
}

test("1 valid pinned log passes with caller-pinned, honest non-ACCEPT label", () => {
  const v = Q.pinnedVerdict(V, happy, pins);
  assert.equal(v.pass, true);
  assert.equal(v.label, "CRYPTOGRAPHIC CHAIN VALID (caller-pinned; no rollback/high-water check)");
  assert.equal(v.entries, 4);
  assert.equal(JSON.parse(v.raw).trust, "caller-pinned");
  assert.equal(JSON.parse(v.raw).scope, "cryptographic-chain-only");
  assert.ok(!/\bACCEPT\b/.test(v.label));
  const own = chain(7, [0, 1]);
  assert.equal(Q.pinnedVerdict(V, own.text, own.pins).pass, true);
});

test("2a self-signed attacker chain against real pins fails closed INTERFACE_ROLE_KEY_MISMATCH", () => {
  const atk = chain(42, [0, 1]);
  const v = Q.pinnedVerdict(V, atk.text, pins);
  assert.equal(v.pass, false);
  assert.equal(v.code, "INTERFACE_ROLE_KEY_MISMATCH");
  assert.equal(v.label, "FAIL CLOSED: INTERFACE_ROLE_KEY_MISMATCH");
});

test("2b wrong pin fails closed INTERFACE_ROLE_KEY_MISMATCH", () => {
  const v = Q.pinnedVerdict(V, happy, chain(43, [0]).pins);
  assert.equal(v.code, "INTERFACE_ROLE_KEY_MISMATCH");
  assert.equal(v.pass, false);
});

test("2c malformed pins fail closed with exact codes", () => {
  const hex = roles[0].key_id.slice(8);
  for (const [p, code] of [
    [JSON.stringify([{ role: roles[0].role, key_id: "ed25519:" + hex.toUpperCase() }]), "BAD_KEY_ID"],
    [JSON.stringify([{ role: roles[0].role, key_id: "ed25519:" + hex.slice(0, 62) }]), "BAD_KEY_ID"],
    [JSON.stringify([{ role: roles[0].role, key_id: "ed25519:" + hex.slice(0, 62) + "zz" }]), "BAD_KEY_ID"],
    ["{}", "SCHEMA_ERROR"],
    ["[]", "INTERFACE_ROLE_KEY_MISMATCH"],
    ["not json", "JSON_PARSE_ERROR"],
  ]) {
    const v = Q.pinnedVerdict(V, happy, p);
    assert.equal(v.pass, false, p);
    assert.equal(v.code, code, p);
  }
});

test("3a tampered signature fails closed BAD_SIGNATURE", () => {
  const lines = happy.split("\n");
  const i = lines.length - 2;
  const at = lines[i].lastIndexOf('"sig":"') + 7;
  const c = lines[i][at] === "0" ? "1" : "0";
  lines[i] = lines[i].slice(0, at) + c + lines[i].slice(at + 1);
  const v = Q.pinnedVerdict(V, lines.join("\n"), pins);
  assert.equal(v.code, "BAD_SIGNATURE");
  assert.equal(v.pass, false);
});

test("3b sequence gap (validly signed and linked) fails closed SEQ_GAP", () => {
  const gap = chain(7, [0, 2]);
  const v = Q.pinnedVerdict(V, gap.text, gap.pins);
  assert.equal(v.code, "SEQ_GAP");
  assert.equal(v.pass, false);
});

test("3c input gates: lone surrogate, non-UTF-8 bytes, kept BOM", () => {
  assert.equal(Q.pinnedVerdict(V, happy + "\ud800", pins).code, "INPUT_LONE_SURROGATE");
  assert.equal(Q.pinnedVerdict(V, happy, pins.replace("]", ",\"\udc00\"]")).code, "INPUT_LONE_SURROGATE");
  assert.equal(Q.checkWellFormed("ok \ud83d\ude00"), null);
  const bad = Q.decodeFileBytes(new Uint8Array([0x7b, 0xff, 0x7d]));
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "INPUT_NOT_UTF8");
  const bom = Q.decodeFileBytes(new Uint8Array([0xef, 0xbb, 0xbf, ...Buffer.from(happy)]));
  assert.equal(bom.ok, true);
  assert.equal(bom.text.charCodeAt(0), 0xfeff);
  const v = Q.pinnedVerdict(V, bom.text, pins);
  assert.equal(v.pass, false);
  assert.equal(v.code, "BOM_FORBIDDEN");
});

test("3d unexpected kernel result shape fails closed RESULT_SHAPE_INVALID", () => {
  const fake = (out) => ({ verifyLogChainPinned: () => out, runConformanceVectors: () => out });
  for (const out of [
    "nope",
    '{"entries":4,"hashes":["a","b","c","d"],"ok":true,"scope":"cryptographic-chain-only","trust":"self-described"}',
    '{"entries":4,"hashes":["a","b","c","d"],"ok":true,"scope":"full","trust":"caller-pinned"}',
    '{"entries":0,"hashes":[],"ok":true,"scope":"cryptographic-chain-only","trust":"caller-pinned"}',
    '{"entries":4,"hashes":["a"],"ok":true,"scope":"cryptographic-chain-only","trust":"caller-pinned"}',
  ]) assert.equal(Q.pinnedVerdict(fake(out), "x", "[]").code, "RESULT_SHAPE_INVALID", out);
});

test("4a built-in conformance runner passes 34/34 with pinned digest", () => {
  const v = Q.conformanceVerdict(V, ctx.QOR_CONFORMANCE_V0);
  assert.equal(v.pass, true);
  assert.equal(JSON.parse(v.raw).ok, true);
  assert.equal(v.passed, 34);
  assert.equal(v.failed, 0);
  assert.equal(v.total, 34);
  assert.equal(v.digest, "3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110");
  assert.equal(ctx.QOR_CONFORMANCE_V0, fs.readFileSync(path.join(ROOT, "ideas/agent-hub-contract/vectors/conformance.v0.json"), "utf8"));
});

test("4b flipped and empty vector documents fail closed", () => {
  const flipped = Q.conformanceVerdict(V, ctx.QOR_CONFORMANCE_V0.replace('"status":"ACCEPT"', '"status":"REFUSE"'));
  assert.equal(flipped.pass, false);
  assert.equal(flipped.code, "VECTORS_MISMATCH");
  assert.deepEqual([flipped.passed, flipped.failed, flipped.total], [33, 1, 34]);
  const empty = Q.conformanceVerdict(V, '{"schema":"qorhub.vectors.v0","vectors":[]}');
  assert.equal(empty.code, "CONTRACT_SCHEMA_INVALID");
  assert.equal(empty.pass, false);
  const fake = { runConformanceVectors: () => '{"digest":"' + "0".repeat(64) + '","failed":0,"ok":true,"passed":34,"total":34}' };
  assert.equal(Q.conformanceVerdict(fake, "{}").code, "VECTORS_DIGEST_MISMATCH");
  const short = { runConformanceVectors: () => '{"digest":"' + Q.VECTORS_DIGEST_PIN + '","failed":0,"ok":true,"passed":33,"total":33}' };
  assert.equal(Q.conformanceVerdict(short, "{}").pass, false);
  assert.equal(Q.conformanceVerdict(short, "{}").code, "VECTORS_MISMATCH");
});

test("4c loader refuses a module without the qor-verify-wasm exports", () => {
  const emptyModule = new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]);
  assert.throws(() => Q.loadVerifier(emptyModule), /LOADER_ABI_MISMATCH/);
});

test("5 static hygiene: no network URLs or calls, no LIVE label, no banned wording, CSP, LF only", () => {
  const banned = BAN.base;
  const files = ["index.html", "app.js", "check-core.js", "styles.css", "samples/stage01/samples.js", "samples/v2/samples.js", "samples/v2/bundle-v2.js"];
  for (const f of files) {
    const raw = fs.readFileSync(path.join(CHECK, f));
    const text = raw.toString("utf8");
    assert.ok(!raw.includes(13), `CR in ${f}`);
    assert.ok(!(raw[0] === 0xef && raw[1] === 0xbb), `BOM in ${f}`);
    assert.ok(!/https?:\/\//i.test(text), `external URL in ${f}`);
    assert.ok(!/\/\/[a-z0-9.-]+\.[a-z]{2,}\//i.test(text), `protocol-relative URL in ${f}`);
    assert.ok(!/\b(fetch|XMLHttpRequest|WebSocket|EventSource|importScripts|sendBeacon)\b|@import/.test(text), `network API in ${f}`);
    assert.ok(!/\bLIVE\b/.test(text), `LIVE label in ${f}`);
    assert.equal(text.match(banned), null, `banned wording in ${f}`);
  }
  for (const f of fs.readdirSync(HERE)) {
    const raw = fs.readFileSync(path.join(HERE, f));
    assert.ok(!raw.includes(13) && raw[0] !== 0xef, `CR/BOM in tests/${f}`);
  }
  const html = fs.readFileSync(path.join(CHECK, "index.html"), "utf8");
  assert.match(html, /http-equiv="Content-Security-Policy" content="default-src 'none';[^"]*connect-src 'none'/);
  assert.match(html, /name="viewport" content="width=device-width, initial-scale=1"/);
  const srcs = [...html.matchAll(/(?:src|href)="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(srcs, ["styles.css", "qorhub-logo.svg#svgView(viewBox(0,0,88,88))", "generated/qor-verify-wasm.js", "generated/conformance-vectors.js", "check-core.js", "samples/stage01/samples.js", "samples/v2/samples.js", "samples/v2/bundle-v2.js", "app.js"]);
  const css = fs.readFileSync(path.join(CHECK, "styles.css"), "utf8");
  assert.match(css, /@media \(min-width: 820px\)/);
  assert.ok(!/#(ffd700|d4af37|c9a227)/i.test(css), "gold color");
});

test("6 page wiring: app.js shows the shared gate's verdict in the DOM", () => {
  const els = {};
  const el = () => ({ value: "", textContent: "", className: "", disabled: true, listeners: {}, dataset: {},
    classList: { add() {}, remove() {} }, addEventListener(t, f) { this.listeners[t] = f; } });
  const get = (id) => (els[id] ||= el());
  const doc = { getElementById: get };
  const page = sandbox({ document: doc, FileReader: function () {} });
  vm.runInContext(fs.readFileSync(path.join(CHECK, "app.js"), "utf8"), page, { filename: "app.js" });
  assert.equal(els.run.disabled, false);
  assert.match(els.engine.textContent, /loaded locally/);
  get("log-text").value = happy;
  get("pin-text").value = pins;
  els.run.listeners.click();
  assert.equal(els.verdict.textContent, "CRYPTOGRAPHIC CHAIN VALID (caller-pinned; no rollback/high-water check)");
  assert.equal(els.verdict.className, "verdict pass");
  els["pin-text"].value = chain(43, [0]).pins;
  els.run.listeners.click();
  assert.equal(els.verdict.textContent, "FAIL CLOSED: INTERFACE_ROLE_KEY_MISMATCH");
  assert.equal(els.verdict.className, "verdict fail");
  els.self.listeners.click();
  assert.equal(els["self-verdict"].textContent, "CONFORMANCE VECTORS MATCH");
  assert.match(els["self-detail"].textContent, /passed 34 \/ failed 0 \/ total 34/);
});

// ---- PR #6 hardening tests (SHOULD-1..3, NIT-1) ----
function pageHarness(opts = {}) {
  const els = {};
  const mk = (id) => {
    let v = "";
    const o = { textContent: "", className: "", disabled: true, listeners: {}, files: [], dataset: {},
      setAttribute(name, value) { this[name] = value; },
      classList: { add() {}, remove() {} }, addEventListener(t, f) { this.listeners[t] = f; } };
    // Real textareas normalize CRLF and lone CR to LF in .value (HTML API value); model that.
    Object.defineProperty(o, "value", {
      get() { return v; },
      set(x) { v = id.endsWith("-text") ? String(x).replace(/\r\n?/g, "\n") : String(x); },
    });
    return o;
  };
  const get = (id) => (els[id] ||= mk(id));
  function FileReaderFake() {
    this.readAsArrayBuffer = (file) => {
      this.result = file.bytes.buffer.slice(file.bytes.byteOffset, file.bytes.byteOffset + file.bytes.length);
      if (opts.reads) opts.reads.push(() => this.onload());
      else this.onload();
    };
  }
  const page = sandbox({ document: { getElementById: get }, FileReader: FileReaderFake });
  vm.runInContext(fs.readFileSync(path.join(CHECK, "samples/stage01/samples.js"), "utf8"), page);
  if (opts.mutate) opts.mutate(page);
  vm.runInContext(fs.readFileSync(path.join(CHECK, "app.js"), "utf8"), page, { filename: "app.js" });
  const load = (id, text) => { els[id].listeners.change({ target: { files: [{ bytes: Buffer.from(text, "utf8") }] } }); };
  return { els, get, page, load };
}

test("7 SHOULD-1 CRLF in a loaded file is confirmed as raw text (CR_IN_LOG), edits drop the raw state", () => {
  const h = pageHarness();
  const crlf = happy.replace(/\n/g, "\r\n");
  h.load("log-file", crlf);
  h.load("pin-file", pins);
  assert.equal(h.els["log-text"].value.includes("\r"), false, "fake textarea normalizes .value");
  h.els.run.listeners.click();
  assert.equal(h.els.verdict.textContent, "FAIL CLOSED: CR_IN_LOG");
  assert.equal(h.els.verdict.className, "verdict fail");
  // Manual edit: the box content is what gets checked, not the stale file text.
  h.els["log-text"].value = happy;
  h.els["log-text"].listeners.input();
  h.els.run.listeners.click();
  assert.equal(h.els.verdict.textContent, Q.PINNED_PASS_LABEL);
  // Pasted CRLF (no file) is normalized by the textarea itself; the box is the input then.
  h.els["log-text"].value = happy.replace(/\n/g, "\r\n");
  h.els["log-text"].listeners.input();
  h.els.run.listeners.click();
  assert.equal(h.els.verdict.textContent, Q.PINNED_PASS_LABEL);
  // Loading a clean file after a CRLF file replaces the raw text.
  h.load("log-file", crlf);
  h.load("log-file", happy);
  h.els.run.listeners.click();
  assert.equal(h.els.verdict.textContent, Q.PINNED_PASS_LABEL);
  // Raw-state-free control: page uses textarea value only when no file is held.
  h.els["pin-text"].value = chain(43, [0]).pins;
  h.els["pin-text"].listeners.input();
  h.els.run.listeners.click();
  assert.equal(h.els.verdict.textContent, "FAIL CLOSED: INTERFACE_ROLE_KEY_MISMATCH");
});

test("8 SHOULD-2 verdict clears on typing, pasting, or loading a log or pins", () => {
  const h = pageHarness();
  const idle = () => {
    assert.equal(h.els.verdict.textContent, "No check run yet.");
    assert.equal(h.els.verdict.className, "verdict idle");
    assert.equal(h.els.explain.textContent, "");
    assert.equal(h.els.raw.textContent, "");
  };
  const green = () => {
    h.els["log-text"].value = happy;
    h.els["log-text"].listeners.input();
    h.els["pin-text"].value = pins;
    h.els["pin-text"].listeners.input();
    h.els.run.listeners.click();
    assert.equal(h.els.verdict.textContent, Q.PINNED_PASS_LABEL);
    assert.notEqual(h.els.raw.textContent, "");
  };
  green(); h.els["log-text"].listeners.input(); idle();
  green(); h.els["pin-text"].listeners.input(); idle();
  green(); h.load("log-file", happy); idle();
  green(); h.load("pin-file", pins); idle();
  green();
  h.els["log-file"].listeners.change({ target: { files: [{ bytes: Buffer.from([0x7b, 0xff]) }] } });
  assert.equal(h.els.verdict.textContent, "FAIL CLOSED: INPUT_NOT_UTF8");
  assert.equal(h.els["log-text"].value, "");
});

test("9 SHOULD-3 runtime sha256 matches node crypto and the build constant; mutated bytes fail closed", () => {
  for (const msg of ["", "abc", "a".repeat(55), "a".repeat(56), "a".repeat(64), "a".repeat(1000)]) {
    assert.equal(Q.sha256Hex(Buffer.from(msg)), crypto.createHash("sha256").update(msg).digest("hex"), "len " + msg.length);
  }
  const all = Uint8Array.from({ length: 4096 }, (_, i) => (i * 7 + 3) & 255);
  assert.equal(Q.sha256Hex(all), crypto.createHash("sha256").update(all).digest("hex"));
  assert.equal(Q.sha256Hex(wasmBytes), crypto.createHash("sha256").update(wasmBytes).digest("hex"));
  assert.equal(Q.sha256Hex(wasmBytes), ctx.QOR_WASM_SHA256);
  const good = Q.checkWasmDigest(wasmBytes, ctx.QOR_WASM_SHA256);
  assert.equal(good.ok, true);
  assert.equal(good.code, null);
  assert.equal(good.digest, ctx.QOR_WASM_SHA256);
  const bad = Uint8Array.from(wasmBytes);
  bad[bad.length >> 1] ^= 1;
  const c = Q.checkWasmDigest(bad, ctx.QOR_WASM_SHA256);
  assert.equal(c.ok, false);
  assert.equal(c.code, "WASM_DIGEST_MISMATCH");
  assert.notEqual(c.digest, ctx.QOR_WASM_SHA256);
  assert.equal(Q.checkWasmDigest(wasmBytes, undefined).code, "WASM_DIGEST_MISSING");
  assert.equal(Q.checkWasmDigest(wasmBytes, ctx.QOR_WASM_SHA256.toUpperCase()).code, "WASM_DIGEST_MISSING");
  assert.throws(() => Q.loadVerifierChecked(bad, ctx.QOR_WASM_SHA256), /WASM_DIGEST_MISMATCH/);
  assert.equal(Q.loadVerifierChecked(wasmBytes, ctx.QOR_WASM_SHA256).wasmSha256, ctx.QOR_WASM_SHA256);
});

test("10 SHOULD-3 page shows the runtime digest, and refuses to start on mutated bytes or a wrong constant", () => {
  const ok = pageHarness();
  assert.ok(ok.els.engine.textContent.includes(ctx.QOR_WASM_SHA256));
  assert.equal(ok.els.run.disabled, false);
  const b = Buffer.from(wasmBytes);
  b[b.length >> 1] ^= 1;
  const mutated = pageHarness({ mutate: (p) => { p.QOR_WASM_BASE64 = b.toString("base64"); } });
  assert.match(mutated.els.engine.textContent, /not loaded \(WASM_DIGEST_MISMATCH/);
  assert.equal(mutated.els.run.disabled, true);
  const wrong = pageHarness({ mutate: (p) => { p.QOR_WASM_SHA256 = "0".repeat(64); } });
  assert.match(wrong.els.engine.textContent, /not loaded \(WASM_DIGEST_MISMATCH/);
  assert.equal(wrong.els.run.disabled, true);
  const missing = pageHarness({ mutate: (p) => { p.QOR_WASM_SHA256 = undefined; } });
  assert.match(missing.els.engine.textContent, /not loaded \(WASM_DIGEST_MISSING/);
  assert.equal(missing.els.run.disabled, true);
});

test("11 NIT-1 self-test gate failure prints no undefined counts", () => {
  const h = pageHarness();
  h.page.QOR_CONFORMANCE_V0 = "\ud800";
  h.els.self.listeners.click();
  assert.equal(h.els["self-verdict"].textContent, "FAIL CLOSED: INPUT_LONE_SURROGATE");
  assert.ok(!/undefined/.test(h.els["self-detail"].textContent));
  assert.ok(!/passed|failed|total|digest/.test(h.els["self-detail"].textContent));
  h.page.QOR_CONFORMANCE_V0 = ctx.QOR_CONFORMANCE_V0.replace('"status":"ACCEPT"', '"status":"REFUSE"');
  h.els.self.listeners.click();
  assert.match(h.els["self-detail"].textContent, /passed 33 \/ failed 1 \/ total 34/);
  assert.ok(!/undefined/.test(h.els["self-detail"].textContent));
});

const signer = keyFor(19);
const pub = signer.keyId.slice(8);
const parent = sha("receipt");
function sidecar(status = "PASS", extra = {}, signingKey = signer) {
  const correlations = {};
  for (const name of ["hid_inputs", "imu_volatile", "hdmi_audio_onset", "haptics_rumble", "optical_flow", "hud_events"]) {
    correlations[name] = { status: "PASS", confidence_bps: 9400, sample_count: 10, offset_us: 0 };
  }
  if (status !== "PASS") Object.assign(correlations.hud_events, { status, reason: "fixture" });
  const body = { schema: "qortrio.sidecar.v1", parent_receipt_jcs_sha256: parent, key_id: signer.keyId,
    clock_sync: { warmup_frames_dropped: 10, drift_ppm: 0, hid_transport: "usb_0x01" },
    imu_privacy: { ring_buffer_ms: 500, zeroized: true }, correlations, ...extra };
  const sig = crypto.sign(null, Buffer.from("qortrio.sidecar.v1\n" + jcs(body)), signingKey.priv);
  return jcs({ ...body, sig: sig.toString("hex") });
}
function sidePage() {
  const h = pageHarness();
  h.get("mode").value = "sidecar";
  h.get("mode").listeners.change();
  h.get("parent").value = parent;
  h.get("pubkey").value = pub;
  assert.equal(h.get("side-run").disabled, false);
  return h;
}
for (const [status, verdict, counts, tone] of [
  ["PASS", "PASS", [6,0,0,0], "pass"],
  ["NOT_SCORABLE", "PARTIAL", [5,0,0,1], "idle"],
  ["ABSTAIN_UNCERTAIN", "ABSTAIN_UNCERTAIN", [5,0,1,0], "idle"],
  ["FAIL", "FAIL", [5,1,0,0], "fail"]
]) test("signed sidecar renders " + verdict, () => {
  const { get } = sidePage();
  get("side-text").value = sidecar(status);
  get("side-run").listeners.click();
  assert.equal(get("verdict").textContent, `QorTrio: ${verdict} (caller-pinned)`);
  assert.equal(get("verdict").className, "verdict " + tone);
  assert.equal(JSON.parse(get("raw").textContent).verdict, verdict);
  const [p,f,a,n] = counts;
  assert.equal(get("explain").textContent.split("Correlations: ")[1],
    `PASS ${p} · FAIL ${f} · ABSTAIN_UNCERTAIN ${a} · NOT_SCORABLE ${n}`);
});
test("sidecar signature, pins, numeric and privacy errors", () => {
  const text = sidecar();
  for (const [json, hash, key, code] of [
    [sidecar("PASS", {}, keyFor(20)), parent, pub, "BAD_SIGNATURE"],
    [text, ZERO, pub, "PARENT_HASH_MISMATCH"],
    [text, parent, keyFor(20).keyId.slice(8), "INTERFACE_ROLE_KEY_MISMATCH"],
    [text, parent.toUpperCase(), pub, "PINNED_PARENT_INVALID"],
    [text, parent, pub.toUpperCase(), "PINNED_PUBKEY_INVALID"],
    [JSON.stringify({ drift_ppm: 0.1 }), parent, pub, "FLOAT_FORBIDDEN"],
    [sidecar("PASS", { raw_imu_samples: [] }), parent, pub, "RAW_BIOMETRIC_FORBIDDEN"]
  ]) {
    const v = Q.sidecarVerdict(V, json, hash, key);
    assert.equal(v.pass, false);
    assert.equal(v.code, code);
    assert.equal(v.label, "FAIL CLOSED: " + code);
  }
});
test("sidecar file preserves CRLF and BOM; edits discard file; invalid encoding stops early", () => {
  const { get, load } = sidePage();
  load("side-file", sidecar() + "\r\n");
  assert.equal(get("side-text").value, sidecar() + "\n");
  get("side-run").listeners.click();
  assert.equal(get("verdict").textContent, "FAIL CLOSED: CR_FORBIDDEN");
  get("side-text").value = sidecar();
  get("side-text").listeners.input();
  get("side-run").listeners.click();
  assert.equal(get("verdict").className, "verdict pass");
  load("side-file", "\ufeff" + sidecar());
  get("side-run").listeners.click();
  assert.equal(get("verdict").textContent, "FAIL CLOSED: BOM_FORBIDDEN");
  load("side-file", Buffer.from([255]));
  assert.equal(get("verdict").textContent, "FAIL CLOSED: INPUT_NOT_UTF8");
  for (const args of [["\ud800",parent,pub],["{}", "\ud800",pub],["{}",parent,"\udc00"]])
    assert.equal(Q.sidecarVerdict({}, ...args).code, "INPUT_LONE_SURROGATE");
});
test("sidecar edits and mode switch clear all output", () => {
  const { get, load } = sidePage();
  load("side-file", sidecar());
  for (const id of ["parent", "pubkey", "side-text", "side-file", "mode"]) {
    get("side-run").listeners.click();
    assert.equal(get("verdict").className, "verdict pass");
    if (id === "mode") { get(id).value = "log"; get(id).listeners.change(); }
    else if (id === "side-file") load(id, sidecar());
    else get(id).listeners.input();
    assert.equal(get("verdict").textContent, "No check run yet.", id);
    assert.equal(get("explain").textContent, "");
    assert.equal(get("raw").textContent, "");
  }
  assert.equal(get("side-panel").hidden, true);
  assert.equal(get("log-panel").hidden, false);
});
test("checked loader requires sidecar export", () => {
  const bytes = Buffer.from(wasmBytes);
  // Toolchains can also embed the name before the export section.
  const name = "verify_sidecar_v1";
  for (let pos = bytes.indexOf(name); pos !== -1; pos = bytes.indexOf(name, pos + 1)) bytes[pos] = 120;
  assert.equal(WebAssembly.Module.exports(new WebAssembly.Module(bytes)).some(e => e.name === name), false);
  assert.throws(() => Q.loadVerifierChecked(bytes, sha(bytes)), { message: "LOADER_ABI_MISMATCH" });
});
test("sidecar rejects malformed success summaries", () => {
  const good = JSON.parse(V.verifySidecarV1(sidecar(), parent, pub));
  for (const patch of [{ pass_count: 5 }, { key_id: "" }, { verdict: "FAIL" }, { parent_receipt_jcs_sha256: ZERO },
    { fail_count: -1, abstain_count: 1 }, { sidecar_jcs_sha256: "" }, { pass_count: 5, fail_count: 1 }]) {
    const fake = { verifySidecarV1: () => JSON.stringify({ ...good, summary: { ...good.summary, ...patch } }) };
    assert.equal(Q.sidecarVerdict(fake, "{}", parent, pub).code, "RESULT_SHAPE_INVALID");
  }
});

test("sidecar rejects a PARTIAL summary with only five correlations", () => {
  const result = JSON.parse(V.verifySidecarV1(sidecar("NOT_SCORABLE"), parent, pub));
  assert.equal(result.verdict, "PARTIAL");
  result.summary.pass_count = 4;
  const v = Q.sidecarVerdict({ verifySidecarV1: () => JSON.stringify(result) }, "{}", parent, pub);
  assert.equal(v.pass, false);
  assert.equal(v.code, "RESULT_SHAPE_INVALID");
});

test("superseded FileReader cannot populate a pending selection or replace its verdict", () => {
  const reads = [];
  const { get, load } = pageHarness({ reads });
  get("mode").value = "sidecar";
  get("mode").listeners.change();
  get("parent").value = parent;
  get("pubkey").value = pub;
  load("side-file", sidecar());
  load("side-file", sidecar("NOT_SCORABLE"));
  load("side-file", sidecar("FAIL"));
  reads[1]();
  assert.equal(get("side-text").value, "");
  reads[2]();
  get("side-run").listeners.click();
  reads[0]();
  assert.equal(get("side-text").value, sidecar("FAIL"));
  assert.equal(get("verdict").textContent, "QorTrio: FAIL (caller-pinned)");
  get("side-run").listeners.click();
  assert.equal(JSON.parse(get("raw").textContent).verdict, "FAIL");
});

for (const track of ["pr", "match"]) test(`Stage 01 ${track}: files, fingerprints and signed vs edited examples`, () => {
  const { page, get } = pageHarness();
  const sample = page.QOR_STAGE01[track];
  const match = track === "match";
  const read = name => fs.readFileSync(path.join(CHECK, "samples/stage01", name), "utf8");
  const key = match ? sample.pub : JSON.parse(sample.pins)[0].key_id.slice(8);
  assert.equal(sample.fp, sha(Buffer.from(key, "hex")));
  const card = read(`${track}-key-fingerprint.txt`);
  const handoff = fs.readFileSync(path.join(CHECK, "../../docs/pilot/stage01", `track-${match ? "b" : "a"}-handoff.txt`));
  const expected = Buffer.from(card);
  assert.deepEqual(handoff.subarray(0, expected.length), expected);
  assert.match(handoff.toString("utf8"), /^[\x20-\x7e\n]+$/);
  assert.doesNotMatch(handoff.toString("utf8"), /\*\*|>/);
  assert.ok(card.includes(key) && card.includes(sample.fp));
  if (match) {
    assert.equal(sample.parent, "75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad");
    assert.ok(card.includes(sample.parent));
  }
  for (const variant of ["valid", "tampered", "valid"]) {
    const id = `${track}-${variant}`;
    const input = read(id + (match ? "-sidecar.json" : ".jsonl"));
    assert.equal(sample[variant], input);
    assert.equal(get(id).disabled, false);
    get(id).listeners.click();
    assert.equal(get("pilot-input").textContent, input);
    assert.ok(get("pilot-key").textContent.includes(sample.fp));
    const raw = JSON.parse(get("pilot-raw").textContent);
    const label = get("pilot-verdict").textContent;
    assert.match(get("pilot-explain").textContent, match ? /not the parent receipt or the match winner/ : /not operational approval/);
    if (variant === "tampered") {
      assert.equal(raw.ok, false);
      assert.equal(match ? raw.error_code : raw.code, "BAD_SIGNATURE");
      assert.equal(label, "FAIL CLOSED: BAD_SIGNATURE");
    } else if (match) {
      assert.equal(raw.ok, true);
      assert.equal(raw.summary.abstain_count, 1);
      assert.equal(label, "QorTrio: ABSTAIN_UNCERTAIN (caller-pinned)");
    } else {
      assert.equal(raw.ok, true);
      assert.equal(raw.entries, 3);
      assert.equal(label, Q.PINNED_PASS_LABEL);
    }
  }
});

test("Stage 01 buttons stay disabled on Wasm digest mismatch", () => {
  const { get } = pageHarness({ mutate: p => { p.QOR_WASM_SHA256 = ZERO; } });
  assert.match(get("engine").textContent, /WASM_DIGEST_MISMATCH/);
  const html = fs.readFileSync(path.join(CHECK, "index.html"), "utf8");
  for (const id of ["pr-valid", "pr-tampered", "match-valid", "match-tampered"]) {
    assert.ok(html.includes(`disabled id="${id}"`));
    assert.equal(get(id).disabled, true);
    assert.equal(get(id).listeners.click, undefined);
  }
});

test("Pages root is script-free, local by default and linked relative to the project", () => {
  const html = fs.readFileSync(path.join(CHECK, "../index.html"), "utf8");
  assert.match(html, /default-src 'none'; style-src 'self'; img-src 'self'; connect-src 'none'/);
  assert.doesNotMatch(html, /<script|<iframe|<form|<base |\son\w+\s*=|unsafe-inline|@import|\bLIVE\b|attest(ed|ation)/i);
  assert.deepEqual([...html.matchAll(/(?:href|src)="([^"]+)"/g)].map(m => m[1]),
    ["check/styles.css", "check/qorhub-logo.svg#svgView(viewBox(0,0,88,88))", "https://github.com/ConWan30/qorhub", "https://qortime.com", "check/index.html",
      "check/index.html#mode-dock-h", "https://github.com/ConWan30/qorhub/tree/main/ideas/agent-hub-console"]);
  const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/pages.yml"), "utf8");
  const stage = fs.readFileSync(path.join(ROOT, "scripts/stage_pages.sh"), "utf8");
  assert.ok(workflow.includes("bash scripts/stage_pages.sh"));
  assert.ok(stage.includes("cp site/index.html site/robots.txt site/sitemap.xml site/llms.txt _site/"));
  assert.ok(stage.includes("cp web/index.html _site/demo/index.html"));
  assert.ok(stage.includes("qorhub-logo.svg"));
  assert.ok(workflow.includes("github.repository == 'ConWan30/qorhub' && github.ref == 'refs/heads/main' && github.event.repository.private == false"));
});

test("Pages shares the original offline logo and disables motion including pseudo-elements", () => {
  const css = fs.readFileSync(path.join(CHECK, "styles.css"), "utf8");
  assert.deepEqual([...css.matchAll(/url\((.*?)\)/g)].map(m => m[1]), ['"qorhub-logo.svg"']);
  const logo = fs.readFileSync(path.join(CHECK, "qorhub-logo.svg"), "utf8");
  assert.equal(logo, fs.readFileSync(path.join(ROOT, "docs/assets/qorhub-logo.svg"), "utf8"));
  assert.doesNotMatch(logo, /<script|href=|url\(/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)\s*{\s*\*, \*::before, \*::after\s*{\s*animation: none !important; transition: none !important;/);
  assert.doesNotMatch(fs.readFileSync(path.join(CHECK, "app.js"), "utf8"), /innerHTML|\beval\s*\(|\.animate\(/);
});

test("T-0047 Start here comes first, followed by a closed What is QorHub? overview", () => {
  const home = fs.readFileSync(path.join(CHECK, "../index.html"), "utf8");
  const main = home.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i)[1];
  const firstAction = main.search(/<(?:a|button|summary)\b/i);
  assert.match(main.slice(firstAction), /^<a class="launch" href="check\/index\.html">\s*<span>Start here<\/span>/);
  const overview = main.match(/<\/section>\s*<details\b([^>]*)>\s*<summary>What is QorHub\?<\/summary>/i);
  assert.ok(overview && overview.index > firstAction, "overview must follow the demo");
  assert.doesNotMatch(overview[1], /\sopen\b/i, "overview must start closed");
});

test("T-0045 Start here checks the original immediately, then the edited copy", () => {
  const home = fs.readFileSync(path.join(CHECK, "../index.html"), "utf8");
  assert.match(home, /class="launch" href="check\/index\.html"><span>Start here/);
  const { get, page } = pageHarness();
  assert.equal(get("pr-valid")["aria-pressed"], "true");
  assert.equal(get("pilot-input").textContent, page.QOR_STAGE01.pr.valid);
  assert.equal(get("pilot-verdict").textContent, Q.PINNED_PASS_LABEL);
  assert.match(get("selection").textContent, /PASS$/);
  assert.equal(JSON.parse(get("pilot-raw").textContent).ok, true);
  get("pr-tampered").listeners.click();
  assert.equal(get("pilot-input").textContent, page.QOR_STAGE01.pr.tampered);
  assert.equal(get("pilot-verdict").textContent, "FAIL CLOSED: BAD_SIGNATURE");
  assert.equal(JSON.parse(get("pilot-raw").textContent).code, "BAD_SIGNATURE");
  assert.doesNotMatch(get("selection").textContent, /PASS/);
});

test("pilot transitions highlight exactly one selection and reset motion on manual edit", () => {
  const { get } = pageHarness();
  for (const [id, tone, pulse] of [["pr-valid", "pass", "b"], ["match-valid", "idle", "a"],
    ["match-tampered", "fail", "b"], ["pr-tampered", "fail", "a"]]) {
    get(id).listeners.click();
    assert.equal(get("pilot-verdict").className, `verdict ${tone}`);
    assert.equal(get("pilot-verdict").dataset.pulse, pulse);
    assert.ok(get("selection").textContent.startsWith(id.startsWith("pr") ? "Track A" : "Track B"));
    for (const button of ["pr-valid", "match-valid", "match-tampered", "pr-tampered"])
      assert.equal(get(button)["aria-pressed"], String(id === button));
  }
  get("run").listeners.click();
  assert.equal(get("verdict").dataset.pulse, "a");
  get("log-text").listeners.input();
  assert.equal(get("verdict").dataset.pulse, undefined);
});

function richPageHarness(opts = {}) {
  const els = {};
  const copied = [];
  const downloads = [];
  const revokedUrls = [];
  let blobSeq = 0;
  const mkNode = (tag, id = "") => {
    let v = "";
    const node = {
      tagName: tag,
      id,
      value: "",
      textContent: "",
      className: "",
      disabled: true,
      hidden: false,
      href: "",
      download: "",
      children: [],
      parentNode: null,
      listeners: {},
      files: [],
      dataset: {},
      setAttribute(name, value) { this[name] = value; },
      appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx !== -1) this.children.splice(idx, 1);
        child.parentNode = null;
      },
      click() {
        if (this.tagName === "a") downloads.push({ href: this.href, download: this.download });
        if (this.listeners.click) this.listeners.click();
      },
      classList: { add() {}, remove() {} },
      addEventListener(t, f) { this.listeners[t] = f; }
    };
    if (id.endsWith("-text")) {
      Object.defineProperty(node, "value", {
        get() { return v; },
        set(x) { v = String(x).replace(/\r\n?/g, "\n"); },
      });
    }
    return node;
  };
  const bodyNode = mkNode("body", "body");
  const get = (id) => (els[id] ||= mkNode("div", id));
  get("simple-role-0").value = "RUNNER";
  get("simple-key-0").value = "";
  get("receipt-referee").value = "";
  get("receipt-player-handle-0").value = "";
  get("receipt-player-key-0").value = "";
  get("copy-report").hidden = true;
  get("copy-report").disabled = true;
  get("copy-card-md").hidden = true;
  get("copy-card-md").disabled = true;
  get("download-card-svg").hidden = true;
  get("download-card-svg").disabled = true;
  const nav = opts.navigator !== undefined
    ? opts.navigator
    : { clipboard: { writeText(txt) { copied.push(txt); return Promise.resolve(); } } };
  const blobPayloads = [];
  function FakeBlob(parts, options) {
    this.parts = parts;
    this.type = options && options.type;
    blobPayloads.push({ text: parts.join(""), type: this.type });
  }
  const fakeUrl = {
    createObjectURL(blob) {
      const id = "blob:qorcheck-" + (++blobSeq);
      blob._url = id;
      return id;
    },
    revokeObjectURL(u) { revokedUrls.push(u); }
  };
  function FileReaderFake() {
    this.readAsArrayBuffer = (file) => {
      this.result = file.bytes.buffer.slice(file.bytes.byteOffset, file.bytes.byteOffset + file.bytes.length);
      this.onload();
    };
  }
  const page = sandbox({
    document: { body: bodyNode, getElementById: get, createElement: (tag) => mkNode(tag) },
    navigator: nav,
    Blob: opts.Blob !== undefined ? opts.Blob : FakeBlob,
    URL: opts.URL !== undefined ? opts.URL : fakeUrl,
    crypto: opts.crypto,
    FileReader: FileReaderFake,
  });
  vm.runInContext(fs.readFileSync(path.join(CHECK, "samples/stage01/samples.js"), "utf8"), page);
  vm.runInContext(fs.readFileSync(path.join(CHECK, "app.js"), "utf8"), page, { filename: "app.js" });
  const load = (id, text) => { els[id].listeners.change({ target: { files: [{ bytes: Buffer.from(text, "utf8") }] } }); };
  return { els, get, page, copied, downloads, revokedUrls, blobPayloads, load };
}

test("12 T-0030 simple key helper: canonical pin JSON, Stage 01 fingerprints, and fail-closed errors", () => {
  const stage01 = richPageHarness().page.QOR_STAGE01;
  const prSample = stage01.pr;
  const matchSample = stage01.match;
  const prKey = JSON.parse(prSample.pins)[0].key_id.slice(8);

  assert.equal(Q.pubkeyFingerprintHex(prKey), prSample.fp);
  assert.equal(Q.pubkeyFingerprintHex(matchSample.pub), matchSample.fp);
  assert.equal(Q.pubkeyFingerprintHex(prKey.toUpperCase()), null);
  assert.equal(Q.pubkeyFingerprintHex("abcd"), null);

  const built = Q.buildPinnedKeysJson([{ role: "RUNNER", pubkey: prKey }, { role: "REVIEWER", pubkey: matchSample.pub }]);
  assert.equal(built.ok, true);
  assert.equal(
    built.pinsJson,
    JSON.stringify([
      { role: "RUNNER", key_id: "ed25519:" + prKey },
      { role: "REVIEWER", key_id: "ed25519:" + matchSample.pub },
    ])
  );
  assert.equal(built.fingerprints.length, 2);
  assert.equal(built.fingerprints[0].fingerprint, prSample.fp);
  assert.equal(built.fingerprints[1].fingerprint, matchSample.fp);

  const parsed = Q.parsePinnedKeysJson(built.pinsJson);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.rows.length, 2);
  assert.equal(parsed.rows[1].pubkey, matchSample.pub);

  assert.equal(Q.buildPinnedKeysJson([]).code, "SCHEMA_ERROR");
  assert.equal(Q.buildPinnedKeysJson([{ role: "", pubkey: prKey }]).code, "SCHEMA_ERROR");
  assert.equal(Q.buildPinnedKeysJson([{ role: "BAD ROLE!", pubkey: prKey }]).code, "SCHEMA_ERROR");
  assert.equal(Q.buildPinnedKeysJson([{ role: "RUNNER", pubkey: prKey.toUpperCase() }]).code, "BAD_KEY_ID");
  assert.equal(Q.buildPinnedKeysJson([{ role: "RUNNER", pubkey: "1234" }]).code, "BAD_KEY_ID");
});

test("13 T-0030 simple key DOM flow: live fingerprint, fail closed without fallback, Add key row, and PASS", () => {
  const { get, page } = richPageHarness();
  const prSample = page.QOR_STAGE01.pr;
  const prPub = JSON.parse(prSample.pins)[0].key_id.slice(8);

  get("log-text").value = prSample.valid;
  get("log-text").listeners.input();

  // Invalid key fails closed with BAD_KEY_ID (never falls back to embedded key)
  get("simple-key-0").value = "not-hex";
  get("simple-key-0").listeners.input();
  assert.match(get("simple-fp-0").textContent, /Invalid key/);
  assert.equal(get("pin-text").value, "");
  get("run").listeners.click();
  assert.equal(get("verdict").textContent, "FAIL CLOSED: BAD_KEY_ID");
  assert.equal(get("verdict").className, "verdict fail");

  // Valid key updates live SHA-256 fingerprint, syncs JSON, and passes pinned verification
  get("simple-key-0").value = prPub;
  get("simple-key-0").listeners.input();
  assert.equal(get("simple-fp-0").textContent, "SHA-256 fingerprint: " + prSample.fp);
  assert.equal(get("pin-text").value, JSON.stringify([{ role: "RUNNER", key_id: "ed25519:" + prPub }]));
  get("run").listeners.click();
  assert.equal(get("verdict").textContent, Q.PINNED_PASS_LABEL);
  assert.equal(get("verdict").className, "verdict pass");

  // Adding an extra row adds a child row element and clears verdict until filled
  get("add-key").listeners.click();
  assert.equal(get("simple-rows").children.length, 1);
  assert.equal(get("verdict").textContent, "No check run yet.");
  assert.equal(get("copy-report").hidden, true);
  assert.equal(get("copy-report").disabled, true);
});

test("14 T-0030 copy plain-text result button: hidden pre-check, honest PASS/FAIL/ABSTAIN reports, zero banned text", () => {
  const { get, page, copied } = richPageHarness();
  const prSample = page.QOR_STAGE01.pr;
  const matchSample = page.QOR_STAGE01.match;
  const prPub = JSON.parse(prSample.pins)[0].key_id.slice(8);
  const banned = BAN.baseLive;

  assert.equal(get("copy-report").hidden, true);
  assert.equal(get("copy-report").disabled, true);

  // 1. Log PASS report
  get("log-text").value = prSample.valid;
  get("log-text").listeners.input();
  get("simple-key-0").value = prPub;
  get("simple-key-0").listeners.input();
  get("run").listeners.click();
  assert.equal(get("copy-report").hidden, false);
  assert.equal(get("copy-report").disabled, false);
  get("copy-report").listeners.click();
  assert.equal(copied.length, 1);
  assert.ok(copied[0].includes(Q.PINNED_PASS_LABEL));
  assert.ok(copied[0].includes(prSample.fp));
  assert.ok(copied[0].includes("Scope boundary:"));
  assert.doesNotMatch(copied[0], /\*\*|^>/m);
  assert.equal(copied[0].match(banned), null);

  // 2. Log FAIL CLOSED report
  get("log-text").value = prSample.tampered;
  get("log-text").listeners.input();
  assert.equal(get("copy-report").hidden, true);
  get("run").listeners.click();
  get("copy-report").listeners.click();
  assert.equal(copied.length, 2);
  assert.ok(copied[1].includes("FAIL CLOSED: BAD_SIGNATURE"));
  assert.ok(copied[1].includes("Error code: BAD_SIGNATURE"));
  assert.ok(copied[1].includes("Scope boundary:"));
  assert.equal(copied[1].match(banned), null);

  // 3. Sidecar ABSTAIN_UNCERTAIN report + live pubkey fingerprint
  get("mode").value = "sidecar";
  get("mode").listeners.change();
  assert.equal(get("copy-report").hidden, true);
  get("parent").value = matchSample.parent;
  get("pubkey").value = matchSample.pub;
  get("pubkey").listeners.input();
  assert.equal(get("side-key-fp").textContent, "SHA-256 fingerprint: " + matchSample.fp);
  get("side-text").value = matchSample.valid;
  get("side-run").listeners.click();
  get("copy-report").listeners.click();
  assert.equal(copied.length, 3);
  assert.ok(copied[2].includes("QorTrio: ABSTAIN_UNCERTAIN (caller-pinned)"));
  assert.ok(copied[2].includes(matchSample.fp));
  assert.ok(copied[2].includes(matchSample.parent));
  assert.ok(copied[2].includes("Scope boundary:"));
  assert.doesNotMatch(copied[2], /\*\*|^>/m);
  assert.equal(copied[2].match(banned), null);
});

async function testAsync(name, fn) {
  try { await fn(); passed++; results.push("ok   " + name); }
  catch (e) { results.push("FAIL " + name + " :: " + e.message); process.exitCode = 1; }
}

await testAsync("15 T-0030 strict untrimmed fingerprints, SHOULD-1/2 sync, and BLOCK-1/2 async races", async () => {
  const stage01 = richPageHarness().page.QOR_STAGE01;
  const prSample = stage01.pr;
  const matchSample = stage01.match;
  const prPub = JSON.parse(prSample.pins)[0].key_id.slice(8);

  // BLOCK-3: parsePinnedKeysJson & buildPinnedKeysJson reject leading/trailing whitespace and extra keys
  assert.equal(Q.buildPinnedKeysJson([{ role: "RUNNER", pubkey: prPub + " " }]).code, "BAD_KEY_ID");
  assert.equal(Q.buildPinnedKeysJson([{ role: " RUNNER", pubkey: prPub }]).code, "SCHEMA_ERROR");
  assert.equal(Q.parsePinnedKeysJson(JSON.stringify([{ role: "RUNNER", key_id: " ed25519:" + prPub }])).ok, false);
  assert.equal(Q.parsePinnedKeysJson(JSON.stringify([{ role: "RUNNER", key_id: "ed25519:" + prPub, extra: 1 }])).ok, false);

  // SHOULD-1: malformed expectedParent cannot inject Markdown into formatPlainReport
  const injected = Q.formatPlainReport({
    mode: "sidecar",
    verdict: { pass: false, code: "PINNED_PARENT_INVALID", label: "FAIL CLOSED: PINNED_PARENT_INVALID" },
    keyFingerprint: null,
    expectedParent: "**bold**\n> quote"
  });
  assert.ok(injected.includes("Expected parent receipt SHA-256: NONE (invalid or missing digest)"));
  assert.doesNotMatch(injected, /\*\*|^>/m);

  // BLOCK-3 DOM: sidecar whitespace pubkey fails closed AND does not print valid fingerprint in Copy Report
  const hSide = richPageHarness();
  hSide.get("mode").value = "sidecar";
  hSide.get("mode").listeners.change();
  hSide.get("parent").value = matchSample.parent;
  hSide.get("pubkey").value = matchSample.pub + " ";
  hSide.get("pubkey").listeners.input();
  assert.match(hSide.get("side-key-fp").textContent, /Invalid key/);
  hSide.get("side-text").value = matchSample.valid;
  hSide.get("side-run").listeners.click();
  assert.equal(hSide.get("verdict").textContent, "FAIL CLOSED: PINNED_PUBKEY_INVALID");
  hSide.get("copy-report").listeners.click();
  await Promise.resolve();
  assert.equal(hSide.copied.length, 1);
  assert.ok(hSide.copied[0].includes("Caller-pinned key SHA-256: NONE"));
  assert.ok(!hSide.copied[0].includes(matchSample.fp));

  // SHOULD-2: + Add key clears stale pin-text and switching pin-mode tabs clears verdict
  const hSync = richPageHarness();
  hSync.get("log-text").value = prSample.valid;
  hSync.get("log-text").listeners.input();
  hSync.get("simple-key-0").value = prPub;
  hSync.get("simple-key-0").listeners.input();
  hSync.get("run").listeners.click();
  assert.equal(hSync.get("verdict").textContent, Q.PINNED_PASS_LABEL);
  hSync.get("add-key").listeners.click();
  assert.equal(hSync.get("pin-text").value, "");
  assert.equal(hSync.get("verdict").textContent, "No check run yet.");
  hSync.get("pin-mode-json").listeners.click();
  assert.equal(hSync.get("verdict").textContent, "No check run yet.");

  // BLOCK-1: stale out-of-order crypto.subtle.digest cannot overwrite newer fingerprint
  const deferreds = [];
  const hRace = richPageHarness({
    crypto: {
      subtle: {
        digest(_alg, bytes) {
          return new Promise((resolve, reject) => deferreds.push({ bytes, resolve, reject }));
        }
      }
    }
  });
  hRace.get("simple-key-0").value = prPub;
  hRace.get("simple-key-0").listeners.input();
  hRace.get("simple-key-0").value = matchSample.pub;
  hRace.get("simple-key-0").listeners.input();
  assert.equal(deferreds.length, 2);
  // Resolve stale Key A out-of-order and wait microtasks -> Key B fingerprint must stay intact
  deferreds[0].resolve(Buffer.from(prSample.fp, "hex").buffer);
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(hRace.get("simple-fp-0").textContent, "SHA-256 fingerprint: " + matchSample.fp);
  // Reject second digest cleanly -> still keeps synchronous SHA-256 fallback without crashing
  deferreds[1].reject(new Error("WebCrypto unavailable"));
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(hRace.get("simple-fp-0").textContent, "SHA-256 fingerprint: " + matchSample.fp);

  // BLOCK-2: missing clipboard and rejected writeText never falsely claim "Copied"
  for (const [navObj, expectedStatus] of [
    [{}, /Clipboard unavailable/],
    [{ clipboard: { writeText() { return Promise.reject(new Error("denied")); } } }, /Clipboard copy blocked/]
  ]) {
    const hClip = richPageHarness({ navigator: navObj });
    hClip.get("log-text").value = prSample.valid;
    hClip.get("log-text").listeners.input();
    hClip.get("simple-key-0").value = prPub;
    hClip.get("simple-key-0").listeners.input();
    hClip.get("run").listeners.click();
    hClip.get("copy-report").listeners.click();
    await new Promise((r) => setTimeout(r, 0));
    assert.match(hClip.get("copy-status").textContent, expectedStatus);
    assert.doesNotMatch(hClip.get("copy-status").textContent, /Copied/);
  }
});

test("16 T-0033 scope-labelled cards (Markdown & SVG): PASS, FAIL, PARTIAL, ABSTAIN_UNCERTAIN and fail-closed", () => {
  const stage01 = richPageHarness().page.QOR_STAGE01;
  const prSample = stage01.pr;
  const matchSample = stage01.match;
  const wasmDigest = ctx.QOR_WASM_SHA256;
  const bannedCard = BAN.card;

  const assertSvgSafe = (svg) => {
    assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 840 \d+"/);
    assert.ok(svg.includes("<title>"));
    assert.ok(svg.includes("What this result cannot tell you"));
    assert.ok(svg.includes(wasmDigest.slice(0, 16)));
    const svgNoNs = svg.replace('xmlns="http://www.w3.org/2000/svg"', "");
    assert.doesNotMatch(svgNoNs, /<script|href=|xlink:href=|url\(http|https?:\/\/|\son\w+\s*=|#(ffd700|d4af37|c9a227)/i);
    assert.equal(svg.match(bannedCard), null);
    for (const m of svg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)) {
      const decoded = m[1]
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'")
        .replace(/&#61;/g, "=")
        .replace(/&amp;/g, "&");
      assert.ok(decoded.length <= 92, `SVG text line exceeds 92 chars (${decoded.length}): ${decoded}`);
    }
  };

  // Log PASS
  const logPass = {
    mode: "log",
    verdictLabel: Q.PINNED_PASS_LABEL,
    ok: true,
    errorCode: null,
    trustedFingerprints: [{ role: "RUNNER", fingerprint: prSample.fp }],
    entries: 3,
    wasmSha256: wasmDigest,
  };
  const logPassMd = Q.formatScopeCardMarkdown(logPass);
  const logPassSvg = Q.renderScopeCardSvg(logPass);
  assert.ok(logPassMd.includes(Q.PINNED_PASS_LABEL));
  assert.ok(logPassMd.includes("Entries checked:** `3`"));
  assert.ok(logPassMd.includes(prSample.fp));
  assert.ok(logPassMd.includes(wasmDigest));
  assert.ok(logPassMd.includes("What this result cannot tell you:"));
  assert.equal(logPassMd.match(bannedCard), null);
  assertSvgSafe(logPassSvg);
  assert.ok(logPassSvg.includes(prSample.fp));
  assert.ok(logPassSvg.includes("Entries checked: 3"));
  assert.ok(logPassSvg.includes("#57f2ca"));

  // Log FAIL
  const logFail = {
    mode: "log",
    verdictLabel: "FAIL CLOSED: BAD_SIGNATURE",
    ok: false,
    errorCode: "BAD_SIGNATURE",
    trustedFingerprints: [{ role: "RUNNER", fingerprint: prSample.fp }],
    entries: null,
    wasmSha256: wasmDigest,
  };
  const logFailMd = Q.formatScopeCardMarkdown(logFail);
  const logFailSvg = Q.renderScopeCardSvg(logFail);
  assert.ok(logFailMd.includes("FAIL CLOSED: BAD_SIGNATURE"));
  assert.ok(logFailMd.includes("Error code:** `BAD_SIGNATURE`"));
  assert.ok(logFailMd.includes("What this result cannot tell you:"));
  assert.equal(logFailMd.match(bannedCard), null);
  assertSvgSafe(logFailSvg);
  assert.ok(logFailSvg.includes("Error code: BAD_SIGNATURE"));
  assert.ok(logFailSvg.includes("#ff8292"));

  // Sidecar PASS, PARTIAL, ABSTAIN_UNCERTAIN, FAIL
  for (const [verdict, okFlag, counts, expectedToneColor] of [
    ["PASS", true, { pass: 6, fail: 0, abstain: 0, notScorable: 0 }, "#57f2ca"],
    ["PARTIAL", false, { pass: 5, fail: 0, abstain: 0, notScorable: 1 }, "#b4a9ff"],
    ["ABSTAIN_UNCERTAIN", false, { pass: 5, fail: 0, abstain: 1, notScorable: 0 }, "#b4a9ff"],
    ["FAIL", false, { pass: 5, fail: 1, abstain: 0, notScorable: 0 }, "#ff8292"],
  ]) {
    const rep = {
      mode: "sidecar",
      verdict,
      verdictLabel: `QorTrio: ${verdict} (caller-pinned)`,
      ok: okFlag,
      errorCode: null,
      trustedFingerprints: [{ role: "SIGNER", fingerprint: matchSample.fp }],
      parentDigest: matchSample.parent,
      summary: counts,
      wasmSha256: wasmDigest,
    };
    const md = Q.formatScopeCardMarkdown(rep);
    const svg = Q.renderScopeCardSvg(rep);
    assert.ok(md.includes(`QorTrio: ${verdict} (caller-pinned)`));
    assert.ok(md.includes(`Status:** \`${verdict}\``));
    assert.ok(md.includes(matchSample.fp));
    assert.ok(md.includes(matchSample.parent));
    assert.ok(md.includes("What this result cannot tell you:"));
    assert.equal(md.match(bannedCard), null);
    assertSvgSafe(svg);
    assert.ok(svg.includes(`>${verdict}<`));
    assert.ok(svg.includes(expectedToneColor));
    assert.ok(svg.includes(matchSample.fp));
    assert.ok(svg.includes(matchSample.parent));
  }

  // Fail closed on missing/invalid report shape
  for (const bad of [
    null,
    undefined,
    [],
    {},
    { mode: "other", ok: true, verdictLabel: "x", trustedFingerprints: [], wasmSha256: wasmDigest },
    { mode: "log", ok: "yes", verdictLabel: "x", trustedFingerprints: [], wasmSha256: wasmDigest },
    { mode: "log", ok: true, verdictLabel: "   ", trustedFingerprints: [], wasmSha256: wasmDigest },
    { mode: "log", ok: true, verdictLabel: "x", trustedFingerprints: null, wasmSha256: wasmDigest },
    { mode: "log", ok: true, verdictLabel: "x", trustedFingerprints: [], wasmSha256: "short" },
    { mode: "log", ok: true, verdictLabel: "x", trustedFingerprints: [], wasmSha256: wasmDigest, entries: -1 },
    { mode: "sidecar", ok: false, verdictLabel: "x", trustedFingerprints: [], wasmSha256: wasmDigest, summary: { pass: -1, fail: 0, abstain: 0, notScorable: 0 } },
  ]) {
    assert.throws(() => Q.formatScopeCardMarkdown(bad), /REPORT_SHAPE_INVALID/);
    assert.throws(() => Q.renderScopeCardSvg(bad), /REPORT_SHAPE_INVALID/);
  }
});

test("17 T-0033 adversarial escaping in scope cards: XSS, attributes, URIs, and Markdown injection", () => {
  const wasmDigest = ctx.QOR_WASM_SHA256;
  const payload = '<script>alert(1)</script> onload="alert(1)" href="https://evil.example" xlink:href="x" url(http://evil.example) &"\'<>\r\n> **injected** `code`';
  const adversarialReport = {
    mode: "sidecar",
    verdictLabel: "FAIL CLOSED: " + payload,
    ok: false,
    errorCode: payload,
    trustedFingerprints: [{ role: payload, fingerprint: "not-a-hex-fingerprint" }],
    parentDigest: "**bold**\n> quote",
    wasmSha256: wasmDigest,
    scopeNote: payload,
  };

  const md = Q.formatScopeCardMarkdown(adversarialReport);
  const svg = Q.renderScopeCardSvg(adversarialReport);

  // Strict escaping present and no active tags/attributes/URLs
  for (const out of [md, svg.replace('xmlns="http://www.w3.org/2000/svg"', "")]) {
    assert.ok(out.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(out.includes("&amp;&quot;&#39;&lt;&gt;"));
    assert.ok(out.includes("NONE (invalid or missing digest)"));
    assert.ok(out.includes("NONE (invalid or missing key)"));
    assert.ok(out.includes("What this result cannot tell you"));
    assert.doesNotMatch(out, /<script/i);
    assert.doesNotMatch(out, /\bonload\s*=/i);
    assert.doesNotMatch(out, /xlink:href\s*=/i);
    assert.doesNotMatch(out, /url\s*\(\s*http/i);
    assert.doesNotMatch(out, /https?:\/\//i);
    assert.ok(!out.includes("\r"));
  }
  assert.doesNotMatch(svg, /\bhref\s*=/i);
  assert.doesNotMatch(md, /^>/m);
});

await testAsync("18 T-0033 DOM wiring: card buttons hidden pre-check, active post-check, reset on edit/mode, honest failure", async () => {
  const h = richPageHarness();
  const prSample = h.page.QOR_STAGE01.pr;
  const matchSample = h.page.QOR_STAGE01.match;
  const prPub = JSON.parse(prSample.pins)[0].key_id.slice(8);

  // Hidden & disabled pre-check
  for (const id of ["copy-report", "copy-card-md", "download-card-svg"]) {
    assert.equal(h.get(id).hidden, true, id);
    assert.equal(h.get(id).disabled, true, id);
  }

  // Run log check -> enabled
  h.get("log-text").value = prSample.valid;
  h.get("log-text").listeners.input();
  h.get("simple-key-0").value = prPub;
  h.get("simple-key-0").listeners.input();
  h.get("run").listeners.click();
  for (const id of ["copy-report", "copy-card-md", "download-card-svg"]) {
    assert.equal(h.get(id).hidden, false, id);
    assert.equal(h.get(id).disabled, false, id);
  }

  // Copy Markdown card
  h.get("copy-card-md").listeners.click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(h.copied.length, 1);
  assert.ok(h.copied[0].includes("Scope-Labelled Card"));
  assert.ok(h.copied[0].includes(prSample.fp));
  assert.ok(h.copied[0].includes("What this result cannot tell you:"));
  assert.equal(h.get("copy-status").textContent, "Copied Markdown card.");

  // Download SVG card
  h.get("download-card-svg").listeners.click();
  assert.equal(h.downloads.length, 1);
  assert.equal(h.downloads[0].download, "qorhub-log-card.svg");
  assert.match(h.downloads[0].href, /^blob:qorcheck-/);
  assert.equal(h.revokedUrls.length, 1);
  assert.equal(h.blobPayloads[0].type, "image/svg+xml;charset=utf-8");
  assert.ok(h.blobPayloads[0].text.includes('xmlns="http://www.w3.org/2000/svg"'));
  assert.ok(h.blobPayloads[0].text.includes(prSample.fp));
  assert.equal(h.get("copy-status").textContent, "Downloaded SVG card.");

  // Edit resets all buttons and status
  h.get("log-text").listeners.input();
  for (const id of ["copy-report", "copy-card-md", "download-card-svg"]) {
    assert.equal(h.get(id).hidden, true, id);
    assert.equal(h.get(id).disabled, true, id);
  }
  assert.equal(h.get("copy-status").textContent, "");

  // Switch to sidecar -> run ABSTAIN_UNCERTAIN -> copy & download
  h.get("mode").value = "sidecar";
  h.get("mode").listeners.change();
  h.get("parent").value = matchSample.parent;
  h.get("pubkey").value = matchSample.pub;
  h.get("pubkey").listeners.input();
  h.get("side-text").value = matchSample.valid;
  h.get("side-run").listeners.click();
  h.get("copy-card-md").listeners.click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(h.copied.length, 2);
  assert.ok(h.copied[1].includes("ABSTAIN_UNCERTAIN"));
  assert.ok(h.copied[1].includes(matchSample.parent));
  h.get("download-card-svg").listeners.click();
  assert.equal(h.downloads.length, 2);
  assert.equal(h.downloads[1].download, "qorhub-sidecar-card.svg");
  assert.ok(h.blobPayloads[1].text.includes("ABSTAIN_UNCERTAIN"));
  assert.ok(h.blobPayloads[1].text.includes(matchSample.fp));

  // Mode switch clears buttons
  h.get("mode").value = "log";
  h.get("mode").listeners.change();
  assert.equal(h.get("copy-card-md").hidden, true);
  assert.equal(h.get("download-card-svg").hidden, true);

  // Honest error status on clipboard rejection and Blob/URL download failure
  const hErr = richPageHarness({
    navigator: { clipboard: { writeText() { return Promise.reject(new Error("denied")); } } },
    URL: { createObjectURL() { throw new Error("blob blocked"); }, revokeObjectURL() {} }
  });
  hErr.get("log-text").value = prSample.valid;
  hErr.get("log-text").listeners.input();
  hErr.get("simple-key-0").value = prPub;
  hErr.get("simple-key-0").listeners.input();
  hErr.get("run").listeners.click();
  hErr.get("copy-card-md").listeners.click();
  await new Promise((r) => setTimeout(r, 0));
  assert.match(hErr.get("copy-status").textContent, /Clipboard copy blocked/);
  assert.doesNotMatch(hErr.get("copy-status").textContent, /Copied/);
  hErr.get("download-card-svg").listeners.click();
  assert.match(hErr.get("copy-status").textContent, /SVG card download failed/);
  assert.doesNotMatch(hErr.get("copy-status").textContent, /Downloaded/);

  const hSyncThrow = richPageHarness({
    navigator: { clipboard: { writeText() { throw new Error("sync deny"); } } }
  });
  hSyncThrow.get("log-text").value = prSample.valid;
  hSyncThrow.get("log-text").listeners.input();
  hSyncThrow.get("simple-key-0").value = prPub;
  hSyncThrow.get("simple-key-0").listeners.input();
  hSyncThrow.get("run").listeners.click();
  hSyncThrow.get("copy-card-md").listeners.click();
  assert.match(hSyncThrow.get("copy-status").textContent, /Clipboard copy blocked/);
  assert.doesNotMatch(hSyncThrow.get("copy-status").textContent, /Copied/);

  const hNoBlob = richPageHarness({ Blob: null, URL: null });
  hNoBlob.get("log-text").value = prSample.valid;
  hNoBlob.get("log-text").listeners.input();
  hNoBlob.get("simple-key-0").value = prPub;
  hNoBlob.get("simple-key-0").listeners.input();
  hNoBlob.get("run").listeners.click();
  hNoBlob.get("download-card-svg").listeners.click();
  assert.match(hNoBlob.get("copy-status").textContent, /SVG card download unavailable/);
  assert.doesNotMatch(hNoBlob.get("copy-status").textContent, /Downloaded/);
});

function receiptKey(seed) {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]);
  const priv = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const pub = crypto.createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32);
  const pubHex = pub.toString("hex");
  const fp = sha(pub);
  return { priv, pubHex, fp, keyId16: fp.slice(0, 16) };
}

function buildSignedReceiptV0(opts = {}) {
  const pHome = opts.home || receiptKey(1);
  const ref = opts.referee || receiptKey(2);
  const pAway = opts.away || null;
  const players = [{ role: "home", player_id: "p", pubkey: pHome.pubHex, key_kind: "software" }];
  if (pAway) players.push({ role: "away", player_id: "p2", pubkey: pAway.pubHex, key_kind: "software" });
  const unsigned = {
    schema: "qor-receipt/v0",
    match: {
      match_id: opts.matchId || "m1",
      game: "demo",
      platform: "pc",
      scorebug_profile: "test",
      mode: pAway ? "dual" : "single",
      started_ms: 1,
      ended_ms: 2
    },
    result: { home_score: 1, away_score: 0, quarter: 1, final_t_ms: 2, winner: "home", method: "end_menu_read" },
    players,
    referee: { pubkey: ref.pubHex, key_id: ref.keyId16, key_kind: "local" },
    challenges: [],
    checkpoints: {},
    agreement: { timelines_agree: null, mismatches: [] },
    signals: {},
    trust_tier: pAway ? "dual-\u0061ttested" : "single-\u0061ttested"
  };
  const msg = Buffer.from(jcs(unsigned), "utf8");
  const signFor = (declaredKey, signingKey) => ({
    key_id: declaredKey.keyId16,
    sig: crypto.sign(null, msg, (signingKey || declaredKey).priv).toString("hex")
  });
  const playerSigs = { home: signFor(pHome, opts.homeSigner) };
  if (pAway) playerSigs.away = signFor(pAway, opts.awaySigner);
  return jcs({
    ...unsigned,
    signatures: { players: playerSigs, referee: signFor(ref, opts.refSigner) }
  });
}

test("19 T-0035 receipt loader gate, pin builders, and verifyReceiptV0WithKernel pass/fail paths", () => {
  // Checked loader requires verify_receipt_v0_pinned
  const bytes = Buffer.from(wasmBytes);
  const name = "verify_receipt_v0_pinned";
  for (let pos = bytes.indexOf(name); pos !== -1; pos = bytes.indexOf(name, pos + 1)) bytes[pos] = 120;
  assert.equal(WebAssembly.Module.exports(new WebAssembly.Module(bytes)).some((e) => e.name === name), false);
  assert.throws(() => Q.loadVerifierChecked(bytes, sha(bytes)), { message: "LOADER_ABI_MISMATCH" });

  const kHome = receiptKey(1);
  const kRef = receiptKey(2);
  const kAway = receiptKey(3);
  const kOther = receiptKey(9);

  // buildReceiptPinsJson & parseReceiptPinsJson
  const refOnly = Q.buildReceiptPinsJson(kRef.pubHex, []);
  assert.equal(refOnly.ok, true);
  assert.equal(refOnly.pinsJson, JSON.stringify({ referee: kRef.pubHex, players: [] }));
  assert.deepEqual(JSON.parse(JSON.stringify(refOnly.fingerprints)), [{ role: "REFEREE", pubkey: kRef.pubHex, fingerprint: kRef.fp }]);

  const both = Q.buildReceiptPinsJson(kRef.pubHex, [
    { handle: "home", pubkey: kHome.pubHex },
    { handle: "away", pubkey: kAway.pubHex }
  ]);
  assert.equal(both.ok, true);
  assert.equal(both.fingerprints.length, 3);
  assert.equal(both.fingerprints[1].role, "PLAYER:home");
  assert.equal(both.fingerprints[2].fingerprint, kAway.fp);
  assert.equal(Q.parseReceiptPinsJson(both.pinsJson).ok, true);
  assert.equal(Q.parseReceiptPinsJson(both.pinsJson).players.length, 2);

  assert.equal(Q.buildReceiptPinsJson("", []).code, "NO_TRUST_ROOT");
  assert.equal(Q.buildReceiptPinsJson(null, []).code, "NO_TRUST_ROOT");
  assert.equal(Q.buildReceiptPinsJson(kRef.pubHex.toUpperCase(), []).code, "PINNED_PUBKEY_INVALID");
  assert.equal(Q.buildReceiptPinsJson(kRef.pubHex + " ", []).code, "PINNED_PUBKEY_INVALID");
  assert.equal(Q.buildReceiptPinsJson("", [{ handle: "home", pubkey: "bad" }]).code, "PINNED_PUBKEY_INVALID");
  assert.equal(Q.buildReceiptPinsJson("", [{ handle: "   ", pubkey: kHome.pubHex }]).code, "SCHEMA_ERROR");
  assert.equal(Q.buildReceiptPinsJson("", [{ handle: "home", pubkey: kHome.pubHex }, { handle: "home", pubkey: kAway.pubHex }]).code, "SCHEMA_ERROR");
  assert.equal(Q.parseReceiptPinsJson(JSON.stringify({ referee: kRef.pubHex, extra: 1 })).ok, false);
  assert.equal(Q.parseReceiptPinsJson(JSON.stringify({ referee: null, players: [] })).ok, false);

  // Real PASS matching receipt.rs signed_envelope digest
  const receiptJson = buildSignedReceiptV0();
  const resRef = Q.verifyReceiptV0WithKernel(V, receiptJson, refOnly.pinsJson);
  assert.equal(resRef.pass, true);
  assert.equal(resRef.label, "Qor Receipt v0: ENVELOPE SIGNATURES VALID (caller-pinned; signatures only)");
  assert.equal(resRef.matchId, "m1");
  assert.equal(resRef.receiptSha256, "75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad");
  assert.deepEqual(JSON.parse(JSON.stringify(resRef.verifiedSigners)), ["home", "referee"]);
  assert.ok(!/\bACCEPT\b/.test(resRef.label));
  assert.ok(resRef.explanation.includes("does not replay match evidence or decide a winner"));

  // Player-only pin also passes against real signed receipt
  const playerOnly = Q.buildReceiptPinsJson("", [{ handle: "home", pubkey: kHome.pubHex }]);
  assert.equal(Q.verifyReceiptV0WithKernel(V, receiptJson, playerOnly.pinsJson).pass, true);

  // Dual player receipt
  const dualReceipt = buildSignedReceiptV0({ away: kAway, matchId: "m-dual" });
  const resDual = Q.verifyReceiptV0WithKernel(V, dualReceipt, both.pinsJson);
  assert.equal(resDual.pass, true);
  assert.deepEqual(JSON.parse(JSON.stringify(resDual.verifiedSigners)), ["home", "away", "referee"]);

  // Negative & error paths
  assert.equal(Q.verifyReceiptV0WithKernel(V, receiptJson.replace('"match_id":"m1"', '"match_id":"m2"'), refOnly.pinsJson).code, "BAD_SIGNATURE");
  assert.equal(Q.verifyReceiptV0WithKernel(V, buildSignedReceiptV0({ refSigner: kOther }), refOnly.pinsJson).code, "BAD_SIGNATURE");
  const sigIdx = receiptJson.indexOf('"signatures":');
  const badKeyIdJson = receiptJson.slice(0, sigIdx) + receiptJson.slice(sigIdx).replace(kRef.keyId16, "0000000000000000");
  assert.equal(Q.verifyReceiptV0WithKernel(V, badKeyIdJson, refOnly.pinsJson).code, "BAD_KEY_ID");
  assert.equal(Q.verifyReceiptV0WithKernel(V, receiptJson, Q.buildReceiptPinsJson(kOther.pubHex, []).pinsJson).code, "INTERFACE_ROLE_KEY_MISMATCH");
  assert.equal(Q.verifyReceiptV0WithKernel(V, receiptJson, Q.buildReceiptPinsJson("", [{ handle: "home", pubkey: kOther.pubHex }]).pinsJson).code, "INTERFACE_ROLE_KEY_MISMATCH");
  assert.equal(Q.verifyReceiptV0WithKernel(V, receiptJson, "{}").code, "NO_TRUST_ROOT");
  assert.equal(Q.verifyReceiptV0WithKernel(V, receiptJson, JSON.stringify({ referee: kRef.pubHex, extra: 1 })).code, "SCHEMA_ERROR");
  assert.equal(Q.verifyReceiptV0WithKernel(V, receiptJson + "\r\n", refOnly.pinsJson).code, "CR_FORBIDDEN");
  assert.equal(Q.verifyReceiptV0WithKernel(V, "\ufeff" + receiptJson, refOnly.pinsJson).code, "BOM_FORBIDDEN");
  assert.equal(Q.verifyReceiptV0WithKernel(V, "\ud800", refOnly.pinsJson).code, "INPUT_LONE_SURROGATE");

  // Malformed kernel success output fails closed
  for (const out of [
    "nope",
    JSON.stringify({ ok: true, verdict: "PASS", trust: "self-described", scope: "receipt-signatures-only", schema: "qor-receipt/v0", match_id: "m1", receipt_jcs_sha256: resRef.receiptSha256, ["ver" + "ified_signers"]: ["referee"] }),
    JSON.stringify({ ok: true, verdict: "PASS", trust: "caller-pinned", scope: "full", schema: "qor-receipt/v0", match_id: "m1", receipt_jcs_sha256: resRef.receiptSha256, ["ver" + "ified_signers"]: ["referee"] }),
    JSON.stringify({ ok: true, verdict: "PASS", trust: "caller-pinned", scope: "receipt-signatures-only", schema: "qor-receipt/v0", match_id: "m1", receipt_jcs_sha256: "short", ["ver" + "ified_signers"]: ["referee"] }),
  ]) {
    assert.equal(Q.verifyReceiptV0WithKernel({ verifyReceiptV0Pinned: () => out }, "{}", "{}").code, "RESULT_SHAPE_INVALID");
  }
});

test("20 T-0035 receipt plain-text, Markdown, and SVG cards: <= 92-char lines, XML escaping, scope honesty", () => {
  const kHome = receiptKey(1);
  const kRef = receiptKey(2);
  const wasmDigest = ctx.QOR_WASM_SHA256;
  const bannedCard = BAN.card;

  const built = Q.buildReceiptPinsJson(kRef.pubHex, [{ handle: "home", pubkey: kHome.pubHex }]);
  const receiptJson = buildSignedReceiptV0();
  const res = Q.verifyReceiptV0WithKernel(V, receiptJson, built.pinsJson);

  const plain = Q.formatPlainReport({ mode: "receipt", verdict: res, fingerprints: built.fingerprints });
  assert.ok(plain.includes("QorHub Offline Check (Qor Receipt v0)"));
  assert.ok(plain.includes(Q.RECEIPT_PASS_LABEL));
  assert.ok(plain.includes(res.receiptSha256));
  assert.ok(plain.includes(kRef.fp));
  assert.ok(plain.includes(kHome.fp));
  assert.ok(plain.includes("Receipt envelope signatures only; does not replay match evidence or decide a winner."));
  assert.equal(plain.match(bannedCard), null);

  const report = Q.buildScopeReport({
    mode: "receipt",
    verdict: res,
    fingerprints: built.fingerprints,
    wasmSha256: wasmDigest
  });
  const md = Q.formatScopeCardMarkdown(report);
  const svg = Q.renderScopeCardSvg(report);
  assert.ok(md.includes("Qor Receipt v0"));
  assert.ok(md.includes(res.receiptSha256));
  assert.ok(md.includes("What this result cannot tell you:"));
  assert.ok(md.includes("Receipt envelope signatures only; does not replay match evidence or decide a winner"));
  assert.equal(md.match(bannedCard), null);

  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 840 \d+"/);
  assert.ok(svg.includes(wasmDigest.slice(0, 16)));
  assert.ok(svg.includes(res.receiptSha256));
  assert.ok(svg.includes("What this result cannot tell you"));
  assert.equal(svg.match(bannedCard), null);
  for (const m of svg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)) {
    const decoded = m[1]
      .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'").replace(/&#61;/g, "=").replace(/&amp;/g, "&");
    assert.ok(decoded.length <= 92, `Receipt SVG text line exceeds 92 chars (${decoded.length}): ${decoded}`);
  }

  // Adversarial escaping in receipt matchId / errorCode / role
  const xss = '<script>alert(1)</script> onload="x" &"\'<>';
  const badReport = {
    mode: "receipt",
    verdictLabel: "FAIL CLOSED: " + xss,
    ok: false,
    errorCode: xss,
    matchId: xss,
    trustedFingerprints: [{ role: "PLAYER:" + xss, fingerprint: "bad" }],
    wasmSha256: wasmDigest
  };
  const badSvg = Q.renderScopeCardSvg(badReport);
  const badSvgNoNs = badSvg.replace('xmlns="http://www.w3.org/2000/svg"', "");
  assert.ok(badSvg.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(badSvg.includes("&amp;&quot;&#39;&lt;&gt;"));
  assert.doesNotMatch(badSvgNoNs, /<script|href=|xlink:href=|url\(http|https?:\/\/|\son\w+\s*=/i);
});

await testAsync("21 T-0035 receipt DOM flow: panels, live fingerprints, PASS/FAIL, card exports, and resets", async () => {
  const kHome = receiptKey(1);
  const kRef = receiptKey(2);
  const kAway = receiptKey(3);
  const deferreds = [];
  const h = richPageHarness({
    crypto: {
      subtle: {
        digest(_alg, bytes) {
          return new Promise((resolve, reject) => deferreds.push({ bytes, resolve, reject }));
        }
      }
    }
  });

  // Switch to Qor Receipt (v0) mode
  h.get("mode").value = "receipt";
  h.get("mode").listeners.change();
  assert.equal(h.get("log-panel").hidden, true);
  assert.equal(h.get("side-panel").hidden, true);
  assert.equal(h.get("receipt-panel").hidden, false);
  assert.equal(h.get("receipt-trust-panel").hidden, false);
  assert.equal(h.get("receipt-scope").hidden, false);
  assert.equal(h.get("receipt-run").disabled, false);

  // Empty pins fails closed NO_TRUST_ROOT
  const singleReceipt = buildSignedReceiptV0();
  h.get("receipt-text").value = singleReceipt;
  h.get("receipt-text").listeners.input();
  h.get("receipt-run").listeners.click();
  assert.equal(h.get("verdict").textContent, "FAIL CLOSED: NO_TRUST_ROOT");
  assert.equal(h.get("verdict").className, "verdict fail");

  // Live SHA-256 fingerprint + async race safety on referee input
  h.get("receipt-referee").value = kHome.pubHex;
  h.get("receipt-referee").listeners.input();
  h.get("receipt-referee").value = kRef.pubHex;
  h.get("receipt-referee").listeners.input();
  assert.equal(h.get("receipt-referee-fp").textContent, "SHA-256 fingerprint: " + kRef.fp);
  deferreds[0].resolve(Buffer.from(kHome.fp, "hex").buffer);
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(h.get("receipt-referee-fp").textContent, "SHA-256 fingerprint: " + kRef.fp);

  // Fill home player + add away player, verify PASS & exports
  h.get("receipt-player-handle-0").value = "home";
  h.get("receipt-player-handle-0").listeners.input();
  h.get("receipt-player-key-0").value = kHome.pubHex;
  h.get("receipt-player-key-0").listeners.input();
  assert.equal(h.get("receipt-player-fp-0").textContent, "SHA-256 fingerprint: " + kHome.fp);

  h.get("receipt-run").listeners.click();
  assert.equal(h.get("verdict").textContent, Q.RECEIPT_PASS_LABEL);
  assert.equal(h.get("verdict").className, "verdict pass");
  assert.equal(h.get("copy-report").disabled, false);
  assert.equal(h.get("copy-card-md").disabled, false);
  assert.equal(h.get("download-card-svg").disabled, false);

  h.get("copy-card-md").listeners.click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(h.copied.length, 1);
  assert.ok(h.copied[0].includes("Qor Receipt v0"));
  assert.ok(h.copied[0].includes("What this result cannot tell you:"));

  h.get("download-card-svg").listeners.click();
  assert.equal(h.downloads.length, 1);
  assert.equal(h.downloads[0].download, "qorhub-receipt-card.svg");
  assert.ok(h.blobPayloads[0].text.includes("Qor Receipt (v0)"));
  for (const m of h.blobPayloads[0].text.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)) {
    const decoded = m[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'").replace(/&#61;/g, "=").replace(/&amp;/g, "&");
    assert.ok(decoded.length <= 92);
  }

  // Edits & + Add player reset output and hide export buttons
  h.get("add-receipt-player").listeners.click();
  assert.equal(h.get("receipt-players-rows").children.length, 1);
  assert.equal(h.get("verdict").textContent, "No check run yet.");
  assert.equal(h.get("copy-card-md").hidden, true);
  assert.equal(h.get("download-card-svg").hidden, true);

  // Advanced JSON pins file loads, syncs simple form, and verifies dual-player receipt
  const dualReceipt = buildSignedReceiptV0({ away: kAway, matchId: "dual-99" });
  const dualPins = Q.buildReceiptPinsJson(kRef.pubHex, [
    { handle: "home", pubkey: kHome.pubHex },
    { handle: "away", pubkey: kAway.pubHex }
  ]).pinsJson;
  h.load("receipt-file", dualReceipt);
  h.load("receipt-pins-file", dualPins);
  assert.equal(h.get("receipt-referee").value, kRef.pubHex);
  h.get("receipt-pin-mode-json").listeners.click();
  assert.equal(h.get("receipt-json-box").hidden, false);
  h.get("receipt-run").listeners.click();
  assert.equal(h.get("verdict").textContent, Q.RECEIPT_PASS_LABEL);
  assert.ok(h.get("explain").textContent.includes("dual-99"));

  // Typing in receipt text clears verdict and buttons
  h.get("receipt-text").listeners.input();
  assert.equal(h.get("verdict").textContent, "No check run yet.");
  assert.equal(h.get("copy-report").hidden, true);
});

test("22 T-0035 multi-listener DOM regression & honest SCHEMA_ERROR wording", () => {
  // NIT-1: SCHEMA_ERROR explains both log and receipt shapes honestly
  const schemaMsg = Q.explain("SCHEMA_ERROR");
  assert.ok(schemaMsg.includes("{role, key_id}"));
  assert.ok(schemaMsg.includes('"referee"') && schemaMsg.includes('"players"'));
  const logSchemaFail = Q.pinnedVerdict(V, happy, "{}");
  assert.equal(logSchemaFail.code, "SCHEMA_ERROR");
  assert.equal(logSchemaFail.explanation, schemaMsg);
  const receiptSchemaFail = Q.verifyReceiptV0WithKernel(V, buildSignedReceiptV0(), JSON.stringify({ extra: 1 }));
  assert.equal(receiptSchemaFail.code, "SCHEMA_ERROR");
  assert.equal(receiptSchemaFail.explanation, schemaMsg);

  // BLOCK-1: array-backed addEventListener ensures clearVerdict() never duplicates listeners
  const els = {};
  const mkMultiNode = (tag, id = "") => {
    let v = "";
    const listenerLists = {};
    const attrs = {};
    const node = {
      tagName: tag,
      id,
      attrs,
      textContent: "",
      className: "",
      disabled: true,
      hidden: id === "align-node-3" || id === "align-rail-2",
      children: [],
      parentNode: null,
      listenerLists,
      files: [],
      dataset: {},
      ownerSVGElement: id.includes("-node-") || id.includes("-rail-") ? {} : undefined,
      setAttribute(name, value) { this[name] = value; attrs[name] = String(value); },
      removeAttribute(name) { delete attrs[name]; delete this[name]; },
      hasAttribute(name) { return Object.prototype.hasOwnProperty.call(attrs, name); },
      appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx !== -1) this.children.splice(idx, 1);
        child.parentNode = null;
      },
      classList: { add() {}, remove() {} },
      addEventListener(t, f) { (listenerLists[t] ||= []).push(f); },
      dispatch(t, evt) { for (const fn of (listenerLists[t] || [])) fn(evt); },
      click() { this.dispatch("click"); }
    };
    if (id === "align-node-3" || id === "align-rail-2") attrs.hidden = "";
    if (id.endsWith("-text") || id === "receipt-pins-json") {
      Object.defineProperty(node, "value", {
        get() { return v; },
        set(x) { v = String(x).replace(/\r\n?/g, "\n"); },
      });
    } else {
      node.value = "";
    }
    return node;
  };
  const get = (id) => (els[id] ||= mkMultiNode("div", id));
  get("simple-role-0").value = "RUNNER";
  get("simple-key-0").value = "";
  get("receipt-referee").value = "";
  get("receipt-player-handle-0").value = "";
  get("receipt-player-key-0").value = "";

  const page = sandbox({
    document: { body: mkMultiNode("body", "body"), getElementById: get, createElement: (tag) => mkMultiNode(tag) },
    navigator: { clipboard: { writeText() { return Promise.resolve(); } } },
    FileReader: function () {},
  });
  vm.runInContext(fs.readFileSync(path.join(CHECK, "samples/stage01/samples.js"), "utf8"), page);
  vm.runInContext(fs.readFileSync(path.join(CHECK, "app.js"), "utf8"), page, { filename: "app.js" });

  get("mode").value = "receipt";
  get("mode").dispatch("change");

  const kHome = receiptKey(1);
  const kRef = receiptKey(2);
  const kAway = receiptKey(3);

  // Fire repeated input events (each invokes clearVerdict()) and assert listener counts stay at 1
  for (let i = 0; i < 4; i++) {
    get("receipt-referee").value = kRef.pubHex.slice(0, 60 + i);
    get("receipt-referee").dispatch("input");
    get("receipt-text").value = "{}";
    get("receipt-text").dispatch("input");
  }
  assert.equal(get("add-receipt-player").listenerLists.click.length, 1);
  assert.equal(get("receipt-run").listenerLists.click.length, 1);
  assert.equal(get("receipt-referee").listenerLists.input.length, 1);

  // Click + Add player ONCE -> exactly 1 extra row added
  get("add-receipt-player").dispatch("click");
  assert.equal(get("receipt-players-rows").children.length, 1);

  // Fill dual receipt + keys and re-check cleanly twice
  const dualReceipt = buildSignedReceiptV0({ away: kAway, matchId: "multi-1" });
  get("receipt-text").value = dualReceipt;
  get("receipt-text").dispatch("input");
  get("receipt-referee").value = kRef.pubHex;
  get("receipt-referee").dispatch("input");
  get("receipt-player-handle-0").value = "home";
  get("receipt-player-handle-0").dispatch("input");
  get("receipt-player-key-0").value = kHome.pubHex;
  get("receipt-player-key-0").dispatch("input");

  const extraRow = get("receipt-players-rows").children[0];
  const extraInputs = extraRow.children.flatMap((lbl) => lbl.children.filter((c) => c.tagName === "input"));
  extraInputs[0].value = "away";
  extraInputs[0].dispatch("input");
  extraInputs[1].value = kAway.pubHex;
  extraInputs[1].dispatch("input");

  get("receipt-run").dispatch("click");
  assert.equal(get("verdict").textContent, Q.RECEIPT_PASS_LABEL);
  assert.equal(get("verdict").className, "verdict pass");

  // Re-checking works cleanly without stale or duplicate state
  get("receipt-run").dispatch("click");
  assert.equal(get("verdict").textContent, Q.RECEIPT_PASS_LABEL);
  assert.ok(get("explain").textContent.includes("home, away, referee"));
});

const HASH_STAMP_CLAIMS_TEST =
  "Auxiliary hash-only timestamp: records when this QorTime service observed these SHA-256 digests. " +
  "Not a referee match ruling, no \x67old, and does not establish capture validity or " + "who " + "held the controller.";

function frameDomainMessage(label, dataBuf) {
  const labelBuf = Buffer.from(label, "utf8");
  const hdr1 = Buffer.alloc(8);
  hdr1.writeBigUInt64BE(BigInt(labelBuf.length));
  const hdr2 = Buffer.alloc(8);
  hdr2.writeBigUInt64BE(BigInt(dataBuf.length));
  return Buffer.concat([hdr1, labelBuf, hdr2, dataBuf]);
}

function buildHashStampV1(stampKey, receiptDigestHex) {
  const unsignedPayload = {
    alg: "Ed25519",
    claims: HASH_STAMP_CLAIMS_TEST,
    client_nonce: "11".repeat(32),
    digests: {
      hand_timeline_head: "22".repeat(32),
      hand_timeline_sha256: "33".repeat(32),
      receipt_sha256: receiptDigestHex
    },
    issued_wall_ms: 1700000000000,
    key_id: stampKey.keyId16,
    ledger_seq: 7,
    prev_ledger_sha256: "44".repeat(32),
    schema: "qortime.aux.hash_stamp.v1",
    service: "qortime-aux-hash-stamp"
  };
  const uBytes = Buffer.from(jcs(unsignedPayload), "utf8");
  const stampId = sha(frameDomainMessage("QORTIME-AUX-STAMP-ID-v1", uBytes));
  const sig = crypto.sign(null, frameDomainMessage("QORTIME-AUX-HASH-STAMP-v1", uBytes), stampKey.priv).toString("hex");
  return {
    schema: "qortime.aux.hash_stamp.v1",
    public_key: stampKey.pubHex,
    stamp_id: stampId,
    sig,
    unsigned_payload: unsignedPayload
  };
}

function buildSidecarForParent(signingKey, parentDigest, hudStatus = "ABSTAIN_UNCERTAIN") {
  const correlations = {};
  for (const name of ["hid_inputs", "imu_volatile", "hdmi_audio_onset", "haptics_rumble", "optical_flow", "hud_events"]) {
    correlations[name] = { status: "PASS", confidence_bps: 9400, sample_count: 10, offset_us: 0 };
  }
  if (hudStatus !== "PASS") Object.assign(correlations.hud_events, { status: hudStatus, reason: "fixture" });
  const body = {
    schema: "qortrio.sidecar.v1",
    parent_receipt_jcs_sha256: parentDigest,
    key_id: "ed25519:" + signingKey.pubHex,
    clock_sync: { warmup_frames_dropped: 10, drift_ppm: 0, hid_transport: "usb_0x01" },
    imu_privacy: { ring_buffer_ms: 500, zeroized: true },
    correlations
  };
  const sig = crypto.sign(null, Buffer.from("qortrio.sidecar.v1\n" + jcs(body)), signingKey.priv);
  return JSON.parse(jcs({ ...body, sig: sig.toString("hex") }));
}

function buildAgentLogBundleFixtures(commitSha, stampKey) {
  const runnerKey = keyFor(71);
  const e0 = signedEntry(0, ZERO, runnerKey, "trust_root", { payload: 1 });
  const h0 = sha(e0);
  const e1 = signedEntry(1, h0, runnerKey, "hop", { commit_head: commitSha });
  const h1 = sha(e1);
  return {
    runnerKeyId: runnerKey.keyId,
    entries: [JSON.parse(e0), JSON.parse(e1)],
    headSha256: h1,
    stamp: buildHashStampV1(stampKey, h1)
  };
}

test("23 T-0040 bundle loader gate, manifest fingerprint parity, EXPLAIN, and verifyBundleV1WithKernel", () => {
  // Checked loader requires verify_bundle_v1_pinned
  const bytes = Buffer.from(wasmBytes);
  const name = "verify_bundle_v1_pinned";
  for (let pos = bytes.indexOf(name); pos !== -1; pos = bytes.indexOf(name, pos + 1)) bytes[pos] = 120;
  assert.equal(WebAssembly.Module.exports(new WebAssembly.Module(bytes)).some((e) => e.name === name), false);
  assert.throws(() => Q.loadVerifierChecked(bytes, sha(bytes)), { message: "LOADER_ABI_MISMATCH" });

  // All 7 new error codes explained without banned wording
  const bannedExplain = BAN.card;
  for (const code of [
    "MANIFEST_SCHEMA_INVALID", "PRIVATE_KEY_FORBIDDEN", "HASH_STAMP_SCHEMA_INVALID",
    "STAMP_ID_MISMATCH", "STAMP_DIGEST_MISMATCH", "BUNDLE_SCHEMA_INVALID", "COMMIT_SHA_MISMATCH"
  ]) {
    const msg = Q.explain(code);
    assert.notEqual(msg, "The check failed closed with this code.", code);
    assert.equal(msg.match(bannedExplain), null, code);
  }

  const kHome = receiptKey(1);
  const kRef = receiptKey(2);
  const kSidecar = receiptKey(4);
  const kStamp = receiptKey(5);
  const commitSha = "ab".repeat(20);
  const logFx = buildAgentLogBundleFixtures(commitSha, kStamp);

  const manifestObj = {
    schema: "qorhub.keys.v1",
    label: "Stage 03 League Keys",
    referee: kRef.pubHex,
    players: [{ handle: "home", pubkey: kHome.pubHex }],
    sidecar_pubkey: kSidecar.pubHex,
    stamp_pubkey: kStamp.pubHex,
    roles: [{ role: "RUNNER", key_id: logFx.runnerKeyId }]
  };
  // Pretty-printed with unsorted keys so JCS canonicalization parity is exercised
  const prettyManifest = JSON.stringify({
    roles: manifestObj.roles,
    stamp_pubkey: manifestObj.stamp_pubkey,
    sidecar_pubkey: manifestObj.sidecar_pubkey,
    players: manifestObj.players,
    referee: manifestObj.referee,
    label: manifestObj.label,
    schema: manifestObj.schema
  }, null, 2);

  const mf = Q.computeManifestFingerprint(V, prettyManifest, Q.sha256Hex);
  assert.equal(mf.ok, true);
  assert.equal(mf.label, "Stage 03 League Keys");

  // Invalid or secret-bearing manifests fail closed in computeManifestFingerprint
  assert.equal(Q.computeManifestFingerprint(V, "{bad", Q.sha256Hex).code, "JSON_PARSE_ERROR");
  assert.equal(Q.computeManifestFingerprint(V, '{"schema":"wrong"}', Q.sha256Hex).code, "MANIFEST_SCHEMA_INVALID");
  assert.equal(Q.computeManifestFingerprint(V, prettyManifest + "\r\n", Q.sha256Hex).code, "CR_FORBIDDEN");
  assert.equal(Q.computeManifestFingerprint(V, "\ufeff" + prettyManifest, Q.sha256Hex).code, "BOM_FORBIDDEN");
  assert.equal(Q.computeManifestFingerprint(V, JSON.stringify({ ...manifestObj, private_key: "deadbeef" }), Q.sha256Hex).code, "PRIVATE_KEY_FORBIDDEN");
  assert.equal(Q.computeManifestFingerprint(V, JSON.stringify({ ...manifestObj, nested: [{ Seed: "00" }] }), Q.sha256Hex).code, "PRIVATE_KEY_FORBIDDEN");
  assert.equal(Q.computeManifestFingerprint(V, JSON.stringify({ ...manifestObj, label: "-----BEGIN\x20PRIVATE KEY-----" }), Q.sha256Hex).code, "PRIVATE_KEY_FORBIDDEN");

  // 1) Match 3-layer bundle with ABSTAIN_UNCERTAIN sidecar -> manifest_jcs_sha256 parity + honest non-PASS
  const receiptObj = JSON.parse(buildSignedReceiptV0({ home: kHome, referee: kRef, matchId: "m-coupled-1" }));
  const receiptDigest = sha(Buffer.from(jcs(receiptObj), "utf8"));
  const stampForReceipt = buildHashStampV1(kStamp, receiptDigest);

  const matchAbstainBundle = JSON.stringify({
    schema: "qor.bundle.v1",
    kind: "match",
    bundle_id: "b-match-abstain",
    created_ms: 1700000001000,
    receipt: receiptObj,
    sidecar: buildSidecarForParent(kSidecar, receiptDigest, "ABSTAIN_UNCERTAIN"),
    hash_stamp: stampForReceipt
  });
  const resAbstain = Q.verifyBundleV1WithKernel(V, matchAbstainBundle, prettyManifest);
  assert.equal(resAbstain.pass, false);
  assert.equal(resAbstain.verdict, "ABSTAIN_UNCERTAIN");
  assert.equal(resAbstain.tone, "idle");
  assert.equal(resAbstain.scope, "bundle-match-coupled-full");
  assert.equal(resAbstain.manifestSha256, mf.fingerprint);
  assert.equal(resAbstain.receiptSha256, receiptDigest);
  assert.equal(resAbstain.stampId, stampForReceipt.stamp_id);
  assert.match(resAbstain.label, /QorBundle v1 \(match\): ABSTAIN_UNCERTAIN \(caller-pinned; bundle-match-coupled-full\)/);

  // 2) Match 3-layer PASS + other 3 match scopes
  const matchPassBundle = JSON.stringify({
    schema: "qor.bundle.v1",
    kind: "match",
    receipt: receiptObj,
    sidecar: buildSidecarForParent(kSidecar, receiptDigest, "PASS"),
    hash_stamp: stampForReceipt
  });
  const resPass = Q.verifyBundleV1WithKernel(V, matchPassBundle, prettyManifest);
  assert.equal(resPass.pass, true);
  assert.equal(resPass.verdict, "PASS");
  assert.equal(resPass.scope, "bundle-match-coupled-full");

  assert.equal(Q.verifyBundleV1WithKernel(V, JSON.stringify({
    schema: "qor.bundle.v1", kind: "match", receipt: receiptObj,
    sidecar: buildSidecarForParent(kSidecar, receiptDigest, "PASS")
  }), prettyManifest).scope, "bundle-match-receipt-and-sidecar");

  assert.equal(Q.verifyBundleV1WithKernel(V, JSON.stringify({
    schema: "qor.bundle.v1", kind: "match", receipt: receiptObj,
    hash_stamp: stampForReceipt
  }), prettyManifest).scope, "bundle-match-receipt-and-stamp-only");

  assert.equal(Q.verifyBundleV1WithKernel(V, JSON.stringify({
    schema: "qor.bundle.v1", kind: "match", receipt: receiptObj
  }), prettyManifest).scope, "bundle-match-receipt-signatures-only");

  // 3) Agent log bundles (with stamp + chain-only)
  const logFullBundle = JSON.stringify({
    schema: "qor.bundle.v1",
    kind: "agent_log",
    bundle_id: "b-log-full",
    log_entries: logFx.entries,
    commit_sha: commitSha,
    hash_stamp: logFx.stamp
  });
  const resLogFull = Q.verifyBundleV1WithKernel(V, logFullBundle, prettyManifest);
  assert.equal(resLogFull.pass, true);
  assert.equal(resLogFull.scope, "bundle-agent-log-and-stamp");
  assert.equal(resLogFull.entries, 2);
  assert.equal(resLogFull.commitSha, commitSha);
  assert.equal(resLogFull.logHeadSha256, logFx.headSha256);

  assert.equal(Q.verifyBundleV1WithKernel(V, JSON.stringify({
    schema: "qor.bundle.v1", kind: "agent_log", log_entries: logFx.entries, commit_sha: commitSha
  }), prettyManifest).scope, "bundle-agent-log-chain-only");

  // 4) Negative paths
  const privManifest = JSON.stringify({ ...manifestObj, private_key: "deadbeef" });
  assert.equal(Q.verifyBundleV1WithKernel(V, matchPassBundle, privManifest).code, "PRIVATE_KEY_FORBIDDEN");
  assert.equal(Q.verifyBundleV1WithKernel(V, JSON.stringify({
    schema: "qor.bundle.v1", kind: "match", receipt: receiptObj,
    hash_stamp: buildHashStampV1(kStamp, "0".repeat(64))
  }), prettyManifest).code, "STAMP_DIGEST_MISMATCH");
  assert.equal(Q.verifyBundleV1WithKernel(V, JSON.stringify({
    schema: "qor.bundle.v1", kind: "match", receipt: receiptObj,
    sidecar: buildSidecarForParent(kSidecar, "0".repeat(64), "PASS")
  }), prettyManifest).code, "PARENT_HASH_MISMATCH");
  assert.equal(Q.verifyBundleV1WithKernel(V, JSON.stringify({
    schema: "qor.bundle.v1", kind: "agent_log", log_entries: logFx.entries, commit_sha: "ff".repeat(20)
  }), prettyManifest).code, "COMMIT_SHA_MISMATCH");
  assert.equal(Q.verifyBundleV1WithKernel(V, matchPassBundle, JSON.stringify({
    schema: "qorhub.keys.v1", label: "missing stamp", referee: kRef.pubHex, sidecar_pubkey: kSidecar.pubHex
  })).code, "NO_TRUST_ROOT");

  // 5) Malformed kernel success output fails closed RESULT_SHAPE_INVALID
  const validShape = JSON.parse(resPass.raw);
  for (const patch of [
    { scope: "bundle-invented-scope" },
    { kind: "agent_log", scope: "bundle-match-coupled-full" },
    { kind: "match", scope: "bundle-agent-log-and-stamp" },
    { trust: "self-described" },
    { schema: "qor.bundle.v0" },
    { verdict: "UNKNOWN" },
    { bundle_jcs_sha256: "short" },
    { manifest_jcs_sha256: "short" },
  ]) {
    const fake = { verifyBundleV1Pinned: () => JSON.stringify({ ...validShape, ...patch }) };
    assert.equal(Q.verifyBundleV1WithKernel(fake, "{}", "{}").code, "RESULT_SHAPE_INVALID");
  }
});

test("24 T-0040 bundle Stage 03 cards & adversarial escaping (<= 92-char SVG lines, zero banned terms)", () => {
  const kHome = receiptKey(1);
  const kRef = receiptKey(2);
  const kSidecar = receiptKey(4);
  const kStamp = receiptKey(5);
  const wasmDigest = ctx.QOR_WASM_SHA256;
  const bannedCard = BAN.card;

  const manifestJson = JSON.stringify({
    schema: "qorhub.keys.v1",
    label: "Stage 03 Card Keys",
    referee: kRef.pubHex,
    players: [{ handle: "home", pubkey: kHome.pubHex }],
    sidecar_pubkey: kSidecar.pubHex,
    stamp_pubkey: kStamp.pubHex
  });
  const receiptObj = JSON.parse(buildSignedReceiptV0({ home: kHome, referee: kRef, matchId: "m-card" }));
  const receiptDigest = sha(Buffer.from(jcs(receiptObj), "utf8"));
  const bundleJson = JSON.stringify({
    schema: "qor.bundle.v1",
    kind: "match",
    bundle_id: "bundle-card-1",
    receipt: receiptObj,
    sidecar: buildSidecarForParent(kSidecar, receiptDigest, "ABSTAIN_UNCERTAIN"),
    hash_stamp: buildHashStampV1(kStamp, receiptDigest)
  });

  const res = Q.verifyBundleV1WithKernel(V, bundleJson, manifestJson);
  const plain = Q.formatPlainReport({ mode: "bundle", verdict: res, manifestFingerprint: res.manifestSha256 });
  assert.ok(plain.includes("Coupled Proof Bundle v1"));
  assert.ok(plain.includes("bundle-match-coupled-full"));
  assert.ok(plain.includes(res.manifestSha256));
  assert.equal(plain.match(bannedCard), null);

  const report = Q.buildScopeReport({ mode: "bundle", verdict: res, manifestFingerprint: res.manifestSha256, wasmSha256: wasmDigest });
  const md = Q.formatScopeCardMarkdown(report);
  const svg = Q.renderScopeCardSvg(report);
  assert.ok(md.includes("Coupled Proof Bundle v1"));
  assert.ok(md.includes("Stage 03 Card Keys"));
  assert.ok(md.includes("ABSTAIN_UNCERTAIN"));
  assert.ok(md.includes("What this result cannot tell you:"));
  assert.equal(md.match(bannedCard), null);

  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 840 \d+"/);
  assert.ok(svg.includes(">ABSTAIN_UNCERTAIN<"));
  assert.ok(svg.includes(res.manifestSha256));
  assert.ok(svg.includes("#b4a9ff"));
  assert.equal(svg.match(bannedCard), null);
  for (const m of svg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)) {
    const decoded = m[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'").replace(/&#61;/g, "=").replace(/&amp;/g, "&");
    assert.ok(decoded.length <= 92, `Bundle SVG text line exceeds 92 chars (${decoded.length}): ${decoded}`);
  }

  // Adversarial XML escaping on manifestLabel / bundleId
  const xss = '<script>alert(1)</script> onload="alert(1)" &"\'<>';
  const advSvg = Q.renderScopeCardSvg({
    mode: "bundle",
    kind: "match",
    verdictLabel: "FAIL CLOSED: BUNDLE_SCHEMA_INVALID",
    ok: false,
    errorCode: "BUNDLE_SCHEMA_INVALID",
    manifestLabel: xss,
    bundleId: xss,
    trustedFingerprints: [],
    wasmSha256: wasmDigest
  });
  const advSvgNoNs = advSvg.replace('xmlns="http://www.w3.org/2000/svg"', "");
  assert.ok(advSvg.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(advSvg.includes("&amp;&quot;&#39;&lt;&gt;"));
  assert.doesNotMatch(advSvgNoNs, /<script|href=|xlink:href=|url\(http|https?:\/\/|\son\w+\s*=/i);
});

await testAsync("25 T-0040 bundle DOM flow, manifest async fingerprint race safety, and multi-listener regression", async () => {
  const kHome = receiptKey(1);
  const kRef = receiptKey(2);
  const kSidecar = receiptKey(4);
  const kStamp = receiptKey(5);
  const commitSha = "cd".repeat(20);
  const logFx = buildAgentLogBundleFixtures(commitSha, kStamp);

  const manifestA = JSON.stringify({
    schema: "qorhub.keys.v1",
    label: "Manifest A",
    referee: kRef.pubHex
  });
  const manifestB = JSON.stringify({
    schema: "qorhub.keys.v1",
    label: "Manifest B",
    referee: kRef.pubHex,
    players: [{ handle: "home", pubkey: kHome.pubHex }],
    sidecar_pubkey: kSidecar.pubHex,
    stamp_pubkey: kStamp.pubHex,
    roles: [{ role: "RUNNER", key_id: logFx.runnerKeyId }]
  }, null, 2);
  const fpA = Q.computeManifestFingerprint(V, manifestA, Q.sha256Hex).fingerprint;
  const fpB = Q.computeManifestFingerprint(V, manifestB, Q.sha256Hex).fingerprint;

  const els = {};
  const copied = [];
  const downloads = [];
  const blobPayloads = [];
  let blobSeq = 0;
  const deferreds = [];
  const mkMultiNode = (tag, id = "") => {
    let v = "";
    const listenerLists = {};
    const node = {
      tagName: tag,
      id,
      textContent: "",
      className: "",
      disabled: true,
      hidden: false,
      href: "",
      download: "",
      children: [],
      parentNode: null,
      listenerLists,
      files: [],
      dataset: {},
      setAttribute(name, value) { this[name] = value; },
      appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx !== -1) this.children.splice(idx, 1);
        child.parentNode = null;
      },
      click() {
        if (this.tagName === "a") downloads.push({ href: this.href, download: this.download });
        this.dispatch("click");
      },
      classList: { add() {}, remove() {} },
      addEventListener(t, f) { (listenerLists[t] ||= []).push(f); },
      dispatch(t, evt) { for (const fn of (listenerLists[t] || [])) fn(evt); }
    };
    if (id.endsWith("-text")) {
      Object.defineProperty(node, "value", {
        get() { return v; },
        set(x) { v = String(x).replace(/\r\n?/g, "\n"); },
      });
    } else {
      node.value = "";
    }
    return node;
  };
  const get = (id) => (els[id] ||= mkMultiNode("div", id));
  get("simple-role-0").value = "RUNNER";
  get("simple-key-0").value = "";
  get("receipt-referee").value = "";
  get("receipt-player-handle-0").value = "";
  get("receipt-player-key-0").value = "";

  function FileReaderFake() {
    this.readAsArrayBuffer = (file) => {
      this.result = file.bytes.buffer.slice(file.bytes.byteOffset, file.bytes.byteOffset + file.bytes.length);
      this.onload();
    };
  }
  function FakeBlob(parts, options) {
    blobPayloads.push({ text: parts.join(""), type: options && options.type });
  }
  const fakeUrl = {
    createObjectURL() { return "blob:qorbund-" + (++blobSeq); },
    revokeObjectURL() {}
  };
  const page = sandbox({
    document: { body: mkMultiNode("body", "body"), getElementById: get, createElement: (tag) => mkMultiNode(tag) },
    navigator: { clipboard: { writeText(txt) { copied.push(txt); return Promise.resolve(); } } },
    Blob: FakeBlob,
    URL: fakeUrl,
    crypto: {
      subtle: {
        digest(_alg, bytes) {
          return new Promise((resolve, reject) => deferreds.push({ bytes, resolve, reject }));
        }
      }
    },
    FileReader: FileReaderFake,
  });
  vm.runInContext(fs.readFileSync(path.join(CHECK, "samples/stage01/samples.js"), "utf8"), page);
  vm.runInContext(fs.readFileSync(path.join(CHECK, "app.js"), "utf8"), page, { filename: "app.js" });

  // Switch to bundle mode
  get("mode").value = "bundle";
  get("mode").dispatch("change");
  assert.equal(get("log-panel").hidden, true);
  assert.equal(get("side-panel").hidden, true);
  assert.equal(get("receipt-panel").hidden, true);
  assert.equal(get("bundle-panel").hidden, false);
  assert.equal(get("manifest-panel").hidden, false);
  assert.equal(get("bundle-scope").hidden, false);
  assert.equal(get("bundle-run").disabled, false);

  // Race-safe async manifest fingerprint updates + single-listener invariant across repeated edits
  get("manifest-text").value = manifestA;
  get("manifest-text").dispatch("input");
  get("manifest-text").value = manifestB;
  get("manifest-text").dispatch("input");
  assert.equal(get("manifest-fp").textContent, `Trust-Root SHA-256: ${fpB} (Manifest B)`);
  deferreds[0].resolve(Buffer.from(fpA, "hex").buffer);
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(get("manifest-fp").textContent, `Trust-Root SHA-256: ${fpB} (Manifest B)`);

  // Check listener count never duplicates across repeated edits
  for (let i = 0; i < 4; i++) {
    get("bundle-text").value = "{}";
    get("bundle-text").dispatch("input");
  }
  assert.equal(get("bundle-run").listenerLists.click.length, 1);
  assert.equal(get("manifest-text").listenerLists.input.length, 1);
  assert.equal(get("bundle-text").listenerLists.input.length, 1);

  // Load 3-layer match ABSTAIN_UNCERTAIN bundle via file picker and verify
  const receiptObj = JSON.parse(buildSignedReceiptV0({ home: kHome, referee: kRef, matchId: "m-dom-1" }));
  const receiptDigest = sha(Buffer.from(jcs(receiptObj), "utf8"));
  const matchAbstainBundle = JSON.stringify({
    schema: "qor.bundle.v1",
    kind: "match",
    bundle_id: "b-dom-abstain",
    receipt: receiptObj,
    sidecar: buildSidecarForParent(kSidecar, receiptDigest, "ABSTAIN_UNCERTAIN"),
    hash_stamp: buildHashStampV1(kStamp, receiptDigest)
  });
  get("bundle-file").dispatch("change", { target: { files: [{ bytes: Buffer.from(matchAbstainBundle, "utf8") }] } });
  get("manifest-file").dispatch("change", { target: { files: [{ bytes: Buffer.from(manifestB, "utf8") }] } });
  get("bundle-run").dispatch("click");
  assert.equal(get("verdict").className, "verdict idle");
  assert.match(get("verdict").textContent, /ABSTAIN_UNCERTAIN/);
  assert.equal(get("copy-card-md").disabled, false);
  assert.equal(get("download-card-svg").disabled, false);

  get("copy-card-md").dispatch("click");
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(copied.length, 1);
  assert.ok(copied[0].includes("Manifest B"));
  assert.ok(copied[0].includes(fpB));

  get("download-card-svg").dispatch("click");
  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].download, "qorhub-bundle-card.svg");
  assert.ok(blobPayloads[0].text.includes("Coupled Proof Bundle (v1)"));

  // Editing manifest clears verdict and disables exports
  get("manifest-text").dispatch("input");
  assert.equal(get("verdict").textContent, "No check run yet.");
  assert.equal(get("copy-card-md").hidden, true);
  assert.equal(get("download-card-svg").hidden, true);

  // Agent log bundle PASS check works cleanly too
  const logBundle = JSON.stringify({
    schema: "qor.bundle.v1",
    kind: "agent_log",
    log_entries: logFx.entries,
    commit_sha: commitSha,
    hash_stamp: logFx.stamp
  });
  get("bundle-text").value = logBundle;
  get("bundle-text").dispatch("input");
  get("manifest-text").value = manifestB;
  get("manifest-text").dispatch("input");
  get("bundle-run").dispatch("click");
  assert.equal(get("verdict").className, "verdict pass");
  assert.match(get("verdict").textContent, /QorBundle v1 \(agent_log\): PASS \(caller-pinned; bundle-agent-log-and-stamp\)/);

  // SHOULD-1: manifest containing forbidden secret material refuses Trust-Root SHA-256 and clears card fingerprint
  const secretManifest = JSON.stringify({
    schema: "qorhub.keys.v1",
    label: "Leak Test",
    referee: kRef.pubHex,
    private_key: "deadbeef"
  });
  get("manifest-text").value = secretManifest;
  get("manifest-text").dispatch("input");
  assert.match(get("manifest-fp").textContent, /PRIVATE_KEY_FORBIDDEN/);
  assert.doesNotMatch(get("manifest-fp").textContent, /Trust-Root SHA-256/);
  get("bundle-run").dispatch("click");
  assert.equal(get("verdict").textContent, "FAIL CLOSED: PRIVATE_KEY_FORBIDDEN");
  get("copy-report").dispatch("click");
  await new Promise((r) => setTimeout(r, 0));
  assert.ok(copied[copied.length - 1].includes("Caller-pinned manifest SHA-256: NONE"));
});

test("26 T-0043 Track C Receipt & Track D Bundle Stage 01 examples, disabled-on-bad-wasm, and pilot-load", () => {
  const read = (name) => fs.readFileSync(path.join(CHECK, "samples/stage01", name), "utf8");
  const h = richPageHarness();
  const s = h.page.QOR_STAGE01;

  assert.equal(s.receipt.valid, read("receipt-valid.json"));
  assert.equal(s.receipt.tampered, read("receipt-tampered.json"));
  assert.equal(s.receipt.pins, read("receipt-pins.json"));
  assert.equal(s.receipt.refFp, read("receipt-key-fingerprint.txt").trim());
  assert.equal(s.bundle.pass, read("bundle-match-pass.json"));
  assert.equal(s.bundle.abstain, read("bundle-match-abstain.json"));
  assert.equal(s.bundle.tampered, read("bundle-match-tampered.json"));
  assert.equal(s.bundle.manifest, read("bundle-keys-manifest.json"));
  assert.equal(s.bundle.manifestFp, read("bundle-manifest-fingerprint.txt").trim());

  // Track C Receipt valid + tampered
  h.get("receipt-sample-valid").listeners.click();
  assert.equal(h.get("pilot-verdict").className, "verdict pass");
  assert.equal(h.get("pilot-verdict").textContent, Q.RECEIPT_PASS_LABEL);
  assert.equal(h.get("pilot-align-stage").dataset.state, "pass");
  assert.equal(h.get("pilot-load").hidden, false);
  assert.equal(h.get("pilot-load").disabled, false);

  h.get("receipt-sample-tampered").listeners.click();
  assert.equal(h.get("pilot-verdict").className, "verdict fail");
  assert.equal(h.get("pilot-verdict").textContent, "FAIL CLOSED: BAD_SIGNATURE");
  assert.equal(h.get("pilot-align-stage").dataset.state, "fail");
  assert.equal(h.get("pilot-align-stage").dataset.seam, "seam1");

  // Track D Coupled Bundle PASS, ABSTAIN_UNCERTAIN, and Tampered Hash Stamp
  h.get("bundle-sample-pass").listeners.click();
  assert.equal(h.get("pilot-verdict").className, "verdict pass");
  assert.match(h.get("pilot-verdict").textContent, /QorBundle v1 \(match\): PASS/);
  assert.equal(h.get("pilot-align-stage").dataset.state, "pass");

  h.get("bundle-sample-abstain").listeners.click();
  assert.equal(h.get("pilot-verdict").className, "verdict idle");
  assert.match(h.get("pilot-verdict").textContent, /ABSTAIN_UNCERTAIN/);
  assert.equal(h.get("pilot-align-stage").dataset.state, "uncertain");

  h.get("bundle-sample-tampered").listeners.click();
  assert.equal(h.get("pilot-verdict").className, "verdict fail");
  assert.equal(h.get("pilot-verdict").textContent, "FAIL CLOSED: STAMP_DIGEST_MISMATCH");
  assert.equal(h.get("pilot-align-stage").dataset.state, "fail");
  assert.equal(h.get("pilot-align-stage").dataset.seam, "seam3");

  // Load into workbench switches mode, populates textareas, and evaluates workbench stage
  h.get("pilot-load").listeners.click();
  assert.equal(h.get("mode").value, "bundle");
  assert.equal(h.get("bundle-panel").hidden, false);
  assert.equal(h.get("verdict").textContent, "FAIL CLOSED: STAMP_DIGEST_MISMATCH");
  assert.equal(h.get("align-stage").dataset.state, "fail");
  assert.equal(h.get("align-stage").dataset.seam, "seam3");

  // All new Stage 01 sample buttons stay disabled on Wasm digest mismatch
  const badWasm = pageHarness({ mutate: (p) => { p.QOR_WASM_SHA256 = ZERO; } });
  const html = fs.readFileSync(path.join(CHECK, "index.html"), "utf8");
  for (const id of ["receipt-sample-valid", "receipt-sample-tampered", "bundle-sample-pass", "bundle-sample-abstain", "bundle-sample-tampered"]) {
    assert.ok(html.includes(`disabled id="${id}"`));
    assert.equal(badWasm.get(id).disabled, true);
    assert.equal(badWasm.get(id).listeners.click, undefined);
  }
});

test("27 T-0043 key manifest builder/parser, alignment model seams, and broadcast SVG Scope Card", () => {
  const kHome = receiptKey(1);
  const kRef = receiptKey(2);
  const kSidecar = receiptKey(4);
  const kStamp = receiptKey(5);
  const runnerKey = keyFor(71);

  const built = Q.buildKeyManifestJson({
    label: "Observatory Keyring",
    referee: kRef.pubHex,
    players: [{ handle: "home", pubkey: kHome.pubHex }],
    sidecarPubkey: kSidecar.pubHex,
    stampPubkey: kStamp.pubHex,
    roles: [{ role: "RUNNER", key_id: runnerKey.keyId }]
  });
  assert.equal(built.ok, true);
  assert.equal(built.fingerprints.length, 5);
  const mfDigest = Q.computeManifestFingerprint(V, built.manifestJson, Q.sha256Hex);
  assert.equal(mfDigest.ok, true);
  assert.equal(mfDigest.label, "Observatory Keyring");

  const parsed = Q.parseKeyManifestJson(built.manifestJson);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.label, "Observatory Keyring");
  assert.equal(parsed.referee, kRef.pubHex);
  assert.equal(parsed.players[0].handle, "home");
  assert.equal(parsed.sidecarPubkey, kSidecar.pubHex);
  assert.equal(parsed.stampPubkey, kStamp.pubHex);
  assert.equal(parsed.roles[0].role, "RUNNER");

  // Fail-closed manifest builder rejections
  assert.equal(Q.buildKeyManifestJson({ label: "", referee: kRef.pubHex }).code, "MANIFEST_SCHEMA_INVALID");
  assert.equal(Q.buildKeyManifestJson({ label: "No Keys" }).code, "NO_TRUST_ROOT");
  assert.equal(Q.buildKeyManifestJson({ label: "Bad Ref", referee: "abcd" }).code, "PINNED_PUBKEY_INVALID");
  assert.equal(Q.buildKeyManifestJson({ label: "Secret", referee: kRef.pubHex, private_key: "deadbeef" }).code, "PRIVATE_KEY_FORBIDDEN");
  assert.equal(Q.parseKeyManifestJson("{bad").ok, false);
  assert.equal(Q.parseKeyManifestJson('{"schema":"wrong","label":"x","referee":"' + kRef.pubHex + '"}').ok, false);

  // Alignment fault seams across modes & states
  assert.equal(Q.computeAlignmentModel("bundle", null).state, "idle");
  const mPass = Q.computeAlignmentModel("bundle", { pass: true, verdict: "PASS", kind: "match", scope: "bundle-match-coupled-full" });
  assert.equal(mPass.state, "pass");
  assert.equal(mPass.seam, "none");
  assert.ok(mPass.layers.every((l) => l.status === "pass"));

  const mAbstain = Q.computeAlignmentModel("bundle", { pass: false, verdict: "ABSTAIN_UNCERTAIN", tone: "idle", kind: "match", scope: "bundle-match-coupled-full" });
  assert.equal(mAbstain.state, "uncertain");
  assert.equal(mAbstain.layers[2].status, "uncertain");
  assert.equal(mAbstain.layers[3].status, "pass");

  const mStampFail = Q.computeAlignmentModel("bundle", { pass: false, code: "STAMP_DIGEST_MISMATCH", kind: "match" });
  assert.equal(mStampFail.state, "fail");
  assert.equal(mStampFail.seam, "seam3");
  assert.equal(mStampFail.layers[3].status, "fail");

  assert.equal(Q.computeAlignmentModel("bundle", { pass: false, code: "PRIVATE_KEY_FORBIDDEN" }).seam, "root");
  assert.equal(Q.computeAlignmentModel("bundle", { pass: false, code: "PARENT_HASH_MISMATCH" }).seam, "seam2");
  assert.equal(Q.computeAlignmentModel("receipt", { pass: false, code: "BAD_SIGNATURE" }).seam, "seam1");

  // Broadcast-grade SVG card features: vector emblem, SEAM badge, layer rail boxes, <=92 chars
  const svg = Q.renderScopeCardSvg({
    mode: "bundle",
    verdict: "FAIL",
    kind: "match",
    verdictLabel: "FAIL CLOSED: STAMP_DIGEST_MISMATCH",
    ok: false,
    errorCode: "STAMP_DIGEST_MISMATCH",
    manifestLabel: "Observatory Keyring",
    manifestSha256: mfDigest.fingerprint,
    trustedFingerprints: [{ role: "MANIFEST", fingerprint: mfDigest.fingerprint }],
    wasmSha256: ctx.QOR_WASM_SHA256
  });
  assert.ok(svg.includes("#9f94ff") && svg.includes("#57f2ca") && svg.includes("#ff8292"));
  assert.ok(svg.includes("SEAM: STAMP_DIGEST_MISMATCH"));
  assert.ok(svg.includes("HASH STAMP"));
  for (const m of svg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)) {
    const decoded = m[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'").replace(/&#61;/g, "=").replace(/&amp;/g, "&");
    assert.ok(decoded.length <= 92, `Line exceeded 92 chars (${decoded.length}): ${decoded}`);
  }
});

test("28 T-0043 segmented mode tabs, guided manifest builder DOM sync, and single-listener invariant", () => {
  const els = {};
  const mkMulti = (tag, id = "") => {
    let v = "";
    const listenerLists = {};
    const attrs = {};
    const node = {
      tagName: tag,
      id,
      attrs,
      textContent: "",
      className: "",
      disabled: true,
      hidden: id === "align-node-3" || id === "align-rail-2",
      children: [],
      parentNode: null,
      listenerLists,
      files: [],
      dataset: {},
      ownerSVGElement: id.includes("-node-") || id.includes("-rail-") ? {} : undefined,
      setAttribute(name, value) { this[name] = value; attrs[name] = String(value); },
      removeAttribute(name) { delete attrs[name]; delete this[name]; },
      hasAttribute(name) { return Object.prototype.hasOwnProperty.call(attrs, name); },
      appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx !== -1) this.children.splice(idx, 1);
        child.parentNode = null;
      },
      classList: { add() {}, remove() {} },
      addEventListener(t, f) { (listenerLists[t] ||= []).push(f); },
      dispatch(t, evt) { for (const fn of (listenerLists[t] || [])) fn(evt); },
      click() { this.dispatch("click"); }
    };
    if (id === "align-node-3" || id === "align-rail-2") attrs.hidden = "";
    if (id.endsWith("-text")) {
      Object.defineProperty(node, "value", {
        get() { return v; },
        set(x) { v = String(x).replace(/\r\n?/g, "\n"); },
      });
    } else {
      node.value = id === "mode" ? "log" : "";
    }
    return node;
  };
  const get = (id) => (els[id] ||= mkMulti("div", id));
  get("simple-role-0").value = "RUNNER";

  const page = sandbox({
    document: { body: mkMulti("body", "body"), getElementById: get, createElement: (tag) => mkMulti(tag) },
    FileReader: function () {}
  });
  vm.runInContext(fs.readFileSync(path.join(CHECK, "samples/stage01/samples.js"), "utf8"), page);
  vm.runInContext(fs.readFileSync(path.join(CHECK, "app.js"), "utf8"), page, { filename: "app.js" });

  // Mode tab clicks update #mode value, aria-pressed states, and panels cleanly
  get("mode-tab-bundle").dispatch("click");
  assert.equal(get("mode").value, "bundle");
  assert.equal(get("mode-tab-bundle")["aria-pressed"], "true");
  assert.equal(get("mode-tab-log")["aria-pressed"], "false");
  assert.equal(get("bundle-panel").hidden, false);
  assert.equal(get("manifest-panel").hidden, false);
  assert.equal(get("align-stage").dataset.state, "idle");

  // Switch to Guided builder and verify live manifest JSON + Trust-Root SHA-256 generation
  get("manifest-mode-simple").dispatch("click");
  assert.equal(get("manifest-simple-box").hidden, false);
  assert.equal(get("manifest-json-box").hidden, true);
  assert.equal(get("manifest-mode-simple")["aria-pressed"], "true");

  const bSample = page.QOR_STAGE01.bundle;
  const mfParsed = JSON.parse(bSample.manifest);
  get("manifest-label").value = mfParsed.label;
  get("manifest-label").dispatch("input");
  get("manifest-referee").value = mfParsed.referee;
  get("manifest-referee").dispatch("input");
  get("manifest-sidecar").value = mfParsed.sidecar_pubkey;
  get("manifest-sidecar").dispatch("input");
  get("manifest-stamp").value = mfParsed.stamp_pubkey;
  get("manifest-stamp").dispatch("input");

  assert.match(get("manifest-fp").textContent, /Trust-Root SHA-256:/);
  get("bundle-text").value = bSample.pass;
  get("bundle-text").dispatch("input");
  get("bundle-run").dispatch("click");
  assert.equal(get("verdict").className, "verdict pass");
  assert.equal(get("align-stage").dataset.state, "pass");
  assert.equal(get("align-badge").textContent, "LOCKED");
  assert.equal(get("align-badge").dataset.state, "pass");

  // Editing any field resets stage to idle & clears verdict, without duplicating listeners
  get("manifest-label").value = "Edited";
  get("manifest-label").dispatch("input");
  assert.equal(get("align-stage").dataset.state, "idle");
  assert.equal(get("align-badge").textContent, "READY");
  assert.equal(get("align-badge").dataset.state, "idle");
  assert.equal(get("verdict").textContent, "No check run yet.");
  // BLOCK-1: switching to bundle removes SVG hidden attribute; switching to log sets it
  assert.equal(get("align-node-3").hasAttribute("hidden"), false);
  assert.equal(get("align-rail-2").hasAttribute("hidden"), false);
  get("mode-tab-log").dispatch("click");
  assert.equal(get("align-node-3").hasAttribute("hidden"), true);
  assert.equal(get("align-rail-2").hasAttribute("hidden"), true);

  // SHOULD-3: Guided builder preserves extra players (away) when loaded from multi-player manifest & #pilot-load switches back to JSON view
  get("mode-tab-bundle").dispatch("click");
  get("bundle-sample-tampered").dispatch("click");
  get("pilot-load").dispatch("click");
  assert.equal(get("align-badge").dataset.state, "fail");
  get("bundle-sample-pass").dispatch("click");
  get("manifest-mode-simple").dispatch("click");
  assert.equal(get("manifest-json-box").hidden, true);
  get("pilot-load").dispatch("click");
  assert.equal(get("align-badge").dataset.state, "pass");
  assert.equal(get("manifest-json-box").hidden, false);
  assert.equal(get("manifest-simple-box").hidden, true);
  get("manifest-mode-simple").dispatch("click");
  get("manifest-label").value = "Edited Multi-Player Keyring";
  get("manifest-label").dispatch("input");
  const rebuiltMf = JSON.parse(get("manifest-text").value);
  assert.equal(rebuiltMf.players.length, 2);
  assert.deepEqual(rebuiltMf.players.map((p) => p.handle), ["home", "away"]);
});

test("29 T-0043 AG SCOUT regressions: manifest UTF-8/codepoint/role parity, sidecar/bundle seams, and bounded SVG SEAM badge", () => {
  const kRef = receiptKey(2);
  const kRunner = keyFor(71);

  // SHOULD-1: UTF-8 128-byte limit on label & codepoint 64 limit on handle & strict key_id in roles
  const euro43 = "\u20ac".repeat(43); // 43 chars, 129 UTF-8 bytes
  assert.equal(Q.buildKeyManifestJson({ label: euro43, referee: kRef.pubHex }).code, "MANIFEST_SCHEMA_INVALID");
  assert.equal(Q.buildKeyManifestJson({ label: "ok \ud800", referee: kRef.pubHex }).code, "INPUT_LONE_SURROGATE");
  assert.equal(Q.parseKeyManifestJson(JSON.stringify({ schema: "qorhub.keys.v1", label: euro43, referee: kRef.pubHex })).ok, false);
  const emoji64 = "\ud83d\ude80".repeat(64); // 128 UTF-16 code units, 64 Unicode codepoints
  assert.equal(Q.buildKeyManifestJson({ label: "Emoji OK", players: [{ handle: emoji64, pubkey: kRef.pubHex }] }).ok, true);
  assert.equal(Q.buildKeyManifestJson({ label: "Too Long", players: [{ handle: emoji64 + "a", pubkey: kRef.pubHex }] }).code, "MANIFEST_SCHEMA_INVALID");
  assert.equal(Q.parseKeyManifestJson(JSON.stringify({ schema: "qorhub.keys.v1", label: "Bad Role", roles: [{ role: "RUNNER", pubkey: kRef.pubHex }] })).ok, false);
  assert.equal(Q.parseKeyManifestJson(JSON.stringify({ schema: "qorhub.keys.v1", label: "Bare Hex", roles: [{ role: "RUNNER", key_id: kRef.pubHex }] })).ok, false);
  assert.equal(Q.parseKeyManifestJson(JSON.stringify({ schema: "qorhub.keys.v1", label: "Valid Role", roles: [{ role: "RUNNER", key_id: kRunner.keyId }] })).ok, true);

  // SHOULD-2: sidecar PARENT_HASH_MISMATCH vs 6 SIGNALS FAIL, plus bundle sidecar FAIL codes
  const scParentFail = Q.computeAlignmentModel("sidecar", { pass: false, code: "PARENT_HASH_MISMATCH" });
  assert.equal(scParentFail.layers[0].status, "pass");
  assert.equal(scParentFail.layers[1].status, "fail");
  assert.equal(scParentFail.layers[2].status, "inactive");

  const scSigFail = Q.computeAlignmentModel("sidecar", { pass: false, verdict: "FAIL", code: null });
  assert.equal(scSigFail.layers[0].status, "pass");
  assert.equal(scSigFail.layers[1].status, "pass");
  assert.equal(scSigFail.layers[2].status, "fail");

  const scCorrInvalid = Q.computeAlignmentModel("sidecar", { pass: false, code: "CORRELATION_INVALID" });
  assert.equal(scCorrInvalid.layers[2].status, "fail");

  const bSidecarFail = Q.computeAlignmentModel("bundle", { pass: false, code: "CORRELATION_INVALID", kind: "match" });
  assert.equal(bSidecarFail.seam, "seam2");
  assert.equal(bSidecarFail.layers[1].status, "pass");
  assert.equal(bSidecarFail.layers[2].status, "fail");

  // BLOCK-2: adversarial errorCode with long URIs still yields every <text> element <= 92 chars in SVG
  const longXss = '<script>alert(1)</script> onload="x" href="https://evil.example/path" url(http://evil.example/other) &"\'<>';
  const cardSvg = Q.renderScopeCardSvg({
    mode: "bundle",
    verdictLabel: "FAIL CLOSED: " + longXss,
    ok: false,
    errorCode: longXss,
    trustedFingerprints: [{ role: "MANIFEST", fingerprint: kRef.fp }],
    wasmSha256: ctx.QOR_WASM_SHA256
  });
  for (const m of cardSvg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)) {
    const decoded = m[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'").replace(/&#61;/g, "=").replace(/&amp;/g, "&");
    assert.ok(decoded.length <= 92, `Decoded SVG text line exceeds 92 chars (${decoded.length}): ${decoded}`);
  }
});


test("30 blastRadiusCountsVerdict: kernel diff parsing, counts and fail closed", () => {
  const diff = [
    "diff --git a/Cargo.toml b/Cargo.toml",
    "index 1111111..2222222 100644",
    "--- a/Cargo.toml",
    "+++ b/Cargo.toml",
    "@@ -1,2 +1,3 @@",
    " [dependencies]",
    "-serde = \"1.0\"",
    "+serde = \"1.0.200\"",
    "+reqwest = \"0.12\"",
    "diff --git a/contracts/seal.rs b/contracts/seal.rs",
    "new file mode 100644",
    "index 0000000..3333333",
    "--- /dev/null",
    "+++ b/contracts/seal.rs",
    "@@ -0,0 +1,4 @@",
    "+pub struct SealGuard {",
    "+    pub token: u64,",
    "+}",
    "+pub fn verify_seal() {}",
    "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
    "index 4444444..5555555 100644",
    "--- a/.github/workflows/ci.yml",
    "+++ b/.github/workflows/ci.yml",
    "@@ -1,1 +1,2 @@",
    " name: CI",
    "+run: echo \"test\"",
    "diff --git a/tests/test_api.rs b/tests/test_api.rs",
    "index 6666666..7777777 100644",
    "--- a/tests/test_api.rs",
    "+++ b/tests/test_api.rs",
    "@@ -1,3 +1,2 @@",
    " fn test_old() {",
    "-    assert_eq!(1, 1);",
    " }",
    "diff --git a/src/server.rs b/src/server.rs",
    "index 8888888..9999999 100644",
    "--- a/src/server.rs",
    "+++ b/src/server.rs",
    "@@ -1,2 +1,4 @@",
    " fn init() {",
    "+    app.get(\"/status\", status_handler);",
    "+    std::process::Command::new(\"whoami\");",
    " }",
    "diff --git a/old_script.py b/old_script.py",
    "deleted file mode 100644",
    "index aaaaaaa..0000000",
    "--- a/old_script.py",
    "+++ /dev/null",
    "@@ -1,2 +0,0 @@",
    "-def unused():",
    "-    pass",
    "diff --git a/docs/old_name.md b/docs/new_name.md",
    "similarity index 100%",
    "rename from docs/old_name.md",
    "rename to docs/new_name.md",
    "diff --git a/assets/logo.png b/assets/logo.png",
    "new file mode 100644",
    "index 0000000..bbbbbbb",
    "Binary files /dev/null and b/assets/logo.png differ"
  ].join("\n");

  const v = Q.blastRadiusCountsVerdict(V, diff);
  assert.equal(v.ok, true);
  assert.equal(v.scope, "structural-diff-counts-only");
  assert.equal(v.scanner_version, "blast-scan.v0.1");
  assert.equal(v.counts.files_touched, 8);
  assert.equal(v.counts.files_added, 2);
  assert.equal(v.counts.files_deleted, 1);
  assert.equal(v.counts.files_renamed, 1);
  assert.equal(v.counts.files_unparsed, 1);
  assert.equal(v.counts.lines_added, 9);
  assert.equal(v.counts.lines_removed, 4);
  assert.equal(v.counts.frozen_surface_hit, 1);
  assert.equal(v.counts.ci_config_touched, 1);
  assert.equal(v.counts.protected_paths_hit, 2);
  assert.equal(v.counts.deps_added, 2);
  assert.equal(v.counts.deps_removed, 1);
  assert.equal(v.counts.network_sinks_added, 1);
  assert.equal(v.counts.exec_sinks_added, 1);
  assert.equal(v.counts.routes_added, 1);
  assert.equal(v.counts.test_assertions_removed, 1);
  assert.equal(v.counts.test_files_touched, 1);
  assert.equal(v.counts.prod_files_touched, 7);
  assert.equal(v.counts.types_added, 1);
  assert.equal(v.counts.functions_added, 1);
  assert.equal(v.counts.functions_removed, 1);
  assert.equal(v.files.length, 8);

  // Second fixture
  const diff2 = [
    "diff --git a/Cargo.toml b/Cargo.toml",
    "--- a/Cargo.toml",
    "+++ b/Cargo.toml",
    "@@ -1,2 +1,3 @@",
    " [dependencies]",
    "-serde = \"1.0\"",
    "+serde = \"1.0.200\"",
    "+reqwest = \"0.12\"",
    "diff --git a/src/lib.rs b/src/lib.rs",
    "--- a/src/lib.rs",
    "+++ b/src/lib.rs",
    "@@ -1,1 +1,2 @@",
    " pub fn a() {}",
    "+pub fn b() {}"
  ].join("\n");
  const v2 = Q.blastRadiusCountsVerdict(V, diff2);
  assert.equal(v2.ok, true);
  assert.equal(v2.counts.files_touched, 2);
  assert.equal(v2.counts.lines_added, 3);
  assert.equal(v2.counts.lines_removed, 1);

  // Fail-closed checks
  assert.equal(Q.blastRadiusCountsVerdict(V, "").code, "EMPTY_DIFF");
  assert.equal(Q.blastRadiusCountsVerdict(V, "   \n\t  ").code, "EMPTY_DIFF");
  assert.equal(Q.blastRadiusCountsVerdict(V, "hello world").code, "NOT_A_DIFF");
  const malformed = "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1,1 +1,3 @@\n-x\n+y\n";
  assert.equal(Q.blastRadiusCountsVerdict(V, malformed).code, "MALFORMED_HUNK");
  assert.equal(Q.blastRadiusCountsVerdict({}, diff).code, "LOADER_ABI_MISMATCH");
});

test("31 change counts DOM flow: sample load, run, clear, and textContent rendering", () => {
  const h = pageHarness();
  const get = h.get;
  get("blast-counts-body").appendChild = function (c) { (this.children ||= []).push(c); };
  get("blast-files-body").appendChild = function (c) { (this.children ||= []).push(c); };
  assert.equal(get("blast-run").disabled, false);
  get("blast-sample").listeners.click();
  assert.equal(get("blast-text").value, fs.readFileSync(path.join(CHECK, "samples/changes.diff"), "utf8"));
  assert.equal(get("blast-results").hidden, false);
  assert.ok(get("blast-counts-body").children.length > 0);
  assert.equal(get("blast-files-body").children.length, 2);
  const row0 = get("blast-files-body").children[0];
  assert.equal(row0.children[0].textContent, "Cargo.toml");
  assert.equal(row0.children[1].textContent, "modified");

  get("blast-clear").listeners.click();
  assert.equal(get("blast-text").value, "");
  assert.equal(get("blast-results").hidden, true);
});

test("32 change counts fail closed on bad input in DOM", () => {
  const h = pageHarness();
  const get = h.get;
  get("blast-text").value = "not a valid diff";
  get("blast-run").listeners.click();
  assert.match(get("blast-status").textContent, /NOT_A_DIFF/);
  assert.equal(get("blast-results").hidden, true);
});


test("33 canonical diff outputs match both native fixtures byte for byte", () => {
  for (const name of ["multi", "rename"]) {
    const prefix = path.join(ROOT, "crates/qor-verify-wasm/tests/diffs", name);
    const input = fs.readFileSync(prefix + ".diff", "utf8");
    const expected = fs.readFileSync(prefix + ".json", "utf8").trimEnd();
    for (const d of [input, input.trimEnd(), input.replaceAll("\n", "\r\n")]) {
      assert.equal(V.blastRadiusCounts(d), expected);
      assert.equal(Q.blastRadiusCountsVerdict(V, d).ok, true);
    }
  }
});

test("34 reject incomplete and inconsistent scanner results", () => {
  const input = "--- a/x.rs\n+++ b/x.rs\n@@ -1 +1 @@\n-old\n+new\n";
  const valid = JSON.parse(V.blastRadiusCounts(input));
  for (const edit of [
    r => { r.scope = "other"; },
    r => { r.scanner_version = "future"; },
    r => { r.files = [null]; },
    r => { r.files[0].status = "other"; },
    r => { r.counts.lines_added = -1; },
    r => { r.counts.files_added = 0.5; },
    r => { r.files[0].lines_removed++; },
    r => { delete r.counts.files_unparsed; },
  ]) {
    const faulty = structuredClone(valid);
    edit(faulty);
    const stub = { blastRadiusCounts: () => JSON.stringify(faulty) };
    assert.equal(Q.blastRadiusCountsVerdict(stub, input).code, "RESULT_SHAPE_INVALID");
  }
  const oversized = "é".repeat(Q.DIFF_LIMIT / 2 + 1);
  assert.equal(Q.blastRadiusCountsVerdict({}, oversized).code, "INPUT_TOO_LARGE");
});

test("35 diff reads clear old rows and ignore superseded or failed reads", () => {
  const pending = [];
  const { get } = pageHarness({ mutate(p) {
    p.FileReader = function () { this.readAsArrayBuffer = () => pending.push(this); };
  } });
  function choose(size) { get("blast-file").listeners.change({ target: { files: [{ size }] } }); }
  get("blast-sample").listeners.click();
  choose(Q.DIFF_LIMIT + 1);
  assert.equal(pending.length, 0);
  assert.equal(get("blast-results").hidden, true);
  assert.match(get("blast-status").textContent, /4 MiB/);
  choose(3);
  get("blast-clear").listeners.click();
  pending[0].result = new ArrayBuffer(3);
  pending[0].onload();
  assert.equal(get("blast-text").value, "");
  assert.equal(get("blast-status").textContent, "");
  for (const event of ["onerror", "onabort"]) {
    get("blast-sample").listeners.click();
    get("blast-drop").listeners.drop({ preventDefault() {}, dataTransfer: { files: [{ size: 1 }] } });
    pending.at(-1)[event]();
    assert.equal(get("blast-results").hidden, true);
    assert.match(get("blast-status").textContent, /Could not read/);
  }
  choose(1);
  pending.at(-1).result = new Uint8Array([255]).buffer;
  pending.at(-1).onload();
  assert.equal(get("blast-results").hidden, true);
  assert.match(get("blast-status").textContent, /UTF-8/);
});


test("36 T-0238 evidence card: successful, failed, partial and absent evidence stay separate", () => {
  const wasmDigest = ctx.QOR_WASM_SHA256;
  const fp = "1".repeat(64);
  const sha = (ch) => ch.repeat(64);
  const logPass = { mode: "log", verdictLabel: Q.PINNED_PASS_LABEL, ok: true, errorCode: null,
    trustedFingerprints: [{ role: "RUNNER", fingerprint: fp }], entries: 3, wasmSha256: wasmDigest };
  const bundlePass = { mode: "bundle", verdictLabel: "QorBundle v1 (match): PASS", ok: true, verdict: "PASS",
    kind: "match", scope: "bundle-match-coupled-full", trustedFingerprints: [], entries: 5,
    bundleSha256: sha("2"), manifestSha256: sha("3"), receiptSha256: sha("4"),
    commitSha: sha("5"), bundleId: "bundle-1", matchId: "match-1", wasmSha256: wasmDigest };

  const absent = Q.formatEvidenceCardMarkdown(Q.buildEvidenceCard({ wasmSha256: wasmDigest, checks: {} }));
  assert.ok(absent.includes("Log chain check:** `NOT RUN`"));
  assert.ok(absent.includes("Reviewed commit (from bundle evidence):** `NOT RECORDED IN EVIDENCE`"));
  assert.ok(absent.includes("Evidence IDs:** `NONE RECORDED YET`"));
  assert.ok(absent.includes("Incomplete or not run:"));
  assert.ok(absent.includes("do not combine into an approval"));

  const card = Q.buildEvidenceCard({ wasmSha256: wasmDigest, checks: { log: logPass, bundle: bundlePass },
    diffCounts: { files_touched: 2, lines_added: 3 }, reviewedSha: sha("9"), commitSha: sha("9") });
  assert.equal(card.reviewedSha, sha("5"), "reviewed SHA comes from bundle evidence only, never from caller fields");
  assert.equal(Q.buildEvidenceCard({ wasmSha256: wasmDigest, checks: { log: logPass }, reviewedSha: sha("9") }).reviewedSha, null,
    "caller-supplied SHA with no bundle evidence stays unrecorded");
  const md = Q.formatEvidenceCardMarkdown(card);
  assert.ok(md.includes("Log chain check:** `PASS`"));
  assert.ok(md.includes("Bundle check:** `PASS`"));
  assert.ok(md.includes("Sidecar check:** `NOT RUN`"));
  assert.ok(md.includes("Reviewed commit (from bundle evidence):** `" + sha("5") + "`"));
  assert.ok(md.includes("Bundle JCS SHA-256:** `" + sha("2") + "`"));
  assert.ok(md.includes("Change count files_touched:** `2`"));
  assert.ok(md.includes("Structural change counts:** `COUNTS ONLY`"));
  assert.ok(!md.includes(sha("9")));

  const bundleFail = { mode: "bundle", verdictLabel: "FAIL CLOSED: BAD_SIGNATURE", ok: false, verdict: "FAIL",
    errorCode: "BAD_SIGNATURE", kind: "match", trustedFingerprints: [], wasmSha256: wasmDigest };
  const failMd = Q.formatEvidenceCardMarkdown(Q.buildEvidenceCard({ wasmSha256: wasmDigest, checks: { bundle: bundleFail } }));
  assert.ok(failMd.includes("Bundle check:** `FAIL`"));
  assert.ok(failMd.includes("BAD_SIGNATURE"));
  assert.ok(failMd.includes("Bundle check (FAIL: BAD_SIGNATURE)"));

  const bundlePartial = { mode: "bundle", verdictLabel: "QorBundle v1 (match): PARTIAL", ok: false, verdict: "PARTIAL",
    kind: "match", trustedFingerprints: [], wasmSha256: wasmDigest };
  const partialMd = Q.formatEvidenceCardMarkdown(Q.buildEvidenceCard({ wasmSha256: wasmDigest, checks: { bundle: bundlePartial } }));
  assert.ok(partialMd.includes("Bundle check:** `PARTIAL`"));
  assert.ok(partialMd.includes("Bundle check (PARTIAL)"));

  const diffMd = Q.formatEvidenceCardMarkdown(Q.buildEvidenceCard({ wasmSha256: wasmDigest, checks: {}, diffError: "NOT_A_DIFF" }));
  assert.ok(diffMd.includes("Structural change counts:** `FAIL`"));
  assert.ok(diffMd.includes("NOT_A_DIFF"));

  assert.throws(() => Q.buildEvidenceCard({ wasmSha256: "zz", checks: {} }), /REPORT_SHAPE_INVALID/);
  assert.throws(() => Q.buildEvidenceCard({ wasmSha256: wasmDigest, checks: {}, diffCounts: { files_touched: -1 } }), /REPORT_SHAPE_INVALID/);
});

test("37 T-0238 evidence card: untrusted fields escaped, local paths and raw inputs excluded", () => {
  const wasmDigest = ctx.QOR_WASM_SHA256;
  const evil = { mode: "bundle", verdictLabel: "x `<script>alert(1)</script>`", ok: false, verdict: "FAIL",
    errorCode: "BAD_SIGNATURE", kind: "match", trustedFingerprints: [], wasmSha256: wasmDigest,
    manifestLabel: "C:\\work\\secret\\receipt.json", matchId: "m`<img src=x onerror=alert(1)>",
    commitSha: "not-a-sha`; DROP" };
  const md = Q.formatEvidenceCardMarkdown(Q.buildEvidenceCard({ wasmSha256: wasmDigest, checks: { bundle: evil } }));
  assert.ok(!md.includes("<script>"), "raw script tag must not survive");
  assert.ok(!md.includes("C:\\"), "local path must not appear");
  assert.ok(!md.includes("secret"), "local path text must not appear");
  assert.ok(md.includes("&#96;"), "backticks escaped");
  assert.ok(md.includes("NOT RECORDED IN EVIDENCE"), "non-hex commit text never becomes the reviewed SHA");
});

test("38 T-0238 evidence card DOM: check records, stale input clears, fallback text present", () => {
  const h = pageHarness();
  const get = h.get;
  get("log-text").value = happy;
  get("pin-text").value = pins;
  get("run").listeners.click();
  assert.equal(get("verdict").textContent, Q.PINNED_PASS_LABEL);
  assert.ok(get("evidence-lines").textContent.includes("Log chain check"));
  assert.ok(get("evidence-lines").textContent.includes("PASS"));
  assert.ok(get("evidence-md").value.includes("PR Evidence Card"));
  assert.equal(get("copy-evidence").disabled, false);
  get("log-text").listeners.input();
  assert.ok(get("evidence-lines").textContent.includes("Log chain check:** `NOT RUN`"), "editing input marks the check stale");
  assert.ok(get("evidence-lines").textContent.includes("NONE RECORDED YET"));
});

test("39 T-0238 evidence card copy: unavailable clipboard falls back to selectable card text", () => {
  const h = pageHarness();
  const get = h.get;
  get("log-text").value = happy;
  get("pin-text").value = pins;
  get("run").listeners.click();
  get("copy-evidence").listeners.click();
  assert.ok(get("evidence-copy-status").textContent.includes("Clipboard unavailable"));
  assert.ok(get("evidence-md").value.includes("PR Evidence Card"));
  assert.ok(get("evidence-md").value.length > 100);
});

test("40 T-0238 evidence card layout hooks: panel, live region, narrow styles present offline", () => {
  const html = fs.readFileSync(path.join(CHECK, "index.html"), "utf8");
  assert.ok(html.includes('id="evidence-panel"'));
  assert.ok(html.includes('id="evidence-lines"'));
  assert.ok(html.includes('id="copy-evidence"'));
  assert.ok(html.includes('id="evidence-md"'));
  assert.ok(html.includes("aria-live="));
  const css = fs.readFileSync(path.join(CHECK, "styles.css"), "utf8");
  assert.ok(css.includes(".evidence-lines"));
  assert.ok(css.includes("@media (max-width: 640px)"));
});


// ---- T-0260: streaming qor.session.v2 + graded verdict + pin-transport surfaces ----
const session128 = fs.readFileSync(path.join(CHECK, "samples/v2/session-128.json"), "utf8");
const session128Doc = JSON.parse(session128);
const verdictUnanchored = fs.readFileSync(path.join(CHECK, "samples/v2/verdict-unanchored.json"), "utf8");
const verdictInflated = fs.readFileSync(path.join(CHECK, "samples/v2/verdict-inflated.json"), "utf8");
const samplesV2Js = fs.readFileSync(path.join(CHECK, "samples/v2/samples.js"), "utf8");

test("41 T-0260 SRI: every static asset carries a correct sha384 integrity pin, listed verbatim", () => {
  const html = fs.readFileSync(path.join(CHECK, "index.html"), "utf8");
  const want = new Map([
    ["styles.css", false],
    ["check-core.js", false],
    ["samples/stage01/samples.js", false],
    ["samples/v2/samples.js", false],
    ["samples/v2/bundle-v2.js", false],
    ["app.js", false],
  ]);
  for (const m of html.matchAll(/(?:src|href)="([^"]+)" integrity="(sha384-[^"]+)"/g)) {
    const [, asset, integ] = m;
    assert.ok(want.has(asset), "unexpected integrity pin on " + asset);
    const digest = "sha384-" + crypto.createHash("sha384").update(fs.readFileSync(path.join(CHECK, asset))).digest("base64");
    assert.equal(integ, digest, "SRI digest mismatch on " + asset);
    assert.ok(html.includes(asset + " SHA-384: " + digest), "visible pin list missing " + asset);
    want.set(asset, true);
  }
  const missing = [...want.entries()].filter(([, seen]) => !seen).map(([a]) => a);
  assert.deepEqual(missing, [], "missing integrity attrs on " + missing);
  // The runtime-checked Wasm pin is shown in markup alongside the SRI list.
  assert.ok(html.includes("Wasm SHA-256"), "integrity section missing Wasm SHA-256");
});

test("42 T-0260 key-pin transport: query-key refused, malformed #k= refused, valid #k= honored, mismatch refused", () => {
  const qk = "?" + "k="; // query-string key-pin literal (banned verbatim in web/)
  const policy = (s, f) => {
    const p = Q.checkKeyPinPolicy(s, f);
    return { ok: p.ok, code: p.code, keyid: p.keyid };
  };
  assert.deepEqual(policy(qk + "abc", ""), { ok: false, code: "KEY_PIN_QUERY_REFUSED", keyid: null });
  assert.deepEqual(policy("?x=1&k=" + session128Doc.keyid, ""), { ok: false, code: "KEY_PIN_QUERY_REFUSED", keyid: null });
  assert.deepEqual(policy("", "#k=xyz"), { ok: false, code: "KEY_PIN_MALFORMED", keyid: null });
  assert.deepEqual(policy("", "#k=" + session128Doc.keyid.toUpperCase()), { ok: false, code: "KEY_PIN_MALFORMED", keyid: null });
  assert.deepEqual(policy("", "#k=" + session128Doc.keyid), { ok: true, code: null, keyid: session128Doc.keyid });
  assert.deepEqual(policy("", "#other=1"), { ok: true, code: null, keyid: null });
  assert.deepEqual(policy("", ""), { ok: true, code: null, keyid: null });
  assert.equal(Q.sessionV2Verdict(V, session128, session128Doc.keyid).pass, true);
  const badPin = Q.sessionV2Verdict(V, session128, "qorkey:sha256:" + "f".repeat(64));
  assert.equal(badPin.pass, false);
  assert.equal(badPin.code, "KEY_PIN_MISMATCH");
});

test("43 T-0260 session-128 streams to CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED with adjacent honest limits", () => {
  const r = Q.sessionV2Verdict(V, session128, null);
  assert.equal(r.pass, true);
  assert.equal(r.verdict, "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED");
  assert.equal(r.hops, 128);
  assert.equal(r.seals, 2);
  assert.equal(r.pinState, "unpinned");
  assert.equal(typeof r.finalRoot, "string");
  assert.equal(r.finalRoot.length, 64);
  assert.equal(typeof r.honestLimits, "string");
  assert.ok(r.honestLimits.length > 0);
  assert.ok(/unanchored|not establish/i.test(r.honestLimits), "honest limits must bound the claim");
  const pinned = Q.sessionV2Verdict(V, session128, session128Doc.keyid);
  assert.equal(pinned.pass, true);
  assert.equal(pinned.pinState, "fragment-pinned");
});

test("44 T-0260 seal tampering fails closed: signature, roots, hop numbering, canonicality, unclosed tail", () => {
  // Flipped sig byte -> BAD_SIGNATURE
  const tSig = JSON.parse(session128);
  tSig.seals[0].sig = tSig.seals[0].sig.replace(/^../, tSig.seals[0].sig.startsWith("00") ? "01" : "00");
  assert.equal(Q.sessionV2Verdict(V, JSON.stringify(tSig), null).code, "BAD_SIGNATURE");
  // Wrong seal_root claim -> PREV_HASH_MISMATCH
  const tRoot = JSON.parse(session128);
  const flip = tRoot.seals[0].seal_root.startsWith("0") ? "1" : "0";
  tRoot.seals[0].seal_root = flip + tRoot.seals[0].seal_root.slice(1);
  const tRootSig = JSON.parse(tRoot.seals[0].payload);
  tRootSig.seal_root = tRoot.seals[0].seal_root;
  tRoot.seals[0].payload = JSON.stringify(tRootSig);
  assert.equal(Q.sessionV2Verdict(V, JSON.stringify(tRoot), null).code, "PREV_HASH_MISMATCH");
  // Wrong prev_seal_root claim -> PREV_HASH_MISMATCH
  const tPrev = JSON.parse(session128);
  const prevFlip = tPrev.seals[1].prev_seal_root.endsWith("0") ? "1" : "0";
  tPrev.seals[1].prev_seal_root = tPrev.seals[1].prev_seal_root.slice(0, -1) + prevFlip;
  const tPrevSig = JSON.parse(tPrev.seals[1].payload);
  tPrevSig.prev_seal_root = tPrev.seals[1].prev_seal_root;
  tPrev.seals[1].payload = JSON.stringify(tPrevSig);
  assert.equal(Q.sessionV2Verdict(V, JSON.stringify(tPrev), null).code, "PREV_HASH_MISMATCH");
  // Reordered seals (seal.hop regresses) -> SCHEMA_ERROR
  const tOrder = JSON.parse(session128);
  tOrder.seals.reverse();
  assert.equal(Q.sessionV2Verdict(V, JSON.stringify(tOrder), null).code, "SCHEMA_ERROR");
  // Non-canonical payload bytes -> NON_CANONICAL_BYTES
  const tCanon = JSON.parse(session128);
  tCanon.seals[0].payload = tCanon.seals[0].payload.replace('"closed"', ' "closed" ');
  assert.equal(Q.sessionV2Verdict(V, JSON.stringify(tCanon), null).code, "NON_CANONICAL_BYTES");
  // Unsealed tail (drop closing seal) -> SESSION_INCOMPLETE
  const tTail = JSON.parse(session128);
  tTail.seals.pop();
  assert.equal(Q.sessionV2Verdict(V, JSON.stringify(tTail), null).code, "SESSION_INCOMPLETE");
  // Seal hop mismatch inside payload -> SCHEMA_ERROR
  const tHop = JSON.parse(session128);
  const hopPayload = JSON.parse(tHop.seals[1].payload);
  hopPayload.hop = 64;
  tHop.seals[1].payload = JSON.stringify(hopPayload);
  assert.equal(Q.sessionV2Verdict(V, JSON.stringify(tHop), null).code, "SCHEMA_ERROR");
  // Wrong keyid -> BAD_KEY_ID; malformed shape -> SESSION_FORMAT_INVALID
  const tKey = JSON.parse(session128);
  tKey.keyid = "qorkey:sha256:" + "0".repeat(64);
  assert.equal(Q.sessionV2Verdict(V, JSON.stringify(tKey), null).code, "BAD_KEY_ID");
  assert.equal(Q.sessionV2Verdict(V, '{"schema":"qor.dsse.v2"}', null).code, "SESSION_FORMAT_INVALID");
  assert.equal(Q.sessionV2Verdict(V, "not json", null).code, "JSON_PARSE_ERROR");
});

test("45 T-0260 graded verdict: non-inflation on unverified evidence; honest limits per family", () => {
  const unanchored = Q.verdictV2Verdict(V, verdictUnanchored);
  assert.equal(unanchored.pass, true);
  assert.equal(unanchored.verdict, "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED");
  assert.equal(unanchored.claimed, "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED");
  assert.equal(unanchored.inflationSuppressed, false);
  assert.ok(unanchored.honestLimits.length > 0);
  const inflated = Q.verdictV2Verdict(V, verdictInflated);
  assert.equal(inflated.pass, true);
  assert.equal(inflated.verdict, "ABSTAIN_UNCERTAIN");
  assert.equal(inflated.claimed, "VERIFIED_ANCHORED_PQ");
  assert.equal(inflated.inflationSuppressed, true);
  assert.ok(inflated.honestLimits.length > 0);
  const garbage = Q.verdictV2Verdict(V, '{"schema":"qor.verdict.v2","verdict":"NOPE"}');
  assert.equal(garbage.verdict, "FAIL_NON_CANONICAL_JCS");
});

test("46 T-0260 no legacy caps: sessions far beyond 16 entries / 64 KiB verify; 10k-hop run", () => {
  const big = JSON.parse(fs.readFileSync(path.join(CHECK, "samples/v2/session-10k.json"), "utf8"));
  assert.ok(big.hop_count === 10000 && big.seals.length === 157, "fixture shape");
  const r = Q.sessionV2Verdict(V, fs.readFileSync(path.join(CHECK, "samples/v2/session-10k.json"), "utf8"), null);
  assert.equal(r.pass, true);
  assert.equal(r.seals, 157);
  assert.equal(r.hops, 10000);
  assert.equal(r.verdict, "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED");
});

test("47 T-0260 MerkleStack frontier equals kernel merkle_root_v2 at every hop boundary", () => {
  const digs = session128Doc.hop_digests;
  // Sequential-ish: push each leaf as a size-1 subtree then compare roots.
  const st2 = new Q.MerkleStackV2();
  for (let i = 0; i < 128; i++) {
    const leaf = JSON.parse(V.merkleRootV2(JSON.stringify([digs.slice(i * 64, i * 64 + 64)]))).root;
    st2.pushSubtree(leaf, 1);
  }
  const kernel = JSON.parse(V.merkleRootV2(JSON.stringify(
    Array.from({ length: 128 }, (_, i) => digs.slice(i * 64, i * 64 + 64))))).root;
  assert.equal(st2.rootHex(), kernel);
  // Aligned batch appends must equal sequential appends.
  const st3 = new Q.MerkleStackV2();
  st3.pushSubtree(JSON.parse(V.merkleRootV2(JSON.stringify(Array.from({ length: 64 }, (_, i) => digs.slice(i * 64, i * 64 + 64))))).root, 64);
  st3.pushSubtree(JSON.parse(V.merkleRootV2(JSON.stringify(Array.from({ length: 64 }, (_, i) => digs.slice((64 + i) * 64, (64 + i) * 64 + 64))))).root, 64);
  assert.equal(st3.rootHex(), kernel);
  assert.equal(st3.rootHex(), session128Doc.seals[1].seal_root);
  const st4 = new Q.MerkleStackV2();
  st4.pushSubtree(JSON.parse(V.merkleRootV2(JSON.stringify(Array.from({ length: 64 }, (_, i) => digs.slice(i * 64, i * 64 + 64))))).root, 64);
  assert.equal(st4.rootHex(), session128Doc.seals[0].seal_root);
});

test("48 T-0260 page wiring: session mode enables its panels; query-key boot refusal renders", () => {
  // session mode select + run through the DOM path
  const h = pageHarness({ mutate: (p) => {
    p.QOR_SAMPLES_V2 = { session128, session128Sha256: "x", verdictUnanchored, verdictInflated };
    p.location = { search: "", hash: "" };
  } });
  const get = h.get;
  get("mode").value = "session";
  assert.equal(get("session-run").disabled, false);
  get("session-text").value = session128;
  get("session-run").listeners.click();
  assert.equal(get("verdict").textContent, "qor.session.v2: CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED");
  assert.equal(get("verdict").className, "verdict pass");
  assert.match(get("honest-limits").textContent, /Honest limits:/);
  get("verdict-sample-inflated").listeners.click();
  assert.equal(get("verdict").textContent, "qor.verdict.v2: ABSTAIN_UNCERTAIN");
  // Query-string key pin at boot hides the workbench and shows the refusal verdict.
  const refused = pageHarness({ mutate: (p) => { p.location = { search: "?" + "k=abc", hash: "" }; } });
  assert.equal(refused.els["pin-refusal"].hidden, false);
  assert.equal(refused.els["pin-refusal-verdict"].textContent, "FAIL CLOSED: KEY_PIN_QUERY_REFUSED");
  // #k= pin propagates into the session check.
  const pinnedPage = pageHarness({ mutate: (p) => { p.location = { search: "", hash: "#k=" + session128Doc.keyid }; } });
  pinnedPage.els["session-text"].value = session128;
  pinnedPage.els["session-run"].listeners.click();
  assert.equal(pinnedPage.els.verdict.textContent, "qor.session.v2: CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED");
  assert.match(pinnedPage.els["session-pin"].textContent, /#k= key pin active/);
});

test("49 T-0260 embedded v2 samples match their on-disk bytes and digests", () => {
  const ctx2 = sandbox({});
  vm.runInContext(samplesV2Js, ctx2, { filename: "samples/v2/samples.js" });
  assert.equal(ctx2.QOR_SAMPLES_V2.session128, session128);
  assert.equal(ctx2.QOR_SAMPLES_V2.verdictUnanchored, verdictUnanchored);
  assert.equal(ctx2.QOR_SAMPLES_V2.verdictInflated, verdictInflated);
  assert.equal(ctx2.QOR_SAMPLES_V2.session128Sha256, crypto.createHash("sha256").update(session128, "utf8").digest("hex"));
});


console.log(results.join("\n"));
console.log(`check-page tests: ${passed}/${results.length} passed`);
