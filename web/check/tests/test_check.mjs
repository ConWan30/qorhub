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
  const banned = /\b(proven|proves|anti-cheat|verified skill|attested|attestation|who-held|proof-of-human|provenance|novel|first|sony|ea|activision|gold)\b|is Con\b/i;
  const files = ["index.html", "app.js", "check-core.js", "styles.css", "samples/stage01/samples.js"];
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
  assert.deepEqual(srcs, ["styles.css", "qorhub-logo.svg#svgView(viewBox(0,0,88,88))", "generated/qor-verify-wasm.js", "generated/conformance-vectors.js", "check-core.js", "samples/stage01/samples.js", "app.js"]);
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

test("7 SHOULD-1 CRLF in a loaded file is verified as raw text (CR_IN_LOG), edits drop the raw state", () => {
  const h = pageHarness();
  const crlf = happy.replace(/\n/g, "\r\n");
  h.load("log-file", crlf);
  h.load("pin-file", pins);
  assert.equal(h.els["log-text"].value.includes("\r"), false, "fake textarea normalizes .value");
  h.els.run.listeners.click();
  assert.equal(h.els.verdict.textContent, "FAIL CLOSED: CR_IN_LOG");
  assert.equal(h.els.verdict.className, "verdict fail");
  // Manual edit: the box content is what gets verified, not the stale file text.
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
    ["check/styles.css", "check/qorhub-logo.svg#svgView(viewBox(0,0,88,88))", "https://github.com/ConWan30/qorhub", "https://qortime.com", "check/"]);
  const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/pages.yml"), "utf8");
  assert.ok(workflow.includes("cp web/index.html _site/index.html"));
  assert.ok(workflow.includes("qorhub-logo.svg"));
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

test("pilot transitions highlight exactly one selection and reset motion on manual edit", () => {
  const { get } = pageHarness();
  for (const [id, tone, pulse] of [["pr-valid", "pass", "a"], ["match-valid", "idle", "b"],
    ["match-tampered", "fail", "a"], ["pr-tampered", "fail", "b"]]) {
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
  const get = (id) => (els[id] ||= mkNode("div", id));
  get("simple-role-0").value = "RUNNER";
  get("simple-key-0").value = "";
  get("copy-report").hidden = true;
  get("copy-report").disabled = true;
  const nav = opts.navigator !== undefined
    ? opts.navigator
    : { clipboard: { writeText(txt) { copied.push(txt); return Promise.resolve(); } } };
  const page = sandbox({
    document: { getElementById: get, createElement: (tag) => mkNode(tag) },
    navigator: nav,
    crypto: opts.crypto,
    FileReader: function () {},
  });
  vm.runInContext(fs.readFileSync(path.join(CHECK, "samples/stage01/samples.js"), "utf8"), page);
  vm.runInContext(fs.readFileSync(path.join(CHECK, "app.js"), "utf8"), page, { filename: "app.js" });
  return { els, get, page, copied };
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
  const banned = /\b(proven|proves|anti-cheat|verified skill|attested|attestation|who-held|proof-of-human|provenance|novel|first|sony|ea|activision|gold|LIVE)\b/i;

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

console.log(results.join("\n"));
console.log(`check-page tests: ${passed}/${results.length} passed`);
