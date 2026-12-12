import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CONSOLE_DIR = path.resolve(__dirname, "..");
const UI_DIR = path.resolve(CONSOLE_DIR, "..", "agent-hub-ui");

function loadScriptIntoSandbox(sandbox, filePath) {
  const code = fs.readFileSync(filePath, "utf8");
  vm.runInContext(code, sandbox, { filename: filePath });
}

function createFakeDom(indexHtmlPath) {
  const idMap = new Map();

  function syncClassList(node) {
    return {
      add(cls) {
        const set = new Set(String(node._className || "").split(/\s+/).filter(Boolean));
        for (const c of String(cls || "").split(/\s+/).filter(Boolean)) set.add(c);
        node._className = Array.from(set).join(" ");
      },
      remove(cls) {
        const set = new Set(String(node._className || "").split(/\s+/).filter(Boolean));
        set.delete(cls);
        node._className = Array.from(set).join(" ");
      },
      contains(cls) {
        return String(node._className || "").split(/\s+/).includes(cls);
      }
    };
  }

  class FakeElement {
    constructor(tagName) {
      this.tagName = String(tagName || "div").toUpperCase();
      this._id = "";
      this._className = "";
      this._textContent = "";
      this.children = [];
      this.parentNode = null;
      this.style = {};
      this.dataset = {};
      this.attributes = {};
      this.classList = syncClassList(this);
    }

    get id() {
      return this._id;
    }

    set id(val) {
      const next = String(val || "");
      if (this._id && idMap.get(this._id) === this) {
        idMap.delete(this._id);
      }
      this._id = next;
      if (next) {
        this.attributes.id = next;
        idMap.set(next, this);
      }
    }

    get className() {
      return this._className;
    }

    set className(val) {
      this._className = val == null ? "" : String(val);
    }

    get firstChild() {
      return this.children.length > 0 ? this.children[0] : null;
    }

    get textContent() {
      if (this.children.length === 0) return this._textContent;
      let out = this._textContent || "";
      for (const ch of this.children) {
        out += ch.textContent;
      }
      return out;
    }

    set textContent(val) {
      this.children = [];
      this._textContent = val == null ? "" : String(val);
    }

    setAttribute(k, v) {
      const key = String(k);
      const val = String(v);
      this.attributes[key] = val;
      if (key === "id") this.id = val;
      if (key === "class") this.className = val;
    }

    getAttribute(k) {
      return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null;
    }

    appendChild(child) {
      if (!child) return child;
      if (child.parentNode && Array.isArray(child.parentNode.children)) {
        const idx = child.parentNode.children.indexOf(child);
        if (idx !== -1) child.parentNode.children.splice(idx, 1);
      }
      child.parentNode = this;
      this.children.push(child);
      return child;
    }

    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx !== -1) {
        this.children.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    }

    addEventListener() {}
  }

  const body = new FakeElement("body");
  const html = fs.readFileSync(indexHtmlPath, "utf8");
  const idMatches = html.matchAll(/\bid="([^"]+)"/g);
  for (const m of idMatches) {
    const stub = new FakeElement("div");
    stub.id = m[1];
    body.appendChild(stub);
  }

  const doc = {
    body,
    documentElement: new FakeElement("html"),
    readyState: "complete",
    createElement(tag) {
      return new FakeElement(tag);
    },
    createElementNS(_ns, tag) {
      return new FakeElement(tag);
    },
    getElementById(id) {
      return idMap.get(String(id)) || null;
    },
    addEventListener() {}
  };
  return doc;
}

function collectElements(root) {
  const out = [];
  if (!root) return out;
  const stack = [root];
  while (stack.length > 0) {
    const cur = stack.pop();
    out.push(cur);
    if (Array.isArray(cur.children)) {
      for (let i = cur.children.length - 1; i >= 0; i -= 1) {
        stack.push(cur.children[i]);
      }
    }
  }
  return out;
}

function hasClass(node, cls) {
  return Boolean(node && String(node.className || "").split(/\s+/).includes(cls));
}

function findElementsByClass(root, cls) {
  return collectElements(root).filter((n) => hasClass(n, cls));
}

function createBrowserSandbox(options = {}) {
  const doc = createFakeDom(path.join(CONSOLE_DIR, "index.html"));
  const sandbox = {
    console,
    document: doc,
    Uint8Array,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Date,
    Math,
    JSON,
    RegExp,
    Error,
    TypeError,
    DataView,
    Uint32Array,
    BigInt,
    TextEncoder,
    TextDecoder,
    atob: globalThis.atob,
    btoa: globalThis.btoa
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);

  loadScriptIntoSandbox(sandbox, path.join(UI_DIR, "schema_v04.js"));
  loadScriptIntoSandbox(sandbox, path.join(UI_DIR, "verifier.js"));
  loadScriptIntoSandbox(sandbox, path.join(CONSOLE_DIR, "data", "contract.js"));

  const statusJsPath = path.join(CONSOLE_DIR, "data", "status.js");
  if (fs.existsSync(statusJsPath)) {
    loadScriptIntoSandbox(sandbox, statusJsPath);
  }

  loadScriptIntoSandbox(sandbox, path.join(CONSOLE_DIR, "data", "samples.js"));
  loadScriptIntoSandbox(sandbox, path.join(CONSOLE_DIR, "js", "model.js"));

  const renderPath = path.join(CONSOLE_DIR, "js", "render.js");
  if (typeof options.renderSourceTransform === "function") {
    const mutated = options.renderSourceTransform(fs.readFileSync(renderPath, "utf8"));
    vm.runInContext(mutated, sandbox, { filename: `${renderPath}#mutated` });
  } else {
    loadScriptIntoSandbox(sandbox, renderPath);
  }
  return sandbox;
}

function decodeB64Bytes(b64) {
  return new Uint8Array(Buffer.from(b64, "base64"));
}

function assertNoPassStyles(view, model) {
  assert.equal(view.isAccept, false);
  assert.equal(view.runStyle, "stopped");

  for (const hop of view.hops) {
    assert.notEqual(hop.style, "pass", `hop seq ${hop.seq} emitted pass style`);
    assert.notEqual(model.classFor(hop, view), "is-pass");
  }
  for (const item of view.timeline) {
    assert.notEqual(item.style, "pass", `timeline seq ${item.seq} emitted pass style`);
    assert.notEqual(model.classFor(item, view), "is-pass");
  }
  for (const ap of view.ownerApprovals) {
    assert.notEqual(ap.style, "pass", `ownerApproval seq ${ap.seq} emitted pass style`);
    assert.notEqual(model.classFor(ap, view), "is-pass");
  }
  assert.throws(() => model.classFor({ style: "pass" }, view));
  assert.throws(() => model.classFor({ style: "pass" }, null));
}

function testBundledSamples(sandbox) {
  const model = sandbox.QORHUB_CONSOLE_MODEL;
  const samples = sandbox.QORHUB_CONSOLE_SAMPLES;
  assert.ok(model, "QORHUB_CONSOLE_MODEL missing");
  assert.ok(Array.isArray(samples) && samples.length > 0, "QORHUB_CONSOLE_SAMPLES missing");

  assert.deepEqual(Array.from(model.ROLE_ORDER), [
    "BROKER",
    "GATE",
    "RUNNER",
    "MANAGER",
    "TEST_AUTHOR",
    "BUILDER",
    "REVIEWER",
    "ARBITER"
  ]);

  for (const sample of samples) {
    const logBytes = decodeB64Bytes(sample.logB64);
    const view = model.buildRunView({
      logBytes,
      trustRootPin: sample.trustRootPin,
      label: sample.label,
      isSample: true,
      source: sample.source
    });

    assert.equal(view.verdict, sample.expectedVerdict, `${sample.id} verdict mismatch`);
    assert.equal(view.stopCode, sample.expectedCode, `${sample.id} stopCode mismatch`);
    assert.equal(view.label, sample.label);
    assert.equal(view.isSample, true);
    assert.equal(view.source, sample.source);
    assert.equal(view.contract.id, "qorhub-contract");
    assert.equal(view.contract.logPin, null);
    assert.equal(view.contract.pinStatus, "NOT PRESENT (v0.5 log) \u2014 not checked");

    assert.equal(view.handoffs.length, Math.max(0, view.hops.length - 1));
    for (let i = 0; i < model.ROLE_ORDER.length; i += 1) {
      assert.equal(view.lanes[i].roleClass, model.ROLE_ORDER[i]);
    }

    if (sample.expectedVerdict === "ACCEPT") {
      assert.equal(view.isAccept, true);
      assert.equal(view.runStyle, "pass");
      assert.equal(view.stopCode, null);
      assert.equal(view.stopSeq, null);
      for (const hop of view.hops) {
        assert.equal(hop.style, "pass");
        assert.equal(hop.lineState, "intact");
        assert.equal(model.classFor(hop, view), "is-pass");
      }
      for (const item of view.timeline) {
        assert.equal(item.style, "pass");
        assert.equal(item.sigCheck, "pass");
        assert.equal(item.chainCheck, "pass");
        assert.ok(item.canonicalJson.length > 0);
        assert.equal(model.classFor(item, view), "is-pass");
      }
      assert.equal(view.ownerApprovals.length, 1);
      assert.equal(view.ownerApprovals[0].state, "recorded");
      assert.equal(view.ownerApprovals[0].style, "pass");
      assert.equal(model.classFor(view.ownerApprovals[0], view), "is-pass");
    } else {
      assertNoPassStyles(view, model);
    }

    if (sample.id === "tampered-happy") {
      assert.equal(view.stopSeq, 16);
      assert.equal(view.timeline[16].lineState, "failed");
      assert.equal(view.timeline[16].style, "failed");
      assert.equal(view.timeline[16].sigCheck, "fail");
      assert.equal(view.timeline[16].chainCheck, "pass");
      assert.equal(view.timeline[16].code, "BAD_SIGNATURE");
      assert.equal(view.timeline[17].lineState, "untrusted");
      assert.equal(view.timeline[17].style, "untrusted");
      assert.equal(view.timeline[17].sigCheck, "untrusted");
      assert.equal(view.timeline[17].chainCheck, "untrusted");
      assert.equal(view.ownerApprovals[0].state, "failed-check");
      assert.equal(view.ownerApprovals[0].style, "failed");
    } else if (sample.id === "tripwire-advance") {
      assert.equal(view.stopSeq, 17);
      assert.equal(view.timeline[17].lineState, "intact");
      assert.equal(view.timeline[17].style, "intact");
      assert.equal(view.timeline[17].code, "TRIPWIRE_HOLD");
      assert.equal(view.ownerApprovals[0].state, "recorded");
      assert.equal(view.ownerApprovals[0].style, "intact");
    } else if (sample.id === "no-approval") {
      assert.equal(view.stopSeq, null);
      assert.equal(view.ownerApprovals.length, 1);
      assert.equal(view.ownerApprovals[0].seq, null);
      assert.equal(view.ownerApprovals[0].state, "waiting-on-con");
      assert.equal(view.ownerApprovals[0].style, "stopped");
      assert.equal(view.ownerApprovals[0].note, "Waiting on Con (owner)");
    }
  }
}

function testSyntheticNonAcceptEdgeCases(sandbox) {
  const model = sandbox.QORHUB_CONSOLE_MODEL;
  const cleanSample = sandbox.QORHUB_CONSOLE_SAMPLES.find((s) => s.id === "clean-happy");
  assert.ok(cleanSample, "clean-happy sample required");
  const cleanBytes = decodeB64Bytes(cleanSample.logB64);

  // 1. Wrong trust-root pin (valid 64-hex format, mismatched hash)
  const wrongPinView = model.buildRunView({
    logBytes: cleanBytes,
    trustRootPin: "0".repeat(64),
    label: "wrong pin",
    isSample: false,
    source: "synthetic"
  });
  assert.equal(wrongPinView.verdict, "REJECT");
  assert.equal(wrongPinView.stopCode, "TRUST_ROOT_NOT_PINNED");
  assert.equal(wrongPinView.stopSeq, 0);
  assert.equal(wrongPinView.timeline[0].lineState, "failed");
  assert.equal(wrongPinView.timeline[0].chainCheck, "fail");
  assert.equal(wrongPinView.timeline[1].lineState, "untrusted");
  assertNoPassStyles(wrongPinView, model);

  // 2. Malformed trust-root pin
  const badPinView = model.buildRunView({
    logBytes: cleanBytes,
    trustRootPin: "not-hex",
    label: "bad pin",
    isSample: false,
    source: "synthetic"
  });
  assert.equal(badPinView.verdict, "REJECT");
  assert.equal(badPinView.stopCode, "INVALID_TRUST_ROOT_PIN");
  assert.equal(badPinView.stopSeq, 0);
  assertNoPassStyles(badPinView, model);

  // 3. Altered log bytes (corrupt line 2 JSON)
  const alteredText = Buffer.from(cleanBytes).toString("utf8");
  const lines = alteredText.trimEnd().split("\n");
  lines[2] = lines[2].replace('"n_tests":12', '"n_tests":99');
  const alteredBytes = new TextEncoder().encode(lines.join("\n") + "\n");
  const alteredView = model.buildRunView({
    logBytes: alteredBytes,
    trustRootPin: cleanSample.trustRootPin,
    label: "altered bytes",
    isSample: false,
    source: "synthetic"
  });
  assert.equal(alteredView.verdict, "REJECT");
  assert.equal(alteredView.stopSeq, 2);
  assert.equal(alteredView.timeline[1].lineState, "intact");
  assert.equal(alteredView.timeline[2].lineState, "failed");
  assert.equal(alteredView.timeline[3].lineState, "untrusted");
  assertNoPassStyles(alteredView, model);

  // 4. Empty bytes
  const emptyView = model.buildRunView({
    logBytes: new Uint8Array(0),
    trustRootPin: cleanSample.trustRootPin,
    label: "empty",
    isSample: false,
    source: "synthetic"
  });
  assert.equal(emptyView.verdict, "REJECT");
  assert.equal(emptyView.stopCode, "NO_TRUST_ROOT");
  assert.equal(emptyView.timeline.length, 0);
  assert.equal(emptyView.ownerApprovals[0].state, "waiting-on-con");
  assertNoPassStyles(emptyView, model);

  // 5. classFor mapping on non-ACCEPT view
  assert.equal(model.classFor({ style: "stopped" }, emptyView), "is-stopped");
  assert.equal(model.classFor({ style: "intact" }, wrongPinView), "is-intact");
  assert.equal(model.classFor({ style: "failed" }, wrongPinView), "is-failed");
  assert.equal(model.classFor({ style: "untrusted" }, wrongPinView), "is-untrusted");
}

function assertRenderedRunInvariants(sandbox, view, opts = {}) {
  const renderer = sandbox.QORHUB_CONSOLE_RENDER;
  const doc = sandbox.document;
  assert.ok(renderer && typeof renderer.renderAll === "function", "QORHUB_CONSOLE_RENDER.renderAll required");

  renderer.renderAll(
    {
      samples: sandbox.QORHUB_CONSOLE_SAMPLES,
      activeSampleId: opts.activeSampleId || "",
      isSample: Boolean(view.isSample),
      view,
      selectedIndex: 0,
      selectedSeq: view.timeline && view.timeline[0] ? view.timeline[0].seq : 0,
      reducedMotion: true,
      animateChain: false
    },
    {
      onSelectSample() {},
      onSelectIndex() {},
      onSelectSeq() {}
    }
  );

  const passNodes = findElementsByClass(doc.body, "is-pass");
  const verdictPills = findElementsByClass(doc.getElementById("gateHero"), "verdict-pill");
  assert.equal(verdictPills.length, 1, "expected exactly one .verdict-pill inside #gateHero");

  if (view.verdict === "ACCEPT") {
    assert.ok(hasClass(verdictPills[0], "is-pass"), "ACCEPT verdict pill must carry .is-pass");
    assert.ok(passNodes.length > 0, "ACCEPT run must emit .is-pass elements");
  } else {
    assert.equal(
      passNodes.length,
      0,
      `Non-ACCEPT verdict ${view.verdict} (${view.label}) emitted ${passNodes.length} .is-pass DOM elements`
    );
    assert.equal(
      hasClass(verdictPills[0], "is-pass"),
      false,
      `Non-ACCEPT verdict ${view.verdict} pill carries .is-pass`
    );
    assert.ok(
      verdictPills[0].textContent.startsWith("STOPPED \u00b7 "),
      `Non-ACCEPT verdict pill missing STOPPED prefix: ${verdictPills[0].textContent}`
    );
  }

  const examplePills = findElementsByClass(doc.getElementById("gateHero"), "example-pin-pill");
  if (view.usingExamplePin) {
    assert.equal(
      examplePills.length,
      1,
      `Expected EXAMPLE-ONLY pin pill for ${view.verdict} (${view.label})`
    );
    assert.ok(
      examplePills[0].textContent.includes("EXAMPLE-ONLY"),
      `Example pin pill missing EXAMPLE-ONLY text: ${examplePills[0].textContent}`
    );
    assert.equal(hasClass(examplePills[0], "is-pass"), false, "example-pin-pill must never use .is-pass");
  } else {
    assert.equal(examplePills.length, 0, "Custom pin run must not render EXAMPLE-ONLY pin pill");
  }
}

function testRenderLevelInvariants(sandbox) {
  const model = sandbox.QORHUB_CONSOLE_MODEL;
  const doc = sandbox.document;
  const samples = sandbox.QORHUB_CONSOLE_SAMPLES;
  const cleanSample = samples.find((s) => s.id === "clean-happy");
  assert.ok(cleanSample, "clean-happy sample required");
  const cleanBytes = decodeB64Bytes(cleanSample.logB64);

  for (const sample of samples) {
    const view = model.buildRunView({
      logBytes: decodeB64Bytes(sample.logB64),
      trustRootPin: sample.trustRootPin,
      label: sample.label,
      isSample: true,
      source: sample.source
    });
    assertRenderedRunInvariants(sandbox, view, { activeSampleId: sample.id });
  }

  // Local log on bundled EXAMPLE-ONLY pin (ACCEPT) must carry EXAMPLE-ONLY chip next to ACCEPT
  const localExampleView = model.buildRunView({
    logBytes: cleanBytes,
    trustRootPin: model.DEFAULT_EXAMPLE_TRUST_ROOT_PIN,
    label: "local file \u00b7 log.jsonl",
    isSample: false,
    source: "log.jsonl"
  });
  assert.equal(localExampleView.verdict, "ACCEPT");
  assert.equal(localExampleView.usingExamplePin, true);
  assertRenderedRunInvariants(sandbox, localExampleView);
  const localExText = findElementsByClass(doc.getElementById("gateHero"), "example-pin-pill")[0].textContent;
  assert.ok(localExText.includes("EXAMPLE-ONLY") && localExText.includes("LOCAL"));

  // Synthetic non-ACCEPT runs rendered to DOM (0 .is-pass invariant)
  const wrongPinView = model.buildRunView({
    logBytes: cleanBytes,
    trustRootPin: "0".repeat(64),
    label: "wrong pin",
    isSample: false,
    source: "synthetic"
  });
  assertRenderedRunInvariants(sandbox, wrongPinView);

  const badPinView = model.buildRunView({
    logBytes: cleanBytes,
    trustRootPin: "not-hex",
    label: "bad pin",
    isSample: false,
    source: "synthetic"
  });
  assertRenderedRunInvariants(sandbox, badPinView);

  const emptyView = model.buildRunView({
    logBytes: new Uint8Array(0),
    trustRootPin: model.DEFAULT_EXAMPLE_TRUST_ROOT_PIN,
    label: "empty",
    isSample: false,
    source: "synthetic"
  });
  assertRenderedRunInvariants(sandbox, emptyView);

  const syntheticUnknownView = {
    label: "synthetic unknown",
    isSample: false,
    source: "synthetic",
    trustRootPin: "0".repeat(64),
    usingExamplePin: false,
    verdict: "UNKNOWN",
    exitCode: 99,
    isAccept: false,
    runStyle: "stopped",
    stopCode: "UNKNOWN_SYNTHETIC",
    stopSeq: 0,
    logHead: null,
    roles: [],
    lanes: [],
    hops: [],
    handoffs: [],
    ownerApprovals: [{ seq: null, state: "waiting-on-con", style: "stopped", note: "Waiting on Con (owner)" }],
    timeline: [],
    contract: { id: "qorhub-contract", schema: "qorhub.contract.v0", treeSha: "", vectorsDigest: "", logPin: null, pinStatus: "" }
  };
  assertRenderedRunInvariants(sandbox, syntheticUnknownView);

  // N2: contract schema badge indicates bundled snapshot
  const schemaBadge = doc.getElementById("contractSchemaBadge");
  assert.ok(schemaBadge.textContent.includes("bundled snapshot"), `Unexpected schemaBadge: ${schemaBadge.textContent}`);

  // S3: health table emphasizes agent-hub-ui 8/9 failure, states cause/UNKNOWN, and notes MyTurn snapshot scope
  const healthText = doc.getElementById("packageHealthBody").textContent;
  assert.ok(healthText.includes("agent-hub-ui"));
  assert.ok(healthText.includes("cause not yet identified (Linux 9/9; known setUpClass flake under parallel load)"));
  assert.equal(findElementsByClass(doc.getElementById("packageHealthBody"), "health-row--failed").length, 1);
  assert.equal(findElementsByClass(doc.getElementById("packageHealthBody"), "health-fail-pill").length, 1);
  assert.equal(findElementsByClass(doc.getElementById("packageHealthBody"), "health-fail-count").length, 1);
  const metaText = doc.getElementById("statusMetaBadges").textContent;
  assert.ok(metaText.includes("MyTurn") && metaText.includes("not current main"));

  // N1 mutation test: forcing verdictClass = "is-pass" in render.js must be caught by render-level invariant
  const mutatedSandbox = createBrowserSandbox({
    renderSourceTransform(src) {
      const target = 'var verdictClass = isAccept ? "is-pass" : (verdictText === "REJECT" ? "is-failed" : "is-stopped");';
      assert.ok(src.includes(target), "render.js target line for N1 mutation check not found");
      return src.replace(target, 'var verdictClass = "is-pass";');
    }
  });
  for (const id of ["tampered-happy", "tripwire-advance", "no-approval"]) {
    const s = mutatedSandbox.QORHUB_CONSOLE_SAMPLES.find((x) => x.id === id);
    const v = mutatedSandbox.QORHUB_CONSOLE_MODEL.buildRunView({
      logBytes: decodeB64Bytes(s.logB64),
      trustRootPin: s.trustRootPin,
      label: s.label,
      isSample: true,
      source: s.source
    });
    assert.throws(
      () => assertRenderedRunInvariants(mutatedSandbox, v, { activeSampleId: s.id }),
      /Non-ACCEPT verdict .* emitted .* \.is-pass/,
      `N1 mutation survived on ${id}`
    );
  }
}

function testDataTwinsMatchDisk(sandbox) {
  for (const sample of sandbox.QORHUB_CONSOLE_SAMPLES) {
    const sampleDir = path.join(CONSOLE_DIR, "data", "samples", sample.id);
    const diskBytes = fs.readFileSync(path.join(sampleDir, "log.jsonl"));
    const jsBytes = Buffer.from(sample.logB64, "base64");
    assert.equal(Buffer.compare(diskBytes, jsBytes), 0, `samples.js mismatch for ${sample.id}`);

    const summaryPath = path.join(sampleDir, "summary.json");
    assert.ok(fs.existsSync(summaryPath), `summary.json missing for ${sample.id}`);
    const summaryRaw = fs.readFileSync(summaryPath, "utf8");
    assert.equal(summaryRaw.includes("\r\n"), false, `CRLF found in ${summaryPath}`);
    const summaryObj = JSON.parse(summaryRaw);
    assert.equal(summaryObj.checker_verdict, sample.expectedVerdict, `summary verdict mismatch for ${sample.id}`);
    assert.equal(summaryObj.entry_count, sample.entryCount, `summary entry_count mismatch for ${sample.id}`);
    assert.equal(summaryObj.trust_root_sha256, sample.trustRootPin, `summary pin mismatch for ${sample.id}`);
  }

  const contractJson = JSON.parse(fs.readFileSync(path.join(CONSOLE_DIR, "data", "contract.json"), "utf8"));
  assert.deepEqual(
    JSON.parse(JSON.stringify(sandbox.QORHUB_CONSOLE_CONTRACT)),
    contractJson,
    "contract.js does not match contract.json"
  );

  const statusJsonPath = path.join(CONSOLE_DIR, "data", "status.json");
  if (fs.existsSync(statusJsonPath)) {
    const statusJson = JSON.parse(fs.readFileSync(statusJsonPath, "utf8"));
    assert.ok(sandbox.QORHUB_CONSOLE_STATUS, "status.js missing while status.json exists");
    assert.deepEqual(
      JSON.parse(JSON.stringify(sandbox.QORHUB_CONSOLE_STATUS)),
      statusJson,
      "status.js does not match status.json"
    );
  }
}

function collectConsoleStaticFiles() {
  const files = [];
  const indexHtml = path.join(CONSOLE_DIR, "index.html");
  assert.ok(fs.existsSync(indexHtml), "index.html missing");
  files.push(indexHtml);
  for (const [sub, ext] of [["css", ".css"], ["js", ".js"]]) {
    const dir = path.join(CONSOLE_DIR, sub);
    if (!fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith(ext)) {
        files.push(path.join(dir, entry.name));
      }
    }
  }
  return files;
}

function testStaticScans() {
  const files = collectConsoleStaticFiles();
  assert.ok(files.some((f) => f.endsWith("model.js")), "model.js must be scanned");

  const forbiddenPatterns = [
    { name: "external http/https in src/href/url", re: /(?:src\s*=|href\s*=|url\s*\()\s*["']?\s*https?:\/\//i },
    { name: "fetch(", re: /\bfetch\s*\(/ },
    { name: "XMLHttpRequest", re: /\bXMLHttpRequest\b/ },
    { name: "WebSocket", re: /\bWebSocket\b/ },
    { name: "dynamic import(", re: /\bimport\s*\(/ },
    { name: "CSS @import", re: /@import\b/i },
    { name: "word live/LIVE", re: /\blive\b/i },
    { name: "uppercase LIVE", re: /LIVE/ },
    { name: "banned: proven", re: /\bproven\b/i },
    { name: "banned: proves", re: /\bproves\b/i },
    { name: "banned: anti-cheat", re: /anti-cheat/i },
    { name: "banned: verified skill", re: /verified\s+skill/i },
    { name: "banned: who-held", re: /who-held/i },
    { name: "banned: attested", re: /\battested\b/i },
    { name: "banned: attestation", re: /\battestation\b/i },
    { name: "banned: provenance", re: /\bprovenance\b/i },
    { name: "banned: is Con", re: /\bis\s+Con\b/ },
    { name: "banned: novel", re: /\bnovel\b/i },
    { name: "banned: first", re: /\bfirst\b/i },
    { name: "banned: Sony", re: /\bSony\b/i },
    { name: "banned: Electronic Arts", re: /Electronic\s+Arts/i },
    { name: "banned: Activision", re: /\bActivision\b/i },
    { name: "banned: EA", re: /\bEA\b/ },
    { name: "gold color #e4c56d", re: /#e4c56d/i }
  ];

  const expectedSubtitle =
    "Offline replay of a signed, hash-chained QorHub log \u00b7 traceable record \u00b7 example-only keys";
  const indexHtml = fs.readFileSync(path.join(CONSOLE_DIR, "index.html"), "utf8");
  assert.ok(indexHtml.includes(expectedSubtitle), "S1 header subtitle missing from index.html");
  assert.equal(/skill-proof|fair-proof/i.test(indexHtml), false, "index.html must not carry skill-proof/fair-proof wording");

  for (const filePath of files) {
    const raw = fs.readFileSync(filePath, "utf8");
    assert.equal(raw.includes("\r\n"), false, `CRLF found in ${filePath}`);
    for (const rule of forbiddenPatterns) {
      const m = rule.re.exec(raw);
      assert.equal(m, null, `Forbidden pattern (${rule.name}) matched "${m && m[0]}" in ${filePath}`);
    }
    if (filePath.endsWith(".js")) {
      assert.equal(/^\s*(?:import|export)\s/m.test(raw), false, `ES module syntax found in ${filePath}`);
    }
  }
}

function bootAppSandbox({ initialMatches, initialHash = "#sample=clean-happy" }) {
  const sandbox = createBrowserSandbox();
  const listeners = [];
  const activeAnims = new Set();
  const motionCalls = [];

  const mq = {
    media: "(prefers-reduced-motion: reduce)",
    matches: Boolean(initialMatches),
    addEventListener(type, fn) {
      if (type === "change" && typeof fn === "function") listeners.push(fn);
    },
    addListener(fn) {
      if (typeof fn === "function") listeners.push(fn);
    },
    setMatches(nextVal) {
      this.matches = Boolean(nextVal);
      for (const fn of listeners) {
        fn({ matches: this.matches, media: this.media });
      }
    }
  };

  sandbox.location = { hash: initialHash };
  sandbox.addEventListener = () => {};
  sandbox.matchMedia = () => mq;
  sandbox.Motion = {
    animate(target, keyframes, options) {
      const token = {
        targetClass: target && target.className ? target.className : "",
        stop() {
          activeAnims.delete(token);
        },
        cancel() {
          activeAnims.delete(token);
        }
      };
      motionCalls.push({ targetClass: token.targetClass, options });
      activeAnims.add(token);
      return token;
    }
  };

  loadScriptIntoSandbox(sandbox, path.join(CONSOLE_DIR, "js", "app.js"));
  return { sandbox, mq, activeAnims, motionCalls };
}

function testReducedMotionOnLoadAndChange() {
  // Case A: OS reduced-motion is ON at load (no &reduced=1 in URL) -> 0 animations at boot, static pulses
  {
    const { sandbox, activeAnims, motionCalls } = bootAppSandbox({
      initialMatches: true,
      initialHash: "#sample=clean-happy"
    });
    const doc = sandbox.document;
    assert.equal(doc.getElementById("reducedMotionBtn").textContent, "Reduced Motion: On");
    assert.equal(doc.documentElement.dataset.reducedMotion, "true");
    assert.equal(motionCalls.length, 0, "Expected 0 Motion.animate calls when prefers-reduced-motion is reduce at load");
    assert.equal(activeAnims.size, 0, "Expected 0 active animations at load under reduced motion");
    const pulses = findElementsByClass(doc.getElementById("handoffRail"), "handoff-pulse");
    assert.ok(pulses.length > 0, "Expected static handoff-pulse elements in #handoffRail");
    for (const p of pulses) {
      assert.equal(p.style.transform, "translateX(12px)");
    }
  }

  // Case B & C: OS reduced-motion OFF at load -> pulses animate; switch to reduce -> all stop; switch back -> resume
  {
    const { sandbox, mq, activeAnims } = bootAppSandbox({
      initialMatches: false,
      initialHash: "#sample=clean-happy"
    });
    const doc = sandbox.document;
    assert.equal(doc.getElementById("reducedMotionBtn").textContent, "Reduced Motion: Off");
    assert.ok(activeAnims.size > 0, "Expected handoff pulses to animate when reduced motion is Off");

    mq.setMatches(true);
    assert.equal(doc.getElementById("reducedMotionBtn").textContent, "Reduced Motion: On");
    assert.equal(doc.documentElement.dataset.reducedMotion, "true");
    assert.equal(activeAnims.size, 0, "Expected all running animations to stop when media query switches to reduce");

    mq.setMatches(false);
    assert.equal(doc.getElementById("reducedMotionBtn").textContent, "Reduced Motion: Off");
    assert.ok(activeAnims.size > 0, "Expected animations to resume when media query switches back to no-preference");
  }

  // Case D: Explicit &reduced=0 overrides OS reduce
  {
    const { sandbox, activeAnims } = bootAppSandbox({
      initialMatches: true,
      initialHash: "#sample=clean-happy&reduced=0"
    });
    const doc = sandbox.document;
    assert.equal(doc.getElementById("reducedMotionBtn").textContent, "Reduced Motion: Off");
    assert.ok(activeAnims.size > 0, "Expected &reduced=0 to enable animations even when OS reduce is on");
  }
}

const sandbox = createBrowserSandbox();
testBundledSamples(sandbox);
testSyntheticNonAcceptEdgeCases(sandbox);
testRenderLevelInvariants(sandbox);
testDataTwinsMatchDisk(sandbox);
testReducedMotionOnLoadAndChange();
testStaticScans();

console.log(
  JSON.stringify({
    ok: true,
    samples_checked: sandbox.QORHUB_CONSOLE_SAMPLES.length,
    ui_present: fs.existsSync(path.join(CONSOLE_DIR, "index.html")),
    render_checks_passed: true,
    render_mutation_killed: true,
    reduced_motion_checks_passed: true
  })
);
