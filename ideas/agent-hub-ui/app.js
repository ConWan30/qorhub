/* QorHub Protocol Observatory (T-0109)
 * Classic IIFE script — no ES modules, zero network APIs, no external URLs, no writes.
 * Combines:
 *   1) Baked-in T-0091 EXAMPLE-ONLY fixtures (window.QORHUB_FIXTURES)
 *   2) Offline local signed log files (log.jsonl + optional summary.json via FileReader)
 *   3) Offline cryptographic replay verification (window.QORHUB_VERIFIER, v0.5-canonical)
 *   4) Data-driven origin platform lanes & handoffs (window.QORHUB_PLATFORMS, exact match + UNKNOWN)
 */
(function () {
  "use strict";

  var SCENARIOS = [
    {
      id: "happy",
      key: "1",
      label: "1. happy",
      tag: "✓ 0",
      tagClass: "sc-tag--ok",
      modeTag: "COMPLETE TRACE · ADVANCE -> ACCEPT",
      note: "Full 18-entry happy chain: claim (#4), blind review veil (#10) + reveal PASS (#11), gate ADVANCE (#15), MOCK-bound approval (#16), and advance (#17).",
      refusedCandidate: null
    },
    {
      id: "prefix",
      key: "2",
      label: "2. prefix",
      tag: "• 12",
      tagClass: "sc-tag--inc",
      modeTag: "PREFIX ONLY · INCOMPLETE",
      note: "Valid 6-entry signed prefix stopping cleanly at build_commit (seq 5). Replay checker returns INCOMPLETE (exit 12); zero writer refusal.",
      refusedCandidate: null
    },
    {
      id: "no-approval",
      key: "3",
      label: "3. no-approval",
      tag: "⊘ 12",
      tagClass: "sc-tag--ref",
      modeTag: "FAIL-CLOSED BLOCK · MISSING APPROVAL",
      note: "Advance candidate attempted immediately after gate ADVANCE (#15) without owner approval (#16). Writer refuses append; chain locks at seq 15.",
      refusedCandidate: {
        entryType: "advance",
        reason: "missing version-bound approval entry"
      }
    },
    {
      id: "wrong-commit-approval",
      key: "4",
      label: "4. wrong-commit",
      tag: "⊘ 12",
      tagClass: "sc-tag--ref",
      modeTag: "FAIL-CLOSED BLOCK · WRONG TESTS_RUN BINDING",
      note: "Approval candidate keeps commit 3333... but binds tests_run_entry_sha256 to BASE_WITH_STUB (seq 3, commit 1111...) instead of BUILD (seq 7). Writer refuses append at seq 16.",
      refusedCandidate: {
        entryType: "approval",
        reason: "tests_run_entry_sha256 bound to BASE_WITH_STUB (seq 3, commit 1111...) instead of BUILD (seq 7)"
      }
    },
    {
      id: "self-review",
      key: "5",
      label: "5. self-review",
      tag: "⊘ 12",
      tagClass: "sc-tag--ref",
      modeTag: "ON-CHAIN COLLISION LOCK · VENDOR == SPEC",
      note: "Reviewer lease granted to REVIEWER-A (VENDOR_A), matching SPEC-A. Blind-review chamber locks on vendor collision; review_commit refused.",
      refusedCandidate: {
        entryType: "review_commit",
        reason: "REVIEWER_NOT_THIRD_VENDOR (VENDOR_A == SPEC-A)"
      }
    },
    {
      id: "stale-lease",
      key: "6",
      label: "6. stale-lease",
      tag: "⊘ 12",
      tagClass: "sc-tag--ref",
      modeTag: "ON-CHAIN CHRONO RUPTURE · EXPIRED LEASE",
      note: "Builder attempts build_commit after seq 4 lease expires_at_ms window elapses. Chrono-ring expires to 0% and blocks seq 5.",
      refusedCandidate: {
        entryType: "build_commit",
        reason: "LEASE_EXPIRED past expires_at_ms"
      }
    },
    {
      id: "tripwire-advance",
      key: "7",
      label: "7. tripwire",
      tag: "⛔ 10",
      tagClass: "sc-tag--hold",
      modeTag: "ON-CHAIN DEADBOLT · HOLD (EXIT 10)",
      note: "Chain encounters terminal tripwire CANARY at seq 17. Fail-closed HOLD deadbolt locks the chain with exit 10 (TRIPWIRE_HOLD) and blocks advance.",
      refusedCandidate: {
        entryType: "advance",
        reason: "writer refused advance after terminal tripwire (TRIPWIRE_HOLD)"
      }
    },
    {
      id: "gate-hold-advance",
      key: "8",
      label: "8. gate-hold",
      tag: "⊘ 12",
      tagClass: "sc-tag--ref",
      modeTag: "ON-CHAIN DEADBOLT · GATE HOLD",
      note: "Gate_decision (#15) issues HOLD (needs_approval=false). Writer refuses subsequent approval/advance candidates at seq 16.",
      refusedCandidate: {
        entryType: "approval",
        reason: "gate_decision HOLD refuses approval/advance"
      }
    }
  ];

  var fixtureVerifyCache = {};
  var utf8Encoder = new TextEncoder();

  var EL = {};
  var state = {
    mode: "fixtures",
    scenarioId: "happy",
    stepIdx: 17,
    prevStepIdx: 17,
    selectedSeq: 17,
    tetherSeq: null,
    playing: false,
    playTimer: null,
    reducedMotion: false,
    mockLaneDemo: false,
    mockPreview: "Preview idle — zero passkey, zero log append.",
    trustRootPin: "",
    lastLoadedBytes: null,
    lastLoadedName: null,
    lastLoadedSummary: null,
    loadedData: null
  };

  function $(id) {
    return document.getElementById(id);
  }

  function verifier() {
    if (!window.QORHUB_VERIFIER) {
      throw new Error("window.QORHUB_VERIFIER missing");
    }
    return window.QORHUB_VERIFIER;
  }

  function platformsApi() {
    if (!window.QORHUB_PLATFORMS) {
      throw new Error("window.QORHUB_PLATFORMS missing");
    }
    return window.QORHUB_PLATFORMS;
  }

  function shortHex(hex, left, right) {
    if (!hex || typeof hex !== "string") return "UNKNOWN";
    var l = left || 8;
    var r = right || 6;
    if (hex.length <= l + r + 2) return hex;
    return hex.slice(0, l) + "..." + hex.slice(-r);
  }

  function findScenarioMeta(id) {
    for (var i = 0; i < SCENARIOS.length; i += 1) {
      if (SCENARIOS[i].id === id) return SCENARIOS[i];
    }
    return SCENARIOS[0];
  }

  function getFixtures() {
    if (!window.QORHUB_FIXTURES || !window.QORHUB_FIXTURES.scenarios) {
      throw new Error("window.QORHUB_FIXTURES missing");
    }
    return window.QORHUB_FIXTURES;
  }

  function getFixtureVerification(scId, scData) {
    if (fixtureVerifyCache[scId]) return fixtureVerifyCache[scId];
    var v = verifier();
    var lines = [];
    for (var i = 0; i < scData.entries.length; i += 1) {
      lines.push(v.jcsDumps(scData.entries[i]));
    }
    var bytes = utf8Encoder.encode(lines.join("\n") + "\n");
    var res = v.checkLogBytes(bytes, {
      trustRootPin: v.DEFAULT_EXAMPLE_TRUST_ROOT_PIN,
      mode: "v0.5-canonical",
      optionalChecks: "none"
    });
    fixtureVerifyCache[scId] = res;
    return res;
  }

  function buildLoadedViewModel(verifyResult, fileName, optSummary) {
    var report = verifyResult.report;
    var entries = verifyResult.trusted_entries || [];
    var hashes = verifyResult.trusted_hashes || [];
    var badMeta = verifyResult.bad_line_meta;
    var isRejected = report.first_bad_seq !== null;

    var summaryMismatch = null;
    if (optSummary && typeof optSummary === "object") {
      if (
        (typeof optSummary.checker_verdict === "string" && optSummary.checker_verdict !== report.verdict) ||
        (typeof optSummary.checker_exit === "number" && optSummary.checker_exit !== report.exit_code)
      ) {
        summaryMismatch =
          "summary.json reports " +
          String(optSummary.checker_verdict || "UNKNOWN") +
          " (exit " +
          String(typeof optSummary.checker_exit === "number" ? optSummary.checker_exit : "UNKNOWN") +
          ") — overridden by cryptographic check";
      } else if (
        typeof optSummary.trust_root_sha256 === "string" &&
        state.trustRootPin &&
        optSummary.trust_root_sha256 !== state.trustRootPin
      ) {
        summaryMismatch = "summary.json trust_root_sha256 differs from explicit pin";
      }
    }

    var taskObj = report.tasks && report.tasks.length > 0 ? report.tasks[0] : null;
    var modeTag;
    var note;
    if (isRejected) {
      modeTag = "FAIL-CLOSED REJECT · UNTRUSTED LOG (EXIT 20)";
      note =
        "Cryptographic replay REJECTED " +
        fileName +
        " at seq " +
        report.first_bad_seq +
        " (" +
        report.reject.code +
        (report.reject.field_path ? " @ " + report.reject.field_path : "") +
        "). " +
        (entries.length > 0
          ? "Showing " + entries.length + " trusted prefix line(s); entries from seq " + report.first_bad_seq + " onward are NEVER trusted or approved."
          : "Zero trusted entries; log failed at seq 0.");
    } else if (report.verdict === "ACCEPT") {
      modeTag = "LOCAL SIGNED LOG · v0.5-canonical -> ACCEPT";
      note =
        "Verified " +
        entries.length +
        " signed canonical entry lines in " +
        fileName +
        " offline against pinned trust_root " +
        shortHex(state.trustRootPin, 8, 6) +
        ".";
    } else if (report.verdict === "HOLD") {
      modeTag = "LOCAL SIGNED LOG · HOLD DEADBOLT (EXIT 10)";
      note =
        "Signatures verified cleanly across " +
        entries.length +
        " lines, and replay rules triggered fail-closed HOLD (" +
        ((taskObj && taskObj.codes.join(", ")) || "HOLD") +
        ").";
    } else {
      modeTag = "LOCAL SIGNED LOG · " + report.verdict + " (EXIT " + report.exit_code + ")";
      note =
        "Verified " +
        entries.length +
        " signed lines in " +
        fileName +
        "; replay status is " +
        report.verdict +
        " (exit " +
        report.exit_code +
        ").";
    }

    if (summaryMismatch) {
      note += " [" + summaryMismatch + "]";
    }

    return {
      isLoaded: true,
      fileName: fileName,
      entries: entries,
      line_hashes: hashes,
      report: report,
      bad_line_meta: badMeta,
      summaryMismatch: summaryMismatch,
      summary: {
        task_id: taskObj ? taskObj.task_id : (optSummary && optSummary.task_id) || "UNKNOWN",
        trust_root_sha256: entries.length > 0 ? hashes[0] : state.trustRootPin,
        checker_verdict: report.verdict,
        checker_exit: report.exit_code,
        task_codes: taskObj ? taskObj.codes : [],
        writer_refused: Boolean(optSummary && optSummary.writer_refused && !isRejected),
        refusal_reason: optSummary ? optSummary.refusal_reason : null
      },
      steps: null,
      meta: {
        id: isRejected ? "__loaded_reject__" : "__loaded__",
        modeTag: modeTag,
        note: note,
        refusedCandidate: null
      }
    };
  }

  function getActiveModel() {
    if (state.mode === "loaded") {
      return state.loadedData;
    }
    var scData = getFixtures().scenarios[state.scenarioId];
    var meta = findScenarioMeta(state.scenarioId);
    var fv = getFixtureVerification(state.scenarioId, scData);
    return {
      isLoaded: false,
      fileName: "fixtures/" + state.scenarioId + "/log.jsonl",
      entries: scData.entries,
      line_hashes: scData.line_hashes,
      report: fv.report,
      bad_line_meta: fv.bad_line_meta,
      summaryMismatch: null,
      summary: scData.summary,
      steps: scData.steps,
      meta: meta
    };
  }

  function buildRoleMap(entries) {
    var map = {};
    if (!entries || !entries.length || !entries[0].body) return map;
    var roles = entries[0].body.roles;
    if (!Array.isArray(roles)) return map;
    for (var i = 0; i < roles.length; i += 1) {
      if (roles[i] && roles[i].role) {
        map[roles[i].role] = roles[i];
      }
    }
    return map;
  }

  function getEntryType(entry) {
    return (entry && (entry.entry_type || entry.type)) || "unknown";
  }

  function extractActorId(entry) {
    if (!entry) return "UNKNOWN";
    return entry.actor_id || entry.agent_id || entry.role || entry.actor || "UNKNOWN";
  }

  function extractActorExtraMeta(entry) {
    var b = (entry && entry.body) || {};
    var parts = [];
    if (b.holder_role) parts.push("holder_role:" + b.holder_role);
    if (b.holder_platform) parts.push("holder_platform:" + b.holder_platform);
    if (b.author_vendor) parts.push("author_vendor:" + b.author_vendor);
    if (b.builder_vendor) parts.push("builder_vendor:" + b.builder_vendor);
    if (b.reviewer_vendor) parts.push("reviewer_vendor:" + b.reviewer_vendor);
    return parts;
  }

  function getEntryVendor(entry, roleMap) {
    var r = extractActorId(entry);
    if (roleMap && roleMap[r] && roleMap[r].vendor) return roleMap[r].vendor;
    var b = (entry && entry.body) || {};
    return b.builder_vendor || b.reviewer_vendor || b.author_vendor || "HUB";
  }

  function parseHashParams() {
    var raw = (window.location.hash || "").replace(/^#/, "");
    var out = {};
    if (!raw) return out;
    var parts = raw.split("&");
    for (var i = 0; i < parts.length; i += 1) {
      var kv = parts[i].split("=");
      if (kv.length >= 2) {
        var k = decodeURIComponent(kv[0].trim());
        var v = decodeURIComponent(kv.slice(1).join("=").trim());
        out[k] = v;
      }
    }
    return out;
  }

  var reducedMql = (typeof window.matchMedia === "function")
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : null;

  function osReducedMotion() {
    return Boolean(reducedMql && reducedMql.matches);
  }

  function applyHashRoute(isInit) {
    var params = parseHashParams();
    if (params.mode === "loaded") {
      state.mode = "loaded";
    } else if (params.mode === "fixtures" || params.scenario) {
      state.mode = "fixtures";
    }

    if (params.lanes === "mock") {
      state.mockLaneDemo = true;
    } else if (params.lanes === "log") {
      state.mockLaneDemo = false;
    }

    var scMap = getFixtures().scenarios;
    var targetId = params.scenario && scMap[params.scenario] ? params.scenario : state.scenarioId;
    if (!scMap[targetId]) targetId = "happy";
    var scData = scMap[targetId];
    var maxStep = scData.entries.length - 1;
    var targetStep = maxStep;
    if (typeof params.step !== "undefined") {
      var parsed = parseInt(params.step, 10);
      if (!isNaN(parsed)) {
        targetStep = Math.max(0, Math.min(maxStep, parsed));
      }
    }
    if (params.reduced === "1" || params.reduced === "true") {
      state.reducedMotion = true;
    } else if (params.reduced === "0" || params.reduced === "false") {
      state.reducedMotion = false;
    } else if (isInit) {
      state.reducedMotion = osReducedMotion();
    }
    stopPlayback();
    if (state.mode === "fixtures") {
      state.scenarioId = targetId;
      state.stepIdx = targetStep;
      state.prevStepIdx = targetStep;
      state.selectedSeq = targetStep;
    } else if (state.loadedData) {
      var lMax = Math.max(0, state.loadedData.entries.length - 1);
      state.stepIdx = lMax;
      state.prevStepIdx = lMax;
      state.selectedSeq = state.loadedData.report.first_bad_seq !== null ? "rejected" : lMax;
    }
    state.tetherSeq = null;
    state.mockPreview = "Preview idle — zero passkey, zero log append.";
  }

  function stopPlayback() {
    if (state.playTimer !== null) {
      window.clearInterval(state.playTimer);
      state.playTimer = null;
    }
    state.playing = false;
    if (EL.playBtn) {
      EL.playBtn.textContent = "▶ Play";
    }
  }

  function currentMaxStep() {
    var model = getActiveModel();
    if (!model || !model.entries || model.entries.length === 0) return 0;
    return model.entries.length - 1;
  }

  function syncPlaybackCadence() {
    if (!state.playing) return;
    if (state.playTimer !== null) {
      window.clearInterval(state.playTimer);
    }
    var intervalMs = state.reducedMotion ? 320 : 620;
    state.playTimer = window.setInterval(function () {
      var curMax = currentMaxStep();
      if (state.stepIdx >= curMax) {
        stopPlayback();
        return;
      }
      stepTo(state.stepIdx + 1);
    }, intervalMs);
  }

  function startPlayback() {
    var model = getActiveModel();
    if (!model || !model.entries || model.entries.length === 0) return;
    var maxStep = model.entries.length - 1;
    if (state.playing) {
      stopPlayback();
      return;
    }
    if (state.stepIdx >= maxStep) {
      state.prevStepIdx = 0;
      state.stepIdx = 0;
      state.selectedSeq = 0;
      render();
    }
    state.playing = true;
    EL.playBtn.textContent = "❚❚ Pause";
    syncPlaybackCadence();
  }

  function stepTo(nextIdx) {
    var model = getActiveModel();
    if (!model || !model.entries || model.entries.length === 0) return;
    var maxStep = model.entries.length - 1;
    var clamped = Math.max(0, Math.min(maxStep, nextIdx));
    state.prevStepIdx = state.stepIdx;
    state.stepIdx = clamped;
    if (model.report.first_bad_seq !== null && clamped === maxStep) {
      state.selectedSeq = "rejected";
    } else {
      state.selectedSeq = clamped;
    }
    state.tetherSeq = null;
    render();
  }

  function selectScenario(id) {
    var scMap = getFixtures().scenarios;
    if (!scMap[id]) return;
    stopPlayback();
    state.mode = "fixtures";
    var maxStep = scMap[id].entries.length - 1;
    state.scenarioId = id;
    state.stepIdx = maxStep;
    state.prevStepIdx = maxStep;
    state.selectedSeq = maxStep;
    state.tetherSeq = null;
    state.mockPreview = "Preview idle — zero passkey, zero log append.";
    render();
  }

  function switchMode(newMode) {
    if (newMode !== "fixtures" && newMode !== "loaded") return;
    stopPlayback();
    state.mode = newMode;
    state.tetherSeq = null;
    state.mockPreview = "Preview idle — zero passkey, zero log append.";
    if (newMode === "fixtures") {
      var scMap = getFixtures().scenarios;
      var maxStep = scMap[state.scenarioId].entries.length - 1;
      state.stepIdx = maxStep;
      state.prevStepIdx = maxStep;
      state.selectedSeq = maxStep;
    } else if (state.loadedData) {
      var lMax = Math.max(0, state.loadedData.entries.length - 1);
      state.stepIdx = lMax;
      state.prevStepIdx = lMax;
      state.selectedSeq = state.loadedData.report.first_bad_seq !== null ? "rejected" : lMax;
    } else {
      state.stepIdx = 0;
      state.prevStepIdx = 0;
      state.selectedSeq = 0;
    }
    render();
  }

  function toggleReducedMotion() {
    state.reducedMotion = !state.reducedMotion;
    syncPlaybackCadence();
    render();
  }

  function toggleMockLaneDemo() {
    state.mockLaneDemo = !state.mockLaneDemo;
    render();
  }

  function readPinInput() {
    var val = EL.pinInput ? EL.pinInput.value.trim() : "";
    state.trustRootPin = val;
    if (EL.pinInput) {
      EL.pinInput.classList.toggle("is-invalid", !verifier().isValidPin(val));
    }
    return val;
  }

  function runLoadedVerification() {
    if (!state.lastLoadedBytes) return;
    var pin = readPinInput();
    var res = verifier().checkLogBytes(state.lastLoadedBytes, {
      trustRootPin: pin,
      mode: "v0.5-canonical",
      optionalChecks: "none"
    });
    state.mode = "loaded";
    state.loadedData = buildLoadedViewModel(res, state.lastLoadedName || "log.jsonl", state.lastLoadedSummary);
    var maxStep = Math.max(0, state.loadedData.entries.length - 1);
    state.stepIdx = maxStep;
    state.prevStepIdx = maxStep;
    state.selectedSeq = res.report.first_bad_seq !== null ? "rejected" : maxStep;
    state.tetherSeq = null;
    state.mockPreview = res.report.first_bad_seq !== null
      ? "Blocked fail-closed: log REJECTED at seq " + res.report.first_bad_seq + " (" + res.report.reject.code + "); cannot approve."
      : "Preview idle — zero passkey, zero log append.";
    stopPlayback();
    render();
  }

  function loadLocalFiles(fileList) {
    if (!fileList || fileList.length === 0) return;
    var logFile = null;
    var sumFile = null;
    for (var i = 0; i < fileList.length; i += 1) {
      var f = fileList[i];
      var lname = (f.name || "").toLowerCase();
      if (lname === "summary.json" || (lname.endsWith(".json") && lname !== "log.jsonl")) {
        if (!sumFile) sumFile = f;
      } else if (!logFile) {
        logFile = f;
      }
    }
    if (!logFile && sumFile) {
      logFile = sumFile;
      sumFile = null;
    }
    if (!logFile) return;

    var logBuf = null;
    var sumObj = null;
    var pending = sumFile ? 2 : 1;

    function maybeFinish() {
      pending -= 1;
      if (pending > 0) return;
      state.lastLoadedBytes = new Uint8Array(logBuf);
      state.lastLoadedName = logFile.name || "local-log.jsonl";
      state.lastLoadedSummary = sumObj;
      runLoadedVerification();
    }

    var rLog = new FileReader();
    rLog.onload = function (ev) {
      logBuf = ev.target.result;
      maybeFinish();
    };
    rLog.onerror = function () {
      logBuf = new ArrayBuffer(0);
      maybeFinish();
    };
    rLog.readAsArrayBuffer(logFile);

    if (sumFile) {
      var rSum = new FileReader();
      rSum.onload = function (ev) {
        try {
          sumObj = JSON.parse(String(ev.target.result || ""));
        } catch (_e) {
          sumObj = { checker_verdict: "UNPARSEABLE_SUMMARY" };
        }
        maybeFinish();
      };
      rSum.onerror = function () {
        sumObj = null;
        maybeFinish();
      };
      rSum.readAsText(sumFile, "utf-8");
    }
  }

  function buildScenarioButtons() {
    EL.scenarioNav.innerHTML = "";
    for (var i = 0; i < SCENARIOS.length; i += 1) {
      (function (meta) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "sc-btn";
        btn.setAttribute("data-sc", meta.id);

        var lbl = document.createElement("span");
        lbl.textContent = meta.label;
        var tag = document.createElement("span");
        tag.className = "sc-tag " + meta.tagClass;
        tag.textContent = meta.tag;

        btn.appendChild(lbl);
        btn.appendChild(tag);
        btn.addEventListener("click", function () {
          selectScenario(meta.id);
        });
        EL.scenarioNav.appendChild(btn);
      })(SCENARIOS[i]);
    }
  }

  function findFirstEntry(entries, typeName, limitIdx) {
    for (var i = 0; i <= limitIdx && i < entries.length; i += 1) {
      if (getEntryType(entries[i]) === typeName) return entries[i];
    }
    return null;
  }

  function findLastEntry(entries, typeName, limitIdx) {
    for (var i = Math.min(limitIdx, entries.length - 1); i >= 0; i -= 1) {
      if (getEntryType(entries[i]) === typeName) return entries[i];
    }
    return null;
  }

  function computeLeaseInfo(leaseEntry, entries, limitIdx, isLoadedModel) {
    var body = leaseEntry.body || {};
    var granted = typeof leaseEntry.ts_ms === "number" ? leaseEntry.ts_ms : null;
    var expires = typeof body.expires_at_ms === "number" ? body.expires_at_ms : null;
    if (granted === null || expires === null || expires <= granted) {
      return { pct: 0, text: "UNMEASURED", expired: false };
    }
    var refTs = granted;
    for (var i = leaseEntry.seq; i <= limitIdx && i < entries.length; i += 1) {
      if (typeof entries[i].ts_ms === "number") refTs = entries[i].ts_ms;
    }
    if (!isLoadedModel && state.scenarioId === "stale-lease" && leaseEntry.seq === 4 && limitIdx >= 4) {
      return { pct: 0, text: "0% EXPIRED", expired: true };
    }
    var remaining = Math.max(0, expires - refTs);
    var total = expires - granted;
    var pct = Math.max(0, Math.min(100, Math.round((remaining / total) * 100)));
    return {
      pct: pct,
      text: pct + "% · " + remaining + "ms",
      expired: remaining <= 0
    };
  }

  function formatNodeDetail(entry) {
    var t = getEntryType(entry);
    var b = entry.body || {};
    if (t === "trust_root") {
      var nRoles = Array.isArray(b.roles) ? b.roles.length : 0;
      return "anchors " + nRoles + " roles";
    }
    if (t === "contract_pin") {
      var pf = b.fields || {};
      var nContracts = Array.isArray(pf.contracts) ? pf.contracts.length : 0;
      return "pins " + nContracts + " contract" + (nContracts === 1 ? "" : "s");
    }
    if (t === "hop") {
      return (b.package || "pkg") + " · " + (b.verdict || "UNKNOWN");
    }
    if (t === "task_open") return (entry.task_id || "TASK") + " · cap " + (b.spend_cap_cents || 0) + "c";
    if (t === "tests_sealed") return (b.n_tests || 12) + " tests · " + (b.padded_blocks || 3) + " blk";
    if (t === "tests_run") {
      return (b.target || "TARGET") + " · g:" + (b.guard_pass || 0) + " n:" + (b.new_pass || 0);
    }
    if (t === "build_commit") return "commit " + shortHex(b.commit, 6, 4);
    if (t === "tests_reveal") return "to " + (b.revealed_to || "RUNNER");
    if (t === "submit_result") return (b.padded_bytes || 4096) + " B veiled";
    if (t === "review_commit") return "blind " + (b.reviewer_vendor || "VENDOR");
    if (t === "reveal") return "verdict " + (b.verdict || "UNKNOWN");
    if (t === "adequacy_review") return (b.verdict || "PASS") + " · stub=" + String(Boolean(b.stub_checked));
    if (t === "blast_radius") {
      var c = b.counts || {};
      return (c.files_touched || 0) + "f · +" + (c.lines_added || 0) + "/-" + (c.lines_removed || 0);
    }
    if (t === "gate_decision") return (b.decision || "UNKNOWN") + " · " + (b.rule_version || "v0.4");
    if (t === "approval") {
      var af = b.fields || {};
      return (af.action || "MERGE") + " " + shortHex(af.commit, 6, 4);
    }
    if (t === "advance") return "merged " + shortHex(b.merged_commit, 6, 4);
    if (t === "tripwire") return (b.kind || "CANARY") + " · " + (b.detail_code || "HOLD");
    return "seq " + entry.seq;
  }

  function makeChronoMini(info) {
    var wrap = document.createElement("div");
    wrap.className = "node-chrono" + (info.expired ? " is-expired" : "");
    var r = 10;
    var circ = 2 * Math.PI * r;
    var offset = circ * (1 - info.pct / 100);

    var svgWrap = document.createElement("span");
    svgWrap.setAttribute("aria-hidden", "true");
    svgWrap.style.display = "inline-flex";
    svgWrap.innerHTML =
      '<svg viewBox="0 0 26 26" class="chrono-mini-svg">' +
      '<circle cx="13" cy="13" r="' + r + '" class="chrono-mini-bg"></circle>' +
      '<circle cx="13" cy="13" r="' + r + '" class="chrono-mini-fg" ' +
      'stroke-dasharray="' + circ.toFixed(1) + '" ' +
      'stroke-dashoffset="' + offset.toFixed(1) + '"></circle>' +
      "</svg>";

    var txt = document.createElement("div");
    txt.className = "chrono-mini-text";
    txt.textContent = info.text;

    wrap.appendChild(svgWrap);
    wrap.appendChild(txt);
    return wrap;
  }

  function createChainNode(entry, model, roleMap) {
    var meta = model.meta;
    var isRejected = model.report.first_bad_seq !== null;
    var et = getEntryType(entry);
    var actorId = extractActorId(entry);
    var vendor = getEntryVendor(entry, roleMap);
    var plat = platformsApi().resolveActor(actorId);
    var reached = entry.seq <= state.stepIdx;
    var justWelded = reached && entry.seq > state.prevStepIdx && state.stepIdx > state.prevStepIdx;
    var isTripwireEnd = et === "tripwire" && reached;
    var isGateHold = et === "gate_decision" && reached && ((entry.body || {}).decision === "HOLD");
    var isExpiredLease = !model.isLoaded && meta.id === "stale-lease" && entry.seq === 4 && reached;
    var isSelfRevLease = !model.isLoaded && meta.id === "self-review" && entry.seq === 9 && reached;
    var isReviewVeil = et === "review_commit" && reached && state.stepIdx === entry.seq;

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chain-node";
    btn.setAttribute("role", "listitem");
    btn.setAttribute("data-seq", String(entry.seq));
    if (!reached) btn.classList.add("is-unreached");
    if (justWelded) btn.classList.add("is-just-welded");
    if (entry.seq === state.selectedSeq) btn.classList.add("is-selected");
    if (state.tetherSeq === entry.seq) btn.classList.add("is-tethered");

    if (isRejected) {
      if (reached) btn.classList.add("is-prefix-node");
    } else {
      if (et === "approval" && reached) btn.classList.add("is-mock-node");
      if (et === "advance" && reached) btn.classList.add("is-advance-node");
      if ((et === "review_commit" || et === "reveal") && reached) btn.classList.add("is-blind-chamber");
      if (isTripwireEnd || isGateHold || isExpiredLease || isSelfRevLease) btn.classList.add("is-hold-node");
    }

    var top = document.createElement("div");
    top.className = "node-top";
    var seqEl = document.createElement("span");
    seqEl.className = "node-seq";
    seqEl.textContent = "seq " + entry.seq;
    top.appendChild(seqEl);

    var badgeText = !reached ? "WAIT" : (isRejected ? "PREFIX" : "BOUND");
    var badgeCls = "node-badge";
    if (!isRejected) {
      if (et === "approval" && reached) {
        badgeText = "MOCK";
        badgeCls += " node-badge--mock";
      } else if (isTripwireEnd || isGateHold || isExpiredLease || isSelfRevLease) {
        badgeText = "HOLD";
        badgeCls += " node-badge--hold";
      } else if (et === "advance" && reached) {
        badgeText = "ADV";
        badgeCls += " node-badge--ok";
      } else if ((et === "review_commit" || et === "reveal") && reached) {
        badgeText = isReviewVeil ? "VEIL" : "REVEAL";
        badgeCls += " node-badge--blind";
      }
    }
    var badge = document.createElement("span");
    badge.className = badgeCls;
    badge.textContent = badgeText;
    top.appendChild(badge);
    btn.appendChild(top);

    var typeEl = document.createElement("div");
    typeEl.className = "node-type";
    typeEl.textContent = et;
    btn.appendChild(typeEl);

    var actorRow = document.createElement("div");
    actorRow.className = "node-actor-row";
    var actorEl = document.createElement("span");
    actorEl.className = "node-actor";
    actorEl.textContent = actorId + " · " + vendor;
    var originTag = document.createElement("span");
    originTag.className = "node-origin-tag";
    originTag.style.color = plat.accent;
    originTag.style.background = plat.accent_bg;
    originTag.textContent = plat.name;
    actorRow.appendChild(actorEl);
    actorRow.appendChild(originTag);
    btn.appendChild(actorRow);

    if (et === "lease_grant" && reached) {
      btn.appendChild(makeChronoMini(computeLeaseInfo(entry, model.entries, state.stepIdx, model.isLoaded)));
    } else {
      var detailEl = document.createElement("div");
      detailEl.className = "node-detail";
      detailEl.textContent = reached ? formatNodeDetail(entry) : "awaiting prev_hash";
      btn.appendChild(detailEl);
    }

    var foot = document.createElement("div");
    foot.className = "node-link-foot";
    var prevSpan = document.createElement("span");
    prevSpan.className = "node-prev-chip";
    prevSpan.textContent = entry.seq === 0 ? "genesis" : ("← " + (entry.prev_hash || "").slice(0, 6));
    var hashSpan = document.createElement("span");
    hashSpan.textContent = reached ? ("#" + shortHex(model.line_hashes[entry.seq], 6, 4)) : "----";
    foot.appendChild(prevSpan);
    foot.appendChild(hashSpan);
    btn.appendChild(foot);

    if (!isRejected && isReviewVeil) {
      var mask = document.createElement("div");
      mask.className = "node-veil-mask";
      mask.textContent = "BLIND SHUTTER SEALED · " + ((entry.body || {}).padded_bytes || 4096) + " B";
      btn.appendChild(mask);
    }

    btn.addEventListener("click", function () {
      state.selectedSeq = entry.seq;
      renderInspector(model, roleMap);
      highlightSelectedNode();
    });
    return btn;
  }

  function createRejectedBoundaryNode(model, roleMap) {
    var rep = model.report;
    var badMeta = model.bad_line_meta || {};
    var rej = rep.reject || { seq: rep.first_bad_seq, code: "REJECT", field_path: "" };
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chain-node is-rejected-node";
    btn.setAttribute("role", "listitem");
    btn.setAttribute("data-seq", "rejected");
    if (state.selectedSeq === "rejected") btn.classList.add("is-selected");

    var top = document.createElement("div");
    top.className = "node-top";
    var seqEl = document.createElement("span");
    seqEl.className = "node-seq";
    seqEl.style.color = "#fecdd3";
    seqEl.textContent = "seq " + rej.seq;
    var badge = document.createElement("span");
    badge.className = "node-badge node-badge--hold";
    badge.textContent = "REJECT";
    top.appendChild(seqEl);
    top.appendChild(badge);
    btn.appendChild(top);

    var typeEl = document.createElement("div");
    typeEl.className = "node-type";
    typeEl.textContent = rej.code;
    btn.appendChild(typeEl);

    var actorEl = document.createElement("div");
    actorEl.className = "node-actor";
    actorEl.style.color = "#fda4af";
    actorEl.textContent = "line entry_type: " + (badMeta.preview_entry_type || "UNKNOWN");
    btn.appendChild(actorEl);

    var detailEl = document.createElement("div");
    detailEl.className = "node-detail";
    detailEl.style.color = "#fecdd3";
    detailEl.textContent = "⛔ Fail-closed exit 20 · field " + (rej.field_path || "(line)");
    btn.appendChild(detailEl);

    var foot = document.createElement("div");
    foot.className = "node-link-foot";
    foot.style.color = "#fda4af";
    foot.textContent = "UNTRUSTED · BLOCKED";
    btn.appendChild(foot);

    btn.addEventListener("click", function () {
      state.selectedSeq = "rejected";
      renderInspector(model, roleMap);
      highlightSelectedNode();
    });
    return btn;
  }

  function createUntrustedTailNode(model) {
    var badMeta = model.bad_line_meta;
    if (!badMeta || !badMeta.trailing_untrusted_count) return null;
    var box = document.createElement("div");
    box.className = "chain-node is-untrusted-tail";
    box.setAttribute("role", "listitem");

    var top = document.createElement("div");
    top.className = "node-top";
    var seqEl = document.createElement("span");
    seqEl.className = "node-seq";
    seqEl.style.color = "#fda4af";
    var startSeq = model.report.first_bad_seq + 1;
    var endSeq = model.report.first_bad_seq + badMeta.trailing_untrusted_count;
    seqEl.textContent = "seq " + startSeq + (endSeq > startSeq ? ".." + endSeq : "");
    var badge = document.createElement("span");
    badge.className = "node-badge node-badge--hold";
    badge.textContent = "BLOCKED";
    top.appendChild(seqEl);
    top.appendChild(badge);
    box.appendChild(top);

    var typeEl = document.createElement("div");
    typeEl.className = "node-type";
    typeEl.textContent = "UNTRUSTED TAIL";
    box.appendChild(typeEl);

    var detailEl = document.createElement("div");
    detailEl.className = "node-detail";
    detailEl.style.color = "#fecdd3";
    detailEl.textContent =
      "+" + badMeta.trailing_untrusted_count + " line(s) after seq " + model.report.first_bad_seq + " never shown as approved";
    box.appendChild(detailEl);
    return box;
  }

  function createTerminalGhost(model) {
    if (model.isLoaded || model.report.first_bad_seq !== null) return null;
    var meta = model.meta;
    var summary = model.summary;
    var atEnd = state.stepIdx === model.entries.length - 1;
    if (!atEnd) return null;
    if (meta.refusedCandidate) {
      var box = document.createElement("div");
      box.className = "chain-node is-refused-ghost";
      box.setAttribute("role", "listitem");

      var top = document.createElement("div");
      top.className = "node-top";
      var sEl = document.createElement("span");
      sEl.className = "node-seq";
      sEl.style.color = "#fda4af";
      sEl.textContent = "⛔ seq " + model.entries.length;
      var bEl = document.createElement("span");
      bEl.className = "node-badge node-badge--hold";
      bEl.textContent = "REFUSED";
      top.appendChild(sEl);
      top.appendChild(bEl);

      var tEl = document.createElement("div");
      tEl.className = "node-type";
      tEl.textContent = meta.refusedCandidate.entryType;

      var dEl = document.createElement("div");
      dEl.className = "node-detail";
      dEl.style.color = "#fecdd3";
      dEl.textContent = meta.refusedCandidate.reason + " · writer: " + (summary.refusal_reason || "refused");

      box.appendChild(top);
      box.appendChild(tEl);
      box.appendChild(dEl);
      return box;
    }
    if (meta.id === "prefix") {
      var pBox = document.createElement("div");
      pBox.className = "chain-node is-prefix-ghost";
      pBox.setAttribute("role", "listitem");

      var pTop = document.createElement("div");
      pTop.className = "node-top";
      var ps = document.createElement("span");
      ps.className = "node-seq";
      ps.textContent = "seq 6..17";
      var pb = document.createElement("span");
      pb.className = "node-badge";
      pb.textContent = "PREFIX";
      pTop.appendChild(ps);
      pTop.appendChild(pb);

      var pt = document.createElement("div");
      pt.className = "node-type";
      pt.textContent = "INCOMPLETE";

      var pd = document.createElement("div");
      pd.className = "node-detail";
      pd.textContent = "Checker exit 12 · prefix ends cleanly at seq 5";

      pBox.appendChild(pTop);
      pBox.appendChild(pt);
      pBox.appendChild(pd);
      return pBox;
    }
    return null;
  }

  function highlightSelectedNode() {
    var nodes = document.querySelectorAll(".chain-node[data-seq]");
    for (var i = 0; i < nodes.length; i += 1) {
      var raw = nodes[i].getAttribute("data-seq");
      var isSel = raw === "rejected"
        ? state.selectedSeq === "rejected"
        : parseInt(raw, 10) === state.selectedSeq;
      var isTet = raw !== "rejected" && state.tetherSeq !== null && parseInt(raw, 10) === state.tetherSeq;
      nodes[i].classList.toggle("is-selected", isSel);
      nodes[i].classList.toggle("is-tethered", isTet);
    }
  }

  function renderTopBarAndVerdict(model) {
    var isLoadedMode = state.mode === "loaded";
    EL.modeFixturesBtn.classList.toggle("is-active", !isLoadedMode);
    EL.modeFixturesBtn.setAttribute("aria-selected", !isLoadedMode ? "true" : "false");
    EL.modeLoadedBtn.classList.toggle("is-active", isLoadedMode);
    EL.modeLoadedBtn.setAttribute("aria-selected", isLoadedMode ? "true" : "false");

    EL.scenarioNav.classList.toggle("is-hidden", isLoadedMode);
    EL.loaderBar.classList.toggle("is-hidden", !isLoadedMode);

    if (!isLoadedMode) {
      EL.trustPillBadge.textContent = "EXAMPLE-ONLY · FIXTURES + CHECKED";
    } else if (!model) {
      EL.trustPillBadge.textContent = "EXAMPLE-ONLY · LOCAL FILE READY";
    } else if (model.report.first_bad_seq !== null) {
      EL.trustPillBadge.textContent = "FAIL-CLOSED · REJECTED LOG";
    } else if (state.trustRootPin === verifier().DEFAULT_EXAMPLE_TRUST_ROOT_PIN) {
      EL.trustPillBadge.textContent = "EXAMPLE-ONLY · LOCAL SIGNED LOG";
    } else {
      EL.trustPillBadge.textContent = "LOCAL SIGNED LOG · CUSTOM PIN (READ-ONLY)";
    }

    if (EL.loadedFileMeta) {
      EL.loadedFileMeta.className = "loaded-meta mono";
      if (!model && isLoadedMode) {
        EL.loadedFileMeta.textContent = "Choose or drop log.jsonl (+ optional summary.json)";
      } else if (model && isLoadedMode) {
        if (model.report.first_bad_seq !== null) {
          EL.loadedFileMeta.classList.add("is-reject");
          EL.loadedFileMeta.textContent =
            model.fileName + " · REJECT seq " + model.report.first_bad_seq + " (" + model.report.reject.code + ")";
        } else if (model.summaryMismatch) {
          EL.loadedFileMeta.classList.add("is-warn");
          EL.loadedFileMeta.textContent = model.fileName + " · " + model.summaryMismatch;
        } else {
          EL.loadedFileMeta.textContent =
            model.fileName + " · " + model.entries.length + " lines verified (" + model.report.verdict + ")";
        }
      }
    }

    if (!model) {
      EL.verdictBadge.className = "verdict-badge is-incomplete";
      EL.verdictBadge.textContent = "NO LOG · WAITING";
      EL.refusalChip.classList.add("is-hidden");
      EL.refusalChip.textContent = "";
      EL.trustRootShort.textContent = shortHex(state.trustRootPin, 8, 6);
      EL.logHeadShort.textContent = "NONE";
      EL.stageModeTag.textContent = "OFFLINE FILE:// SIGNED LOG LOADER";
      EL.scenarioNoteText.textContent =
        "Select or drop a local signed log.jsonl (and optional summary.json). Every line is verified locally via v0.5-canonical Ed25519 + JCS against the explicit trust_root pin.";
      EL.heroStage.classList.remove("is-hold-locked", "is-reject-locked");
      return;
    }

    var summary = model.summary;
    var atEnd = model.entries.length === 0 || state.stepIdx === model.entries.length - 1;
    var verdict, exitCode;
    if (model.report.first_bad_seq !== null) {
      verdict = "REJECT";
      exitCode = 20;
    } else if (model.steps && model.steps[state.stepIdx]) {
      verdict = model.steps[state.stepIdx].checker_verdict;
      exitCode = model.steps[state.stepIdx].checker_exit;
    } else if (atEnd) {
      verdict = model.report.verdict;
      exitCode = model.report.exit_code;
    } else {
      verdict = "INCOMPLETE";
      exitCode = 12;
    }

    EL.verdictBadge.className = "verdict-badge";
    if (verdict === "REJECT") {
      EL.verdictBadge.classList.add("is-reject");
      EL.verdictBadge.textContent = "REJECT · EXIT 20";
    } else if (verdict === "ACCEPT") {
      EL.verdictBadge.classList.add("is-accept");
      EL.verdictBadge.textContent = "ACCEPT · EXIT 0";
    } else if (verdict === "HOLD") {
      EL.verdictBadge.classList.add("is-hold");
      EL.verdictBadge.textContent = "HOLD · EXIT " + exitCode;
    } else {
      EL.verdictBadge.classList.add("is-incomplete");
      EL.verdictBadge.textContent = verdict + " · EXIT " + exitCode;
    }

    if (model.report.first_bad_seq !== null) {
      EL.refusalChip.classList.remove("is-hidden");
      EL.refusalChip.textContent =
        "FAIL-CLOSED · seq " + model.report.first_bad_seq + " " + model.report.reject.code;
    } else if (atEnd && summary.writer_refused) {
      EL.refusalChip.classList.remove("is-hidden");
      EL.refusalChip.textContent = "WRITER REFUSED · " + (summary.refusal_reason || "blocked");
    } else {
      EL.refusalChip.classList.add("is-hidden");
      EL.refusalChip.textContent = "";
    }

    EL.trustRootShort.textContent = shortHex(summary.trust_root_sha256, 8, 6);
    if (model.entries.length > 0) {
      var headEntry = model.entries[state.stepIdx];
      EL.logHeadShort.textContent = headEntry.seq + ":" + shortHex(model.line_hashes[state.stepIdx], 8, 6);
    } else {
      EL.logHeadShort.textContent = "NONE";
    }

    var btns = EL.scenarioNav.querySelectorAll(".sc-btn");
    for (var i = 0; i < btns.length; i += 1) {
      btns[i].classList.toggle("is-active", !isLoadedMode && btns[i].getAttribute("data-sc") === state.scenarioId);
    }

    EL.stageModeTag.textContent = model.meta.modeTag;
    EL.scenarioNoteText.textContent = model.meta.note;

    var lockReject = model.report.first_bad_seq !== null;
    var lockHold = lockReject || (verdict === "HOLD") || (atEnd && summary.writer_refused);
    EL.heroStage.classList.toggle("is-hold-locked", lockHold);
    EL.heroStage.classList.toggle("is-reject-locked", lockReject);
  }

  function renderHud(model) {
    if (!model || model.entries.length === 0) {
      EL.stepSlider.max = "0";
      EL.stepSlider.value = "0";
      EL.stepSlider.disabled = true;
      EL.stepReadout.textContent = model
        ? "seq 0 · REJECT (" + model.report.reject.code + ")"
        : "no entries";
      EL.prevBtn.disabled = true;
      EL.nextBtn.disabled = true;
      EL.resetBtn.disabled = true;
      EL.playBtn.disabled = true;

      var emptyPips = EL.phaseRail.querySelectorAll(".phase-pip");
      for (var ep = 0; ep < emptyPips.length; ep += 1) {
        emptyPips[ep].className = "phase-pip" + (model ? " is-locked" : "");
      }
      return;
    }

    var entries = model.entries;
    var maxStep = entries.length - 1;
    var cur = entries[state.stepIdx];
    var curType = getEntryType(cur);
    var isRejected = model.report.first_bad_seq !== null;

    EL.stepSlider.disabled = false;
    EL.stepSlider.max = String(maxStep);
    EL.stepSlider.value = String(state.stepIdx);
    EL.stepReadout.textContent = isRejected
      ? "prefix " + state.stepIdx + " / " + maxStep + " (REJECT seq " + model.report.first_bad_seq + ")"
      : "seq " + state.stepIdx + " / " + maxStep + " (" + curType + ")";
    EL.prevBtn.disabled = state.stepIdx <= 0;
    EL.nextBtn.disabled = state.stepIdx >= maxStep;
    EL.resetBtn.disabled = false;
    EL.playBtn.disabled = maxStep === 0;

    var hasClaim = Boolean(findFirstEntry(entries, "lease_grant", state.stepIdx));
    var hasBuild = Boolean(findFirstEntry(entries, "build_commit", state.stepIdx));
    var hasReview = Boolean(findFirstEntry(entries, "review_commit", state.stepIdx));
    var hasReveal = Boolean(findFirstEntry(entries, "reveal", state.stepIdx));
    var hasApproval = Boolean(findFirstEntry(entries, "approval", state.stepIdx));
    var hasOutcome = Boolean(findFirstEntry(entries, "advance", state.stepIdx) || findFirstEntry(entries, "tripwire", state.stepIdx));
    var atEnd = state.stepIdx === maxStep;

    var pips = EL.phaseRail.querySelectorAll(".phase-pip");
    for (var i = 0; i < pips.length; i += 1) {
      var ph = pips[i].getAttribute("data-phase");
      pips[i].className = "phase-pip";
      if (isRejected) {
        if (ph === "approval" || ph === "outcome") pips[i].classList.add("is-locked");
        else if ((ph === "claim" && hasClaim) || (ph === "build" && hasBuild) || (ph === "blind" && hasReveal)) {
          pips[i].classList.add("is-done");
        }
        continue;
      }
      if (ph === "claim") {
        if (!model.isLoaded && model.meta.id === "stale-lease" && atEnd) pips[i].classList.add("is-locked");
        else if (hasClaim) pips[i].classList.add("is-done");
      } else if (ph === "build") {
        if (hasBuild) pips[i].classList.add("is-done");
        else if (hasClaim) pips[i].classList.add("is-active");
      } else if (ph === "blind") {
        if (!model.isLoaded && model.meta.id === "self-review" && atEnd) pips[i].classList.add("is-locked");
        else if (hasReveal) pips[i].classList.add("is-done");
        else if (hasReview) pips[i].classList.add("is-active");
      } else if (ph === "approval") {
        if (!model.isLoaded && (model.meta.id === "no-approval" || model.meta.id === "wrong-commit-approval" || model.meta.id === "gate-hold-advance") && atEnd) {
          pips[i].classList.add("is-locked");
        } else if (hasApproval) {
          pips[i].classList.add("is-amber");
        }
      } else if (ph === "outcome") {
        if ((model.report.verdict === "HOLD" || (!model.isLoaded && model.meta.id === "tripwire-advance")) && atEnd) {
          pips[i].classList.add("is-locked");
        } else if (hasOutcome) {
          pips[i].classList.add("is-done");
        }
      }
    }
  }

  function updateOnChainShutterAndDeadbolt(model) {
    EL.chainShutter.className = "chain-shutter";
    EL.chainDeadbolt.className = "chain-deadbolt";
    if (!model) {
      EL.chainShutter.classList.add("is-idle");
      EL.chainShutterLabel.textContent = "BLIND REVIEW CHAMBER · IDLE";
      EL.chainDeadbolt.classList.add("is-hidden");
      EL.chainDeadboltLabel.textContent = "";
      return;
    }

    var entries = model.entries;
    var atEnd = entries.length === 0 || state.stepIdx === entries.length - 1;
    var summary = model.summary;
    var meta = model.meta;

    var revEnt = findFirstEntry(entries, "reveal", state.stepIdx);
    var rcEnt = findFirstEntry(entries, "review_commit", state.stepIdx);

    if (!model.isLoaded && meta.id === "self-review" && atEnd) {
      EL.chainShutter.classList.add("is-collision");
      EL.chainShutterLabel.textContent = "VENDOR COLLISION LOCKED · REVIEWER-A (VENDOR_A == SPEC-A)";
    } else if (!rcEnt) {
      EL.chainShutter.classList.add("is-idle");
      EL.chainShutterLabel.textContent = "BLIND REVIEW CHAMBER · AWAITING REVIEW";
    } else if (rcEnt && !revEnt) {
      EL.chainShutter.classList.add("is-veiled");
      var sub = findFirstEntry(entries, "submit_result", state.stepIdx);
      var bytes = sub && sub.body ? (sub.body.padded_bytes || 4096) : 4096;
      EL.chainShutterLabel.textContent = "BLIND VEIL SEALED · " + bytes + " B CIPHERTEXT";
    } else {
      EL.chainShutter.classList.add("is-open");
      var rBody = revEnt && revEnt.body ? revEnt.body : {};
      EL.chainShutterLabel.textContent =
        "REVEALED (" + (rBody.verdict || "PASS") + ") · builder " +
        shortHex(rBody.author_padded_sha256_recomputed, 6, 4) +
        " · reviewer " + shortHex(rBody.findings_padded_sha256_recomputed, 6, 4);
    }

    if (model.report.first_bad_seq !== null) {
      EL.chainDeadboltLabel.textContent =
        "FAIL-CLOSED REJECT (exit 20) · first_bad_seq " +
        model.report.first_bad_seq +
        " · " +
        model.report.reject.code +
        (model.report.reject.field_path ? " (" + model.report.reject.field_path + ")" : "");
    } else if (atEnd && model.report.verdict === "HOLD") {
      var firstHoldCode = summary.task_codes && summary.task_codes.length ? summary.task_codes.join(", ") : "HOLD";
      EL.chainDeadboltLabel.textContent = "HOLD DEADBOLT LOCKED (exit 10) · " + firstHoldCode;
    } else if (atEnd && summary.writer_refused && meta.refusedCandidate) {
      EL.chainDeadboltLabel.textContent =
        "DEADBOLT REFUSED · " + meta.refusedCandidate.entryType + " (" + meta.refusedCandidate.reason + ")";
    } else {
      EL.chainDeadbolt.classList.add("is-hidden");
      EL.chainDeadboltLabel.textContent = "";
    }
  }

  function renderHeroChain(model, roleMap) {
    EL.chainGrid.innerHTML = "";

    if (!model) {
      var promptBox = document.createElement("div");
      promptBox.className = "chain-empty-prompt";
      promptBox.innerHTML =
        '<strong>Open a local signed log.jsonl (+ optional summary.json)</strong>' +
        '<span class="mono">Use "Choose log.jsonl" above or drop files directly onto this stage. Checked 100% offline via v0.5-canonical Ed25519 + JCS.</span>';
      EL.chainGrid.appendChild(promptBox);
      updateOnChainShutterAndDeadbolt(null);
      return;
    }

    var entries = model.entries;
    var isRejected = model.report.first_bad_seq !== null;

    for (var i = 0; i < entries.length; i += 1) {
      EL.chainGrid.appendChild(createChainNode(entries[i], model, roleMap));
    }

    if (isRejected) {
      EL.chainGrid.appendChild(createRejectedBoundaryNode(model, roleMap));
      var tail = createUntrustedTailNode(model);
      if (tail) EL.chainGrid.appendChild(tail);
    } else {
      var ghost = createTerminalGhost(model);
      if (ghost) EL.chainGrid.appendChild(ghost);
    }

    updateOnChainShutterAndDeadbolt(model);
  }

  function renderPlatformLanes(model) {
    var pApi = platformsApi();
    var defs = pApi.platforms || [];

    EL.mockLaneDemoBtn.setAttribute("aria-pressed", state.mockLaneDemo ? "true" : "false");
    EL.mockLaneDemoBtn.textContent = state.mockLaneDemo
      ? "Exit MOCK Handoff Preview"
      : "Preview MOCK Handoffs (Unsigned)";

    if (state.mockLaneDemo) {
      EL.mockLaneBanner.classList.remove("is-hidden");
      EL.mockLaneBanner.textContent =
        pApi.mock_handoff_demo.label +
        " — Illustrative multi-platform flow across QorVolution, Antigravity, Devin desktop, Con, and UNKNOWN (real signed log verdict stays unchanged above).";
    } else {
      EL.mockLaneBanner.classList.add("is-hidden");
      EL.mockLaneBanner.textContent = "";
    }

    /* Collect events from either active verified prefix or the explicit MOCK unsigned demo */
    var laneStats = {};
    for (var d = 0; d < defs.length; d += 1) {
      laneStats[defs[d].id] = { count: 0, actorCounts: {}, metaNotes: {} };
    }

    var handoffSequence = [];
    if (state.mockLaneDemo) {
      var mockSteps = pApi.mock_handoff_demo.steps || [];
      for (var ms = 0; ms < mockSteps.length; ms += 1) {
        var stepObj = mockSteps[ms];
        var platM = pApi.resolveActor(stepObj.actor);
        var lsM = laneStats[platM.id] || laneStats[pApi.getFallbackPlatform().id];
        lsM.count += 1;
        lsM.actorCounts[stepObj.actor] = (lsM.actorCounts[stepObj.actor] || 0) + 1;
        handoffSequence.push({
          seqLabel: "mock#" + stepObj.seq,
          actor: stepObj.actor,
          action: stepObj.action,
          platform: platM
        });
      }
    } else if (model && model.entries.length > 0) {
      var limit = model.report.first_bad_seq !== null
        ? model.entries.length - 1
        : Math.min(state.stepIdx, model.entries.length - 1);
      var lastActor = null;
      for (var ei = 0; ei <= limit; ei += 1) {
        var e = model.entries[ei];
        var aId = extractActorId(e);
        var platE = pApi.resolveActor(aId);
        var lsE = laneStats[platE.id] || laneStats[pApi.getFallbackPlatform().id];
        lsE.count += 1;
        lsE.actorCounts[aId] = (lsE.actorCounts[aId] || 0) + 1;
        var extra = extractActorExtraMeta(e);
        for (var ex = 0; ex < extra.length; ex += 1) {
          lsE.metaNotes[extra[ex]] = true;
        }
        if (aId !== lastActor) {
          handoffSequence.push({
            seqLabel: "seq " + e.seq,
            actor: aId,
            action: getEntryType(e),
            platform: platE
          });
          lastActor = aId;
        }
      }
    }

    /* Render Cross-Platform Handoff Timeline */
    EL.handoffTimeline.innerHTML = "";
    var crossCount = 0;
    for (var hi = 0; hi < handoffSequence.length; hi += 1) {
      var curH = handoffSequence[hi];
      if (hi > 0) {
        var prevH = handoffSequence[hi - 1];
        var isCross = curH.platform.id !== prevH.platform.id;
        if (isCross) crossCount += 1;
        var arr = document.createElement("span");
        arr.className = "handoff-arrow" + (isCross ? " is-cross" : "");
        arr.textContent = isCross ? ("→ " + curH.platform.name) : "→";
        EL.handoffTimeline.appendChild(arr);
      }
      var pill = document.createElement("div");
      pill.className = "handoff-step";
      pill.setAttribute("role", "listitem");
      pill.style.borderColor = curH.platform.accent;

      var iconSpan = document.createElement("span");
      iconSpan.className = "handoff-step__icon";
      iconSpan.style.color = curH.platform.accent;
      iconSpan.innerHTML = pApi.getIconSvg(curH.platform.icon);

      var txtWrap = document.createElement("div");
      var topLine = document.createElement("div");
      var actSpan = document.createElement("span");
      actSpan.className = "handoff-step__actor";
      actSpan.textContent = curH.actor;
      var platSpan = document.createElement("span");
      platSpan.className = "handoff-step__plat";
      platSpan.style.color = curH.platform.accent;
      platSpan.textContent = " · " + curH.platform.name;
      topLine.appendChild(actSpan);
      topLine.appendChild(platSpan);

      var subLine = document.createElement("div");
      subLine.className = "mono";
      subLine.style.fontSize = "11px";
      subLine.style.color = "var(--text-muted)";
      subLine.textContent = curH.seqLabel + " · " + curH.action;

      txtWrap.appendChild(topLine);
      txtWrap.appendChild(subLine);
      pill.appendChild(iconSpan);
      pill.appendChild(txtWrap);
      EL.handoffTimeline.appendChild(pill);
    }

    if (handoffSequence.length === 0) {
      EL.handoffSummaryText.textContent = "No active transitions (empty log or waiting at seq 0)";
      var emptyH = document.createElement("span");
      emptyH.className = "mono";
      emptyH.style.color = "var(--text-muted)";
      emptyH.textContent = "No verified entries loaded yet.";
      EL.handoffTimeline.appendChild(emptyH);
    } else {
      EL.handoffSummaryText.textContent =
        handoffSequence.length + " actor step(s) · " + crossCount + " cross-platform handoff(s)" +
        (state.mockLaneDemo ? " (MOCK UNSIGNED PREVIEW)" : "");
    }

    /* Render Platform Lane Cards purely by iterating QORHUB_PLATFORMS.platforms */
    EL.platformLanesGrid.innerHTML = "";
    for (var pi = 0; pi < defs.length; pi += 1) {
      var pDef = defs[pi];
      var stats = laneStats[pDef.id] || { count: 0, actorCounts: {}, metaNotes: {} };

      var card = document.createElement("article");
      card.className = "lane-card" + (stats.count > 0 ? " is-active-lane" : "");
      card.setAttribute("role", "listitem");
      card.setAttribute("data-platform-id", pDef.id);
      card.style.setProperty("--lane-accent", pDef.accent);
      card.style.setProperty("--lane-bg", pDef.accent_bg || "rgba(148, 163, 184, 0.14)");

      var head = document.createElement("div");
      head.className = "lane-head";

      var idWrap = document.createElement("div");
      idWrap.className = "lane-identity";
      var badge = document.createElement("span");
      badge.className = "lane-badge";
      badge.innerHTML = pApi.getIconSvg(pDef.icon);
      var titles = document.createElement("div");
      var nameEl = document.createElement("h3");
      nameEl.className = "lane-name";
      nameEl.textContent = pDef.name;
      var subEl = document.createElement("div");
      subEl.className = "lane-sub";
      subEl.textContent = pDef.subtitle || "";
      titles.appendChild(nameEl);
      titles.appendChild(subEl);
      idWrap.appendChild(badge);
      idWrap.appendChild(titles);

      var cntEl = document.createElement("span");
      cntEl.className = "lane-count";
      cntEl.textContent = stats.count + (stats.count === 1 ? " entry" : " entries");
      head.appendChild(idWrap);
      head.appendChild(cntEl);
      card.appendChild(head);

      /* Combine configured roster + any dynamically observed fallback actors in this lane */
      var rosterDiv = document.createElement("div");
      rosterDiv.className = "lane-roster";
      var shownActors = {};
      var baseActors = Array.isArray(pDef.actors) ? pDef.actors : [];
      var observedKeys = Object.keys(stats.actorCounts);
      var combined = baseActors.slice();
      for (var ok = 0; ok < observedKeys.length; ok += 1) {
        if (combined.indexOf(observedKeys[ok]) === -1) combined.push(observedKeys[ok]);
      }

      if (combined.length === 0) {
        var noneSpan = document.createElement("span");
        noneSpan.className = "lane-actor-pill";
        noneSpan.textContent = "0 unmapped actors observed";
        rosterDiv.appendChild(noneSpan);
      } else {
        for (var ai = 0; ai < combined.length; ai += 1) {
          var aName = combined[ai];
          if (shownActors[aName]) continue;
          shownActors[aName] = true;
          var obsCount = stats.actorCounts[aName] || 0;
          var ap = document.createElement("span");
          ap.className = "lane-actor-pill" + (obsCount > 0 ? " is-observed" : "");
          var suffix = pDef.hub_actor === aName ? " [hub]" : "";
          ap.textContent = obsCount > 0 ? (aName + suffix + " ×" + obsCount) : (aName + suffix);
          rosterDiv.appendChild(ap);
        }
      }
      card.appendChild(rosterDiv);

      var noteKeys = Object.keys(stats.metaNotes);
      var metaDiv = document.createElement("div");
      metaDiv.className = "lane-meta mono";
      if (noteKeys.length > 0) {
        metaDiv.textContent = "Metadata: " + noteKeys.join(" · ");
      } else if (pDef.is_fallback) {
        metaDiv.textContent = "Exact-match fallback: unmapped actors never assigned to named platforms.";
      } else {
        metaDiv.textContent = stats.count > 0 ? "Active in current view" : "0 entries in current trace";
      }
      card.appendChild(metaDiv);

      EL.platformLanesGrid.appendChild(card);
    }
  }

  function mockControlsEnabled(model, stepIdx) {
    /* MOCK approve/advance/hold enable only on a fully checked ACCEPT loaded signed log. */
    if (!model || model.isLoaded !== true) return false;
    var report = model.report || {};
    if (report.first_bad_seq !== null && typeof report.first_bad_seq !== "undefined") return false;
    if (report.verdict !== "ACCEPT") return false;
    var entries = model.entries || [];
    var last = entries.length ? entries.length - 1 : -1;
    var idx = typeof stepIdx === "number" ? stepIdx : state.stepIdx;
    if (last >= 0 && idx < last) return false;
    return true;
  }

  window.QORHUB_UI = window.QORHUB_UI || {};
  window.QORHUB_UI.mockControlsEnabled = mockControlsEnabled;

  function renderMockConsole(model, roleMap) {
    if (!model) {
      EL.afRepoTask.textContent = "UNKNOWN · NO LOG";
      EL.afActionCred.textContent = "PENDING · NONE";
      EL.afCommit.textContent = "UNKNOWN";
      EL.afRefCap.textContent = "UNMEASURED · target_ref UNKNOWN";
      EL.afDigest.textContent = "UNKNOWN";
      EL.afBlastGate.textContent = "UNMEASURED · codes: pending";
      EL.gatePill.className = "gate-pill mono";
      EL.gatePill.textContent = "NO LOG";
      EL.tetherRow.innerHTML = "";
      EL.mockApproveBtn.disabled = true;
      EL.mockAdvanceBtn.disabled = true;
      EL.mockHoldBtn.disabled = true;
      EL.mockPreviewText.textContent = "Open a signed log.jsonl or switch to Fixtures (8).";
      return;
    }

    var isRejected = model.report.first_bad_seq !== null;
    var entries = model.entries;
    var taskOpen = findFirstEntry(entries, "task_open", state.stepIdx);
    var buildCommit = findLastEntry(entries, "build_commit", state.stepIdx);
    var blast = findLastEntry(entries, "blast_radius", state.stepIdx);
    var gate = findLastEntry(entries, "gate_decision", state.stepIdx);
    var approval = isRejected ? null : findLastEntry(entries, "approval", state.stepIdx);
    var revealEnt = findLastEntry(entries, "reveal", state.stepIdx);
    var adequacyEnt = findLastEntry(entries, "adequacy_review", state.stepIdx);
    var runEnt = findLastEntry(entries, "tests_run", state.stepIdx);

    var tb = taskOpen ? (taskOpen.body || {}) : {};
    var appBody = approval ? (approval.body || {}) : null;
    var appFields = appBody ? (appBody.fields || {}) : null;
    var appWebauthn = appBody ? (appBody.webauthn || {}) : null;

    var repo = tb.repo || "UNKNOWN";
    var taskId = (taskOpen && taskOpen.task_id) || model.summary.task_id || "UNKNOWN";
    var action = isRejected ? "BLOCKED (REJECT)" : (appFields ? (appFields.action || "MERGE") : "PENDING");
    var credId = appWebauthn ? (appWebauthn.credential_id || "UNKNOWN") : "NONE";
    var alg = appWebauthn && typeof appWebauthn.alg !== "undefined" ? appWebauthn.alg : "UNKNOWN";
    var commit = appFields ? appFields.commit : (buildCommit && buildCommit.body ? buildCommit.body.commit : "UNKNOWN");
    var spendCap = typeof tb.spend_cap_cents === "number" ? tb.spend_cap_cents + "c" : "UNMEASURED";
    var refCap = appFields && appFields.target_ref
      ? appFields.target_ref + " · " + spendCap
      : spendCap + " · target_ref UNKNOWN (pre-approval)";
    var digest = appBody && appBody.fields_digest ? appBody.fields_digest : "UNKNOWN (pre-approval)";

    EL.afRepoTask.textContent = repo + " · " + taskId;
    EL.afActionCred.textContent = isRejected
      ? "BLOCKED · REJECT seq " + model.report.first_bad_seq
      : action + " · " + credId + " (alg " + alg + ")";
    EL.afCommit.textContent = commit;
    EL.afRefCap.textContent = refCap;
    EL.afDigest.textContent = digest;

    var gb = gate ? (gate.body || {}) : null;
    var counts = blast && blast.body ? blast.body.counts : null;
    var atEnd = entries.length === 0 || state.stepIdx === entries.length - 1;
    var hasTripwire = Boolean(findFirstEntry(entries, "tripwire", state.stepIdx));
    var stepObj = (model.steps && model.steps[state.stepIdx]) ? model.steps[state.stepIdx] : null;
    var rawCodes = isRejected
      ? [model.report.reject.code]
      : ((stepObj && Array.isArray(stepObj.task_codes))
        ? stepObj.task_codes
        : ((atEnd || hasTripwire) && model.summary ? (model.summary.task_codes || []) : []));
    var flatCodes = [];
    for (var k = 0; k < rawCodes.length; k += 1) {
      if (Array.isArray(rawCodes[k])) {
        for (var m = 0; m < rawCodes[k].length; m += 1) flatCodes.push(rawCodes[k][m]);
      } else if (rawCodes[k]) {
        flatCodes.push(rawCodes[k]);
      }
    }
    var codeText = flatCodes.length ? flatCodes.join(", ") : "none";
    EL.afBlastGate.textContent = counts
      ? (counts.files_touched + " files · +" + counts.lines_added + "/-" + counts.lines_removed + " · codes: " + codeText)
      : "UNMEASURED · codes: " + codeText;

    EL.gatePill.className = "gate-pill mono";
    if (isRejected) {
      EL.gatePill.classList.add("is-reject");
      EL.gatePill.textContent = "REJECTED · BLOCKED";
    } else if (gb && gb.decision === "ADVANCE") {
      EL.gatePill.classList.add("is-advance");
      EL.gatePill.textContent = "GATE ADVANCE";
    } else if (gb && gb.decision === "HOLD") {
      EL.gatePill.classList.add("is-hold");
      EL.gatePill.textContent = "GATE HOLD";
    } else {
      EL.gatePill.textContent = "PRE-GATE";
    }

    var mockOn = mockControlsEnabled(model, state.stepIdx);
    EL.mockApproveBtn.disabled = !mockOn;
    EL.mockAdvanceBtn.disabled = !mockOn;
    EL.mockHoldBtn.disabled = !mockOn;

    var tethers = [
      { label: "tests_run" + (runEnt ? " #" + runEnt.seq : ""), entry: runEnt },
      { label: "reveal" + (revealEnt ? " #" + revealEnt.seq : ""), entry: revealEnt },
      { label: "adequacy" + (adequacyEnt ? " #" + adequacyEnt.seq : ""), entry: adequacyEnt },
      { label: "blast_radius" + (blast ? " #" + blast.seq : ""), entry: blast },
      { label: "gate_decision" + (gate ? " #" + gate.seq : ""), entry: gate }
    ];
    EL.tetherRow.innerHTML = "";
    for (var i = 0; i < tethers.length; i += 1) {
      (function (t) {
        var chip = document.createElement("button");
        chip.type = "button";
        chip.className = "tether-chip" + (t.entry ? " is-bound" : "");
        chip.textContent = t.entry ? t.label + " ✓" : t.label + " (pending)";
        chip.disabled = !t.entry;
        chip.addEventListener("click", function () {
          if (!t.entry) return;
          state.tetherSeq = t.entry.seq;
          state.selectedSeq = t.entry.seq;
          renderInspector(model, roleMap);
          highlightSelectedNode();
        });
        EL.tetherRow.appendChild(chip);
      })(tethers[i]);
    }

    EL.mockPreviewText.textContent = state.mockPreview;
  }

  function renderInspector(model, roleMap) {
    if (!model) {
      EL.inspHashBadge.className = "match-pill mono";
      EL.inspHashBadge.textContent = "no log";
      EL.inspTitle.textContent = "No signed log loaded";
      EL.inspActorMeta.textContent = "OFFLINE FILE:// INSPECTOR";
      EL.inspPrevHash.textContent = "UNKNOWN";
      EL.inspLineHash.textContent = "UNKNOWN";
      EL.inspectorJson.textContent = JSON.stringify({ status: "NO_LOG_LOADED", mode: state.mode }, null, 2);
      return;
    }

    if (state.selectedSeq === "rejected" && model.report.first_bad_seq !== null) {
      var rep = model.report;
      EL.inspHashBadge.className = "match-pill mono is-reject";
      EL.inspHashBadge.textContent = "REJECT · EXIT 20";
      EL.inspTitle.textContent = "seq " + rep.first_bad_seq + " · " + rep.reject.code;
      EL.inspActorMeta.textContent =
        "FAIL-CLOSED · field " + (rep.reject.field_path || "(line)");
      EL.inspPrevHash.textContent = rep.log_head ? rep.log_head.sha256 : "NONE (failed at seq 0)";
      EL.inspLineHash.textContent = "UNTRUSTED / BLOCKED";
      EL.inspectorJson.textContent = JSON.stringify(
        {
          verdict: rep.verdict,
          exit_code: rep.exit_code,
          first_bad_seq: rep.first_bad_seq,
          reject: rep.reject,
          log_head: rep.log_head,
          bad_line_meta: model.bad_line_meta,
          tasks: rep.tasks
        },
        null,
        2
      );
      return;
    }

    if (!model.entries.length) {
      return;
    }

    var seq = typeof state.selectedSeq === "number"
      ? Math.max(0, Math.min(state.stepIdx, state.selectedSeq))
      : state.stepIdx;
    var entry = model.entries[seq];
    var lineHash = model.line_hashes[seq] || "UNKNOWN";
    var et = getEntryType(entry);
    var actorId = extractActorId(entry);
    var plat = platformsApi().resolveActor(actorId);
    var vendor = getEntryVendor(entry, roleMap);

    EL.inspTitle.textContent = "seq " + entry.seq + " · " + et;
    EL.inspActorMeta.textContent = actorId + " [" + plat.name + "] (" + vendor + ") · ts " + entry.ts_ms;
    EL.inspPrevHash.textContent = entry.prev_hash;
    EL.inspLineHash.textContent = lineHash;

    EL.inspHashBadge.className = "match-pill mono";
    if (entry.seq === 0) {
      EL.inspHashBadge.classList.add("is-genesis");
      EL.inspHashBadge.textContent = "genesis 0x64";
    } else {
      var prevHashActual = model.line_hashes[entry.seq - 1];
      if (entry.prev_hash === prevHashActual) {
        EL.inspHashBadge.textContent = "prev_hash match";
      } else {
        EL.inspHashBadge.classList.add("is-reject");
        EL.inspHashBadge.textContent = "prev_hash MISMATCH";
      }
    }

    EL.inspectorJson.textContent = JSON.stringify(entry, null, 2);
  }

  function triggerMockPreview(kind) {
    var model = getActiveModel();
    if (!model) return;
    if (model.report.first_bad_seq !== null) {
      state.mockPreview =
        "Blocked fail-closed: log REJECTED at seq " +
        model.report.first_bad_seq +
        " (" +
        model.report.reject.code +
        "); cannot approve.";
      EL.mockPreviewText.textContent = state.mockPreview;
      return;
    }
    var buildCommit = findLastEntry(model.entries, "build_commit", state.stepIdx);
    var cShort = buildCommit && buildCommit.body ? shortHex(buildCommit.body.commit, 8, 6) : "UNKNOWN";
    if (kind === "approve") {
      state.mockPreview = "MOCK preview only: Approval target_commit=" + cShort + " + fields_digest bound locally (no passkey, no append).";
    } else if (kind === "advance") {
      state.mockPreview = "MOCK preview only: Simulated ADVANCE gate transition on " + cShort + " (read-only).";
    } else {
      state.mockPreview = "MOCK preview only: Simulated fail-closed HOLD deadbolt lock (read-only).";
    }
    EL.mockPreviewText.textContent = state.mockPreview;
  }

  function render() {
    document.body.classList.toggle("reduced-motion", state.reducedMotion);
    EL.reducedMotionBtn.setAttribute("aria-pressed", state.reducedMotion ? "true" : "false");
    EL.reducedMotionBtn.textContent = state.reducedMotion ? "Reduced Motion: On" : "Reduced Motion: Off";

    var model = getActiveModel();
    var roleMap = model ? buildRoleMap(model.entries) : {};
    renderTopBarAndVerdict(model);
    renderHud(model);
    renderHeroChain(model, roleMap);
    renderPlatformLanes(model);
    renderMockConsole(model, roleMap);
    renderInspector(model, roleMap);
  }

  function bindEvents() {
    EL.reducedMotionBtn.addEventListener("click", toggleReducedMotion);
    EL.modeFixturesBtn.addEventListener("click", function () { switchMode("fixtures"); });
    EL.modeLoadedBtn.addEventListener("click", function () { switchMode("loaded"); });
    EL.mockLaneDemoBtn.addEventListener("click", toggleMockLaneDemo);

    EL.logFileInput.addEventListener("change", function (e) {
      if (e.target && e.target.files && e.target.files.length > 0) {
        loadLocalFiles(e.target.files);
      }
    });

    EL.recheckPinBtn.addEventListener("click", function () {
      readPinInput();
      if (state.lastLoadedBytes) {
        runLoadedVerification();
      } else {
        render();
      }
    });

    EL.resetPinBtn.addEventListener("click", function () {
      var defPin = verifier().DEFAULT_EXAMPLE_TRUST_ROOT_PIN;
      if (EL.pinInput) EL.pinInput.value = defPin;
      readPinInput();
      if (state.lastLoadedBytes) {
        runLoadedVerification();
      } else {
        render();
      }
    });

    EL.pinInput.addEventListener("input", readPinInput);
    EL.pinInput.addEventListener("keydown", function (e) {
      if (e.key === "Enter") {
        e.preventDefault();
        readPinInput();
        if (state.lastLoadedBytes) runLoadedVerification();
      }
    });

    EL.heroStage.addEventListener("dragover", function (e) {
      e.preventDefault();
      EL.heroStage.classList.add("is-dragover");
    });
    EL.heroStage.addEventListener("dragleave", function () {
      EL.heroStage.classList.remove("is-dragover");
    });
    EL.heroStage.addEventListener("drop", function (e) {
      e.preventDefault();
      EL.heroStage.classList.remove("is-dragover");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        loadLocalFiles(e.dataTransfer.files);
      }
    });

    EL.resetBtn.addEventListener("click", function () {
      stopPlayback();
      stepTo(0);
    });
    EL.prevBtn.addEventListener("click", function () {
      stopPlayback();
      stepTo(state.stepIdx - 1);
    });
    EL.nextBtn.addEventListener("click", function () {
      stopPlayback();
      stepTo(state.stepIdx + 1);
    });
    EL.playBtn.addEventListener("click", startPlayback);
    EL.stepSlider.addEventListener("input", function (e) {
      stopPlayback();
      stepTo(parseInt(e.target.value, 10));
    });

    EL.mockApproveBtn.addEventListener("click", function () { triggerMockPreview("approve"); });
    EL.mockAdvanceBtn.addEventListener("click", function () { triggerMockPreview("advance"); });
    EL.mockHoldBtn.addEventListener("click", function () { triggerMockPreview("hold"); });

    window.addEventListener("hashchange", function () {
      applyHashRoute(false);
      render();
    });

    if (reducedMql) {
      var onReducedChange = function (e) {
        state.reducedMotion = Boolean(e.matches);
        syncPlaybackCadence();
        render();
      };
      if (typeof reducedMql.addEventListener === "function") {
        reducedMql.addEventListener("change", onReducedChange);
      } else if (typeof reducedMql.addListener === "function") {
        reducedMql.addListener(onReducedChange);
      }
    }

    document.addEventListener("keydown", function (e) {
      if (e.target && (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA")) return;
      if (e.key >= "1" && e.key <= "8") {
        var idx = parseInt(e.key, 10) - 1;
        if (SCENARIOS[idx]) selectScenario(SCENARIOS[idx].id);
      } else if (e.key === "ArrowLeft") {
        stopPlayback();
        stepTo(state.stepIdx - 1);
      } else if (e.key === "ArrowRight") {
        stopPlayback();
        stepTo(state.stepIdx + 1);
      } else if (e.key === " ") {
        e.preventDefault();
        startPlayback();
      } else if (e.key === "r" || e.key === "R") {
        stopPlayback();
        stepTo(0);
      } else if (e.key === "m" || e.key === "M") {
        toggleReducedMotion();
      }
    });
  }

  function init() {
    try {
      EL.trustPillBadge = $("trustPillBadge");
      EL.reducedMotionBtn = $("reducedMotionBtn");
      EL.modeFixturesBtn = $("modeFixturesBtn");
      EL.modeLoadedBtn = $("modeLoadedBtn");
      EL.scenarioNav = $("scenarioNav");
      EL.loaderBar = $("loaderBar");
      EL.logFileInput = $("logFileInput");
      EL.pinInput = $("pinInput");
      EL.recheckPinBtn = $("recheckPinBtn");
      EL.resetPinBtn = $("resetPinBtn");
      EL.loadedFileMeta = $("loadedFileMeta");
      EL.verdictBadge = $("verdictBadge");
      EL.refusalChip = $("refusalChip");
      EL.trustRootShort = $("trustRootShort");
      EL.logHeadShort = $("logHeadShort");
      EL.heroStage = $("heroStage");
      EL.resetBtn = $("resetBtn");
      EL.prevBtn = $("prevBtn");
      EL.playBtn = $("playBtn");
      EL.nextBtn = $("nextBtn");
      EL.stepSlider = $("stepSlider");
      EL.stepReadout = $("stepReadout");
      EL.phaseRail = $("phaseRail");
      EL.stageModeTag = $("stageModeTag");
      EL.scenarioNoteText = $("scenarioNoteText");
      EL.chainGrid = $("chainGrid");
      EL.chainShutter = $("chainShutter");
      EL.chainShutterLabel = $("chainShutterLabel");
      EL.chainDeadbolt = $("chainDeadbolt");
      EL.chainDeadboltLabel = $("chainDeadboltLabel");
      EL.mockLaneDemoBtn = $("mockLaneDemoBtn");
      EL.mockLaneBanner = $("mockLaneBanner");
      EL.handoffSummaryText = $("handoffSummaryText");
      EL.handoffTimeline = $("handoffTimeline");
      EL.platformLanesGrid = $("platformLanesGrid");
      EL.gatePill = $("gatePill");
      EL.afRepoTask = $("afRepoTask");
      EL.afActionCred = $("afActionCred");
      EL.afCommit = $("afCommit");
      EL.afRefCap = $("afRefCap");
      EL.afDigest = $("afDigest");
      EL.afBlastGate = $("afBlastGate");
      EL.tetherRow = $("tetherRow");
      EL.mockApproveBtn = $("mockApproveBtn");
      EL.mockAdvanceBtn = $("mockAdvanceBtn");
      EL.mockHoldBtn = $("mockHoldBtn");
      EL.mockPreviewText = $("mockPreviewText");
      EL.inspHashBadge = $("inspHashBadge");
      EL.inspTitle = $("inspTitle");
      EL.inspActorMeta = $("inspActorMeta");
      EL.inspPrevHash = $("inspPrevHash");
      EL.inspLineHash = $("inspLineHash");
      EL.inspectorJson = $("inspectorJson");

      state.trustRootPin = verifier().DEFAULT_EXAMPLE_TRUST_ROOT_PIN;
      if (EL.pinInput && EL.pinInput.value) {
        readPinInput();
      }
      buildScenarioButtons();
      bindEvents();
      applyHashRoute(true);
      render();
      document.body.setAttribute("data-boot-errors", "0");
      document.body.setAttribute("data-qorhub-ready", "true");
    } catch (err) {
      var errs = parseInt(document.body.getAttribute("data-boot-errors") || "0", 10) + 1;
      document.body.setAttribute("data-boot-errors", String(errs));
      document.body.setAttribute("data-qorhub-ready", "false");
      if (EL.scenarioNoteText) {
        EL.scenarioNoteText.textContent = "Boot error: " + String(err);
      }
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
