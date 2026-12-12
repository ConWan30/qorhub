/* QorHub Replay Console — state, hash routing, offline file loader, keyboard & motion wiring */
(function (global) {
  "use strict";

  var DEFAULT_PIN =
    (global.QORHUB_VERIFIER && global.QORHUB_VERIFIER.DEFAULT_EXAMPLE_TRUST_ROOT_PIN) ||
    "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd";

  var reducedMotionMq = null;

  var state = {
    samples: Array.isArray(global.QORHUB_CONSOLE_SAMPLES) ? global.QORHUB_CONSOLE_SAMPLES : [],
    activeSampleId: "",
    isSample: true,
    label: "",
    source: "",
    logBytes: null,
    trustRootPin: DEFAULT_PIN,
    view: null,
    selectedIndex: 0,
    selectedSeq: 0,
    reducedMotionOverride: null,
    systemReducedMotion: false
  };

  function readSystemReducedMotion() {
    if (reducedMotionMq) {
      state.systemReducedMotion = Boolean(reducedMotionMq.matches);
    } else if (typeof global.matchMedia === "function") {
      reducedMotionMq = global.matchMedia("(prefers-reduced-motion: reduce)");
      state.systemReducedMotion = Boolean(reducedMotionMq && reducedMotionMq.matches);
    }
    return state.systemReducedMotion;
  }

  function isReducedMotion() {
    if (state.reducedMotionOverride !== null) {
      return state.reducedMotionOverride;
    }
    return readSystemReducedMotion();
  }

  function syncReducedMotionUI() {
    var active = isReducedMotion();
    document.documentElement.dataset.reducedMotion = active ? "true" : "false";
    var btn = document.getElementById("reducedMotionBtn");
    if (btn) {
      btn.setAttribute("aria-pressed", active ? "true" : "false");
      btn.textContent = active ? "Reduced Motion: On" : "Reduced Motion: Off";
    }
  }

  function decodeBase64ToUint8Array(b64) {
    var bin = global.atob(String(b64 || ""));
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  function parseHashParams() {
    var raw = String(global.location.hash || "").replace(/^#/, "");
    var params = Object.create(null);
    if (!raw) return params;
    var parts = raw.split("&");
    for (var i = 0; i < parts.length; i += 1) {
      var seg = parts[i];
      if (!seg) continue;
      var eqIdx = seg.indexOf("=");
      if (eqIdx === -1) {
        params[decodeURIComponent(seg)] = "";
      } else {
        var k = decodeURIComponent(seg.slice(0, eqIdx));
        var v = decodeURIComponent(seg.slice(eqIdx + 1));
        params[k] = v;
      }
    }
    return params;
  }

  function updateRouteIndicator() {
    var el = document.getElementById("hashRouteIndicator");
    if (!el) return;
    if (state.isSample && state.activeSampleId) {
      el.textContent = "#sample=" + state.activeSampleId;
    } else if (!state.isSample && state.source) {
      el.textContent = "#local · " + state.source;
    } else {
      el.textContent = global.location.hash || "#";
    }
  }

  function setPinHint(text, isError) {
    var hint = document.getElementById("pinHint");
    if (!hint) return;
    hint.textContent = text || "";
    if (isError) {
      hint.classList.add("is-error");
    } else {
      hint.classList.remove("is-error");
    }
  }

  function showBootError(message) {
    var banner = document.getElementById("bootErrorBanner");
    if (banner) {
      banner.textContent = message;
      banner.classList.remove("is-hidden");
    }
    document.body.dataset.bootErrors = "1";
    document.body.dataset.qorhubReady = "false";
  }

  function clearBootError() {
    var banner = document.getElementById("bootErrorBanner");
    if (banner) {
      banner.textContent = "";
      banner.classList.add("is-hidden");
    }
    document.body.dataset.bootErrors = "0";
  }

  function findSampleById(id) {
    for (var i = 0; i < state.samples.length; i += 1) {
      if (state.samples[i].id === id) return state.samples[i];
    }
    return null;
  }

  function indexForSeq(view, seq) {
    var timeline = (view && Array.isArray(view.timeline)) ? view.timeline : [];
    for (var i = 0; i < timeline.length; i += 1) {
      if (timeline[i].seq === seq) return i;
    }
    return timeline.length > 0 ? timeline.length - 1 : 0;
  }

  function evaluateAndRender(animateChain) {
    var model = global.QORHUB_CONSOLE_MODEL;
    var renderer = global.QORHUB_CONSOLE_RENDER;
    if (!model || typeof model.buildRunView !== "function" || !renderer) {
      showBootError("Required console modules (QORHUB_CONSOLE_MODEL / QORHUB_CONSOLE_RENDER) are not loaded.");
      return;
    }
    if (!state.logBytes) {
      return;
    }

    try {
      clearBootError();
      var view = model.buildRunView({
        logBytes: state.logBytes,
        trustRootPin: state.trustRootPin,
        label: state.label,
        isSample: state.isSample,
        source: state.source
      });
      state.view = view;

      var timeline = Array.isArray(view.timeline) ? view.timeline : [];
      if (timeline.length === 0) {
        state.selectedIndex = 0;
        state.selectedSeq = 0;
      } else {
        if (state.selectedIndex < 0 || state.selectedIndex >= timeline.length) {
          state.selectedIndex = timeline.length - 1;
        }
        state.selectedSeq = timeline[state.selectedIndex].seq;
      }

      updateRouteIndicator();
      renderer.renderAll(
        {
          samples: state.samples,
          activeSampleId: state.activeSampleId,
          isSample: state.isSample,
          view: state.view,
          selectedIndex: state.selectedIndex,
          selectedSeq: state.selectedSeq,
          reducedMotion: isReducedMotion(),
          animateChain: animateChain
        },
        {
          onSelectSample: selectSample,
          onSelectIndex: selectTimelineIndex,
          onSelectSeq: selectTimelineSeq
        }
      );

      document.body.dataset.qorhubReady = "true";
    } catch (err) {
      showBootError("Failed to verify log bytes: " + (err && err.message ? err.message : String(err)));
    }
  }

  function selectTimelineIndex(nextIndex) {
    if (!state.view || !Array.isArray(state.view.timeline) || state.view.timeline.length === 0) return;
    var maxIdx = state.view.timeline.length - 1;
    var clamped = Math.max(0, Math.min(nextIndex, maxIdx));
    state.selectedIndex = clamped;
    state.selectedSeq = state.view.timeline[clamped].seq;

    var renderer = global.QORHUB_CONSOLE_RENDER;
    var model = global.QORHUB_CONSOLE_MODEL;
    if (renderer && model) {
      renderer.renderTimeline(state.view, model, state.selectedIndex, isReducedMotion(), false, selectTimelineIndex);
      renderer.renderRunMap(state.view, model, state.selectedSeq, isReducedMotion(), selectTimelineSeq);
    }
  }

  function selectTimelineSeq(seq) {
    if (!state.view) return;
    var idx = indexForSeq(state.view, seq);
    selectTimelineIndex(idx);
  }

  function loadSample(sample, updateHash) {
    if (!sample) return;
    state.isSample = true;
    state.activeSampleId = sample.id;
    state.label = sample.label || sample.id;
    state.source = sample.source || ("sample:" + sample.id);
    state.logBytes = decodeBase64ToUint8Array(sample.logB64);

    var samplePin = sample.trustRootPin || DEFAULT_PIN;
    state.trustRootPin = samplePin;
    var pinInput = document.getElementById("trustRootPinInput");
    if (pinInput) pinInput.value = samplePin;
    setPinHint("Using bundled EXAMPLE-ONLY pin (" + samplePin.slice(0, 12) + "…)", false);

    var dropText = document.getElementById("dropZoneStatus");
    if (dropText) {
      dropText.textContent = "Drop local log.jsonl here (offline bytes only)";
    }

    if (updateHash) {
      var targetHash = "#sample=" + encodeURIComponent(sample.id);
      if (global.location.hash !== targetHash) {
        global.location.hash = targetHash;
      }
    }

    // Default selection: jump to stopSeq when stopped, otherwise final record
    state.selectedIndex = Math.max(0, (sample.entryCount || 1) - 1);
    evaluateAndRender(true);
    if (state.view && state.view.stopSeq !== null && state.view.stopSeq !== undefined) {
      selectTimelineSeq(state.view.stopSeq);
    }
  }

  function selectSample(sampleId) {
    var sample = findSampleById(sampleId);
    if (sample) {
      loadSample(sample, true);
    }
  }

  function loadLocalFile(file) {
    if (!file) return;
    var readPromise = typeof file.arrayBuffer === "function"
      ? file.arrayBuffer()
      : new Promise(function (resolve, reject) {
          var reader = new FileReader();
          reader.onload = function () { resolve(reader.result); };
          reader.onerror = function () { reject(reader.error || new Error("File read failed")); };
          reader.readAsArrayBuffer(file);
        });

    readPromise.then(function (buf) {
      var bytes = new Uint8Array(buf);
      state.isSample = false;
      state.activeSampleId = "";
      state.label = "local file · " + file.name;
      state.source = file.name + " (" + bytes.length + " bytes)";
      state.logBytes = bytes;
      state.selectedIndex = 0;

      var dropText = document.getElementById("dropZoneStatus");
      if (dropText) {
        dropText.textContent = "Loaded " + file.name + " (" + bytes.length + " bytes)";
      }

      evaluateAndRender(true);
      if (state.view && Array.isArray(state.view.timeline) && state.view.timeline.length > 0) {
        if (state.view.stopSeq !== null && state.view.stopSeq !== undefined) {
          selectTimelineSeq(state.view.stopSeq);
        } else {
          selectTimelineIndex(state.view.timeline.length - 1);
        }
      }
    }).catch(function (err) {
      showBootError("Unable to read local file: " + (err && err.message ? err.message : String(err)));
    });
  }

  function isValidHex64(val) {
    return /^[0-9a-f]{64}$/.test(val);
  }

  function wireControls() {
    var motionBtn = document.getElementById("reducedMotionBtn");
    if (motionBtn) {
      motionBtn.addEventListener("click", function () {
        state.reducedMotionOverride = !isReducedMotion();
        syncReducedMotionUI();
        if (isReducedMotion() && global.QORHUB_CONSOLE_RENDER && typeof global.QORHUB_CONSOLE_RENDER.stopActiveAnimations === "function") {
          global.QORHUB_CONSOLE_RENDER.stopActiveAnimations();
        }
        evaluateAndRender(false);
      });
    }

    var fileInput = document.getElementById("logFileInput");
    if (fileInput) {
      fileInput.addEventListener("change", function (ev) {
        var files = ev.target && ev.target.files;
        if (files && files.length > 0) {
          loadLocalFile(files[0]);
        }
      });
    }

    var dropZone = document.getElementById("dropZone");
    if (dropZone) {
      dropZone.addEventListener("dragover", function (ev) {
        ev.preventDefault();
        dropZone.classList.add("is-dragover");
      });
      dropZone.addEventListener("dragleave", function () {
        dropZone.classList.remove("is-dragover");
      });
      dropZone.addEventListener("drop", function (ev) {
        ev.preventDefault();
        dropZone.classList.remove("is-dragover");
        var files = ev.dataTransfer && ev.dataTransfer.files;
        if (files && files.length > 0) {
          loadLocalFile(files[0]);
        }
      });
    }

    var pinInput = document.getElementById("trustRootPinInput");
    if (pinInput) {
      pinInput.addEventListener("input", function () {
        var val = String(pinInput.value || "").trim().toLowerCase();
        if (val.length === 0) {
          state.trustRootPin = "";
          setPinHint("Pin cleared (empty).", false);
          evaluateAndRender(false);
          return;
        }
        if (isValidHex64(val)) {
          state.trustRootPin = val;
          if (val === String(DEFAULT_PIN).toLowerCase()) {
            setPinHint("Applied bundled EXAMPLE-ONLY pin (" + val.slice(0, 12) + "…)", false);
          } else {
            setPinHint("Custom 64-hex pin applied (" + val.slice(0, 12) + "…)", false);
          }
          evaluateAndRender(false);
        } else {
          setPinHint("Enter 64 lowercase hex characters (" + val.length + "/64).", true);
        }
      });
      pinInput.addEventListener("change", function () {
        var val = String(pinInput.value || "").trim().toLowerCase();
        if (val.length > 0 && !isValidHex64(val)) {
          setPinHint("Invalid pin: expected 64 lowercase hex characters.", true);
        }
      });
    }

    var examplePinBtn = document.getElementById("examplePinBtn");
    if (examplePinBtn) {
      examplePinBtn.addEventListener("click", function () {
        state.trustRootPin = DEFAULT_PIN;
        if (pinInput) pinInput.value = DEFAULT_PIN;
        setPinHint("Applied EXAMPLE-ONLY pin (" + DEFAULT_PIN.slice(0, 12) + "…)", false);
        evaluateAndRender(false);
      });
    }

    var slider = document.getElementById("timelineSlider");
    if (slider) {
      slider.addEventListener("input", function () {
        selectTimelineIndex(Number(slider.value));
      });
    }

    var prevBtn = document.getElementById("prevEntryBtn");
    if (prevBtn) {
      prevBtn.addEventListener("click", function () {
        selectTimelineIndex(state.selectedIndex - 1);
      });
    }

    var nextBtn = document.getElementById("nextEntryBtn");
    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        selectTimelineIndex(state.selectedIndex + 1);
      });
    }

    document.addEventListener("keydown", function (ev) {
      var target = ev.target;
      var tag = target && target.tagName ? target.tagName.toUpperCase() : "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
        if (target.id !== "timelineSlider") return;
        return;
      }
      if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        selectTimelineIndex(state.selectedIndex - 1);
      } else if (ev.key === "ArrowRight") {
        ev.preventDefault();
        selectTimelineIndex(state.selectedIndex + 1);
      }
    });

    global.addEventListener("hashchange", function () {
      applyRouteFromHash(false);
    });
  }

  function applyRouteFromHash(isBoot) {
    var params = parseHashParams();
    if (params.reduced === "1" || params.reduced === "true") {
      state.reducedMotionOverride = true;
      syncReducedMotionUI();
    } else if (params.reduced === "0" || params.reduced === "false") {
      state.reducedMotionOverride = false;
      syncReducedMotionUI();
    }

    var targetSampleId = params.sample;
    var sample = targetSampleId ? findSampleById(targetSampleId) : null;
    if (!sample && state.samples.length > 0) {
      sample = findSampleById("clean-happy") || state.samples[0];
    }

    if (sample) {
      var shouldUpdateHash = !targetSampleId || !findSampleById(targetSampleId);
      if (isBoot || !state.isSample || state.activeSampleId !== sample.id) {
        loadSample(sample, shouldUpdateHash);
      }
      if (params.step !== undefined && state.view) {
        var stepSeq = Number(params.step);
        if (!Number.isNaN(stepSeq)) {
          selectTimelineSeq(stepSeq);
        }
      }
    } else if (isBoot) {
      var renderer = global.QORHUB_CONSOLE_RENDER;
      if (renderer) {
        renderer.renderPackageHealth(global.QORHUB_CONSOLE_STATUS);
      }
      showBootError("No bundled sample runs found in window.QORHUB_CONSOLE_SAMPLES.");
    }
  }

  function init() {
    if (typeof global.matchMedia === "function") {
      reducedMotionMq = global.matchMedia("(prefers-reduced-motion: reduce)");
      state.systemReducedMotion = Boolean(reducedMotionMq && reducedMotionMq.matches);
      var onChange = function (ev) {
        state.systemReducedMotion = Boolean(ev && ev.matches);
        syncReducedMotionUI();
        if (state.reducedMotionOverride === null && state.view) {
          if (isReducedMotion() && global.QORHUB_CONSOLE_RENDER && typeof global.QORHUB_CONSOLE_RENDER.stopActiveAnimations === "function") {
            global.QORHUB_CONSOLE_RENDER.stopActiveAnimations();
          }
          evaluateAndRender(false);
        }
      };
      if (reducedMotionMq && typeof reducedMotionMq.addEventListener === "function") {
        reducedMotionMq.addEventListener("change", onChange);
      } else if (reducedMotionMq && typeof reducedMotionMq.addListener === "function") {
        reducedMotionMq.addListener(onChange);
      }
    }

    syncReducedMotionUI();
    wireControls();
    applyRouteFromHash(true);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})(window);
