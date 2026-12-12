/* QorHub Replay Console — DOM rendering & Motion.animate (transform/opacity only) */
(function (global) {
  "use strict";

  var CANONICAL_LANES = ["BROKER", "GATE", "RUNNER", "BUILDER", "REVIEWER", "ARBITER"];
  var activeAnimations = [];

  function stopActiveAnimations() {
    for (var i = 0; i < activeAnimations.length; i += 1) {
      var ctrl = activeAnimations[i];
      if (!ctrl) continue;
      if (typeof ctrl.stop === "function") {
        try {
          ctrl.stop();
        } catch (_err) {
          /* ignore */
        }
      }
      if (typeof ctrl.cancel === "function") {
        try {
          ctrl.cancel();
        } catch (_err2) {
          /* ignore */
        }
      }
    }
    activeAnimations = [];
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function shortHex(hex, headLen, tailLen) {
    var str = String(hex || "");
    if (!str) return "—";
    var h = headLen || 8;
    var t = tailLen || 4;
    if (str.length <= h + t + 1) return str;
    return str.slice(0, h) + "…" + str.slice(-t);
  }

  function safeClassFor(model, item, view) {
    if (model && typeof model.classFor === "function") {
      var cls = model.classFor(item, view);
      if (!view || !view.isAccept) {
        if (cls === "is-pass") return "is-intact";
      }
      return cls || "is-intact";
    }
    if (view && view.isAccept) return "is-pass";
    return "is-intact";
  }

  function checkBadgeClass(checkValue, view) {
    var txt = String(checkValue || "").toUpperCase();
    if (txt.indexOf("FAIL") !== -1 || txt.indexOf("BAD") !== -1 || txt.indexOf("ERROR") !== -1 || txt.indexOf("MISMATCH") !== -1) {
      return "is-failed";
    }
    if (txt.indexOf("UNTRUSTED") !== -1 || txt.indexOf("SKIP") !== -1) {
      return "is-untrusted";
    }
    if (view && view.isAccept) {
      return "is-pass";
    }
    return "is-intact";
  }

  function resolveReducedMotion(reducedMotion) {
    if (reducedMotion !== undefined && reducedMotion !== null) {
      return Boolean(reducedMotion);
    }
    if (typeof global.matchMedia === "function") {
      var mq = global.matchMedia("(prefers-reduced-motion: reduce)");
      return Boolean(mq && mq.matches);
    }
    return false;
  }

  function motionAvailable() {
    return Boolean(global.Motion && typeof global.Motion.animate === "function");
  }

  function runMotion(target, keyframes, options, reducedMotion) {
    if (!target) return;
    if (resolveReducedMotion(reducedMotion) || !motionAvailable()) {
      target.style.opacity = "1";
      target.style.transform = "none";
      return;
    }
    try {
      var ctrl = global.Motion.animate(target, keyframes, options);
      if (ctrl) activeAnimations.push(ctrl);
    } catch (_err) {
      target.style.opacity = "1";
      target.style.transform = "none";
    }
  }

  function renderSamplePicker(container, samples, activeSampleId, isSampleMode, onSelectSample) {
    clearNode(container);
    if (!Array.isArray(samples) || samples.length === 0) {
      container.appendChild(el("div", "lane-empty", "No bundled samples available."));
      return;
    }
    for (var i = 0; i < samples.length; i += 1) {
      (function (sample) {
        var btn = el("button", "sample-btn");
        btn.type = "button";
        var active = Boolean(isSampleMode && sample.id === activeSampleId);
        if (active) btn.classList.add("is-active");
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        btn.dataset.sampleId = sample.id;

        btn.appendChild(el("span", "sample-btn__title", sample.label || sample.id));
        var metaText = (sample.entryCount ? sample.entryCount + " entries" : "sample") +
          (sample.expectedVerdict ? " · " + sample.expectedVerdict : "") +
          (sample.expectedCode ? " · " + sample.expectedCode : "");
        btn.appendChild(el("span", "sample-btn__meta mono", metaText));
        btn.addEventListener("click", function () {
          onSelectSample(sample.id);
        });
        container.appendChild(btn);
      })(samples[i]);
    }
  }

  function renderHeaderMeta(view) {
    var srcEl = document.getElementById("headerSourceValue");
    var headEl = document.getElementById("headerLogHead");
    if (srcEl) {
      srcEl.textContent = view && (view.label || view.source) ? (view.label || view.source) : "—";
      srcEl.title = view && view.source ? view.source : "";
    }
    if (headEl) {
      var logHead = view ? view.logHead : null;
      if (logHead && typeof logHead === "object") {
        var headSeq = logHead.seq !== undefined && logHead.seq !== null ? String(logHead.seq) : "—";
        var headSha = logHead.sha256 ? String(logHead.sha256) : "";
        headEl.textContent = "seq " + headSeq + ":" + shortHex(headSha, 8, 4);
        headEl.title = "seq " + headSeq + ":" + headSha;
      } else if (logHead) {
        headEl.textContent = shortHex(logHead, 12, 8);
        headEl.title = String(logHead);
      } else {
        headEl.textContent = "—";
        headEl.title = "";
      }
    }
  }

  function makeKvItem(label, value, fullTitle, wide) {
    var box = el("div", wide ? "kv-item kv-item--wide" : "kv-item");
    box.appendChild(el("dt", null, label));
    var dd = el("dd", "mono", value);
    if (fullTitle) dd.title = fullTitle;
    box.appendChild(dd);
    return box;
  }

  function renderContractPanel(view, contractGlobal) {
    var schemaBadge = document.getElementById("contractSchemaBadge");
    var dl = document.getElementById("contractDetails");
    if (!dl) return;
    clearNode(dl);

    var vc = (view && view.contract) || {};
    var cg = contractGlobal || {};
    var id = vc.id || cg.package || "qorhub-contract";
    var schema = vc.schema || cg.schema || "qorhub.contract.v0";
    var treeSha = vc.treeSha || cg.tree_sha || "—";
    var vectorsDigest = vc.vectorsDigest || cg.vectors_digest || "—";
    var logPin = vc.logPin || "none";
    var pinStatus = vc.pinStatus || "NOT PRESENT (v0.5 log) — not checked";

    if (schemaBadge) schemaBadge.textContent = schema + " · bundled snapshot";

    dl.appendChild(makeKvItem("Contract ID", id, id, false));
    dl.appendChild(makeKvItem("tree_sha", shortHex(treeSha, 8, 4), treeSha, false));
    dl.appendChild(makeKvItem("vectors_digest", shortHex(vectorsDigest, 8, 4), vectorsDigest, false));
    dl.appendChild(makeKvItem("log_pin", logPin === "none" ? "none" : shortHex(logPin, 8, 4), logPin, false));
    dl.appendChild(makeKvItem("pin_status", pinStatus, pinStatus, true));
  }

  function renderGatePanel(view, model, onSelectSeq) {
    var exitBadge = document.getElementById("gateExitBadge");
    var hero = document.getElementById("gateHero");
    var hopSummary = document.getElementById("gateHopSummary");
    if (!hero || !hopSummary) return;

    clearNode(hero);
    clearNode(hopSummary);

    var isAccept = Boolean(view && view.isAccept);
    var verdictText = (view && view.verdict) ? String(view.verdict) : "INCOMPLETE";
    var exitCode = (view && view.exitCode !== undefined && view.exitCode !== null) ? String(view.exitCode) : "—";
    var stopCode = (view && view.stopCode) ? String(view.stopCode) : "no code emitted";

    if (exitBadge) {
      exitBadge.textContent = "exit " + exitCode;
      exitBadge.className = "badge-neutral mono " + (isAccept ? "is-pass" : (verdictText === "REJECT" ? "is-failed" : "is-stopped"));
    }

    var main = el("div", "gate-hero__main");
    var row = el("div", "gate-verdict-row");

    var verdictClass = isAccept ? "is-pass" : (verdictText === "REJECT" ? "is-failed" : "is-stopped");
    var verdictLabel = isAccept ? "ACCEPT" : ("STOPPED · " + verdictText);
    row.appendChild(el("span", "verdict-pill mono " + verdictClass, verdictLabel));

    if (view && view.usingExamplePin === true) {
      var exampleText = view.isSample
        ? "EXAMPLE-ONLY PIN · SAMPLE RUN"
        : "EXAMPLE-ONLY PIN · LOCAL SIGNED LOG";
      var exampleChip = el("span", "example-pin-pill mono", exampleText);
      exampleChip.setAttribute("data-example-pin", "true");
      exampleChip.title = "Checked with the bundled public EXAMPLE-ONLY trust-root pin (not a production key).";
      row.appendChild(exampleChip);
    }

    if (!isAccept) {
      row.appendChild(el("span", "stop-code-chip mono", stopCode));
      if (view && view.stopSeq !== null && view.stopSeq !== undefined) {
        row.appendChild(el("span", "stop-code-chip mono", "stop_seq " + view.stopSeq));
      }
    } else {
      row.appendChild(el("span", "stop-code-chip mono", "all checks clear"));
    }

    main.appendChild(row);
    var detailMsg;
    if (isAccept && view && view.usingExamplePin) {
      detailMsg = "Replay log passed offline check with exit 0 (EXAMPLE-ONLY public pin — not a production key).";
    } else if (isAccept) {
      detailMsg = "Replay log passed offline check with exit 0 (custom trust-root pin).";
    } else {
      detailMsg = "Replay stopped at verdict " + verdictText + " (" + stopCode + ")." +
        (view && view.usingExamplePin ? " [EXAMPLE-ONLY public pin]" : "");
    }
    main.appendChild(el("div", "gate-detail", detailMsg));
    hero.appendChild(main);

    var hops = (view && Array.isArray(view.hops)) ? view.hops : [];
    var counts = { pass: 0, intact: 0, stopped: 0, failed: 0, untrusted: 0 };
    for (var i = 0; i < hops.length; i += 1) {
      var cls = safeClassFor(model, hops[i], view);
      if (cls === "is-pass") counts.pass += 1;
      else if (cls === "is-failed") counts.failed += 1;
      else if (cls === "is-untrusted") counts.untrusted += 1;
      else if (cls === "is-stopped") counts.stopped += 1;
      else counts.intact += 1;
    }

    var countsWrap = el("div", "gate-counts mono");
    if (isAccept) {
      countsWrap.appendChild(el("span", "gate-count-pill is-pass", counts.pass + " pass"));
    } else {
      countsWrap.appendChild(el("span", "gate-count-pill is-intact", counts.intact + " intact"));
      if (counts.stopped > 0) countsWrap.appendChild(el("span", "gate-count-pill is-stopped", counts.stopped + " stopped"));
      if (counts.failed > 0) countsWrap.appendChild(el("span", "gate-count-pill is-failed", counts.failed + " failed"));
      if (counts.untrusted > 0) countsWrap.appendChild(el("span", "gate-count-pill is-untrusted", counts.untrusted + " untrusted"));
    }
    hero.appendChild(countsWrap);

    if (hops.length === 0) {
      hopSummary.appendChild(el("div", "lane-empty", "No hops recorded."));
      return;
    }

    for (var j = 0; j < hops.length; j += 1) {
      (function (hop) {
        var chipCls = safeClassFor(model, hop, view);
        var btn = el("button", "gate-hop-chip " + chipCls);
        btn.type = "button";
        btn.appendChild(el("span", "mono", "#" + hop.seq + " · " + hop.entryType));
        btn.appendChild(el("span", "mono", hop.code || hop.lineState || "—"));
        btn.addEventListener("click", function () {
          onSelectSeq(hop.seq);
        });
        hopSummary.appendChild(btn);
      })(hops[j]);
    }
  }

  function orderedLanes(view) {
    if (view && Array.isArray(view.lanes) && view.lanes.length > 0) {
      return view.lanes;
    }
    var result = [];
    for (var c = 0; c < CANONICAL_LANES.length; c += 1) {
      result.push({ roleClass: CANONICAL_LANES[c], hops: [] });
    }
    return result;
  }

  function createConnectorNode(isCross, reducedMotion) {
    var wrap = el("span", "handoff-connector");
    wrap.setAttribute("aria-hidden", "true");

    var svgNS = "http" + "://www.w3.org/2000/svg";
    var svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 34 12");
    svg.setAttribute("class", "handoff-svg");

    var line = document.createElementNS(svgNS, "path");
    line.setAttribute("d", "M2 6H29M26 3L30 6L26 9");
    line.setAttribute("stroke", isCross ? "#38bdf8" : "#64748b");
    line.setAttribute("stroke-width", "1.5");
    line.setAttribute("fill", "none");
    line.setAttribute("stroke-linecap", "round");
    line.setAttribute("stroke-linejoin", "round");
    svg.appendChild(line);
    wrap.appendChild(svg);

    var pulse = el("span", "handoff-pulse");
    if (!isCross) {
      pulse.style.backgroundColor = "#94a3b8";
    }
    wrap.appendChild(pulse);

    var effectiveReduced = resolveReducedMotion(reducedMotion);
    if (isCross) {
      if (effectiveReduced || !motionAvailable()) {
        pulse.style.opacity = "0.9";
        pulse.style.transform = "translateX(12px)";
      } else {
        runMotion(
          pulse,
          {
            transform: ["translateX(0px)", "translateX(23px)"],
            opacity: [0.25, 1, 0.25]
          },
          { duration: 1.5, repeat: Infinity, ease: "easeInOut" },
          effectiveReduced
        );
      }
    } else {
      pulse.style.opacity = "0.55";
      pulse.style.transform = "translateX(12px)";
    }

    return wrap;
  }

  function renderRunMap(view, model, selectedSeq, reducedMotion, onSelectSeq) {
    var handoffCount = document.getElementById("handoffCountBadge");
    var handoffRail = document.getElementById("handoffRail");
    var lanesGrid = document.getElementById("lanesGrid");
    if (!handoffRail || !lanesGrid) return;

    stopActiveAnimations();
    clearNode(handoffRail);
    clearNode(lanesGrid);
    var effectiveReduced = resolveReducedMotion(reducedMotion);

    var handoffs = (view && Array.isArray(view.handoffs)) ? view.handoffs : [];
    if (handoffCount) {
      handoffCount.textContent = handoffs.length + (handoffs.length === 1 ? " hand-off" : " hand-offs");
    }

    if (handoffs.length === 0) {
      handoffRail.appendChild(el("div", "lane-empty", "No hand-off transitions recorded."));
    } else {
      for (var h = 0; h < handoffs.length; h += 1) {
        var ho = handoffs[h];
        var item = el("div", ho.crossClass ? "handoff-item is-cross mono" : "handoff-item mono");
        item.appendChild(el("span", null, "#" + ho.fromSeq + " " + ho.fromClass));
        item.appendChild(createConnectorNode(Boolean(ho.crossClass), effectiveReduced));
        item.appendChild(el("span", null, "#" + ho.toSeq + " " + ho.toClass));
        handoffRail.appendChild(item);
      }
    }

    var lanes = orderedLanes(view);
    for (var i = 0; i < lanes.length; i += 1) {
      var lane = lanes[i];
      var card = el("div", "lane-card");
      card.setAttribute("role", "listitem");

      var head = el("div", "lane-card__head");
      head.appendChild(el("span", "lane-card__title mono", lane.roleClass));
      head.appendChild(el("span", "lane-card__count mono", lane.hops.length + (lane.hops.length === 1 ? " hop" : " hops")));
      card.appendChild(head);

      var hopsWrap = el("div", "lane-hops");
      if (lane.hops.length === 0) {
        hopsWrap.appendChild(el("div", "lane-empty", "No hops in this log"));
      } else {
        for (var k = 0; k < lane.hops.length; k += 1) {
          (function (hop) {
            var hopCls = safeClassFor(model, hop, view);
            var btn = el("button", "hop-card " + hopCls);
            btn.type = "button";
            if (hop.seq === selectedSeq) btn.classList.add("is-selected");

            var top = el("div", "hop-card__top");
            top.appendChild(el("span", "hop-card__seq mono", "seq " + hop.seq));
            top.appendChild(el("span", "hop-card__state mono", hop.code || hop.lineState || "—"));
            btn.appendChild(top);

            btn.appendChild(el("div", "hop-card__type mono", hop.entryType || "—"));

            var roleDetail = hop.role && hop.role !== hop.roleClass ? (hop.role + " · ") : "";
            var keyText = hop.keyShort || shortHex(hop.keyId, 8, 4);
            btn.appendChild(el("div", "hop-card__meta mono", roleDetail + "key " + keyText));
            btn.appendChild(el("div", "hop-card__meta mono", hop.tsIso || String(hop.tsMs || "—")));

            btn.addEventListener("click", function () {
              onSelectSeq(hop.seq);
            });
            hopsWrap.appendChild(btn);
          })(lane.hops[k]);
        }
      }
      card.appendChild(hopsWrap);
      lanesGrid.appendChild(card);
    }
  }

  function formatApprovalState(rawState) {
    if (rawState === "waiting-on-con") return "Waiting on Con (owner)";
    if (rawState === "recorded") return "Recorded owner approval";
    if (rawState === "failed-check") return "Failed approval check";
    if (rawState === "untrusted") return "Untrusted approval entry";
    return rawState || "Recorded approval";
  }

  function renderOwnerApprovals(view, model) {
    var list = document.getElementById("ownerApprovalsList");
    if (!list) return;
    clearNode(list);

    var approvals = (view && Array.isArray(view.ownerApprovals)) ? view.ownerApprovals : [];
    if (approvals.length === 0) {
      var waitCard = el("div", "approval-card is-stopped");
      var waitHead = el("div", "approval-card__head");
      waitHead.appendChild(el("span", "approval-card__state", "Waiting on Con (owner)"));
      waitHead.appendChild(el("span", "approval-card__seq mono", "no approval entry"));
      waitCard.appendChild(waitHead);
      waitCard.appendChild(el("div", "approval-card__note", "No recorded owner approval in this replay log. Read-only console; zero signing or approval actions."));
      list.appendChild(waitCard);
      return;
    }

    for (var i = 0; i < approvals.length; i += 1) {
      var appr = approvals[i];
      var cls = safeClassFor(model, appr, view);
      var card = el("div", "approval-card " + cls);

      var head = el("div", "approval-card__head");
      head.appendChild(el("span", "approval-card__state", formatApprovalState(appr.state)));
      var seqLabel = (appr.seq !== null && appr.seq !== undefined) ? ("seq " + appr.seq) : "pending";
      head.appendChild(el("span", "approval-card__seq mono", seqLabel));
      card.appendChild(head);

      if (appr.note) {
        card.appendChild(el("div", "approval-card__note", appr.note));
      }
      list.appendChild(card);
    }
  }

  function renderTimeline(view, model, selectedIndex, reducedMotion, animateChain, onSelectIndex) {
    var counter = document.getElementById("timelineCounter");
    var prevBtn = document.getElementById("prevEntryBtn");
    var nextBtn = document.getElementById("nextEntryBtn");
    var slider = document.getElementById("timelineSlider");
    var nodesContainer = document.getElementById("chainNodes");
    var inspector = document.getElementById("entryInspector");
    if (!nodesContainer || !inspector) return;

    var timeline = (view && Array.isArray(view.timeline)) ? view.timeline : [];
    clearNode(nodesContainer);
    clearNode(inspector);

    if (timeline.length === 0) {
      if (counter) counter.textContent = "0 entries";
      if (slider) {
        slider.min = "0";
        slider.max = "0";
        slider.value = "0";
        slider.disabled = true;
      }
      if (prevBtn) prevBtn.disabled = true;
      if (nextBtn) nextBtn.disabled = true;
      nodesContainer.appendChild(el("div", "lane-empty", "No records in log."));
      inspector.appendChild(el("div", "lane-empty", "Select or load a log to inspect records."));
      return;
    }

    var idx = Math.max(0, Math.min(selectedIndex, timeline.length - 1));
    var current = timeline[idx];
    var lastEntry = timeline[timeline.length - 1];

    if (counter) {
      counter.textContent = "seq " + current.seq + " / " + lastEntry.seq + " (" + (idx + 1) + " of " + timeline.length + ")";
    }
    if (slider) {
      slider.disabled = false;
      slider.min = "0";
      slider.max = String(timeline.length - 1);
      slider.value = String(idx);
    }
    if (prevBtn) prevBtn.disabled = idx <= 0;
    if (nextBtn) nextBtn.disabled = idx >= timeline.length - 1;

    for (var i = 0; i < timeline.length; i += 1) {
      (function (entry, itemIdx) {
        var wrap = el("div", "chain-node-wrap");
        if (itemIdx > 0) {
          wrap.appendChild(el("span", "chain-link-glyph mono", "→"));
        }
        var cls = safeClassFor(model, entry, view);
        var nodeBtn = el("button", "chain-node " + cls);
        nodeBtn.type = "button";
        nodeBtn.setAttribute("role", "listitem");
        if (itemIdx === idx) nodeBtn.classList.add("is-selected");
        nodeBtn.appendChild(el("span", "chain-node__seq", "#" + entry.seq));
        nodeBtn.appendChild(el("span", "chain-node__type", entry.entryType || "—"));
        nodeBtn.addEventListener("click", function () {
          onSelectIndex(itemIdx);
        });
        wrap.appendChild(nodeBtn);
        nodesContainer.appendChild(wrap);

        if (animateChain) {
          var delaySec = Math.min(itemIdx * 0.018, 0.36);
          runMotion(
            wrap,
            {
              opacity: [0, 1],
              transform: ["translateY(6px) scale(0.96)", "translateY(0px) scale(1)"]
            },
            { duration: 0.24, delay: delaySec, ease: "easeOut" },
            reducedMotion
          );
        } else {
          wrap.style.opacity = "1";
          wrap.style.transform = "none";
        }
      })(timeline[i], i);
    }

    // Inspector for selected entry
    var head = el("div", "inspector-head");
    var titleText = "seq " + current.seq + " · " + (current.entryType || "entry") + " · " + (current.roleClass || current.role || "UNKNOWN");
    head.appendChild(el("div", "inspector-title mono", titleText));

    var badges = el("div", "inspector-badges");
    var sigText = "sig: " + (current.sigCheck || "—");
    var chainText = "chain: " + (current.chainCheck || "—");
    badges.appendChild(el("span", "check-pill mono " + checkBadgeClass(current.sigCheck, view), sigText));
    badges.appendChild(el("span", "check-pill mono " + checkBadgeClass(current.chainCheck, view), chainText));
    if (current.code) {
      badges.appendChild(el("span", "check-pill mono " + safeClassFor(model, current, view), current.code));
    }
    head.appendChild(badges);
    inspector.appendChild(head);

    var metaLine = el("div", "gate-detail mono",
      "role=" + (current.role || "—") +
      " · ts=" + (current.tsIso || String(current.tsMs || "—")) +
      " · state=" + (current.lineState || "—")
    );
    inspector.appendChild(metaLine);

    var hashes = el("div", "inspector-hashes");
    var prevBox = el("div", "hash-box");
    prevBox.appendChild(el("span", "hash-box__label", "prev_hash"));
    prevBox.appendChild(el("code", "hash-box__value mono", current.prevHash || "—"));
    hashes.appendChild(prevBox);

    var entryBox = el("div", "hash-box");
    entryBox.appendChild(el("span", "hash-box__label", "entry_hash"));
    entryBox.appendChild(el("code", "hash-box__value mono", current.entryHash || "—"));
    hashes.appendChild(entryBox);
    inspector.appendChild(hashes);

    var canonLabel = el("div", "subhead", "Canonical JSON (jcsDumps)");
    inspector.appendChild(canonLabel);

    var canonicalText = current.canonicalJson;
    if (!canonicalText && current.raw !== undefined) {
      if (global.QORHUB_VERIFIER && typeof global.QORHUB_VERIFIER.jcsDumps === "function") {
        try {
          canonicalText = global.QORHUB_VERIFIER.jcsDumps(current.raw);
        } catch (_err) {
          canonicalText = JSON.stringify(current.raw);
        }
      } else {
        canonicalText = JSON.stringify(current.raw);
      }
    }
    var pre = el("pre", "canonical-pre mono", canonicalText || "—");
    inspector.appendChild(pre);
  }

  function formatMetricCell(td, val) {
    if (val === undefined || val === null || val === "" || val === "UNMEASURED") {
      td.appendChild(el("span", "health-unmeasured mono", "UNMEASURED"));
      return;
    }
    td.textContent = String(val);
  }

  function normalizePackages(statusData) {
    if (!statusData) return [];
    var pkgs = statusData.packages;
    if (Array.isArray(pkgs)) return pkgs;
    if (pkgs && typeof pkgs === "object") {
      var list = [];
      var keys = Object.keys(pkgs);
      for (var i = 0; i < keys.length; i += 1) {
        var k = keys[i];
        var entry = pkgs[k] && typeof pkgs[k] === "object" ? pkgs[k] : {};
        list.push({
          name: entry.name || entry.package || k,
          ran: entry.ran,
          passed: entry.passed,
          failed: entry.failed,
          errors: entry.errors,
          skipped: entry.skipped,
          duration_s: entry.duration_s,
          failing_test: entry.failing_test,
          error_class: entry.error_class,
          failure_note: entry.failure_note,
          note: entry.note
        });
      }
      return list;
    }
    return [];
  }

  function renderPackageHealth(statusData) {
    var badges = document.getElementById("statusMetaBadges");
    var body = document.getElementById("packageHealthBody");
    if (!badges || !body) return;

    clearNode(badges);
    clearNode(body);

    var lastUpdated = (statusData && (statusData.last_updated || statusData.lastUpdated)) || "UNMEASURED";
    var commitSha = (statusData && (statusData.measured_at_commit || statusData.measuredAtCommit)) || "UNMEASURED";
    var hostName = (statusData && statusData.host) || "UNKNOWN";

    var hostPill = el("span", "badge-neutral mono", "host: " + hostName + " · snapshot (not current main)");
    var updPill = el("span", "badge-neutral mono", "last_updated: " + lastUpdated);
    var cmtPill = el("span", "badge-neutral mono", "measured_at_commit: " + (commitSha === "UNMEASURED" ? "UNMEASURED" : shortHex(commitSha, 10, 0)));
    if (commitSha !== "UNMEASURED") cmtPill.title = commitSha;
    badges.appendChild(hostPill);
    badges.appendChild(updPill);
    badges.appendChild(cmtPill);

    var packages = normalizePackages(statusData);
    if (!statusData || packages.length === 0) {
      body.appendChild(el("div", "health-fallback mono", "Package health snapshot not loaded or UNMEASURED (status.js absent or empty)."));
      return;
    }

    var wrap = el("div", "health-table-wrap");
    var table = el("table", "health-table");
    var thead = el("thead");
    var headRow = el("tr");
    var headers = [
      { text: "Package", num: false },
      { text: "ran", num: true },
      { text: "passed", num: true },
      { text: "failed", num: true },
      { text: "errors", num: true },
      { text: "skipped", num: true },
      { text: "duration_s", num: true },
      { text: "Notes", num: false }
    ];
    for (var h = 0; h < headers.length; h += 1) {
      headRow.appendChild(el("th", headers[h].num ? "num" : null, headers[h].text));
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    var tbody = el("tbody");
    for (var i = 0; i < packages.length; i += 1) {
      var pkg = packages[i] || {};
      var failCount = Number(pkg.failed);
      var errCount = Number(pkg.errors);
      var hasFailure = (Number.isFinite(failCount) && failCount > 0) || (Number.isFinite(errCount) && errCount > 0);
      var tr = el("tr", hasFailure ? "health-row--failed" : null);

      var tdName = el("td", "mono");
      tdName.setAttribute("data-label", "Package");
      if (hasFailure) {
        var pkgWrap = el("span", "health-pkg-wrap");
        pkgWrap.appendChild(el("span", null, pkg.name || pkg.package || "—"));
        pkgWrap.appendChild(el("span", "health-fail-pill is-failed mono", "FAIL"));
        tdName.appendChild(pkgWrap);
      } else {
        tdName.textContent = pkg.name || pkg.package || "—";
      }
      tr.appendChild(tdName);

      var fields = ["ran", "passed", "failed", "errors", "skipped", "duration_s"];
      for (var f = 0; f < fields.length; f += 1) {
        var fieldName = fields[f];
        var td = el("td", "num mono");
        td.setAttribute("data-label", fieldName);
        var val = pkg[fieldName];
        if ((fieldName === "failed" && Number.isFinite(failCount) && failCount > 0) ||
            (fieldName === "errors" && Number.isFinite(errCount) && errCount > 0)) {
          td.appendChild(el("span", "health-fail-count is-failed mono", String(val)));
        } else {
          formatMetricCell(td, val);
        }
        tr.appendChild(td);
      }

      var noteText = hasFailure
        ? (pkg.failure_note || "cause not yet identified (Linux 9/9; known setUpClass flake under parallel load)")
        : (pkg.note || "—");
      var tdNote = el("td", hasFailure ? "health-note-cell" : "health-note-cell health-note-cell--muted", noteText);
      tdNote.setAttribute("data-label", "Notes");
      tr.appendChild(tdNote);

      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);
  }

  function renderAll(state, callbacks) {
    var model = global.QORHUB_CONSOLE_MODEL;
    var view = state.view;
    stopActiveAnimations();

    renderSamplePicker(
      document.getElementById("samplePicker"),
      state.samples,
      state.activeSampleId,
      state.isSample,
      callbacks.onSelectSample
    );

    renderHeaderMeta(view);
    renderContractPanel(view, global.QORHUB_CONSOLE_CONTRACT);
    renderGatePanel(view, model, callbacks.onSelectSeq);
    renderRunMap(view, model, state.selectedSeq, state.reducedMotion, callbacks.onSelectSeq);
    renderOwnerApprovals(view, model);
    renderTimeline(
      view,
      model,
      state.selectedIndex,
      state.reducedMotion,
      Boolean(state.animateChain),
      callbacks.onSelectIndex
    );
    renderPackageHealth(global.QORHUB_CONSOLE_STATUS);
  }

  global.QORHUB_CONSOLE_RENDER = {
    renderAll: renderAll,
    renderTimeline: renderTimeline,
    renderRunMap: renderRunMap,
    renderPackageHealth: renderPackageHealth,
    stopActiveAnimations: stopActiveAnimations
  };
})(window);
