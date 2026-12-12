/* QorHub Offline Console View Model
 * Pure JS, zero DOM access, classic non-module IIFE.
 * Delegates cryptographic replay and JCS canonicalization to window.QORHUB_VERIFIER.
 */
(function () {
  "use strict";

  var ROLE_ORDER = [
    "BROKER",
    "GATE",
    "RUNNER",
    "MANAGER",
    "TEST_AUTHOR",
    "BUILDER",
    "REVIEWER",
    "ARBITER"
  ];

  var DEFAULT_EXAMPLE_TRUST_ROOT_PIN =
    "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd";

  var utf8Decoder = new TextDecoder("utf-8", { fatal: false });

  function getVerifier() {
    var v = typeof window !== "undefined" ? window.QORHUB_VERIFIER : null;
    if (!v || typeof v.checkLogBytes !== "function") {
      throw new Error("window.QORHUB_VERIFIER is required");
    }
    return v;
  }

  function resolveExamplePin(verifier) {
    var raw = (verifier && verifier.DEFAULT_EXAMPLE_TRUST_ROOT_PIN) || DEFAULT_EXAMPLE_TRUST_ROOT_PIN;
    return String(raw).trim().toLowerCase();
  }

  function splitRawLines(logBytes) {
    if (!logBytes || logBytes.length === 0) return [];
    var end = logBytes[logBytes.length - 1] === 0x0a ? logBytes.length - 1 : logBytes.length;
    var lines = [];
    var start = 0;
    for (var i = 0; i < end; i += 1) {
      if (logBytes[i] === 0x0a) {
        lines.push(logBytes.subarray(start, i));
        start = i + 1;
      }
    }
    lines.push(logBytes.subarray(start, end));
    return lines;
  }

  function shortenKeyId(keyId) {
    if (typeof keyId !== "string" || !keyId) return "";
    if (keyId.indexOf("ed25519:") === 0) {
      var hex = keyId.slice(8);
      if (hex.length > 12) {
        return "ed25519:" + hex.slice(0, 8) + "\u2026" + hex.slice(-4);
      }
      return keyId;
    }
    if (keyId.length > 16) {
      return keyId.slice(0, 8) + "\u2026" + keyId.slice(-4);
    }
    return keyId;
  }

  function formatTsIso(tsMs) {
    if (typeof tsMs !== "number" || !Number.isFinite(tsMs)) return "";
    try {
      var d = new Date(tsMs);
      if (isNaN(d.getTime())) return "";
      return d.toISOString();
    } catch (_e) {
      return "";
    }
  }

  function isPlainObject(val) {
    return val !== null && typeof val === "object" && !Array.isArray(val);
  }

  function extractStopCode(report) {
    if (report && report.reject && report.reject.code) {
      return report.reject.code;
    }
    var tasks = (report && Array.isArray(report.tasks)) ? report.tasks : [];
    for (var ti = 0; ti < tasks.length; ti += 1) {
      var codes = tasks[ti] && Array.isArray(tasks[ti].codes) ? tasks[ti].codes : [];
      for (var ci = 0; ci < codes.length; ci += 1) {
        if (codes[ci]) return codes[ci];
      }
    }
    var holds = (report && Array.isArray(report.hold_details)) ? report.hold_details : [];
    for (var hi = 0; hi < holds.length; hi += 1) {
      var h = holds[hi];
      if (h && (h.rule_code || h.code)) {
        return h.rule_code || h.code;
      }
    }
    return null;
  }

  function extractStopSeq(report, isAccept) {
    if (report && report.first_bad_seq != null) {
      return report.first_bad_seq;
    }
    if (!isAccept && report && Array.isArray(report.hold_details) && report.hold_details.length > 0) {
      var headHold = report.hold_details[0];
      if (headHold && headHold.seq != null) {
        return headHold.seq;
      }
    }
    return null;
  }

  function readContractMeta() {
    var c = (typeof window !== "undefined" && window.QORHUB_CONSOLE_CONTRACT)
      ? window.QORHUB_CONSOLE_CONTRACT
      : {};
    return {
      id: c.package || "qorhub-contract",
      schema: c.schema || "",
      treeSha: c.tree_sha || "",
      vectorsDigest: c.vectors_digest || "",
      logPin: null,
      pinStatus: "NOT PRESENT (v0.5 log) \u2014 not checked"
    };
  }

  function assertNoPassOnNonAccept(isAccept, hops, timeline, ownerApprovals) {
    if (isAccept) return;
    var groups = [
      { name: "hops", items: hops },
      { name: "timeline", items: timeline },
      { name: "ownerApprovals", items: ownerApprovals }
    ];
    for (var g = 0; g < groups.length; g += 1) {
      var list = groups[g].items || [];
      for (var i = 0; i < list.length; i += 1) {
        if (list[i] && list[i].style === "pass") {
          throw new Error(
            "Invariant violation: non-ACCEPT run emitted pass style in " + groups[g].name + "[" + i + "]"
          );
        }
      }
    }
  }

  function buildRunView(input) {
    var opts = input || {};
    var verifier = getVerifier();
    var bytes = opts.logBytes instanceof Uint8Array
      ? opts.logBytes
      : new Uint8Array(opts.logBytes || []);
    var pin = typeof opts.trustRootPin === "string" ? opts.trustRootPin : "";
    var normalizedPin = pin.trim().toLowerCase();
    var usingExamplePin = normalizedPin === resolveExamplePin(verifier);
    var label = opts.label != null ? String(opts.label) : "";
    var isSample = Boolean(opts.isSample);
    var source = opts.source != null ? String(opts.source) : "";

    var res = verifier.checkLogBytes(bytes, {
      trustRootPin: pin,
      mode: "v0.5-canonical"
    });
    var report = res.report;
    var verdict = report.verdict;
    var exitCode = typeof report.exit_code === "number" ? report.exit_code : res.exit_code;
    var isAccept = verdict === "ACCEPT";
    var runStyle = isAccept ? "pass" : "stopped";
    var stopCode = extractStopCode(report);
    var stopSeq = extractStopSeq(report, isAccept);
    var logHead = report.log_head || null;

    var trustedEntries = Array.isArray(res.trusted_entries) ? res.trusted_entries : [];
    var trustedHashes = Array.isArray(res.trusted_hashes) ? res.trusted_hashes : [];
    var firstBadSeq = report.first_bad_seq != null ? report.first_bad_seq : null;

    var roles = [];
    var roleToClass = {};
    var keyIdToClass = {};
    if (
      trustedEntries.length > 0 &&
      trustedEntries[0] &&
      trustedEntries[0].entry_type === "trust_root" &&
      trustedEntries[0].body &&
      Array.isArray(trustedEntries[0].body.roles)
    ) {
      var rootRoles = trustedEntries[0].body.roles;
      for (var ri = 0; ri < rootRoles.length; ri += 1) {
        var rr = rootRoles[ri];
        if (!rr) continue;
        var clsName = rr.class || "OTHER";
        roles.push({
          role: rr.role || "",
          class: clsName,
          key_id: rr.key_id || "",
          vendor: rr.vendor || ""
        });
        if (rr.role) roleToClass[rr.role] = clsName;
        if (rr.key_id) keyIdToClass[rr.key_id] = clsName;
      }
    }

    function resolveRoleClass(obj) {
      if (!obj) return "OTHER";
      if (obj.role && Object.prototype.hasOwnProperty.call(roleToClass, obj.role)) {
        return roleToClass[obj.role];
      }
      if (obj.key_id && Object.prototype.hasOwnProperty.call(keyIdToClass, obj.key_id)) {
        return keyIdToClass[obj.key_id];
      }
      return "OTHER";
    }

    var holdBySeq = {};
    var holdDetails = Array.isArray(report.hold_details) ? report.hold_details : [];
    for (var hi = 0; hi < holdDetails.length; hi += 1) {
      var hd = holdDetails[hi];
      if (hd && hd.seq != null && !Object.prototype.hasOwnProperty.call(holdBySeq, hd.seq)) {
        holdBySeq[hd.seq] = hd.rule_code || hd.code || null;
      }
    }

    var rawLines = splitRawLines(bytes);
    var timeline = [];
    var hops = [];
    var ownerApprovals = [];

    for (var idx = 0; idx < rawLines.length; idx += 1) {
      var rawLineBytes = rawLines[idx];
      var rawText = utf8Decoder.decode(rawLineBytes);

      var parsedObj = null;
      if (idx < trustedEntries.length) {
        parsedObj = trustedEntries[idx];
      } else {
        try {
          var cand = JSON.parse(rawText);
          if (isPlainObject(cand)) parsedObj = cand;
        } catch (_e) {
          parsedObj = null;
        }
      }

      var lineState;
      var sigCheck;
      var chainCheck;
      var lineCode = null;

      if (firstBadSeq === null || idx < firstBadSeq) {
        lineState = "intact";
        sigCheck = "pass";
        chainCheck = "pass";
        if (Object.prototype.hasOwnProperty.call(holdBySeq, idx)) {
          lineCode = holdBySeq[idx];
        }
      } else if (idx === firstBadSeq) {
        lineState = "failed";
        lineCode = (report.reject && report.reject.code) || stopCode || null;
        if (lineCode === "BAD_SIGNATURE" || lineCode === "ED25519_PRECHECK") {
          sigCheck = "fail";
          chainCheck = "pass";
        } else {
          sigCheck = "untrusted";
          chainCheck = "fail";
        }
      } else {
        lineState = "untrusted";
        sigCheck = "untrusted";
        chainCheck = "untrusted";
      }

      var style = (isAccept && lineState === "intact") ? "pass" : lineState;

      var canonicalJson = "";
      if (parsedObj) {
        try {
          canonicalJson = verifier.jcsDumps(parsedObj);
        } catch (_e2) {
          canonicalJson = "";
        }
      }

      var entryHash = idx < trustedHashes.length
        ? trustedHashes[idx]
        : verifier.sha256Hex(rawLineBytes);

      var seq = (parsedObj && typeof parsedObj.seq === "number" && Number.isInteger(parsedObj.seq))
        ? parsedObj.seq
        : idx;

      var entryType = (parsedObj && typeof parsedObj.entry_type === "string")
        ? parsedObj.entry_type
        : ((idx === firstBadSeq && res.bad_line_meta && res.bad_line_meta.preview_entry_type) || "unknown");

      var role = (parsedObj && typeof parsedObj.role === "string") ? parsedObj.role : "";
      var roleClass = resolveRoleClass(parsedObj);
      var keyId = (parsedObj && typeof parsedObj.key_id === "string") ? parsedObj.key_id : "";
      var keyShort = shortenKeyId(keyId);
      var tsMs = (parsedObj && typeof parsedObj.ts_ms === "number" && Number.isFinite(parsedObj.ts_ms))
        ? parsedObj.ts_ms
        : null;
      var tsIso = formatTsIso(tsMs);
      var prevHash = (parsedObj && typeof parsedObj.prev_hash === "string") ? parsedObj.prev_hash : "";

      timeline.push({
        seq: seq,
        lineIndex: idx,
        entryType: entryType,
        role: role,
        roleClass: roleClass,
        keyId: keyId,
        keyShort: keyShort,
        tsMs: tsMs,
        tsIso: tsIso,
        raw: rawText,
        canonicalJson: canonicalJson,
        prevHash: prevHash,
        entryHash: entryHash,
        sigCheck: sigCheck,
        chainCheck: chainCheck,
        lineState: lineState,
        style: style,
        code: lineCode
      });

      hops.push({
        seq: seq,
        entryType: entryType,
        role: role,
        roleClass: roleClass,
        keyId: keyId,
        keyShort: keyShort,
        tsMs: tsMs,
        tsIso: tsIso,
        lineState: lineState,
        style: style,
        code: lineCode
      });

      if (entryType === "approval") {
        var credId = (parsedObj && parsedObj.body && parsedObj.body.webauthn && parsedObj.body.webauthn.credential_id)
          ? parsedObj.body.webauthn.credential_id
          : "";
        var action = (parsedObj && parsedObj.body && parsedObj.body.fields && parsedObj.body.fields.action)
          ? parsedObj.body.fields.action
          : "";
        var hasSeqHold = Object.prototype.hasOwnProperty.call(holdBySeq, seq);
        if (lineState === "failed" || hasSeqHold) {
          var failCode = lineCode || holdBySeq[seq] || stopCode || "REJECT";
          ownerApprovals.push({
            seq: seq,
            state: "failed-check",
            style: "failed",
            note: "Approval check failed (" + failCode + ")"
          });
        } else if (lineState === "untrusted") {
          ownerApprovals.push({
            seq: seq,
            state: "untrusted",
            style: "untrusted",
            note: "Approval entry unverified after stopped entry"
          });
        } else {
          var detailParts = [];
          if (credId) detailParts.push("credential " + credId);
          if (action) detailParts.push("action " + action);
          var detailSuffix = detailParts.length > 0 ? " (" + detailParts.join(", ") + ")" : "";
          ownerApprovals.push({
            seq: seq,
            state: "recorded",
            style: isAccept ? "pass" : "intact",
            note: "Owner approval recorded" + detailSuffix
          });
        }
      }
    }

    if (ownerApprovals.length === 0 && !isAccept) {
      ownerApprovals.push({
        seq: null,
        state: "waiting-on-con",
        style: "stopped",
        note: "Waiting on Con (owner)"
      });
    }

    var laneMap = {};
    var laneOrder = ROLE_ORDER.slice();
    for (var li = 0; li < laneOrder.length; li += 1) {
      laneMap[laneOrder[li]] = [];
    }
    for (var hi2 = 0; hi2 < hops.length; hi2 += 1) {
      var hop = hops[hi2];
      if (!Object.prototype.hasOwnProperty.call(laneMap, hop.roleClass)) {
        laneMap[hop.roleClass] = [];
        laneOrder.push(hop.roleClass);
      }
      laneMap[hop.roleClass].push(hop);
    }
    var lanes = [];
    for (var lo = 0; lo < laneOrder.length; lo += 1) {
      lanes.push({
        roleClass: laneOrder[lo],
        hops: laneMap[laneOrder[lo]]
      });
    }

    var handoffs = [];
    for (var hf = 0; hf < hops.length - 1; hf += 1) {
      handoffs.push({
        fromSeq: hops[hf].seq,
        toSeq: hops[hf + 1].seq,
        fromClass: hops[hf].roleClass,
        toClass: hops[hf + 1].roleClass,
        crossClass: hops[hf].roleClass !== hops[hf + 1].roleClass
      });
    }

    assertNoPassOnNonAccept(isAccept, hops, timeline, ownerApprovals);

    return {
      label: label,
      isSample: isSample,
      source: source,
      trustRootPin: normalizedPin,
      usingExamplePin: usingExamplePin,
      verdict: verdict,
      exitCode: exitCode,
      isAccept: isAccept,
      runStyle: runStyle,
      stopCode: stopCode,
      stopSeq: stopSeq,
      logHead: logHead,
      roles: roles,
      lanes: lanes,
      hops: hops,
      handoffs: handoffs,
      ownerApprovals: ownerApprovals,
      timeline: timeline,
      contract: readContractMeta(),
      report: report
    };
  }

  function classFor(item, view) {
    var rawStyle = "stopped";
    if (typeof item === "string") {
      rawStyle = item;
    } else if (item && typeof item === "object") {
      if (typeof item.style === "string") rawStyle = item.style;
      else if (typeof item.runStyle === "string") rawStyle = item.runStyle;
      else if (typeof item.lineState === "string") rawStyle = item.lineState;
    } else if (view && typeof view.runStyle === "string") {
      rawStyle = view.runStyle;
    }

    if (rawStyle === "pass") {
      if (!view || view.isAccept !== true) {
        throw new Error("Invariant violation: classFor refused is-pass on non-ACCEPT view");
      }
      return "is-pass";
    }
    if (rawStyle === "intact") return "is-intact";
    if (rawStyle === "failed") return "is-failed";
    if (rawStyle === "untrusted") return "is-untrusted";
    return "is-stopped";
  }

  if (typeof window !== "undefined") {
    var exportedExamplePin = resolveExamplePin(window.QORHUB_VERIFIER);
    window.QORHUB_CONSOLE_MODEL = {
      ROLE_ORDER: ROLE_ORDER,
      DEFAULT_EXAMPLE_TRUST_ROOT_PIN: exportedExamplePin,
      buildRunView: buildRunView,
      classFor: classFor
    };
  }
})();
