/* QorHub Data-Driven Origin Platform Map (T-0109)
 * Classic end-of-body script (zero fetch, zero URLs, zero trademarked logo assets).
 * Mirrors platforms.json so runtime updates to QORHUB_PLATFORMS.platforms apply with
 * zero code changes. Exact actor ID matching only (zero prefix heuristics); any
 * unmapped actor resolves strictly to UNKNOWN.
 */
(function () {
  "use strict";

  var PLATFORMS = [
    {
      id: "antigravity",
      name: "Antigravity",
      subtitle: "IDE Build & Verification Agents",
      accent: "#a78bfa",
      accent_bg: "rgba(167, 139, 250, 0.14)",
      icon: "antigravity",
      actors: ["AG-MAIN", "AG-SCOUT"]
    },
    {
      id: "devin-desktop",
      name: "Devin desktop",
      subtitle: "Desktop Autonomous Specialist Workers",
      accent: "#2dd4bf",
      accent_bg: "rgba(45, 212, 191, 0.14)",
      icon: "devin",
      actors: [
        "DEVIN-MAIN",
        "DEVIN-SCOUT",
        "DEVIN-DATA",
        "DEVIN-BACKUP",
        "DEVIN-PRODUCT",
        "DEVIN-TOOLS",
        "DEVIN-COS",
        "DEVIN-WRITER"
      ]
    },
    {
      id: "grok-bot",
      name: "Grok Bot",
      subtitle: "QorVolution Hub & Specialist Bots",
      accent: "#e879f9",
      accent_bg: "rgba(232, 121, 249, 0.14)",
      icon: "grok",
      hub_actor: "QorVolution",
      actors: ["QorVolution", "QorEng", "QorProof", "QorData"]
    },
    {
      id: "con-gate",
      name: "Con",
      subtitle: "Human Operator Gate (Explicit Approvals)",
      accent: "#fb923c",
      accent_bg: "rgba(251, 146, 60, 0.15)",
      icon: "con",
      actors: ["Con"]
    },
    {
      id: "unknown",
      name: "UNKNOWN",
      subtitle: "Other / Unmapped Platform (Data-Extensible)",
      accent: "#94a3b8",
      accent_bg: "rgba(148, 163, 184, 0.14)",
      icon: "unknown",
      is_fallback: true,
      actors: []
    }
  ];

  var MOCK_HANDOFF_DEMO = {
    is_mock_unsigned: true,
    label: "MOCK DEMO ONLY · UNSIGNED · NOT A VERIFIED LOG",
    steps: [
      { seq: 0, actor: "QorVolution", action: "task_open · dispatch & caps" },
      { seq: 1, actor: "AG-MAIN", action: "build_commit · offline UI patch" },
      { seq: 2, actor: "AG-SCOUT", action: "review_commit · clean parity check" },
      { seq: 3, actor: "DEVIN-DATA", action: "blast_radius · diff metrics" },
      { seq: 4, actor: "QorProof", action: "gate_decision · adversarial check" },
      { seq: 5, actor: "Con", action: "human_gate · explicit go" },
      { seq: 6, actor: "RUNNER", action: "unmapped EXAMPLE role -> UNKNOWN" }
    ]
  };

  /* Simple geometric SVG icons drawn locally without trademarked brand logos */
  var ICONS = {
    antigravity:
      '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<polygon points="8,2 14,13 2,13" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/>' +
      '<circle cx="8" cy="9.5" r="1.5" fill="currentColor"/></svg>',
    devin:
      '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<rect x="2" y="3" width="12" height="9" rx="2" stroke="currentColor" stroke-width="1.5"/>' +
      '<path d="M5 14H11" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
    grok:
      '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<circle cx="8" cy="8" r="2.2" fill="currentColor"/>' +
      '<circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.4" stroke-dasharray="3 2"/></svg>',
    con:
      '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<circle cx="8" cy="5.5" r="2.5" stroke="currentColor" stroke-width="1.5"/>' +
      '<path d="M3 13.5C3.8 11 5.6 10 8 10C10.4 10 12.2 11 13 13.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
    unknown:
      '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<circle cx="8" cy="8" r="5.8" stroke="currentColor" stroke-width="1.4" stroke-dasharray="2.5 2"/>' +
      '<path d="M6.5 6.2C6.5 5.3 7.1 4.7 8 4.7C8.9 4.7 9.5 5.3 9.5 6.1C9.5 7 8 7.3 8 8.6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>' +
      '<circle cx="8" cy="11.2" r="0.9" fill="currentColor"/></svg>'
  };

  function getFallbackPlatform() {
    var list = api.platforms || PLATFORMS;
    for (var i = 0; i < list.length; i += 1) {
      if (list[i] && list[i].is_fallback) return list[i];
    }
    return {
      id: "unknown",
      name: "UNKNOWN",
      subtitle: "Other / Unmapped Platform",
      accent: "#94a3b8",
      accent_bg: "rgba(148, 163, 184, 0.14)",
      icon: "unknown",
      is_fallback: true,
      actors: []
    };
  }

  function resolveActor(actorId) {
    var list = api.platforms || PLATFORMS;
    if (typeof actorId === "string" && actorId.length > 0) {
      for (var i = 0; i < list.length; i += 1) {
        var p = list[i];
        if (!p || !Array.isArray(p.actors)) continue;
        for (var j = 0; j < p.actors.length; j += 1) {
          if (p.actors[j] === actorId) return p;
        }
      }
    }
    return getFallbackPlatform();
  }

  function getPlatformById(platformId) {
    var list = api.platforms || PLATFORMS;
    for (var i = 0; i < list.length; i += 1) {
      if (list[i] && list[i].id === platformId) return list[i];
    }
    return getFallbackPlatform();
  }

  function getIconSvg(iconKey) {
    return ICONS[iconKey] || ICONS.unknown;
  }

  var api = {
    schema_version: "qorhub.platforms.v0.1",
    platforms: PLATFORMS,
    mock_handoff_demo: MOCK_HANDOFF_DEMO,
    resolveActor: resolveActor,
    getPlatformById: getPlatformById,
    getFallbackPlatform: getFallbackPlatform,
    getIconSvg: getIconSvg
  };

  window.QORHUB_PLATFORMS = api;
})();
