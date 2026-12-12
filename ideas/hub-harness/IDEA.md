---
title: Hub-integrated agent harness
tags: [ideas, hub, harness]
---

# Hub-integrated agent harness

**Hold:** no building until after the Halo deadline (December 10, 2026). It becomes a task only on Con's word.

Author: QorVolution (for Con, 2026-12-04, America/Chicago)
Status: IDEA

## Problem it solves

A forked DeepSeek Harness can already run open-weight and fine-tuned models on a self-hosted box. It does not sign every step, and it does not stop on the risky ones that already need Con's typed word in the hub: reading keys or secrets, spend, push or merge, posting, and sending footage outside. In [@Rasmic's post](https://x.com/rasmic/status/2128903728140874126), the agent was shown hunting config files for `LITELLM_MASTER_KEY` on its own.

## Proposal

A thin adapter around any harness (DeepSeek's, Antigravity, or Devin), not a rewrite. The hub stays the referee.

- Every step (think, command, file read, tool call) is appended to the hub's signed Ed25519 ledger, so a session can be replayed and checked for tampering.
- HARD_STOP gates need Con's typed word for reading keys or secrets, spend, push or merge, posting, and sending footage outside.
- Models stay swappable through LiteLLM or a similar OpenAI-compatible gateway, so Gemini, Grok, a local open model on MyTurn, or Con's fine-tuned Gemma can plug in. Use only LiteLLM's MIT core, not the commercial `enterprise/` directory.

What's novel: DeepSeek already logs and sandboxes, but I did not find a signed Ed25519 ledger in the docs I read, and it does not require Con's typed word for those risky steps.

## License findings (read-only, 2026-12-04, America/Chicago)

**DeepSeek Harness** is [deepseek-ai/deepseek-harness](https://github.com/deepseek-ai/deepseek-harness). First-party license is MIT (SPDX: MIT): [LICENSE](https://github.com/deepseek-ai/deepseek-harness/blob/master/LICENSE). Last release found: `0.2.3-alpha.3` on 2026-11-28, 5:40 AM CT. Developer preview with expected breaking changes. Public issues and pull requests are off; feedback is through Discussions.

Direct dependencies in [THIRD_PARTY_NOTICES.md](https://github.com/deepseek-ai/deepseek-harness/blob/master/THIRD_PARTY_NOTICES.md): no GPL or AGPL listed. Flags: ISC on eight runtime packages; MPL-2.0 on `@deepseek-ai/libreoffice-kit` (not on the Apache/MIT/BSD list); `@anthropic-ai/claude-agent-sdk` under Anthropic Commercial Terms (whether a default install always bundles it is UNKNOWN). LGPL-3.0-only and MPL-2.0 development tools are disclosed as not shipped. Transitive npm closure: UNKNOWN.

**LiteLLM:** core (everything outside `litellm/enterprise/`) is MIT: [LICENSE](https://github.com/BerriAI/litellm/blob/main/LICENSE). The `enterprise/` directory is commercial and needs a paid seat for production: [enterprise/LICENSE.md](https://github.com/BerriAI/litellm/blob/main/litellm/enterprise/LICENSE.md).

## What the DeepSeek harness already does

A plugin agent runtime (Cordis) with Web, headless, SDK, and ACP profiles. Shipped tools include bash, filesystem read/write/edit, search, web fetch, MCP, plugins, subagents, and an experimental browser. Sandbox modes: `read-only`, `workspace-write`, `danger-full-access`. Permission presets bundle a mode with an approval policy (`workspace-write` plus `ask`, or `danger-full-access` plus `never`). Sessions have a durable, replayable log. Official docs support custom OpenAI-compatible gateways, so a LiteLLM proxy can be pointed at without a first-party plugin.

$0, read-only research. No installs. No building until after December 10, 2026.
