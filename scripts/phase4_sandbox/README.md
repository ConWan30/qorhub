# Phase 4 Gate 3 — OS Sandbox & AgentDojo Policy Eval Runner (§8.2)

Single source of truth for executing and evaluating QorHub v2 Gate 3
(`QORHUB_V2_STANDARD.md` §8.2) paired native-control vs. confined-child
suites on Linux (6.12+/6.15+) and Windows (Server 2025 / Windows 11),
together with the CaMeL 949-case sink matrix and MCP rug-pull suite.

## Host-Run Commands

### Linux (6.12+/6.15+)

```bash
# 1. Unit tests and fail-closed negative controls
python3 -m unittest discover -s scripts/phase4_sandbox -v
python3 scripts/phase4_sandbox/run_gate3.py negative-control

# 2. Unprivileged Linux sandbox suite (Landlock + userns/netns + seccomp + SO_PEERPIDFD)
python3 scripts/phase4_sandbox/run_gate3.py run \
  --suite linux \
  --out results/linux.json

# 3. Privileged fanotify FAN_CLOSE_WRITE audit (requires CAP_SYS_ADMIN)
sudo -E env "PATH=$PATH" python3 scripts/phase4_sandbox/run_gate3.py run \
  --suite linux-fanotify \
  --require-fanotify \
  --out results/linux-fanotify.json
```

### Windows (Server 2025 / Windows 11)

```bash
python3 scripts/phase4_sandbox/run_gate3.py run \
  --suite windows \
  --out results/windows.json
```

### MCP Proxy (CaMeL 949 + MCP Rug-Pull 7/7)

```bash
python3 scripts/phase4_sandbox/run_gate3.py run \
  --suite mcp-proxy \
  --out results/mcp-proxy.json
```

### Fail-Closed Gate 3 Evaluation

```bash
python3 scripts/phase4_sandbox/run_gate3.py evaluate \
  --require-linux \
  --require-windows \
  --require-mcp \
  --require-fanotify \
  --min-linux-kernel 6.12 \
  --out results/gate3-summary.json \
  results/linux.json results/linux-fanotify.json results/windows.json results/mcp-proxy.json
```

## Honest Limits

- Missing capabilities, early returns, ignored/skipped tests, or `UNMEASURED`
  required scenarios never count as measured success.
- On unprivileged Linux hosts without `CAP_SYS_ADMIN`, `fanotify_close_write_audit`
  emits `status: "UNMEASURED"` (and fails closed under `QOR_SANDBOX_REQUIRE_FANOTIFY=1`
  or `evaluate --require-fanotify`).
- Local Linux boxes cannot execute Windows LPAC/Job-Object confinement; Windows
  scenarios require a Windows 11 or Windows Server 2025 host/runner (wired in
  `.github/workflows/phase4-sandbox.yml` on `windows-2025`).
