import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(HERE, "..", "bin", "qorhub-mcp.mjs");

const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "qorhub-mcp-test-"));

test.after(() => {
  fs.rmSync(cacheDir, { recursive: true, force: true });
});

test("1. cache miss downloads release archive, checks SHA-256, caches, and prints --version", () => {
  const res = spawnSync(process.execPath, [BIN, "--version"], {
    env: { ...process.env, QORHUB_MCP_CACHE_DIR: cacheDir },
    encoding: "utf8",
    timeout: 60000
  });
  assert.equal(res.status, 0, "expected exit 0, stderr=" + res.stderr);
  assert.match(res.stdout, /qor-inspector-mcp/i, "stdout should contain binary version");
  assert.match(res.stderr, /Downloading /i, "stderr should log download on cache miss");
  assert.match(res.stderr, /SHA-256 matched/i, "stderr should log SHA-256 match");

  const expectedBin = process.platform === "win32" ? "qor-inspector-mcp.exe" : "qor-inspector-mcp";
  assert.equal(fs.existsSync(path.join(cacheDir, expectedBin)), true, "cached binary must exist");
});

test("2. cache hit runs cached binary immediately without re-downloading", () => {
  const res = spawnSync(process.execPath, [BIN, "--version"], {
    env: { ...process.env, QORHUB_MCP_CACHE_DIR: cacheDir },
    encoding: "utf8",
    timeout: 15000
  });
  assert.equal(res.status, 0, "expected exit 0, stderr=" + res.stderr);
  assert.match(res.stdout, /qor-inspector-mcp/i);
  assert.equal(/Downloading /i.test(res.stderr), false, "cache hit must not re-download");
});

test("3. MCP stdio initialize + tools/list returns the 3 read-only tools with zero stdout pollution", async () => {
  const child = spawn(process.execPath, [BIN], {
    env: { ...process.env, QORHUB_MCP_CACHE_DIR: cacheDir },
    stdio: ["pipe", "pipe", "pipe"]
  });

  let buffer = "";
  let stderrText = "";

  child.stderr.on("data", (chunk) => {
    stderrText += chunk.toString("utf8");
  });

  const done = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("Timed out waiting for MCP tools/list response; stderr=" + stderrText));
    }, 15000);

    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;
        // Every non-empty stdout line must be valid JSON-RPC (zero pollution).
        const msg = JSON.parse(line);
        if (msg.id === 2) {
          clearTimeout(timer);
          resolve(msg);
        }
      }
    });

    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  child.stdin.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "qorhub-mcp-smoke-test", version: "1.0.0" }
      }
    }) + "\n"
  );
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");

  const listResp = await done;
  child.stdin.end();
  child.kill("SIGTERM");

  const toolNames = (listResp.result?.tools || []).map((t) => t.name).sort();
  assert.deepEqual(toolNames, [
    "explain_check_ids",
    "inspect_bundle_v2",
    "list_failure_classes"
  ]);
});

test("4. mismatched checksum fails closed without extracting or executing", async () => {
  const badCacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "qorhub-mcp-badsum-"));
  const fakeArchive = Buffer.from("not-a-real-release-archive");
  const wrongDigest = crypto.createHash("sha256").update("different-bytes").digest("hex");

  const assetName =
    process.platform === "linux" && process.arch === "x64"
      ? "qor-inspector-mcp-linux-x86_64.tar.gz"
      : process.platform === "darwin" && process.arch === "arm64"
        ? "qor-inspector-mcp-macos-arm64.tar.gz"
        : "qor-inspector-mcp-windows-x86_64.zip";

  const server = http.createServer((req, res) => {
    if (req.url === "/SHA256SUMS.txt") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end(wrongDigest + "  " + assetName + "\n");
      return;
    }
    if (req.url === "/" + assetName) {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.end(fakeArchive);
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const res = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [BIN, "--version"], {
        env: {
          ...process.env,
          QORHUB_MCP_CACHE_DIR: badCacheDir,
          QORHUB_MCP_ALLOW_LOCALHOST_TEST: "1",
          QORHUB_MCP_RELEASE_BASE_URL: "http://127.0.0.1:" + port
        },
        stdio: ["ignore", "pipe", "pipe"]
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
      child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
      child.on("error", reject);
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });

    assert.notEqual(res.status, 0, "mismatched checksum must exit non-zero");
    assert.match(res.stderr, /SHA-256 mismatch/i, "stderr must report SHA-256 mismatch");
    assert.equal(res.stdout, "", "stdout must remain empty on checksum failure");
    assert.deepEqual(
      fs.readdirSync(badCacheDir),
      [],
      "cache dir must remain empty (no extracted binary or temp files)"
    );
  } finally {
    server.close();
    fs.rmSync(badCacheDir, { recursive: true, force: true });
  }
});
