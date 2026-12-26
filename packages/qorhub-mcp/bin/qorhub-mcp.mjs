#!/usr/bin/env node
// Zero-dependency Node.js wrapper for qor-inspector-mcp.
// Downloads the matching release binary + SHA256SUMS.txt from ConWan30/qorhub,
// checks SHA-256 fail-closed, caches it locally, and spawns it over stdio.
// All diagnostic messages go strictly to stderr so MCP JSON-RPC stdout stays clean.

import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PKG = JSON.parse(fs.readFileSync(path.resolve(HERE, "..", "package.json"), "utf8"));

const PLATFORM_MAP = {
  "linux:x64": {
    asset: "qor-inspector-mcp-linux-x86_64.tar.gz",
    binName: "qor-inspector-mcp",
    archiveType: "tar.gz"
  },
  "darwin:arm64": {
    asset: "qor-inspector-mcp-macos-arm64.tar.gz",
    binName: "qor-inspector-mcp",
    archiveType: "tar.gz"
  },
  "win32:x64": {
    asset: "qor-inspector-mcp-windows-x86_64.zip",
    binName: "qor-inspector-mcp.exe",
    archiveType: "zip"
  }
};

function fail(message) {
  process.stderr.write("[qorhub-mcp] error: " + message + "\n");
  process.exit(1);
}

function log(message) {
  process.stderr.write("[qorhub-mcp] " + message + "\n");
}

function resolveTarget() {
  const key = process.platform + ":" + process.arch;
  const target = PLATFORM_MAP[key];
  if (!target) {
    fail(
      "Unsupported platform/architecture: " +
        process.platform +
        "/" +
        process.arch +
        ". Prebuilt binaries are published for linux/x64, darwin/arm64, and win32/x64. " +
        "Build from source with: git clone https://github.com/ConWan30/qorhub && " +
        "cargo build --locked --release -p qor-mcp-proxy --bin qor-inspector-mcp"
    );
  }
  return target;
}

function resolveTag() {
  const raw = (process.env.QORHUB_MCP_VERSION || PKG.version || "").trim();
  const tag = raw.startsWith("v") ? raw : "v" + raw;
  if (!/^v[0-9A-Za-z._-]+$/.test(tag)) {
    fail("Invalid QORHUB_MCP_VERSION tag: " + JSON.stringify(raw));
  }
  return tag;
}

function resolveCacheDir(tag) {
  if (process.env.QORHUB_MCP_CACHE_DIR) {
    return path.resolve(process.env.QORHUB_MCP_CACHE_DIR);
  }
  if (process.platform === "win32") {
    const base = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    return path.join(base, "qorhub-mcp", tag);
  }
  const base = process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");
  return path.join(base, "qorhub-mcp", tag);
}

function resolveBaseUrl(tag) {
  const allowLocal = process.env.QORHUB_MCP_ALLOW_LOCALHOST_TEST === "1";
  const override = process.env.QORHUB_MCP_RELEASE_BASE_URL;
  const urlStr = override
    ? override.replace(/\/+$/, "")
    : "https://github.com/ConWan30/qorhub/releases/download/" + tag;

  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    fail("Invalid release base URL: " + urlStr);
  }
  if (parsed.protocol === "https:") {
    return { baseUrl: urlStr, allowLocal: false };
  }
  if (allowLocal && parsed.protocol === "http:" && parsed.hostname === "127.0.0.1") {
    return { baseUrl: urlStr, allowLocal: true };
  }
  fail("Refusing non-HTTPS release URL: " + urlStr);
}

function downloadBuffer(urlStr, allowLocal, maxRedirects = 5) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (err) {
      return reject(new Error("Invalid URL: " + urlStr));
    }
    const isHttps = parsed.protocol === "https:";
    const isAllowedLocal = allowLocal && parsed.protocol === "http:" && parsed.hostname === "127.0.0.1";
    if (!isHttps && !isAllowedLocal) {
      return reject(new Error("Refusing non-HTTPS URL: " + urlStr));
    }
    const client = isHttps ? https : http;
    const req = client.get(
      urlStr,
      {
        headers: { "User-Agent": "qorhub-mcp/" + PKG.version },
        timeout: 30000
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          if (maxRedirects <= 0) {
            return reject(new Error("Too many redirects fetching " + urlStr));
          }
          const nextUrl = new URL(res.headers.location, urlStr).toString();
          return resolve(downloadBuffer(nextUrl, allowLocal, maxRedirects - 1));
        }
        if (status !== 200) {
          res.resume();
          return reject(new Error("HTTP " + status + " fetching " + urlStr));
        }
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => resolve(Buffer.concat(chunks)));
        res.on("error", reject);
      }
    );
    req.on("timeout", () => {
      req.destroy(new Error("Request timed out fetching " + urlStr));
    });
    req.on("error", reject);
  });
}

function parseChecksumForAsset(sumsText, assetName) {
  for (const rawLine of sumsText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!match) continue;
    const digest = match[1].toLowerCase();
    const filename = match[2].trim();
    if (filename === assetName) {
      return digest;
    }
  }
  return null;
}

function extractArchive(archivePath, extractDir, archiveType) {
  if (archiveType === "tar.gz") {
    execFileSync("tar", ["-xzf", archivePath, "-C", extractDir], {
      stdio: ["ignore", "ignore", "pipe"]
    });
    return;
  }
  if (archiveType === "zip") {
    execFileSync(
      "powershell",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Expand-Archive -LiteralPath $env:QOR_ZIP -DestinationPath $env:QOR_DEST -Force"
      ],
      {
        stdio: ["ignore", "ignore", "pipe"],
        env: { ...process.env, QOR_ZIP: archivePath, QOR_DEST: extractDir }
      }
    );
    return;
  }
  throw new Error("Unsupported archive type: " + archiveType);
}

async function ensureBinary(target, tag, cacheDir) {
  const cachedBinPath = path.join(cacheDir, target.binName);
  if (fs.existsSync(cachedBinPath)) {
    return cachedBinPath;
  }

  fs.mkdirSync(cacheDir, { recursive: true });
  const { baseUrl, allowLocal } = resolveBaseUrl(tag);
  const sumsUrl = baseUrl + "/SHA256SUMS.txt";
  const assetUrl = baseUrl + "/" + target.asset;

  const tmpDir = fs.mkdtempSync(path.join(cacheDir, ".tmp-"));
  try {
    log("Downloading " + target.asset + " (" + tag + ")...");
    const [sumsBuf, archiveBuf] = await Promise.all([
      downloadBuffer(sumsUrl, allowLocal),
      downloadBuffer(assetUrl, allowLocal)
    ]);

    const expectedHex = parseChecksumForAsset(sumsBuf.toString("utf8"), target.asset);
    if (!expectedHex) {
      throw new Error("SHA256SUMS.txt does not contain an entry for " + target.asset);
    }

    const actualHex = crypto.createHash("sha256").update(archiveBuf).digest("hex");
    const expectedBuf = Buffer.from(expectedHex, "hex");
    const actualBuf = Buffer.from(actualHex, "hex");
    if (
      expectedBuf.length !== 32 ||
      actualBuf.length !== 32 ||
      !crypto.timingSafeEqual(actualBuf, expectedBuf)
    ) {
      throw new Error(
        "SHA-256 mismatch for " +
          target.asset +
          " (expected " +
          expectedHex +
          ", got " +
          actualHex +
          "). Refusing to extract or execute."
      );
    }
    log("SHA-256 matched (" + actualHex.slice(0, 12) + "...).");

    const archivePath = path.join(tmpDir, target.asset);
    const extractDir = path.join(tmpDir, "extract");
    fs.mkdirSync(extractDir, { recursive: true });
    fs.writeFileSync(archivePath, archiveBuf);

    extractArchive(archivePath, extractDir, target.archiveType);

    const extractedBin = path.join(extractDir, target.binName);
    if (!fs.existsSync(extractedBin)) {
      throw new Error("Archive did not contain expected binary: " + target.binName);
    }
    if (process.platform !== "win32") {
      fs.chmodSync(extractedBin, 0o755);
    }

    // Atomic placement into cache directory.
    try {
      fs.renameSync(extractedBin, cachedBinPath);
    } catch (err) {
      if (!fs.existsSync(cachedBinPath)) {
        throw err;
      }
    }
    return cachedBinPath;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  const target = resolveTarget();
  const tag = resolveTag();
  const cacheDir = resolveCacheDir(tag);

  let binPath;
  try {
    binPath = await ensureBinary(target, tag, cacheDir);
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }

  const child = spawn(binPath, process.argv.slice(2), {
    stdio: "inherit"
  });

  const forwardSignal = (sig) => {
    if (!child.killed) {
      child.kill(sig);
    }
  };
  process.on("SIGINT", () => forwardSignal("SIGINT"));
  process.on("SIGTERM", () => forwardSignal("SIGTERM"));

  child.on("error", (err) => {
    fail("Failed to launch " + binPath + ": " + err.message);
  });

  child.on("exit", (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
      return;
    }
    process.exit(code ?? 1);
  });
}

main();
