#!/usr/bin/env node
// Build a self-contained, single-file offline qorhub-check.html from web/check/.
// Requires scripts/build_check_page.sh to have staged web/check/generated/*.js first.
// Zero external dependencies; uses only Node.js built-ins.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const CHECK_DIR = path.join(ROOT, "web", "check");

function parseArgs(argv) {
  let outPath = path.join(ROOT, "dist", "qorhub-check.html");
  let version = process.env.QORHUB_RELEASE_TAG || "v2.0.0-rc.2";
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--out" && argv[i + 1]) {
      outPath = path.resolve(argv[++i]);
    } else if (arg === "--version" && argv[i + 1]) {
      version = argv[++i];
    } else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node scripts/build-offline-checker.mjs [--out dist/qorhub-check.html] [--version v2.0.0-rc.2]");
      process.exit(0);
    } else {
      throw new Error("Unknown argument: " + arg);
    }
  }
  return { outPath, version };
}

function readRequired(relPath) {
  const full = path.join(CHECK_DIR, relPath);
  if (!fs.existsSync(full)) {
    throw new Error(
      "Missing required file: " + full +
      (relPath.startsWith("generated/") ? " (run bash scripts/build_check_page.sh first)" : "")
    );
  }
  return fs.readFileSync(full, "utf8");
}

function escapeHtml(s) {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function main() {
  const { outPath, version } = parseArgs(process.argv.slice(2));

  let html = readRequired("index.html");
  let css = readRequired("styles.css");
  const logoSvg = fs.readFileSync(path.join(CHECK_DIR, "qorhub-logo.svg"));
  const logoDataUri = "data:image/svg+xml;base64," + logoSvg.toString("base64");

  // 1. Tighten CSP for single-file file:// operation with zero network access.
  const offlineCsp =
    "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";
  const cspRe = /<meta\s+http-equiv="Content-Security-Policy"\s+content="[^"]*">/;
  if (!cspRe.test(html)) {
    throw new Error("Expected Content-Security-Policy meta tag in web/check/index.html");
  }
  html = html.replace(
    cspRe,
    '<meta http-equiv="Content-Security-Policy" content="' + offlineCsp + '">'
  );

  // 2. Inline logo SVG inside CSS and favicon link.
  css = css.replace(/url\("qorhub-logo\.svg"\)/g, 'url("' + logoDataUri + '")');
  const styleLinkRe = /<link\s+rel="stylesheet"\s+href="styles\.css"[^>]*>/;
  if (!styleLinkRe.test(html)) {
    throw new Error("Expected styles.css link tag in web/check/index.html");
  }
  html = html.replace(styleLinkRe, () => "<style>\n" + css + "\n</style>");

  const iconLinkRe = /<link\s+rel="icon"\s+href="qorhub-logo\.svg[^"]*">/;
  if (!iconLinkRe.test(html)) {
    throw new Error("Expected favicon link tag in web/check/index.html");
  }
  html = html.replace(
    iconLinkRe,
    () => '<link rel="icon" type="image/svg+xml" href="' + logoDataUri + '">'
  );

  // 3. Inline every local <script src="..."></script> tag in exact document order.
  const scriptSrcRe = /<script\s+src="([^"]+)"[^>]*><\/script>/g;
  let inlinedScripts = 0;
  html = html.replace(scriptSrcRe, (_match, relSrc) => {
    if (/^https?:\/\//i.test(relSrc)) {
      throw new Error("Refusing external script reference: " + relSrc);
    }
    const js = readRequired(relSrc);
    if (/<\/script/i.test(js)) {
      throw new Error("Script contains literal closing script tag: " + relSrc);
    }
    inlinedScripts++;
    return "<script>\n" + js + "\n</script>";
  });
  if (inlinedScripts < 7) {
    throw new Error("Expected at least 7 scripts to inline, got " + inlinedScripts);
  }

  // 4. Add offline single-file note + version to footer and integrity summary.
  const safeVersion = escapeHtml(version);
  const footerRe = /<footer class="foot">([\s\S]*?)<\/footer>/;
  if (!footerRe.test(html)) {
    throw new Error("Expected footer.foot in web/check/index.html");
  }
  html = html.replace(
    footerRe,
    '<footer class="foot"><p id="engine" class="engine" role="status">Kernel loading…</p>' +
      "Offline single-file checker — works via <code>file://</code> with zero network calls · " +
      "<code>" + safeVersion + "</code> · Apache-2.0</footer>"
  );

  // 5. Fail-closed self-checks on generated HTML.
  const forbiddenPatterns = [
    { name: "external script src", re: /<script\b[^>]*\bsrc=/i },
    { name: "external stylesheet link", re: /<link\b[^>]*rel="stylesheet"/i },
    { name: "http(s) script/link reference", re: /<(?:script|link|img)\b[^>]*https?:\/\//i },
    { name: "fetch(http", re: /\bfetch\s*\(\s*["'`]https?:/i },
  ];
  for (const check of forbiddenPatterns) {
    if (check.re.test(html)) {
      throw new Error("Self-check failed: found " + check.name + " in output HTML");
    }
  }
  if (!html.includes("connect-src 'none'")) {
    throw new Error("Self-check failed: missing connect-src 'none' in CSP");
  }

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const tmpPath = outPath + ".tmp";
  fs.writeFileSync(tmpPath, html, "utf8");
  fs.renameSync(tmpPath, outPath);

  const buf = fs.readFileSync(outPath);
  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  console.log(
    "built " +
      path.relative(ROOT, outPath) +
      " version=" + version +
      " scripts_inlined=" + inlinedScripts +
      " bytes=" + buf.length +
      " sha256=" + sha256
  );
}

main();
