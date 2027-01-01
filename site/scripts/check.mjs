import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const required = [
  "index.html",
  "css/site.css",
  "js/site.js",
  "vendor/motion.js",
  "vendor/MOTION-LICENSE.md",
  "assets/qorhub-mark.svg",
  "assets/favicon.svg",
  "assets/og.svg",
  "assets/og.png",
  "robots.txt",
  "sitemap.xml",
  "llms.txt",
  "README.md",
];

const missing = required.filter((rel) => !existsSync(join(root, rel)));
if (missing.length) {
  console.error("Missing files:\n" + missing.join("\n"));
  process.exit(1);
}

const html = readFileSync(join(root, "index.html"), "utf8");
const robots = readFileSync(join(root, "robots.txt"), "utf8");
const checks = [
  [html.includes("<h1"), "index.html needs an h1"],
  [html.includes("application/ld+json"), "index.html needs JSON-LD"],
  [html.includes("og:title"), "index.html needs Open Graph tags"],
  [html.includes("vendor/motion.js"), "index.html must load vendored Motion"],
  [robots.includes("Allow: /"), "robots.txt must allow crawlers"],
  [robots.includes("GPTBot"), "robots.txt must name AI crawlers"],
  [robots.includes("Sitemap:"), "robots.txt must point at the sitemap"],
];

const failed = checks.filter(([ok]) => !ok).map(([, msg]) => msg);
if (failed.length) {
  console.error(failed.join("\n"));
  process.exit(1);
}

console.log("site check passed");
