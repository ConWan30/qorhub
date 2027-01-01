import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const svg = join(root, "assets/og.svg");
const png = join(root, "assets/og.png");

if (!existsSync(svg)) {
  console.error("assets/og.svg is missing");
  process.exit(1);
}

const chrome = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"].find((bin) => {
  const result = spawnSync("which", [bin], { encoding: "utf8" });
  return result.status === 0;
});

if (!chrome) {
  if (existsSync(png)) {
    console.log("Chrome not found; keeping existing assets/og.png");
    process.exit(0);
  }
  console.log("Chrome not found; OG SVG is present and PNG raster is optional for local preview");
  process.exit(0);
}

const result = spawnSync(
  "timeout",
  [
    "20",
    chrome,
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--hide-scrollbars",
    "--user-data-dir=/tmp/qorhub-og-raster",
    `--screenshot=${png}`,
    "--window-size=1200,630",
    `file://${svg}`,
  ],
  { encoding: "utf8" }
);

if (!existsSync(png)) {
  console.error(result.stderr || "Failed to rasterize OG image");
  process.exit(result.status || 1);
}

console.log("wrote assets/og.png");
