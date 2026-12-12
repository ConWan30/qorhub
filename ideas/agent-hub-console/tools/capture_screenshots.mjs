/**
 * Dev-only headless Chrome screenshot capture using Chrome DevTools Protocol (Node 24, stdlib only).
 * Emulates exact device metrics (1440x900 desktop and 360x780 mobile) because Windows Chrome
 * clamps --window-size to ~500px minimum layout width. Not loaded by the console at runtime.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CONSOLE_DIR = path.resolve(__dirname, "..");
const SHOT_DIR = path.join(CONSOLE_DIR, "screenshots");
const INDEX_URL = pathToFileURL(path.join(CONSOLE_DIR, "index.html")).href;

const CHROME_PATH = process.env.CHROME_PATH || "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
const PROFILE_DIR = process.env.CHROME_CDP_PROFILE || "D:\\qor-worktrees\\_vendor-tmp\\chrome-cdp-prof";
const CDP_PORT = 9333;

const SHOTS = [
  { file: "desktop-1440x900-accept.png",  width: 1440, height: 900, sample: "clean-happy",    scrollToGate: false },
  { file: "desktop-1440x900-stopped.png", width: 1440, height: 900, sample: "tampered-happy", scrollToGate: false },
  { file: "mobile-360x780-accept.png",    width: 360,  height: 780, sample: "clean-happy",    scrollToGate: true },
  { file: "mobile-360x780-stopped.png",   width: 360,  height: 780, sample: "tampered-happy", scrollToGate: true },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function pngDims(buf) {
  if (buf.length < 24 || buf.toString("hex", 0, 8) !== "89504e470d0a1a0a") {
    throw new Error("Invalid PNG header");
  }
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

async function waitForPageTarget(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`);
      if (resp.ok) {
        const list = await resp.json();
        const page = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {
      /* retry until Chrome listens */
    }
    await sleep(150);
  }
  throw new Error("Timed out waiting for Chrome DevTools target");
}

function createCdpClient(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    const pending = new Map();

    ws.addEventListener("open", () => {
      resolve({
        send(method, params = {}) {
          const id = nextId++;
          return new Promise((res, rej) => {
            pending.set(id, { res, rej });
            ws.send(JSON.stringify({ id, method, params }));
          });
        },
        close() {
          try { ws.close(); } catch { /* ignore */ }
        },
      });
    });

    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && pending.has(msg.id)) {
        const { res, rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(`${msg.error.message} (${msg.error.code})`));
        else res(msg.result);
      }
    });

    ws.addEventListener("error", (err) => reject(err));
  });
}

async function evalJs(cdp, expression) {
  const r = await cdp.send("Runtime.evaluate", {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (r.exceptionDetails) {
    throw new Error(`Runtime exception: ${JSON.stringify(r.exceptionDetails)}`);
  }
  return r.result ? r.result.value : undefined;
}

async function main() {
  fs.mkdirSync(SHOT_DIR, { recursive: true });
  fs.mkdirSync(PROFILE_DIR, { recursive: true });

  const chrome = spawn(
    CHROME_PATH,
    [
      "--headless=new",
      "--disable-gpu",
      "--hide-scrollbars",
      `--remote-debugging-port=${CDP_PORT}`,
      "--remote-allow-origins=*",
      `--user-data-dir=${PROFILE_DIR}`,
      "about:blank",
    ],
    { stdio: "ignore" }
  );

  let cdp = null;
  try {
    const wsUrl = await waitForPageTarget();
    cdp = await createCdpClient(wsUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");

    const results = [];
    for (const shot of SHOTS) {
      await cdp.send("Page.navigate", { url: "about:blank" });
      await sleep(100);
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: shot.width,
        height: shot.height,
        deviceScaleFactor: 1,
        mobile: shot.width <= 640,
      });
      await cdp.send("Emulation.setEmulatedMedia", {
        media: "",
        features: [{ name: "prefers-reduced-motion", value: "reduce" }],
      });
      await cdp.send("Page.navigate", { url: `${INDEX_URL}#sample=${shot.sample}` });

      const deadline = Date.now() + 10000;
      let ready = false;
      while (Date.now() < deadline) {
        ready = await evalJs(
          cdp,
          "Boolean(document.body && document.body.dataset && document.body.dataset.qorhubReady === 'true')"
        );
        if (ready) break;
        await sleep(100);
      }
      if (!ready) {
        throw new Error(`Timeout waiting for qorhubReady on ${shot.file}`);
      }

      if (shot.scrollToGate) {
        await evalJs(
          cdp,
          "(() => { const p = document.getElementById('gatePanel'); const b = document.querySelector('.boundary-bar'); const off = b ? b.getBoundingClientRect().height + 10 : 96; window.scrollTo(0, Math.max(0, p.getBoundingClientRect().top + window.scrollY - off)); return window.scrollY; })()"
        );
      } else {
        await evalJs(cdp, "window.scrollTo(0, 0);");
      }
      await sleep(150);

      const metrics = await evalJs(
        cdp,
        `(() => {
          const iw = window.innerWidth;
          const sw = document.documentElement.scrollWidth;
          const bad = [];
          for (const el of document.querySelectorAll('*')) {
            const r = el.getBoundingClientRect();
            if (r.width > 0 && r.right > iw + 0.5) {
              const cls = typeof el.className === 'string' ? el.className.trim().split(/\\s+/).filter(Boolean).join('.') : '';
              bad.push(el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (cls ? '.' + cls : '') + ' (' + r.right.toFixed(1) + ')');
              if (bad.length >= 10) break;
            }
          }
          return { innerWidth: iw, scrollWidth: sw, overflow: bad };
        })()`
      );

      const shotData = await cdp.send("Page.captureScreenshot", { format: "png" });
      const buf = Buffer.from(shotData.data, "base64");
      const outPath = path.join(SHOT_DIR, shot.file);
      fs.writeFileSync(outPath, buf);
      const dims = pngDims(buf);

      results.push({
        file: shot.file,
        pngWidth: dims.width,
        pngHeight: dims.height,
        bytes: buf.length,
        innerWidth: metrics.innerWidth,
        scrollWidth: metrics.scrollWidth,
        overflow: metrics.overflow,
      });
    }

    console.log(JSON.stringify({ ok: true, results }, null, 2));
  } finally {
    if (cdp) cdp.close();
    try { chrome.kill(); } catch { /* ignore */ }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
