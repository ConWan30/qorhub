import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

globalThis.window = globalThis;
const require = createRequire(import.meta.url);
require("./schema_v04.js");
const verifier = require("./verifier.js");

const DEFAULT_VECTORS_PATH = path.resolve(
  __dirname,
  "../agent-hub-contract/vectors/conformance.v0.json"
);
const DEFAULT_PIN_PATH = path.resolve(
  __dirname,
  "../agent-hub-contract/vectors/conformance.v0.sha256"
);

const ALLOWED_MODES = new Set(["v0.4-compat", "v0.5-canonical"]);

function writeJsonLine(stream, obj) {
  const bytes = verifier.jcsBytes(obj);
  const out = new Uint8Array(bytes.length + 1);
  out.set(bytes, 0);
  out[bytes.length] = 0x0a;
  stream.write(out);
}

function writeAsciiLine(stream, text) {
  stream.write(Buffer.from(text + "\n", "utf-8"));
}

function parseArgs(argv) {
  const opts = {
    runVectors: false,
    vectorsPath: DEFAULT_VECTORS_PATH,
    pinPath: DEFAULT_PIN_PATH,
    pinExplicit: false,
    logPath: null,
    trustRootPin: "",
    mode: "v0.5-canonical",
    expectedVectorsDigest: "",
    vectorsPinPath: null,
    contractsPath: null,
    jsonFull: false,
    digestOnly: false,
    help: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const nextVal = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`missing value for ${arg}`);
      }
      i += 1;
      return argv[i];
    };
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--run-vectors") {
      opts.runVectors = true;
    } else if (arg === "--vectors") {
      opts.vectorsPath = nextVal();
    } else if (arg === "--pin") {
      opts.pinPath = nextVal();
      opts.pinExplicit = true;
    } else if (arg === "--log") {
      opts.logPath = nextVal();
    } else if (arg === "--trust-root-pin") {
      opts.trustRootPin = nextVal();
    } else if (arg === "--mode") {
      opts.mode = nextVal();
    } else if (arg === "--expected-vectors-digest") {
      opts.expectedVectorsDigest = nextVal();
    } else if (arg === "--vectors-pin") {
      opts.vectorsPinPath = nextVal();
    } else if (arg === "--contracts") {
      opts.contractsPath = nextVal();
    } else if (arg === "--json") {
      opts.jsonFull = true;
    } else if (arg === "--digest-only") {
      opts.digestOnly = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    writeJsonLine(process.stderr, { ok: false, code: "CLI_ARGS_ERROR", message: err.message });
    return 2;
  }

  if (!ALLOWED_MODES.has(opts.mode)) {
    writeJsonLine(process.stderr, {
      ok: false,
      code: "CLI_ARGS_ERROR",
      message: `unknown --mode: ${opts.mode} (allowed: v0.4-compat, v0.5-canonical)`
    });
    return 2;
  }

  if (opts.help || (!opts.runVectors && !opts.logPath) || (opts.runVectors && opts.logPath)) {
    const usage =
      "Usage: verify_cli.mjs (--log <path> --trust-root-pin <64-hex> | --run-vectors [--vectors <path>] [--pin <path>]) [--json] [--digest-only]";
    if (opts.help) {
      writeAsciiLine(process.stdout, usage);
      return 0;
    }
    writeJsonLine(process.stderr, { ok: false, code: "CLI_ARGS_ERROR", message: usage });
    return 2;
  }

  if (opts.runVectors) {
    const rawPinArg = String(opts.pinPath || "").trim();
    if (!rawPinArg || rawPinArg.toLowerCase() === "none") {
      writeJsonLine(process.stderr, {
        ok: false,
        code: "VECTORS_MISMATCH",
        field_path: "/pin",
        message: "pin verification cannot be skipped via --pin none or empty --pin"
      });
      return 1;
    }

    let vectorsBytes;
    let pinText;
    try {
      vectorsBytes = new Uint8Array(fs.readFileSync(opts.vectorsPath));
      pinText = fs.readFileSync(rawPinArg, "utf-8");
    } catch (ioErr) {
      writeJsonLine(process.stderr, { ok: false, code: "IO_ERROR", message: ioErr.message });
      return 2;
    }

    try {
      const summary = verifier.runVectorsBytes(vectorsBytes, pinText);
      if (opts.digestOnly) {
        writeAsciiLine(process.stdout, summary.vectors_digest);
      } else if (opts.jsonFull) {
        const out = new Uint8Array(summary.result_bytes.length + 1);
        out.set(summary.result_bytes, 0);
        out[summary.result_bytes.length] = 0x0a;
        process.stdout.write(out);
      } else {
        writeJsonLine(process.stdout, {
          vectors_digest: summary.vectors_digest,
          passed: summary.passed,
          total: summary.total,
          pin_match: summary.pin_match
        });
      }
      return 0;
    } catch (vecErr) {
      writeJsonLine(process.stderr, {
        ok: false,
        code: vecErr.code || "VECTORS_MISMATCH",
        field_path: vecErr.fieldPath || "",
        message: vecErr.message || "vector check failed"
      });
      return 1;
    }
  }

  let logBytes;
  let expectedVectorsDigest = opts.expectedVectorsDigest;
  let contractsObj = undefined;
  let contractsSupplied = false;
  try {
    logBytes = new Uint8Array(fs.readFileSync(opts.logPath));
    if (opts.vectorsPinPath) {
      expectedVectorsDigest = fs.readFileSync(opts.vectorsPinPath, "utf-8").trim();
    }
    if (opts.contractsPath !== null) {
      contractsSupplied = true;
      contractsObj = JSON.parse(fs.readFileSync(opts.contractsPath, "utf-8"));
    }
  } catch (ioErr) {
    writeJsonLine(process.stderr, { ok: false, code: "IO_ERROR", message: ioErr.message });
    return 2;
  }

  const res = verifier.checkLogBytes(logBytes, {
    trustRootPin: opts.trustRootPin,
    mode: opts.mode,
    expectedVectorsDigest: expectedVectorsDigest,
    contracts: contractsObj,
    contractsSupplied: contractsSupplied
  });

  if (opts.digestOnly) {
    const head = res.report.log_head;
    writeAsciiLine(process.stdout, head ? `${head.seq}:${head.sha256}` : "null");
  } else {
    writeJsonLine(process.stdout, res.report);
  }
  return res.exit_code;
}

process.exitCode = main();
