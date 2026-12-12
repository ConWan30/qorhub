import crypto from "node:crypto";
import fs from "node:fs";

const SPKI_HEADERS = {
  ed25519: {
    header: Buffer.from("302a300506032b6570032100", "hex"),
    pubLen: 32,
    sigLen: 64,
  },
  mldsa65: {
    header: Buffer.from("308207b2300b0609608648016503040312038207a100", "hex"),
    pubLen: 1952,
    sigLen: 3309,
  },
  mldsa87: {
    header: Buffer.from("30820a32300b060960864801650304031303820a2100", "hex"),
    pubLen: 2592,
    sigLen: 4627,
  },
  "slhdsa-shake-192s": {
    header: Buffer.from("3040300b060960864801650304031c033100", "hex"),
    pubLen: 48,
    sigLen: 16224,
  },
  "slhdsa-shake-256s": {
    header: Buffer.from("3050300b060960864801650304031e034100", "hex"),
    pubLen: 64,
    sigLen: 29792,
  },
};

function verifyOne(item) {
  const spec = SPKI_HEADERS[item.alg];
  if (!spec) {
    return { ok: false, error: `unsupported alg: ${item.alg}` };
  }
  const pubRaw = Buffer.from(item.pubkey_hex, "hex");
  const sigRaw = Buffer.from(item.sig_hex, "hex");
  const msgRaw = Buffer.from(item.message_hex, "hex");
  if (pubRaw.length !== spec.pubLen || sigRaw.length !== spec.sigLen) {
    return { ok: false, error: "length mismatch" };
  }
  try {
    const spkiDer = Buffer.concat([spec.header, pubRaw]);
    const keyObj = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
    const valid = crypto.verify(null, msgRaw, keyObj, sigRaw);
    return { ok: Boolean(valid) };
  } catch (err) {
    const msg = err && err.message ? err.message : String(err);
    const unavailable =
      (err && err.code === "ERR_CRYPTO_UNKNOWN_KEY_TYPE") ||
      /unsupported|not supported|unknown.*algorithm|unknown.*key|invalid.*oid/i.test(msg);
    if (unavailable) {
      return { ok: false, unavailable: true, error: msg };
    }
    return { ok: false, error: msg };
  }
}

function main() {
  const raw = fs.readFileSync(0, "utf8");
  const req = JSON.parse(raw);
  if (Array.isArray(req.items)) {
    const results = req.items.map(verifyOne);
    process.stdout.write(JSON.stringify({ ok: true, results }) + "\n");
    return;
  }
  const single = verifyOne(req);
  process.stdout.write(JSON.stringify(single) + "\n");
}

main();
