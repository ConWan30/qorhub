import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");
const VECTORS_PATH = path.join(PKG_ROOT, "vectors", "transition.v0.jsonl");
const MEASURED_PATH = path.join(PKG_ROOT, "scripts", "measured_sizes.json");

const LOG_SIGN_DOMAIN = Buffer.from("qorhub.log.v0.7\x00", "utf8");
const KEYID_DOMAIN = "qorhub.keyid.v1";

const SPKI_SPECS = {
  ed25519: {
    nodeAlg: "ed25519",
    headerHex: "302a300506032b6570032100",
    pubLen: 32,
    sigLen: 64,
  },
  mldsa65: {
    nodeAlg: "ml-dsa-65",
    headerHex: "308207b2300b0609608648016503040312038207a100",
    pubLen: 1952,
    sigLen: 3309,
  },
  mldsa87: {
    nodeAlg: "ml-dsa-87",
    headerHex: "30820a32300b060960864801650304031303820a2100",
    pubLen: 2592,
    sigLen: 4627,
  },
  "slhdsa-shake-192s": {
    nodeAlg: "slh-dsa-shake-192s",
    headerHex: "3040300b060960864801650304031c033100",
    pubLen: 48,
    sigLen: 16224,
  },
  "slhdsa-shake-256s": {
    nodeAlg: "slh-dsa-shake-256s",
    headerHex: "3050300b060960864801650304031e034100",
    pubLen: 64,
    sigLen: 29792,
  },
};

function jcsDumps(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error(`non-safe integer: ${value}`);
    return String(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(jcsDumps).join(",") + "]";
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcsDumps(value[k])).join(",") + "}";
  }
  throw new Error(`unsupported type: ${typeof value}`);
}

function jcsBytes(value) {
  return Buffer.from(jcsDumps(value), "utf8");
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function genKey(alg) {
  const spec = SPKI_SPECS[alg];
  const { publicKey, privateKey } = crypto.generateKeyPairSync(spec.nodeAlg);
  const spki = publicKey.export({ type: "spki", format: "der" });
  const headerLen = spec.headerHex.length / 2;
  const gotHeader = spki.subarray(0, headerLen).toString("hex");
  if (gotHeader !== spec.headerHex) {
    throw new Error(`SPKI header mismatch for ${alg}: got ${gotHeader}, expected ${spec.headerHex}`);
  }
  const rawPub = spki.subarray(headerLen);
  if (rawPub.length !== spec.pubLen) {
    throw new Error(`pubkey length mismatch for ${alg}: got ${rawPub.length}`);
  }
  return {
    alg,
    publicKey,
    privateKey,
    rawPub,
    pubHex: rawPub.toString("hex"),
  };
}

function computeFingerprint(suite, pubkeys) {
  const payload = {
    domain: KEYID_DOMAIN,
    pubkeys,
    suite,
  };
  return sha256Hex(jcsBytes(payload));
}

function makeKeyId(suite, pubkeys) {
  if (suite === "ed25519") {
    return `ed25519:${pubkeys.ed25519}`;
  }
  return `${suite}:${computeFingerprint(suite, pubkeys)}`;
}

function signEntry(baseEntry, keysByAlg) {
  const unsigned = { ...baseEntry };
  delete unsigned.sigs;
  const msg = Buffer.concat([LOG_SIGN_DOMAIN, jcsBytes(unsigned)]);
  const sigs = {};
  for (const [alg, keyPair] of Object.entries(keysByAlg)) {
    const sigBuf = crypto.sign(null, msg, keyPair.privateKey);
    if (sigBuf.length !== SPKI_SPECS[alg].sigLen) {
      throw new Error(`unexpected sig length ${sigBuf.length} for ${alg}`);
    }
    sigs[alg] = sigBuf.toString("hex");
  }
  return { ...unsigned, sigs };
}

function flipFirstByteHex(hexStr) {
  const firstByte = parseInt(hexStr.slice(0, 2), 16) ^ 0x01;
  return firstByte.toString(16).padStart(2, "0") + hexStr.slice(2);
}

function buildHopTemplate(seq, keyId) {
  return {
    schema_version: "qorhub.log.v0.7",
    seq,
    ts_ms: 1796950000000 + seq * 1000,
    entry_type: "hop",
    task_id: "T-0188",
    role: "BUILDER",
    key_id: keyId,
    idempotency_key: "a".repeat(64),
    lease_id: null,
    prev_hash: "b".repeat(64),
    body: {
      schema: "qorhub.hop.v0",
      package: "agent-hub-pq",
      contract_sha256: "c".repeat(64),
      input_head: `${seq - 1}:${"d".repeat(64)}`,
      commit_head: "e".repeat(40),
      consumed_schema: null,
      emitted_schema: "qorhub.pq_vectors.result.v0",
      byte_rule: "jcs-strict-v1",
      key_id_format: "<suite>:<64-hex>",
      output_digest: "f".repeat(64),
      exit_code: 0,
      verdict: "ACCEPT",
      vectors_digest: "1".repeat(64),
    },
  };
}

function main() {
  const kEd = genKey("ed25519");
  const kMl65 = genKey("mldsa65");
  const kMl65Wrong = genKey("mldsa65");
  const kMl87 = genKey("mldsa87");
  const kSlh192 = genKey("slhdsa-shake-192s");
  const kSlh256 = genKey("slhdsa-shake-256s");

  const pubEd = { ed25519: kEd.pubHex };
  const pubMl65 = { mldsa65: kMl65.pubHex };
  const pubMl65Wrong = { mldsa65: kMl65Wrong.pubHex };
  const pubMl87 = { mldsa87: kMl87.pubHex };
  const pubSlh256 = { "slhdsa-shake-256s": kSlh256.pubHex };
  const pubHybrid = { ed25519: kEd.pubHex, mldsa65: kMl65.pubHex };
  const pubDualSeal = { mldsa87: kMl87.pubHex, "slhdsa-shake-256s": kSlh256.pubHex };

  const keyIdEd = makeKeyId("ed25519", pubEd);
  const keyIdMl65 = makeKeyId("mldsa65", pubMl65);
  const keyIdMl65Wrong = makeKeyId("mldsa65", pubMl65Wrong);
  const keyIdMl87 = makeKeyId("mldsa87", pubMl87);
  const keyIdSlh256 = makeKeyId("slhdsa-shake-256s", pubSlh256);
  const keyIdHybrid = makeKeyId("ed25519+mldsa65", pubHybrid);

  const entryEd = signEntry(buildHopTemplate(2, keyIdEd), { ed25519: kEd });
  const entryMl65 = signEntry(buildHopTemplate(3, keyIdMl65), { mldsa65: kMl65 });
  const entryHybrid = signEntry(buildHopTemplate(4, keyIdHybrid), { ed25519: kEd, mldsa65: kMl65 });
  const entryMl87 = signEntry(buildHopTemplate(5, keyIdMl87), { mldsa87: kMl87 });
  const entrySlh256 = signEntry(buildHopTemplate(6, keyIdSlh256), { "slhdsa-shake-256s": kSlh256 });

  const policyMain = {
    schema: "qorhub.alg_policy.v0",
    phases: [
      {
        phase: "classical",
        effective_seq: 0,
        allowed_suites: ["ed25519", "ed25519+mldsa65", "mldsa65"],
        require_seal: false,
        min_owner_class: "OWNER_CLASSICAL",
      },
      {
        phase: "hybrid",
        effective_seq: 10,
        allowed_suites: ["ed25519+mldsa65", "mldsa87"],
        require_seal: false,
        min_owner_class: "OWNER_PQ_VIA_BROKER",
      },
      {
        phase: "pq-only",
        effective_seq: 20,
        allowed_suites: ["mldsa65", "mldsa87", "slhdsa-shake-256s", "mldsa87+slhdsa-shake-256s"],
        require_seal: true,
        min_owner_class: "OWNER_PQ_NATIVE",
      },
    ],
  };

  const policySha = sha256Hex(jcsBytes(policyMain));

  const policyLoosened = {
    schema: "qorhub.alg_policy.v0",
    phases: [
      {
        phase: "classical",
        effective_seq: 0,
        allowed_suites: ["ed25519", "ed25519+mldsa65"],
        require_seal: false,
        min_owner_class: "OWNER_CLASSICAL",
      },
      {
        phase: "hybrid",
        effective_seq: 15, // delayed beyond floor's effective_seq 10!
        allowed_suites: ["ed25519+mldsa65", "mldsa87"],
        require_seal: false,
        min_owner_class: "OWNER_PQ_VIA_BROKER",
      },
      {
        phase: "pq-only",
        effective_seq: 20,
        allowed_suites: ["mldsa65", "mldsa87", "slhdsa-shake-256s", "mldsa87+slhdsa-shake-256s"],
        require_seal: true,
        min_owner_class: "OWNER_PQ_NATIVE",
      },
    ],
  };

  // Reordered sigs raw JSON bytes for NON_CANONICAL_BYTES vector
  const reorderedSigsRaw = Buffer.from(
    `{"key_id":${JSON.stringify(keyIdHybrid)},"sigs":{"mldsa65":${JSON.stringify(entryHybrid.sigs.mldsa65)},"ed25519":${JSON.stringify(entryHybrid.sigs.ed25519)}}}`,
    "utf8"
  );

  const vectors = [
    // 1-3: KEYID
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t01-keyid-ed25519-accept",
      kind: "key_id_check",
      key_id: keyIdEd,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(Buffer.from(keyIdEd, "utf8")),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t02-keyid-unknown-suite-refuse",
      kind: "key_id_check",
      key_id: `rsa2048:${"0".repeat(64)}`,
      expected: {
        status: "REFUSE",
        verdict: "REFUSE",
        code: "BAD_KEY_ID",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t03-keyid-uppercase-hex-refuse",
      kind: "key_id_check",
      key_id: `mldsa65:${"A".repeat(64)}`,
      expected: {
        status: "REFUSE",
        verdict: "REFUSE",
        code: "BAD_KEY_ID",
        output_sha256: null,
      },
    },
    // 4-6: FINGERPRINT
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t04-fingerprint-mldsa65-accept",
      kind: "fingerprint_check",
      key_id: keyIdMl65,
      pubkeys: pubMl65,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(Buffer.from(`mldsa65:${keyIdMl65}`, "utf8")),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t05-fingerprint-hybrid-accept",
      kind: "fingerprint_check",
      key_id: keyIdHybrid,
      pubkeys: pubHybrid,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(Buffer.from(`ed25519+mldsa65:${keyIdHybrid}`, "utf8")),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t06-fingerprint-mismatch-refuse",
      kind: "fingerprint_check",
      key_id: `ed25519+mldsa65:${"0".repeat(64)}`,
      pubkeys: pubHybrid,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_KEY_FINGERPRINT_MISMATCH",
        output_sha256: null,
      },
    },
    // 7-10: SIGSET & CANONICALITY
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t07-sigset-reordered-raw-bytes-refuse",
      kind: "strict_entry_bytes",
      input_hex: reorderedSigsRaw.toString("hex"),
      expected: {
        status: "REFUSE",
        verdict: "REFUSE",
        code: "NON_CANONICAL_BYTES",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t08-sigset-stripped-pq-refuse",
      kind: "sig_verify",
      entry: {
        ...entryHybrid,
        sigs: { ed25519: entryHybrid.sigs.ed25519 },
      },
      pubkeys: pubHybrid,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_STRIPPED",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t09-sigset-mixed-mismatch-refuse",
      kind: "sig_verify",
      entry: {
        ...entryHybrid,
        sigs: { ed25519: entryHybrid.sigs.ed25519, mldsa87: entryMl87.sigs.mldsa87 },
      },
      pubkeys: pubHybrid,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_SET_MISMATCH",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t10-sigset-extra-component-refuse",
      kind: "sig_verify",
      entry: {
        ...entryEd,
        sigs: { ed25519: entryEd.sigs.ed25519, mldsa65: entryMl65.sigs.mldsa65 },
      },
      pubkeys: pubEd,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_SET_MISMATCH",
        output_sha256: null,
      },
    },
    // 11-18: REAL CRYPTOGRAPHIC SIGN & VERIFY / TAMPER
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t11-verify-ed25519-accept",
      kind: "sig_verify",
      entry: entryEd,
      pubkeys: pubEd,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(jcsBytes(entryEd)),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t12-verify-ed25519-tamper-refuse",
      kind: "sig_verify",
      entry: {
        ...entryEd,
        sigs: { ed25519: flipFirstByteHex(entryEd.sigs.ed25519) },
      },
      pubkeys: pubEd,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_INVALID",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t13-verify-mldsa65-accept",
      kind: "sig_verify",
      entry: entryMl65,
      pubkeys: pubMl65,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(jcsBytes(entryMl65)),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t14-verify-mldsa65-tamper-refuse",
      kind: "sig_verify",
      entry: {
        ...entryMl65,
        sigs: { mldsa65: flipFirstByteHex(entryMl65.sigs.mldsa65) },
      },
      pubkeys: pubMl65,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_INVALID",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t15-verify-hybrid-accept",
      kind: "sig_verify",
      entry: entryHybrid,
      pubkeys: pubHybrid,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(jcsBytes(entryHybrid)),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t16-verify-hybrid-pq-tamper-refuse",
      kind: "sig_verify",
      entry: {
        ...entryHybrid,
        sigs: {
          ed25519: entryHybrid.sigs.ed25519,
          mldsa65: flipFirstByteHex(entryHybrid.sigs.mldsa65),
        },
      },
      pubkeys: pubHybrid,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_INVALID",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t17-verify-mldsa87-accept",
      kind: "sig_verify",
      entry: entryMl87,
      pubkeys: pubMl87,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(jcsBytes(entryMl87)),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t18-verify-slhdsa-256s-accept",
      kind: "sig_verify",
      entry: entrySlh256,
      pubkeys: pubSlh256,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(jcsBytes(entrySlh256)),
      },
    },
    // 19-24: POLICY & DOWNGRADE
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t19-policy-boundary-hybrid-accept",
      kind: "policy_entry_check",
      alg_policy: policyMain,
      seq: 10,
      suite: "ed25519+mldsa65",
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(jcsBytes(policyMain.phases[1])),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t20-policy-classical-after-boundary-refuse",
      kind: "policy_entry_check",
      alg_policy: policyMain,
      seq: 10,
      suite: "ed25519",
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_DOWNGRADE",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t21-policy-hybrid-after-pq-only-refuse",
      kind: "policy_entry_check",
      alg_policy: policyMain,
      seq: 20,
      suite: "ed25519+mldsa65",
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_DOWNGRADE",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t22-policy-alg-not-allowed-refuse",
      kind: "policy_entry_check",
      alg_policy: policyMain,
      seq: 10,
      suite: "slhdsa-shake-192s",
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_ALG_NOT_ALLOWED",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t23-policy-digest-mismatch-refuse",
      kind: "policy_pin_check",
      contract_pin: {
        schema: "qorhub.contract_pin.v0",
        alg_policy_sha256: "0".repeat(64),
      },
      alg_policy: policyMain,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_POLICY_MISMATCH",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t24-policy-floor-loosened-refuse",
      kind: "policy_floor_check",
      alg_policy: policyLoosened,
      verifier_floor: policyMain,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_POLICY_LOOSENED",
        output_sha256: null,
      },
    },
    // 25-28: READINESS (U0 VERDICT ENUM ONLY)
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t25-readiness-accept",
      kind: "readiness_check",
      alg_policy: policyMain,
      seq: 20,
      suite: "mldsa87",
      owner_class: "OWNER_PQ_NATIVE",
      has_valid_seal: true,
      verifier_available: true,
      expected: {
        status: "ACCEPT",
        verdict: "ACCEPT",
        code: "OK",
        output_sha256: sha256Hex(
          jcsBytes({
            verdict: "ACCEPT",
            code: "OK",
            pass: true,
            suite_class: "P",
            owner_class: "OWNER_PQ_NATIVE",
            phase: "pq-only",
            seal_required: true,
            has_valid_seal: true,
            verifier_available: true,
          })
        ),
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t26-readiness-owner-class-below-refuse",
      kind: "readiness_check",
      alg_policy: policyMain,
      seq: 10,
      suite: "ed25519+mldsa65",
      owner_class: "OWNER_CLASSICAL",
      has_valid_seal: false,
      verifier_available: true,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_OWNER_CLASS_BELOW_POLICY",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t27-readiness-seal-missing-incomplete",
      kind: "readiness_check",
      alg_policy: policyMain,
      seq: 20,
      suite: "mldsa87",
      owner_class: "OWNER_PQ_NATIVE",
      has_valid_seal: false,
      verifier_available: true,
      expected: {
        status: "REFUSE",
        verdict: "INCOMPLETE",
        code: "PQ_SEAL_MISSING",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t28-readiness-verifier-unavailable-error",
      kind: "readiness_check",
      alg_policy: policyMain,
      seq: 20,
      suite: "mldsa87",
      owner_class: "OWNER_PQ_NATIVE",
      has_valid_seal: true,
      verifier_available: false,
      expected: {
        status: "REFUSE",
        verdict: "ERROR",
        code: "PQ_VERIFIER_UNAVAILABLE",
        output_sha256: null,
      },
    },
    // 29-32: QorProof PR #65 S3 coverage (hybrid Ed25519 half, truncated PQ sig, wrong key, prefix swap)
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t29-verify-hybrid-ed25519-tamper-refuse",
      kind: "sig_verify",
      entry: {
        ...entryHybrid,
        sigs: {
          ed25519: flipFirstByteHex(entryHybrid.sigs.ed25519),
          mldsa65: entryHybrid.sigs.mldsa65,
        },
      },
      pubkeys: pubHybrid,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_INVALID",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t30-verify-mldsa65-truncated-sig-refuse",
      kind: "sig_verify",
      entry: {
        ...entryMl65,
        sigs: { mldsa65: entryMl65.sigs.mldsa65.slice(0, -2) },
      },
      pubkeys: pubMl65,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_INVALID",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t31-verify-mldsa65-wrong-key-refuse",
      kind: "sig_verify",
      entry: {
        ...entryMl65,
        key_id: keyIdMl65Wrong,
      },
      pubkeys: pubMl65Wrong,
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_SIG_INVALID",
        output_sha256: null,
      },
    },
    {
      schema: "qorhub.pq_vectors.v0",
      id: "t32-keyid-suite-prefix-swap-refuse",
      kind: "fingerprint_check",
      key_id: `mldsa65:${keyIdHybrid.split(":")[1]}`,
      pubkeys: { mldsa65: pubHybrid.mldsa65 },
      expected: {
        status: "REFUSE",
        verdict: "REJECT",
        code: "PQ_KEY_FINGERPRINT_MISMATCH",
        output_sha256: null,
      },
    },
  ];

  // Write canonical JCS JSONL (UTF-8, LF-only)
  fs.mkdirSync(path.dirname(VECTORS_PATH), { recursive: true });
  const jsonlLines = vectors.map((v) => jcsDumps(v) + "\n").join("");
  fs.writeFileSync(VECTORS_PATH, jsonlLines, { encoding: "utf8" });

  // Measure real serialized hop & 18-entry chain sizes using actual signed entries
  const chainEd = [];
  const chainMl65 = [];
  const chainHybrid = [];
  for (let i = 2; i < 20; i++) {
    chainEd.push(jcsDumps(signEntry(buildHopTemplate(i, keyIdEd), { ed25519: kEd })) + "\n");
    chainMl65.push(jcsDumps(signEntry(buildHopTemplate(i, keyIdMl65), { mldsa65: kMl65 })) + "\n");
    chainHybrid.push(
      jcsDumps(signEntry(buildHopTemplate(i, keyIdHybrid), { ed25519: kEd, mldsa65: kMl65 })) + "\n"
    );
  }

  function b64uLen(rawLen) {
    return Buffer.alloc(rawLen).toString("base64url").length;
  }

  const hopEdBytes = Buffer.byteLength(jcsDumps(entryEd), "utf8");
  const hopMl65Bytes = Buffer.byteLength(jcsDumps(entryMl65), "utf8");
  const hopHybridBytes = Buffer.byteLength(jcsDumps(entryHybrid), "utf8");

  const chainEdBytes = Buffer.byteLength(chainEd.join(""), "utf8");
  const chainMl65Bytes = Buffer.byteLength(chainMl65.join(""), "utf8");
  const chainHybridBytes = Buffer.byteLength(chainHybrid.join(""), "utf8");

  const sigEdBytes = Buffer.from(entryEd.sigs.ed25519, "hex");
  const sigMl65Bytes = Buffer.from(entryMl65.sigs.mldsa65, "hex");
  const sigMl87Bytes = Buffer.from(entryMl87.sigs.mldsa87, "hex");
  const sigSlh192Bytes = crypto.sign(null, Buffer.from("size-measure"), kSlh192.privateKey);
  const sigSlh256Bytes = Buffer.from(entrySlh256.sigs["slhdsa-shake-256s"], "hex");

  const measured = {
    schema: "qorhub.pq_measured_sizes.v0",
    alg_policy_example_sha256: policySha,
    vector_count: vectors.length,
    vectors_jsonl_bytes: fs.statSync(VECTORS_PATH).size,
    suites: {
      ed25519: {
        raw_pubkey_bytes: kEd.rawPub.length,
        raw_sig_bytes: sigEdBytes.length,
        pubkey_hex_chars: kEd.pubHex.length,
        pubkey_b64u_chars: kEd.rawPub.toString("base64url").length,
        sig_hex_chars: entryEd.sigs.ed25519.length,
        sig_b64u_chars: sigEdBytes.toString("base64url").length,
        single_hop_jcs_bytes: hopEdBytes,
        chain_18_entries_jsonl_bytes: chainEdBytes,
      },
      mldsa65: {
        raw_pubkey_bytes: kMl65.rawPub.length,
        raw_sig_bytes: sigMl65Bytes.length,
        pubkey_hex_chars: kMl65.pubHex.length,
        pubkey_b64u_chars: kMl65.rawPub.toString("base64url").length,
        sig_hex_chars: entryMl65.sigs.mldsa65.length,
        sig_b64u_chars: sigMl65Bytes.toString("base64url").length,
        single_hop_jcs_bytes: hopMl65Bytes,
        chain_18_entries_jsonl_bytes: chainMl65Bytes,
      },
      "ed25519+mldsa65": {
        raw_pubkey_bytes: kEd.rawPub.length + kMl65.rawPub.length,
        raw_sig_bytes: sigEdBytes.length + sigMl65Bytes.length,
        pubkey_hex_chars: kEd.pubHex.length + kMl65.pubHex.length,
        pubkey_b64u_chars: kEd.rawPub.toString("base64url").length + kMl65.rawPub.toString("base64url").length,
        sig_hex_chars: entryHybrid.sigs.ed25519.length + entryHybrid.sigs.mldsa65.length,
        sig_b64u_chars: sigEdBytes.toString("base64url").length + sigMl65Bytes.toString("base64url").length,
        single_hop_jcs_bytes: hopHybridBytes,
        chain_18_entries_jsonl_bytes: chainHybridBytes,
      },
      mldsa87: {
        raw_pubkey_bytes: kMl87.rawPub.length,
        raw_sig_bytes: sigMl87Bytes.length,
        pubkey_hex_chars: kMl87.pubHex.length,
        pubkey_b64u_chars: b64uLen(kMl87.rawPub.length),
        sig_hex_chars: entryMl87.sigs.mldsa87.length,
        sig_b64u_chars: sigMl87Bytes.toString("base64url").length,
      },
      "slhdsa-shake-192s": {
        raw_pubkey_bytes: kSlh192.rawPub.length,
        raw_sig_bytes: sigSlh192Bytes.length,
        pubkey_hex_chars: kSlh192.pubHex.length,
        pubkey_b64u_chars: b64uLen(kSlh192.rawPub.length),
        sig_hex_chars: sigSlh192Bytes.toString("hex").length,
        sig_b64u_chars: sigSlh192Bytes.toString("base64url").length,
      },
      "slhdsa-shake-256s": {
        raw_pubkey_bytes: kSlh256.rawPub.length,
        raw_sig_bytes: sigSlh256Bytes.length,
        pubkey_hex_chars: kSlh256.pubHex.length,
        pubkey_b64u_chars: b64uLen(kSlh256.rawPub.length),
        sig_hex_chars: entrySlh256.sigs["slhdsa-shake-256s"].length,
        sig_b64u_chars: sigSlh256Bytes.toString("base64url").length,
      },
      "mldsa87+slhdsa-shake-256s": {
        raw_pubkey_bytes: pubDualSeal.mldsa87.length / 2 + pubDualSeal["slhdsa-shake-256s"].length / 2,
        raw_sig_bytes: sigMl87Bytes.length + sigSlh256Bytes.length,
        pubkey_hex_chars: pubDualSeal.mldsa87.length + pubDualSeal["slhdsa-shake-256s"].length,
        pubkey_b64u_chars: b64uLen(kMl87.rawPub.length) + b64uLen(kSlh256.rawPub.length),
        sig_hex_chars: (sigMl87Bytes.length + sigSlh256Bytes.length) * 2,
        sig_b64u_chars: sigMl87Bytes.toString("base64url").length + sigSlh256Bytes.toString("base64url").length,
      },
    },
    crypto_runtime: {
      node_version: process.version,
      openssl_version: process.versions.openssl,
      node_license: "MIT",
      openssl_license: "Apache-2.0",
      node_exe_sha256: sha256Hex(fs.readFileSync(process.execPath)),
    },
  };

  fs.writeFileSync(MEASURED_PATH, JSON.stringify(measured, null, 2) + "\n", { encoding: "utf8" });
  console.log(`Generated ${vectors.length} vectors -> ${VECTORS_PATH}`);
  console.log(`Wrote measured sizes -> ${MEASURED_PATH}`);
}

main();
