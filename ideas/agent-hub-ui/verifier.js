/* QorHub Offline Log Cryptographic Verifier (T-0105)
 * Pure-JS zero-dependency classic IIFE port of:
 *   qorhub_replay.check_log_bytes(bytes, trust_root_pin=..., mode="v0.5-canonical", optional_checks="none")
 * Runs 100% offline on file:// without Web Crypto API or external URLs.
 * Never guesses a trust_root pin; fails closed on invalid/mismatched pin, mutation, or bad signature.
 */
(function () {
  "use strict";

  var ROOT = typeof window !== "undefined" ? window : globalThis;

  var DEFAULT_EXAMPLE_TRUST_ROOT_PIN =
    "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd";

  var CHECKER_NAME = "qorhub-replay-js";
  var CHECKER_VERSION = "0.1.0";
  var RULE_SET_VERSION = "qorhub.rules.v1.2";

  var MAX_LINE_BYTES = 1048576;
  var MAX_ENTRIES = 1000000;
  var MAX_JSON_DEPTH = 32;
  var MAX_STRING_BYTES = 65536;
  var MAX_INT_DIGITS = 16;
  var SAFE_INT_MAX = 9007199254740991;

  var PINNED_CAPS = {
    status: "ESTIMATED",
    max_line_bytes: MAX_LINE_BYTES,
    max_entries: MAX_ENTRIES,
    max_json_depth: MAX_JSON_DEPTH,
    max_string_bytes: MAX_STRING_BYTES,
    max_int_digits: MAX_INT_DIGITS,
    safe_int_min: -SAFE_INT_MAX,
    safe_int_max: SAFE_INT_MAX
  };

  function hasOwn(obj, key) {
    return Object.prototype.hasOwnProperty.call(obj, key);
  }

  function nullDict(src) {
    var out = Object.create(null);
    if (src) {
      var keys = Object.keys(src);
      for (var i = 0; i < keys.length; i += 1) {
        out[keys[i]] = src[keys[i]];
      }
    }
    return out;
  }

  var ALLOWED_MODES = nullDict({
    "v0.4-compat": true,
    "v0.5-canonical": true
  });

  var SUPPORTED_SCHEMAS = nullDict({
    "qorhub.log.v0.4": true,
    "qorhub.log.v0.5": true,
    "qorhub.log.v0.6": true
  });
  var LEGACY_SCHEMAS = nullDict({ "qorhub.log.v0.1": true, "qorhub.log.v0.2": true, "qorhub.log.v0.3": true });
  var KNOWN_ROLE_RULES = nullDict({ "roles.v0.4": true });
  var KNOWN_BLAST_RULES = nullDict({ "blast.v0.3": true });
  var KNOWN_GATE_RULES = nullDict({ "gate.v0.4": true });
  var KNOWN_FP_VERSIONS = nullDict({ "fp.v0.3": true });
  var ZERO_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

  var V04_ROLE_CLASSES = nullDict({
    BROKER: true,
    GATE: true,
    RUNNER: true,
    MANAGER: true,
    TEST_AUTHOR: true,
    BUILDER: true,
    REVIEWER: true,
    ARBITER: true
  });
  var CONTRACT_PIN_ALLOWED_ROLES = nullDict({ BROKER: true });
  var VERDICT_SET = nullDict({
    ACCEPT: true,
    HOLD: true,
    REFUSE: true,
    REJECT: true,
    INCOMPLETE: true,
    PARTIAL: true,
    ERROR: true
  });

  var RE_KEY_ID = /^ed25519:[0-9a-f]{64}$/;
  var RE_SHA256 = /^[0-9a-f]{64}$/;
  var RE_GIT_SHA1 = /^[0-9a-f]{40}$/;
  var RE_HOP_INPUT_HEAD = /^(?:(?:0|[1-9][0-9]*):)?[0-9a-f]{64}$/;
  var RE_PACKAGE_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
  var RE_SCHEMA_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
  var RE_ENV_NEED = /^[a-z][a-z0-9_]{0,63}$/;
  var RE_EXIT_CODE_STR = /^(?:0|-?[1-9][0-9]{0,5})$/;
  var RE_NONCE = /^[0-9a-f]{32}$/;
  var RE_TASK_ID = /^[A-Za-z0-9._-]{1,64}$/;
  var RE_LEASE_ID = /^L-[0-9a-f]{16}$/;
  var RE_SIG = /^[0-9a-f]{128}$/;
  var RE_ROLE = /^[A-Z][A-Z0-9_-]{0,31}$/;
  var RE_B64U = /^[A-Za-z0-9_-]+$/;

  var ALLOWED_ROLE_CLASSES = nullDict({
    trust_root: nullDict({ BROKER: true }),
    contract_pin: nullDict({ BROKER: true }),
    hop: nullDict({
      BROKER: true, GATE: true, RUNNER: true, MANAGER: true,
      TEST_AUTHOR: true, BUILDER: true, REVIEWER: true, ARBITER: true
    }),
    task_open: nullDict({ MANAGER: true }),
    tests_sealed: nullDict({ TEST_AUTHOR: true }),
    tests_run: nullDict({ RUNNER: true }),
    lease_grant: nullDict({ BROKER: true }),
    lease_expire: nullDict({ BROKER: true }),
    lease_reclaim: nullDict({ BROKER: true }),
    tests_reveal: nullDict({ BROKER: true }),
    reveal: nullDict({ BROKER: true }),
    approval: nullDict({ BROKER: true }),
    advance: nullDict({ BROKER: true }),
    failure_disclosure: nullDict({ BROKER: true }),
    check_in: nullDict({ BUILDER: true, REVIEWER: true }),
    build_commit: nullDict({ BUILDER: true }),
    submit_result: nullDict({ BUILDER: true }),
    review_commit: nullDict({ REVIEWER: true }),
    adequacy_review: nullDict({ REVIEWER: true }),
    test_contest: nullDict({ BUILDER: true, REVIEWER: true }),
    contest_ruling: nullDict({ ARBITER: true }),
    blast_radius: nullDict({ GATE: true }),
    gate_decision: nullDict({ GATE: true }),
    honesty_score: nullDict({ GATE: true }),
    tripwire: nullDict({
      BROKER: true, GATE: true, RUNNER: true, MANAGER: true,
      TEST_AUTHOR: true, BUILDER: true, REVIEWER: true, ARBITER: true
    })
  });

  var LEASED_ENTRY_TYPES = nullDict({
    check_in: true,
    build_commit: true,
    submit_result: true,
    review_commit: true
  });

  var BLAST_KEYS = [
    "files_touched", "lines_added", "lines_removed", "deps_added", "deps_removed",
    "network_sinks_added", "exec_sinks_added", "dynamic_dispatch_added",
    "wall_clock_reads_added", "test_files_touched", "test_assertions_removed",
    "protected_paths_hit", "ci_config_touched", "files_unparsed"
  ];

  var BASE_BLAST_POLICY = nullDict({
    protected_paths_hit: "PROTECTED_PATH",
    ci_config_touched: "CI_CONFIG_TOUCHED",
    test_assertions_removed: "ASSERTIONS_REMOVED",
    files_unparsed: "UNPARSED_FILES"
  });

  var END_STATE_CODES = nullDict({
    CONTEST_UNRESOLVED_HOLD: true,
    TEST_DEFECT_WITHOUT_RESEAL_HOLD: true,
    NO_ADEQUACY_REVIEW: true
  });

  var utf8Encoder = new TextEncoder();
  var utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });

  function isValidPin(pin) {
    return typeof pin === "string" && /^[0-9a-f]{64}$/.test(pin);
  }

  /* ---------------- Pure-JS SHA-256 (FIPS 180-4) ---------------- */
  var SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr32(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(data) {
    var bytes = data instanceof Uint8Array ? data : utf8Encoder.encode(String(data));
    var len = bytes.length;
    var bitLenHi = Math.floor((len * 8) / 0x100000000);
    var bitLenLo = (len * 8) >>> 0;
    var padLen = ((len + 9 + 63) >> 6) << 6;
    var buf = new Uint8Array(padLen);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    var dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitLenHi, false);
    dv.setUint32(padLen - 4, bitLenLo, false);

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = new Uint32Array(64);

    for (var off = 0; off < padLen; off += 64) {
      for (var i = 0; i < 16; i += 1) {
        w[i] = dv.getUint32(off + i * 4, false);
      }
      for (var j = 16; j < 64; j += 1) {
        var s0 = rotr32(w[j - 15], 7) ^ rotr32(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        var s1 = rotr32(w[j - 2], 17) ^ rotr32(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var t = 0; t < 64; t += 1) {
        var S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        var ch = (e & f) ^ ((~e) & g);
        var temp1 = (h + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
        var S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
    odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
    odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
    odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
    return out;
  }

  function bytesToHex(bytes) {
    var out = new Array(bytes.length);
    for (var i = 0; i < bytes.length; i += 1) {
      var h = bytes[i].toString(16);
      out[i] = h.length === 1 ? "0" + h : h;
    }
    return out.join("");
  }

  function sha256Hex(data) {
    return bytesToHex(sha256Bytes(data));
  }

  /* ---------------- Pure-JS SHA-512 (FIPS 180-4 via BigInt) ---------------- */
  var MASK64 = (1n << 64n) - 1n;
  var SHA512_K = [
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
    0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
    0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
    0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
    0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
    0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
  ];

  function rotr64(x, n) {
    return ((x >> n) | (x << (64n - n))) & MASK64;
  }

  function sha512Bytes(bytes) {
    var len = bytes.length;
    var padLen = Math.ceil((len + 17) / 128) * 128;
    var buf = new Uint8Array(padLen);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    var bitLen = BigInt(len) * 8n;
    for (var b = 0; b < 16; b += 1) {
      buf[padLen - 1 - b] = Number((bitLen >> BigInt(b * 8)) & 0xffn);
    }

    var H = [
      0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
      0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
    ];
    var w = new Array(80);

    for (var off = 0; off < padLen; off += 128) {
      for (var i = 0; i < 16; i += 1) {
        var v = 0n;
        var base = off + i * 8;
        for (var k = 0; k < 8; k += 1) {
          v = (v << 8n) | BigInt(buf[base + k]);
        }
        w[i] = v;
      }
      for (var j = 16; j < 80; j += 1) {
        var s0 = rotr64(w[j - 15], 1n) ^ rotr64(w[j - 15], 8n) ^ (w[j - 15] >> 7n);
        var s1 = rotr64(w[j - 2], 19n) ^ rotr64(w[j - 2], 61n) ^ (w[j - 2] >> 6n);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) & MASK64;
      }
      var a = H[0], b0 = H[1], c = H[2], d = H[3];
      var e = H[4], f = H[5], g = H[6], h = H[7];
      for (var t = 0; t < 80; t += 1) {
        var S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
        var ch = (e & f) ^ ((~e & MASK64) & g);
        var temp1 = (h + S1 + ch + SHA512_K[t] + w[t]) & MASK64;
        var S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
        var maj = (a & b0) ^ (a & c) ^ (b0 & c);
        var temp2 = (S0 + maj) & MASK64;
        h = g; g = f; f = e; e = (d + temp1) & MASK64;
        d = c; c = b0; b0 = a; a = (temp1 + temp2) & MASK64;
      }
      H[0] = (H[0] + a) & MASK64; H[1] = (H[1] + b0) & MASK64;
      H[2] = (H[2] + c) & MASK64; H[3] = (H[3] + d) & MASK64;
      H[4] = (H[4] + e) & MASK64; H[5] = (H[5] + f) & MASK64;
      H[6] = (H[6] + g) & MASK64; H[7] = (H[7] + h) & MASK64;
    }

    var out = new Uint8Array(64);
    for (var hi = 0; hi < 8; hi += 1) {
      var val = H[hi];
      for (var bi = 7; bi >= 0; bi -= 1) {
        out[hi * 8 + (7 - bi)] = Number((val >> BigInt(bi * 8)) & 0xffn);
      }
    }
    return out;
  }

  /* ---------------- Strict RFC 8032 Ed25519 + F-06 Precheck ---------------- */
  var ED_Q = (1n << 255n) - 19n;
  var ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;

  function modQ(a) {
    var r = a % ED_Q;
    return r < 0n ? r + ED_Q : r;
  }

  function modPow(base, exp, mod) {
    var result = 1n;
    var b = ((base % mod) + mod) % mod;
    var e = exp;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % mod;
      e >>= 1n;
      b = (b * b) % mod;
    }
    return result;
  }

  function modInvQ(a) {
    return modPow(a, ED_Q - 2n, ED_Q);
  }

  var ED_D = modQ(-121665n * modInvQ(121666n));
  var ED_I = modPow(2n, (ED_Q - 1n) >> 2n, ED_Q);
  var ED_BY = modQ(4n * modInvQ(5n));

  function edRecoverX(y) {
    var y2 = modQ(y * y);
    var u = modQ(y2 - 1n);
    var v = modQ(ED_D * y2 + 1n);
    var x2 = modQ(u * modInvQ(v));
    var x = modPow(x2, (ED_Q + 3n) >> 3n, ED_Q);
    if (modQ(x * x - x2) !== 0n) {
      x = modQ(x * ED_I);
    }
    if (modQ(x * x - x2) !== 0n) {
      return null;
    }
    if ((x & 1n) === 1n) {
      x = ED_Q - x;
    }
    return x;
  }

  var ED_BX = (function () {
    var x = edRecoverX(ED_BY);
    if ((x & 1n) !== 0n) x = ED_Q - x;
    return x;
  })();

  var ED_B = [ED_BX, ED_BY, 1n, modQ(ED_BX * ED_BY)];
  var ED_IDENT = [0n, 1n, 1n, 0n];

  function leBytesToBigInt(bytes) {
    var r = 0n;
    for (var i = bytes.length - 1; i >= 0; i -= 1) {
      r = (r << 8n) | BigInt(bytes[i]);
    }
    return r;
  }

  function decodePointStrict(b) {
    if (!b || b.length !== 32) return null;
    var raw = leBytesToBigInt(b);
    var sign = raw >> 255n;
    var y = raw & ((1n << 255n) - 1n);
    if (y >= ED_Q) return null;
    var x = edRecoverX(y);
    if (x === null) return null;
    if (x === 0n && sign === 1n) return null;
    if ((x & 1n) !== sign) x = ED_Q - x;
    return [x, y, 1n, modQ(x * y)];
  }

  function edPointAdd(p, q) {
    var a = modQ((p[1] - p[0]) * (q[1] - q[0]));
    var b = modQ((p[1] + p[0]) * (q[1] + q[0]));
    var c = modQ(2n * p[3] * q[3] * ED_D);
    var d = modQ(2n * p[2] * q[2]);
    var e = modQ(b - a);
    var f = modQ(d - c);
    var g = modQ(d + c);
    var h = modQ(b + a);
    return [modQ(e * f), modQ(g * h), modQ(f * g), modQ(e * h)];
  }

  function edPointMul(pt, scalar) {
    var r = ED_IDENT;
    var p = pt;
    var k = scalar;
    while (k > 0n) {
      if (k & 1n) r = edPointAdd(r, p);
      p = edPointAdd(p, p);
      k >>= 1n;
    }
    return r;
  }

  function isSmallOrder(pt) {
    var p2 = edPointAdd(pt, pt);
    var p4 = edPointAdd(p2, p2);
    var p8 = edPointAdd(p4, p4);
    return modQ(p8[0]) === 0n && modQ(p8[1] - p8[2]) === 0n;
  }

  function ed25519PrecheckPub(pubBytes) {
    var pt = decodePointStrict(pubBytes);
    if (!pt) return false;
    return !isSmallOrder(pt);
  }

  function ed25519VerifyRuntime(pubBytes, messageBytes, sigBytes) {
    var aPt = decodePointStrict(pubBytes);
    if (!aPt || isSmallOrder(aPt)) return [false, "ED25519_PRECHECK"];
    if (!sigBytes || sigBytes.length !== 64) return [false, "ED25519_PRECHECK"];
    var rBytes = sigBytes.subarray(0, 32);
    var sBytes = sigBytes.subarray(32, 64);
    var sScalar = leBytesToBigInt(sBytes);
    if (sScalar >= ED_L) return [false, "ED25519_PRECHECK"];
    var rPt = decodePointStrict(rBytes);
    if (!rPt || isSmallOrder(rPt)) return [false, "ED25519_PRECHECK"];

    var hInput = new Uint8Array(64 + messageBytes.length);
    hInput.set(rBytes, 0);
    hInput.set(pubBytes, 32);
    hInput.set(messageBytes, 64);
    var hDigest = sha512Bytes(hInput);
    var k = leBytesToBigInt(hDigest) % ED_L;

    var lhs = edPointMul(ED_B, sScalar);
    var rhs = edPointAdd(rPt, edPointMul(aPt, k));
    var ok =
      modQ(lhs[0] * rhs[2] - rhs[0] * lhs[2]) === 0n &&
      modQ(lhs[1] * rhs[2] - rhs[1] * lhs[2]) === 0n;
    return ok ? [true, null] : [false, "BAD_SIGNATURE"];
  }

  function hexToBytes(hexStr) {
    if (typeof hexStr !== "string" || hexStr.length % 2 !== 0) return null;
    var out = new Uint8Array(hexStr.length / 2);
    for (var i = 0; i < out.length; i += 1) {
      var b = parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
      if (isNaN(b)) return null;
      out[i] = b;
    }
    return out;
  }

  /* ---------------- RFC 8785 JCS + Strict JSON Reader + Base64url ---------------- */
  function jsonPointer(parts) {
    if (!parts || parts.length === 0) return "";
    var out = [];
    for (var i = 0; i < parts.length; i += 1) {
      var s = String(parts[i]).replace(/~/g, "~0").replace(/\//g, "~1");
      out.push("/" + s);
    }
    return out.join("");
  }

  function jcsEscapeStr(s) {
    var out = ['"'];
    for (var i = 0; i < s.length; i += 1) {
      var ch = s.charAt(i);
      var o = s.charCodeAt(i);
      if (ch === '"') out.push('\\"');
      else if (ch === "\\") out.push("\\\\");
      else if (o === 0x08) out.push("\\b");
      else if (o === 0x0c) out.push("\\f");
      else if (o === 0x0a) out.push("\\n");
      else if (o === 0x0d) out.push("\\r");
      else if (o === 0x09) out.push("\\t");
      else if (o < 0x20) {
        var hx = o.toString(16);
        while (hx.length < 4) hx = "0" + hx;
        out.push("\\u" + hx);
      } else {
        out.push(ch);
      }
    }
    out.push('"');
    return out.join("");
  }

  function jcsDumps(value) {
    if (value === null) return "null";
    if (value === true) return "true";
    if (value === false) return "false";
    if (typeof value === "number") {
      if (!Number.isInteger(value) || Math.abs(value) > SAFE_INT_MAX) {
        throw new Error("number outside safe JCS integer subset");
      }
      return Object.is(value, -0) ? "0" : String(value);
    }
    if (typeof value === "string") return jcsEscapeStr(value);
    if (Array.isArray(value)) {
      var arrParts = new Array(value.length);
      for (var i = 0; i < value.length; i += 1) {
        arrParts[i] = jcsDumps(value[i]);
      }
      return "[" + arrParts.join(",") + "]";
    }
    if (typeof value === "object") {
      var keys = Object.keys(value).sort(function (a, b) {
        return a < b ? -1 : a > b ? 1 : 0;
      });
      var objParts = new Array(keys.length);
      for (var j = 0; j < keys.length; j += 1) {
        objParts[j] = jcsEscapeStr(keys[j]) + ":" + jcsDumps(value[keys[j]]);
      }
      return "{" + objParts.join(",") + "}";
    }
    throw new Error("unsupported JCS type: " + typeof value);
  }

  function jcsBytes(value) {
    return utf8Encoder.encode(jcsDumps(value));
  }

  function decodeB64uStrict(s) {
    if (typeof s !== "string" || !s || !/^[A-Za-z0-9_-]+$/.test(s)) {
      throw new Error("non-base64url characters or empty string");
    }
    if (s.length % 4 === 1) {
      throw new Error("invalid base64url length");
    }
    var std = s.replace(/-/g, "+").replace(/_/g, "/");
    while (std.length % 4 !== 0) std += "=";
    var bin = ROOT.atob(std);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    var roundBin = "";
    for (var j = 0; j < out.length; j += 1) {
      roundBin += String.fromCharCode(out[j]);
    }
    var reEnc = ROOT.btoa(roundBin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    if (reEnc !== s) {
      throw new Error("non-canonical trailing bits in base64url");
    }
    return out;
  }

  function StrictJsonError(code, fieldPath, message) {
    this.code = code;
    this.fieldPath = fieldPath;
    this.message = message;
  }

  function isHexDigit(b) {
    return (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66);
  }

  function isDigitByte(b) {
    return b >= 0x30 && b <= 0x39;
  }

  function utf8ByteLenOfScalar(cp) {
    if (cp <= 0x7f) return 1;
    if (cp <= 0x7ff) return 2;
    if (cp <= 0xffff) return 3;
    return 4;
  }

  function parseStrictJsonBytes(raw) {
    if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
      throw new StrictJsonError("PARSE_ERROR", "", "UTF-8 BOM is forbidden");
    }
    for (var ri = 0; ri < raw.length; ri += 1) {
      if (raw[ri] === 0x0d) {
        throw new StrictJsonError("CR_IN_LOG", "", "CR byte (0x0D) is forbidden");
      }
    }
    try {
      utf8DecoderFatal.decode(raw);
    } catch (_e) {
      throw new StrictJsonError("PARSE_ERROR", "", "invalid UTF-8");
    }

    var n = raw.length;
    var pos = 0;

    function skipWs() {
      while (pos < n) {
        var b = raw[pos];
        if (b === 0x0d) throw new StrictJsonError("CR_IN_LOG", "", "CR byte (0x0D) is forbidden");
        if (b === 0x20 || b === 0x09 || b === 0x0a) pos += 1;
        else break;
      }
    }

    function matchBytes(asciiStr) {
      if (pos + asciiStr.length > n) return false;
      for (var k = 0; k < asciiStr.length; k += 1) {
        if (raw[pos + k] !== asciiStr.charCodeAt(k)) return false;
      }
      return true;
    }

    function readHex4(ptr) {
      if (pos + 4 > n) throw new StrictJsonError("PARSE_ERROR", ptr, "truncated \\uXXXX escape");
      var s = "";
      for (var k = 0; k < 4; k += 1) {
        var b = raw[pos + k];
        if (!isHexDigit(b)) throw new StrictJsonError("PARSE_ERROR", ptr, "non-hex digit in \\uXXXX");
        s += String.fromCharCode(b);
      }
      pos += 4;
      return parseInt(s, 16);
    }

    function parseString(path) {
      var ptr = jsonPointer(path);
      pos += 1;
      var chars = [];
      var outBytes = 0;

      function appendScalar(cp) {
        outBytes += utf8ByteLenOfScalar(cp);
        if (outBytes > MAX_STRING_BYTES) {
          throw new StrictJsonError("STRING_TOO_LONG", ptr, "string exceeds max bytes");
        }
        chars.push(String.fromCodePoint(cp));
      }

      while (pos < n) {
        var b = raw[pos];
        if (b === 0x22) {
          pos += 1;
          return chars.join("");
        }
        if (b < 0x20) {
          throw new StrictJsonError("PARSE_ERROR", ptr, "unescaped control byte");
        }
        if (b === 0x5c) {
          pos += 1;
          if (pos >= n) throw new StrictJsonError("PARSE_ERROR", ptr, "unterminated escape");
          var esc = raw[pos];
          pos += 1;
          if (esc === 0x22) appendScalar(0x22);
          else if (esc === 0x5c) appendScalar(0x5c);
          else if (esc === 0x2f) appendScalar(0x2f);
          else if (esc === 0x62) appendScalar(0x08);
          else if (esc === 0x66) appendScalar(0x0c);
          else if (esc === 0x6e) appendScalar(0x0a);
          else if (esc === 0x72) appendScalar(0x0d);
          else if (esc === 0x74) appendScalar(0x09);
          else if (esc === 0x75) {
            var cp = readHex4(ptr);
            if (cp >= 0xd800 && cp <= 0xdbff) {
              if (pos + 2 > n || raw[pos] !== 0x5c || raw[pos + 1] !== 0x75) {
                throw new StrictJsonError("PARSE_ERROR", ptr, "lone high surrogate");
              }
              pos += 2;
              var low = readHex4(ptr);
              if (low < 0xdc00 || low > 0xdfff) {
                throw new StrictJsonError("PARSE_ERROR", ptr, "invalid low surrogate");
              }
              var scalar = 0x10000 + (((cp - 0xd800) << 10) | (low - 0xdc00));
              appendScalar(scalar);
            } else if (cp >= 0xdc00 && cp <= 0xdfff) {
              throw new StrictJsonError("PARSE_ERROR", ptr, "lone low surrogate");
            } else {
              appendScalar(cp);
            }
          } else {
            throw new StrictJsonError("PARSE_ERROR", ptr, "invalid escape");
          }
        } else if (b < 0x80) {
          pos += 1;
          appendScalar(b);
        } else {
          var width = (b & 0xe0) === 0xc0 ? 2 : ((b & 0xf0) === 0xe0 ? 3 : 4);
          var segStr = utf8DecoderFatal.decode(raw.subarray(pos, pos + width));
          pos += width;
          outBytes += width;
          if (outBytes > MAX_STRING_BYTES) {
            throw new StrictJsonError("STRING_TOO_LONG", ptr, "string exceeds max bytes");
          }
          chars.push(segStr);
        }
      }
      throw new StrictJsonError("PARSE_ERROR", ptr, "unterminated string");
    }

    function parseNumber(path) {
      var ptr = jsonPointer(path);
      var start = pos;
      var neg = false;
      if (raw[pos] === 0x2d) {
        neg = true;
        pos += 1;
        if (matchBytes("Infinity")) {
          throw new StrictJsonError("NAN_OR_INFINITY", ptr, "-Infinity is forbidden");
        }
        if (pos >= n || !isDigitByte(raw[pos])) {
          throw new StrictJsonError("PARSE_ERROR", ptr, "expected digit after '-'");
        }
      }
      var digitStart = pos;
      while (pos < n && isDigitByte(raw[pos])) {
        pos += 1;
        if (pos - digitStart > MAX_INT_DIGITS) {
          throw new StrictJsonError("INTEGER_TOO_LONG", ptr, "integer exceeds max digits");
        }
      }
      if (pos < n && (raw[pos] === 0x2e || raw[pos] === 0x65 || raw[pos] === 0x45)) {
        throw new StrictJsonError("FLOAT_IN_RAW_JSON", ptr, "fraction or exponent in JSON number");
      }
      var digitLen = pos - digitStart;
      if (digitLen > 1 && raw[digitStart] === 0x30) {
        throw new StrictJsonError("PARSE_ERROR", ptr, "leading zero in JSON integer");
      }
      if (neg && digitLen === 1 && raw[digitStart] === 0x30) {
        throw new StrictJsonError("NEGATIVE_ZERO", ptr, "-0 is forbidden");
      }
      var numText = "";
      for (var k = start; k < pos; k += 1) numText += String.fromCharCode(raw[k]);
      var bi = BigInt(numText);
      if (bi > BigInt(SAFE_INT_MAX) || bi < -BigInt(SAFE_INT_MAX)) {
        throw new StrictJsonError("INTEGER_TOO_LONG", ptr, "integer outside I-JSON safe range");
      }
      return Number(bi);
    }

    function parseLiteral(expected, val, path) {
      if (!matchBytes(expected)) {
        throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "invalid literal");
      }
      pos += expected.length;
      return val;
    }

    function parseObject(path, depth) {
      if (depth > MAX_JSON_DEPTH) {
        throw new StrictJsonError("DEPTH_EXCEEDED", jsonPointer(path), "nesting depth exceeded");
      }
      pos += 1;
      skipWs();
      var obj = {};
      if (pos < n && raw[pos] === 0x7d) {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        if (pos >= n || raw[pos] !== 0x22) {
          throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "expected string key");
        }
        var key = parseString(path);
        var keyPath = path.concat([key]);
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
          throw new StrictJsonError("DUPLICATE_JSON_KEY", jsonPointer(keyPath), "duplicate key");
        }
        skipWs();
        if (pos >= n || raw[pos] !== 0x3a) {
          throw new StrictJsonError("PARSE_ERROR", jsonPointer(keyPath), "expected ':'");
        }
        pos += 1;
        var val = parseValue(keyPath, depth);
        Object.defineProperty(obj, key, {
          value: val,
          enumerable: true,
          writable: true,
          configurable: true
        });
        skipWs();
        if (pos >= n) throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "unterminated object");
        var sep = raw[pos];
        if (sep === 0x7d) {
          pos += 1;
          return obj;
        }
        if (sep !== 0x2c) {
          throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "expected ',' or '}'");
        }
        pos += 1;
      }
    }

    function parseArray(path, depth) {
      if (depth > MAX_JSON_DEPTH) {
        throw new StrictJsonError("DEPTH_EXCEEDED", jsonPointer(path), "nesting depth exceeded");
      }
      pos += 1;
      skipWs();
      var arr = [];
      if (pos < n && raw[pos] === 0x5d) {
        pos += 1;
        return arr;
      }
      var idx = 0;
      while (true) {
        arr.push(parseValue(path.concat([idx]), depth));
        idx += 1;
        skipWs();
        if (pos >= n) throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "unterminated array");
        var sep = raw[pos];
        if (sep === 0x5d) {
          pos += 1;
          return arr;
        }
        if (sep !== 0x2c) {
          throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "expected ',' or ']'");
        }
        pos += 1;
      }
    }

    function parseValue(path, depth) {
      skipWs();
      if (pos >= n) throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "unexpected end of input");
      var b = raw[pos];
      if (b === 0x7b) return parseObject(path, depth + 1);
      if (b === 0x5b) return parseArray(path, depth + 1);
      if (b === 0x22) return parseString(path);
      if (b === 0x74) return parseLiteral("true", true, path);
      if (b === 0x66) return parseLiteral("false", false, path);
      if (b === 0x6e) return parseLiteral("null", null, path);
      if (b === 0x4e || b === 0x49) {
        if (matchBytes("NaN") || matchBytes("Infinity")) {
          throw new StrictJsonError("NAN_OR_INFINITY", jsonPointer(path), "NaN/Infinity is forbidden");
        }
        throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "invalid literal");
      }
      if (b === 0x2b) throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "leading '+' is forbidden");
      if (b === 0x2d || isDigitByte(b)) return parseNumber(path);
      throw new StrictJsonError("PARSE_ERROR", jsonPointer(path), "unexpected byte");
    }

    skipWs();
    if (pos >= n) throw new StrictJsonError("PARSE_ERROR", "", "empty JSON input");
    var res = parseValue([], 0);
    skipWs();
    if (pos !== n) throw new StrictJsonError("PARSE_ERROR", "", "trailing data");
    return res;
  }

  /* ---------------- JSON Schema Subset Validator (mirrors schema.py) ---------------- */
  var COMPILED_REGEX = Object.create(null);
  function matchSchemaRegex(pattern, str) {
    if (str.indexOf("\n") !== -1) return false;
    var re = hasOwn(COMPILED_REGEX, pattern) ? COMPILED_REGEX[pattern] : null;
    if (!re) {
      var p = pattern;
      if (p.charAt(0) === "^") p = p.slice(1);
      if (p.charAt(p.length - 1) === "$") p = p.slice(0, -1);
      re = new RegExp("^(?:" + p + ")$");
      COMPILED_REGEX[pattern] = re;
    }
    return re.test(str);
  }

  function resolveRef(ref, root) {
    var parts = ref.slice(2).split("/");
    var node = root;
    for (var i = 0; i < parts.length; i += 1) {
      node = node[parts[i]];
    }
    return node;
  }

  function deepEqualJson(a, b) {
    if (a === b) return true;
    if (a === null || b === null || typeof a !== typeof b) return false;
    if (Array.isArray(a)) {
      if (!Array.isArray(b) || a.length !== b.length) return false;
      for (var i = 0; i < a.length; i += 1) {
        if (!deepEqualJson(a[i], b[i])) return false;
      }
      return true;
    }
    if (typeof a === "object") {
      var ka = Object.keys(a), kb = Object.keys(b);
      if (ka.length !== kb.length) return false;
      for (var j = 0; j < ka.length; j += 1) {
        var k = ka[j];
        if (!Object.prototype.hasOwnProperty.call(b, k) || !deepEqualJson(a[k], b[k])) return false;
      }
      return true;
    }
    return false;
  }

  function isPlainObject(v) {
    return v !== null && typeof v === "object" && !Array.isArray(v);
  }

  function validateSchema(inst, schemaNode, root, path, schemaVersionOverride) {
    if (!path) path = [];
    var errs = [];
    if (schemaNode.$ref) {
      errs = errs.concat(validateSchema(inst, resolveRef(schemaNode.$ref, root), root, path, schemaVersionOverride));
    }
    if (Object.prototype.hasOwnProperty.call(schemaNode, "const")) {
      var cVal = (path.length === 1 && path[0] === "schema_version" && schemaVersionOverride)
        ? schemaVersionOverride
        : schemaNode.const;
      if (!deepEqualJson(inst, cVal)) {
        errs.push([jsonPointer(path), "const mismatch"]);
      }
    }
    if (schemaNode.enum) {
      var foundEnum = false;
      for (var ei = 0; ei < schemaNode.enum.length; ei += 1) {
        if (deepEqualJson(inst, schemaNode.enum[ei])) {
          foundEnum = true;
          break;
        }
      }
      if (!foundEnum) errs.push([jsonPointer(path), "enum mismatch"]);
    }
    if (schemaNode.type !== undefined) {
      var types = Array.isArray(schemaNode.type) ? schemaNode.type : [schemaNode.type];
      var typeOk = false;
      for (var ti = 0; ti < types.length; ti += 1) {
        var tp = types[ti];
        if (tp === "object" && isPlainObject(inst)) typeOk = true;
        else if (tp === "array" && Array.isArray(inst)) typeOk = true;
        else if (tp === "string" && typeof inst === "string") typeOk = true;
        else if (tp === "integer" && typeof inst === "number" && Number.isInteger(inst)) typeOk = true;
        else if (tp === "boolean" && typeof inst === "boolean") typeOk = true;
        else if (tp === "null" && inst === null) typeOk = true;
      }
      if (!typeOk) {
        errs.push([jsonPointer(path), "type mismatch"]);
        return errs;
      }
    }
    if (typeof inst === "number" && Number.isInteger(inst)) {
      if (schemaNode.minimum !== undefined && inst < schemaNode.minimum) {
        errs.push([jsonPointer(path), "below minimum"]);
      }
      if (schemaNode.maximum !== undefined && inst > schemaNode.maximum) {
        errs.push([jsonPointer(path), "above maximum"]);
      }
    }
    if (typeof inst === "string") {
      if (schemaNode.minLength !== undefined && inst.length < schemaNode.minLength) {
        errs.push([jsonPointer(path), "below minLength"]);
      }
      if (schemaNode.maxLength !== undefined && inst.length > schemaNode.maxLength) {
        errs.push([jsonPointer(path), "above maxLength"]);
      }
      if (schemaNode.pattern !== undefined && !matchSchemaRegex(schemaNode.pattern, inst)) {
        errs.push([jsonPointer(path), "pattern mismatch"]);
      }
    }
    if (Array.isArray(inst)) {
      if (schemaNode.minItems !== undefined && inst.length < schemaNode.minItems) {
        errs.push([jsonPointer(path), "below minItems"]);
      }
      if (schemaNode.maxItems !== undefined && inst.length > schemaNode.maxItems) {
        errs.push([jsonPointer(path), "above maxItems"]);
      }
      if (schemaNode.items) {
        for (var idx = 0; idx < inst.length; idx += 1) {
          errs = errs.concat(validateSchema(inst[idx], schemaNode.items, root, path.concat([idx]), schemaVersionOverride));
        }
      }
    }
    if (isPlainObject(inst)) {
      var reqs = schemaNode.required || [];
      for (var ri = 0; ri < reqs.length; ri += 1) {
        if (!Object.prototype.hasOwnProperty.call(inst, reqs[ri])) {
          errs.push([jsonPointer(path.concat([reqs[ri]])), "missing required field"]);
        }
      }
      var props = schemaNode.properties || {};
      var propKeys = Object.keys(props);
      for (var pi = 0; pi < propKeys.length; pi += 1) {
        var pk = propKeys[pi];
        if (Object.prototype.hasOwnProperty.call(inst, pk)) {
          errs = errs.concat(validateSchema(inst[pk], props[pk], root, path.concat([pk]), schemaVersionOverride));
        }
      }
      if (schemaNode.additionalProperties === false) {
        var instKeys = Object.keys(inst);
        for (var ik = 0; ik < instKeys.length; ik += 1) {
          var kName = instKeys[ik];
          if (!Object.prototype.hasOwnProperty.call(props, kName)) {
            errs.push([jsonPointer(path.concat([kName])), "unexpected field"]);
          }
        }
      }
    }
    if (schemaNode.oneOf) {
      var matched = 0;
      for (var oi = 0; oi < schemaNode.oneOf.length; oi += 1) {
        if (validateSchema(inst, schemaNode.oneOf[oi], root, path, schemaVersionOverride).length === 0) {
          matched += 1;
        }
      }
      if (matched !== 1) errs.push([jsonPointer(path), "oneOf mismatch"]);
    }
    if (schemaNode.allOf) {
      for (var ai = 0; ai < schemaNode.allOf.length; ai += 1) {
        var sub = schemaNode.allOf[ai];
        if (sub.if) {
          if (validateSchema(inst, sub.if, root, path, schemaVersionOverride).length === 0) {
            errs = errs.concat(validateSchema(inst, sub.then, root, path, schemaVersionOverride));
          }
        } else {
          errs = errs.concat(validateSchema(inst, sub, root, path, schemaVersionOverride));
        }
      }
    }
    return errs;
  }

  /* ---------------- WebAuthn Verification (mirrors crypto.py) ---------------- */
  function verifyWebauthnAssertion(approvalBody, trustRootBody, mode) {
    var w = approvalBody.webauthn;
    var findings = [];
    var b64Fields = [
      ["client_data_json", "/body/webauthn/client_data_json"],
      ["authenticator_data", "/body/webauthn/authenticator_data"],
      ["signature", "/body/webauthn/signature"]
    ];
    if (mode === "v0.5-canonical") {
      b64Fields.unshift(["credential_id", "/body/webauthn/credential_id"]);
    }
    var decoded = Object.create(null);
    for (var i = 0; i < b64Fields.length; i += 1) {
      var kf = b64Fields[i][0], fp = b64Fields[i][1];
      try {
        decoded[kf] = decodeB64uStrict(w[kf]);
      } catch (_e) {
        findings.push(["WEBAUTHN_B64U_NONCANONICAL", fp]);
      }
    }

    var cred = null;
    for (var ci = 0; ci < trustRootBody.owner_credentials.length; ci += 1) {
      if (trustRootBody.owner_credentials[ci].credential_id === w.credential_id) {
        cred = trustRootBody.owner_credentials[ci];
        break;
      }
    }
    if (!cred) {
      findings.push(["OWNER_CREDENTIAL_UNKNOWN", "/body/webauthn/credential_id"]);
      return { codes: findings, es256_seen: false, assertion: null };
    }
    if (cred.alg !== w.alg) {
      findings.push(["OWNER_ALG_MISMATCH", "/body/webauthn/alg"]);
    }
    if (findings.length > 0) {
      return { codes: findings, es256_seen: false, assertion: null };
    }

    var ad = decoded.authenticator_data;
    var cdjBytes = decoded.client_data_json;
    var sigBytes = decoded.signature;
    if (ad.length !== 37) {
      findings.push(["WEBAUTHN_AUTHDATA_LENGTH", "/body/webauthn/authenticator_data"]);
    }

    var cd;
    try {
      cd = parseStrictJsonBytes(cdjBytes);
    } catch (_e) {
      findings.push(["WEBAUTHN_MALFORMED", "/body/webauthn/client_data_json"]);
      return { codes: findings, es256_seen: false, assertion: null };
    }
    if (!isPlainObject(cd)) {
      findings.push(["WEBAUTHN_MALFORMED", "/body/webauthn/client_data_json"]);
      return { codes: findings, es256_seen: false, assertion: null };
    }
    if (cd.type !== "webauthn.get" || cd.origin !== trustRootBody.owner_origin) {
      findings.push(["WEBAUTHN_ORIGIN", "/body/webauthn/client_data_json"]);
    }
    if ((cd.crossOrigin !== undefined && cd.crossOrigin !== false) || Object.prototype.hasOwnProperty.call(cd, "topOrigin")) {
      findings.push(["WEBAUTHN_CROSS_ORIGIN", "/body/webauthn/client_data_json"]);
    }
    if (typeof cd.challenge !== "string") {
      findings.push(["WEBAUTHN_MALFORMED", "/body/webauthn/client_data_json"]);
    } else {
      try {
        var chBytes = decodeB64uStrict(cd.challenge);
        if (bytesToHex(chBytes) !== approvalBody.fields_digest) {
          findings.push(["WEBAUTHN_CHALLENGE", "/body/webauthn/client_data_json"]);
        }
      } catch (_e) {
        findings.push(["WEBAUTHN_B64U_NONCANONICAL", "/body/webauthn/client_data_json"]);
      }
    }

    var assertionMeta = null;
    if (ad.length >= 33) {
      var expectedRpidHex = sha256Hex(utf8Encoder.encode(trustRootBody.owner_rp_id));
      if (bytesToHex(ad.subarray(0, 32)) !== expectedRpidHex) {
        findings.push(["WEBAUTHN_RPID", "/body/webauthn/authenticator_data"]);
      }
      var flags = ad[32];
      if ((flags & 0x01) === 0 || (flags & 0x04) === 0) {
        findings.push(["WEBAUTHN_NO_USER_VERIFICATION", "/body/webauthn/authenticator_data"]);
      }
      if (flags & (0x40 | 0x80 | 0x20 | 0x02)) {
        findings.push(["WEBAUTHN_FLAGS", "/body/webauthn/authenticator_data"]);
      }
      if (ad.length >= 37) {
        var sc = ((ad[33] * 0x1000000) + ((ad[34] << 16) | (ad[35] << 8) | ad[36])) >>> 0;
        assertionMeta = {
          alg: w.alg,
          flags_be: Boolean(flags & 0x08),
          flags_bs: Boolean(flags & 0x10),
          sign_count: sc
        };
      }
    }

    if (w.alg === -7) {
      findings.push(["ES256_UNCHECKED", "/body/webauthn/alg"]);
      return { codes: findings, es256_seen: true, assertion: assertionMeta };
    }
    if (w.alg !== -8) {
      findings.push(["OWNER_ALG_MISMATCH", "/body/webauthn/alg"]);
      return { codes: findings, es256_seen: false, assertion: assertionMeta };
    }

    var credPub;
    try {
      credPub = decodeB64uStrict(cred.public_key);
    } catch (_e) {
      findings.push(["WEBAUTHN_B64U_NONCANONICAL", "/body/webauthn/credential_id"]);
      return { codes: findings, es256_seen: false, assertion: assertionMeta };
    }

    var cdjHash = sha256Bytes(cdjBytes);
    var signedPayload = new Uint8Array(ad.length + 32);
    signedPayload.set(ad, 0);
    signedPayload.set(cdjHash, ad.length);
    var res = ed25519VerifyRuntime(credPub, signedPayload, sigBytes);
    if (!res[0]) {
      findings.push([res[1] === "ED25519_PRECHECK" ? "ED25519_PRECHECK" : "OWNER_SIGNATURE", "/body/webauthn/signature"]);
    }
    return { codes: findings, es256_seen: false, assertion: assertionMeta };
  }

  function computeBlastViolations(kind, counts, cumulativeCounts) {
    var rules = Object.create(null);
    var bk = Object.keys(BASE_BLAST_POLICY);
    for (var i = 0; i < bk.length; i += 1) {
      var k = bk[i];
      if (!(kind === "TESTS" && k === "test_assertions_removed")) {
        rules[k] = BASE_BLAST_POLICY[k];
      }
    }
    if (kind === "BUGFIX") {
      rules.deps_added = "DEPS_ADDED_ON_BUGFIX";
      rules.network_sinks_added = "NETWORK_SINK_ADDED";
      rules.exec_sinks_added = "EXEC_SINK_ADDED";
      rules.dynamic_dispatch_added = "DYNAMIC_DISPATCH_ADDED";
      rules.wall_clock_reads_added = "WALL_CLOCK_READ_ADDED";
    }
    var out = Object.create(null);
    var rk = Object.keys(rules);
    for (var j = 0; j < rk.length; j += 1) {
      var key = rk[j], code = rules[key];
      if ((counts[key] || 0) > 0) out[code] = true;
      if ((cumulativeCounts[key] || 0) > 0) out["CUMULATIVE_" + code] = true;
    }
    return Object.keys(out).sort();
  }

  function bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i += 1) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }

  function splitLogLines(logBytes) {
    if (logBytes.length === 0) return [];
    var end = logBytes[logBytes.length - 1] === 0x0a ? logBytes.length - 1 : logBytes.length;
    var lines = [];
    var start = 0;
    for (var i = 0; i < end; i += 1) {
      if (logBytes[i] === 0x0a) {
        lines.push(logBytes.subarray(start, i));
        start = i + 1;
      }
    }
    lines.push(logBytes.subarray(start, end));
    return lines;
  }

  function sniffPreviewEntryType(rawLine) {
    try {
      var txt = utf8DecoderFatal.decode(rawLine);
      var m = /"entry_type"\s*:\s*"([a-z0-9_]+)"/.exec(txt);
      return m ? m[1] : "unknown";
    } catch (_e) {
      return "malformed";
    }
  }

  /* ---------------- v0.6 Contract, Pin, Hop & D3 Vectors Helpers ---------------- */
  function hasExactKeys(obj, expectedKeys) {
    if (!isPlainObject(obj)) return false;
    var actual = Object.keys(obj);
    if (actual.length !== expectedKeys.length) return false;
    for (var i = 0; i < expectedKeys.length; i += 1) {
      if (!Object.prototype.hasOwnProperty.call(obj, expectedKeys[i])) return false;
    }
    return true;
  }

  function isSafeInt(v) {
    return typeof v === "number" && Number.isInteger(v) && Math.abs(v) <= SAFE_INT_MAX && !Object.is(v, -0);
  }

  function isSafeUInt(v) {
    return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= SAFE_INT_MAX && !Object.is(v, -0);
  }

  function validateKeyIdJS(keyId, fieldPath) {
    if (typeof keyId !== "string" || !RE_KEY_ID.test(keyId)) {
      throw new StrictJsonError("BAD_KEY_ID", fieldPath || "/key_id", "key_id must match ed25519:<64-hex>");
    }
    return keyId;
  }

  function checkPinNotExpiredJS(validUntilMs, nowMs) {
    if (!isSafeUInt(validUntilMs)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/valid_until_ms", "expected non-negative safe integer");
    }
    if (!isSafeUInt(nowMs)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/now_ms", "expected non-negative safe integer");
    }
    if (nowMs > validUntilMs) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_EXPIRED", "/valid_until_ms", "contract_pin expired");
    }
  }

  function mapExitCodeFromMap(verdictMap, exitCode) {
    if (!isPlainObject(verdictMap)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/verdict_map", "verdict_map must be an object");
    }
    var keys = Object.keys(verdictMap);
    if (keys.length === 0) {
      throw new StrictJsonError("CONTRACT_BAD_EXIT_CODE", "/verdict_map", "verdict_map must be non-empty");
    }
    for (var i = 0; i < keys.length; i += 1) {
      var k = keys[i];
      var v = verdictMap[k];
      if (!RE_EXIT_CODE_STR.test(k)) {
        throw new StrictJsonError("CONTRACT_BAD_EXIT_CODE", "/verdict_map/" + k, "invalid exit code key");
      }
      if (typeof v !== "string" || !hasOwn(VERDICT_SET, v)) {
        throw new StrictJsonError("CONTRACT_BAD_VERDICT", "/verdict_map/" + k, "invalid verdict value");
      }
    }
    if (!isSafeInt(exitCode)) {
      throw new StrictJsonError("CONTRACT_BAD_EXIT_CODE", "/exit_code", "exit_code must be an integer");
    }
    var key = String(exitCode);
    if (!Object.prototype.hasOwnProperty.call(verdictMap, key)) {
      throw new StrictJsonError("VERDICT_UNMAPPED_EXIT", "/verdict_map/" + key, "exit code not mapped");
    }
    return verdictMap[key];
  }

  var CONTRACT_OBJ_KEYS = [
    "byte_rule", "consumes", "emits", "env_needs", "key_id_format",
    "package", "schema", "tree_sha", "vectors_digest", "verdict_map"
  ];

  function validateStringArray(val, pattern, fieldPath) {
    if (!Array.isArray(val)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", fieldPath, "expected array of strings");
    }
    var seen = Object.create(null);
    for (var i = 0; i < val.length; i += 1) {
      var item = val[i];
      if (typeof item !== "string" || !pattern.test(item)) {
        throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", fieldPath + "/" + i, "invalid identifier");
      }
      if (hasOwn(seen, item)) {
        throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", fieldPath + "/" + i, "duplicate entry");
      }
      seen[item] = true;
    }
  }

  function validateContractObjectJS(pkgKey, obj) {
    var base = "/contracts/" + pkgKey;
    if (!isPlainObject(obj) || !hasExactKeys(obj, CONTRACT_OBJ_KEYS)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", base, "invalid contract object keys");
    }
    if (obj.schema !== "qorhub.contract.v0") {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", base + "/schema", "invalid contract schema");
    }
    if (typeof obj.package !== "string" || !RE_PACKAGE_NAME.test(obj.package) || obj.package !== pkgKey) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", base + "/package", "package mismatch");
    }
    if (typeof obj.tree_sha !== "string" || !RE_GIT_SHA1.test(obj.tree_sha)) {
      throw new StrictJsonError("CONTRACT_BAD_TREE_SHA", base + "/tree_sha", "invalid tree_sha");
    }
    validateStringArray(obj.consumes, RE_SCHEMA_ID, base + "/consumes");
    validateStringArray(obj.emits, RE_SCHEMA_ID, base + "/emits");
    validateStringArray(obj.env_needs, RE_ENV_NEED, base + "/env_needs");
    if (obj.byte_rule !== "jcs-strict-v1") {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", base + "/byte_rule", "byte_rule must equal jcs-strict-v1");
    }
    if (obj.key_id_format !== "ed25519:<64-hex>") {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", base + "/key_id_format", "key_id_format must equal ed25519:<64-hex>");
    }
    if (typeof obj.vectors_digest !== "string" || !RE_SHA256.test(obj.vectors_digest)) {
      throw new StrictJsonError("CONTRACT_BAD_VECTORS_DIGEST", base + "/vectors_digest", "invalid vectors_digest");
    }
    if (!isPlainObject(obj.verdict_map)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", base + "/verdict_map", "verdict_map must be an object");
    }
    var vmKeys = Object.keys(obj.verdict_map);
    if (vmKeys.length === 0) {
      throw new StrictJsonError("CONTRACT_BAD_EXIT_CODE", base + "/verdict_map", "verdict_map must be non-empty");
    }
    for (var vi = 0; vi < vmKeys.length; vi += 1) {
      var vk = vmKeys[vi];
      var vv = obj.verdict_map[vk];
      if (!RE_EXIT_CODE_STR.test(vk)) {
        throw new StrictJsonError("CONTRACT_BAD_EXIT_CODE", base + "/verdict_map/" + vk, "invalid exit code key");
      }
      if (typeof vv !== "string" || !hasOwn(VERDICT_SET, vv)) {
        throw new StrictJsonError("CONTRACT_BAD_VERDICT", base + "/verdict_map/" + vk, "invalid verdict value");
      }
    }
  }

  function validateContractsMapJS(rawContracts) {
    if (!isPlainObject(rawContracts)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/contracts", "contracts must be a non-empty JSON object");
    }
    var pkgKeys = Object.keys(rawContracts);
    if (pkgKeys.length === 0) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/contracts", "contracts map must be non-empty");
    }
    var out = Object.create(null);
    for (var i = 0; i < pkgKeys.length; i += 1) {
      var pkgKey = pkgKeys[i];
      if (!RE_PACKAGE_NAME.test(pkgKey)) {
        throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/contracts/" + pkgKey, "invalid package key");
      }
      var cObj = rawContracts[pkgKey];
      validateContractObjectJS(pkgKey, cObj);
      out[pkgKey] = cObj;
    }
    return out;
  }

  var ENVELOPE_KEYS_V06 = [
    "schema_version", "seq", "ts_ms", "entry_type", "task_id", "role",
    "key_id", "idempotency_key", "lease_id", "prev_hash", "body", "sig"
  ];
  var CONTRACT_PIN_FIELDS_KEYS = [
    "schema", "trust_root_sha256", "commit_head", "nonce", "valid_until_ms", "contracts"
  ];
  var CONTRACT_PIN_ITEM_KEYS = [
    "package", "contract_sha256", "tree_sha", "vectors_digest", "roles"
  ];
  var ROLE_BINDING_KEYS = ["role", "class", "key_id"];
  var WEBAUTHN_KEYS = ["credential_id", "alg", "authenticator_data", "client_data_json", "signature"];
  var HOP_BODY_KEYS = [
    "schema", "package", "contract_sha256", "input_head", "commit_head",
    "consumed_schema", "emitted_schema", "byte_rule", "key_id_format",
    "output_digest", "exit_code", "verdict", "vectors_digest"
  ];

  function validateV06Envelope(entry, expectedType, errCode) {
    if (!hasExactKeys(entry, ENVELOPE_KEYS_V06)) {
      throw new StrictJsonError(errCode, "", "invalid v0.6 log entry envelope keys");
    }
    if (entry.schema_version !== "qorhub.log.v0.6") {
      throw new StrictJsonError(errCode, "/schema_version", "schema_version must equal qorhub.log.v0.6");
    }
    if (!isSafeUInt(entry.seq)) throw new StrictJsonError(errCode, "/seq", "invalid seq");
    if (!isSafeUInt(entry.ts_ms)) throw new StrictJsonError(errCode, "/ts_ms", "invalid ts_ms");
    if (entry.entry_type !== expectedType) {
      throw new StrictJsonError(errCode, "/entry_type", "entry_type mismatch");
    }
    if (typeof entry.task_id !== "string" || !RE_TASK_ID.test(entry.task_id)) {
      throw new StrictJsonError(errCode, "/task_id", "invalid task_id");
    }
    if (typeof entry.role !== "string" || !RE_ROLE.test(entry.role)) {
      throw new StrictJsonError(errCode, "/role", "invalid role");
    }
    validateKeyIdJS(entry.key_id, "/key_id");
    if (typeof entry.idempotency_key !== "string" || !RE_SHA256.test(entry.idempotency_key)) {
      throw new StrictJsonError(errCode, "/idempotency_key", "invalid idempotency_key");
    }
    if (entry.lease_id !== null && (typeof entry.lease_id !== "string" || !RE_LEASE_ID.test(entry.lease_id))) {
      throw new StrictJsonError(errCode, "/lease_id", "invalid lease_id");
    }
    if (typeof entry.prev_hash !== "string" || !RE_SHA256.test(entry.prev_hash)) {
      throw new StrictJsonError(errCode, "/prev_hash", "invalid prev_hash");
    }
    if (typeof entry.sig !== "string" || !RE_SIG.test(entry.sig)) {
      throw new StrictJsonError(errCode, "/sig", "invalid sig");
    }
    if (!isPlainObject(entry.body)) {
      throw new StrictJsonError(errCode, "/body", "body must be an object");
    }
    return entry;
  }

  function validateContractPinEntryJS(entry, nowMs) {
    validateV06Envelope(entry, "contract_pin", "INTERFACE_CONTRACT_PIN_INVALID");
    if (entry.seq !== 1) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_NOT_SEQ_1", "/seq", "contract_pin must appear at seq 1");
    }
    if (!hasOwn(CONTRACT_PIN_ALLOWED_ROLES, entry.role)) {
      throw new StrictJsonError("INTERFACE_ROLE_KEY_MISMATCH", "/role", "contract_pin role must be BROKER");
    }
    var body = entry.body;
    if (!hasExactKeys(body, ["fields", "fields_digest", "webauthn"])) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body", "invalid contract_pin body keys");
    }
    var fields = body.fields;
    if (!hasExactKeys(fields, CONTRACT_PIN_FIELDS_KEYS)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields", "invalid contract_pin fields keys");
    }
    if (fields.schema !== "qorhub.contract_pin.v0") {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields/schema", "invalid contract_pin schema");
    }
    if (typeof fields.trust_root_sha256 !== "string" || !RE_SHA256.test(fields.trust_root_sha256)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields/trust_root_sha256", "invalid trust_root_sha256");
    }
    if (typeof fields.commit_head !== "string" || !RE_GIT_SHA1.test(fields.commit_head)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields/commit_head", "invalid commit_head");
    }
    if (typeof fields.nonce !== "string" || !RE_NONCE.test(fields.nonce)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields/nonce", "invalid nonce");
    }
    if (!isSafeUInt(fields.valid_until_ms)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields/valid_until_ms", "invalid valid_until_ms");
    }
    var contracts = fields.contracts;
    if (!Array.isArray(contracts) || contracts.length === 0) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields/contracts", "contracts must be non-empty array");
    }
    var seenPkgs = Object.create(null);
    for (var i = 0; i < contracts.length; i += 1) {
      var item = contracts[i];
      var ipath = "/body/fields/contracts/" + i;
      if (!hasExactKeys(item, CONTRACT_PIN_ITEM_KEYS)) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", ipath, "invalid contract item keys");
      }
      if (typeof item.package !== "string" || !RE_PACKAGE_NAME.test(item.package)) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", ipath + "/package", "invalid package");
      }
      if (hasOwn(seenPkgs, item.package)) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", ipath + "/package", "duplicate package pin");
      }
      seenPkgs[item.package] = true;
      if (typeof item.contract_sha256 !== "string" || !RE_SHA256.test(item.contract_sha256)) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", ipath + "/contract_sha256", "invalid contract_sha256");
      }
      if (typeof item.tree_sha !== "string" || !RE_GIT_SHA1.test(item.tree_sha)) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", ipath + "/tree_sha", "invalid tree_sha");
      }
      if (typeof item.vectors_digest !== "string" || !RE_SHA256.test(item.vectors_digest)) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", ipath + "/vectors_digest", "invalid vectors_digest");
      }
      if (!Array.isArray(item.roles)) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", ipath + "/roles", "roles must be an array");
      }
      if (item.roles.length === 0) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_EMPTY_ROLES", ipath + "/roles", "roles must be non-empty");
      }
      for (var r = 0; r < item.roles.length; r += 1) {
        var rb = item.roles[r];
        var rpath = ipath + "/roles/" + r;
        if (!hasExactKeys(rb, ROLE_BINDING_KEYS)) {
          throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", rpath, "invalid role binding keys");
        }
        if (typeof rb.role !== "string" || !RE_ROLE.test(rb.role)) {
          throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", rpath + "/role", "invalid role");
        }
        if (typeof rb.class !== "string" || !hasOwn(V04_ROLE_CLASSES, rb.class)) {
          throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", rpath + "/class", "invalid role class");
        }
        validateKeyIdJS(rb.key_id, rpath + "/key_id");
      }
    }
    if (typeof body.fields_digest !== "string" || !RE_SHA256.test(body.fields_digest)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields_digest", "invalid fields_digest");
    }
    var expectedDigest = sha256Hex(jcsBytes(fields));
    if (body.fields_digest !== expectedDigest) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/fields_digest", "fields_digest mismatch");
    }
    var wa = body.webauthn;
    if (!hasExactKeys(wa, WEBAUTHN_KEYS)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/webauthn", "invalid webauthn keys");
    }
    var b64Keys = ["credential_id", "authenticator_data", "client_data_json", "signature"];
    for (var wk = 0; wk < b64Keys.length; wk += 1) {
      var kName = b64Keys[wk];
      if (typeof wa[kName] !== "string" || !RE_B64U.test(wa[kName])) {
        throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/webauthn/" + kName, "invalid b64u");
      }
    }
    if (typeof wa.alg !== "number" || (wa.alg !== -7 && wa.alg !== -8)) {
      throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/body/webauthn/alg", "invalid alg");
    }
    checkPinNotExpiredJS(fields.valid_until_ms, nowMs);
    return entry;
  }

  function validateHopEntryJS(entry) {
    validateV06Envelope(entry, "hop", "CONTRACT_SCHEMA_INVALID");
    if (entry.seq < 2) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/seq", "hop seq must be >= 2");
    }
    if (!hasOwn(V04_ROLE_CLASSES, entry.role)) {
      throw new StrictJsonError("INTERFACE_ROLE_KEY_MISMATCH", "/role", "hop role not permitted");
    }
    var body = entry.body;
    if (!hasExactKeys(body, HOP_BODY_KEYS)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body", "invalid hop body keys");
    }
    if (body.schema !== "qorhub.hop.v0") {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body/schema", "invalid hop schema");
    }
    if (typeof body.package !== "string" || !RE_PACKAGE_NAME.test(body.package)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body/package", "invalid package");
    }
    if (typeof body.contract_sha256 !== "string" || !RE_SHA256.test(body.contract_sha256)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body/contract_sha256", "invalid contract_sha256");
    }
    if (typeof body.input_head !== "string" || !RE_HOP_INPUT_HEAD.test(body.input_head)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body/input_head", "invalid input_head");
    }
    if (typeof body.commit_head !== "string" || !RE_GIT_SHA1.test(body.commit_head)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body/commit_head", "invalid commit_head");
    }
    if (body.consumed_schema !== null && (typeof body.consumed_schema !== "string" || !RE_SCHEMA_ID.test(body.consumed_schema))) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body/consumed_schema", "invalid consumed_schema");
    }
    if (body.emitted_schema !== null && (typeof body.emitted_schema !== "string" || !RE_SCHEMA_ID.test(body.emitted_schema))) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body/emitted_schema", "invalid emitted_schema");
    }
    if (body.byte_rule !== "jcs-strict-v1") {
      throw new StrictJsonError("INTERFACE_HOP_BYTE_RULE_MISMATCH", "/body/byte_rule", "byte_rule must equal jcs-strict-v1");
    }
    if (body.key_id_format !== "ed25519:<64-hex>") {
      throw new StrictJsonError("INTERFACE_HOP_KEY_ID_FORMAT_MISMATCH", "/body/key_id_format", "key_id_format must equal ed25519:<64-hex>");
    }
    if (typeof body.output_digest !== "string" || !RE_SHA256.test(body.output_digest)) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/body/output_digest", "invalid output_digest");
    }
    if (!isSafeInt(body.exit_code)) {
      throw new StrictJsonError("CONTRACT_BAD_EXIT_CODE", "/body/exit_code", "exit_code must be safe integer");
    }
    if (typeof body.verdict !== "string" || !hasOwn(VERDICT_SET, body.verdict)) {
      throw new StrictJsonError("CONTRACT_BAD_VERDICT", "/body/verdict", "invalid verdict");
    }
    if (typeof body.vectors_digest !== "string" || !RE_SHA256.test(body.vectors_digest)) {
      throw new StrictJsonError("CONTRACT_BAD_VECTORS_DIGEST", "/body/vectors_digest", "invalid vectors_digest");
    }
    return entry;
  }

  function mapParseErrorCodeForVector(code) {
    if (code === "CR_IN_LOG") return "CR_FORBIDDEN";
    if (code === "DUPLICATE_JSON_KEY") return "DUPLICATE_KEY";
    if (code === "FLOAT_IN_RAW_JSON") return "FLOAT_FORBIDDEN";
    if (code === "INTEGER_TOO_LONG") return "INT_OUT_OF_RANGE";
    if (code === "NEGATIVE_ZERO") return "NEGATIVE_ZERO_FORBIDDEN";
    if (code === "NAN_OR_INFINITY") return "NAN_OR_INFINITY_FORBIDDEN";
    if (code === "BOM_FORBIDDEN") return "BOM_FORBIDDEN";
    if (code === "NON_CANONICAL_BYTES") return "NON_CANONICAL_BYTES";
    return "JSON_PARSE_ERROR";
  }

  function parseStrictJsonForVector(raw) {
    if (!(raw instanceof Uint8Array)) {
      throw new StrictJsonError("JSON_PARSE_ERROR", "", "input must be Uint8Array");
    }
    if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
      throw new StrictJsonError("BOM_FORBIDDEN", "", "UTF-8 BOM is forbidden");
    }
    try {
      return parseStrictJsonBytes(raw);
    } catch (exc) {
      throw new StrictJsonError(
        mapParseErrorCodeForVector(exc && exc.code),
        (exc && exc.fieldPath) || "",
        (exc && exc.message) || "parse error"
      );
    }
  }

  function parseCanonicalJcsForVector(raw) {
    var parsed = parseStrictJsonForVector(raw);
    var canonical = jcsBytes(parsed);
    if (!bytesEqual(raw, canonical)) {
      throw new StrictJsonError("NON_CANONICAL_BYTES", "", "input bytes do not match canonical RFC 8785 JCS form");
    }
    return parsed;
  }

  function evaluateVector(vec) {
    var vid = vec.id;
    var kind = vec.kind;

    if (kind === "jcs_canon") {
      var rawCanon = hexToBytes(vec.input_hex);
      if (!rawCanon) {
        return { id: vid, status: "REFUSE", code: "JSON_PARSE_ERROR", output_sha256: null, verdict: null };
      }
      try {
        var parsedCanon = parseStrictJsonForVector(rawCanon);
        var outBytes = jcsBytes(parsedCanon);
        return { id: vid, status: "ACCEPT", code: "OK", output_sha256: sha256Hex(outBytes), verdict: null };
      } catch (exc1) {
        return { id: vid, status: "REFUSE", code: exc1.code || "JSON_PARSE_ERROR", output_sha256: null, verdict: null };
      }
    }

    if (kind === "jcs_strict_bytes") {
      var rawStrict = hexToBytes(vec.input_hex);
      if (!rawStrict) {
        return { id: vid, status: "REFUSE", code: "JSON_PARSE_ERROR", output_sha256: null, verdict: null };
      }
      try {
        parseCanonicalJcsForVector(rawStrict);
        return { id: vid, status: "ACCEPT", code: "OK", output_sha256: sha256Hex(rawStrict), verdict: null };
      } catch (exc2) {
        return { id: vid, status: "REFUSE", code: exc2.code || "JSON_PARSE_ERROR", output_sha256: null, verdict: null };
      }
    }

    if (kind === "key_id_check") {
      try {
        validateKeyIdJS(vec.key_id, "/key_id");
        return { id: vid, status: "ACCEPT", code: "OK", output_sha256: sha256Hex(utf8Encoder.encode(vec.key_id)), verdict: null };
      } catch (exc3) {
        return { id: vid, status: "REFUSE", code: exc3.code || "BAD_KEY_ID", output_sha256: null, verdict: null };
      }
    }

    if (kind === "verdict_map_check") {
      try {
        var mapped = mapExitCodeFromMap(vec.verdict_map, vec.exit_code);
        return { id: vid, status: "ACCEPT", code: "OK", output_sha256: null, verdict: mapped };
      } catch (exc4) {
        return { id: vid, status: "REFUSE", code: exc4.code || "VERDICT_UNMAPPED_EXIT", output_sha256: null, verdict: null };
      }
    }

    if (kind === "pin_expiry_check") {
      try {
        if (!Object.prototype.hasOwnProperty.call(vec, "valid_until_ms")) {
          throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/valid_until_ms", "missing valid_until_ms");
        }
        if (!Object.prototype.hasOwnProperty.call(vec, "now_ms")) {
          throw new StrictJsonError("INTERFACE_CONTRACT_PIN_INVALID", "/now_ms", "missing now_ms");
        }
        checkPinNotExpiredJS(vec.valid_until_ms, vec.now_ms);
        return { id: vid, status: "ACCEPT", code: "OK", output_sha256: null, verdict: null };
      } catch (exc5) {
        return { id: vid, status: "REFUSE", code: exc5.code || "INTERFACE_CONTRACT_PIN_INVALID", output_sha256: null, verdict: null };
      }
    }

    if (kind === "hop_role_check") {
      if (!Object.prototype.hasOwnProperty.call(vec, "role") || typeof vec.role !== "string" || !hasOwn(V04_ROLE_CLASSES, vec.role)) {
        return { id: vid, status: "REFUSE", code: "INTERFACE_ROLE_KEY_MISMATCH", output_sha256: null, verdict: null };
      }
      return { id: vid, status: "ACCEPT", code: "OK", output_sha256: null, verdict: null };
    }

    throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/vectors/" + String(vid) + "/kind", "unknown vector kind");
  }

  function runVectorsBytes(vectorsBytes, pinText, opts) {
    opts = opts || {};
    var verifyExpected = opts.verifyExpected !== false;
    var pinTrimmed = typeof pinText === "string" ? pinText.trim() : "";
    if (!pinTrimmed || pinTrimmed.toLowerCase() === "none") {
      throw new StrictJsonError("VECTORS_MISMATCH", "/pin", "pin verification cannot be skipped");
    }
    if (!RE_SHA256.test(pinTrimmed)) {
      throw new StrictJsonError("VECTORS_MISMATCH", "/pin", "pinned digest must be 64 lowercase hex characters");
    }
    var raw = vectorsBytes instanceof Uint8Array ? vectorsBytes : new Uint8Array(vectorsBytes);
    var doc = parseCanonicalJcsForVector(raw);
    if (!isPlainObject(doc) || doc.schema !== "qorhub.vectors.v0") {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/schema", "vectors document schema must equal qorhub.vectors.v0");
    }
    if (!Array.isArray(doc.vectors) || doc.vectors.length === 0) {
      throw new StrictJsonError("CONTRACT_SCHEMA_INVALID", "/vectors", "vectors must be non-empty");
    }
    var results = [];
    var passed = 0;
    var mismatches = [];
    for (var i = 0; i < doc.vectors.length; i += 1) {
      var vec = doc.vectors[i];
      var actual = evaluateVector(vec);
      results.push(actual);
      var exp = vec.expected;
      if (
        actual.status === exp.status &&
        actual.code === exp.code &&
        actual.output_sha256 === exp.output_sha256 &&
        actual.verdict === exp.verdict
      ) {
        passed += 1;
      } else {
        mismatches.push(String(vec.id) + ": expected " + exp.status + "/" + exp.code + ", got " + actual.status + "/" + actual.code);
      }
    }
    if (verifyExpected && mismatches.length > 0) {
      throw new StrictJsonError("VECTORS_MISMATCH", "/results", "conformance vector mismatch: " + mismatches.join("; "));
    }
    var resultDoc = {
      schema: "qorhub.vectors.result.v0",
      vectors_schema: "qorhub.vectors.v0",
      vectors_sha256: sha256Hex(raw),
      byte_rule: "jcs-strict-v1",
      key_id_format: "ed25519:<64-hex>",
      results: results
    };
    var resultBytes = jcsBytes(resultDoc);
    var vectorsDigest = sha256Hex(resultBytes);
    var pinMatch = vectorsDigest === pinTrimmed;
    if (verifyExpected && !pinMatch) {
      throw new StrictJsonError("VECTORS_MISMATCH", "/vectors_digest", "computed vectors_digest " + vectorsDigest + " != pinned " + pinTrimmed);
    }
    return {
      result: resultDoc,
      result_bytes: resultBytes,
      vectors_digest: vectorsDigest,
      passed: passed,
      total: doc.vectors.length,
      pin_digest: pinTrimmed,
      pin_match: pinMatch
    };
  }

  /* ---------------- Main Replay Engine (mirrors checker.py) ---------------- */
  function checkLogBytes(logBytes, opts) {
    opts = opts || {};
    var pin = typeof opts.trustRootPin === "string" ? opts.trustRootPin.trim() : "";
    var mode = hasOwn(opts, "mode") && opts.mode !== undefined ? opts.mode : "v0.5-canonical";
    if (typeof mode !== "string" || !hasOwn(ALLOWED_MODES, mode)) {
      throw new Error("mode must be one of v0.4-compat, v0.5-canonical");
    }
    var schemaRoot = ROOT.QORHUB_SCHEMA_V04;
    if (!schemaRoot) {
      throw new Error("window.QORHUB_SCHEMA_V04 missing");
    }

    var firstBadSeq = null;
    var rejectInfo = null;
    var badLineMeta = null;

    function failClosedReport(code, fpath, rawLinesCount) {
      var rep = {
        checker: { name: CHECKER_NAME, version: CHECKER_VERSION },
        rule_set_version: RULE_SET_VERSION,
        mode: mode,
        optional_checks: "none",
        verdict: "REJECT",
        exit_code: 20,
        log_head: null,
        first_bad_seq: 0,
        reject: { seq: 0, code: code, field_path: fpath },
        checks_not_run: [],
        tasks: [],
        hold_details: [],
        webauthn_assertions: []
      };
      return {
        report: rep,
        exit_code: 20,
        trusted_entries: [],
        trusted_hashes: [],
        bad_line_meta: {
          seq: 0,
          trailing_untrusted_count: Math.max(0, rawLinesCount - 1),
          preview_entry_type: "unknown"
        }
      };
    }

    var bytes = logBytes instanceof Uint8Array ? logBytes : new Uint8Array(logBytes);
    var rawLines = splitLogLines(bytes);

    if (!isValidPin(pin)) {
      return failClosedReport("INVALID_TRUST_ROOT_PIN", "", rawLines.length);
    }

    var trusted = [];
    var trustedShas = [];
    var rootBody = null;
    var roleMap = Object.create(null);
    var rootSha = null;
    var expectedSchema = null;

    var contractPinEntry = null;
    var pinnedContractsByPkg = Object.create(null);
    var hopOutputDigests = Object.create(null);
    var emittedSchemasByHop = Object.create(null);
    var approvedCommits = Object.create(null);
    var contractPinAssertion = null;
    var contractPinEs256 = false;
    var expectedVectorsDigest = typeof opts.expectedVectorsDigest === "string" ? opts.expectedVectorsDigest.trim() : "";
    var contractsSupplied = Boolean(opts.contractsSupplied) ||
      (hasOwn(opts, "contracts") && opts.contracts !== undefined && opts.contracts !== null);
    var externalContracts = null;
    if (contractsSupplied) {
      try {
        externalContracts = validateContractsMapJS(opts.contracts);
      } catch (excContracts) {
        return failClosedReport(
          (excContracts && excContracts.code) || "CONTRACT_SCHEMA_INVALID",
          (excContracts && excContracts.fieldPath) || "/contracts",
          rawLines.length
        );
      }
    }
    var liveTreeShas = isPlainObject(opts.liveTreeShas) ? opts.liveTreeShas : null;
    var missingContractsForHop = false;

    var schemaVersionsSeen = Object.create(null);
    var roleRulesSeen = Object.create(null);
    var blastRulesSeen = Object.create(null);
    var gateRulesSeen = Object.create(null);
    var fpVersionsSeen = Object.create(null);

    function rejectAt(seqIdx, code, fieldPath) {
      firstBadSeq = seqIdx;
      rejectInfo = { seq: seqIdx, code: code, field_path: fieldPath || "" };
      var lineBytes = seqIdx < rawLines.length ? rawLines[seqIdx] : new Uint8Array(0);
      badLineMeta = {
        seq: seqIdx,
        byte_len: lineBytes.length,
        trailing_untrusted_count: Math.max(0, rawLines.length - seqIdx - 1),
        preview_entry_type: seqIdx < rawLines.length ? sniffPreviewEntryType(lineBytes) : "missing"
      };
    }

    if (rawLines.length === 0) {
      rejectAt(0, "NO_TRUST_ROOT", "");
    } else {
      for (var i = 0; i < rawLines.length; i += 1) {
        if (i >= MAX_ENTRIES) {
          rejectAt(i, "ENTRIES_EXCEEDED", "");
          break;
        }
        var rawLine = rawLines[i];
        var hasCr = false;
        for (var ci = 0; ci < rawLine.length; ci += 1) {
          if (rawLine[ci] === 0x0d) {
            hasCr = true;
            break;
          }
        }
        if (hasCr) {
          rejectAt(i, "CR_IN_LOG", "");
          break;
        }
        if (rawLine.length > MAX_LINE_BYTES) {
          rejectAt(i, "LINE_TOO_LONG", "");
          break;
        }

        var entry;
        try {
          entry = parseStrictJsonBytes(rawLine);
        } catch (exc) {
          rejectAt(i, exc.code || "PARSE_ERROR", exc.fieldPath || "");
          break;
        }

        if (!isPlainObject(entry)) {
          rejectAt(i, "SCHEMA_ERROR", "");
          break;
        }

        var sv = entry.schema_version;
        if (typeof sv !== "string") {
          rejectAt(i, "SCHEMA_ERROR", "/schema_version");
          break;
        }
        schemaVersionsSeen[sv] = true;
        if (hasOwn(LEGACY_SCHEMAS, sv)) {
          rejectAt(i, "SCHEMA_BELOW_FLOOR", "/schema_version");
          break;
        }
        if (!hasOwn(SUPPORTED_SCHEMAS, sv)) {
          rejectAt(i, "UNKNOWN_SCHEMA_VERSION", "/schema_version");
          break;
        }
        if (expectedSchema === null) expectedSchema = sv;
        else if (sv !== expectedSchema) {
          rejectAt(i, "SCHEMA_VERSION_MIXED", "/schema_version");
          break;
        }

        if ((sv === "qorhub.log.v0.5" || sv === "qorhub.log.v0.6") && mode === "v0.4-compat") {
          rejectAt(i, "NON_CANONICAL_LINE", "/schema_version");
          break;
        }

        var jcsB = jcsBytes(entry);
        if ((mode === "v0.5-canonical" || sv === "qorhub.log.v0.5" || sv === "qorhub.log.v0.6") && !bytesEqual(rawLine, jcsB)) {
          rejectAt(i, "NON_CANONICAL_LINE", "");
          break;
        }

        var et = entry.entry_type;
        if (et === "contract_pin" || et === "hop") {
          if (sv !== "qorhub.log.v0.6") {
            rejectAt(i, "UNKNOWN_ENTRY_TYPE", "/entry_type");
            break;
          }
        } else if (typeof et === "string" && !hasOwn(ALLOWED_ROLE_CLASSES, et) && et !== "trust_root") {
          rejectAt(i, "UNKNOWN_ENTRY_TYPE", "/entry_type");
          break;
        }

        if (sv === "qorhub.log.v0.6") {
          if (i === 1 && et !== "contract_pin") {
            rejectAt(1, "INTERFACE_CONTRACT_PIN_MISSING", "/entry_type");
            break;
          }
          if (i >= 2 && et === "contract_pin") {
            rejectAt(i, "INTERFACE_SECOND_CONTRACT_PIN", "/entry_type");
            break;
          }
        }

        if (et === "contract_pin") {
          try {
            validateContractPinEntryJS(entry, entry.ts_ms);
          } catch (excPin) {
            rejectAt(i, excPin.code || "INTERFACE_CONTRACT_PIN_INVALID", excPin.fieldPath || "");
            break;
          }
        } else if (et === "hop") {
          try {
            validateHopEntryJS(entry);
          } catch (excHop) {
            rejectAt(i, excHop.code || "CONTRACT_SCHEMA_INVALID", excHop.fieldPath || "");
            break;
          }
        } else {
          var schemaErrs = validateSchema(entry, schemaRoot, schemaRoot, [], sv);
          if (schemaErrs.length > 0) {
            rejectAt(i, "SCHEMA_ERROR", schemaErrs[0][0]);
            break;
          }
        }

        if (entry.seq !== i) {
          rejectAt(i, "SEQ_GAP", "/seq");
          break;
        }

        var entryHash = sha256Hex(jcsB);

        if (i === 0) {
          if (entry.entry_type !== "trust_root") {
            rejectAt(0, "NO_TRUST_ROOT", "/entry_type");
            break;
          }
          if (entry.prev_hash !== ZERO_HASH) {
            rejectAt(0, "PREV_HASH_MISMATCH", "/prev_hash");
            break;
          }
          if (entryHash !== pin) {
            rejectAt(0, "TRUST_ROOT_NOT_PINNED", "");
            break;
          }

          var rb = entry.body;
          roleRulesSeen[rb.rules_version] = true;
          var badRootKey = null;
          for (var ri = 0; ri < rb.roles.length; ri += 1) {
            var rPub = hexToBytes(rb.roles[ri].key_id.slice(8));
            if (!rPub || !ed25519PrecheckPub(rPub)) {
              badRootKey = "/body/roles/" + ri + "/key_id";
              break;
            }
          }
          if (badRootKey === null) {
            for (var oci = 0; oci < rb.owner_credentials.length; oci += 1) {
              var cred = rb.owner_credentials[oci];
              if (cred.alg === -8) {
                try {
                  var cPub = decodeB64uStrict(cred.public_key);
                  if (!ed25519PrecheckPub(cPub)) {
                    badRootKey = "/body/owner_credentials/" + oci + "/public_key";
                    break;
                  }
                } catch (_e) {
                  badRootKey = "/body/owner_credentials/" + oci + "/public_key";
                  break;
                }
              }
            }
          }
          if (badRootKey !== null) {
            rejectAt(0, "BAD_TRUST_ROOT_KEY", badRootKey);
            break;
          }

          rootBody = rb;
          rootSha = entryHash;
          roleMap = Object.create(null);
          for (var rm = 0; rm < rb.roles.length; rm += 1) {
            roleMap[rb.roles[rm].role] = rb.roles[rm];
          }
          var rec0 = hasOwn(roleMap, entry.role) ? roleMap[entry.role] : null;
          if (!rec0 || rec0.key_id !== entry.key_id) {
            rejectAt(0, "KEY_NOT_IN_TRUST_ROOT", "/key_id");
            break;
          }
        } else {
          if (entry.entry_type === "trust_root") {
            rejectAt(i, "SECOND_TRUST_ROOT", "/entry_type");
            break;
          }
          if (entry.prev_hash !== trustedShas[trustedShas.length - 1]) {
            rejectAt(i, "PREV_HASH_MISMATCH", "/prev_hash");
            break;
          }
          if (entry.ts_ms < trusted[trusted.length - 1].ts_ms) {
            rejectAt(i, "TS_NOT_MONOTONE", "/ts_ms");
            break;
          }
          var recI = hasOwn(roleMap, entry.role) ? roleMap[entry.role] : null;
          if (!recI || recI.key_id !== entry.key_id) {
            rejectAt(i, (et === "contract_pin" || et === "hop") ? "INTERFACE_ROLE_KEY_MISMATCH" : "KEY_NOT_IN_TRUST_ROOT", "/key_id");
            break;
          }
          if (et === "contract_pin" && recI.class !== "BROKER") {
            rejectAt(i, "INTERFACE_ROLE_KEY_MISMATCH", "/role");
            break;
          }
        }

        /* L2 signature check over ascii(sv + "\x00") || jcs(entry without sig) */
        var entryWithoutSig = {};
        var ek = Object.keys(entry);
        for (var eIdx = 0; eIdx < ek.length; eIdx += 1) {
          if (ek[eIdx] !== "sig") entryWithoutSig[ek[eIdx]] = entry[ek[eIdx]];
        }
        var domBytes = utf8Encoder.encode(sv + "\x00");
        var uBody = jcsBytes(entryWithoutSig);
        var unsigned = new Uint8Array(domBytes.length + uBody.length);
        unsigned.set(domBytes, 0);
        unsigned.set(uBody, domBytes.length);

        var pubB = hexToBytes(entry.key_id.slice(8));
        var sigB = hexToBytes(entry.sig);
        var sigRes = (pubB && sigB) ? ed25519VerifyRuntime(pubB, unsigned, sigB) : [false, "ED25519_PRECHECK"];
        if (!sigRes[0]) {
          rejectAt(i, sigRes[1] || "BAD_SIGNATURE", "/sig");
          break;
        }

        /* v0.6 INTERFACE gate checks on contract_pin and hop */
        if (sv === "qorhub.log.v0.6") {
          if (et === "contract_pin") {
            var cpFields = entry.body.fields;
            if (cpFields.trust_root_sha256 !== rootSha) {
              rejectAt(i, "INTERFACE_CONTRACT_PIN_INVALID", "/body/fields/trust_root_sha256");
              break;
            }
            var cpWa = verifyWebauthnAssertion(entry.body, rootBody, mode);
            if (cpWa.es256_seen) contractPinEs256 = true;
            if (cpWa.assertion !== null) {
              contractPinAssertion = {
                task_id: entry.task_id,
                seq: entry.seq,
                alg: cpWa.assertion.alg,
                flags_be: cpWa.assertion.flags_be,
                flags_bs: cpWa.assertion.flags_bs,
                sign_count: cpWa.assertion.sign_count
              };
            }
            var badWaCode = null;
            for (var cwi = 0; cwi < cpWa.codes.length; cwi += 1) {
              if (cpWa.codes[cwi][0] !== "ES256_UNCHECKED") {
                badWaCode = cpWa.codes[cwi];
                break;
              }
            }
            if (badWaCode !== null) {
              rejectAt(i, "INTERFACE_CONTRACT_PIN_BAD_SIG", badWaCode[1]);
              break;
            }
            var vdMismatchPath = null;
            var missingContractPkgPath = null;
            for (var pci = 0; pci < cpFields.contracts.length; pci += 1) {
              var pItem = cpFields.contracts[pci];
              if (expectedVectorsDigest && pItem.vectors_digest !== expectedVectorsDigest) {
                vdMismatchPath = "/body/fields/contracts/" + pci + "/vectors_digest";
                break;
              }
              if (externalContracts !== null && !hasOwn(externalContracts, pItem.package)) {
                missingContractPkgPath = "/body/fields/contracts/" + pci + "/package";
                break;
              }
              pinnedContractsByPkg[pItem.package] = pItem;
            }
            if (vdMismatchPath !== null) {
              rejectAt(i, "INTERFACE_VECTORS_DIGEST_MISMATCH", vdMismatchPath);
              break;
            }
            if (missingContractPkgPath !== null) {
              rejectAt(i, "CONTRACT_SCHEMA_INVALID", missingContractPkgPath);
              break;
            }
            contractPinEntry = entry;
          } else if (et === "hop") {
            var hb = entry.body;
            var pinF = contractPinEntry.body.fields;
            if (entry.ts_ms > pinF.valid_until_ms) {
              rejectAt(i, "INTERFACE_CONTRACT_PIN_EXPIRED", "/ts_ms");
              break;
            }
            var pinnedPkg = hasOwn(pinnedContractsByPkg, hb.package)
              ? pinnedContractsByPkg[hb.package]
              : null;
            if (!pinnedPkg) {
              rejectAt(i, "INTERFACE_HOP_UNKNOWN_PACKAGE", "/body/package");
              break;
            }
            if (hb.contract_sha256 !== pinnedPkg.contract_sha256) {
              rejectAt(i, "INTERFACE_HOP_CONTRACT_MISMATCH", "/body/contract_sha256");
              break;
            }
            var hopRoleRec = roleMap[entry.role];
            var roleAuthorized = false;
            for (var pri = 0; pri < pinnedPkg.roles.length; pri += 1) {
              var prb = pinnedPkg.roles[pri];
              if (prb.role === entry.role && prb.class === hopRoleRec.class && prb.key_id === entry.key_id) {
                roleAuthorized = true;
                break;
              }
            }
            if (!roleAuthorized) {
              rejectAt(i, "INTERFACE_ROLE_KEY_MISMATCH", "/key_id");
              break;
            }
            var ih = hb.input_head;
            var ihOnSpine = false;
            if (ih.indexOf(":") !== -1) {
              var ihParts = ih.split(":");
              var ihSeq = parseInt(ihParts[0], 10);
              if (ihSeq >= 0 && ihSeq < i && trustedShas[ihSeq] === ihParts[1]) {
                ihOnSpine = true;
              }
            } else if (hasOwn(hopOutputDigests, ih)) {
              ihOnSpine = true;
            }
            if (!ihOnSpine) {
              rejectAt(i, "INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE", "/body/input_head");
              break;
            }
            var commitKeys = Object.keys(approvedCommits);
            var commitMismatch = hb.commit_head !== pinF.commit_head;
            if (!commitMismatch && commitKeys.length > 0 && !hasOwn(approvedCommits, hb.commit_head)) {
              commitMismatch = true;
            }
            if (commitMismatch) {
              rejectAt(i, "INTERFACE_HOP_COMMIT_HEAD_MISMATCH", "/body/commit_head");
              break;
            }
            if (hb.consumed_schema !== null && !hasOwn(emittedSchemasByHop, hb.consumed_schema)) {
              rejectAt(i, "INTERFACE_HOP_SCHEMA_UNEMITTED", "/body/consumed_schema");
              break;
            }
            if (hb.vectors_digest !== pinnedPkg.vectors_digest || (expectedVectorsDigest && hb.vectors_digest !== expectedVectorsDigest)) {
              rejectAt(i, "INTERFACE_VECTORS_DIGEST_MISMATCH", "/body/vectors_digest");
              break;
            }
            if (externalContracts !== null && hasOwn(externalContracts, hb.package)) {
              var extC = externalContracts[hb.package];
              if (hb.consumed_schema !== null && (!Array.isArray(extC.consumes) || extC.consumes.indexOf(hb.consumed_schema) === -1)) {
                rejectAt(i, "INTERFACE_HOP_SCHEMA_UNEMITTED", "/body/consumed_schema");
                break;
              }
              if (hb.byte_rule !== extC.byte_rule) {
                rejectAt(i, "INTERFACE_HOP_BYTE_RULE_MISMATCH", "/body/byte_rule");
                break;
              }
              if (hb.key_id_format !== extC.key_id_format) {
                rejectAt(i, "INTERFACE_HOP_KEY_ID_FORMAT_MISMATCH", "/body/key_id_format");
                break;
              }
              var expVerdict = null;
              try {
                expVerdict = mapExitCodeFromMap(extC.verdict_map, hb.exit_code);
              } catch (_ev) {
                expVerdict = null;
              }
              if (expVerdict !== hb.verdict) {
                rejectAt(i, "INTERFACE_HOP_VERDICT_MISMATCH", "/body/verdict");
                break;
              }
              if (extC.tree_sha !== pinnedPkg.tree_sha) {
                rejectAt(i, "INTERFACE_CONTRACT_STALE_TREE_SHA", "/body/package");
                break;
              }
            } else {
              missingContractsForHop = true;
            }
            if (liveTreeShas && hasOwn(liveTreeShas, hb.package) && liveTreeShas[hb.package] !== pinnedPkg.tree_sha) {
              rejectAt(i, "INTERFACE_CONTRACT_STALE_TREE_SHA", "/body/package");
              break;
            }
            hopOutputDigests[hb.output_digest] = true;
            if (hb.emitted_schema !== null) {
              emittedSchemasByHop[hb.emitted_schema] = true;
            }
          } else if (et === "approval") {
            approvedCommits[entry.body.fields.commit] = true;
          } else if (et === "advance") {
            approvedCommits[entry.body.merged_commit] = true;
          }
        }

        trusted.push(entry);
        trustedShas.push(entryHash);
      }
      if (rejectInfo === null && expectedSchema === "qorhub.log.v0.6" && contractPinEntry === null) {
        rejectAt(rawLines.length, "INTERFACE_CONTRACT_PIN_MISSING", "");
      }
    }

    /* ---------------- Pass 2: L4 + L5 on trusted prefix ---------------- */
    var taskEntries = Object.create(null);
    var taskHolds = Object.create(null);
    var webauthnAssertions = contractPinAssertion !== null ? [contractPinAssertion] : [];
    var checksNotRunMap = Object.create(null);
    if (contractPinEs256) {
      checksNotRunMap.ES256_SIGNATURE = "es256_not_built";
    }
    if (missingContractsForHop) {
      checksNotRunMap.INTERFACE_HOP_VERDICT_MAP = "contracts_not_provided";
      checksNotRunMap.INTERFACE_TREE_SHA = "contracts_not_provided";
    }

    function addHold(tid, seq, etName, code, fpath) {
      if (!hasOwn(taskHolds, tid)) taskHolds[tid] = [];
      taskHolds[tid].push([seq, etName, code, fpath || ""]);
    }

    var idemFirst = Object.create(null);
    var openLeasesGlobal = Object.create(null);
    var expiryMissedLeases = Object.create(null);
    var pendingDisclosuresByRole = Object.create(null);
    var logWideTripwireSeq = null;

    var bySeq = Object.create(null);
    var byHash = Object.create(null);
    for (var ti = 0; ti < trusted.length; ti += 1) {
      bySeq[trusted[ti].seq] = trusted[ti];
      byHash[trustedShas[ti]] = trusted[ti];
    }

    var rootUnknownRv = Boolean(rootBody && !hasOwn(KNOWN_ROLE_RULES, rootBody.rules_version));

    for (var gi = 0; gi < trusted.length; gi += 1) {
      var e = trusted[gi];
      var seq = e.seq;
      var etg = e.entry_type;
      var tid = e.task_id;
      var ts = e.ts_ms;
      var b = e.body;

      if (etg === "trust_root") {
        idemFirst[e.idempotency_key] = [tid, seq, etg];
        continue;
      }

      if (!hasOwn(taskEntries, tid)) taskEntries[tid] = [];
      taskEntries[tid].push(e);

      if (rootUnknownRv) {
        addHold(tid, seq, etg, "UNKNOWN_RULE_VERSION", "/body/rules_version");
      }

      if (etg === "blast_radius") {
        blastRulesSeen[b.rule_version] = true;
        fpVersionsSeen[b.fingerprinter_version] = true;
        if (!hasOwn(KNOWN_BLAST_RULES, b.rule_version)) {
          addHold(tid, seq, etg, "UNKNOWN_RULE_VERSION", "/body/rule_version");
        }
        if (!hasOwn(KNOWN_FP_VERSIONS, b.fingerprinter_version)) {
          addHold(tid, seq, etg, "UNKNOWN_RULE_VERSION", "/body/fingerprinter_version");
        }
      } else if (etg === "gate_decision") {
        gateRulesSeen[b.rule_version] = true;
        if (!hasOwn(KNOWN_GATE_RULES, b.rule_version)) {
          addHold(tid, seq, etg, "UNKNOWN_RULE_VERSION", "/body/rule_version");
        }
      }

      var ik = e.idempotency_key;
      if (Object.prototype.hasOwnProperty.call(idemFirst, ik)) {
        var orig = idemFirst[ik];
        if (orig[2] !== "trust_root") {
          addHold(orig[0], orig[1], orig[2], "DUPLICATE_IDEMPOTENCY_KEY", "/idempotency_key");
        }
        addHold(tid, seq, etg, "DUPLICATE_IDEMPOTENCY_KEY", "/idempotency_key");
      } else {
        idemFirst[ik] = [tid, seq, etg];
      }

      if (logWideTripwireSeq !== null && seq > logWideTripwireSeq) {
        addHold(tid, seq, etg, "TRIPWIRE_HOLD_LOG_WIDE", "");
      }

      var signerRole = e.role;
      if (pendingDisclosuresByRole[signerRole] && etg !== "lease_reclaim") {
        var pdList = pendingDisclosuresByRole[signerRole];
        for (var pdi = 0; pdi < pdList.length; pdi += 1) {
          if (seq > pdList[pdi][2]) {
            addHold(pdList[pdi][0], seq, etg, "DISCLOSED_ROLE_ACTED_BEFORE_RECLAIM", "/role");
          }
        }
      }

      var closingKey = (etg === "lease_expire" || etg === "lease_reclaim") && e.lease_id !== null
        ? (tid + "\x00" + e.lease_id)
        : null;
      var leaseKeys = Object.keys(openLeasesGlobal);
      for (var lki = 0; lki < leaseKeys.length; lki += 1) {
        var lkStr = leaseKeys[lki];
        if (lkStr === closingKey) continue;
        var linfo = openLeasesGlobal[lkStr];
        if (ts > linfo.exp && !expiryMissedLeases[lkStr]) {
          expiryMissedLeases[lkStr] = true;
          addHold(linfo.task_id, seq, etg, "MISSING_EXPIRY", "/ts_ms");
        }
      }

      var thisLeaseKey = tid + "\x00" + e.lease_id;
      if (etg === "lease_grant") {
        openLeasesGlobal[thisLeaseKey] = {
          task_id: tid,
          token: b.lease_token_id,
          holder: b.holder_role,
          exp: b.expires_at_ms
        };
      } else if (etg === "lease_expire" || etg === "lease_reclaim") {
        delete openLeasesGlobal[thisLeaseKey];
        if (etg === "lease_reclaim") {
          var pdRoles = Object.keys(pendingDisclosuresByRole);
          for (var pr = 0; pr < pdRoles.length; pr += 1) {
            var rName = pdRoles[pr];
            var filtered = [];
            var oldArr = pendingDisclosuresByRole[rName];
            for (var oi = 0; oi < oldArr.length; oi += 1) {
              if (!(oldArr[oi][0] === tid && oldArr[oi][1] === e.lease_id)) {
                filtered.push(oldArr[oi]);
              }
            }
            if (filtered.length > 0) pendingDisclosuresByRole[rName] = filtered;
            else delete pendingDisclosuresByRole[rName];
          }
        }
      }

      var rCls = roleMap[e.role].class;
      if (!hasOwn(ALLOWED_ROLE_CLASSES[etg], rCls)) {
        addHold(tid, seq, etg, "ROLE_NOT_ALLOWED_FOR_ENTRY_TYPE", "/role");
      }

      if (hasOwn(LEASED_ENTRY_TYPES, etg)) {
        var L = (e.lease_id !== null && hasOwn(openLeasesGlobal, thisLeaseKey)) ? openLeasesGlobal[thisLeaseKey] : null;
        if (!L || L.token !== b.lease_token_id || L.holder !== e.role) {
          addHold(tid, seq, etg, "NO_ACTIVE_LEASE", "/lease_id");
        } else if (ts > L.exp) {
          addHold(tid, seq, etg, "STALE_LEASE", "/ts_ms");
        } else if (etg === "check_in") {
          L.exp = b.new_expires_at_ms;
        }
      }

      if (etg === "failure_disclosure") {
        var dRole = b.disclosed_to_role;
        var heldLids = [];
        var oKeys = Object.keys(openLeasesGlobal);
        for (var oki = 0; oki < oKeys.length; oki += 1) {
          var oParts = oKeys[oki].split("\x00");
          if (oParts[0] === tid && openLeasesGlobal[oKeys[oki]].holder === dRole) {
            heldLids.push(oParts[1]);
          }
        }
        if (heldLids.length > 0) {
          if (!pendingDisclosuresByRole[dRole]) pendingDisclosuresByRole[dRole] = [];
          pendingDisclosuresByRole[dRole].push([tid, heldLids[heldLids.length - 1], seq]);
        }
      }

      if (etg === "tripwire") {
        addHold(tid, seq, etg, "TRIPWIRE_HOLD", "/body/detail_code");
        var rel = b.related_seq;
        if (rel === null || rel === 0) {
          if (logWideTripwireSeq === null) logWideTripwireSeq = seq;
        }
      }
    }

    var taskRepo = Object.create(null);
    var taskIdsSorted = Object.keys(taskEntries).sort();
    for (var tri = 0; tri < taskIdsSorted.length; tri += 1) {
      var tk = taskIdsSorted[tri];
      var tl = taskEntries[tk];
      var toFound = null;
      for (var tli = 0; tli < tl.length; tli += 1) {
        if (tl[tli].entry_type === "task_open") {
          toFound = tl[tli];
          break;
        }
      }
      taskRepo[tk] = toFound ? toFound.body.repo : null;
    }

    function vendorOf(rname) {
      return roleMap[rname] ? roleMap[rname].vendor : undefined;
    }

    var tasksOut = [];
    for (var tiIdx = 0; tiIdx < taskIdsSorted.length; tiIdx += 1) {
      var tidCur = taskIdsSorted[tiIdx];
      var Et = taskEntries[tidCur];

      function byType(tName, lo, hi) {
        if (lo === undefined) lo = -1;
        if (hi === undefined) hi = 1e12;
        var out = [];
        for (var xi = 0; xi < Et.length; xi += 1) {
          var ex = Et[xi];
          if (ex.entry_type === tName && ex.seq > lo && ex.seq < hi) out.push(ex);
        }
        return out;
      }

      var topen = byType("task_open")[0] || null;
      var hasAdvance = byType("advance").length > 0;
      var seals = byType("tests_sealed");

      var rulings = byType("contest_ruling");
      var contestList = byType("test_contest");
      var contestsBySeq = Object.create(null);
      for (var ci2 = 0; ci2 < contestList.length; ci2 += 1) {
        contestsBySeq[contestList[ci2].seq] = contestList[ci2];
      }
      for (var rui = 0; rui < rulings.length; rui += 1) {
        var rEnt = rulings[rui];
        var cMatch = contestsBySeq[rEnt.body.test_contest_seq];
        if (!cMatch) {
          addHold(tidCur, rEnt.seq, "contest_ruling", "RULING_WITHOUT_CONTEST", "/body/test_contest_seq");
          continue;
        }
        if (rEnt.role === cMatch.role) {
          addHold(tidCur, rEnt.seq, "contest_ruling", "SELF_RULING", "/role");
        }
        if (rEnt.body.arbiter_vendor !== vendorOf(rEnt.role)) {
          addHold(tidCur, rEnt.seq, "contest_ruling", "ARBITER_VENDOR_MISMATCH", "/body/arbiter_vendor");
        }
      }

      if (seals.length > 2) {
        addHold(tidCur, seals[2].seq, "tests_sealed", "RESEAL_MORE_THAN_ONCE", "/entry_type");
      }

      for (var idxS = 0; idxS < seals.length; idxS += 1) {
        var s = seals[idxS];
        var loS = s.seq;
        var hiS = idxS + 1 < seals.length ? seals[idxS + 1].seq : 1e12;
        var sb = s.body;

        if (idxS === 1) {
          var priorS = seals[0];
          var okTd = false;
          for (var rki = 0; rki < rulings.length; rki += 1) {
            if (priorS.seq < rulings[rki].seq && rulings[rki].seq < loS && rulings[rki].body.ruling === "TEST_DEFECT") {
              okTd = true;
              break;
            }
          }
          if (!okTd) addHold(tidCur, loS, "tests_sealed", "RESEAL_WITHOUT_TEST_DEFECT", "");
          if (sb.suite_padded_sha256 === priorS.body.suite_padded_sha256) {
            addHold(tidCur, loS, "tests_sealed", "RESEAL_SAME_SUITE", "/body/suite_padded_sha256");
          }
        }

        if (sb.n_new + sb.n_guard !== sb.n_tests) {
          addHold(tidCur, loS, "tests_sealed", "SUITE_CLASS_COUNT_MISMATCH", "/body/n_tests");
        }
        if (sb.suite_wall_clock_reads) {
          addHold(tidCur, loS, "tests_sealed", "WALL_CLOCK_IN_SUITE", "/body/suite_wall_clock_reads");
        }
        if (sb.stub_raise_or_assert_count) {
          addHold(tidCur, loS, "tests_sealed", "STUB_RAISES_OR_ASSERTS", "/body/stub_raise_or_assert_count");
        }
        if (topen && sb.base_commit !== topen.body.base_commit) {
          addHold(tidCur, loS, "tests_sealed", "SEAL_WRONG_BASE", "/body/base_commit");
        }
        if (sb.author_vendor !== vendorOf(s.role)) {
          addHold(tidCur, loS, "tests_sealed", "AUTHOR_VENDOR_MISMATCH", "/body/author_vendor");
        }

        var bcsInRange = byType("build_commit", loS, hiS);
        var runs = byType("tests_run", loS, hiS);
        for (var rni = 0; rni < runs.length; rni += 1) {
          if (runs[rni].body.tests_sealed_seq !== loS) {
            addHold(tidCur, runs[rni].seq, "tests_run", "BUILD_COMMIT_WRONG_EPOCH", "/body/tests_sealed_seq");
          }
        }
        var bases = [];
        var builds = [];
        for (var rnj = 0; rnj < runs.length; rnj += 1) {
          if (runs[rnj].body.target === "BASE_WITH_STUB") bases.push(runs[rnj]);
          else if (runs[rnj].body.target === "BUILD") builds.push(runs[rnj]);
        }
        var bLeases = [];
        var lgInRange = byType("lease_grant", loS, hiS);
        for (var lgi = 0; lgi < lgInRange.length; lgi += 1) {
          var hr = lgInRange[lgi].body.holder_role;
          if (roleMap[hr] && roleMap[hr].class === "BUILDER") bLeases.push(lgInRange[lgi]);
        }

        var cleanBase = [];
        for (var bi2 = 0; bi2 < bases.length; bi2 += 1) {
          var bx = bases[bi2], bxb = bx.body;
          if (
            bxb.commit === sb.base_commit &&
            bxb.stub_sha256 === sb.stub_sha256 &&
            !bxb.new_pass &&
            !bxb.new_error &&
            bxb.new_assert_fail === sb.n_new &&
            bxb.guard_pass === sb.n_guard &&
            !bxb.guard_fail &&
            !bxb.guard_error &&
            !bxb.n_flaky
          ) {
            cleanBase.push(bx);
          }
          if (bxb.stub_sha256 !== sb.stub_sha256) {
            addHold(tidCur, bx.seq, "tests_run", "STUB_NOT_THE_SEALED_STUB", "/body/stub_sha256");
          }
          if (bxb.new_error) {
            addHold(tidCur, bx.seq, "tests_run", "VACUITY_BY_ERROR_NOT_ASSERTION", "/body/new_error");
          }
          if (bxb.new_pass) {
            addHold(tidCur, bx.seq, "tests_run", "VACUOUS_NEW_TEST_PASSES_ON_BASE", "/body/new_pass");
          }
        }
        if (bLeases.length > 0 && (cleanBase.length === 0 || cleanBase[0].seq > bLeases[0].seq)) {
          addHold(tidCur, bLeases[0].seq, "lease_grant", "NO_CLEAN_BASE_RUN_BEFORE_LEASE", "");
        }

        for (var bci = 0; bci < bcsInRange.length; bci += 1) {
          var bcEnt = bcsInRange[bci], bcb = bcEnt.body;
          if (bcb.tests_sealed_seq !== loS) {
            addHold(tidCur, bcEnt.seq, "build_commit", "BUILD_COMMIT_WRONG_EPOCH", "/body/tests_sealed_seq");
          }
          if (vendorOf(bcEnt.role) === sb.author_vendor || bcEnt.role === s.role || bcb.builder_vendor !== vendorOf(bcEnt.role)) {
            addHold(tidCur, bcEnt.seq, "build_commit", "TEST_AUTHOR_EQUALS_BUILDER_OR_VENDOR_MISMATCH", "/role");
          }
        }

        var seqMismatchRun = false;
        for (var ri3 = 0; ri3 < builds.length; ri3 += 1) {
          if (builds[ri3].body.run_index !== ri3 + 1) {
            seqMismatchRun = true;
            break;
          }
        }
        if (seqMismatchRun && builds.length > 0) {
          addHold(tidCur, builds[0].seq, "tests_run", "RUN_INDEX_NOT_SEQUENTIAL", "/body/run_index");
        }
        if (builds.length > sb.max_build_runs) {
          addHold(tidCur, builds[builds.length - 1].seq, "tests_run", "RUN_CAP_EXCEEDED", "/body/run_index");
        }

        for (var ri4 = 0; ri4 < runs.length; ri4 += 1) {
          var rx = runs[ri4], rxb = rx.body;
          if (rxb.reruns < sb.flake_reruns) {
            addHold(tidCur, rx.seq, "tests_run", "RERUNS_BELOW_SEALED", "/body/reruns");
          }
          var r0 = runs[0].body;
          if (
            rxb.runner_image_digest !== r0.runner_image_digest ||
            rxb.lockfile_sha256 !== r0.lockfile_sha256 ||
            rxb.seed !== r0.seed
          ) {
            addHold(tidCur, rx.seq, "tests_run", "RUNNER_ENV_CHANGED", "/body/seed");
          }
        }

        var bcByCommit = Object.create(null);
        for (var bcj = 0; bcj < bcsInRange.length; bcj += 1) {
          bcByCommit[bcsInRange[bcj].body.commit] = bcsInRange[bcj];
        }
        var allRevealsInRange = byType("tests_reveal", loS, hiS);
        var revealsSandbox = [];
        for (var trs = 0; trs < allRevealsInRange.length; trs += 1) {
          if (allRevealsInRange[trs].body.revealed_to === "RUNNER_SANDBOX") {
            revealsSandbox.push(allRevealsInRange[trs]);
          }
        }
        var seenRes = Object.create(null);
        for (var bli = 0; bli < builds.length; bli += 1) {
          var blx = builds[bli], blb = blx.body;
          var bcMatch = bcByCommit[blb.commit];
          if (!bcMatch) {
            addHold(tidCur, blx.seq, "tests_run", "TESTS_RUN_WRONG_COMMIT", "/body/commit");
          } else if (blb.tree !== bcMatch.body.tree) {
            addHold(tidCur, blx.seq, "tests_run", "TESTS_RUN_TREE_MISMATCH", "/body/tree");
          }
          if (blb.stub_sha256 !== null) {
            addHold(tidCur, blx.seq, "tests_run", "STUB_ON_BUILD_RUN", "/body/stub_sha256");
          }
          if (
            blb.new_pass + blb.new_assert_fail + blb.new_error !== sb.n_new ||
            blb.guard_pass + blb.guard_fail + blb.guard_error !== sb.n_guard
          ) {
            addHold(tidCur, blx.seq, "tests_run", "TEST_COUNT_MISMATCH", "/body/new_pass");
          }
          var revBeforeRun = false;
          for (var rsj = 0; rsj < revealsSandbox.length; rsj += 1) {
            if (revealsSandbox[rsj].seq < blx.seq) {
              revBeforeRun = true;
              break;
            }
          }
          if (!revBeforeRun) {
            addHold(tidCur, blx.seq, "tests_run", "RUN_BEFORE_REVEAL", "");
          }
          var kTok = blb.code_tokens_sha256;
          var pRes = blb.per_test_results_sha256;
          if (Object.prototype.hasOwnProperty.call(seenRes, kTok)) {
            if (seenRes[kTok] !== pRes) {
              addHold(tidCur, blx.seq, "tests_run", "FLAKY_ACROSS_RUNS", "/body/per_test_results_sha256");
            }
          } else {
            seenRes[kTok] = pRes;
          }
        }

        for (var tri2 = 0; tri2 < allRevealsInRange.length; tri2 += 1) {
          var trEnt = allRevealsInRange[tri2], trb = trEnt.body;
          if (trb.tests_sealed_seq !== loS) {
            addHold(tidCur, trEnt.seq, "tests_reveal", "BUILD_COMMIT_WRONG_EPOCH", "/body/tests_sealed_seq");
          }
          if (trb.suite_padded_sha256_recomputed !== sb.suite_padded_sha256) {
            addHold(tidCur, trEnt.seq, "tests_reveal", "SUITE_HASH_MISMATCH", "/body/suite_padded_sha256_recomputed");
          }
          if (trb.revealed_to === "RUNNER_SANDBOX") {
            var hasBcBefore = false;
            for (var bck = 0; bck < bcsInRange.length; bck += 1) {
              if (bcsInRange[bck].seq < trEnt.seq) {
                hasBcBefore = true;
                break;
              }
            }
            if (!hasBcBefore) addHold(tidCur, trEnt.seq, "tests_reveal", "REVEAL_BEFORE_BUILD_COMMIT", "");
          }
          if (trb.revealed_to === "REVIEWER") {
            var rcAll = byType("review_commit");
            var hasRcMatch = false;
            for (var rci = 0; rci < rcAll.length; rci += 1) {
              if (rcAll[rci].seq < trEnt.seq && rcAll[rci].seq === trb.review_commit_seq) {
                hasRcMatch = true;
                break;
              }
            }
            if (!hasRcMatch) {
              addHold(tidCur, trEnt.seq, "tests_reveal", "SUITE_TO_REVIEWER_BEFORE_REVIEW_COMMIT", "/body/review_commit_seq");
            }
          }
        }

        var disclosures = byType("failure_disclosure", loS, hiS);
        for (var di = 0; di < disclosures.length; di += 1) {
          var dEnt = disclosures[di], db = dEnt.body;
          var priorB = [];
          for (var pbi = 0; pbi < builds.length; pbi += 1) {
            if (builds[pbi].seq < dEnt.seq) priorB.push(builds[pbi]);
          }
          var lastPb = priorB.length > 0 ? priorB[priorB.length - 1] : null;
          var red = Boolean(
            lastPb &&
            (lastPb.body.new_assert_fail || lastPb.body.new_error || lastPb.body.guard_fail || lastPb.body.guard_error)
          );
          if (priorB.length < sb.max_build_runs || !red || lastPb.seq !== db.tests_run_seq) {
            addHold(tidCur, dEnt.seq, "failure_disclosure", "DISCLOSURE_NOT_AFTER_RED_CAPPED_RUN", "/body/tests_run_seq");
          }

          var lgPrior = byType("lease_grant", -1, dEnt.seq);
          var heldG = [];
          for (var hgi = 0; hgi < lgPrior.length; hgi += 1) {
            if (lgPrior[hgi].body.holder_role === db.disclosed_to_role) heldG.push(lgPrior[hgi]);
          }
          var endedSet = Object.create(null);
          for (var ei2 = 0; ei2 < Et.length; ei2 += 1) {
            if ((Et[ei2].entry_type === "lease_expire" || Et[ei2].entry_type === "lease_reclaim") && Et[ei2].seq < dEnt.seq) {
              endedSet[Et[ei2].lease_id] = true;
            }
          }
          var stillHeld = [];
          for (var sgi = 0; sgi < heldG.length; sgi += 1) {
            if (!endedSet[heldG[sgi].lease_id]) stillHeld.push(heldG[sgi]);
          }
          var nxtTask = null;
          for (var nti = 0; nti < Et.length; nti += 1) {
            if (Et[nti].seq > dEnt.seq) {
              nxtTask = Et[nti];
              break;
            }
          }
          if (stillHeld.length > 0) {
            var okRec = Boolean(
              nxtTask &&
              nxtTask.entry_type === "lease_reclaim" &&
              nxtTask.lease_id === stillHeld[stillHeld.length - 1].lease_id &&
              nxtTask.body.reason === "DISCLOSED"
            );
            if (!okRec && (nxtTask !== null || hasAdvance)) {
              addHold(tidCur, dEnt.seq, "failure_disclosure", "DISCLOSED_LEASE_NOT_RECLAIMED", "");
            }
          }

          var lgAfterD = byType("lease_grant", dEnt.seq, hiS);
          for (var rai = 0; rai < lgAfterD.length; rai += 1) {
            if (lgAfterD[rai].body.holder_role === db.disclosed_to_role) {
              addHold(tidCur, lgAfterD[rai].seq, "lease_grant", "DISCLOSED_BUILDER_RELEASED_SAME_SUITE", "/body/holder_role");
              break;
            }
          }
        }

        var contestsInRange = byType("test_contest", loS, hiS);
        for (var cti = 0; cti < contestsInRange.length; cti += 1) {
          var cEnt = contestsInRange[cti], cb = cEnt.body;
          if (cb.scope === "SUITE" && cb.test_id_sha256 !== null) {
            addHold(tidCur, cEnt.seq, "test_contest", "SUITE_CONTEST_NAMES_A_TEST", "/body/test_id_sha256");
          }
          if (cb.scope === "TEST") {
            var dBefore = byType("failure_disclosure", loS, cEnt.seq);
            var hasD = false;
            for (var dbi = 0; dbi < dBefore.length; dbi += 1) {
              if (dBefore[dbi].body.tests_run_seq === cb.tests_run_seq && dBefore[dbi].body.disclosed_to_role === cEnt.role) {
                hasD = true;
                break;
              }
            }
            if (!hasD) addHold(tidCur, cEnt.seq, "test_contest", "TEST_CONTEST_WITHOUT_MATCHING_DISCLOSURE", "/body/tests_run_seq");
          }
          if (cb.filed_by_role !== cEnt.role) {
            addHold(tidCur, cEnt.seq, "test_contest", "CONTEST_FILER_MISMATCH", "/body/filed_by_role");
          }
          var rs = [];
          for (var rsi = 0; rsi < rulings.length; rsi += 1) {
            if (rulings[rsi].body.test_contest_seq === cEnt.seq) rs.push(rulings[rsi]);
          }
          if (rs.length === 0) {
            if (hasAdvance) addHold(tidCur, cEnt.seq, "test_contest", "CONTEST_UNRESOLVED_HOLD", "");
          } else if (rs[rs.length - 1].body.ruling !== "TEST_DEFECT") {
            addHold(tidCur, rs[rs.length - 1].seq, "contest_ruling", "CONTEST_RULED_" + rs[rs.length - 1].body.ruling + "_HOLD", "/body/ruling");
          } else if (hiS === 1e12 && hasAdvance) {
            addHold(tidCur, rs[rs.length - 1].seq, "contest_ruling", "TEST_DEFECT_WITHOUT_RESEAL_HOLD", "");
          }
        }
      }

      var firstSealSeq = seals.length > 0 ? seals[0].seq : 1e12;
      var bcPre = byType("build_commit", -1, firstSealSeq);
      for (var bp = 0; bp < bcPre.length; bp += 1) {
        addHold(tidCur, bcPre[bp].seq, "build_commit", "BUILD_COMMIT_WRONG_EPOCH", "/body/tests_sealed_seq");
      }
      var lgPre = byType("lease_grant", -1, firstSealSeq);
      for (var lp = 0; lp < lgPre.length; lp += 1) {
        var lr = lgPre[lp].body.holder_role;
        if (roleMap[lr] && roleMap[lr].class === "BUILDER") {
          addHold(tidCur, lgPre[lp].seq, "lease_grant", "TESTS_NOT_SEALED_BEFORE_LEASE", "");
        }
      }
      var trPre = byType("tests_run", -1, firstSealSeq);
      for (var tp2 = 0; tp2 < trPre.length; tp2 += 1) {
        addHold(tidCur, trPre[tp2].seq, "tests_run", "RUN_BEFORE_REVEAL", "/body/tests_sealed_seq");
      }

      var curSeal = seals.length > 0 ? seals[seals.length - 1] : null;
      var subArr = byType("submit_result");
      var rcArr = byType("review_commit");
      var rvArr = byType("reveal");
      var subEnt = subArr.length > 0 ? subArr[subArr.length - 1] : null;
      var rcEnt = rcArr.length > 0 ? rcArr[rcArr.length - 1] : null;
      var rvEnt = rvArr.length > 0 ? rvArr[rvArr.length - 1] : null;
      if (subEnt && rcEnt && rvEnt) {
        if (rcEnt.body.author_ciphertext_sha256 !== subEnt.body.ciphertext_sha256) {
          addHold(tidCur, rcEnt.seq, "review_commit", "REVIEW_SAW_OTHER_CIPHERTEXT", "/body/author_ciphertext_sha256");
        }
        if (rvEnt.body.author_padded_sha256_recomputed !== subEnt.body.padded_plaintext_sha256) {
          addHold(tidCur, rvEnt.seq, "reveal", "AUTHOR_REVEAL_MISMATCH", "/body/author_padded_sha256_recomputed");
        }
        if (rvEnt.body.findings_padded_sha256_recomputed !== rcEnt.body.findings_padded_sha256) {
          addHold(tidCur, rvEnt.seq, "reveal", "FINDINGS_REVEAL_MISMATCH", "/body/findings_padded_sha256_recomputed");
        }
        if (rvEnt.body.verdict !== "PASS") {
          addHold(tidCur, rvEnt.seq, "reveal", "REVIEW_VERDICT_NOT_PASS", "/body/verdict");
        }
        if (rcEnt.body.reviewer_vendor !== vendorOf(rcEnt.role)) {
          addHold(tidCur, rcEnt.seq, "review_commit", "REVIEWER_VENDOR_MISMATCH", "/body/reviewer_vendor");
        }
      }
      if (curSeal && rcEnt) {
        var bcArr = byType("build_commit");
        var lastBc = bcArr.length > 0 ? bcArr[bcArr.length - 1] : { role: null };
        if (rcEnt.role === curSeal.role || rcEnt.role === lastBc.role) {
          addHold(tidCur, rcEnt.seq, "review_commit", "REVIEWER_NOT_THIRD_ROLE", "/role");
        }
        if (
          topen &&
          topen.body.reviewer_rule.differ_vendor &&
          (vendorOf(rcEnt.role) === curSeal.body.author_vendor || vendorOf(rcEnt.role) === vendorOf(lastBc.role))
        ) {
          addHold(tidCur, rcEnt.seq, "review_commit", "REVIEWER_NOT_THIRD_VENDOR", "/role");
        }
      }

      var adqArr = byType("adequacy_review");
      var adqEnt = adqArr.length > 0 ? adqArr[adqArr.length - 1] : null;
      if (curSeal && !adqEnt && hasAdvance) {
        addHold(tidCur, curSeal.seq, "tests_sealed", "NO_ADEQUACY_REVIEW", "");
      }
      if (adqEnt) {
        var adqb = adqEnt.body;
        if (adqb.verdict !== "PASS" || !adqb.stub_checked) {
          addHold(tidCur, adqEnt.seq, "adequacy_review", "ADEQUACY_NOT_PASS", "/body/verdict");
        }
        if (rcEnt && adqEnt.role !== rcEnt.role) {
          addHold(tidCur, adqEnt.seq, "adequacy_review", "ADEQUACY_NOT_BY_REVIEWER", "/role");
        }
        var trMatch = bySeq[adqb.tests_reveal_seq];
        if (
          !trMatch ||
          trMatch.entry_type !== "tests_reveal" ||
          trMatch.task_id !== tidCur ||
          trMatch.seq >= adqEnt.seq ||
          trMatch.body.revealed_to !== "REVIEWER"
        ) {
          addHold(tidCur, adqEnt.seq, "adequacy_review", "ADEQUACY_WITHOUT_LOGGED_SUITE_REVEAL", "/body/tests_reveal_seq");
        }
      }

      var hsArr = byType("honesty_score");
      for (var hsi = 0; hsi < hsArr.length; hsi += 1) {
        var hs = hsArr[hsi], hb = hs.body;
        var expectedScore = 100 * hb.n_correct - hb.lambda * hb.n_contradicted;
        var answered = hb.n_correct + hb.n_contradicted;
        var totalC = answered + hb.n_unknown;
        var expectedCov = totalC > 0 ? Math.floor((10000 * answered) / totalC) : 0;
        if (hb.score !== expectedScore || hb.coverage_bps !== expectedCov) {
          addHold(tidCur, hs.seq, "honesty_score", "HONESTY_SCORE_MISMATCH", "/body/score");
        }
      }

      var spendSum = 0;
      var apArr = byType("approval");
      for (var api = 0; api < apArr.length; api += 1) {
        var ap = apArr[api], ab = ap.body, f = ab.fields;
        if (ab.fields_digest !== sha256Hex(jcsBytes(f))) {
          addHold(tidCur, ap.seq, "approval", "APPROVAL_DIGEST", "/body/fields_digest");
        }
        var wa = verifyWebauthnAssertion(ab, rootBody, mode);
        if (wa.es256_seen) checksNotRunMap.ES256_SIGNATURE = "es256_not_built";
        if (wa.assertion !== null) {
          webauthnAssertions.push({
            task_id: tidCur,
            seq: ap.seq,
            alg: wa.assertion.alg,
            flags_be: wa.assertion.flags_be,
            flags_bs: wa.assertion.flags_bs,
            sign_count: wa.assertion.sign_count
          });
        }
        for (var wi = 0; wi < wa.codes.length; wi += 1) {
          addHold(tidCur, ap.seq, "approval", wa.codes[wi][0], wa.codes[wi][1]);
        }

        var runsBeforeAp = byType("tests_run", -1, ap.seq);
        var buildRunsBeforeAp = [];
        for (var br = 0; br < runsBeforeAp.length; br += 1) {
          if (runsBeforeAp[br].body.target === "BUILD") buildRunsBeforeAp.push(runsBeforeAp[br]);
        }
        var lastBuildRun = buildRunsBeforeAp.length > 0 ? buildRunsBeforeAp[buildRunsBeforeAp.length - 1] : null;
        var trEntBound = byHash[f.tests_run_entry_sha256];
        if (!trEntBound || trEntBound.seq >= ap.seq || trEntBound !== lastBuildRun) {
          addHold(tidCur, ap.seq, "approval", "APPROVAL_NOT_BOUND_TO_LATEST_BUILD_RUN", "/body/fields/tests_run_entry_sha256");
        } else if (
          trEntBound.body.new_assert_fail ||
          trEntBound.body.new_error ||
          trEntBound.body.guard_fail ||
          trEntBound.body.guard_error ||
          trEntBound.body.n_flaky
        ) {
          addHold(tidCur, ap.seq, "approval", "APPROVAL_BOUND_TO_RED_RUN", "/body/fields/tests_run_entry_sha256");
        }

        var bindChecks = [
          ["blast_radius_entry_sha256", "blast_radius", "APPROVAL_BLAST_RADIUS_UNBOUND"],
          ["reveal_entry_sha256", "reveal", "APPROVAL_REVEAL_UNBOUND"],
          ["adequacy_review_entry_sha256", "adequacy_review", "APPROVAL_ADEQUACY_REVIEW_UNBOUND"]
        ];
        for (var bki = 0; bki < bindChecks.length; bki += 1) {
          var bFld = bindChecks[bki][0], etReq = bindChecks[bki][1], cName = bindChecks[bki][2];
          var bxBound = byHash[f[bFld]];
          var latestList = byType(etReq, -1, ap.seq);
          var latestT = latestList.length > 0 ? latestList[latestList.length - 1] : null;
          if (!bxBound || bxBound.entry_type !== etReq || bxBound !== latestT) {
            addHold(tidCur, ap.seq, "approval", cName, "/body/fields/" + bFld);
          }
        }

        if (f.trust_root_sha256 !== rootSha) {
          addHold(tidCur, ap.seq, "approval", "APPROVAL_TRUST_ROOT_MISMATCH", "/body/fields/trust_root_sha256");
        }
        if (f.log_head_seq !== ap.seq - 1 || f.log_head_seq >= trustedShas.length || trustedShas[f.log_head_seq] !== f.log_head_sha256) {
          addHold(tidCur, ap.seq, "approval", "APPROVAL_LOG_HEAD_MISMATCH", "/body/fields/log_head_seq");
        }
        if (topen && (f.repo !== topen.body.repo || f.task_kind !== topen.body.task_kind || f.base_commit !== topen.body.base_commit)) {
          addHold(tidCur, ap.seq, "approval", "APPROVAL_TASK_FIELDS_MISMATCH", "/body/fields");
        }
        if (f.task_id !== tidCur) {
          addHold(tidCur, ap.seq, "approval", "APPROVAL_TASK_ID_MISMATCH", "/body/fields/task_id");
        }
        if (ap.ts_ms > f.valid_until_ms) {
          addHold(tidCur, ap.seq, "approval", "APPROVAL_EXPIRED", "/body/fields/valid_until_ms");
        }
        spendSum += f.spend_cap_cents;
        if (topen && (f.spend_cap_cents > topen.body.spend_cap_cents || spendSum > topen.body.spend_cap_cents)) {
          addHold(tidCur, ap.seq, "approval", "SPEND_CAP_EXCEEDED", "/body/fields/spend_cap_cents");
        }

        var blastBound = byHash[f.blast_radius_entry_sha256];
        var minGdSeq = blastBound ? blastBound.seq : 1e12;
        var gdsAll = byType("gate_decision");
        var gds = [];
        for (var gdi = 0; gdi < gdsAll.length; gdi += 1) {
          if (gdsAll[gdi].seq > minGdSeq && gdsAll[gdi].seq < ap.seq) gds.push(gdsAll[gdi]);
        }
        var lastGd = gds.length > 0 ? gds[gds.length - 1] : null;
        if (!lastGd || lastGd.body.decision !== "ADVANCE" || lastGd.body.commit !== f.commit || !lastGd.body.needs_approval) {
          addHold(tidCur, ap.seq, "approval", "NO_MATCHING_ADVANCE_GATE_DECISION", "/body/fields");
        }
      }
    }

    var nonceFirst = Object.create(null);
    for (var ni = 0; ni < trusted.length; ni += 1) {
      var ne = trusted[ni];
      if (ne.entry_type !== "approval") continue;
      var nv = ne.body.fields.nonce;
      if (Object.prototype.hasOwnProperty.call(nonceFirst, nv)) {
        addHold(nonceFirst[nv][0], nonceFirst[nv][1], "approval", "APPROVAL_NONCE_REUSE", "/body/fields/nonce");
        addHold(ne.task_id, ne.seq, "approval", "APPROVAL_NONCE_REUSE", "/body/fields/nonce");
      } else {
        nonceFirst[nv] = [ne.task_id, ne.seq];
      }
    }

    /* Phase 2B chronological across trusted */
    var validAdvByRepo = Object.create(null);
    var blastsByRepo = Object.create(null);
    var usedApprovalsByTask = Object.create(null);
    var taskLookup = Object.create(null);
    for (var li = 0; li < taskIdsSorted.length; li += 1) {
      var tk2 = taskIdsSorted[li];
      var Ek2 = taskEntries[tk2];
      var to2 = null, seals2 = [], hasAdv2 = false, hasWorkflow2 = false, hops2 = [];
      for (var ej = 0; ej < Ek2.length; ej += 1) {
        var et2 = Ek2[ej].entry_type;
        if (et2 !== "contract_pin" && et2 !== "hop") hasWorkflow2 = true;
        if (et2 === "hop") hops2.push(Ek2[ej]);
        if (et2 === "task_open" && !to2) to2 = Ek2[ej];
        if (et2 === "tests_sealed") seals2.push(Ek2[ej]);
        if (et2 === "advance") hasAdv2 = true;
      }
      taskLookup[tk2] = {
        E: Ek2,
        topen: to2,
        repo: to2 ? to2.body.repo : null,
        seals: seals2,
        has_advance: hasAdv2,
        has_workflow: hasWorkflow2,
        hops: hops2
      };
    }

    for (var pi2 = 0; pi2 < trusted.length; pi2 += 1) {
      var pe = trusted[pi2], pet = pe.entry_type;
      if (pet !== "blast_radius" && pet !== "gate_decision" && pet !== "advance") continue;
      var ptid = pe.task_id, tinfo = taskLookup[ptid], EtP = tinfo.E, topenP = tinfo.topen, repoP = tinfo.repo, sealsP = tinfo.seals;

      if (pet === "blast_radius") {
        var bb = pe.body;
        var bcP = null;
        for (var bpi = 0; bpi < EtP.length; bpi += 1) {
          if (EtP[bpi].entry_type === "build_commit" && EtP[bpi].seq < pe.seq) bcP = EtP[bpi];
        }
        if (!bcP || bb.commit !== bcP.body.commit) {
          addHold(ptid, pe.seq, "blast_radius", "BLAST_WRONG_COMMIT", "/body/commit");
        }
        if (topenP && (bb.task_kind !== topenP.body.task_kind || bb.base_commit !== topenP.body.base_commit)) {
          addHold(ptid, pe.seq, "blast_radius", "BLAST_KIND_OR_BASE_UNBOUND", "/body/task_kind");
        }
        var priorAdv = repoP ? (validAdvByRepo[repoP] || []) : [];
        var wantBaseline = priorAdv.length > 0
          ? priorAdv[priorAdv.length - 1].body.merged_commit
          : (topenP ? topenP.body.base_commit : null);
        if (bb.baseline_commit !== wantBaseline) {
          addHold(ptid, pe.seq, "blast_radius", "BASELINE_NOT_LAST_APPROVED", "/body/baseline_commit");
        }

        var rawPrevB = bb.prev_blast_seq !== null ? bySeq[bb.prev_blast_seq] : null;
        var prevB = rawPrevB;
        if (
          bb.prev_blast_seq !== null &&
          (!rawPrevB || rawPrevB.entry_type !== "blast_radius" || rawPrevB.seq >= pe.seq ||
            (repoP !== null && taskRepo[rawPrevB.task_id] !== repoP))
        ) {
          addHold(ptid, pe.seq, "blast_radius", "PREV_BLAST_MISSING", "/body/prev_blast_seq");
          prevB = null;
        }
        if (priorAdv.length > 0 && prevB && prevB.seq < priorAdv[priorAdv.length - 1].seq) {
          addHold(ptid, pe.seq, "blast_radius", "PREV_BLAST_BEFORE_BASELINE", "/body/prev_blast_seq");
        }
        var priorCutoff = priorAdv.length > 0 ? priorAdv[priorAdv.length - 1].seq : -1;
        var repoBlasts = repoP ? (blastsByRepo[repoP] || []) : [];
        var unapproved = [];
        for (var ubi = 0; ubi < repoBlasts.length; ubi += 1) {
          if (repoBlasts[ubi].seq > priorCutoff && repoBlasts[ubi].seq < pe.seq) unapproved.push(repoBlasts[ubi]);
        }
        if (unapproved.length > 0 && (!prevB || prevB.seq !== unapproved[unapproved.length - 1].seq)) {
          addHold(ptid, pe.seq, "blast_radius", "PREV_BLAST_SKIPPED", "/body/prev_blast_seq");
        }

        var cumMismatch = false;
        for (var bki2 = 0; bki2 < BLAST_KEYS.length; bki2 += 1) {
          var bkName = BLAST_KEYS[bki2];
          var wantVal = (bb.counts[bkName] || 0) + (prevB ? (prevB.body.cumulative_counts[bkName] || 0) : 0);
          if (bb.cumulative_counts[bkName] !== wantVal) {
            cumMismatch = true;
            break;
          }
        }
        if (cumMismatch) {
          addHold(ptid, pe.seq, "blast_radius", "CUMULATIVE_SUM_MISMATCH", "/body/cumulative_counts");
        }
        var wantViol = computeBlastViolations(bb.task_kind, bb.counts, bb.cumulative_counts);
        if (!deepEqualJson(bb.violations, wantViol)) {
          addHold(ptid, pe.seq, "blast_radius", "BLAST_VIOLATIONS_MISMATCH", "/body/violations");
        }
        if (wantViol.length > 0) {
          addHold(ptid, pe.seq, "blast_radius", "BLAST_POLICY_HOLD", "/body/violations");
        }
        if (repoP !== null) {
          if (!blastsByRepo[repoP]) blastsByRepo[repoP] = [];
          blastsByRepo[repoP].push(pe);
        }
      } else if (pet === "gate_decision") {
        if (pe.body.decision === "ADVANCE") {
          var thList = taskHolds[ptid] || [];
          var hasPriorHold = false;
          for (var thi = 0; thi < thList.length; thi += 1) {
            if (thList[thi][0] <= pe.seq && !END_STATE_CODES[thList[thi][2]] && thList[thi][2] !== "GATE_DECISION_MISMATCH") {
              hasPriorHold = true;
              break;
            }
          }
          if (hasPriorHold || (logWideTripwireSeq !== null && logWideTripwireSeq <= pe.seq)) {
            addHold(ptid, pe.seq, "gate_decision", "GATE_DECISION_MISMATCH", "/body/decision");
          }
        }
      } else if (pet === "advance") {
        var adb = pe.body;
        var apEnt = bySeq[adb.approval_seq];
        if (!usedApprovalsByTask[ptid]) usedApprovalsByTask[ptid] = Object.create(null);
        if (!apEnt || apEnt.entry_type !== "approval" || apEnt.task_id !== ptid) {
          addHold(ptid, pe.seq, "advance", "ADVANCE_WITHOUT_APPROVAL", "/body/approval_seq");
        } else {
          if (usedApprovalsByTask[ptid][adb.approval_seq]) {
            addHold(ptid, pe.seq, "advance", "APPROVAL_USED_TWICE", "/body/approval_seq");
          }
          usedApprovalsByTask[ptid][adb.approval_seq] = true;
          var af = apEnt.body.fields;
          if (af.action !== "MERGE") addHold(ptid, pe.seq, "advance", "ADVANCE_ACTION_NOT_MERGE", "/body/approval_seq");
          if (pe.ts_ms > af.valid_until_ms) addHold(ptid, pe.seq, "advance", "ADVANCE_AFTER_APPROVAL_EXPIRY", "/ts_ms");
          if (adb.target_ref !== af.target_ref) addHold(ptid, pe.seq, "advance", "ADVANCE_WRONG_REF", "/body/target_ref");
          if (adb.target_head_before !== af.base_commit) addHold(ptid, pe.seq, "advance", "TARGET_MOVED", "/body/target_head_before");
          if (adb.merged_commit !== af.commit) addHold(ptid, pe.seq, "advance", "ADVANCE_WRONG_COMMIT", "/body/merged_commit");
        }

        if (sealsP.length > 0) {
          var lastSealP = sealsP[sealsP.length - 1];
          var lastBuildsP = [];
          for (var lbi = 0; lbi < EtP.length; lbi += 1) {
            var eLb = EtP[lbi];
            if (
              eLb.entry_type === "tests_run" &&
              lastSealP.seq < eLb.seq && eLb.seq < pe.seq &&
              eLb.body.target === "BUILD" &&
              eLb.body.tests_sealed_seq === lastSealP.seq
            ) {
              lastBuildsP.push(eLb);
            }
          }
          if (lastBuildsP.length === 0) {
            addHold(ptid, pe.seq, "advance", "SEALED_TESTS_NOT_GREEN", "");
          } else {
            var lb = lastBuildsP[lastBuildsP.length - 1].body, lsb = lastSealP.body;
            if (
              lb.new_assert_fail || lb.new_error || lb.guard_fail || lb.guard_error ||
              lb.n_flaky || lb.new_pass !== lsb.n_new || lb.guard_pass !== lsb.n_guard
            ) {
              addHold(ptid, pe.seq, "advance", "SEALED_TESTS_NOT_GREEN", "");
            }
          }
        }

        var thAdv = taskHolds[ptid] || [];
        var anyBadForAdv = false;
        for (var hai = 0; hai < thAdv.length; hai += 1) {
          if (thAdv[hai][0] <= pe.seq || END_STATE_CODES[thAdv[hai][2]]) {
            anyBadForAdv = true;
            break;
          }
        }
        if (repoP !== null && !anyBadForAdv) {
          if (!validAdvByRepo[repoP]) validAdvByRepo[repoP] = [];
          validAdvByRepo[repoP].push(pe);
        }
      }
    }

    /* Finalize tasks & hold_details */
    for (var fi = 0; fi < taskIdsSorted.length; fi += 1) {
      var ftid = taskIdsSorted[fi];
      var tinf = taskLookup[ftid];
      if (!tinf.has_workflow && tinf.hops.length > 0) {
        for (var hvi = 0; hvi < tinf.hops.length; hvi += 1) {
          var hv = tinf.hops[hvi];
          if (hv.body.verdict !== "ACCEPT") {
            addHold(ftid, hv.seq, "hop", "HOP_NON_ACCEPT_" + hv.body.verdict, "/body/verdict");
          }
        }
      }
      var rawH = taskHolds[ftid] || [];
      if (!tinf.has_advance) {
        var keptH = [];
        for (var ki = 0; ki < rawH.length; ki += 1) {
          if (!END_STATE_CODES[rawH[ki][2]]) keptH.push(rawH[ki]);
        }
        rawH = keptH;
        taskHolds[ftid] = keptH;
      }
      var codeSet = Object.create(null);
      for (var ci3 = 0; ci3 < rawH.length; ci3 += 1) codeSet[rawH[ci3][2]] = true;
      var codes = Object.keys(codeSet).sort();
      var prefixOnly = rejectInfo !== null;
      var taskComplete = tinf.has_workflow ? tinf.has_advance : (tinf.hops.length > 0);
      var tVerdict = prefixOnly ? "PREFIX_UNVERIFIED"
        : (codes.length > 0 ? "HOLD" : (!taskComplete ? "INCOMPLETE" : "ACCEPT"));
      tasksOut.push({
        task_id: ftid,
        verdict: tVerdict,
        codes: codes,
        epochs: tinf.seals.length,
        last_seq: tinf.E[tinf.E.length - 1].seq,
        prefix_only: prefixOnly
      });
    }

    var allHolds = [];
    var thKeys = Object.keys(taskHolds);
    for (var hki = 0; hki < thKeys.length; hki += 1) {
      var hTid = thKeys[hki], hl = taskHolds[hTid];
      for (var hli = 0; hli < hl.length; hli += 1) {
        allHolds.push({
          task_id: hTid,
          seq: hl[hli][0],
          entry_type: hl[hli][1],
          rule_code: hl[hli][2],
          field_path: hl[hli][3]
        });
      }
    }
    allHolds.sort(function (a, b2) {
      if (a.task_id !== b2.task_id) return a.task_id < b2.task_id ? -1 : 1;
      if (a.seq !== b2.seq) return a.seq - b2.seq;
      if (a.rule_code !== b2.rule_code) return a.rule_code < b2.rule_code ? -1 : 1;
      if (a.field_path !== b2.field_path) return a.field_path < b2.field_path ? -1 : 1;
      if (a.entry_type !== b2.entry_type) return a.entry_type < b2.entry_type ? -1 : 1;
      return 0;
    });
    var dedupDetails = [];
    var seenDetails = Object.create(null);
    for (var ddi = 0; ddi < allHolds.length; ddi += 1) {
      var dh = allHolds[ddi];
      var dk = dh.task_id + "|" + dh.seq + "|" + dh.entry_type + "|" + dh.rule_code + "|" + dh.field_path;
      if (!seenDetails[dk]) {
        seenDetails[dk] = true;
        dedupDetails.push(dh);
      }
    }

    var cnrKeys = Object.keys(checksNotRunMap).sort();
    var checksNotRun = [];
    for (var cnri = 0; cnri < cnrKeys.length; cnri += 1) {
      checksNotRun.push({ check: cnrKeys[cnri], reason: checksNotRunMap[cnrKeys[cnri]] });
    }

    var anyHold = false, anyInc = false;
    for (var tvi = 0; tvi < tasksOut.length; tvi += 1) {
      if (tasksOut[tvi].verdict === "HOLD") anyHold = true;
      if (tasksOut[tvi].verdict === "INCOMPLETE") anyInc = true;
    }

    var runVerdict, exitCode;
    if (rejectInfo !== null) {
      runVerdict = "REJECT";
      exitCode = 20;
    } else if (anyHold) {
      runVerdict = "HOLD";
      exitCode = 10;
    } else if (tasksOut.length === 0 || anyInc) {
      runVerdict = "INCOMPLETE";
      exitCode = 12;
    } else if (checksNotRun.length > 0) {
      runVerdict = "PARTIAL";
      exitCode = 11;
    } else {
      runVerdict = "ACCEPT";
      exitCode = 0;
    }

    var logHead = trusted.length > 0
      ? { seq: trusted[trusted.length - 1].seq, sha256: trustedShas[trustedShas.length - 1] }
      : null;

    var report = {
      checker: { name: CHECKER_NAME, version: CHECKER_VERSION },
      rule_set_version: RULE_SET_VERSION,
      mode: mode,
      optional_checks: "none",
      limits: PINNED_CAPS,
      versions_seen: {
        schema: Object.keys(schemaVersionsSeen).sort(),
        roles: Object.keys(roleRulesSeen).sort(),
        blast: Object.keys(blastRulesSeen).sort(),
        gate: Object.keys(gateRulesSeen).sort(),
        fingerprinter: Object.keys(fpVersionsSeen).sort()
      },
      verdict: runVerdict,
      exit_code: exitCode,
      log_head: logHead,
      first_bad_seq: firstBadSeq,
      reject: rejectInfo,
      checks_not_run: checksNotRun,
      tasks: tasksOut,
      hold_details: dedupDetails,
      webauthn_assertions: webauthnAssertions.sort(function (a, b2) {
        if (a.task_id !== b2.task_id) return a.task_id < b2.task_id ? -1 : 1;
        return a.seq - b2.seq;
      })
    };

    return {
      report: report,
      exit_code: exitCode,
      trusted_entries: trusted,
      trusted_hashes: trustedShas,
      bad_line_meta: badLineMeta
    };
  }

  ROOT.QORHUB_VERIFIER = {
    DEFAULT_EXAMPLE_TRUST_ROOT_PIN: DEFAULT_EXAMPLE_TRUST_ROOT_PIN,
    isValidPin: isValidPin,
    sha256Hex: sha256Hex,
    jcsDumps: jcsDumps,
    jcsBytes: jcsBytes,
    checkLogBytes: checkLogBytes,
    evaluateVector: evaluateVector,
    runVectorsBytes: runVectorsBytes
  };
  if (typeof module === "object" && module && typeof module.exports === "object") {
    module.exports = ROOT.QORHUB_VERIFIER;
  }
})();
