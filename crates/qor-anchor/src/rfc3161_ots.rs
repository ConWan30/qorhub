//! Dual timestamping (§4.1): RFC 3161 TSA token verification —
//! RFC 5816 `ESSCertIDv2` binding, `id-kp-timeStamping` EKU
//! (`1.3.6.1.5.5.7.3.8`), `genTime` sanity and a caller-pinned
//! revocation check — paired with keyless OpenTimestamps Bitcoin
//! header proof parsing. Everything fails closed: missing EKU, wrong
//! message imprint, truncated DER/proof, unknown OTS op, or a revoked
//! signer all reject.
//!
//! ASN.1 is parsed with a minimal definite-length DER reader — no
//! external ASN.1/X.509 dependency.

use crate::AnchorError;
use qor_verify_core::pq;
use qor_verify_core::AlgorithmId;
use sha2::{Digest, Sha256};

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

// --- minimal DER reader ----------------------------------------------

/// Read the TLV at `b[off]`; returns `(tag, content, next_offset)`.
/// Definite lengths only; indefinite and over-long forms reject.
fn tlv(b: &[u8], off: usize) -> Result<(u8, &[u8], usize), AnchorError> {
    let tag = *b.get(off).ok_or(AnchorError::Malformed)?;
    let len = *b.get(off + 1).ok_or(AnchorError::Malformed)? as usize;
    let (len, hdr) = if len < 0x80 {
        (len, 2)
    } else {
        let n = len & 0x7f;
        if n == 0 || n > 8 {
            return Err(AnchorError::Malformed); // indefinite/huge reject
        }
        let mut v: usize = 0;
        for i in 0..n {
            v = (v << 8) | *b.get(off + 2 + i).ok_or(AnchorError::Malformed)? as usize;
        }
        if v < 0x80 {
            return Err(AnchorError::Malformed); // non-minimal long form
        }
        (v, 2 + n)
    };
    let end = off.checked_add(hdr).and_then(|s| s.checked_add(len)).ok_or(AnchorError::Malformed)?;
    Ok((tag, b.get(off + hdr..end).ok_or(AnchorError::Malformed)?, end))
}

/// Iterate the immediate children of a constructed value.
fn children(content: &[u8]) -> Result<Vec<(u8, &[u8])>, AnchorError> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < content.len() {
        let (tag, c, next) = tlv(content, off)?;
        if next <= off {
            return Err(AnchorError::Malformed);
        }
        out.push((tag, c));
        off = next;
    }
    Ok(out)
}

/// OID DER bytes → dotted string for comparison (decode, don't trust).
fn oid(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let mut parts = vec![(content[0] / 40).to_string(), (content[0] % 40).to_string()];
    let mut acc: u64 = 0;
    for &b in &content[1..] {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            parts.push(acc.to_string());
            acc = 0;
        }
    }
    parts.join(".")
}

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
const OID_KP_TIMESTAMPING: &str = "1.3.6.1.5.5.7.3.8";
const OID_ED25519: &str = "1.3.101.112";
const OID_MLDSA44: &str = "2.16.840.1.101.3.4.17";

fn oid_is(content: &[u8], dotted: &str) -> bool {
    oid(content) == dotted
}

/// `YYYYMMDDHHMMSSZ` (or `+hhmm` suffix) → unix seconds.
fn generalized_time(content: &[u8]) -> Result<u64, AnchorError> {
    let s = core::str::from_utf8(content).map_err(|_| AnchorError::Malformed)?;
    let core = s.trim_end_matches('Z').split('+').next().ok_or(AnchorError::Malformed)?;
    if core.len() != 14 || !core.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AnchorError::Malformed);
    }
    let n = |r: &str| r.parse::<u64>().map_err(|_| AnchorError::Malformed);
    let (y, mo, d, h, mi, se) =
        (n(&core[0..4])?, n(&core[4..6])?, n(&core[6..8])?, n(&core[8..10])?, n(&core[10..12])?, n(&core[12..14])?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return Err(AnchorError::Malformed);
    }
    // days-from-civil (Howard Hinnant).
    let y_adj = if mo <= 2 { y - 1 } else { y } as i64;
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146097 + doe as i64) - 719468;
    if days < 0 {
        return Err(AnchorError::Malformed);
    }
    Ok(days as u64 * 86400 + h * 3600 + mi * 60 + se)
}

/// Extracted-and-verified TSR facts.
#[derive(Clone, Debug)]
pub struct TsrVerified {
    /// unix seconds of the TSA's `genTime`.
    pub gen_time_unix: u64,
    /// DER bytes of the signing certificate.
    pub signer_cert_der: Vec<u8>,
    /// The message imprint the TSA certified.
    pub message_imprint: [u8; 32],
}

/// Verify an RFC 3161 `TimeStampResp` DER blob.
///
/// - status must be `granted`/`grantedWithMods` (0/1);
/// - `messageImprint` alg = SHA-256 and equals `expected_digest`;
/// - the `signingCertificateV2` attr's `ESSCertIDv2` certHash binds the
///   exact signer cert DER (SHA-256, default or explicit alg);
/// - the signer cert carries `id-kp-timeStamping` in its EKU
///   extension;
/// - `messageDigest` signed attr == `SHA-256(TSTInfo)`;
/// - the CMS signature verifies over the re-tagged `SET OF` signed
///   attributes under the cert's SPKI (Ed25519 `1.3.101.112` or
///   ML-DSA-44 `2.16.840.1.101.3.4.17` via `pq::verify`);
/// - `genTime` must not be in the future relative to `now_unix`;
/// - `is_revoked(cert_der, gen_time)` — caller-pinned revocation check
///   (CRL/OCSP state) — must return `false`; a revoked signer fails.
///
/// Every failure returns an error — a TSR never verifies by accident.
pub fn verify_timestamp_token(
    tsr_der: &[u8],
    expected_digest: &[u8; 32],
    now_unix: u64,
    is_revoked: &dyn Fn(&[u8], u64) -> bool,
) -> Result<TsrVerified, AnchorError> {
    let (tag, resp, end) = tlv(tsr_der, 0)?;
    if tag != 0x30 || end != tsr_der.len() {
        return Err(AnchorError::Malformed);
    }
    let parts = children(resp)?;
    if parts.len() != 2 {
        return Err(AnchorError::Malformed);
    }
    // PKIStatusInfo
    let status = children(parts[0].1)?;
    let (t, st) = status.first().ok_or(AnchorError::Malformed)?;
    if *t != 0x02 || st.is_empty() || st.iter().fold(0u64, |a, b| (a << 8) | *b as u64) > 1 {
        return Err(AnchorError::Malformed); // not granted
    }
    // ContentInfo
    let ci = children(parts[1].1)?;
    if ci.len() != 2 || ci[0].0 != 0x06 || !oid_is(ci[0].1, OID_SIGNED_DATA) || ci[1].0 != 0xa0 {
        return Err(AnchorError::Malformed);
    }
    let (t, sd_content, sd_end) = tlv(ci[1].1, 0)?;
    if t != 0x30 || sd_end != ci[1].1.len() {
        return Err(AnchorError::Malformed);
    }
    let sd = children(sd_content)?; // version, digestAlgs, eci, [certs], signerInfos
    if sd.len() < 4 {
        return Err(AnchorError::Malformed);
    }
    // encapContentInfo
    let eci = children(sd[2].1)?;
    if eci.len() != 2 || eci[0].0 != 0x06 || !oid_is(eci[0].1, OID_DATA) || eci[1].0 != 0xa0 {
        return Err(AnchorError::Malformed);
    }
    let (t, tst_octets, e_end) = tlv(eci[1].1, 0)?;
    if t != 0x04 || e_end != eci[1].1.len() {
        return Err(AnchorError::Malformed);
    }
    let tst_info_der = tst_octets; // DER bytes of TSTInfo (re-tagged content is octets)
    let (t2, tst_content, tst_end) = tlv(tst_octets, 0)?;
    if t2 != 0x30 || tst_end != tst_octets.len() {
        return Err(AnchorError::Malformed);
    }
    let tst = children(tst_content)?;
    if tst.len() < 5 {
        return Err(AnchorError::Malformed);
    }
    // messageImprint
    let mi = children(tst[2].1)?;
    if mi.len() != 2 || mi[0].0 != 0x30 || mi[1].0 != 0x04 {
        return Err(AnchorError::Malformed);
    }
    let mi_alg = children(mi[0].1)?;
    if mi_alg.first().map(|(t, _)| *t) != Some(0x06) || !oid_is(mi_alg[0].1, OID_SHA256) {
        return Err(AnchorError::UnsupportedAlg);
    }
    let message_imprint: [u8; 32] =
        mi[1].1.try_into().map_err(|_| AnchorError::Malformed)?;
    if &message_imprint != expected_digest {
        return Err(AnchorError::Malformed); // wrong hash bound
    }
    // genTime
    if tst[4].0 != 0x18 {
        return Err(AnchorError::Malformed);
    }
    let gen_time_unix = generalized_time(tst[4].1)?;
    if gen_time_unix > now_unix {
        return Err(AnchorError::Malformed); // future-dated token
    }
    // signer certs: [0] IMPLICIT collection — find the member whose
    // SPKI/alg matches the signerInfo and whose DER hashes into
    // ESSCertIDv2.
    let mut certs: Vec<&[u8]> = Vec::new();
    for (t, c) in &sd[3..sd.len() - 1] {
        if *t == 0xa0 {
            let mut off = 0;
            while off < c.len() {
                let (ct, cert_body, next) = tlv(c, off)?;
                if ct != 0x30 {
                    break; // attr/v2 certs unsupported, skip
                }
                let _ = cert_body;
                certs.push(&c[off..next]);
                off = next;
            }
        }
    }
    if certs.is_empty() {
        return Err(AnchorError::Missing("signer certificate"));
    }
    // signerInfos SET → first SignerInfo
    let (t, si_content) = sd.last().unwrap();
    if *t != 0x31 {
        return Err(AnchorError::Malformed);
    }
    let (t, si_body, si_end) = tlv(si_content, 0)?;
    if t != 0x30 || si_end != si_content.len() {
        return Err(AnchorError::Malformed);
    }
    let si = children(si_body)?;
    // version, sid, digestAlg, signedAttrs [0], sigAlg, signature
    if si.len() < 6 || si[3].0 != 0xa0 || si[5].0 != 0x04 {
        return Err(AnchorError::Malformed);
    }
    let signed_attrs_content = si[3].1;
    let sig_alg_seq = children(si[4].1)?;
    let sig_alg_oid = sig_alg_seq
        .first()
        .filter(|(t, _)| *t == 0x06)
        .ok_or(AnchorError::Malformed)?
        .1;
    let alg = if oid_is(sig_alg_oid, OID_ED25519) {
        AlgorithmId::Ed25519Strict
    } else if oid_is(sig_alg_oid, OID_MLDSA44) {
        AlgorithmId::MlDsa44
    } else {
        return Err(AnchorError::UnsupportedAlg);
    };
    // signed attrs scan
    let attrs = children(signed_attrs_content)?;
    let mut msg_digest_ok = false;
    let mut cert_hash_needed: Option<[u8; 32]> = None;
    for (t, attr_body) in &attrs {
        if *t != 0x30 {
            continue;
        }
        let a = children(attr_body)?;
        if a.len() != 2 || a[0].0 != 0x06 || a[1].0 != 0x31 {
            continue;
        }
        if oid_is(a[0].1, OID_MESSAGE_DIGEST) {
            let vals = children(a[1].1)?;
            let (vt, vb) = vals.first().ok_or(AnchorError::Malformed)?;
            if *vt != 0x04 || vb.len() != 32 {
                return Err(AnchorError::Malformed);
            }
            if vb[..] != sha256(tst_info_der)[..] {
                return Err(AnchorError::Malformed);
            }
            msg_digest_ok = true;
        }
        if oid_is(a[0].1, OID_SIGNING_CERT_V2) {
            // attrValues SET → SEQ{ certs SEQ{ ESSCertIDv2 } }
            let vals = children(a[1].1)?;
            let (vt, vb) = vals.first().ok_or(AnchorError::Malformed)?;
            if *vt != 0x30 {
                return Err(AnchorError::Malformed);
            }
            let scv2 = children(vb)?;
            let (ct, certs_seq) = scv2.first().ok_or(AnchorError::Malformed)?;
            if *ct != 0x30 {
                return Err(AnchorError::Malformed);
            }
            let ess_list = children(certs_seq)?;
            let (et, ess) = ess_list.first().ok_or(AnchorError::Malformed)?;
            if *et != 0x30 {
                return Err(AnchorError::Malformed);
            }
            // ESSCertIDv2 ::= SEQ { hashAlg AlgId OPTIONAL default
            // SHA-256, certHash OCTET, issuerSerial ... }
            let f = children(ess)?;
            let mut idx = 0;
            if f.first().map(|(t, _)| *t) == Some(0x30) {
                // explicit hashAlg — must be SHA-256
                let hs = children(f[0].1)?;
                if hs.first().map(|(t, _)| *t) != Some(0x06)
                    || !oid_is(hs[0].1, OID_SHA256)
                {
                    return Err(AnchorError::UnsupportedAlg);
                }
                idx = 1;
            }
            let (ht, hb) = f.get(idx).ok_or(AnchorError::Malformed)?;
            if *ht != 0x04 || hb.len() != 32 {
                return Err(AnchorError::Malformed);
            }
            let mut h = [0u8; 32];
            h.copy_from_slice(hb);
            cert_hash_needed = Some(h);
        }
    }
    if !msg_digest_ok {
        return Err(AnchorError::Missing("messageDigest"));
    }
    let want_hash = cert_hash_needed.ok_or(AnchorError::Missing("ESSCertIDv2"))?;
    // signer cert: EKU present + ESSCertIDv2 hash match + SPKI verifies
    let mut verified = false;
    let mut signer_cert: Option<&[u8]> = None;
    for cert in certs {
        let (spki_alg, spki_pk) = cert_spki(cert)?;
        if spki_alg != alg {
            continue;
        }
        if sha256(cert) != want_hash {
            continue; // ESSCertIDv2 doesn't bind this cert
        }
        if !cert_has_timestamping_eku(cert)? {
            continue; // missing id-kp-timeStamping EKU
        }
        // signedAttrs re-tagged as SET OF (0x31) — CMS signing content.
        let mut msg = vec![0x31];
        // DER length re-encode (long form only when needed).
        if signed_attrs_content.len() < 0x80 {
            msg.push(signed_attrs_content.len() as u8);
        } else {
            let lb = signed_attrs_content.len().to_be_bytes();
            let lb = &lb[lb.iter().position(|b| *b != 0).unwrap()..];
            msg.push(0x80 | lb.len() as u8);
            msg.extend_from_slice(lb);
        }
        msg.extend_from_slice(signed_attrs_content);
        if pq::verify(alg, spki_pk, &msg, b"", si[5].1).is_ok() {
            verified = true;
            signer_cert = Some(cert);
            break;
        }
    }
    if !verified {
        return Err(AnchorError::Malformed); // signature/EKU/ESSCertIDv2 all failed
    }
    let cert = signer_cert.unwrap();
    // revocation as of genTime — caller-pinned state (fail closed).
    if is_revoked(cert, gen_time_unix) {
        return Err(AnchorError::Revoked);
    }
    Ok(TsrVerified {
        gen_time_unix,
        signer_cert_der: cert.to_vec(),
        message_imprint,
    })
}

/// Extract `(AlgorithmId, raw_pubkey)` from a cert's SPKI.
fn cert_spki(cert_der: &[u8]) -> Result<(AlgorithmId, &[u8]), AnchorError> {
    let (t, body, end) = tlv(cert_der, 0)?;
    if t != 0x30 || end != cert_der.len() {
        return Err(AnchorError::Malformed);
    }
    let top = children(body)?; // tbsCertificate, sigAlg, sigValue
    let (t, tbs) = top.first().ok_or(AnchorError::Malformed)?;
    if *t != 0x30 {
        return Err(AnchorError::Malformed);
    }
    let tbsc = children(tbs)?;
    // [0] version, serial, sig, issuer, validity, subject, spki — find
    // the SPKI SEQ whose first child is an alg-id SEQ{OID}.
    for (t, c) in &tbsc {
        if *t != 0x30 {
            continue;
        }
        let inner = children(c)?;
        if inner.len() == 2 && inner[0].0 == 0x30 && inner[1].0 == 0x03 {
            let algseq = children(inner[0].1)?;
            let (at, ao) = algseq.first().ok_or(AnchorError::Malformed)?;
            if *at != 0x06 {
                return Err(AnchorError::Malformed);
            }
            let alg = if oid_is(ao, OID_ED25519) {
                AlgorithmId::Ed25519Strict
            } else if oid_is(ao, OID_MLDSA44) {
                AlgorithmId::MlDsa44
            } else {
                return Err(AnchorError::UnsupportedAlg);
            };
            let pk = inner[1].1.get(1..).ok_or(AnchorError::Malformed)?; // skip unused-bits byte
            if inner[1].1.first() != Some(&0) {
                return Err(AnchorError::Malformed);
            }
            return Ok((alg, pk));
        }
    }
    Err(AnchorError::Malformed)
}

/// Check `id-kp-timeStamping` (1.3.6.1.5.5.7.3.8) inside the cert's
/// `extKeyUsage` extension (extnID `2.5.29.37`).
fn cert_has_timestamping_eku(cert_der: &[u8]) -> Result<bool, AnchorError> {
    let (t, body, _) = tlv(cert_der, 0)?;
    if t != 0x30 {
        return Err(AnchorError::Malformed);
    }
    let top = children(body)?;
    let tbsc = children(top.first().ok_or(AnchorError::Malformed)?.1)?;
    // extensions = [3] EXPLICIT
    for (t, c) in &tbsc {
        if *t != 0xa3 {
            continue;
        }
        let (et, ext_content, e_end) = tlv(c, 0)?;
        if et != 0x30 || e_end != c.len() {
            return Err(AnchorError::Malformed);
        }
        for (xt, xb) in children(ext_content)? {
            if xt != 0x30 {
                continue;
            }
            let extn = children(xb)?;
            if extn.len() < 2 || extn[0].0 != 0x06 {
                continue;
            }
            if !oid_is(extn[0].1, OID_EXT_KEY_USAGE) {
                continue;
            }
            // extnValue = last OCTET STRING member
            let Some((ot, ob)) = extn.iter().rev().find(|(t, _)| *t == 0x04) else {
                return Err(AnchorError::Malformed);
            };
            let _ = ot;
            let (st, seq, s_end) = tlv(ob, 0)?;
            if st != 0x30 || s_end != ob.len() {
                return Err(AnchorError::Malformed);
            }
            for (kt, kb) in children(seq)? {
                if kt == 0x06 && oid_is(kb, OID_KP_TIMESTAMPING) {
                    return Ok(true);
                }
            }
            return Ok(false); // EKU present but lacks timeStamping
        }
        return Ok(false); // extensions exist, no EKU extension
    }
    Ok(false) // no extensions at all
}

// --- OpenTimestamps ---------------------------------------------------

const OTS_MAGIC: &[u8] = b"\x89OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe6\xe8\x84\xf8\xf0";
const OTS_OP_APPEND: u8 = 0xf0;
const OTS_OP_PREPEND: u8 = 0xf1;
const OTS_OP_REVERSE: u8 = 0xf2;
const OTS_OP_HEXLIFY: u8 = 0xf3;
const OTS_OP_SHA256: u8 = 0x08;
const OTS_ATTEST_TAG: u8 = 0x00;
/// `bitcoin` block-header attestation tag (8 bytes).
pub const OTS_ATTEST_BITCOIN: &[u8] = b"\x05\x88\x96\x0d\x73\xd7\x19\x01";

fn varuint(b: &[u8], off: usize) -> Result<(u64, usize), AnchorError> {
    let first = *b.get(off).ok_or(AnchorError::Malformed)?;
    if first < 0xfd {
        Ok((first as u64, off + 1))
    } else if first == 0xfd {
        Ok((
            u16::from_le_bytes(
                b.get(off + 1..off + 3).ok_or(AnchorError::Malformed)?.try_into().unwrap(),
            ) as u64,
            off + 3,
        ))
    } else if first == 0xfe {
        Ok((
            u32::from_le_bytes(
                b.get(off + 1..off + 5).ok_or(AnchorError::Malformed)?.try_into().unwrap(),
            ) as u64,
            off + 5,
        ))
    } else {
        Ok((
            u64::from_le_bytes(
                b.get(off + 1..off + 9).ok_or(AnchorError::Malformed)?.try_into().unwrap(),
            ),
            off + 9,
        ))
    }
}

fn varbytes(b: &[u8], off: usize) -> Result<(&[u8], usize), AnchorError> {
    let (len, mut i) = varuint(b, off)?;
    let end = i.checked_add(len as usize).ok_or(AnchorError::Malformed)?;
    let s = b.get(i..end).ok_or(AnchorError::Malformed)?;
    i = end;
    Ok((s, i))
}

/// One OTS op or attestation.
#[derive(Clone, Debug, PartialEq)]
pub enum OtsStep {
    Append(Vec<u8>),
    Prepend(Vec<u8>),
    Reverse,
    Hexlify,
    Sha256,
    /// `(attestation_tag, payload)` — payload for bitcoin =
    /// varuint(block_height).
    Attestation(Vec<u8>, Vec<u8>),
}

/// `(attestation_tag, payload)` pairs collected from a stream.
pub type OtsAttestations = Vec<(Vec<u8>, Vec<u8>)>;

/// Apply a serialized op stream to a digest. Fails closed on unknown
/// op tags (incl. SHA-1/RIPEMD160/Keccak — unsupported) or truncation.
pub fn apply_ots_ops(
    digest: &[u8],
    ops: &[u8],
) -> Result<(Vec<u8>, OtsAttestations), AnchorError> {
    let mut msg = digest.to_vec();
    let mut attests = Vec::new();
    let mut off = 0;
    while off < ops.len() {
        let tag = ops[off];
        off += 1;
        match tag {
            OTS_OP_APPEND => {
                let (arg, n) = varbytes(ops, off)?;
                off = n;
                msg.extend_from_slice(arg);
            }
            OTS_OP_PREPEND => {
                let (arg, n) = varbytes(ops, off)?;
                off = n;
                let mut m = arg.to_vec();
                m.extend_from_slice(&msg);
                msg = m;
            }
            OTS_OP_REVERSE => msg.reverse(),
            OTS_OP_HEXLIFY => {
                msg = msg.iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect();
            }
            OTS_OP_SHA256 => msg = sha256(&msg).to_vec(),
            OTS_ATTEST_TAG => {
                let (tag_b, n) = varbytes(ops, off)?;
                off = n;
                let (plen, n) = varuint(ops, off)?;
                off = n;
                let end = off.checked_add(plen as usize).ok_or(AnchorError::Malformed)?;
                let payload = ops.get(off..end).ok_or(AnchorError::Malformed)?.to_vec();
                off = end;
                attests.push((tag_b.to_vec(), payload));
            }
            _ => return Err(AnchorError::UnsupportedAlg), // unknown/crypto op
        }
    }
    Ok((msg, attests))
}

/// Parse a `.ots` detached file: magic + version + file-hash tag
/// (varbytes, must be `0x08` = SHA-256) + digest varbytes + op stream.
pub fn parse_ots_file(bytes: &[u8]) -> Result<([u8; 32], &[u8]), AnchorError> {
    if bytes.len() <= OTS_MAGIC.len() || &bytes[..OTS_MAGIC.len()] != OTS_MAGIC {
        return Err(AnchorError::Malformed);
    }
    let mut off = OTS_MAGIC.len();
    let _version = *bytes.get(off).ok_or(AnchorError::Malformed)?;
    off += 1;
    let (tag, n) = varbytes(bytes, off)?;
    off = n;
    if tag != [OTS_OP_SHA256] {
        return Err(AnchorError::UnsupportedAlg); // only sha256 digests
    }
    let (dg, n) = varbytes(bytes, off)?;
    off = n;
    if dg.len() != 32 {
        return Err(AnchorError::Malformed);
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(dg);
    Ok((digest, &bytes[off..]))
}

/// A verified OTS timestamp: the committed file digest, the bitcoin
/// attestation block height, and the post-op-chain message (the block
/// merkle root in display/big-endian order).
#[derive(Clone, Debug)]
pub struct OtsVerified {
    pub file_digest: [u8; 32],
    pub bitcoin_height: u64,
    pub merkle_root: [u8; 32],
}

/// Verify an OTS proof against an 80-byte Bitcoin block header: walk
/// the op chain from the file digest, require a `bitcoin` attestation
/// (≥1), and require the final message to equal the header's merkle
/// root (stored little-endian in the header → compared reversed).
pub fn verify_ots_proof(proof: &[u8], block_header: &[u8; 80]) -> Result<OtsVerified, AnchorError> {
    let (file_digest, ops) = parse_ots_file(proof)?;
    let (msg, attests) = apply_ots_ops(&file_digest, ops)?;
    let mut height = None;
    for (tag, payload) in &attests {
        if tag.as_slice() == OTS_ATTEST_BITCOIN {
            let (h, end) = varuint(payload, 0)?;
            if end != payload.len() {
                return Err(AnchorError::Malformed);
            }
            height = Some(h);
        }
    }
    let bitcoin_height = height.ok_or(AnchorError::Missing("bitcoin attestation"))?;
    let mut expected = block_header[36..68].to_vec();
    expected.reverse(); // header stores the root little-endian
    let mut merkle_root = [0u8; 32];
    if msg.len() != 32 {
        return Err(AnchorError::Malformed);
    }
    merkle_root.copy_from_slice(&msg);
    if msg != expected {
        return Err(AnchorError::Malformed); // proof binds a different root
    }
    Ok(OtsVerified { file_digest, bitcoin_height, merkle_root })
}
