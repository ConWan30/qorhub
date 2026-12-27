//! Minimal offline FIPS 204 ML-DSA-65 signing & checking CLI for QorHub.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha2::{Digest, Sha256};
use std::env;
use std::io::{self, Read};
use std::process;
use zeroize::Zeroize;

const CTX: &[u8] = b"qor-receipt/v0";
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn read_stdin_all() -> Vec<u8> {
    let mut buf = Vec::new();
    if let Err(e) = io::stdin().read_to_end(&mut buf) {
        eprintln!("stdin read error: {e}");
        process::exit(2);
    }
    buf
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn key_thumbprint(pk_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(pk_bytes);
    format!("qorkey:sha256:{}", hex_lower(&hasher.finalize()))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage: qorhub [--version | keygen | sign --sk-b64 <b64> | check --pk-b64 <b64> --sig-b64 <b64>]"
        );
        process::exit(2);
    }

    match args[1].as_str() {
        "--version" | "-V" => {
            println!("qorhub {VERSION} (FIPS 204 ML-DSA-65)");
        }
        "--help" | "-h" => {
            println!("qorhub — FIPS 204 ML-DSA-65 receipt signing and checking CLI");
            println!(
                "Subcommands: keygen | sign --sk-b64 <b64> | check --pk-b64 <b64> --sig-b64 <b64>"
            );
        }
        "keygen" => {
            let (pk, sk) = ml_dsa_65::KG::try_keygen().unwrap_or_else(|e| {
                eprintln!("keygen failed: {e}");
                process::exit(1);
            });
            let pk_bytes = pk.into_bytes();
            let mut sk_bytes = sk.into_bytes();
            let thumb = key_thumbprint(&pk_bytes);
            let sk_b64 = B64.encode(sk_bytes);
            sk_bytes.zeroize();
            println!(
                r#"{{"algorithm":"ml-dsa-65","public_key_b64":"{}","private_key_b64":"{}","key_thumbprint":"{}","public_key_bytes":{}}}"#,
                B64.encode(pk_bytes),
                sk_b64,
                thumb,
                pk_bytes.len()
            );
        }
        "sign" => {
            let mut sk_b64 = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--sk-b64" && i + 1 < args.len() {
                    sk_b64 = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let mut sk_raw = B64
                .decode(sk_b64.unwrap_or_else(|| {
                    eprintln!("missing --sk-b64");
                    process::exit(2);
                }))
                .unwrap_or_else(|e| {
                    eprintln!("invalid sk base64: {e}");
                    process::exit(2);
                });
            let mut sk_arr: [u8; ml_dsa_65::SK_LEN] = match sk_raw.as_slice().try_into() {
                Ok(arr) => arr,
                Err(_) => {
                    sk_raw.zeroize();
                    eprintln!("invalid ML-DSA-65 secret key length");
                    process::exit(2);
                }
            };
            sk_raw.zeroize();
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap_or_else(|e| {
                sk_arr.zeroize();
                eprintln!("invalid ML-DSA-65 secret key: {e}");
                process::exit(2);
            });
            sk_arr.zeroize();
            let msg = read_stdin_all();
            let sig = sk.try_sign(&msg, CTX).unwrap_or_else(|e| {
                eprintln!("ML-DSA-65 sign failed: {e}");
                process::exit(1);
            });
            println!(
                r#"{{"algorithm":"ml-dsa-65","signature_b64":"{}","signature_bytes":{}}}"#,
                B64.encode(sig),
                sig.len()
            );
        }
        "check" => {
            let mut pk_b64 = None;
            let mut sig_b64 = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--pk-b64" && i + 1 < args.len() {
                    pk_b64 = Some(args[i + 1].clone());
                    i += 2;
                } else if args[i] == "--sig-b64" && i + 1 < args.len() {
                    sig_b64 = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let pk_raw = B64
                .decode(pk_b64.unwrap_or_else(|| {
                    eprintln!("missing --pk-b64");
                    process::exit(2);
                }))
                .unwrap_or_else(|_| process::exit(1));
            let sig_raw = B64
                .decode(sig_b64.unwrap_or_else(|| {
                    eprintln!("missing --sig-b64");
                    process::exit(2);
                }))
                .unwrap_or_else(|_| process::exit(1));
            let pk_arr: [u8; ml_dsa_65::PK_LEN] =
                pk_raw.try_into().unwrap_or_else(|_| process::exit(1));
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] =
                sig_raw.try_into().unwrap_or_else(|_| process::exit(1));
            let pk =
                ml_dsa_65::PublicKey::try_from_bytes(pk_arr).unwrap_or_else(|_| process::exit(1));
            let msg = read_stdin_all();
            if pk.verify(&msg, &sig_arr, CTX) {
                println!(r#"{{"valid":true,"algorithm":"ml-dsa-65"}}"#);
                process::exit(0);
            } else {
                println!(r#"{{"valid":false,"algorithm":"ml-dsa-65"}}"#);
                process::exit(1);
            }
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            process::exit(2);
        }
    }
}
