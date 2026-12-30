//! Offline Memory Ledger CLI.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use qor_memory_ledger::hexutil::hex_encode;
use qor_memory_ledger::ledger::verify_export_bytes;
use qor_memory_ledger::sign::{pin_from_pk, SignerKey, DEFAULT_ALG};
use qor_memory_ledger::{
    parse_alg, ExportOptions, Ledger, LedgerError, RecallQuery,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        process::exit(2);
    }
    let result = match args[1].as_str() {
        "--version" | "-V" => {
            println!("qor-memory-ledger {VERSION}");
            Ok(())
        }
        "--help" | "-h" | "help" => {
            usage();
            Ok(())
        }
        "keygen" => cmd_keygen(&args[2..]),
        "init" => cmd_init(&args[2..]),
        "append" | "add" | "update" | "revoke" | "quarantine" => cmd_append(&args[1], &args[2..]),
        "verify" => cmd_verify(&args[2..]),
        "recall" => cmd_recall(&args[2..]),
        "rollback" => cmd_rollback(&args[2..]),
        "export" => cmd_export(&args[2..]),
        "verify-export" => cmd_verify_export(&args[2..]),
        other => {
            eprintln!("Unknown subcommand: {other}");
            usage();
            process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("{e}");
        process::exit(1);
    }
}

fn usage() {
    println!(
        "qor-memory-ledger — offline Memory Ledger v0
Subcommands:
  keygen [--alg ml-dsa-65|mldsa65-ed25519-sha512] [--out-seed PATH]
  init --dir DIR [--alg ALG] [--ledger-id ID] [--seed HEX]
  append --dir DIR --op add|update|revoke|quarantine --entry-id ID [--source SRC] [--content-file PATH] [--privacy private|exportable] [--reason TEXT]
  add|update|revoke|quarantine  (aliases for append --op ...)
  verify --dir DIR [--pk-hex HEX] [--check-payloads] [--head HEX]
  recall --dir DIR [--entry-id ID]... [--query TEXT] [--include-content]
  rollback --dir DIR (--entry-id ID | --timestamp TS) [--reason TEXT]
  export --dir DIR --out PATH [--include-private] [--include-payloads]
  verify-export --bundle PATH [--pk-hex HEX] [--head HEX]"
    );
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}

fn flag_all<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name && i + 1 < args.len() {
            out.push(args[i + 1].as_str());
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn required<'a>(args: &'a [String], name: &str) -> Result<&'a str, LedgerError> {
    flag(args, name).ok_or_else(|| LedgerError::new("USAGE", format!("missing {name}")))
}

fn cmd_keygen(args: &[String]) -> Result<(), LedgerError> {
    let alg = match flag(args, "--alg") {
        Some(name) => parse_alg(name)?,
        None => DEFAULT_ALG,
    };
    let key = SignerKey::generate(alg)?;
    if let Some(path) = flag(args, "--out-seed") {
        qor_memory_ledger::store::write_secret(std::path::Path::new(path), key.seed_hex().as_bytes())?;
    }
    println!(
        "{{\"alg\":\"{}\",\"keyid\":\"{}\",\"pk\":\"{}\",\"seed\":\"{}\"}}",
        alg.name(),
        key.keyid(),
        hex_encode(key.pk()),
        key.seed_hex()
    );
    Ok(())
}

fn load_or_create_signer(dir: &str, args: &[String]) -> Result<SignerKey, LedgerError> {
    let alg = match flag(args, "--alg") {
        Some(name) => parse_alg(name)?,
        None => DEFAULT_ALG,
    };
    if let Some(seed) = flag(args, "--seed") {
        return SignerKey::from_seed_hex(alg, seed);
    }
    let seed_path = PathBuf::from(dir).join("signer.seed");
    if seed_path.exists() {
        let seed = fs::read_to_string(&seed_path).map_err(|e| LedgerError::new("IO_ERROR", e.to_string()))?;
        return SignerKey::from_seed_hex(alg, seed.trim());
    }
    SignerKey::generate(alg)
}

fn cmd_init(args: &[String]) -> Result<(), LedgerError> {
    let dir = required(args, "--dir")?;
    let signer = load_or_create_signer(dir, args)?;
    let ledger = Ledger::init(dir, &signer, flag(args, "--ledger-id"))?;
    let verified = ledger.verify_default(false)?;
    println!(
        "{{\"ledger_id\":\"{}\",\"memory_ledger_head\":\"{}\",\"keyid\":\"{}\",\"alg\":\"{}\"}}",
        verified.ledger_id,
        verified.memory_ledger_head,
        signer.keyid(),
        signer.alg().name()
    );
    Ok(())
}

fn cmd_append(cmd: &str, args: &[String]) -> Result<(), LedgerError> {
    let dir = required(args, "--dir")?;
    let ledger = Ledger::open(dir)?;
    let signer = ledger.load_signer()?;
    let op = if cmd == "append" {
        required(args, "--op")?
    } else {
        cmd
    };
    let entry_id = flag(args, "--entry-id");
    let source = flag(args, "--source");
    let privacy = flag(args, "--privacy");
    let reason = flag(args, "--reason");
    let payload = if let Some(path) = flag(args, "--content-file") {
        Some(fs::read(path).map_err(|e| LedgerError::new("IO_ERROR", e.to_string()))?)
    } else {
        flag(args, "--content").map(|text| text.as_bytes().to_vec())
    };
    let verified = match op {
        "add" => ledger.add(
            &signer,
            entry_id.ok_or_else(|| LedgerError::new("USAGE", "missing --entry-id"))?,
            payload.as_deref().ok_or_else(|| LedgerError::new("USAGE", "missing --content or --content-file"))?,
            source.unwrap_or("human-owner"),
            privacy,
            None,
        )?,
        "update" => ledger.update(
            &signer,
            entry_id.ok_or_else(|| LedgerError::new("USAGE", "missing --entry-id"))?,
            payload.as_deref().ok_or_else(|| LedgerError::new("USAGE", "missing --content or --content-file"))?,
            source.unwrap_or("human-owner"),
            privacy,
            None,
        )?,
        "revoke" => ledger.revoke(
            &signer,
            entry_id.ok_or_else(|| LedgerError::new("USAGE", "missing --entry-id"))?,
            reason,
        )?,
        "quarantine" => ledger.quarantine(
            &signer,
            entry_id,
            flag(args, "--seq").and_then(|s| s.parse().ok()),
            reason,
        )?,
        other => {
            return Err(LedgerError::new("USAGE", format!("unknown op {other}")));
        }
    };
    println!(
        "{{\"memory_ledger_head\":\"{}\",\"seq\":{}}}",
        verified.memory_ledger_head,
        verified.entries.last().map(|e| e.seq).unwrap_or(0)
    );
    Ok(())
}

fn pins_from_args(args: &[String], ledger: Option<&Ledger>) -> Result<Vec<qor_memory_ledger::PublicKeyPin>, LedgerError> {
    if let Some(pk_hex) = flag(args, "--pk-hex") {
        let alg = match flag(args, "--alg") {
            Some(name) => parse_alg(name)?,
            None => DEFAULT_ALG,
        };
        let pk = qor_memory_ledger::hexutil::hex_decode(pk_hex)
            .ok_or_else(|| LedgerError::new("BAD_KEY", "pk-hex"))?;
        return Ok(vec![pin_from_pk(alg, &pk)?]);
    }
    if let Some(ledger) = ledger {
        return Ok(vec![ledger.pin_from_meta()?]);
    }
    Err(LedgerError::new("USAGE", "missing --pk-hex"))
}

fn cmd_verify(args: &[String]) -> Result<(), LedgerError> {
    let dir = required(args, "--dir")?;
    let ledger = Ledger::open(dir)?;
    let pins = pins_from_args(args, Some(&ledger))?;
    let verified = ledger.verify(&pins, has(args, "--check-payloads"))?;
    if let Some(head) = flag(args, "--head") {
        if head != verified.memory_ledger_head {
            return Err(LedgerError::new("HEAD_MISMATCH", "memory_ledger_head"));
        }
    }
    println!(
        "{{\"valid\":true,\"ledger_id\":\"{}\",\"memory_ledger_head\":\"{}\",\"entries\":{}}}",
        verified.ledger_id,
        verified.memory_ledger_head,
        verified.entries.len()
    );
    Ok(())
}

fn cmd_recall(args: &[String]) -> Result<(), LedgerError> {
    let dir = required(args, "--dir")?;
    let ledger = Ledger::open(dir)?;
    let result = ledger.recall(&RecallQuery {
        entry_ids: flag_all(args, "--entry-id").into_iter().map(str::to_string).collect(),
        query: flag(args, "--query").map(str::to_string),
        include_content: has(args, "--include-content"),
    })?;
    let ids: Vec<String> = result
        .entries
        .iter()
        .map(|e| format!("\"{}\"", e.record.entry_id))
        .collect();
    let digests: Vec<String> = result
        .taint_source_digests
        .iter()
        .map(|d| format!("\"{d}\""))
        .collect();
    println!(
        "{{\"memory_ledger_head\":\"{}\",\"tainted\":{},\"taint_source_digests\":[{}],\"entry_ids\":[{}]}}",
        result.memory_ledger_head,
        result.tainted,
        digests.join(","),
        ids.join(",")
    );
    Ok(())
}

fn cmd_rollback(args: &[String]) -> Result<(), LedgerError> {
    let dir = required(args, "--dir")?;
    let ledger = Ledger::open(dir)?;
    let signer = ledger.load_signer()?;
    let result = ledger.rollback(
        &signer,
        flag(args, "--entry-id"),
        flag(args, "--timestamp"),
        flag(args, "--reason"),
    )?;
    println!(
        "{{\"poison_seq\":{},\"rollback_seq\":{},\"rollback_head\":\"{}\",\"memory_ledger_head\":\"{}\"}}",
        result.poison_seq, result.rollback_seq, result.rollback_head, result.memory_ledger_head
    );
    Ok(())
}

fn cmd_export(args: &[String]) -> Result<(), LedgerError> {
    let dir = required(args, "--dir")?;
    let out = required(args, "--out")?;
    let ledger = Ledger::open(dir)?;
    let bundle = ledger.export_bundle(&ExportOptions {
        include_private: has(args, "--include-private"),
        include_payloads: has(args, "--include-payloads"),
        ..ExportOptions::default()
    })?;
    fs::write(out, bundle).map_err(|e| LedgerError::new("IO_ERROR", e.to_string()))?;
    println!("{{\"exported\":true,\"path\":\"{out}\"}}");
    Ok(())
}

fn cmd_verify_export(args: &[String]) -> Result<(), LedgerError> {
    let bundle_path = required(args, "--bundle")?;
    let bundle = fs::read(bundle_path).map_err(|e| LedgerError::new("IO_ERROR", e.to_string()))?;
    let pins = pins_from_args(args, None)?;
    let verified = verify_export_bytes(&bundle, &pins, flag(args, "--head"))?;
    println!(
        "{{\"valid\":true,\"memory_ledger_head\":\"{}\",\"entries\":{}}}",
        verified.memory_ledger_head,
        verified.entries.len()
    );
    Ok(())
}
