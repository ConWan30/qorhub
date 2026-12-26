//! Native offline CLI for `qor.bundle.v2`. Prints the same canonical JSON
//! the Wasm `/check/` export returns so both surfaces share one VerdictCode.

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::process::ExitCode {
    native_main()
}

#[cfg(not(target_arch = "wasm32"))]
fn usage() -> ! {
    eprintln!(
        "usage: qor_verify_bundle --bundle <path> --policy <path> --head-sha <40 hex> \
         --tree-sha256 <64 hex> [--key-pin <qorkey:sha256:...>]"
    );
    std::process::exit(2);
}

#[cfg(not(target_arch = "wasm32"))]
fn native_main() -> std::process::ExitCode {
    let mut bundle = String::new();
    let mut policy = String::new();
    let mut head = String::new();
    let mut tree = String::new();
    let mut pin = String::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bundle" => bundle = args.next().unwrap_or_else(|| usage()),
            "--policy" => policy = args.next().unwrap_or_else(|| usage()),
            "--head-sha" => head = args.next().unwrap_or_else(|| usage()),
            "--tree-sha256" => tree = args.next().unwrap_or_else(|| usage()),
            "--key-pin" => pin = args.next().unwrap_or_else(|| usage()),
            _ => usage(),
        }
    }
    if bundle.is_empty() || policy.is_empty() || head.is_empty() || tree.is_empty() {
        usage();
    }
    let text = match std::fs::read_to_string(&bundle) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("qor_verify_bundle: cannot read {bundle}: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let policy_text = match std::fs::read_to_string(&policy) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("qor_verify_bundle: cannot read {policy}: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let out = qor_verify_wasm::verify_bundle_v2_impl(&text, &head, &tree, &pin, &policy_text);
    println!("{out}");
    if summary_passes(&out) {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

/// Structural check of the kernel summary. Passing requires `ok == true`
/// and a passing VerdictCode.
#[cfg(not(target_arch = "wasm32"))]
fn summary_passes(out: &str) -> bool {
    let Ok(value) = qor_verify_core::parse_strict(out.as_bytes()) else {
        return false;
    };
    let ok = matches!(value.get("ok"), Some(qor_verify_core::Value::Bool(true)));
    let verdict = value.get("verdict").and_then(qor_verify_core::Value::as_str);
    ok && matches!(
        verdict,
        Some(
            "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"
                | "VERIFIED_LOCAL_HARDWARE_ONLY"
                | "VERIFIED_ANCHORED_PQ"
        )
    )
}
