//! `qor-inspector-mcp` — Strictly read-only QorHub Inspector MCP stdio server.
//!
//! Runs 100% offline by default (`DisabledByokProvider`, `telemetry_opt_in = false`).
//! Zero filesystem writes, zero git/PR mutations, zero unrequested network egress.

use qor_mcp_proxy::inspector::InspectorMcpServer;
use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut telemetry_opt_in = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--telemetry-opt-in" => telemetry_opt_in = true,
            "--version" | "-V" => {
                println!("qor-inspector-mcp {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                println!("qor-inspector-mcp — strictly read-only QorHub Inspector MCP stdio server");
                println!("Usage: qor-inspector-mcp [--telemetry-opt-in] [--version] [--help]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("qor-inspector-mcp: unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let mut server = InspectorMcpServer::new_offline_with_telemetry(telemetry_opt_in);
    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = server.run_stdio(stdin.lock(), stdout.lock()) {
        eprintln!("qor-inspector-mcp: stdio error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
