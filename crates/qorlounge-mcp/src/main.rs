#![forbid(unsafe_code)]

use qorlounge_d::{
    card::{self, Room, MAX_JSON_BYTES},
    read_regular_file, Error, Result,
};
use qorlounge_mcp::{LocalIpcClient, McpServer};
use std::{env, io, path::PathBuf};

fn keys_dir() -> Result<PathBuf> {
    let home = env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .ok_or(Error::Secret)?;
    Ok(PathBuf::from(home).join(".qorhub-keys"))
}

fn run() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 2 {
        return Err(Error::Usage);
    }
    let room_dir = PathBuf::from(&args[0]);
    let seat = args[1].clone();
    let roster_bytes = read_regular_file(
        &room_dir.join("room.json"),
        MAX_JSON_BYTES,
        Error::Identity,
    )?;
    let room: Room = card::decode(&roster_bytes)?;
    let signer = card::local_signer(&keys_dir()?, &seat)?;
    let client = LocalIpcClient::new(room_dir, room)?;
    let mut server = McpServer::new(seat, signer, client);
    server.serve_stdio(io::stdin().lock(), io::stdout().lock())
}

fn main() {
    if let Err(err) = run() {
        if err == Error::Usage {
            eprintln!("usage: qorlounge-mcp <ROOM_DIR> <SEAT>");
        }
        eprintln!("error={err:?}");
        std::process::exit(1);
    }
}
