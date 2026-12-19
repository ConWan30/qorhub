use qorlounge_d::{
    adapter::{mcp_config, CliSeat},
    bridge::{self, Https, Token},
    card::{self, Action, Card, Room},
    envelope::{
        hash_worktree_file, key_id_for, run_envelope_checks, verify_envelope,
        verify_worktree_files, Envelope, EnvelopeCheckReceiptPayload, EnvelopePayload, SignerRole,
        SubprocessEnvelopeRunner, CHECK_RECEIPT_SCHEMA, ENVELOPE_SCHEMA,
    },
    ipc::{self, Local},
    read_regular_file,
    seat::{Cycle, Portable, Subprocess, Work},
    store::Lounge,
    Error, Result,
};
use std::{
    env, io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

fn keys() -> Result<PathBuf> {
    let home =
        env::var_os(if cfg!(windows) {
                        "USERPROFILE"
                    } else { "HOME" }).ok_or(Error::Secret)?;
    Ok(PathBuf::from(home).join(".qorhub-keys"))
}

fn show<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string(value).map_err(|_| Error::Card)?);
    Ok(())
}

fn read_input(source: impl Read) -> io::Result<Vec<u8>> {
    // Keep one extra byte so decode rejects oversized input, including whitespace.
    let mut bytes = Vec::new();
    source.take(card::MAX_JSON_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn parse_signer_role(s: &str) -> Result<SignerRole> {
    match s {
        "reviewer" => Ok(SignerRole::Reviewer),
        "owner" => Ok(SignerRole::Owner),
        _ => Err(Error::Role),
    }
}

fn start() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let arg =
        |index: usize|
            args.get(index).map(String::as_str).ok_or(Error::Usage);
    let cmd = arg(0)?;
    let dir = Path::new(arg(1)?);
    // Client commands never open a database, even when the endpoint is down.
    let client = ipc::Client::new(dir);
    match cmd {
        "ipc-status" if args.len() == 2 => return show(&client.status()?),
        "ipc-status" if args.len() == 3 => return show(&client.task_state(arg(2)?)?),
        "send-card" if args.len() == 2 => {
            let signed = ipc::read_card(io::stdin().lock())?;
            return show(&client.submit_card(&signed)?);
        }
        "ping" if args.len() == 2 => {
            client.status()?;
            println!("ok");
            return Ok(());
        }
        "ipc-status" | "send-card" | "ping" => return Err(Error::Usage),
        _ => {}
    }
    let roster = read_regular_file(&dir.join("room.json"), card::MAX_JSON_BYTES, Error::Identity)?;
    let room: Room = card::decode(&roster)?;
    if cmd == "mcp-config" {
        return show(&mcp_config(&room, dir, &args[2..])?);
    }
    let db = dir.join("room.db");
    let mut lounge = if cmd == "init" {
        Lounge::open(&db, room.clone())?
    } else {
        Lounge::open_existing(&db, room.clone())?
    };
    let rows =
        lounge.replay_check().map_err(|e|
                    { eprintln!("row={} error={:?}",e.row,e.error); e.error })?;
    match cmd {
        "init" | "replay-check" =>
            println!("rows={rows} pending={}",lounge.pending()?),
        "blind-pack" if args.len() == 5 && arg(3)? == "--head-sha" => {
            let packet = qorlounge_d::blind_review::blind_pack(&lounge, arg(2)?, arg(4)?)?;
            println!("{}", String::from_utf8(card::canonical(&packet)?).map_err(|_| Error::Card)?);
        }
        "blind-score" if args.len() == 5 && arg(3)? == "--packet-sha256" => {
            let score = card::decode(&read_input(io::stdin().lock())?)?;
            let key = card::local_signer(&keys()?, &room.reviewer.name)?;
            lounge.record_blind_score(arg(2)?, arg(4)?, score, &key)?;
            println!("recorded");
        }
        "status" => show(&lounge.state(arg(2)?)?)?,
        "seal-envelope" => {
            let task_id = arg(2)?.to_owned();
            let fence_token: u64 = arg(3)?.parse().map_err(|_| Error::Fence)?;
            let signer_seat = arg(4)?.to_owned();
            let signer_role = parse_signer_role(arg(5)?)?;
            let worktree = Path::new(arg(6)?);
            let mut files = Vec::new();
            let mut commands = Vec::new();
            let mut cur_cmd: Vec<String> = Vec::new();
            let mut i = 7;
            let mut in_cmd = false;
            while i < args.len() {
                if !in_cmd && args[i] == "--file" {
                    i += 1;
                    let rel = args.get(i).ok_or(Error::Usage)?;
                    files.push(hash_worktree_file(worktree, rel)?);
                    i += 1;
                } else if args[i] == "--" {
                    if in_cmd && !cur_cmd.is_empty() {
                        commands.push(std::mem::take(&mut cur_cmd));
                    }
                    in_cmd = true;
                    i += 1;
                } else if in_cmd {
                    cur_cmd.push(args[i].clone());
                    i += 1;
                } else {
                    return Err(Error::Usage);
                }
            }
            if !cur_cmd.is_empty() {
                commands.push(cur_cmd);
            }
            let signer = card::local_signer(&keys()?, &signer_seat)?;
            let key_id = key_id_for(&signer.verifying_key());
            let env = EnvelopePayload {
                schema: ENVELOPE_SCHEMA.to_owned(),
                task_id,
                fence_token,
                signer_seat,
                signer_role,
                key_id,
                files,
                commands,
            }
            .sign(&signer)?;
            show(&env)?;
        }
        "verify-envelope" => {
            let env_bytes = read_regular_file(
                Path::new(arg(2)?),
                card::MAX_JSON_BYTES,
                Error::EnvelopeInvalid,
            )?;
            let env = Envelope::decode_strict(&env_bytes)?;
            let worktree = Path::new(arg(3)?);
            let do_run = args.get(4).map(String::as_str) == Some("--run");
            let st = lounge.state(&env.task_id)?;
            let env_sha = verify_envelope(&room, &st, &env)?;
            verify_worktree_files(worktree, &env.files)?;
            if do_run {
                let mut runner = SubprocessEnvelopeRunner;
                let report = run_envelope_checks(
                    worktree,
                    &env,
                    &mut runner,
                    Duration::from_secs(120),
                )?;
                show(&report)?;
                if !report.passed {
                    return Err(Error::EnvelopeCheckFailed);
                }
            } else {
                println!("{{\"envelope_sha256\":\"{env_sha}\",\"ok\":true}}");
            }
        }
        "store-envelope" => {
            let env_bytes = read_regular_file(
                Path::new(arg(2)?),
                card::MAX_JSON_BYTES,
                Error::EnvelopeInvalid,
            )?;
            let env = Envelope::decode_strict(&env_bytes)?;
            let worktree = Path::new(arg(3)?);
            let do_run = match args.get(4).map(String::as_str) {
                None => false,
                Some("--run") => true,
                Some(_) => return Err(Error::Usage),
            };
            if !do_run {
                let env_signer = card::local_signer(&keys()?, &env.signer_seat)?;
                let env_sha = lounge.store_envelope(&env, worktree, &env_signer)?;
                println!("{{\"envelope_sha256\":\"{env_sha}\",\"stored\":true,\"passed\":false}}");
            } else {
                let head_sha = arg(5)?.to_owned();
                if !card::valid_head_sha(&head_sha) {
                    return Err(Error::Head);
                }
                let (signer_seat, signer_role) = match (args.get(6), args.get(7), args.get(8)) {
                    (None, None, None) => (env.signer_seat.clone(), env.signer_role),
                    (Some(seat), Some(role), None) => (seat.clone(), parse_signer_role(role)?),
                    _ => return Err(Error::Usage),
                };
                let env_sha = env.sha256_hex()?;
                match lounge.envelope(&env.task_id, env.fence_token)? {
                    None => {
                        let env_signer = card::local_signer(&keys()?, &env.signer_seat)?;
                        lounge.store_envelope(&env, worktree, &env_signer)?;
                    }
                    Some((_, existing_sha, _)) => {
                        if existing_sha != env_sha {
                            return Err(Error::EnvelopeExists);
                        }
                    }
                }
                let real_wt = worktree
                    .canonicalize()
                    .map_err(|_| Error::EnvelopeHashMismatch)?;
                let wt_str = real_wt.to_str().ok_or(Error::EnvelopeInvalid)?.to_owned();
                let mut runner = SubprocessEnvelopeRunner;
                let report = run_envelope_checks(
                    worktree,
                    &env,
                    &mut runner,
                    Duration::from_secs(120),
                )?;
                let signer = card::local_signer(&keys()?, &signer_seat)?;
                let key_id = key_id_for(&signer.verifying_key());
                let receipt = EnvelopeCheckReceiptPayload {
                    schema: CHECK_RECEIPT_SCHEMA.to_owned(),
                    task_id: env.task_id.clone(),
                    fence_token: env.fence_token,
                    envelope_sha256: report.envelope_sha256.clone(),
                    head_sha,
                    worktree_path: wt_str,
                    passed: report.passed,
                    check_digest: report.check_digest.clone(),
                    signer_seat,
                    signer_role,
                    key_id,
                }
                .sign(&signer)?;
                lounge.record_envelope_check(&receipt, worktree)?;
                show(&report)?;
                if !report.passed {
                    return Err(Error::EnvelopeCheckFailed);
                }
            }
        }
        "serve" => {
            let socket = Local::bind(&dir.join("ipc"))?;
            loop {
                match ipc::serve_one(&socket, &mut lounge) {
                    Ok(()) | Err(Error::Process) => (),
                    Err(e) => return Err(e),
                }
            }
        }
        "run-once" =>
            match arg(2)? {
                "accept" =>
                    show(&lounge.apply(&ipc::read_card(io::stdin().lock())?)?)?,
                "sign" => {
                    let (task, seat) = (arg(3)?, arg(4)?);
                    let action: Action = card::decode(&read_input(io::stdin().lock())?)?;
                    let state = lounge.state(task)?;
                    // Sign only against the state the caller observed.
                    state.check_fence(arg(5)?.parse().map_err(|_| Error::Fence)?)?;
                    if state.seq !=
                            arg(6)?.parse::<u64>().map_err(|_| Error::Sequence)? {
                        return Err(Error::Sequence);
                    }
                    let claim = matches!(action,Action::Claim{..});
                    let signed =
                        Card {
                                    task: task.into(),
                                    seat: seat.into(),
                                    seq: state.seq + 1,
                                    previous: state.previous,
                                    fence_token: state.fence_token + u64::from(claim),
                                    action,
                                }.sign(&card::local_signer(&keys()?, seat)?)?;
                    show(&lounge.apply(&signed)?)?;
                }
                mode @ ("sync" | "sync-sse") => {
                    if mode == "sync-sse" && args.len() != 4 { return Err(Error::Usage); }
                    let seat = arg(3)?;
                    room.key(seat)?;
                    let token = Token::load(&keys()?, seat)?;
                    let mut client = Https::default();
                    for attempt in 0..=3 {
                        let snapshot = if mode == "sync-sse" {
                            lounge.stream_once(seat, &token, &mut client)
                        } else {
                            bridge::poll(&mut client, &token)
                        };
                        let sync = snapshot.and_then(|tasks|
                                    {
                                        let sent = lounge.flush_one(seat, &token, &mut client)?;
                                        println!("visible={} sent={sent} pending={}",tasks.len(),lounge.pending()?);
                                        Ok(())
                                    });
                        match sync {
                            Err(Error::Transport | Error::Http(429 | 500..=599)) if
                                attempt < 3 => bridge::wait(attempt)?,
                            other => return other,
                        }
                    }
                }
                action @ ("exec" | "exec-seat") => {
                    let work =
                        Work {
                            task: arg(3)?,
                            seat: arg(4)?,
                            fence: arg(5)?.parse().map_err(|_| Error::Fence)?,
                            slot: arg(6)?.parse().map_err(|_| Error::Slot)?,
                            ttl: Duration::from_secs(arg(7)?.parse().map_err(|_| Error::Lease)?),
                        };
                    let signer = card::local_signer(&keys()?, work.seat)?;
                    let outcome = if action == "exec-seat" {
                        let mut runner = CliSeat::load(
                            Path::new(arg(8)?), &dir.join("trees"), &keys()?,
                            arg(9)?.parse()?, Path::new(arg(10)?),
                        )?.context(&args[11..])?;
                        lounge.step(&work, &mut runner, &signer)?
                    } else {
                        let mut runner = Subprocess {
                            repo: PathBuf::from(arg(8)?),
                            root: dir.join("trees"),
                            program: PathBuf::from(arg(9)?),
                            args: args[10..].iter().map(Into::into).collect(),
                            tree: Portable,
                        };
                        lounge.step(&work, &mut runner, &signer)?
                    };
                    println!("{}",match outcome
                    {Cycle::Success=>"ok",Cycle::Escalated=>"escalated",_=>"failed"});
                }
                _ => return Err(Error::Usage),
            },
        _ => return Err(Error::Usage),
    }
    Ok(())
}

fn main() {
    if let Err(error) = start() {
        if error == Error::Usage {
            eprintln!("qorlounge-d init|status|blind-pack|blind-score|run-once|serve|ipc-status|send-card|ping|mcp-config|replay-check|seal-envelope|verify-envelope|store-envelope ROOM [arguments]");
        }
        eprintln!("error={error:?}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn limited_read() {
        let mut input = std::io::Cursor::new(vec![b' '; 80_000]);
        let bytes = super::read_input(&mut input).unwrap();
        assert_eq!(bytes.len(), 65_537);
        assert_eq!(input.position(), 65_537);
    }
}
