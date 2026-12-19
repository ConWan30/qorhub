use ed25519_dalek::SigningKey;
use qorlounge_d::{card::*, store::Lounge};
use std::{fs, path::PathBuf};

pub fn scratch() -> PathBuf {
    let mut nonce = [0; 16];
    getrandom::getrandom(&mut nonce).unwrap();
    let path = std::env::temp_dir().join(format!("ql-{:x}", u128::from_le_bytes(nonce)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(&path).unwrap();
    path
}

pub fn key(name: &str) -> SigningKey {
    // Ephemeral fixtures derived from public role labels only.
    let digest = qor_verify_core::sha256_hex(name.as_bytes());
    SigningKey::from_bytes(digest.as_bytes()[..32].try_into().unwrap())
}

pub fn seat(name: &str) -> Seat {
    Seat { name: name.into(), public_key: key(name).verifying_key().to_bytes() }
}

pub fn room() -> Room {
    Room {
        builders: vec![seat("A"), seat("B")],
        reviewer: seat("R"),
        owner: seat("O"),
    }
}

pub fn fresh() -> Lounge {
    Lounge::open(&scratch().join("db"), room()).unwrap()
}

pub fn claim() -> Action {
    Action::Claim { reassign_to: None }
}

pub fn event(db: &Lounge, actor: &str, fence: u64, action: Action) -> Card {
    let state = db.state("T-1").unwrap();
    Card {
        task: "T-1".into(),
        seat: actor.into(),
        fence_token: fence,
        seq: state.seq + 1,
        previous: state.previous,
        action,
    }
}

pub fn apply(db: &mut Lounge, actor: &str, fence: u64, action: Action) -> State {
    let signed = event(db, actor, fence, action).sign(&key(actor)).unwrap();
    db.apply(&signed).unwrap()
}
