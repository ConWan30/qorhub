mod common;
use common::*;
use qorlounge_d::{
    bridge::{backoff, poll, Post, Response, Token, Transport},
    card::*,
    store::{BadRow, Lounge},
    Error::{Card as BadCard, Response as BadResponse, Signature, Role, Identity, Transition, Head, Fence, StaleFence, Range, Sequence, Http, Redirect}, Result,
};
use serde_json::{json, Value};
use std::{collections::HashSet, time::Duration};

fn commit(summary: &str) -> Action {
    Action::Commit {
        branch: "feat/work".into(),
        pr_url: "https://github.com/example/test/pull/1".into(),
        head_sha: "abcdef0".into(),
        result_summary: summary.into(),
        envelope_sha256: None,
    }
}

fn challenge() -> Action {
    Action::Challenge { head_sha: "abcdef0".into(), notes: "\tfix\r\nit\0".into() }
}

fn endorse(head: &str) -> Action {
    Action::Endorse { head_sha: head.into(), notes: " \tok\n\tthis\u{1f} ".into() }
}

fn human() -> Action {
    Action::Escalate { reason: Reason::Human }
}

fn assign(target: &str) -> Action {
    Action::Claim { reassign_to: Some(target.into()) }
}

fn reject(db: &mut Lounge, signed: Signed, code: qorlounge_d::Error) {
    let before = db.state("T-1").unwrap();
    let pending = db.pending().unwrap();
    let rows = db.replay_check().unwrap();
    assert_eq!(db.apply(&signed).err(), Some(code));
    assert!(db.state("T-1").unwrap() == before);
    assert_eq!(db.pending().unwrap(), pending);
    assert_eq!(db.replay_check(), Ok(rows));
}

fn deny(db: &mut Lounge, actor: &str, fence: u64, action: Action, code: qorlounge_d::Error) {
    let signed = event(db, actor, fence, action).sign(&key(actor)).unwrap();
    reject(db, signed, code);
}

#[test]
fn roles() {
    for pair in [("A","R"), ("A","O"), ("O","R"), ("A","B")] {
        let mut r = room();
        let target = match pair.1 {
            "R" => &mut r.reviewer,
            "O" => &mut r.owner,
            _ => &mut r.builders[1],
        };
        target.public_key = seat(pair.0).public_key;
        assert_eq!(r.validate(), Err(Identity));
    }
    let mut r = room();
    r.owner.name = "a".into();
    assert_eq!(r.validate(), Err(Identity));
    r = room();
    r.reviewer.public_key = [0; 32];
    assert_eq!(r.validate(), Err(Identity));
    r = room();
    r.builders.clear();
    assert_eq!(r.validate(), Err(Identity));
    let mut db = fresh();
    deny(&mut db, "X", 1, claim(), Identity);
    deny(&mut db, "B", 1, claim(), Role);
    deny(&mut db, "O", 0, human(), Role);
    apply(&mut db, "A", 1, claim());
    deny(&mut db, "B", 1, commit("x"), Role);
    deny(&mut db, "A", 2, assign("B"), Role);
    deny(&mut db, "O", 2, assign("R"), Role);
    deny(&mut db, "O", 2, assign("A"), Role);
    apply(&mut db, "A", 1, commit("ok"));
    for actor in ["A", "B", "O"] {
        deny(&mut db, actor, 1, challenge(), Role);
        deny(&mut db, actor, 1, endorse("abcdef0"), Role);
    }
    let forged = event(&db, "R", 1, challenge()).sign(&key("A")).unwrap();
    reject(&mut db, forged, Signature);
    deny(&mut db, "R", 1, endorse("abcdef1"), Head);
    assert_eq!(apply(&mut db, "R", 1, endorse("abcdef0")).status, Status::ReadyForOwner);
}

#[test]
fn transitions() {
    let mut db = fresh();
    deny(&mut db, "A", 0, commit("ok"), Transition);
    deny(&mut db, "O", 1, assign("B"), Transition);
    deny(&mut db, "R", 0, challenge(), Transition);
    apply(&mut db, "A", 1, claim());
    deny(&mut db, "A", 2, claim(), Transition);
    deny(&mut db, "R", 1, endorse("abcdef0"), Transition);
    apply(&mut db, "A", 1, commit("ok"));
    deny(&mut db, "A", 1, commit("ok"), Transition);
    assert_eq!(apply(&mut db, "R", 1, challenge()).status, Status::ChangesRequested);
    deny(&mut db, "A", 1, commit("ok"), Transition);
    let again = apply(&mut db, "A", 2, claim());
    assert_eq!(again.fence_token, 2);
    assert_eq!(again.head_sha, None);
    apply(&mut db, "A", 2, commit("ok"));
    apply(&mut db, "R", 2, endorse("abcdef0"));
    deny(&mut db, "R", 2, human(), Transition);
    deny(&mut db, "O", 3, assign("B"), Transition);
    for stage in 0..4 {
        let mut d = fresh();
        if stage > 0 { apply(&mut d, "A", 1, claim()); }
        if stage > 1 { apply(&mut d, "A", 1, commit("ok")); }
        if stage > 2 { apply(&mut d, "R", 1, challenge()); }
        let fence = u64::from(stage > 0);
        assert_eq!(apply(&mut d, "R", fence, human()).status, Status::Escalated);
        deny(&mut d, "A", fence, human(), Transition);
        deny(&mut d, "A", fence + 1, claim(), Transition);
    }
}

#[test]
fn fences() {
    let mut db = fresh();
    deny(&mut db, "A", 0, claim(), Fence);
    deny(&mut db, "A", 2, claim(), Fence);
    apply(&mut db, "A", 1, claim());
    let delayed = event(&db, "A", 1, commit("later")).sign(&key("A")).unwrap();
    deny(&mut db, "O", 1, assign("B"), Fence);
    let new = apply(&mut db, "O", 2, assign("B"));
    assert_eq!(new.builder, "B");
    assert_eq!(new.fence_token, 2);
    reject(&mut db, delayed, StaleFence);
    deny(&mut db, "B", 1, commit("later"), StaleFence);
    deny(&mut db, "A", 2, commit("later"), Role);
    deny(&mut db, "B", 3, commit("later"), Fence);
    deny(&mut db, "R", 3, human(), Fence);
    apply(&mut db, "B", 2, commit("ok"));
    deny(&mut db, "R", 3, challenge(), Fence);
    for (seq, previous) in [(3, db.state("T-1").unwrap().previous), (4, "different".into())] {
        let c = Card { seq, previous, ..event(&db, "R", 2, challenge()) };
        reject(&mut db, c.sign(&key("R")).unwrap(), Sequence);
    }
}

#[test]
fn strict_wire() {
    for raw in [
        r#"{"kind":"CLAIM","kind":"CLAIM"}"#, r#"{"kind":"CLAIM","extra":true}"#,
        r#"{"kind":"OWNER_APPROVAL"}"#, r#"{"kind":"CLAIM","reassign_to":null}"#,
        r#"{"kind":"CLAIM","reassign_to":1.0}"#, "\u{feff}{\"kind\":\"CLAIM\"}",
    ] {
        assert_eq!(decode::<Action>(raw.as_bytes()).err(), Some(BadCard));
    }
    let mut large = canonical(&claim()).unwrap();
    large.resize(65537, b' ');
    assert_eq!(decode::<Action>(&large).err(), Some(BadCard));
    let mut d = fresh();
    for (seq, fence_token) in [(MAX+1, 1), (1, MAX+1)] {
        let c = Card { seq, fence_token, ..event(&d,"A",1,claim()) };
        assert_eq!(c.sign(&key("A")).err(), Some(Range));
    }
    let a = event(&d, "A", 1, claim()).sign(&key("A")).unwrap();
    let b = event(&d, "A", 0, human()).sign(&key("A")).unwrap();
    reject(&mut d, Signed { card: a.card.clone(), signature: b.signature }, Signature);
    reject(&mut d, Signed { card: b.card, signature: a.signature.clone() }, Signature);
    let bad = Card { task: "../x".into(), ..a.card.clone() };
    let malformed = bad.sign(&key("A")).unwrap();
    assert_eq!(advance(&room(), &d.state("T-1").unwrap(), &malformed).err(), Some(BadCard));
    reject(&mut d, malformed, BadCard);
    let roundtrip: Signed = decode(&canonical(&a).unwrap()).unwrap();
    d.apply(&roundtrip).unwrap();
    for text in ["\0\r", "Bearer\nx", "QORHUB_TOKEN", "private key", "qht_", &"a".repeat(64), &"x".repeat(2049)] {
        deny(&mut d, "A", 1, commit(text), BadCard);
    }
    for (branch, url, head, code) in [
        ("../x","https://github.com/example/test/pull/1","abcdef0",BadCard),
        ("ok","http://example.org","abcdef0",BadCard),
        ("ok","https://github.com/example/test/pull/1","abc",Head),
        ("ok","https://github.com/example/test/pull/1","abcdefg",Head),
    ] {
        deny(&mut d,"A",1,Action::Commit {
            branch: branch.into(), pr_url: url.into(), head_sha: head.into(), result_summary: "ok".into(),
            envelope_sha256: None,
        }, code);
    }
}

#[test]
fn first_bad_row() {
    let file = scratch().join("db");
    let mut db = Lounge::open(&file, room()).unwrap();
    apply(&mut db, "A", 1, claim());
    apply(&mut db, "A", 1, commit("ok"));
    apply(&mut db, "R", 1, challenge());
    apply(&mut db, "A", 2, claim());
    assert_eq!(db.replay_check(), Ok(4));
    let mut other = room();
    other.reviewer.public_key = seat("other").public_key;
    let mut reopened = Lounge::open(&file, other).unwrap();
    assert_eq!(reopened.replay_check(), Err(BadRow { row: 3, error: Signature }));
    let signed = event(&db, "A", 2, commit("ok")).sign(&key("A")).unwrap();
    assert_eq!(reopened.apply(&signed).err(), Some(Signature));
    assert_eq!(db.replay_check(), Ok(4));
}

#[derive(Default)]
struct Remote {
    attempts: Vec<(String, String, Value)>,
    accepted: HashSet<String>,
    response: u16,
    data: Vec<u8>,
}

impl Transport for Remote {
    fn send(&mut self, _: &Token, request: Option<&Post>) -> Result<Response> {
        if let Some(post) = request {
            self.attempts.push((post.id.clone(), post.path.clone(), post.body.clone()));
            self.accepted.insert(post.id.clone());
        }
        Ok(Response { status: self.response, body: self.data.clone() })
    }
}

#[test]
fn outbox() {
    let path = scratch();
    let file = path.join("db");
    let mut db = Lounge::open(&file, room()).unwrap();
    let token = Token::lookup(&path, "A", |_| Some("fixture".into())).unwrap();
    for f in 1..=2 {
        apply(&mut db, "A", f, claim());
        apply(&mut db, "A", f, commit("a\t\n\r\0b  "));
        apply(&mut db, "R", f, if f == 1 { challenge() } else { endorse("abcdef0") });
    }
    let mut remote = Remote { response: 503, ..Remote::default() };
    assert_eq!(db.flush_one("R", &token, &mut remote), Ok(false));
    assert_eq!(db.flush_one("A", &token, &mut remote), Err(Http(503)));
    assert_eq!(db.pending(), Ok(6));
    drop(db);
    let mut db = Lounge::open(&file, room()).unwrap();
    remote.response = 200;
    for actor in ["A","A","R","A","A","R"] {
        assert_eq!(db.flush_one(actor, &token, &mut remote), Ok(true));
    }
    assert_eq!(db.pending(), Ok(0));
    assert_eq!(db.flush_one("R", &token, &mut remote), Ok(false));
    assert_eq!(remote.accepted.len(), 6);
    let p = remote.attempts;
    assert_eq!(p.len(), 7);
    assert_eq!(p[0], p[1]);
    assert_eq!(p[1].1, "/T-1/claim");
    assert_eq!(p[1].2, json!({}));
    assert_eq!(p[2].1, "/T-1/result");
    assert_eq!(p[2].2, json!({"branch":"feat/work","head_sha":"abcdef0",
        "pr_url":"https://github.com/example/test/pull/1","result_summary":"a b"}));
    assert_eq!(p[3].1, "/T-1/review");
    assert_eq!(p[3].2, json!({"head_sha":"abcdef0","verdict":"CHANGES_REQUESTED","notes":"fix it"}));
    assert_eq!(p[6].2, json!({"head_sha":"abcdef0","verdict":"APPROVE","notes":"ok this"}));
}

#[test]
fn polling() {
    let dir = scratch();
    let token = Token::lookup(&dir, "A", |_| Some("fixture".into())).unwrap();
    let mut r = Remote { response: 307, data: b"fixture".to_vec(), ..Remote::default() };
    assert_eq!(poll(&mut r, &token), Err(Redirect));
    r.response = 401;
    assert_eq!(poll(&mut r, &token), Err(Http(401)));
    r.response = 200;
    assert_eq!(poll(&mut r, &token), Err(BadResponse));
    r.data = br#"[{"id":"T-1","status":"fixture"}]"#.to_vec();
    assert_eq!(poll(&mut r, &token), Err(BadResponse));
    r.data = br#"{"tasks":[{"id":"T-1","status":"OPEN","notes":"fixture"}]}"#.to_vec();
    assert_eq!(poll(&mut r, &token), Ok(vec![("T-1".into(), "OPEN".into())]));
    assert_eq!(backoff(0,0), Duration::from_millis(500));
    assert_ne!(backoff(1,0), backoff(1,1));
    assert_eq!(backoff(u32::MAX,30_000), Duration::from_secs(60));
}

// Use real signed histories. Change only derived fields in the test database.
#[test]
fn wrong_request_id() {
    let path = scratch();
    let file = path.join("room.db");
    let mut db = Lounge::open(&file, room()).unwrap();
    apply(&mut db, "A", 1, claim());
    let good = apply(&mut db, "A", 1, commit("one"));
    let mut other = fresh();
    apply(&mut other, "A", 1, claim());
    let different = apply(&mut other, "A", 1, commit("two"));
    assert_eq!(db.replay_check(), Ok(2));
    let projection = rusqlite::Connection::open(&file).unwrap();
    assert_eq!(projection.execute("UPDATE outbox SET request_id=?1 WHERE card_id=2",
        [&different.previous]).unwrap(), 1);
    assert_eq!(db.replay_check(), Err(BadRow { row: 2, error: qorlounge_d::Error::Store }));
    let token = Token::lookup(&path, "A", |_| Some("fixture".into())).unwrap();
    let mut remote = Remote { response: 200, ..Remote::default() };
    assert_eq!(db.flush_one("A", &token, &mut remote), Err(qorlounge_d::Error::Store));
    assert!(remote.attempts.is_empty());
    assert_eq!(db.pending(), Ok(2));
    assert!(db.state("T-1").unwrap() == good);
}

#[test]
fn stale_snapshot() {
    let file = scratch().join("room.db");
    let mut db = Lounge::open(&file, room()).unwrap();
    let prior = apply(&mut db, "A", 1, claim());
    apply(&mut db, "A", 1, commit("ready"));
    let next = event(&db, "R", 1, challenge()).sign(&key("R")).unwrap();
    assert_eq!(db.replay_check(), Ok(2));
    let projection = rusqlite::Connection::open(&file).unwrap();
    assert_eq!(projection.execute("UPDATE tasks SET snapshot=?1 WHERE id='T-1'",
        [canonical(&prior).unwrap()]).unwrap(), 1);
    assert_eq!(db.replay_check(), Err(BadRow { row: 0, error: qorlounge_d::Error::Store }));
    assert_eq!(db.apply(&next).err(), Some(qorlounge_d::Error::Store));
    assert!(db.state("T-1").unwrap() == prior);
    assert_eq!(db.pending(), Ok(2));
}
