mod common;
use common::*;
use qorlounge_d::{
    blind_review::{blind_pack, Score},
    bridge::*,
    card::{self, Action},
    store::Lounge,
    Error, Result,
};
use serde_json::json;
use std::io::Cursor;

#[test]
fn blind_and_score() {
    let dir = scratch();
    let path = dir.join("db");
    let mut roster = room();
    roster.builders = vec![seat("LocalAlpha"), seat("RemoteBeta")];
    roster.reviewer = seat("ReviewerSeat");
    roster.owner = seat("OwnerSeat");
    let mut db = Lounge::open(&path, roster.clone()).unwrap();
    let head = "abcdef1";
    let builder = "LocalAlpha";
    apply(&mut db, builder, 1, claim());
    assert_eq!(blind_pack(&db, "T-1", head), Err(Error::Transition));
    apply(
        &mut db,
        builder,
        1,
        Action::Commit {
            branch: "feat/LocalAlpha".into(),
            head_sha: head.into(),
            pr_url: "https://github.com/demo/repo/pull/1".into(),
            result_summary: "ReviewerSeat /path LocalAlpha".into(),
            envelope_sha256: None,
        },
    );
    assert_eq!(blind_pack(&db, "T-1", "abcdef2"), Err(Error::Head));
    let packet = blind_pack(&db, "T-1", head).unwrap();
    drop(db);
    let mut db = Lounge::open_existing(&path, roster.clone()).unwrap();
    assert_eq!(blind_pack(&db, "T-1", head).unwrap(), packet);
    let text = packet.to_string().to_lowercase();
    for seat in roster
        .builders
        .iter()
        .chain([&roster.reviewer, &roster.owner])
    {
        assert!(!text.contains(&seat.name.to_lowercase()));
        assert!(!text.contains(&json!(seat.public_key).to_string()));
    }
    assert!(!text.contains("/path"));
    let digest = packet["packet_sha256"].as_str().unwrap();
    let disk = rusqlite::Connection::open(&path).unwrap();
    let salt: Vec<u8> = disk
        .query_row("SELECT salt FROM blind_salt", [], |r| r.get(0))
        .unwrap();
    assert_eq!(salt.len(), 32);
    assert!(!text.contains(&json!(salt).to_string()));
    for actor in &roster.builders {
        assert!(!text.contains(&qorlounge_d::envelope::key_id_for(
            &key(&actor.name).verifying_key()
        )));
    }
    let mut second = roster.clone();
    second.builders.swap(0, 1);
    let mut other = Lounge::open(&dir.join("other"), second).unwrap();
    apply(&mut other, "RemoteBeta", 1, claim());
    apply(
        &mut other,
        "RemoteBeta",
        1,
        Action::Commit {
            branch: "feat/beta".into(),
            head_sha: head.into(),
            pr_url: "https://github.com/demo/repo/pull/2".into(),
            result_summary: "RemoteBeta".into(),
            envelope_sha256: None,
        },
    );
    let second_packet = blind_pack(&other, "T-1", head).unwrap();
    let other_digest = second_packet["packet_sha256"].as_str().unwrap();
    let mut other_packet = second_packet["packet"].clone();
    assert_ne!(
        other_packet["builder_blind_id"],
        packet["packet"]["builder_blind_id"]
    );
    other_packet["builder_blind_id"] = packet["packet"]["builder_blind_id"].clone();
    assert_eq!(other_packet, packet["packet"]);
    apply(
        &mut other,
        "ReviewerSeat",
        1,
        Action::Challenge {
            head_sha: head.into(),
            notes: "change".into(),
        },
    );
    let score = || Score {
        verdict: "APPROVE".into(),
        block_count: 0,
        should_count: 2,
        nit_count: 3,
        head_sha: head.into(),
        packet_sha256: digest.into(),
    };
    let reviewer = key("ReviewerSeat");
    let d = blind_pack(&other, "T-1", head);
    assert_eq!(d, Err(Error::Transition));
    let challenge = || Score {
        packet_sha256: other_digest.into(),
        ..score()
    };
    assert_eq!(
        other.record_blind_score("T-1", other_digest, challenge(), &reviewer),
        Err(Error::Transition)
    );
    assert_eq!(
        other.record_blind_score(
            "T-1",
            other_digest,
            Score {
                verdict: "CHANGES_REQUESTED".into(),
                ..challenge()
            },
            &reviewer
        ),
        Ok(())
    );
    assert_eq!(
        db.record_blind_score("T-1", digest, score(), &reviewer),
        Err(Error::Transition)
    );
    apply(
        &mut db,
        "ReviewerSeat",
        1,
        Action::Endorse {
            head_sha: head.into(),
            notes: "fine".into(),
        },
    );
    let record = |v| db.record_blind_score("T-1", digest, v, &reviewer);
    for name in [builder, "OwnerSeat"] {
        assert_eq!(
            db.record_blind_score("T-1", digest, score(), &key(name)),
            Err(Error::Role)
        );
    }
    assert_eq!(
        record(Score {
            block_count: 1,
            ..score()
        }),
        Err(Error::Transition)
    );
    assert_eq!(
        record(Score {
            should_count: 10001,
            ..score()
        }),
        Err(Error::Range)
    );
    assert_eq!(
        record(Score {
            verdict: "CHANGES_REQUESTED".into(),
            ..score()
        }),
        Err(Error::Transition)
    );
    assert_eq!(
        record(Score {
            head_sha: "abcdef2".into(),
            ..score()
        }),
        Err(Error::Head)
    );
    assert_eq!(
        record(Score {
            packet_sha256: "0".repeat(64),
            ..score()
        }),
        Err(Error::Head)
    );
    assert_eq!(record(score()), Ok(()));
    assert_eq!(record(score()), Err(Error::Store));
    assert_eq!(db.replay_check(), Ok(3));
    let mut bad = json!(score());
    bad["extra"] = json!(true);
    assert_eq!(
        card::decode::<Score>(&card::canonical(&bad).unwrap()).err(),
        Some(Error::Card)
    );
}

struct Source {
    body: Vec<u8>,
    mime: String,
    status: u16,
    last: Option<String>,
    polls: u8,
}
impl Transport for Source {
    fn send(&mut self, _: &Token, _: Option<&Post>) -> Result<Response> {
        self.polls += 1;
        Ok(Response {
            body: b"[]".to_vec(),
            status: 200,
        })
    }
}
impl EventStream for Source {
    fn open_stream(&mut self, _: &Token, last: Option<&str>) -> Result<StreamReply> {
        self.last = last.map(str::to_owned);
        Ok(StreamReply {
            reader: Box::new(Cursor::new(self.body.clone())),
            status: self.status,
            mime: self.mime.clone(),
        })
    }
}
#[test]
fn event_resume() {
    let mut db = fresh();
    apply(&mut db, "A", 1, claim());
    let path = scratch().join("db");
    let db = Lounge::open(&path, room()).unwrap();
    let token = Token::lookup(&path, "A", |_| Some("dummyvalue".into())).unwrap();
    let mut c=Source{body:b": hi\r\nevent: tasks\rretry: 800\nid: 7\r\ndata: [\r\ndata: {\"id\":\"T-1\",\"status\":\"OPEN\"}]\r\n\r\n".to_vec(),status:200,mime:"text/event-stream; charset=utf-8".into(),last:None,polls:0};
    assert_eq!(
        db.stream_once("A", &token, &mut c).unwrap(),
        [("T-1".into(), "OPEN".into())]
    );
    assert_eq!(c.last, None);
    drop(db);
    let db = Lounge::open_existing(&path, room()).unwrap();
    for body in [
        b"id: 8\ndata: []\n".to_vec(),
        b"id: 8\ndata: {}\n\n".to_vec(),
        b"id: 8\ndata: \xff\n\n".to_vec(),
        b"id: 8\ndata: [{\"id\":\"T\",\"status\":\"OPEN\",\"x\":\"dummyvalue\"}]\n\n".to_vec(),
        b"id: dummyvalue\ndata: []\n\n".to_vec(),
        vec![b'a'; 1048577],
    ] {
        c.body = body;
        assert_eq!(db.stream_once("A", &token, &mut c), Err(Error::Response));
        assert_eq!(c.last.as_deref(), Some("7"));
        assert_eq!(db.last_event_id("A").unwrap().as_deref(), Some("7"));
    }
    c.body = b"id: x\0y\rdata: []\r\r".to_vec();
    assert_eq!(db.stream_once("A", &token, &mut c), Ok(vec![]));
    assert_eq!(db.last_event_id("A").unwrap().as_deref(), Some("7"));
    c.body = b"id: 9\ndata: []\n\nid: 10\ndata: {\n\n".to_vec();
    assert_eq!(db.stream_once("A", &token, &mut c), Err(Error::Response));
    assert_eq!(db.last_event_id("A").unwrap().as_deref(), Some("9"));
    c.status = 302;
    assert_eq!(db.stream_once("A", &token, &mut c), Err(Error::Redirect));
    assert_eq!(c.polls, 0);
    c.status = 200;
    c.mime = "application/json".into();
    assert_eq!(db.stream_once("A", &token, &mut c), Ok(vec![]));
    assert_eq!(c.polls, 1);
}
