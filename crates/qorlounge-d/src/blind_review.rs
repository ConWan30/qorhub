//! Only structured identifiers from the signed projection cross the review boundary.
use crate::{
    card::{self, Action, Signed, State, Status},
    sql_i64, store::Lounge,
    Error, Result,
};
use ed25519_dalek::SigningKey;
use qor_verify_core::sha256_hex;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Score {
    pub verdict: String,
    pub block_count: u32,
    pub should_count: u32,
    pub nit_count: u32,
    pub packet_sha256: String,
    pub head_sha: String,
}

fn packet(db: &Lounge, task: &str, head: &str, s: &State) -> Result<Value> {
    if !card::valid_head_sha(head) || s.head_sha.as_deref() != Some(head) {
        return Err(Error::Head);
    }
    if !card::valid_id(task)
        || db
            .room()
            .builders
            .iter()
            .chain([&db.room().reviewer, &db.room().owner])
            .any(|seat| {
                task.to_ascii_lowercase()
                    .contains(&seat.name.to_ascii_lowercase())
            })
    {
        return Err(Error::Identity);
    }
    let mut salt: Option<Vec<u8>> = db
        .db
        .query_row("SELECT salt FROM blind_salt WHERE id=1", [], |r| r.get(0))
        .optional()?;
    if salt.is_none() {
        let mut bytes = [0; 32];
        getrandom::getrandom(&mut bytes).map_err(|_| Error::Store)?;
        db.db
            .execute("INSERT OR IGNORE INTO blind_salt VALUES(1,?)", [bytes])?;
        salt = Some(
            db.db
                .query_row("SELECT salt FROM blind_salt WHERE id=1", [], |r| r.get(0))?,
        );
    }
    let mut input = card::canonical(&("qorlounge.blind.v0", task, head, &s.builder))?;
    input.extend(salt.filter(|b| b.len() == 32).ok_or(Error::Store)?);
    // Free-form task identifiers can themselves name a tool or vendor.
    let neutral = task
        .strip_prefix("T-")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()));
    let label = if neutral {
        task.to_owned()
    } else {
        sha256_hex(task.as_bytes())
    };
    let p = json!({"schema":"qorlounge.blind_review.v0","task":label,"head_sha":head,"fence_token":s.fence_token,"builder_blind_id":sha256_hex(&input)});
    Ok(json!({"packet_sha256":sha256_hex(&card::canonical(&p)?),"packet":p}))
}

pub fn blind_pack(db: &Lounge, task: &str, head: &str) -> Result<Value> {
    let tx = db.db.unchecked_transaction()?;
    crate::store::replay(&tx, db.room()).map_err(|e| e.error)?;
    let s = db.state(task)?;
    if s.status != Status::InReview {
        return Err(Error::Transition);
    }
    let p = packet(db, task, head, &s)?;
    tx.commit()?;
    Ok(p)
}

impl Lounge {
    pub fn record_blind_score(
        &self,
        task: &str,
        digest: &str,
        v: Score,
        key: &SigningKey,
    ) -> Result<()> {
        let reviewer = &self.room().reviewer.name;
        if key.verifying_key() != self.room().key(reviewer)? {
            return Err(Error::Role);
        }
        if v.block_count.max(v.should_count).max(v.nit_count) > 10000 {
            return Err(Error::Range);
        }
        let tx = self.db.unchecked_transaction()?;
        crate::store::replay(&tx, self.room()).map_err(|e| e.error)?;
        let s = self.state(task)?;
        if !matches!(s.status, Status::ReadyForOwner | Status::ChangesRequested) {
            return Err(Error::Transition);
        }
        if digest != v.packet_sha256
            || packet(self, task, &v.head_sha, &s)?["packet_sha256"] != digest
        {
            return Err(Error::Head);
        }
        let (id, bytes): (i64, Vec<u8>) = tx.query_row(
            "SELECT id,envelope FROM cards WHERE task=? AND seq=?",
            params![task, sql_i64(s.seq)?],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let signed: Signed = card::decode(&bytes)?;
        let c = signed.card;
        if c.seat != *reviewer || c.fence_token != s.fence_token {
            return Err(Error::Role);
        }
        match c.action {
            Action::Endorse { head_sha, .. }
                if head_sha == v.head_sha && v.verdict == "APPROVE" && v.block_count == 0 => {}
            Action::Challenge { head_sha, .. }
                if head_sha == v.head_sha && v.verdict == "CHANGES_REQUESTED" => {}
            _ => return Err(Error::Transition),
        }
        tx.execute(
            "INSERT INTO blind_scores VALUES(?,?,?,?,?,?,?,?,?)",
            params![
                task,
                sql_i64(s.fence_token)?,
                v.head_sha,
                id,
                digest,
                v.verdict,
                v.block_count,
                v.should_count,
                v.nit_count
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
}
