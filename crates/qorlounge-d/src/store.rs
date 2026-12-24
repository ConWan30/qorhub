mod files;

use crate::{
    Error, Result, bridge::{self, Token, Transport}, row_u64, sql_i64,
    card::*,
    envelope::{
        verify_check_receipt, verify_envelope, verify_worktree_files, Envelope,
        EnvelopeCheckReceipt,
    },
    seat::{Cycle, SeatAdapter, Work},
};
use serde::{Deserialize, Serialize};
use ed25519_dalek::SigningKey;
use rusqlite::{
    params, Connection, OptionalExtension, Transaction, TransactionBehavior,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

/// Short-lived capability issued while holding the writer lock.
pub struct Permit<'a, 'w>(&'a Work<'w>);
impl<'w> Permit<'_, 'w> {
    pub fn work(&self) -> &Work<'w> { self.0 }
}

pub struct Lounge {
    pub(crate) db: Connection,
    room: Room,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BadRow {
    pub row: i64,
    pub error: Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatSummary {
    pub name: String,
    pub role: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSummary {
    pub task: String,
    pub status: Status,
    pub builder: String,
    pub fence_token: u64,
    pub seq: u64,
    pub head_sha: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoungeStatus {
    pub seats: Vec<SeatSummary>,
    pub tasks: Vec<TaskSummary>,
    pub outbox_pending: u64,
}

struct RawEnvelopeRow {
    task: String,
    fence_token: u64,
    envelope_sha256: String,
    envelope_bytes: Vec<u8>,
    passed: i64,
    check_digest: String,
    head_sha: String,
    check_receipt: Option<Vec<u8>>,
    worktree_path: String,
}

struct VerifiedEnvelopeRow {
    envelope: Envelope,
    sha: String,
    passed: bool,
    receipt: Option<EnvelopeCheckReceipt>,
    worktree_path: String,
}

fn verify_envelope_row(
    room: &Room,
    st: &State,
    raw: &RawEnvelopeRow,
) -> Result<VerifiedEnvelopeRow> {
    if raw.passed != 0 && raw.passed != 1 {
        return Err(Error::EnvelopeInvalid);
    }
    if raw.worktree_path.is_empty() {
        return Err(Error::EnvelopeInvalid);
    }
    let env = Envelope::decode_strict(&raw.envelope_bytes)?;
    if env.task_id != raw.task || env.fence_token != raw.fence_token {
        return Err(Error::EnvelopeMismatch);
    }
    let recomputed_sha = verify_envelope(room, st, &env)?;
    if recomputed_sha != raw.envelope_sha256 {
        return Err(Error::EnvelopeMismatch);
    }
    let passed = raw.passed == 1;
    let receipt = match (passed, raw.check_receipt.as_deref()) {
        (true, None) => return Err(Error::EnvelopeCheckFailed),
        (_, Some(receipt_bytes)) => {
            let receipt = EnvelopeCheckReceipt::decode_strict(receipt_bytes)?;
            verify_check_receipt(
                room,
                st,
                &raw.task,
                raw.fence_token,
                &recomputed_sha,
                &receipt,
            )?;
            if receipt.passed != passed
                || receipt.check_digest != raw.check_digest
                || receipt.head_sha != raw.head_sha
                || receipt.worktree_path != raw.worktree_path
            {
                return Err(Error::EnvelopeMismatch);
            }
            Some(receipt)
        }
        (false, None) => {
            if !raw.check_digest.is_empty() || !raw.head_sha.is_empty() {
                return Err(Error::EnvelopeInvalid);
            }
            None
        }
    };
    Ok(VerifiedEnvelopeRow {
        envelope: env,
        sha: recomputed_sha,
        passed,
        receipt,
        worktree_path: raw.worktree_path.clone(),
    })
}

fn load_envelope_row(
    db: &Connection,
    task: &str,
    fence_token: u64,
) -> Result<Option<RawEnvelopeRow>> {
    Ok(db
        .query_row(
            "SELECT task, fence_token, envelope_sha256, envelope, passed, check_digest, head_sha, check_receipt, worktree_path
             FROM envelopes WHERE task=? AND fence_token=?",
            params![task, sql_i64(fence_token)?],
            |r| {
                Ok(RawEnvelopeRow {
                    task: r.get(0)?,
                    fence_token: row_u64(r, 1)?,
                    envelope_sha256: r.get(2)?,
                    envelope_bytes: r.get(3)?,
                    passed: r.get(4)?,
                    check_digest: r.get(5)?,
                    head_sha: r.get(6)?,
                    check_receipt: r.get(7)?,
                    worktree_path: r.get(8)?,
                })
            },
        )
        .optional()?)
}

fn task_has_any_envelope(db: &Connection, task: &str) -> Result<bool> {
    let found: Option<i64> = db
        .query_row(
            "SELECT 1 FROM envelopes WHERE task=? LIMIT 1",
            params![task],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn state(db: &Connection, room: &Room, task: &str) -> Result<State> {
    if !valid_id(task) { return Err(Error::Card); }
    let bytes: Option<Vec<u8>> =
        db.query_row("SELECT snapshot FROM tasks WHERE id=?", [task],
                    |r| r.get(0)).optional()?;
    match bytes { Some(b) => decode(&b), None => State::open(room), }
}

fn append(tx: &Transaction<'_>, room: &Room, event: &Signed)
    -> Result<State> {
    let task = &event.card.task;
    let before = state(tx, room, task)?;
    let after = advance(room, &before, event)?;
    tx.execute("INSERT INTO tasks(id,snapshot) VALUES(?,?)
        ON CONFLICT(id) DO UPDATE SET snapshot=excluded.snapshot, last_error=NULL, repeats=0",
            params![task,canonical(&after)?])?;
    tx.execute("INSERT INTO cards(task,seq,envelope) VALUES(?,?,?)",
            params![task,sql_i64(after.seq)?,canonical(event)?])?;
    if let Some(post) = event.card.post(after.previous.clone()) {
        tx.execute("INSERT INTO outbox(card_id,request_id,seat) VALUES(?,?,?)",
                params![tx.last_insert_rowid(),post.id,post.seat])?;
    }
    Ok(after)
}

impl Lounge {
    pub fn open(path: &Path, room: Room) -> Result<Self> {
        Self::connect(path, room, true)
    }

    pub fn open_existing(path: &Path, room: Room) -> Result<Self> {
        Self::connect(path, room, false)
    }

    fn connect(path: &Path, room: Room, create: bool) -> Result<Self> {
        room.validate()?;
        let db = files::connect(path, create)?;
        db.busy_timeout(Duration::from_secs(3))?;
        let journal: String = db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if journal != "wal" { return Err(Error::Store); }
        db.execute_batch("PRAGMA foreign_keys=ON;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS blind_salt(id INTEGER PRIMARY KEY CHECK(id=1),salt BLOB NOT NULL CHECK(length(salt)=32));
            CREATE TABLE IF NOT EXISTS blind_scores(task TEXT NOT NULL,fence_token INTEGER NOT NULL,head_sha TEXT NOT NULL,
                card_id INTEGER NOT NULL REFERENCES cards(id),packet_sha256 TEXT NOT NULL,verdict TEXT NOT NULL,
                block_count INTEGER NOT NULL,should_count INTEGER NOT NULL,nit_count INTEGER NOT NULL,PRIMARY KEY(task,fence_token,head_sha));
            CREATE TABLE IF NOT EXISTS bridge_state(seat TEXT PRIMARY KEY,last_event_id TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS tasks(
                id TEXT PRIMARY KEY, snapshot BLOB NOT NULL, last_error TEXT, repeats INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS cards(
                id INTEGER PRIMARY KEY, task TEXT NOT NULL REFERENCES tasks(id), seq INTEGER NOT NULL,
                envelope BLOB NOT NULL, UNIQUE(task,seq));
            CREATE TABLE IF NOT EXISTS outbox(
                card_id INTEGER PRIMARY KEY REFERENCES cards(id), request_id TEXT NOT NULL UNIQUE,
                seat TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0 CHECK(sent IN (0,1)));
            CREATE TABLE IF NOT EXISTS envelopes(
                task TEXT NOT NULL,
                fence_token INTEGER NOT NULL,
                envelope_sha256 TEXT NOT NULL,
                envelope BLOB NOT NULL,
                passed INTEGER NOT NULL DEFAULT 0 CHECK(passed IN (0,1)),
                check_digest TEXT NOT NULL DEFAULT '',
                head_sha TEXT NOT NULL DEFAULT '',
                check_receipt BLOB,
                worktree_path TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(task, fence_token));")?;
        Ok(Self { db, room })
    }

    pub fn room(&self) -> &Room {
        &self.room
    }

    pub fn state(&self, task: &str) -> Result<State> {
        state(&self.db, &self.room, task)
    }

    pub fn store_envelope(
        &mut self,
        env: &Envelope,
        worktree: &Path,
        signer: &SigningKey,
    ) -> Result<String> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        replay(&tx, &self.room).map_err(|e| e.error)?;
        let st = state(&tx, &self.room, &env.task_id)?;
        let sha = verify_envelope(&self.room, &st, env)?;
        if signer.verifying_key() != self.room.key(&env.signer_seat)? {
            return Err(Error::Role);
        }
        if load_envelope_row(&tx, &env.task_id, env.fence_token)?.is_some() {
            return Err(Error::EnvelopeExists);
        }
        let real = worktree
            .canonicalize()
            .map_err(|_| Error::EnvelopeHashMismatch)?;
        verify_worktree_files(&real, &env.files)?;
        let wt_str = real.to_str().ok_or(Error::EnvelopeInvalid)?;
        if wt_str.is_empty() {
            return Err(Error::EnvelopeInvalid);
        }
        // Anchor envelope registration in the signed card chain atomically with the row.
        let reg = Card {
            task: env.task_id.clone(),
            seat: env.signer_seat.clone(),
            seq: st.seq + 1,
            fence_token: st.fence_token,
            previous: st.previous,
            action: Action::RegisterEnvelope {
                envelope_sha256: sha.clone(),
            },
        }
        .sign(signer)?;
        append(&tx, &self.room, &reg)?;
        let bytes = env.canonical_bytes()?;
        tx.execute(
            "INSERT INTO envelopes(task,fence_token,envelope_sha256,envelope,passed,check_digest,head_sha,check_receipt,worktree_path)
             VALUES(?,?,?,?,0,'','',NULL,?)",
            params![env.task_id, sql_i64(env.fence_token)?, sha, bytes, wt_str],
        )?;
        tx.commit()?;
        Ok(sha)
    }

    pub fn record_envelope_check(
        &mut self,
        receipt: &EnvelopeCheckReceipt,
        worktree: &Path,
    ) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        replay(&tx, &self.room).map_err(|e| e.error)?;
        let raw = load_envelope_row(&tx, &receipt.task_id, receipt.fence_token)?
            .ok_or(Error::EnvelopeMissing)?;
        let st = state(&tx, &self.room, &receipt.task_id)?;
        let checked_row = verify_envelope_row(&self.room, &st, &raw)?;
        verify_check_receipt(
            &self.room,
            &st,
            &receipt.task_id,
            receipt.fence_token,
            &checked_row.sha,
            receipt,
        )?;
        let real = worktree
            .canonicalize()
            .map_err(|_| Error::EnvelopeHashMismatch)?;
        let real_str = real.to_str().ok_or(Error::EnvelopeInvalid)?;
        if real_str.is_empty()
            || real_str != receipt.worktree_path
            || real_str != checked_row.worktree_path
        {
            return Err(Error::EnvelopeMismatch);
        }
        verify_worktree_files(&real, &checked_row.envelope.files)?;
        let receipt_bytes = receipt.canonical_bytes()?;
        let updated = tx.execute(
            "UPDATE envelopes SET passed=?, check_digest=?, head_sha=?, check_receipt=?
             WHERE task=? AND fence_token=? AND envelope_sha256=?",
            params![
                i64::from(receipt.passed),
                receipt.check_digest,
                receipt.head_sha,
                receipt_bytes,
                receipt.task_id,
                sql_i64(receipt.fence_token)?,
                checked_row.sha,
            ],
        )?;
        if updated == 0 {
            return Err(Error::EnvelopeMissing);
        }
        tx.commit()?;
        Ok(())
    }

    pub fn envelope(&self, task: &str, fence_token: u64) -> Result<Option<(Envelope, String, bool)>> {
        if !valid_id(task) {
            return Err(Error::Card);
        }
        match load_envelope_row(&self.db, task, fence_token)? {
            Some(raw) => {
                let st = state(&self.db, &self.room, task)?;
                let checked_row = verify_envelope_row(&self.room, &st, &raw)?;
                Ok(Some((checked_row.envelope, checked_row.sha, checked_row.passed)))
            }
            None => Ok(None),
        }
    }

    pub fn status_summary(&self) -> Result<LoungeStatus> {
        let mut seats = Vec::new();
        for b in &self.room.builders {
            seats.push(SeatSummary { name: b.name.clone(), role: "builder".into() });
        }
        seats.push(SeatSummary { name: self.room.reviewer.name.clone(), role: "reviewer".into() });
        seats.push(SeatSummary { name: self.room.owner.name.clone(), role: "owner".into() });

        let mut stmt = self.db.prepare("SELECT id, snapshot FROM tasks ORDER BY id")?;
        let mut rows = stmt.query([])?;
        let mut tasks = Vec::new();
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let bytes: Vec<u8> = r.get(1)?;
            let st: State = decode(&bytes)?;
            tasks.push(TaskSummary {
                task: id,
                status: st.status,
                builder: st.builder,
                fence_token: st.fence_token,
                seq: st.seq,
                head_sha: st.head_sha,
            });
        }
        Ok(LoungeStatus {
            seats,
            tasks,
            outbox_pending: self.pending()?,
        })
    }

    pub fn apply(&mut self, event: &Signed) -> Result<State> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        replay(&tx, &self.room).map_err(|e| e.error)?;
        if matches!(event.card.action, Action::RegisterEnvelope { .. }) {
            return Err(Error::EnvelopeMissing);
        }
        if let Action::Commit { head_sha, envelope_sha256, .. } = &event.card.action {
            let stored = load_envelope_row(&tx, &event.card.task, event.card.fence_token)?;
            match (stored, envelope_sha256) {
                (Some(raw), Some(got_sha)) => {
                    let st = state(&tx, &self.room, &event.card.task)?;
                    let checked_row = verify_envelope_row(&self.room, &st, &raw)?;
                    if got_sha != &checked_row.sha || got_sha != &raw.envelope_sha256 {
                        return Err(Error::EnvelopeMismatch);
                    }
                    let Some(receipt) = checked_row.receipt else {
                        return Err(Error::EnvelopeCheckFailed);
                    };
                    if !checked_row.passed || !receipt.passed {
                        return Err(Error::EnvelopeCheckFailed);
                    }
                    if receipt.head_sha != *head_sha
                        || receipt.worktree_path != checked_row.worktree_path
                    {
                        return Err(Error::EnvelopeMismatch);
                    }
                    verify_worktree_files(
                        Path::new(&checked_row.worktree_path),
                        &checked_row.envelope.files,
                    )?;
                }
                (Some(_), None) => return Err(Error::EnvelopeMissing),
                (None, Some(_)) => return Err(Error::EnvelopeMissing),
                (None, None) => {
                    // S7: Once a task has an envelope at any fence, reassignment / fence bumps
                    // cannot drop the gate.
                    if task_has_any_envelope(&tx, &event.card.task)? {
                        return Err(Error::EnvelopeMissing);
                    }
                }
            }
        }
        let after = append(&tx, &self.room, event)?;
        tx.commit()?;
        Ok(after)
    }

    pub fn pending(&self) -> Result<u64> {
        let n: i64 = self.db.query_row("SELECT count(*) FROM outbox WHERE sent=0", [],
                    |r| r.get(0))?;
        u64::try_from(n).map_err(|_| Error::Range)
    }

    /// Only the first outstanding call per task is eligible. A crash before
    /// commit leaves the same request ID and signed body for the next attempt.
    pub fn flush_one(&mut self, seat: &str, token: &Token,
        transport: &mut impl Transport) -> Result<bool> {
        self.room.key(seat)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let next: Option<(i64, String, Vec<u8>)> =
            tx.query_row("SELECT c.id,o.request_id,c.envelope FROM outbox o JOIN cards c ON c.id=o.card_id
            WHERE o.seat=? AND o.sent=0 AND NOT EXISTS(
                SELECT 1 FROM outbox e JOIN cards prev ON prev.id=e.card_id
                WHERE e.sent=0 AND prev.task=c.task AND prev.seq<c.seq)
            ORDER BY c.id LIMIT 1",
                        [seat],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
        let Some((id, key, bytes)) = next else { return Ok(false) };
        replay(&tx, &self.room).map_err(|e| e.error)?;
        let signed: Signed = decode(&bytes)?;
        let post = signed.card.post(key).ok_or(Error::Store)?;
        if post.seat != seat { return Err(Error::Role); }
        bridge::request(transport, token, Some(&post))?;
        tx.execute("UPDATE outbox SET sent=1 WHERE card_id=?", [id])?;
        tx.commit()?;
        Ok(true)
    }

    pub fn replay_check(&self) -> std::result::Result<usize, BadRow> {
        let tx =
            self.db.unchecked_transaction().map_err(|_|
                        BadRow { row: 0, error: Error::Store })?;
        replay(&tx, &self.room)
    }

    /// Serialize the fence check, local mutation, and any stall event with
    /// claims. No other writer can reassign the task mid-step.
    pub fn step(&mut self, work: &Work<'_>, adapter: &mut impl SeatAdapter,
        key: &SigningKey) -> Result<Cycle> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        replay(&tx, &self.room).map_err(|e| e.error)?;
        let current = state(&tx, &self.room, work.task)?;
        current.check_fence(work.fence)?;
        if current.status != Status::Claimed {
            return Err(Error::Transition);
        }
        if current.builder != work.seat ||
                self.room.key(work.seat)? != key.verifying_key() {
            return Err(Error::Role);
        }
        crate::seat::ports(work.slot)?;
        if work.ttl.is_zero() { return Err(Error::Lease); }
        let cycle = adapter.run(Permit(work))?;
        let reason =
            match &cycle {
                Cycle::Success => {
                    tx.execute("UPDATE tasks SET last_error=NULL,repeats=0 WHERE id=?",
                            [work.task])?;
                    None
                }
                Cycle::TimedOut => Some(Reason::Lease),
                Cycle::Escalated => return Err(Error::Process),
                Cycle::Failed { error, tree } => {
                    let fingerprint = crate::seat::fingerprint(error, tree);
                    let count: u32 =
                        tx.query_row("UPDATE tasks SET repeats=CASE WHEN last_error=?1 THEN repeats+1 ELSE 1 END,
                    last_error=?1 WHERE id=?2 RETURNING repeats",
                                params![fingerprint,work.task], |r| r.get(0))?;
                    (count >= 3).then_some(Reason::Stall)
                }
            };
        let mut outcome = cycle;
        if let Some(reason) = reason {
            let event =
                Card {
                            task: work.task.into(),
                            seat: work.seat.into(),
                            seq: current.seq + 1,
                            fence_token: current.fence_token,
                            previous: current.previous,
                            action: Action::Escalate { reason },
                        }.sign(key)?;
            append(&tx, &self.room, &event)?;
            outcome = Cycle::Escalated;
        }
        tx.commit()?;
        Ok(outcome)
    }
}

pub(crate) fn replay(db: &Connection, room: &Room)
    -> std::result::Result<usize, BadRow> {
    let mut row = 0;
    let mut run =
        || -> Result<usize> {
                let mut states = BTreeMap::new();
                let mut fence_states: BTreeMap<(String, u64), State> = BTreeMap::new();
                let mut registered_envelopes: BTreeMap<(String, u64), String> = BTreeMap::new();
                let mut task_has_envelope: BTreeSet<String> = BTreeSet::new();
                let mut committed_envelopes: Vec<(String, u64, String, String)> = Vec::new();
                let mut q =
                    db.prepare("SELECT c.id,c.task,c.seq,c.envelope,o.request_id,o.seat
            FROM cards c LEFT JOIN outbox o ON o.card_id=c.id ORDER BY c.id")?;
                let mut rows = q.query([])?;
                let mut count = 0;
                while let Some(r) = rows.next()? {
                    row = r.get(0)?;
                    let task: String = r.get(1)?;
                    let signed: Signed = decode(&r.get::<_, Vec<u8>>(3)?)?;
                    if task != signed.card.task ||
                            row_u64(r, 2)? != signed.card.seq {
                        return Err(Error::Sequence);
                    }
                    let before = states.entry(task.clone()).or_insert(State::open(room)?);
                    *before = advance(room, before, &signed)?;
                    fence_states.insert((task.clone(), before.fence_token), before.clone());
                    match &signed.card.action {
                        Action::RegisterEnvelope { envelope_sha256 } => {
                            if registered_envelopes
                                .insert(
                                    (task.clone(), signed.card.fence_token),
                                    envelope_sha256.clone(),
                                )
                                .is_some()
                            {
                                return Err(Error::EnvelopeExists);
                            }
                            task_has_envelope.insert(task.clone());
                        }
                        Action::Commit {
                            head_sha,
                            envelope_sha256,
                            ..
                        } => match envelope_sha256 {
                            Some(sha) => committed_envelopes.push((
                                task.clone(),
                                signed.card.fence_token,
                                sha.clone(),
                                head_sha.clone(),
                            )),
                            None => {
                                if task_has_envelope.contains(&task) {
                                    return Err(Error::EnvelopeMissing);
                                }
                            }
                        },
                        _ => {}
                    }
                    let request: Option<String> = r.get(4)?;
                    let seat: Option<String> = r.get(5)?;
                    let post = signed.card.post(before.previous.clone());
                    if request.as_ref() != post.as_ref().map(|p| &p.id) ||
                            seat.as_ref() != post.as_ref().map(|p| &p.seat) {
                        return Err(Error::Store);
                    }
                    count += 1;
                }
                row = 0;
                let total: usize =
                    usize::try_from(db.query_row::<i64, _, _>("SELECT count(*) FROM tasks", [],
                            |r| r.get(0))?).map_err(|_| Error::Range)?;
                if total != states.len() { return Err(Error::Store); }
                for (task, expected) in states {
                    if state(db, room, &task)? != expected {
                        return Err(Error::Store);
                    }
                }
                // Verify every stored envelope row fail-closed.
                let mut checked_rows: BTreeMap<(String, u64), VerifiedEnvelopeRow> =
                    BTreeMap::new();
                let mut eq = db.prepare(
                    "SELECT rowid, task, fence_token, envelope_sha256, envelope, passed, check_digest, head_sha, check_receipt, worktree_path
                     FROM envelopes ORDER BY rowid",
                )?;
                let mut erows = eq.query([])?;
                while let Some(r) = erows.next()? {
                    row = r.get(0)?;
                    let raw = RawEnvelopeRow {
                        task: r.get(1)?,
                        fence_token: row_u64(r, 2)?,
                        envelope_sha256: r.get(3)?,
                        envelope_bytes: r.get(4)?,
                        passed: r.get(5)?,
                        check_digest: r.get(6)?,
                        head_sha: r.get(7)?,
                        check_receipt: r.get(8)?,
                        worktree_path: r.get(9)?,
                    };
                    let st = match fence_states.get(&(raw.task.clone(), raw.fence_token)) {
                        Some(s) => s.clone(),
                        None if raw.fence_token == 0 => State::open(room)?,
                        None => return Err(Error::Fence),
                    };
                    let key = (raw.task.clone(), raw.fence_token);
                    let checked_row = verify_envelope_row(room, &st, &raw)?;
                    checked_rows.insert(key, checked_row);
                }
                row = 0;
                // B3: Every registered envelope in the signed card chain must still exist.
                for ((task, fence), expected_sha) in registered_envelopes {
                    let Some(v) = checked_rows.get(&(task, fence)) else {
                        return Err(Error::EnvelopeMissing);
                    };
                    if v.sha != expected_sha {
                        return Err(Error::EnvelopeMismatch);
                    }
                }
                // B3: Every COMMIT citing envelope_sha256 must have a matching row + passing receipt.
                for (task, fence, commit_sha, commit_head) in committed_envelopes {
                    let Some(v) = checked_rows.get(&(task, fence)) else {
                        return Err(Error::EnvelopeMissing);
                    };
                    if v.sha != commit_sha {
                        return Err(Error::EnvelopeMismatch);
                    }
                    let Some(receipt) = &v.receipt else {
                        return Err(Error::EnvelopeCheckFailed);
                    };
                    if !v.passed || !receipt.passed {
                        return Err(Error::EnvelopeCheckFailed);
                    }
                    if receipt.head_sha != commit_head {
                        return Err(Error::EnvelopeMismatch);
                    }
                }
                Ok(count)
            };
    run().map_err(|error| BadRow { row, error })
}
