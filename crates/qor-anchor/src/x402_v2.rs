//! `qor.x402.v2` — atomic spend-gated settlement evaluation (spec §4.2).
//!
//! Mirrors the normative `evaluate_x402_payment` in
//! `scripts/v2_ref/anchor_v2_ref.py` 1:1: schema/version/`exact`-scheme
//! constants, mandate binding on network + asset + `resource_url`,
//! canonical base-10 atomic amounts, per-call and per-session ceilings,
//! and idempotency-nonce replay rejection — all fail closed.
//!
//! [`X402SpendLedger`] adds atomic reserve/commit/rollback state so a
//! failed or rejected call never leaks budget, a held reservation still
//! counts toward the session ceiling, and a nonce is rejected whether it
//! was already committed or is merely pending.

use qor_verify_core::{Value, VerifyError};

/// `qor.x402.v2` schema identifier.
pub const X402_SCHEMA: &str = "qor.x402.v2";
/// Pinned x402 wire version.
pub const X402_VERSION: i64 = 2;
/// The only supported payment scheme.
pub const X402_SCHEME_EXACT: &str = "exact";

/// A parsed `accepts` payment-requirement object.
#[derive(Clone, Debug)]
pub struct X402Accepts {
    pub scheme: String,
    pub network: String,
    pub asset: String,
    pub currency: String,
    pub amount_atomic: u64,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
}

/// A parsed `qor.x402.v2` payment document.
#[derive(Clone, Debug)]
pub struct X402Payment {
    pub schema: String,
    pub x402_version: i64,
    pub resource_url: String,
    pub mandate_sha256: String,
    pub accepts: X402Accepts,
    pub idempotency_nonce: String,
    pub tool_name: String,
}

/// The `qor.mandate.v1` x402 spend-limit binding a payment is checked
/// against (never carried inside the payment itself).
#[derive(Clone, Debug)]
pub struct X402Mandate {
    pub network: String,
    pub asset: String,
    /// Optional resource pin; when `Some`, the payment's `resource_url`
    /// must match exactly (cross-merchant quote replay rejection).
    pub resource_url: Option<String>,
    pub max_per_call_atomic: u64,
    pub max_session_atomic: u64,
}

/// Canonical base-10 atomic amount: `0` or `[1-9][0-9]*` — rejects
/// signs, floats, whitespace, empty strings, and leading zeros.
fn parse_atomic(v: Option<&Value>) -> Result<u64, VerifyError> {
    let Some(Value::String(s)) = v else {
        return Err(VerifyError::SchemaError);
    };
    if s.is_empty()
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(VerifyError::SchemaError);
    }
    s.parse::<u64>().map_err(|_| VerifyError::SchemaError)
}

fn req_str(v: Option<&Value>) -> Result<&str, VerifyError> {
    match v {
        Some(Value::String(s)) => Ok(s.as_str()),
        _ => Err(VerifyError::SchemaError),
    }
}

/// Parse a `qor.x402.v2` payment `Value`. Types are enforced strictly;
/// semantic checks (schema/version/scheme/binding) run in
/// [`evaluate_x402_payment`] so the exact ref check order is preserved.
pub fn parse_x402_payment(doc: &Value) -> Result<X402Payment, VerifyError> {
    let accepts_v = doc.get("accepts").ok_or(VerifyError::SchemaError)?;
    let accepts = X402Accepts {
        scheme: req_str(accepts_v.get("scheme"))?.to_string(),
        network: req_str(accepts_v.get("network"))?.to_string(),
        asset: req_str(accepts_v.get("asset"))?.to_string(),
        currency: req_str(accepts_v.get("currency"))?.to_string(),
        amount_atomic: parse_atomic(accepts_v.get("amount_atomic"))?,
        pay_to: req_str(accepts_v.get("pay_to"))?.to_string(),
        max_timeout_seconds: match accepts_v.get("max_timeout_seconds") {
            Some(v) => v.as_int().and_then(|i| u64::try_from(i).ok())
                .ok_or(VerifyError::SchemaError)?,
            None => return Err(VerifyError::SchemaError),
        },
    };
    let x402_version = match doc.get("x402_version") {
        Some(v) => v.as_int().ok_or(VerifyError::SchemaError)?,
        None => return Err(VerifyError::SchemaError),
    };
    Ok(X402Payment {
        schema: req_str(doc.get("schema"))?.to_string(),
        x402_version,
        resource_url: req_str(doc.get("resource_url"))?.to_string(),
        mandate_sha256: req_str(doc.get("mandate_sha256"))?.to_string(),
        accepts,
        idempotency_nonce: req_str(doc.get("idempotency_nonce"))?.to_string(),
        tool_name: req_str(doc.get("tool_name"))?.to_string(),
    })
}

/// Parse the mandate x402 spend-limit binding.
pub fn parse_x402_mandate(doc: &Value) -> Result<X402Mandate, VerifyError> {
    Ok(X402Mandate {
        network: req_str(doc.get("network"))?.to_string(),
        asset: req_str(doc.get("asset"))?.to_string(),
        resource_url: match doc.get("resource_url") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(VerifyError::SchemaError),
            None => None,
        },
        max_per_call_atomic: parse_atomic(doc.get("max_per_call_atomic"))?,
        max_session_atomic: parse_atomic(doc.get("max_session_atomic"))?,
    })
}

/// Evaluate one parsed payment against the mandate, current committed
/// session spend, and the seen-nonce set — the normative ref's check
/// order exactly. Returns the accepted atomic amount.
///
/// This is the single source of truth for the gate: the corpus runner,
/// [`X402SpendLedger`], and the proxy seam all evaluate through it.
pub fn evaluate_x402_payment(
    payment: &X402Payment,
    mandate: &X402Mandate,
    session_spent_atomic: u64,
    seen_idempotency_nonces: &[String],
) -> Result<u64, VerifyError> {
    if payment.schema != X402_SCHEMA {
        return Err(VerifyError::SchemaError);
    }
    if payment.x402_version != X402_VERSION {
        return Err(VerifyError::SchemaError);
    }
    let a = &payment.accepts;
    if a.scheme != X402_SCHEME_EXACT {
        return Err(VerifyError::SchemaError);
    }
    if a.network != mandate.network || a.asset != mandate.asset {
        return Err(VerifyError::SchemaError);
    }
    let amount = a.amount_atomic;
    if amount > mandate.max_per_call_atomic {
        return Err(VerifyError::SchemaError);
    }
    if session_spent_atomic
        .checked_add(amount)
        .ok_or(VerifyError::SchemaError)?
        > mandate.max_session_atomic
    {
        return Err(VerifyError::SchemaError);
    }
    if payment.idempotency_nonce.is_empty()
        || seen_idempotency_nonces.contains(&payment.idempotency_nonce)
    {
        return Err(VerifyError::SchemaError);
    }
    if let Some(expected) = &mandate.resource_url {
        if &payment.resource_url != expected {
            return Err(VerifyError::SchemaError);
        }
    }
    Ok(amount)
}

/// Handle returned by [`X402SpendLedger::reserve`]; either `commit`
/// (settlement succeeded) or `rollback` (the call failed/rejected).
#[derive(Clone, Debug)]
pub struct X402Reservation {
    pub nonce: String,
    pub amount_atomic: u64,
}

/// Atomic per-session spend ledger: committed spend, held
/// reservations, and the replayed-nonce set. A reservation counts
/// toward the session ceiling while held; `commit` settles it and
/// records the nonce, `rollback` releases it with zero budget effect.
#[derive(Clone, Debug, Default)]
pub struct X402SpendLedger {
    committed_atomic: u64,
    seen_nonces: Vec<String>,
    pending: Vec<(String, u64)>,
}

impl X402SpendLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed a ledger from externally tracked state (e.g. a witness
    /// journal) — used by the corpus runner and session restores.
    pub fn seeded(committed_atomic: u64, seen_nonces: Vec<String>) -> Self {
        Self { committed_atomic, seen_nonces, pending: Vec::new() }
    }

    pub fn committed_atomic(&self) -> u64 {
        self.committed_atomic
    }

    pub fn seen_nonces(&self) -> &[String] {
        &self.seen_nonces
    }

    /// Reserved-but-unsettled total.
    fn reserved_atomic(&self) -> Result<u64, VerifyError> {
        self.pending
            .iter()
            .try_fold(0u64, |acc, (_, a)| acc.checked_add(*a))
            .ok_or(VerifyError::SchemaError)
    }

    /// Pure gate evaluation against the ledger's effective spend
    /// (committed + held reservations) and both nonce sets.
    pub fn evaluate(
        &self,
        payment: &X402Payment,
        mandate: &X402Mandate,
    ) -> Result<u64, VerifyError> {
        let effective = self
            .committed_atomic
            .checked_add(self.reserved_atomic()?)
            .ok_or(VerifyError::SchemaError)?;
        let mut seen = self.seen_nonces.clone();
        seen.extend(self.pending.iter().map(|(n, _)| n.clone()));
        evaluate_x402_payment(payment, mandate, effective, &seen)
    }

    /// Evaluate then hold the spend: the amount immediately counts
    /// toward the session ceiling and the nonce is locked against
    /// replay until `commit`/`rollback`.
    pub fn reserve(
        &mut self,
        payment: &X402Payment,
        mandate: &X402Mandate,
    ) -> Result<X402Reservation, VerifyError> {
        let amount = self.evaluate(payment, mandate)?;
        let nonce = payment.idempotency_nonce.clone();
        self.pending.push((nonce.clone(), amount));
        Ok(X402Reservation { nonce, amount_atomic: amount })
    }

    /// Settle a held reservation: adds the amount to committed spend
    /// and records the nonce permanently. Rejects an unknown nonce.
    pub fn commit(&mut self, reservation: &X402Reservation) -> Result<(), VerifyError> {
        let Some(i) = self.pending.iter().position(|(n, _)| n == &reservation.nonce) else {
            return Err(VerifyError::SchemaError);
        };
        let (nonce, amount) = self.pending.remove(i);
        self.committed_atomic = self
            .committed_atomic
            .checked_add(amount)
            .ok_or(VerifyError::SchemaError)?;
        self.seen_nonces.push(nonce);
        Ok(())
    }

    /// Release a held reservation with zero budget effect. Rejects an
    /// unknown nonce so a rollback can never forge budget.
    pub fn rollback(&mut self, reservation: &X402Reservation) -> Result<(), VerifyError> {
        let Some(i) = self.pending.iter().position(|(n, _)| n == &reservation.nonce) else {
            return Err(VerifyError::SchemaError);
        };
        self.pending.remove(i);
        Ok(())
    }
}
