use super::*;
use crate::store::Lounge;
use rusqlite::OptionalExtension;
use std::io::{BufReader, Read};

pub struct StreamReply {
    pub status: u16,
    pub mime: String,
    pub reader: Box<dyn Read>,
}
pub trait EventStream: Transport {
    fn open_stream(&mut self, token: &Token, last: Option<&str>) -> Result<StreamReply>;
}
impl EventStream for Https {
    fn open_stream(&mut self, token: &Token, last: Option<&str>) -> Result<StreamReply> {
        let auth = Zeroizing::new(format!("Bearer {}", token.0.as_str()));
        let mut req = self
            .0
            .get(format!("{BASE}?mine=1"))
            .header("Authorization", auth.as_str())
            .header("Accept", "text/event-stream");
        if let Some(id) = last {
            req = req.header("Last-Event-ID", id);
        }
        let r = req.call().map_err(|_| Error::Transport)?;
        Ok(StreamReply {
            status: r.status().as_u16(),
            mime: r
                .headers()
                .get("Content-Type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .into(),
            reader: Box::new(r.into_body().into_reader()),
        })
    }
}

fn validate(id: &str, token: &Token) -> Result<()> {
    if id.len() > 256 || !id.bytes().all(|b| b.is_ascii_graphic()) || id.contains(token.0.as_str())
    {
        return Err(Error::Response);
    }
    Ok(())
}

#[derive(Default)]
struct Event {
    data: Vec<String>,
    id: Option<String>,
    retry: Option<Duration>,
    size: usize,
}
impl Event {
    fn line(&mut self, line: &str) {
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let v = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "data" => self.data.push(v.into()),
            "id" if !v.contains('\0') => self.id = Some(v.into()),
            "retry" if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                self.retry = Some(Duration::from_millis(
                    v.parse::<u64>().unwrap_or(60000).min(60000),
                ))
            }
            _ => (),
        }
    }
}

fn leaks(v: &Value, secret: &str) -> bool {
    match v {
        Value::String(s) => s.contains(secret),
        Value::Array(a) => a.iter().any(|v| leaks(v, secret)),
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| k.contains(secret) || leaks(v, secret)),
        _ => false,
    }
}
impl Lounge {
    pub fn last_event_id(&self, seat: &str) -> Result<Option<String>> {
        self.room().key(seat)?;
        Ok(self
            .db
            .query_row(
                "SELECT last_event_id FROM bridge_state WHERE seat=?",
                [seat],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Read a bounded batch, retaining only the latest remote snapshot.
    pub fn stream_once(
        &self,
        seat: &str,
        token: &Token,
        client: &mut impl EventStream,
    ) -> Result<Vec<(String, String)>> {
        let last = self.last_event_id(seat)?;
        if let Some(id) = &last {
            validate(id, token)?;
        }
        let reply = client.open_stream(token, last.as_deref().filter(|s| !s.is_empty()))?;
        if (300..400).contains(&reply.status) {
            return Err(Error::Redirect);
        }
        if !(200..300).contains(&reply.status)
            || !reply
                .mime
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("text/event-stream")
        {
            return poll(client, token);
        }
        let mut line = Vec::new();
        let mut event = Event::default();
        let mut cr = false;
        let mut latest = None;
        let mut first = true;
        for b in BufReader::new(reply.reader).bytes() {
            let b = match b {
                Ok(byte) => byte,
                Err(_) if event.size == 0 => return latest.ok_or(Error::Transport),
                Err(_) => return Err(Error::Response),
            };
            if cr && b == b'\n' {
                cr = false;
                continue;
            }
            cr = b == b'\r';
            event.size += 1;
            if event.size > 1_048_576 {
                return Err(Error::Response);
            }
            if !cr && b != b'\n' {
                line.push(b);
                continue;
            }
            let s = std::str::from_utf8(&line).map_err(|_| Error::Response)?;
            let s = if first {
                s.strip_prefix('\u{feff}').unwrap_or(s)
            } else {
                s
            };
            first = false;
            if s.is_empty() {
                if !event.data.is_empty() {
                    let data = event.data.join("\n");
                    qor_verify_core::parse_strict(data.as_bytes()).map_err(|_| Error::Response)?;
                    let v: Value = serde_json::from_str(&data).map_err(|_| Error::Response)?;
                    if leaks(&v, &token.0) {
                        return Err(Error::Response);
                    }
                    let rows = decode_tasks(data.as_bytes(), token)?;
                    if let Some(id) = event.id {
                        validate(&id, token)?;
                        self.db.execute("INSERT INTO bridge_state VALUES(?,?) ON CONFLICT(seat) DO UPDATE SET last_event_id=excluded.last_event_id",[seat,&id])?;
                    }
                    latest = Some(rows);
                }
                event = Event::default();
            } else {
                event.line(s)
            }
            line.clear();
        }
        if event.size != 0 {
            return Err(Error::Response);
        }
        latest.ok_or(Error::Transport)
    }
}

#[test]
fn retry_limit() {
    let mut e = Event::default();
    e.line("retry: -3");
    assert_eq!(e.retry, None);
    e.line("retry: 80000");
    assert_eq!(e.retry, Some(Duration::from_secs(60)));
}
