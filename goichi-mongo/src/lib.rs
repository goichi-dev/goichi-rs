#![doc = include_str!("../README.md")]

use std::sync::Arc;
use std::time::Duration;

use goichi::middleware::{RejectedRecords, RequestLogWriter, RequestRecord};
use goichi::{BoxError, BoxFuture};
pub use mongodb;
use mongodb::bson::spec::BinarySubtype;
use mongodb::bson::{Binary, DateTime, Document, RawDocumentBuf, doc};
use mongodb::error::{Error, ErrorKind};
use mongodb::options::IndexOptions;
use mongodb::{Collection, IndexModel};

const MAX_DOCUMENT: usize = 16 << 20;
const DUPLICATE: i32 = 11000;
const OPTIONS_CONFLICT: i32 = 85;

/// Writes the records of `goichi::middleware::RequestLog` to a collection.
///
/// Each record is one document. Its `_id` is the ID of the record, so a batch that is written again
/// after a lost answer or a failover leaves no doubles. Bodies are stored as text, never as
/// documents: what a client sent does not become a field or an operator in the database.
#[derive(Clone, Debug)]
pub struct Writer {
    coll: Collection<Document>,
}

impl Writer {
    /// A writer that adds to `coll`, with its write concern.
    pub fn new(coll: Collection<Document>) -> Self {
        Self { coll }
    }

    /// Has MongoDB delete records older than `age`, through an index on `time` that this creates, or
    /// changes when it has another age. Call it once at the start of the app. MongoDB looks for
    /// them once a minute.
    pub async fn keep_for(&self, age: Duration) -> Result<(), Error> {
        let seconds = i32::try_from(age.as_secs()).unwrap_or(0);
        if seconds < 1 {
            return Err(Error::custom(format!("records cannot be kept for {age:?}")));
        }
        let name = format!("{}_time_idx", self.coll.name());
        let options = IndexOptions::builder()
            .name(name.clone())
            .expire_after(Duration::from_secs(seconds as u64))
            .build();
        let index = IndexModel::builder()
            .keys(doc! { "time": 1 })
            .options(options)
            .build();
        match self.coll.create_index(index).await {
            Err(e) if code(&e) == Some(OPTIONS_CONFLICT) => {
                let db = self.coll.client().database(&self.coll.namespace().db);
                db.run_command(doc! {
                    "collMod": self.coll.name(),
                    "index": { "name": name, "expireAfterSeconds": seconds },
                })
                .await?;
                Ok(())
            }
            done => done.map(|_| ()),
        }
    }

    async fn insert(&self, records: &[RequestRecord]) -> Result<(), BoxError> {
        let mut refused = Refused::default();
        let mut docs = Vec::with_capacity(records.len());
        for r in records {
            match encode(r) {
                Ok(doc) => docs.push(doc),
                Err(e) => refused.add(e.to_string()),
            }
        }
        if !docs.is_empty() {
            let coll = self.coll.clone_with_type::<RawDocumentBuf>();
            if let Err(e) = coll.insert_many(&docs).ordered(false).await {
                let ErrorKind::InsertMany(failed) = e.kind.as_ref() else {
                    return Err(e.into());
                };
                if failed.write_concern_error.is_some() {
                    return Err(e.into());
                }
                let Some(errors) = &failed.write_errors else {
                    return Err(e.into());
                };
                for e in errors {
                    // Another unique index of the collection names itself here.
                    let there = e.code == DUPLICATE && e.message.contains("index: _id_ ");
                    if !there {
                        refused.add(e.message.clone());
                    }
                }
            }
        }
        refused.done()
    }
}

impl RequestLogWriter for Writer {
    fn write(&self, records: Arc<[RequestRecord]>) -> BoxFuture<Result<(), BoxError>> {
        let this = self.clone();
        Box::pin(async move { this.insert(&records).await })
    }
}

#[derive(Default)]
struct Refused {
    count: usize,
    reason: String,
}

impl Refused {
    fn add(&mut self, reason: String) {
        self.count += 1;
        self.reason = reason;
    }

    fn done(self) -> Result<(), BoxError> {
        if self.count == 0 {
            return Ok(());
        }
        Err(RejectedRecords {
            count: self.count,
            reason: self.reason,
        }
        .into())
    }
}

fn code(e: &Error) -> Option<i32> {
    match e.kind.as_ref() {
        ErrorKind::Command(e) => Some(e.code),
        _ => None,
    }
}

fn encode(r: &RequestRecord) -> Result<RawDocumentBuf, BoxError> {
    let mut d = doc! {
        "_id": Binary { subtype: BinarySubtype::Uuid, bytes: r.id.to_vec() },
        "time": DateTime::from_system_time(r.time),
        "duration_ms": r.duration.as_micros() as f64 / 1000.0,
        "method": &r.method,
        "path": &r.path,
        "status": i32::from(r.status),
    };
    let texts = [
        ("query", &r.query),
        ("route", &r.route),
        ("user_agent", &r.user_agent),
        ("request_id", &r.request_id),
    ];
    for (name, text) in texts {
        if let Some(text) = text {
            d.insert(name, text);
        }
    }
    if let Some(ip) = r.ip {
        d.insert("ip", ip.to_string());
    }
    let sizes = [
        ("request_bytes", r.request_bytes),
        ("response_bytes", r.response_bytes),
    ];
    for (name, size) in sizes {
        d.insert(
            name,
            size.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX)),
        );
    }
    let bodies = [
        ("request_body", "request_body_cut", &r.request_body),
        ("response_body", "response_body_cut", &r.response_body),
    ];
    for (name, cut, body) in bodies {
        if let Some(body) = body {
            d.insert(name, &body.text);
            if body.cut {
                d.insert(cut, true);
            }
        }
    }
    if !r.notes.is_empty() {
        let mut fields = Document::new();
        for (k, v) in &r.notes {
            fields.insert(k, v);
        }
        d.insert("fields", fields);
    }
    let raw = RawDocumentBuf::try_from(&d)?;
    let size = raw.as_bytes().len();
    if size > MAX_DOCUMENT {
        return Err(format!("a record of {size} bytes is larger than a document can be").into());
    }
    Ok(raw)
}
