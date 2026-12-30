use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hyper::HeaderMap;
use hyper::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderName, USER_AGENT};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::forwarded::{Cidr, client_ip};
use crate::middleware::call_store;
use crate::middleware::masked::{KeptBody, SecretNames};
use crate::{BoxError, BoxFuture, Context, Middleware, Next, Response, Result};

const MAX_BODY: usize = 64 << 10;
const MAX_BYTES: usize = 16 << 20;
const BATCH_SIZE: usize = 500;
const FLUSH_EVERY: Duration = Duration::from_secs(1);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const REPORT_EVERY: Duration = Duration::from_secs(60);
const MAX_TEXT: usize = 4 << 10;
const MAX_ERROR: usize = 500;
const MAX_NOTES: usize = 64;
const LEFT: u16 = 499;
const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

type SkipFn = dyn Fn(&Context) -> bool + Send + Sync;

/// What `RequestLog` keeps of one request.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RequestRecord {
    /// A UUID of version 7, the same each time the record is written: a writer that uses it as the
    /// key can write a batch again without doubles.
    pub id: [u8; 16],
    /// When the request came in.
    pub time: SystemTime,
    /// The time until the answer was ready to be sent.
    pub duration: Duration,
    /// The method of the request.
    pub method: String,
    /// The path as it was sent, masked where a parameter of the route has a secret name, as in
    /// `/reset/:token`.
    pub path: String,
    /// The query string, with the values of secret names masked.
    pub query: Option<String>,
    /// The path of the route that took it, such as `/users/:id`.
    pub route: Option<String>,
    /// The status of the answer, or `499` when the client left before there was one.
    pub status: u16,
    /// The address of the client; see `RequestLog::trusted_proxies`.
    pub ip: Option<IpAddr>,
    /// The `User-Agent` header.
    pub user_agent: Option<String>,
    /// The `X-Request-ID` of the answer, as `RequestId` sets it.
    pub request_id: Option<String>,
    /// The size of the body that was sent, when it is known.
    pub request_bytes: Option<u64>,
    /// The size of the body of the answer, unless it is a stream.
    pub response_bytes: Option<u64>,
    /// With `RequestLog::bodies`, the body the handler read.
    pub request_body: Option<KeptBody>,
    /// With `RequestLog::bodies`, the body of the answer.
    pub response_body: Option<KeptBody>,
    /// What the app added with `RequestLog::note`.
    pub notes: Vec<(String, String)>,
}

impl RequestRecord {
    fn size(&self) -> usize {
        let text = |t: &Option<String>| t.as_ref().map_or(0, String::len);
        let body = |b: &Option<KeptBody>| b.as_ref().map_or(0, |b| b.text.len());
        let notes = self.notes.iter().map(|(k, v)| 64 + k.len() + v.len());
        512 + self.method.len()
            + self.path.len()
            + text(&self.query)
            + text(&self.route)
            + text(&self.user_agent)
            + text(&self.request_id)
            + body(&self.request_body)
            + body(&self.response_body)
            + notes.sum::<usize>()
    }
}

/// Stores the records of `RequestLog`, as the crate `goichi-mongo` does in MongoDB.
///
/// It is called for one batch after another. After an error, or without an answer within
/// `RequestLog::write_timeout`, the same batch comes again until it is written, so a record can
/// arrive twice, with the same ID. Return `RejectedRecords` for records that would fail each time.
pub trait RequestLogWriter: Send + Sync + 'static {
    /// Stores the records of a batch.
    fn write(&self, records: Arc<[RequestRecord]>) -> BoxFuture<Result<(), BoxError>>;
}

/// The error of a `RequestLogWriter` that stored a batch but for some records, which are not
/// written again.
#[derive(Clone, Debug)]
pub struct RejectedRecords {
    /// How many were not stored.
    pub count: usize,
    /// Why, for the log.
    pub reason: String,
}

impl fmt::Display for RejectedRecords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} records rejected: {}", self.count, self.reason)
    }
}

impl std::error::Error for RejectedRecords {}

/// What became of the records of a `RequestLog`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestLogStats {
    /// Records that were stored.
    pub written: u64,
    /// Records that are lost: they did not fit, were refused, or were left when the log closed.
    pub dropped: u64,
    /// Records in memory.
    pub waiting: usize,
    /// About how much memory those take.
    pub waiting_bytes: usize,
}

/// Hands a record of every request to a `RequestLogWriter`, in batches and behind the answers.
///
/// A request never waits for it. Records wait in a queue bounded by its size, `max_bytes`; while
/// it is full, because the writer is away, new ones are dropped, counted in `stats` and reported
/// on standard error once a minute. The values of secret names are masked, and headers are not
/// kept.
///
/// Wrap it around what may answer a request itself, such as `Jwt`, so that those are kept too, and
/// inside `Compress`, or the bodies it sees are compressed. A client that leaves before the answer
/// is recorded with the status `499`. A Worker has no place for its queue: there it does not exist.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use goichi::{App, BoxError, BoxFuture};
/// use goichi::middleware::{RequestLog, RequestLogWriter, RequestRecord};
///
/// struct Print;
///
/// impl RequestLogWriter for Print {
///     fn write(&self, records: Arc<[RequestRecord]>) -> BoxFuture<Result<(), BoxError>> {
///         Box::pin(async move {
///             for r in records.iter() {
///                 println!("{} {} {}", r.method, r.path, r.status);
///             }
///             Ok(())
///         })
///     }
/// }
///
/// # async fn run() -> std::io::Result<()> {
/// let requests = RequestLog::new(Print).skip_paths(["/healthz"]);
/// let mut app = App::new();
/// app.wrap(requests.clone());
/// app.listen(":3000").await?;
/// requests.close().await;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RequestLog {
    conf: Arc<Conf>,
    queue: Arc<Queue>,
    _open: Arc<Open>,
}

#[derive(Clone)]
struct Conf {
    writer: Arc<dyn RequestLogWriter>,
    bodies: bool,
    max_body: usize,
    secrets: SecretNames,
    trusted: Vec<Cidr>,
    skip_paths: Vec<String>,
    skip: Option<Arc<SkipFn>>,
    max_bytes: usize,
    batch_size: usize,
    flush_every: Duration,
    write_timeout: Duration,
    close_timeout: Duration,
}

struct Queue {
    state: Mutex<State>,
    wake: Notify,
    closing: watch::Sender<bool>,
    close: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct State {
    records: VecDeque<RequestRecord>,
    since: Option<Instant>,
    stats: RequestLogStats,
    reported: u64,
    report_at: Option<Instant>,
    error: Option<String>,
    task: Option<JoinHandle<()>>,
}

/// Ends the task when the app and every other holder of the log are gone.
struct Open(Arc<Queue>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.closing.send_replace(true);
        self.0.wake.notify_one();
    }
}

impl fmt::Debug for RequestLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestLog")
            .field("bodies", &self.conf.bodies)
            .field("max_bytes", &self.conf.max_bytes)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl RequestLog {
    /// A log that hands its records to `writer`. The first request starts its task.
    pub fn new(writer: impl RequestLogWriter) -> Self {
        let queue = Arc::new(Queue {
            state: Mutex::default(),
            wake: Notify::new(),
            closing: watch::Sender::new(false),
            close: tokio::sync::Mutex::new(()),
        });
        Self {
            conf: Arc::new(Conf {
                writer: Arc::new(writer),
                bodies: false,
                max_body: MAX_BODY,
                secrets: SecretNames::default(),
                trusted: Vec::new(),
                skip_paths: Vec::new(),
                skip: None,
                max_bytes: MAX_BYTES,
                batch_size: BATCH_SIZE,
                flush_every: FLUSH_EVERY,
                write_timeout: WRITE_TIMEOUT,
                close_timeout: CLOSE_TIMEOUT,
            }),
            _open: Arc::new(Open(queue.clone())),
            queue,
        }
    }

    fn with(mut self, change: impl FnOnce(&mut Conf)) -> Self {
        change(Arc::make_mut(&mut self.conf));
        self
    }

    /// Keeps the bodies of requests and answers too: JSON and URL-encoded forms that were read or
    /// built as a whole. They often hold personal data: name what must not be stored in `secrets`, and see
    /// to who can read the log. A secret inside a text, such as a password written into a GraphQL
    /// query, is not seen: `skip` those requests, or send variables.
    pub fn bodies(self, on: bool) -> Self {
        self.with(|c| c.bodies = on)
    }

    /// The longest body kept, 64 KiB by default. The rest is cut.
    pub fn max_body(self, bytes: usize) -> Self {
        self.with(|c| c.max_body = bytes)
    }

    /// Names of JSON members, form fields, query and route parameters whose values are never kept,
    /// besides those that are always masked, such as `password`, `access_token` and `api_key`.
    /// Upper and lower case, `_` and `-` make no difference.
    pub fn secrets<I, S>(self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let names = SecretNames::new(names);
        self.with(|c| c.secrets = names)
    }

    /// The reverse proxies, as addresses or CIDR ranges, whose `X-Forwarded-For` header is
    /// believed when the client's address is recorded.
    ///
    /// # Panics
    ///
    /// Panics on an entry that is neither.
    pub fn trusted_proxies<I, S>(self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let trusted = proxies
            .into_iter()
            .map(|p| {
                let p = p.as_ref();
                Cidr::parse(p).unwrap_or_else(|| panic!("RequestLog: invalid trusted proxy {p:?}"))
            })
            .collect();
        self.with(|c| c.trusted = trusted)
    }

    /// Leaves requests for these paths out of the log, such as `/healthz`.
    pub fn skip_paths<I, S>(self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let paths = paths.into_iter().map(Into::into).collect();
        self.with(|c| c.skip_paths = paths)
    }

    /// Leaves a request out of the log when `skip` returns `true`. It is asked before the handler
    /// runs.
    pub fn skip(self, skip: impl Fn(&Context) -> bool + Send + Sync + 'static) -> Self {
        self.with(|c| c.skip = Some(Arc::new(skip)))
    }

    /// The memory for records that wait, 16 MiB by default.
    pub fn max_bytes(self, bytes: usize) -> Self {
        self.with(|c| c.max_bytes = bytes)
    }

    /// The most records in one call of the writer, 500 by default.
    pub fn batch_size(self, records: usize) -> Self {
        self.with(|c| c.batch_size = records.max(1))
    }

    /// How long a record waits for others, one second by default.
    pub fn flush_every(self, time: Duration) -> Self {
        self.with(|c| c.flush_every = time)
    }

    /// The time for one call of the writer, 10 seconds by default.
    pub fn write_timeout(self, time: Duration) -> Self {
        self.with(|c| c.write_timeout = time)
    }

    /// How long `close` goes on writing, 5 seconds by default.
    pub fn close_timeout(self, time: Duration) -> Self {
        self.with(|c| c.close_timeout = time)
    }

    /// Adds a value of the app to the record of this request, such as the user, from a handler or
    /// from middleware inside the log. Without a log it does nothing.
    pub fn note(c: &Context, name: impl Into<String>, value: impl Into<String>) {
        if let Some(trace) = c.get::<Traced>() {
            let mut notes = lock(&trace.0.notes);
            if notes.len() < MAX_NOTES {
                notes.push((name.into(), value.into()));
            }
        }
    }

    /// What became of the records so far.
    pub fn stats(&self) -> RequestLogStats {
        lock(&self.queue.state).stats
    }

    /// Writes the records that wait, for `close_timeout` at most, and ends the log. Call it when
    /// `App::listen` has returned. What is still left then is dropped, and standard error says how
    /// many. Records that come later are dropped.
    pub async fn close(&self) {
        let _one_at_a_time = self.queue.close.lock().await;
        self.queue.closing.send_replace(true);
        self.queue.wake.notify_one();
        let task = lock(&self.queue.state).task.take();
        if let Some(mut task) = task
            && tokio::time::timeout(self.conf.close_timeout, &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
        let mut state = lock(&self.queue.state);
        state.records = VecDeque::new();
        state.stats.dropped += state.stats.waiting as u64;
        state.stats.waiting = 0;
        state.stats.waiting_bytes = 0;
        state.report_at = None;
        report(state);
    }

    fn add(&self, record: RequestRecord) {
        let size = record.size();
        let mut state = lock(&self.queue.state);
        if *self.queue.closing.borrow() || state.stats.waiting_bytes + size > self.conf.max_bytes {
            state.stats.dropped += 1;
            return report(state);
        }
        state.records.push_back(record);
        state.stats.waiting += 1;
        state.stats.waiting_bytes += size;
        if state.task.is_none() {
            let task = run(self.queue.clone(), self.conf.clone());
            state.task = Some(tokio::spawn(task));
        }
        let waiting = state.records.len();
        if waiting == 1 {
            state.since = Some(Instant::now());
        }
        drop(state);
        if waiting == 1 || waiting == self.conf.batch_size {
            self.queue.wake.notify_one();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Tells standard error about records that were dropped and about a writer that fails, once a
/// minute.
fn report(mut state: MutexGuard<'_, State>) {
    let dropped = state.stats.dropped - state.reported;
    let failing = state.error.is_some() && state.stats.waiting > 0;
    let now = Instant::now();
    if dropped == 0 && !failing || state.report_at.is_some_and(|at| now < at) {
        return;
    }
    state.reported = state.stats.dropped;
    state.report_at = Some(now + REPORT_EVERY);
    let waiting = state.stats.waiting;
    let error = state.error.clone();
    drop(state);
    let error = error.unwrap_or_else(|| "more came than could be written".to_owned());
    crate::rt::log_line!(
        "[goichi] request log: {dropped} records dropped, {waiting} wait: {error}"
    );
}

enum Turn {
    Write(Arc<[RequestRecord]>),
    WaitUntil(Instant),
    Wait,
    End,
}

impl Queue {
    fn turn(&self, conf: &Conf) -> Turn {
        let closing = *self.closing.borrow();
        let mut state = lock(&self.state);
        let full = state.records.len() >= conf.batch_size;
        match state.since.map(|at| at + conf.flush_every) {
            Some(due) if !full && !closing && due > Instant::now() => Turn::WaitUntil(due),
            Some(_) => {
                let n = state.records.len().min(conf.batch_size);
                let batch = state.records.drain(..n).collect();
                if state.records.is_empty() {
                    state.records = VecDeque::new();
                    state.since = None;
                } else {
                    state.since = Some(Instant::now());
                }
                Turn::Write(batch)
            }
            None if closing => Turn::End,
            None => Turn::Wait,
        }
    }

    /// Counts what came of a batch, and says whether it is over with it.
    fn settle(&self, batch: &[RequestRecord], result: Result<(), BoxError>) -> bool {
        let rejected = match &result {
            Ok(()) => Some(0),
            Err(e) => e.downcast_ref::<RejectedRecords>().map(|r| r.count),
        };
        let mut state = lock(&self.state);
        state.error = result.err().map(|e| short_error(&e.to_string()));
        if let Some(rejected) = rejected {
            let rejected = rejected.min(batch.len());
            state.stats.waiting -= batch.len();
            state.stats.waiting_bytes -= batch.iter().map(RequestRecord::size).sum::<usize>();
            state.stats.written += (batch.len() - rejected) as u64;
            state.stats.dropped += rejected as u64;
        }
        report(state);
        rejected.is_some()
    }
}

async fn run(queue: Arc<Queue>, conf: Arc<Conf>) {
    loop {
        match queue.turn(&conf) {
            Turn::Write(batch) => write(&queue, &conf, batch).await,
            Turn::Wait => queue.wake.notified().await,
            Turn::WaitUntil(due) => {
                let _ = tokio::time::timeout_at(due, queue.wake.notified()).await;
            }
            Turn::End => return,
        }
    }
}

async fn write(queue: &Queue, conf: &Conf, batch: Arc<[RequestRecord]>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let result = call_store(conf.write_timeout, || conf.writer.write(batch.clone())).await;
        if queue.settle(&batch, result) {
            return;
        }
        // Once the log closes, the next try comes sooner.
        let mut closing = queue.closing.subscribe();
        if tokio::time::timeout(backoff, closing.wait_for(|c| *c))
            .await
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

fn short_error(text: &str) -> String {
    text.chars()
        .take(MAX_ERROR)
        .flat_map(|c| {
            let steers = c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
            let plain = (!steers).then_some(c);
            plain
                .into_iter()
                .chain(steers.then(|| c.escape_default()).into_iter().flatten())
        })
        .collect()
}

/// What the parts of a request tell its record, while the log does not have the `Context`.
#[derive(Default)]
struct Trace {
    body: OnceLock<Bytes>,
    notes: Mutex<Vec<(String, String)>>,
}

#[derive(Clone)]
pub(crate) struct Traced(Arc<Trace>);

impl Traced {
    pub(crate) fn read(&self, body: &Bytes) {
        let _ = self.0.body.set(body.clone());
    }
}

/// A record that is still open. Dropped with its request, it says that the client left.
struct Entry {
    log: RequestLog,
    start: Instant,
    content_type: String,
    encoded: bool,
    trace: Traced,
    record: Option<RequestRecord>,
}

impl Entry {
    fn end(&mut self, res: Option<&Response>) {
        let Some(mut r) = self.record.take() else {
            return;
        };
        let conf = &self.log.conf;
        r.duration = self.start.elapsed();
        if let Some(body) = self.trace.0.body.get() {
            r.request_bytes = Some(body.len() as u64);
            if conf.bodies && !self.encoded {
                r.request_body = conf.secrets.body(&self.content_type, body, conf.max_body);
            }
        }
        r.notes = std::mem::take(&mut *lock(&self.trace.0.notes));
        if let Some(res) = res {
            r.status = res.status().as_u16();
            r.request_id = text(res.headers(), &REQUEST_ID);
            if let Some(body) = res.body().buffered() {
                r.response_bytes = Some(body.len() as u64);
                if conf.bodies && !res.headers().contains_key(CONTENT_ENCODING) {
                    let content_type = text(res.headers(), &CONTENT_TYPE).unwrap_or_default();
                    r.response_body = conf.secrets.body(&content_type, &body, conf.max_body);
                }
            }
        }
        self.log.add(r);
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.end(None);
    }
}

fn text(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let value = headers.get(name)?.as_bytes();
    let value = String::from_utf8_lossy(&value[..value.len().min(MAX_TEXT)]);
    Some(value.into_owned())
}

/// The start of a text, in memory of its own: a `String` that is truncated keeps all it had.
fn short(text: &str) -> String {
    let mut end = text.len().min(MAX_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn new_id() -> [u8; 16] {
    let mut id = [0; 16];
    let _ = getrandom::fill(&mut id[6..]);
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    id[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    id[6] = id[6] & 0x0f | 0x70;
    id[8] = id[8] & 0x3f | 0x80;
    id
}

impl Middleware for RequestLog {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let conf = &self.conf;
        if conf.skip_paths.iter().any(|p| p == c.path())
            || conf.skip.as_ref().is_some_and(|skip| skip(&c))
        {
            return Box::pin(async move { Ok(next.run(c).await) });
        }
        let route = c.route().map(|r| r.path().to_owned());
        let query = c.uri().query().filter(|q| !q.is_empty());
        let trace = Traced(Arc::default());
        let mut entry = Entry {
            log: self.clone(),
            start: Instant::now(),
            content_type: text(c.headers(), &CONTENT_TYPE).unwrap_or_default(),
            encoded: c.headers().contains_key(CONTENT_ENCODING),
            trace: trace.clone(),
            record: Some(RequestRecord {
                id: new_id(),
                time: SystemTime::now(),
                duration: Duration::ZERO,
                method: short(c.method().as_str()),
                path: short(&conf.secrets.path(c.path(), route.as_deref())),
                query: query.map(|q| conf.secrets.form(q, MAX_TEXT).text),
                route,
                status: LEFT,
                ip: c
                    .remote_addr()
                    .map(|peer| client_ip(Some(peer), c.headers(), &conf.trusted)),
                user_agent: text(c.headers(), &USER_AGENT),
                request_id: None,
                request_bytes: c.body_size(),
                response_bytes: None,
                request_body: None,
                response_body: None,
                notes: Vec::new(),
            }),
        };
        c.trace(trace);
        Box::pin(async move {
            let res = next.run(c).await;
            entry.end(Some(&res));
            Ok(res)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_text_does_not_keep_its_memory() {
        let kept = short(&"ก".repeat(100_000));
        assert_eq!(kept.len(), MAX_TEXT - MAX_TEXT % 3);
        assert!(kept.capacity() <= MAX_TEXT, "{}", kept.capacity());
    }
}
