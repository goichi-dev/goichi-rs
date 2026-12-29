use std::future::Future;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use worker::js_sys::JSON;
use worker::send::SendFuture;
use worker::wasm_bindgen::JsValue;
use worker::{BatchMessageBuilder, MessageBatch, MessageExt, QueueContentType};

use crate::{Context, Error, Result};

const MAX_MESSAGES: usize = 100;
const MAX_BATCH: usize = 256_000;
/// What Cloudflare counts on top of a message.
const EXTRA: usize = 100;
const MAX_MESSAGE: usize = 128_000 - EXTRA;
const MAX_SAFE: u64 = 1 << 53;

/// A queue of Cloudflare to send messages to, as JSON. `consume` reads them.
///
/// ```toml
/// [[queues.producers]]
/// binding = "JOBS"
/// queue = "my-jobs"
/// ```
///
/// ```ignore
/// Queue::of(&c, "JOBS")?.send(&Job { order: id }).await?;
/// ```
#[derive(Clone, Debug)]
pub struct Queue(worker::Queue);

impl Queue {
    /// The queue that `wrangler.toml` binds to `binding`, for the request of `c`.
    pub fn of(c: &Context, binding: &str) -> Result<Self> {
        Ok(Self::new(c.env()?.queue(binding)?))
    }

    /// A queue outside of a request, such as in a scheduled event.
    pub fn new(queue: worker::Queue) -> Self {
        Self(queue)
    }

    /// Puts one message in the queue. It may have 127,900 bytes of JSON and no integer above 2^53,
    /// which JavaScript would round.
    pub async fn send<T: Serialize + ?Sized>(&self, message: &T) -> Result<()> {
        self.send_all([message]).await
    }

    /// Puts messages in the queue. One that `send` would refuse is an error before anything is
    /// sent. Over 100 messages or 256 KB go in several requests, of which the first can succeed
    /// when a later one fails.
    pub async fn send_all<T: Serialize>(
        &self,
        messages: impl IntoIterator<Item = T>,
    ) -> Result<()> {
        let messages: Vec<String> = messages
            .into_iter()
            .enumerate()
            .map(|(i, message)| {
                text(&message).map_err(|why| Error::internal(format!("queue: message {i}: {why}")))
            })
            .collect::<Result<_>>()?;
        let mut rest = messages.as_slice();
        while !rest.is_empty() {
            let (some, later) = rest.split_at(fitting(rest));
            SendFuture::new(async {
                let bodies = some
                    .iter()
                    .map(|text| JSON::parse(text).map_err(worker::Error::from))
                    .collect::<worker::Result<Vec<JsValue>>>()?;
                let batch = BatchMessageBuilder::new();
                let batch = bodies.into_iter().fold(batch, |batch, body| {
                    let message = worker::RawMessageBuilder::new(body);
                    batch.message(message.build_with_content_type(QueueContentType::Json))
                });
                self.0.send_raw_batch(batch.build()).await
            })
            .await?;
            rest = later;
        }
        Ok(())
    }
}

/// How many of the messages one request takes.
fn fitting(messages: &[String]) -> usize {
    let mut size = 0;
    messages
        .iter()
        .take(MAX_MESSAGES)
        .take_while(|text| {
            size += text.len() + EXTRA;
            size <= MAX_BATCH
        })
        .count()
}

fn text<T: Serialize>(message: &T) -> std::result::Result<String, String> {
    let value = serde_json::to_value(message).map_err(|err| err.to_string())?;
    safe_numbers(&value)?;
    let text = value.to_string();
    if text.len() > MAX_MESSAGE {
        return Err(format!("{} bytes are more than {MAX_MESSAGE}", text.len()));
    }
    Ok(text)
}

/// Refuses the integers JavaScript would change without a word.
fn safe_numbers(value: &Value) -> std::result::Result<(), String> {
    match value {
        Value::Number(n) if !n.is_f64() => {
            let size = n.as_u64().or(n.as_i64().map(i64::unsigned_abs));
            match size {
                Some(size) if size <= MAX_SAFE => Ok(()),
                _ => Err(format!(
                    "the integer {n} does not fit a number of JavaScript, send it as a string"
                )),
            }
        }
        Value::Array(all) => all.iter().try_for_each(safe_numbers),
        Value::Object(all) => all.values().try_for_each(safe_numbers),
        _ => Ok(()),
    }
}

/// A message of a queue, as `consume` hands it out.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Job<T> {
    /// What was sent.
    pub body: T,
    /// The ID Cloudflare gave the message.
    pub id: String,
    /// How often it was delivered, from 1.
    pub attempts: u32,
}

/// Runs `work` for each message of a batch, one after the other.
///
/// An error is logged and has that message alone delivered again, until the `max_retries` of its
/// queue; so is a message that is not what `work` takes. A message can arrive twice, so work that must not be
/// done twice has to look at its ID or at what it holds.
///
/// ```ignore
/// #[event(queue)]
/// async fn queue(batch: MessageBatch<()>, env: Env, _: worker::Context) -> worker::Result<()> {
///     match batch.queue().as_str() {
///         "my-mails" => workers::consume(&batch, |job: Job<Mail>| mail(env.clone(), job)).await,
///         _ => workers::consume(&batch, |job: Job<Order>| order(env.clone(), job)).await,
///     }
///     Ok(())
/// }
/// ```
///
/// The event needs the feature `queue` of the crate `worker`. The type of its batch does not matter.
pub async fn consume<M, T, F, W>(batch: &MessageBatch<M>, mut work: F)
where
    T: DeserializeOwned,
    F: FnMut(Job<T>) -> W,
    W: Future<Output = Result<()>>,
{
    for message in batch.raw_iter() {
        let id = message.id();
        let done = match read(&message.body()) {
            Ok(body) => {
                work(Job {
                    body,
                    id: id.clone(),
                    attempts: message.attempts(),
                })
                .await
            }
            Err(err) => Err(err),
        };
        match done {
            Ok(()) => message.ack(),
            Err(err) => {
                worker::console_error!("goichi: message {id} of queue {}: {err}", batch.queue());
                message.retry();
            }
        }
    }
}

fn read<T: DeserializeOwned>(body: &JsValue) -> Result<T> {
    let text = JSON::stringify(body).map_err(worker::Error::from)?;
    let text = text.as_string().unwrap_or_else(|| "null".into());
    serde_json::from_str(&text).map_err(|err| Error::internal(err.to_string()))
}
