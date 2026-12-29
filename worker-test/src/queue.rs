use goichi::workers::{self, Job, Queue};
use goichi::{App, Context, Error, Response, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::{Env, MessageBatch, event};

use crate::worker_app::note;

#[derive(Serialize, Deserialize)]
struct Task {
    name: String,
    fails: u32,
}

async fn send(mut c: Context) -> Result<Response> {
    let tasks: Vec<Task> = c.bind_json().await?;
    Queue::of(&c, "JOBS")?.send_all(tasks).await?;
    c.no_content()
}

/// What a queue takes and what it refuses.
async fn edges(c: Context) -> Result<Response> {
    let other = Queue::of(&c, "OTHER")?;
    let largest = "x".repeat(127_898);
    let mut said = Vec::new();
    for message in [
        json!(largest),
        json!(format!("{largest}x")),
        json!({ "a": [1_u64 << 53, -(1_i64 << 53), 1.5, 1e300] }),
        json!({ "a": [(1_u64 << 53) + 1] }),
        json!([-(1_i64 << 53) - 1]),
        json!(u64::MAX),
        Value::Null,
    ] {
        said.push(other.send(&message).await.is_ok());
    }
    other.send_all::<Value>([]).await?;
    other
        .send_all((0..250).map(|i| json!({ "many": i })))
        .await?;
    other.send_all((0..5).map(|_| "y".repeat(100_000))).await?;
    let partly = [json!({ "never": 1 }), json!(u64::MAX)];
    said.push(other.send_all(partly).await.is_ok());
    let missing = Queue::of(&c, "NO_SUCH_BINDING").is_err();
    c.json(&json!([said, missing]))
}

async fn tell(env: &Env, text: String) -> Result<()> {
    let text: String = text.bytes().map(|b| format!("%{b:02X}")).collect();
    note(&env.var("UPSTREAM")?.to_string(), &text).await;
    Ok(())
}

async fn task(env: Env, job: Job<Task>) -> Result<()> {
    tell(&env, format!("jobs-{}-{}", job.body.name, job.attempts)).await?;
    if job.attempts <= job.body.fails {
        return Err(Error::internal(format!("task {} failed", job.body.name)));
    }
    Ok(())
}

async fn other(env: Env, job: Job<Value>) -> Result<()> {
    let text = match &job.body {
        Value::String(s) if s.len() > 100 => format!("text-{}", s.len()),
        body => body.to_string().replace(['{', '}', '"', ':', '[', ']'], ""),
    };
    tell(&env, format!("other-{text}")).await
}

pub fn routes(app: &mut App) {
    app.post("/worker/queue", send)
        .get("/worker/queue/edges", edges)
        .post("/worker/queue/typed", |c: Context| async move {
            Queue::of(&c, "JOBS")?.send("not a task").await?;
            c.no_content()
        });
}

/// `goichi-rs-jobs` holds tasks, the other queue anything.
#[event(queue)]
async fn queue(batch: MessageBatch<()>, env: Env, _: worker::Context) -> worker::Result<()> {
    match batch.queue().as_str() {
        "goichi-rs-jobs" => workers::consume(&batch, |job| task(env.clone(), job)).await,
        _ => workers::consume(&batch, |job| other(env.clone(), job)).await,
    }
    Ok(())
}
