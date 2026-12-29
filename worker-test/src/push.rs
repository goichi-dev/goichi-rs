//! Web Push, the same from a port and from a Worker.

use std::time::Duration;

use goichi::webpush::{Config, Error, Message, Sender, Subscription, Urgency};
use goichi::{App, Context, Response, Result};
use serde::Deserialize;

pub const KEY: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";

#[derive(Deserialize)]
struct Push {
    to: Subscription,
    body: String,
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default)]
    topic: Option<String>,
    #[serde(default)]
    times: Option<usize>,
}

async fn push(sender: Sender, mut c: Context) -> Result<Response> {
    let push: Push = c.bind_json().await?;
    let mut message = Message::new(push.body).urgency(Urgency::High);
    if let Some(ttl) = push.ttl {
        message = message.ttl(Duration::from_secs(ttl));
    }
    if let Some(topic) = push.topic {
        message = message.topic(topic);
    }
    let mut said = Ok(());
    for _ in 0..push.times.unwrap_or(1) {
        said = sender.send(&push.to, &message).await;
    }
    c.text(match said {
        Ok(()) => "sent".to_owned(),
        Err(Error::Gone) => "gone".to_owned(),
        Err(Error::Refused { status, reason }) => format!("refused {status} {reason}"),
        Err(err) => format!("error {err}"),
    })
}

pub fn routes(app: &mut App) {
    let sender = Sender::new(Config {
        private_key: KEY.into(),
        subject: "mailto:admin@example.com".into(),
        allow_networks: vec!["127.0.0.1/32".into()],
        ..Config::default()
    })
    .expect("a valid key");
    app.post("/push", move |c: Context| push(sender.clone(), c));
}
