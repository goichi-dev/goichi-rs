mod common;

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use goichi::middleware::{Webhook, WebhookScheme};
use goichi::{App, Context};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const BODY: &str = r#"{"event":"charge.succeeded","amount":1000,"note":"ทดสอบ"}"#;
const SCHEMES: [&str; 5] = ["standard", "github", "stripe", "slack", "line"];

fn mac(key: &[u8], parts: &[&str]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p.as_bytes());
    }
    m.finalize().into_bytes().to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Signs `body` the way each sender documents it, written apart from goichi.
fn sign(scheme: &str, secret: &str, body: &str, ts: i64) -> Vec<(String, String)> {
    let t = ts.to_string();
    let pairs: Vec<(&str, String)> = match scheme {
        "github" => vec![(
            "X-Hub-Signature-256",
            format!("sha256={}", hex(&mac(secret.as_bytes(), &[body]))),
        )],
        "stripe" => vec![(
            "Stripe-Signature",
            format!(
                "t={t},v1={}",
                hex(&mac(secret.as_bytes(), &[&t, ".", body]))
            ),
        )],
        "slack" => vec![
            ("X-Slack-Request-Timestamp", t.clone()),
            (
                "X-Slack-Signature",
                format!(
                    "v0={}",
                    hex(&mac(secret.as_bytes(), &["v0:", &t, ":", body]))
                ),
            ),
        ],
        "line" => vec![(
            "x-line-signature",
            STANDARD.encode(mac(secret.as_bytes(), &[body])),
        )],
        "standard" => {
            let key = match secret.strip_prefix("whsec_") {
                Some(rest) => STANDARD.decode(rest).unwrap(),
                None => secret.as_bytes().to_vec(),
            };
            let id = format!("msg_{}", ts % 100_000);
            let sig = STANDARD.encode(mac(&key, &[&id, ".", &t, ".", body]));
            vec![
                ("webhook-id", id),
                ("webhook-timestamp", t),
                ("webhook-signature", format!("v1,{sig}")),
            ]
        }
        _ => unreachable!(),
    };
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

fn scheme(name: &str) -> WebhookScheme {
    match name {
        "github" => WebhookScheme::github(),
        "stripe" => WebhookScheme::stripe(),
        "slack" => WebhookScheme::slack(),
        "line" => WebhookScheme::line(),
        _ => WebhookScheme::standard(),
    }
}

async fn server(webhook: Webhook) -> SocketAddr {
    let mut app = App::new();
    app.post("/hook", |mut c: Context| async move {
        let body = c.body().await?;
        c.text(format!("handled {}", String::from_utf8_lossy(&body)))
    })
    .wrap(webhook);
    common::start(app).await
}

async fn post(addr: SocketAddr, headers: &[(String, String)], body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST /hook HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let status = raw.split(' ').nth(1).unwrap().parse().unwrap();
    let body = raw.split_once("\r\n\r\n").unwrap().1.to_owned();
    if status == 401 {
        assert_eq!(body, r#"{"error":"invalid webhook signature"}"#);
    }
    (status, body)
}

#[tokio::test]
async fn every_scheme_accepts_only_its_own_signature() {
    for name in SCHEMES {
        let one = server(Webhook::new(["s3cret"]).scheme(scheme(name))).await;
        let two = server(Webhook::new(["old", "s3cret"]).scheme(scheme(name))).await;
        let other = server(Webhook::new(["other"]).scheme(scheme(name))).await;
        let h = sign(name, "s3cret", BODY, now());

        let (status, body) = post(one, &h, BODY).await;
        assert_eq!(status, 200, "{name}: a valid signature");
        assert_eq!(
            body,
            format!("handled {BODY}"),
            "{name}: the handler reads the body"
        );
        assert_eq!(
            post(two, &h, BODY).await.0,
            200,
            "{name}: the second of two secrets"
        );
        assert_eq!(post(other, &h, BODY).await.0, 401, "{name}: another secret");
        assert_eq!(
            post(one, &h, &format!("{BODY} ")).await.0,
            401,
            "{name}: a changed body"
        );
        assert_eq!(post(one, &[], BODY).await.0, 401, "{name}: no signature");
        for i in 0..h.len() {
            let mut without = h.clone();
            let removed = without.remove(i);
            assert_eq!(
                post(one, &without, BODY).await.0,
                401,
                "{name}: without {}",
                removed.0
            );
            let mut twice = h.clone();
            twice.push(removed.clone());
            assert_eq!(
                post(one, &twice, BODY).await.0,
                401,
                "{name}: {} twice",
                removed.0
            );
        }
        for theirs in SCHEMES.iter().filter(|s| **s != name) {
            let (status, _) = post(one, &sign(theirs, "s3cret", BODY, now()), BODY).await;
            assert_eq!(status, 401, "a {theirs} signature passed as {name}");
        }
    }
}

#[tokio::test]
async fn timestamps_outside_the_tolerance_are_refused() {
    for name in SCHEMES {
        let addr = server(Webhook::new(["s3cret"]).scheme(scheme(name))).await;
        let timestamped = matches!(name, "standard" | "stripe" | "slack");
        for (offset, inside) in [(-360, false), (360, false), (-240, true), (240, true)] {
            let (status, _) = post(addr, &sign(name, "s3cret", BODY, now() + offset), BODY).await;
            let want = if inside || !timestamped { 200 } else { 401 };
            assert_eq!(status, want, "{name} signed {offset} s away");
        }
    }
    let narrow = server(
        Webhook::new(["s3cret"])
            .scheme(WebhookScheme::slack())
            .tolerance(Duration::from_secs(30)),
    )
    .await;
    assert_eq!(
        post(narrow, &sign("slack", "s3cret", BODY, now() - 60), BODY)
            .await
            .0,
        401
    );
    assert_eq!(
        post(narrow, &sign("slack", "s3cret", BODY, now() - 10), BODY)
            .await
            .0,
        200
    );
    let wide = server(
        Webhook::new(["s3cret"])
            .scheme(WebhookScheme::slack())
            .tolerance(Duration::from_secs(3600)),
    )
    .await;
    assert_eq!(
        post(wide, &sign("slack", "s3cret", BODY, now() - 600), BODY)
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn any_listed_signature_may_match_but_one_timestamp_only() {
    let std_addr = server(Webhook::new(["s3cret"])).await;
    let mut h = sign("standard", "s3cret", BODY, now());
    h[2].1 = format!(
        "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= v2,x {}",
        h[2].1
    );
    assert_eq!(post(std_addr, &h, BODY).await.0, 200);

    let stripe = server(Webhook::new(["s3cret"]).scheme(WebhookScheme::stripe())).await;
    let h = sign("stripe", "s3cret", BODY, now());
    let (t, v1) = h[0].1.split_once(',').unwrap();
    let mut extra = h.clone();
    extra[0].1 = format!("{t},v1=00ff,v0=abc,{v1}");
    assert_eq!(post(stripe, &extra, BODY).await.0, 200);
    let mut old_first = h.clone();
    old_first[0].1 = format!("t={},{t},{v1}", now() - 3600);
    assert_eq!(post(stripe, &old_first, BODY).await.0, 401);
}

#[tokio::test]
async fn a_scheme_of_your_own_and_whsec_secrets() {
    let custom = WebhookScheme::custom(|headers, body, secret, _, _| {
        headers.get("x-sig").is_some_and(|v| {
            v.as_bytes() == hex(&mac(secret, &[std::str::from_utf8(body).unwrap()])).as_bytes()
        })
    });
    let addr = server(Webhook::new(["k"]).scheme(custom)).await;
    let good = vec![("x-sig".to_owned(), hex(&mac(b"k", &[BODY])))];
    assert_eq!(post(addr, &good, BODY).await.0, 200);
    assert_eq!(post(addr, &[], BODY).await.0, 401);

    let whsec = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    let addr = server(Webhook::new([whsec])).await;
    assert_eq!(
        post(addr, &sign("standard", whsec, BODY, now()), BODY)
            .await
            .0,
        200
    );
}

#[test]
#[should_panic(expected = "at least one secret")]
fn no_secret_is_a_configuration_error() {
    Webhook::new([""]);
}
