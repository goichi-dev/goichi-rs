//! Tokens signed by another library (Python's cryptography), checked with public keys and key sets.

mod common;

use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{send, start};
use goichi::httpclient::{Client, Config};
use goichi::middleware::{Algorithm, Claims, Jwt, PublicKey};
use goichi::{App, Context, StatusCode};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};

const ALGS: [&str; 10] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
];

fn vectors() -> Value {
    serde_json::from_str(include_str!("jwt/vectors.json")).unwrap()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn key(v: &Value, name: &str) -> PublicKey {
    PublicKey::from_jwk(&v["jwks"][name].to_string()).unwrap()
}

fn all(v: &Value) -> Jwt {
    Jwt::public_keys(ALGS.map(|a| (a, key(v, a))))
        .issuer("https://id.test")
        .audience("shop")
}

fn b64(data: impl AsRef<[u8]>) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

#[tokio::test]
async fn every_algorithm() {
    let v = vectors();
    let all = all(&v);
    for alg in ALGS {
        let token = text(&v["tokens"][alg]);
        assert_eq!(all.check(token).await.unwrap().subject(), Some("ichi"));
        for other in ALGS {
            let rsa = |a: &str| a.starts_with("RS") || a.starts_with("PS");
            let same = alg == other || rsa(alg) && rsa(other);
            let alone = Jwt::public_key(key(&v, other));
            assert_eq!(alone.check(token).await.is_ok(), same, "{alg} with {other}");
            let mut pinned = v["jwks"][other].clone();
            pinned["alg"] = other.into();
            let pinned = Jwt::public_key(PublicKey::from_jwk(&pinned.to_string()).unwrap());
            assert_eq!(pinned.check(token).await.is_ok(), alg == other);
        }
    }
    for (alg, pems) in v["pem"].as_object().unwrap() {
        for pem in pems.as_array().unwrap() {
            let key = PublicKey::from_pem(text(pem)).unwrap();
            let token = text(&v["tokens"][alg.as_str()]);
            assert!(Jwt::public_key(key).check(token).await.is_ok(), "{pem}");
        }
    }
}

#[tokio::test]
async fn refuses_everything_else() {
    let v = vectors();
    let all = all(&v);
    for (what, token) in v["refused"].as_object().unwrap() {
        assert!(all.check(text(token)).await.is_err(), "{what}");
    }
    let good = text(&v["tokens"]["RS256"]);
    let (signed, signature) = good.rsplit_once('.').unwrap();
    let payload = signed.split_once('.').unwrap().1;
    let head = |h: Value| b64(h.to_string());
    let none = head(json!({"alg": "none", "kid": "RS256"}));
    let upper = head(json!({"alg": "rs256", "kid": "RS256"}));
    let mut tokens = vec![
        String::new(),
        signed.to_owned(),
        format!("{signed}."),
        format!("{good}."),
        format!("{good}="),
        format!("{none}.{payload}."),
        format!("{upper}.{payload}.{signature}"),
        format!("{signed}.{}", b64([0; 256])),
        format!("{signed}.{}", b64([0xff; 256])),
    ];
    let pem = text(&v["pem"]["RS256"][0]);
    let jwk = v["jwks"]["RS256"].to_string();
    for secret in [pem, pem.trim_end(), &jwk, text(&v["jwks"]["RS256"]["n"])] {
        let signed = format!(
            "{}.{payload}",
            head(json!({"alg": "HS256", "kid": "RS256"}))
        );
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(signed.as_bytes());
        tokens.push(format!("{signed}.{}", b64(mac.finalize().into_bytes())));
    }
    for size in [64, 96, 132] {
        for alg in ["ES256", "ES384", "ES512", "EdDSA"] {
            let signed = format!("{}.{payload}", head(json!({"alg": alg, "kid": alg})));
            tokens.push(format!("{signed}.{}", b64(vec![0; size])));
        }
    }
    for token in tokens {
        assert!(all.check(&token).await.is_err(), "{token}");
    }
    for alg in ALGS {
        let good = text(&v["tokens"][alg]).as_bytes();
        for at in (0..good.len()).step_by(3) {
            let mut token = good.to_vec();
            token[at] = if token[at] == b'A' { b'B' } else { b'A' };
            let last = at + 1 == good.len();
            let ok = all.check(str::from_utf8(&token).unwrap()).await.is_ok();
            assert!(!ok || last, "{alg}: another letter at {at} is accepted");
        }
    }
}

#[test]
fn refuses_unfit_keys() {
    let v = vectors();
    assert!(PublicKey::from_pem(text(&v["weak"]["pem"])).is_err());
    assert!(PublicKey::from_jwk(&v["weak"]["jwk"].to_string()).is_err());
    let with = |of: &str, name: &str, value: Value| {
        let mut jwk = v["jwks"][of].clone();
        jwk[name] = value;
        PublicKey::from_jwk(&jwk.to_string()).is_ok()
    };
    assert!(with("RS256", "alg", json!("PS512")));
    for (of, name, value) in [
        ("RS256", "alg", json!("HS256")),
        ("RS256", "alg", json!("ES256")),
        ("RS256", "alg", json!(1)),
        ("RS256", "alg", json!("")),
        ("RS256", "e", json!("AQ")),
        ("RS256", "e", json!("AAAA")),
        ("RS256", "e", json!("AQAAAAAB")),
        ("RS256", "n", json!("")),
        ("RS256", "kty", json!("oct")),
        ("ES256", "crv", json!("P-384")),
        ("ES256", "crv", json!("secp256k1")),
        ("ES256", "x", json!("AA")),
        ("ES256", "alg", json!("ES384")),
        ("EdDSA", "crv", json!("X25519")),
        ("EdDSA", "x", json!("AA")),
    ] {
        assert!(!with(of, name, value.clone()), "{of} with {name} {value}");
    }
    for json in ["", "[]", "{}", "null", r#"{"kty":"RSA"}"#] {
        assert!(PublicKey::from_jwk(json).is_err(), "{json}");
    }
    for pems in v["pem"].as_object().unwrap().values() {
        for pem in pems.as_array().unwrap().iter().map(text) {
            for at in 0..pem.len() {
                let _ = PublicKey::from_pem(&pem[..at]);
                let mut one = pem.as_bytes().to_vec();
                one[at] = b'/';
                let _ = PublicKey::from_pem(str::from_utf8(&one).unwrap());
            }
        }
    }
}

#[tokio::test]
async fn a_public_key_does_not_sign() {
    let v = vectors();
    let jwt = Jwt::public_key(key(&v, "RS256"));
    assert!(jwt.sign(&json!({ "exp": 4_102_444_800_u64 })).is_err());
    assert!(jwt.verify(text(&v["tokens"]["RS256"])).is_err());
    let shown = format!("{jwt:?} {:?}", key(&v, "ES512"));
    assert!(shown.contains("PublicKey(\"P-521\")"), "{shown}");
}

struct Provider {
    fetches: AtomicUsize,
    status: AtomicU16,
    body: Mutex<String>,
}

fn set_of(v: &Value, names: &[&str]) -> String {
    let keys: Vec<&Value> = names.iter().map(|n| &v["jwks"][n]).collect();
    json!({ "keys": keys }).to_string()
}

async fn provider(body: String) -> (Arc<Provider>, Jwt) {
    let provider = Arc::new(Provider {
        fetches: AtomicUsize::new(0),
        status: AtomicU16::new(200),
        body: Mutex::new(body),
    });
    let mut app = App::new();
    let shared = provider.clone();
    app.get("/jwks.json", move |c: Context| {
        let p = shared.clone();
        async move {
            p.fetches.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let body = p.body.lock().unwrap().clone();
            let status = StatusCode::from_u16(p.status.load(Ordering::SeqCst)).unwrap();
            c.status(status).body("application/json", body)
        }
    });
    let addr = start(app).await;
    let client = Client::new(Config {
        allow_networks: vec!["127.0.0.1/32".to_owned()],
        ..Config::default()
    });
    let jwt = Jwt::jwks(format!("http://{addr}/jwks.json")).jwks_client(client);
    (provider, jwt)
}

#[tokio::test]
async fn fetches_a_key_set_once() {
    let v = vectors();
    let mut keys: Vec<Value> = ALGS.iter().map(|a| v["jwks"][a].clone()).collect();
    keys.push(v["weak"]["jwk"].clone());
    keys.push(json!("not a key"));
    let mut other = v["jwks"]["RS256"].clone();
    other["kid"] = "for encryption".into();
    other["use"] = "enc".into();
    keys.push(other);
    let (provider, jwt) = provider(json!({ "keys": keys }).to_string()).await;
    let jwt = jwt.issuer("https://id.test").audience("shop");
    assert_eq!(provider.fetches.load(Ordering::SeqCst), 0);
    let many = (0..50).map(|i| {
        let (jwt, token) = (jwt.clone(), text(&v["tokens"][ALGS[i % 10]]).to_owned());
        tokio::spawn(async move { jwt.check(&token).await.is_ok() })
    });
    for one in many.collect::<Vec<_>>() {
        assert!(one.await.unwrap());
    }
    for (what, token) in v["refused"].as_object().unwrap() {
        assert!(jwt.check(text(token)).await.is_err(), "{what}");
    }
    assert!(jwt.check(text(&v["weak"]["token"])).await.is_err());
    assert_eq!(provider.fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_provider_that_fails_is_not_flooded() {
    let v = vectors();
    let token = text(&v["tokens"]["RS256"]);
    for (status, body) in [
        (500, set_of(&v, &["RS256"])),
        (200, "<html>".to_owned()),
        (200, "{\"keys\":[]}".to_owned()),
        (200, " ".repeat(11 << 20)),
    ] {
        let (provider, jwt) = provider(body).await;
        provider.status.store(status, Ordering::SeqCst);
        for _ in 0..20 {
            assert!(jwt.check(token).await.is_err());
        }
        assert_eq!(provider.fetches.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn a_client_that_leaves_does_not_stop_the_fetch() {
    let v = vectors();
    let token = text(&v["tokens"]["RS256"]);
    let (provider, jwt) = provider(set_of(&v, &["RS256"])).await;
    let short = Duration::from_millis(30);
    assert!(tokio::time::timeout(short, jwt.check(token)).await.is_err());
    assert!(jwt.check(token).await.is_ok());
    assert_eq!(provider.fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn guards_routes() {
    let v = vectors();
    let (_, jwt) = provider(set_of(&v, &["RS256"])).await;
    let mut app = App::new();
    app.wrap(jwt.audience("shop"));
    app.get("/", |c: Context| async move {
        let sub = c.get::<Claims>().and_then(|c| c.subject()).unwrap_or("");
        c.text(sub.to_owned())
    });
    let addr = start(app).await;
    for (token, status) in [
        (&v["tokens"]["RS256"], 200),
        (&v["tokens"]["ES256"], 401),
        (&v["refused"]["another audience"], 401),
    ] {
        let auth = format!("Bearer {}", text(token));
        let res = send(addr, "GET", "/", &[("authorization", &auth)]).await;
        assert_eq!(res.status, status, "{}", res.body);
        assert_eq!(res.body == "ichi", status == 200);
    }
}

#[test]
fn unsafe_settings_panic() {
    let v = vectors();
    let refused =
        |f: &dyn Fn() -> Jwt| std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err();
    for url in [
        "",
        "/jwks.json",
        "http://id.test/jwks.json",
        "http://127.0.0.1.id.test/",
        "ftp://id.test/",
    ] {
        assert!(refused(&|| Jwt::jwks(url)), "{url}");
    }
    let none: [(&str, PublicKey); 0] = [];
    assert!(refused(&|| Jwt::public_keys(none.clone())));
    assert!(refused(&|| Jwt::public_keys([("", key(&v, "RS256"))])));
    assert!(refused(&|| {
        Jwt::public_key(key(&v, "RS256")).algorithm(Algorithm::HS256)
    }));
    let secret = "0123456789abcdef0123456789abcdef";
    assert!(refused(
        &|| Jwt::new(secret).jwks_refresh(Duration::from_secs(60))
    ));
}
