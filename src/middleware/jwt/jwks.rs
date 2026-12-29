//! The key set of an identity provider, fetched when a token needs it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Map, Value};

use super::keys::PublicKey;
use crate::httpclient::{Client, Config, Request};
use crate::rt::Instant;

const REFRESH: Duration = Duration::from_secs(3600);
const MIN_INTERVAL: Duration = Duration::from_secs(60);
const RETRY_EMPTY: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(10);
/// After this a fetch no longer counts as running: a Worker may drop one without a word.
const GIVEN_UP: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(20);
const MAX_BODY: usize = 1 << 20;

type Set = Arc<HashMap<String, Arc<PublicKey>>>;

#[derive(Clone)]
pub(super) struct Jwks {
    url: Arc<str>,
    client: Client,
    refresh: Duration,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    set: Option<(Set, Instant)>,
    started: Option<Instant>,
    running: bool,
}

#[derive(PartialEq)]
enum Turn {
    Mine,
    Another,
    TooSoon,
}

struct Running(Arc<Mutex<State>>);

impl Drop for Running {
    fn drop(&mut self) {
        lock(&self.0).running = false;
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Jwks {
    pub(super) fn new(url: String) -> Self {
        let uri: Option<http::Uri> = url.parse().ok();
        let uri = uri.filter(|u| u.host().is_some());
        let uri = uri.expect("Jwt: the URL of the key set is not an absolute URL");
        let secure = match uri.scheme_str() {
            Some("https") => {
                if !cfg!(any(target_family = "wasm", feature = "httpclient-tls")) {
                    panic!("Jwt: a key set over https needs the feature httpclient-tls");
                }
                true
            }
            Some("http") => {
                let host = uri.host().unwrap_or_default();
                let ip = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>();
                host.eq_ignore_ascii_case("localhost") || ip.is_ok_and(|ip| ip.is_loopback())
            }
            _ => false,
        };
        assert!(
            secure,
            "Jwt: the key set must come over https (http only from this machine)"
        );
        let client = Client::new(Config {
            timeout: TIMEOUT,
            max_response_size: MAX_BODY,
            max_redirects: 5,
            ..Config::default()
        });
        Self {
            url: url.into(),
            client,
            refresh: REFRESH,
            state: Arc::default(),
        }
    }

    pub(super) fn client(&mut self, client: Client) {
        self.client = client;
    }

    pub(super) fn refresh(&mut self, every: Duration) {
        self.refresh = every.max(MIN_INTERVAL);
    }

    pub(super) async fn key(&self, kid: &str) -> Option<Arc<PublicKey>> {
        let held = lock(&self.state).set.clone();
        if let Some((set, at)) = held
            && let Some(key) = set.get(kid)
        {
            if at.elapsed() >= self.refresh && self.turn(MIN_INTERVAL) == Turn::Mine {
                self.fetch_aside();
            }
            return Some(key.clone());
        }
        let empty = lock(&self.state).set.is_none();
        match self.turn(if empty { RETRY_EMPTY } else { MIN_INTERVAL }) {
            Turn::Mine => {
                self.fetch_aside();
                self.settled().await;
            }
            Turn::Another => self.settled().await,
            Turn::TooSoon => {}
        }
        let (set, _) = lock(&self.state).set.clone()?;
        set.get(kid).cloned()
    }

    fn turn(&self, wait: Duration) -> Turn {
        let mut state = lock(&self.state);
        let since = state.started.map(|at| at.elapsed());
        if state.running && since.is_some_and(|t| t < GIVEN_UP) {
            return Turn::Another;
        }
        if since.is_some_and(|t| t < wait) {
            return Turn::TooSoon;
        }
        state.started = Some(Instant::now());
        state.running = true;
        Turn::Mine
    }

    /// On a task of its own, which the request that asks for it cannot cancel. In a Worker the
    /// runtime has to know of it: it drops the work of a request whose client has left, and
    /// nobody else would fetch the keys until `GIVEN_UP`.
    fn fetch_aside(&self) {
        let (this, running) = (self.clone(), Running(self.state.clone()));
        let fetch = async move {
            let _running = running;
            match this.fetch().await {
                Ok(set) => lock(&this.state).set = Some((Arc::new(set), Instant::now())),
                Err(err) => crate::rt::log_line!("goichi: the key set of {}: {err}", this.host()),
            }
        };
        #[cfg(not(target_family = "wasm"))]
        tokio::spawn(fetch);
        #[cfg(target_family = "wasm")]
        crate::workers::keep(fetch);
    }

    async fn settled(&self) {
        let start = Instant::now();
        while lock(&self.state).running && start.elapsed() < GIVEN_UP {
            crate::rt::sleep(POLL).await;
        }
    }

    fn host(&self) -> String {
        let uri: Option<http::Uri> = self.url.parse().ok();
        uri.and_then(|u| u.host().map(str::to_owned))
            .unwrap_or_default()
    }

    async fn fetch(&self) -> Result<HashMap<String, Arc<PublicKey>>, String> {
        let req = Request::get(&*self.url).header("accept", "application/json");
        let res = self.client.send(req).await.map_err(|e| e.to_string())?;
        if res.status != hyper::StatusCode::OK {
            return Err(format!("status {}", res.status.as_u16()));
        }
        if res.body.len() > MAX_BODY {
            return Err("larger than 1 MiB".to_owned());
        }
        let keys = read(&res.body)?;
        if keys.is_empty() {
            return Err("no usable signing keys".to_owned());
        }
        Ok(keys)
    }
}

fn read(body: &[u8]) -> Result<HashMap<String, Arc<PublicKey>>, String> {
    let doc: Map<String, Value> = serde_json::from_slice(body)
        .map_err(|e| format!("not JSON at line {} column {}", e.line(), e.column()))?;
    let all = doc.get("keys").and_then(Value::as_array);
    let all = all.ok_or("it has no list of keys")?;
    let usable = all.iter().filter_map(|jwk| {
        let jwk = jwk.as_object()?;
        let kid = jwk.get("kid")?.as_str().filter(|k| !k.is_empty())?;
        if jwk.get("use").is_some_and(|u| u != "sig") {
            return None;
        }
        let key = PublicKey::from_members(jwk).ok()?;
        Some((kid.to_owned(), Arc::new(key)))
    });
    Ok(usable.collect())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const ED25519: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    fn set(kids: &[&str]) -> String {
        let keys = kids.iter().map(
            |kid| serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": ED25519, "kid": kid }),
        );
        serde_json::json!({ "keys": keys.collect::<Vec<_>>() }).to_string()
    }

    /// Answers with the bodies in turn, the last one again and again; an empty one is a `500`.
    async fn provider(bodies: Vec<String>) -> (Jwks, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counted = count.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.read(&mut [0; 2048]).await;
                let at = counted.fetch_add(1, Ordering::SeqCst);
                let body = &bodies[at.min(bodies.len() - 1)];
                let status = if body.is_empty() { "500 Oh" } else { "200 OK" };
                let head = format!("HTTP/1.1 {status}\r\nconnection: close\r\n");
                let answer = format!("{head}content-length: {}\r\n\r\n{body}", body.len());
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        let mut jwks = Jwks::new(format!("http://{addr}/"));
        jwks.client(Client::new(Config {
            allow_networks: vec!["127.0.0.1/32".to_owned()],
            ..Config::default()
        }));
        (jwks, count)
    }

    fn age(jwks: &Jwks, by: Duration) {
        let mut state = lock(&jwks.state);
        state.started = state.started.and_then(|t| t.checked_sub(by));
        if let Some((_, at)) = &mut state.set {
            *at = at.checked_sub(by).unwrap();
        }
    }

    #[tokio::test]
    async fn a_new_key_works_after_a_minute() {
        let (jwks, count) = provider(vec![set(&["old"]), set(&["new"])]).await;
        assert!(jwks.key("old").await.is_some());
        for _ in 0..50 {
            assert!(jwks.key("new").await.is_none());
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
        age(&jwks, MIN_INTERVAL);
        assert!(jwks.key("new").await.is_some());
        assert!(jwks.key("old").await.is_none(), "a withdrawn key works");
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_old_set_is_fetched_again_aside() {
        let (jwks, count) = provider(vec![set(&["old"]), set(&["new"])]).await;
        assert!(jwks.key("old").await.is_some());
        age(&jwks, REFRESH);
        assert!(jwks.key("old").await.is_some(), "it waits for the fetch");
        jwks.settled().await;
        assert!(jwks.key("old").await.is_none());
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_failed_fetch_keeps_the_keys() {
        let (jwks, count) = provider(vec![set(&["old"]), String::new()]).await;
        assert!(jwks.key("old").await.is_some());
        age(&jwks, REFRESH);
        for _ in 0..20 {
            assert!(jwks.key("old").await.is_some());
            jwks.settled().await;
        }
        assert!(jwks.key("new").await.is_none());
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_first_fetch_that_failed_is_tried_again() {
        let (jwks, count) = provider(vec![String::new(), set(&["old"])]).await;
        assert!(jwks.key("old").await.is_none());
        assert!(jwks.key("old").await.is_none());
        age(&jwks, RETRY_EMPTY);
        assert!(jwks.key("old").await.is_some());
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }
}
