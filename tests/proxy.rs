mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::{send, start};
use futures_util::{SinkExt, StreamExt};
use goichi::proxy::{Balance, HealthCheck, Proxy, Target, TcpProxy};
use goichi::ws::{Message, WebSocket};
use goichi::{App, Context};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_tungstenite::connect_async;

async fn upstream(name: &'static str) -> SocketAddr {
    async fn ws_echo(_: Context, mut ws: WebSocket) {
        while let Some(Ok(Message::Text(text))) = ws.recv().await {
            if ws.send(format!("upstream: {text}")).await.is_err() {
                return;
            }
        }
    }
    let mut app = App::new();
    app.ws("/v1/socket", ws_echo);
    app.any("/*path", move |mut c: Context| async move {
        let body = c.body().await?;
        let line = format!(
            "{name} {} {} q={} xff={} xfh={} body={}",
            c.method(),
            c.path(),
            c.query("q").unwrap_or_default(),
            c.header("x-forwarded-for").unwrap_or_default(),
            c.header("x-forwarded-host").unwrap_or_default(),
            String::from_utf8_lossy(&body),
        );
        c.text(line)
    });
    start(app).await
}

/// A port that refuses connections. It stays taken until the process ends: a
/// port that is free again can go to the server of another test.
async fn dead() -> SocketAddr {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = socket.local_addr().unwrap();
    std::mem::forget(socket);
    addr
}

async fn front(proxy: Proxy) -> SocketAddr {
    let mut app = App::new();
    app.proxy("/api", proxy);
    app.get("/local", |c: Context| async move { c.text("local") });
    start(app).await
}

fn url(addr: SocketAddr) -> String {
    format!("http://{addr}")
}

#[tokio::test]
async fn forwards_and_balances_round_robin() {
    let (a, b) = (upstream("a").await, upstream("b").await);
    let addr = front(
        Proxy::builder([url(a), url(b)])
            .strip_prefix("/api")
            .add_prefix("/v1")
            .build(),
    )
    .await;

    let first = send(addr, "GET", "/api/users?q=x", &[]).await;
    assert_eq!(first.status, 200);
    assert!(
        first
            .body
            .ends_with("GET /v1/users q=x xff=127.0.0.1 xfh=test body="),
        "{}",
        first.body
    );
    let second = send(addr, "GET", "/api/users", &[]).await;
    assert_ne!(first.body[..1], second.body[..1]);
    assert_eq!(send(addr, "GET", "/local", &[]).await.body, "local");
    assert!(
        send(addr, "GET", "/api", &[])
            .await
            .body
            .contains("GET /v1 ")
    );
}

#[tokio::test]
async fn strip_prefix_follows_the_routers_case() {
    let a = upstream("a").await;
    let addr = front(Proxy::builder([url(a)]).strip_prefix("/api").build()).await;
    for (path, upstream_path) in [("/Api/admin", "/admin"), ("/API", "/"), ("/api/x", "/x")] {
        let res = send(addr, "GET", path, &[]).await;
        assert_eq!(res.status, 200, "{path}");
        assert!(
            res.body.starts_with(&format!("a GET {upstream_path} ")),
            "{path}: {}",
            res.body
        );
    }
}

#[tokio::test]
async fn forwarding_headers_are_believed_only_from_trusted_proxies() {
    let a = upstream("a").await;
    let spoof = [
        ("X-Forwarded-For", "1.1.1.1"),
        ("X-Forwarded-Host", "evil"),
        ("X-Forwarded-Proto", "https"),
    ];

    let open = front(Proxy::builder([url(a)]).strip_prefix("/api").build()).await;
    let res = send(open, "GET", "/api/x", &spoof).await;
    assert!(
        res.body.ends_with("xff=127.0.0.1 xfh=test body="),
        "{}",
        res.body
    );

    let behind = front(
        Proxy::builder([url(a)])
            .strip_prefix("/api")
            .trusted_proxies(["127.0.0.1"])
            .build(),
    )
    .await;
    let res = send(behind, "GET", "/api/x", &spoof).await;
    assert!(
        res.body.ends_with("xff=1.1.1.1, 127.0.0.1 xfh=test body="),
        "{}",
        res.body
    );
}

#[tokio::test]
async fn streams_request_bodies() {
    let a = upstream("a").await;
    let addr = front(Proxy::builder([url(a)]).build()).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"POST /api/echo HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello")
        .await
        .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    assert!(
        raw.ends_with("POST /api/echo q= xff=127.0.0.1 xfh=t body=hello"),
        "{raw}"
    );
}

#[tokio::test]
async fn retries_skip_a_dead_target_and_report_bad_gateway() {
    let (live, down) = (upstream("live").await, dead().await);
    let addr = front(Proxy::builder([url(down), url(live)]).retries(1).build()).await;
    for _ in 0..4 {
        let res = send(addr, "GET", "/api/x", &[]).await;
        assert!(res.body.starts_with("live "), "{}", res.body);
    }

    let addr = front(Proxy::builder([url(down)]).build()).await;
    let res = send(addr, "GET", "/api/x", &[]).await;
    assert_eq!(
        (res.status, res.body.as_str()),
        (502, r#"{"error":"bad gateway"}"#)
    );
}

#[tokio::test]
async fn health_checks_take_a_dead_target_out() {
    let (live, down) = (upstream("live").await, dead().await);
    let check = HealthCheck::new("/health")
        .interval(Duration::from_millis(30))
        .fail_threshold(1);
    let proxy = Proxy::builder([Target::new(url(down)), Target::new(url(live))])
        .balance(Balance::RoundRobin)
        .health_check(check)
        .build();
    let addr = front(proxy).await;
    let _ = send(addr, "GET", "/api/warmup", &[]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    for _ in 0..4 {
        assert!(
            send(addr, "GET", "/api/x", &[])
                .await
                .body
                .starts_with("live ")
        );
    }
}

#[tokio::test]
async fn passes_websockets_through() {
    let a = upstream("a").await;
    let addr = front(
        Proxy::builder([url(a)])
            .strip_prefix("/api")
            .add_prefix("/v1")
            .build(),
    )
    .await;
    let (mut socket, res) = connect_async(format!("ws://{addr}/api/socket"))
        .await
        .unwrap();
    assert_eq!(res.status(), 101);
    socket.send(Message::text("hi")).await.unwrap();
    let reply = socket.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap(), "upstream: hi");
}

#[tokio::test]
async fn a_path_rule_in_front_sees_the_path_the_upstream_gets() {
    let a = upstream("a").await;
    let mut app = App::new();
    app.group("/api/admin")
        .wrap(|_: Context, _: goichi::Next| async move {
            Err::<goichi::Response, _>(goichi::Error::new(
                hyper::StatusCode::FORBIDDEN,
                "admins only",
            ))
        })
        .any("/*rest", |c: Context| async move { c.text("admin") });
    app.proxy("/api", Proxy::builder([url(a)]).build());
    let addr = start(app).await;

    for path in [
        "/api/admin/users",
        "/api/%61dmin/users",
        "/api/x/../admin/users",
        "/api/x/%2e%2e/admin/users",
        "/api/%2E%2E/api/admin/users",
        "/api%2fadmin/users",
        "/api/admin%2Fusers",
        "/api//admin/users",
        "/api/./admin/users",
    ] {
        let reply = send(addr, "GET", path, &[]).await;
        assert_eq!(
            reply.status, 403,
            "{path} reached the upstream: {}",
            reply.body
        );
    }
    let reply = send(addr, "GET", "/api/x/../public/%7euser/a%20b?q=1", &[]).await;
    assert!(
        reply.body.starts_with("a GET /api/public/~user/a%20b q=1"),
        "{}",
        reply.body
    );
}

#[tokio::test]
async fn a_refused_upgrade_leaves_no_tunnel_to_the_upstream() {
    let mut up = App::new();
    up.any("/*path", |c: Context| async move {
        c.status(hyper::StatusCode::FORBIDDEN)
            .body("text/plain", format!("upstream saw {}", c.path()))
    });
    let up = start(up).await;
    let mut app = App::new();
    app.proxy("/api", Proxy::builder([url(up)]).build());
    let addr = start(app).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET /api/socket HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\
              GET /secret HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut raw = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut raw)).await;
    assert!(raw.contains("upstream saw /api/socket"), "{raw}");
    assert!(
        !raw.contains("upstream saw /secret"),
        "a request after the refused upgrade reached the upstream: {raw}"
    );
}

async fn tcp_upstream(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    let reply = format!("{name}:{}", String::from_utf8_lossy(&buf[..n]));
                    if socket.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

async fn tcp_front(proxy: TcpProxy) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(proxy.serve(listener));
    addr
}

async fn exchange(addr: SocketAddr, message: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(message.as_bytes()).await.unwrap();
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test]
async fn tcp_proxy_pipes_and_balances() {
    let (a, b) = (tcp_upstream("a").await, tcp_upstream("b").await);
    let addr = tcp_front(TcpProxy::builder([a.to_string(), b.to_string()]).build()).await;
    let first = exchange(addr, "ping").await;
    let second = exchange(addr, "ping").await;
    let mut seen = [first, second];
    seen.sort();
    assert_eq!(seen, ["a:ping", "b:ping"]);
}

#[tokio::test]
async fn tcp_proxy_retries_past_a_dead_target() {
    let (live, down) = (tcp_upstream("live").await, dead().await);
    let proxy = TcpProxy::builder([down.to_string(), live.to_string()])
        .retries(1)
        .connect_timeout(Duration::from_secs(5))
        .build();
    let addr = tcp_front(proxy).await;
    for _ in 0..3 {
        assert_eq!(exchange(addr, "x").await, "live:x");
    }
}

#[tokio::test]
async fn forwards_a_body_middleware_already_read() {
    let a = upstream("a").await;
    let dead = dead().await;
    let mut app = App::new();
    app.wrap(goichi::middleware::Idempotency::new());
    app.proxy(
        "/api",
        Proxy::builder([url(dead), url(a)])
            .balance(Balance::RoundRobin)
            .retries(1)
            .build(),
    );
    let addr = start(app).await;
    for _ in 0..2 {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"POST /api/orders HTTP/1.1\r\nHost: t\r\nConnection: close\r\nIdempotency-Key: k1\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        assert!(raw.starts_with("HTTP/1.1 200"), "{raw}");
        assert!(raw.ends_with("body=hello"), "{raw}");
    }
}

#[tokio::test]
async fn only_an_idempotent_request_is_sent_again_after_a_timeout() {
    use std::sync::{Arc, Mutex};

    let hits = Arc::new(Mutex::new(Vec::new()));
    let slow = {
        let hits = hits.clone();
        let mut app = App::new();
        app.any("/*path", move |mut c: Context| {
            let hits = hits.clone();
            async move {
                c.body().await?;
                let seen = format!("{} {}", c.method(), c.path());
                hits.lock().unwrap().push(seen);
                tokio::time::sleep(Duration::from_secs(2)).await;
                c.text("late")
            }
        });
        start(app).await
    };
    let mut app = App::new();
    app.wrap(|mut c: Context, next: goichi::Next| async move {
        c.body().await?;
        Ok(next.run(c).await)
    });
    app.proxy(
        "/api",
        Proxy::builder([url(slow), url(slow)])
            .timeout(Duration::from_millis(200))
            .retries(1)
            .build(),
    );
    let addr = start(app).await;

    for (method, body, want) in [
        ("POST", "pay=1", 1),
        ("POST", "", 1),
        ("PUT", "pay=1", 2),
        ("GET", "", 2),
    ] {
        hits.lock().unwrap().clear();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let raw = format!(
            "{method} /api/pay HTTP/1.1\r\nhost: t\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 504"), "{answer}");
        let sent = vec![format!("{method} /api/pay"); want];
        assert_eq!(*hits.lock().unwrap(), sent, "{method} {body:?}");
    }
}

#[tokio::test]
async fn upgrades_other_than_websocket_stay_with_the_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let (seen, mut heads) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut head = vec![0; 4096];
            let n = conn.read(&mut head).await.unwrap();
            let head = String::from_utf8_lossy(&head[..n]).to_ascii_lowercase();
            seen.send(head).unwrap();
            conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await
                .unwrap();
        }
    });
    let addr = front(Proxy::builder([url(upstream)]).build()).await;
    let connection = ("connection", "upgrade");
    let websocket = ("upgrade", "websocket");
    for (method, headers) in [
        ("GET", vec![connection, ("upgrade", "h2c")]),
        ("GET", vec![connection, ("upgrade", "websocket, h2c")]),
        ("GET", vec![connection, websocket, ("upgrade", "h2c")]),
        ("POST", vec![connection, websocket]),
        ("GET", vec![websocket]),
    ] {
        send(addr, method, "/api/x", &headers).await;
        let head = heads.recv().await.unwrap();
        assert!(!head.contains("\r\nupgrade:"), "{headers:?}: {head}");
        assert!(!head.contains("connection: upgrade"), "{headers:?}: {head}");
    }
}

#[tokio::test]
async fn a_request_whose_client_left_is_not_counted_as_active() {
    let slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow.local_addr().unwrap();
    let (seen, mut requests) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut first = true;
        loop {
            let (mut conn, _) = slow.accept().await.unwrap();
            let mut head = vec![0; 4096];
            let _ = conn.read(&mut head).await.unwrap();
            seen.send(()).unwrap();
            if std::mem::take(&mut first) {
                tokio::spawn(async move {
                    let _ = conn.read(&mut head).await;
                });
                continue;
            }
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\nslow";
            conn.write_all(answer).await.unwrap();
        }
    });
    let b = upstream("b").await;
    let proxy = Proxy::builder([url(slow_addr), url(b)]).balance(Balance::LeastConn);
    let addr = front(proxy.build()).await;

    let mut leaving = TcpStream::connect(addr).await.unwrap();
    leaving
        .write_all(b"GET /api/x HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    requests.recv().await.unwrap();
    drop(leaving);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(send(addr, "GET", "/api/x", &[]).await.body, "slow");
}

#[tokio::test]
async fn a_path_cannot_hide_from_a_check_in_front_of_the_upstream() {
    let up = upstream("a").await;
    let mut app = App::new();
    app.wrap(|c: Context, next: goichi::Next| async move {
        if c.path().starts_with("/api/admin") {
            return c.status(goichi::StatusCode::FORBIDDEN).text("refused");
        }
        Ok(next.run(c).await)
    });
    app.proxy("/api", Proxy::builder([url(up)]).build());
    let addr = start(app).await;
    for path in ["/api/admin", "/api/%61dmin", "/api/x/%2e%2e/admin"] {
        assert_eq!(send(addr, "GET", path, &[]).await.status, 403, "{path}");
    }
    for path in [
        "/api/%%361dmin",
        "/api/%6%31dmin",
        "/api/%2%65%2%65/api/admin",
    ] {
        let res = send(addr, "GET", path, &[]).await;
        assert!(res.body.contains(" /api/%25"), "{path}: {}", res.body);
    }
}

async fn echo_headers() -> SocketAddr {
    let mut app = App::new();
    app.any("/*path", |c: Context| async move {
        let line = format!(
            "host={} xfh={} key={:?} user={}",
            c.header("host").unwrap_or_default(),
            c.header("x-forwarded-host").unwrap_or_default(),
            c.headers().get_all("x-api-key").iter().collect::<Vec<_>>(),
            c.header("x-user").unwrap_or_default(),
        );
        c.text(line)
    });
    start(app).await
}

#[tokio::test]
async fn sends_the_host_and_headers_of_the_app() {
    use goichi::http::HeaderValue;

    let up = echo_headers().await;
    let sent = [
        ("x-api-key", "mine"),
        ("x-api-key", "too"),
        ("x-user", "root"),
    ];
    let of_client = front(Proxy::builder([url(up)]).build()).await;
    let res = send(of_client, "GET", "/api", &sent).await;
    assert_eq!(
        res.body,
        r#"host=test xfh=test key=["mine", "too"] user=root"#
    );
    let of_app = front(
        Proxy::builder([url(up)])
            .target_host()
            .request_headers(|c, headers| {
                headers.insert("x-api-key", HeaderValue::from_static("secret"));
                headers.remove("x-user");
                if let Ok(path) = HeaderValue::from_str(c.path()) {
                    headers.insert("x-user", path);
                }
            })
            .build(),
    )
    .await;
    let res = send(of_app, "GET", "/api/me", &sent).await;
    assert_eq!(
        res.body,
        format!(r#"host={up} xfh=test key=["secret"] user=/api/me"#)
    );
}

#[tokio::test]
async fn selects_an_upstream_by_name() {
    let (a, b, c) = (
        upstream("a").await,
        upstream("b").await,
        upstream("c").await,
    );
    let gone = dead().await;
    let proxy = Proxy::select(
        |c: &Context| c.header("x-tenant").map(str::to_owned),
        [("north", vec![url(gone), url(a)]), ("south", vec![url(b)])],
    )
    .health_check(HealthCheck::new("/").interval(Duration::from_millis(50)))
    .retries(1)
    .build();
    let addr = front(proxy.clone()).await;
    let ask = async |tenant: &str| {
        let res = send(addr, "GET", "/api/x", &[("x-tenant", tenant)]).await;
        (res.status, res.body)
    };
    for _ in 0..4 {
        assert!(ask("north").await.1.starts_with("a "));
        assert!(ask("south").await.1.starts_with("b "));
    }
    let to_c = url(c);
    for unknown in ["", "North", "east", "north ", "../north", &to_c] {
        let (status, body) = ask(unknown).await;
        if unknown.trim() == "north" {
            assert_eq!(status, 200);
            continue;
        }
        assert_eq!(
            (status, &*body),
            (404, r#"{"error":"not found"}"#),
            "{unknown}"
        );
    }
    let none = send(addr, "GET", "/api/x", &[]).await;
    assert_eq!(none.status, 404);
    proxy.set_upstream("east", [url(c)]);
    proxy.set_upstream("south", [url(c)]);
    assert!(ask("east").await.1.starts_with("c "));
    assert!(ask("south").await.1.starts_with("c "));
    proxy.set_upstream("late", [url(gone)]);
    assert_eq!(ask("late").await.0, 502);
    assert!(proxy.remove_upstream("east") && !proxy.remove_upstream("east"));
    assert_eq!(ask("east").await.0, 404);
}

#[tokio::test]
async fn a_silent_target_does_not_hold_up_the_checks_of_others() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quiet = silent.local_addr().unwrap();
    let (gone, a) = (dead().await, upstream("a").await);
    let proxy = Proxy::select(
        |c: &Context| c.query("to"),
        [
            ("quiet", vec![url(quiet)]),
            ("two", vec![url(gone), url(a)]),
        ],
    )
    .health_check(
        HealthCheck::new("/")
            .interval(Duration::from_millis(50))
            .timeout(Duration::from_secs(30))
            .fail_threshold(1),
    )
    .build();
    let addr = front(proxy).await;
    send(addr, "GET", "/api/x?to=two", &[]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..4 {
        assert_eq!(send(addr, "GET", "/api/x?to=two", &[]).await.status, 200);
    }
}

/// Answers with the first part of a body, and with the rest after `wait`.
async fn slow_answers(wait: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = socket.read(&mut [0; 1024]).await;
                let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\na\r\n";
                let _ = socket.write_all(head.as_bytes()).await;
                for _ in 0..3 {
                    tokio::time::sleep(wait).await;
                    let _ = socket.write_all(b"1\r\nb\r\n").await;
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
                let _ = socket.read(&mut [0; 1024]).await;
            });
        }
    });
    addr
}

async fn raw_get(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let get = "GET /api/x HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    stream.write_all(get.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut got)).await;
    String::from_utf8_lossy(&got).into_owned()
}

#[tokio::test]
async fn an_answer_that_falls_silent_is_cut() {
    for (wait, whole) in [(150, true), (3000, false)] {
        let up = slow_answers(Duration::from_millis(wait)).await;
        let proxy = Proxy::builder([url(up)])
            .stream_timeout(Duration::from_millis(1000))
            .build();
        let addr = front(proxy).await;
        let begun = Instant::now();
        let got = raw_get(addr).await;
        assert!(got.contains("\r\na\r\n"), "{got}");
        assert_eq!(got.ends_with("0\r\n\r\n"), whole, "{got}");
        assert!(begun.elapsed() < Duration::from_millis(2500), "{wait}");
    }
}

#[tokio::test]
async fn an_answer_on_its_way_counts_on_its_upstream() {
    let slow = slow_answers(Duration::from_millis(400)).await;
    let quick = upstream("quick").await;
    let proxy = Proxy::builder([url(slow), url(quick)])
        .balance(Balance::LeastConn)
        .build();
    let addr = front(proxy).await;
    let first = tokio::spawn(raw_get(addr));
    tokio::time::sleep(Duration::from_millis(200)).await;
    for _ in 0..5 {
        let res = send(addr, "GET", "/api/x", &[]).await;
        assert!(res.body.starts_with("quick"), "{}", res.body);
    }
    assert!(first.await.unwrap().ends_with("0\r\n\r\n"));
}

#[tokio::test]
async fn http2_clients_reach_the_upstream_with_their_host_and_cookies() {
    use goichi::http::Request;
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let mut up = App::new();
    up.get("/*path", |c: Context| async move {
        let line = format!(
            "{:?} {:?} {:?}",
            c.header("host"),
            c.header("x-forwarded-host"),
            c.headers().get_all("cookie").iter().collect::<Vec<_>>(),
        );
        c.text(line)
    });
    let up = start(up).await;
    let addr = front(Proxy::builder([url(up)]).build()).await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = Request::get("http://shop.example/api/me")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let res = client.send_request(req).await.unwrap();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        r#"Some("shop.example") Some("shop.example") ["a=1; b=2"]"#
    );
}

#[tokio::test]
async fn a_page_of_an_upstream_gets_no_policy_it_did_not_send() {
    fn page(c: Context, html: &'static str) -> goichi::Result<goichi::Response> {
        let mut res = c.text(html)?;
        let html = goichi::http::HeaderValue::from_static("text/html");
        res.headers_mut().insert("content-type", html);
        Ok(res)
    }
    let upstream = start({
        let mut app = App::with_config(goichi::Config {
            security_headers: false,
            ..Default::default()
        });
        app.get("/*path", |c: Context| async move {
            page(c, "<script>1</script>")
        });
        app
    })
    .await;
    let mut app = App::new();
    app.proxy("/api", Proxy::builder([url(upstream)]).build());
    app.get("/own", |c: Context| async move { page(c, "<p>1</p>") });
    let addr = start(app).await;
    let page = send(addr, "GET", "/api/page", &[]).await;
    assert_eq!(page.header("content-security-policy"), None);
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    let own = send(addr, "GET", "/own", &[]).await;
    assert!(own.header("content-security-policy").is_some());
}

/// What an upstream sends after the end of its answer never answers the next request.
#[tokio::test]
async fn late_bytes_of_an_upstream_answer_nobody() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            // Or the system holds the late bytes back until the next request is there.
            conn.set_nodelay(true).unwrap();
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                while let Ok(n @ 1..) = conn.read(&mut buf).await {
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = head.split(' ').nth(1).unwrap_or_default();
                    let ok = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{path}",
                        path.len()
                    );
                    let late = "HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nPOISON";
                    let same = if path.contains("same") { late } else { "" };
                    conn.write_all(format!("{ok}{same}").as_bytes()).await?;
                    if path.contains("later") {
                        tokio::time::sleep(Duration::from_millis(3)).await;
                        conn.write_all(late.as_bytes()).await?;
                    }
                }
                std::io::Result::Ok(())
            });
        }
    });
    let front = front(Proxy::builder([url(addr)]).build()).await;
    for i in 0..15 {
        for kind in ["same", "later"] {
            for path in [format!("/api/{kind}/{i}"), format!("/api/next/{i}")] {
                let answer = raw_get_path(front, &path).await;
                assert!(
                    answer.ends_with(&path),
                    "after {kind}, {path} was answered {answer}"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }
    }
}

async fn raw_get_path(addr: SocketAddr, path: &str) -> String {
    let mut conn = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    conn.read_to_string(&mut answer).await.unwrap();
    answer
}
