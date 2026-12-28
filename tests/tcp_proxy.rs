use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use goichi::proxy::{HealthCheck, TcpConn, TcpProxy, TcpProxyBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;

const SOON: Duration = Duration::from_secs(10);

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);

impl Log {
    fn add(&self, line: impl Into<String>) {
        self.0.lock().unwrap().push(line.into());
    }

    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    async fn wait_for(&self, n: usize) -> Vec<String> {
        let start = Instant::now();
        while self.lines().len() < n && start.elapsed() < SOON {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.lines()
    }
}

struct Upstream {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    got: Arc<Mutex<Vec<u8>>>,
}

impl Upstream {
    fn got(&self) -> String {
        String::from_utf8_lossy(&self.got.lock().unwrap()).into_owned()
    }
}

async fn echo() -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = Upstream {
        addr: listener.local_addr().unwrap(),
        accepted: Arc::default(),
        got: Arc::default(),
    };
    let (accepted, got) = (up.accepted.clone(), up.got.clone());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let got = got.clone();
            tokio::spawn(async move {
                let mut buf = vec![0; 64 * 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    got.lock().unwrap().extend_from_slice(&buf[..n]);
                    if socket.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    up
}

fn to(up: &Upstream) -> TcpProxyBuilder {
    TcpProxy::builder([up.addr.to_string()])
}

async fn front(proxy: TcpProxy) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(proxy.serve(listener));
    addr
}

async fn ask(stream: &mut TcpStream, message: &str) -> io::Result<String> {
    stream.write_all(message.as_bytes()).await?;
    let mut buf = [0; 256];
    let n = timeout(SOON, stream.read(&mut buf)).await??;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

async fn ended(stream: &mut TcpStream) -> bool {
    let mut buf = [0; 256];
    matches!(
        timeout(SOON, stream.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn hooks_see_and_change_a_connection() {
    let up = echo().await;
    let log = Log::default();
    let (first, last) = (log.clone(), log.clone());
    let target = up.addr.to_string();
    let addr = front(
        to(&up)
            .on_connect(move |c| {
                assert_eq!(c.target(), None);
                assert!(c.peer_addr().ip().is_loopback());
                c.set(vec!["connect"]);
                first.add("connect");
                async { Ok(()) }
            })
            .on_client_data(move |c, data| {
                let target = target.clone();
                async move {
                    assert_eq!(c.target(), Some(target.as_str()));
                    let mut seen: Vec<&str> = c.get().unwrap();
                    seen.push("data");
                    c.set(seen);
                    Ok(match &data[..] {
                        b"drop" => Vec::new(),
                        data => data.to_ascii_uppercase(),
                    })
                }
            })
            .on_upstream_data(|_, data| async move { Ok([&data[..], b"!"].concat()) })
            .on_close(move |c| {
                let last = last.clone();
                async move {
                    let seen: Vec<&str> = c.get().unwrap();
                    last.add(format!("{seen:?} {} {}", c.sent(), c.received()));
                }
            })
            .on_error(|c, err| panic!("{c:?}: {err}"))
            .build(),
    )
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert_eq!(ask(&mut stream, "tea").await.unwrap(), "TEA!");
    stream.write_all(b"drop").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(ask(&mut stream, "cake").await.unwrap(), "CAKE!");
    drop(stream);
    assert_eq!(
        log.wait_for(2).await,
        ["connect", r#"["connect", "data", "data", "data"] 7 9"#]
    );
    assert_eq!(up.got(), "TEACAKE");
}

#[tokio::test]
async fn a_refused_client_reaches_no_upstream() {
    let up = echo().await;
    let log = Log::default();
    let (closed, errors) = (log.clone(), log.clone());
    let addr = front(
        to(&up)
            .on_connect(|_| async { Err("not from here".into()) })
            .on_close(move |_| {
                closed.add("close");
                async {}
            })
            .on_error(move |_, err| errors.add(err.to_string()))
            .build(),
    )
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.write_all(b"secret").await;
    assert!(ended(&mut stream).await);
    assert_eq!(log.wait_for(1).await, ["not from here"]);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(log.lines().len(), 1);
    assert_eq!(up.accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_error_of_a_data_hook_closes_both_sides() {
    let up = echo().await;
    let log = Log::default();
    let (closed, errors) = (log.clone(), log.clone());
    let addr = front(
        to(&up)
            .on_client_data(|_, data| async move {
                match data.starts_with(b"FLUSHALL") {
                    true => Err("not permitted".into()),
                    false => Ok(data),
                }
            })
            .on_close(move |c| {
                closed.add(format!("{} {}", c.sent(), c.received()));
                async {}
            })
            .on_error(move |_, err| errors.add(err.to_string()))
            .build(),
    )
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert_eq!(ask(&mut stream, "GET").await.unwrap(), "GET");
    stream.write_all(b"FLUSHALL").await.unwrap();
    assert!(ended(&mut stream).await);
    assert_eq!(log.wait_for(2).await, ["not permitted", "3 3"]);
    assert_eq!(up.got(), "GET");
}

#[tokio::test]
async fn a_panic_in_a_hook_ends_one_connection_only() {
    async fn fails<T>(on: bool, ok: T) -> T {
        assert!(!on, "a hook that panics");
        ok
    }
    for place in ["connect", "client", "upstream", "close", "error"] {
        let up = echo().await;
        let turn = Arc::new(AtomicUsize::new(0));
        let closes = Log::default();
        let (now, close) = (turn.clone(), closes.clone());
        let on = move |here: &str| here == place && now.load(Ordering::SeqCst) == 0;
        let (a, b, c, d, e) = (on.clone(), on.clone(), on.clone(), on.clone(), on.clone());
        let addr = front(
            to(&up)
                .on_connect(move |_| {
                    assert!(!a("connect"));
                    async { Ok(()) }
                })
                .on_client_data(move |_, data| {
                    let (panics, refuses) = (b("client"), e("error"));
                    async move {
                        if refuses {
                            return Err("refused".into());
                        }
                        Ok(fails(panics, data).await)
                    }
                })
                .on_upstream_data(move |_, data| {
                    let panics = c("upstream");
                    async move { Ok(fails(panics, data).await) }
                })
                .on_close(move |_| {
                    close.add("close");
                    fails(d("close"), ())
                })
                .on_error(move |_, _| assert!(!on("error")))
                .build(),
        )
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let first = ask(&mut stream, "tea").await;
        if place != "close" {
            assert!(!matches!(first.as_deref(), Ok("tea")), "{place}");
        }
        drop(stream);
        let connected = usize::from(place != "connect");
        assert_eq!(closes.wait_for(connected).await.len(), connected, "{place}");
        turn.store(1, Ordering::SeqCst);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        assert_eq!(ask(&mut stream, "tea").await.unwrap(), "tea", "{place}");
    }
}

#[tokio::test]
async fn only_a_connection_silent_both_ways_is_idle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            socket.write_all(b".").await.unwrap();
        }
        std::future::pending::<()>().await;
    });
    let log = Log::default();
    let errors = log.clone();
    let addr = front(
        TcpProxy::builder([target])
            .idle_timeout(Duration::from_millis(600))
            .on_error(move |_, err| errors.add(err.to_string()))
            .build(),
    )
    .await;
    let start = Instant::now();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut got = Vec::new();
    let _ = timeout(SOON, stream.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got, b"............");
    assert!(
        start.elapsed() >= Duration::from_millis(1700),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(log.wait_for(1).await, ["no bytes for 600ms"]);
}

#[tokio::test]
async fn a_client_that_does_not_read_is_idle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = socket.write_all(&vec![0; 64 << 20]).await;
        std::future::pending::<()>().await;
    });
    let log = Log::default();
    let errors = log.clone();
    let addr = front(
        TcpProxy::builder([target])
            .idle_timeout(Duration::from_millis(300))
            .on_error(move |_, err| errors.add(err.to_string()))
            .build(),
    )
    .await;
    let _stream = TcpStream::connect(addr).await.unwrap();
    assert_eq!(log.wait_for(1).await, ["no bytes for 300ms"]);
}

#[tokio::test]
async fn no_more_connections_than_permitted() {
    let up = echo().await;
    let log = Log::default();
    let errors = log.clone();
    let addr = front(
        to(&up)
            .max_connections(2)
            .on_error(move |_, err| errors.add(err.to_string()))
            .build(),
    )
    .await;
    let mut a = TcpStream::connect(addr).await.unwrap();
    let mut b = TcpStream::connect(addr).await.unwrap();
    assert_eq!(ask(&mut a, "a").await.unwrap(), "a");
    assert_eq!(ask(&mut b, "b").await.unwrap(), "b");
    let mut c = TcpStream::connect(addr).await.unwrap();
    assert!(ended(&mut c).await);
    assert_eq!(log.wait_for(1).await, ["connection limit of 2 reached"]);
    assert_eq!(up.accepted.load(Ordering::SeqCst), 2);
    drop(a);
    let start = Instant::now();
    loop {
        let mut d = TcpStream::connect(addr).await.unwrap();
        if matches!(ask(&mut d, "d").await.as_deref(), Ok("d")) {
            break;
        }
        assert!(start.elapsed() < SOON, "the place of a closed one is lost");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(ask(&mut b, "b").await.unwrap(), "b");
}

#[tokio::test]
async fn stopping_closes_connections_and_waits_for_on_close() {
    let up = echo().await;
    let log = Log::default();
    let closed = log.clone();
    let proxy = to(&up)
        .on_close(move |c| {
            let closed = closed.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                closed.add(format!("{} {}", c.sent(), c.received()));
            }
        })
        .health_check(HealthCheck::new("").interval(Duration::from_millis(20)))
        .build();
    let stopper = proxy.stopper();
    let again = proxy.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = tokio::spawn(proxy.serve(listener));
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert_eq!(ask(&mut stream, "tea").await.unwrap(), "tea");
    stopper.stop();
    timeout(SOON, serving).await.unwrap().unwrap().unwrap();
    assert_eq!(log.lines(), ["3 3"]);
    assert!(ended(&mut stream).await);
    let probes = up.accepted.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        up.accepted.load(Ordering::SeqCst) <= probes + 1,
        "health checks go on"
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    timeout(SOON, again.serve(listener)).await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn every_byte_arrives_in_both_directions() {
    const SIZE: usize = 8 << 20;
    let sent: Arc<Vec<u8>> = Arc::new((0..SIZE).map(|i| (i * 31 % 251) as u8).collect());
    for hooked in [false, true] {
        let up = echo().await;
        let log = Log::default();
        let closed = log.clone();
        let mut proxy = to(&up).on_close(move |c: TcpConn| {
            closed.add(format!("{} {}", c.sent(), c.received()));
            async {}
        });
        if hooked {
            proxy = proxy
                .on_client_data(|_, data| async move { Ok(data) })
                .on_upstream_data(|_, data| async move { Ok(data.to_vec()) });
        }
        let stream = TcpStream::connect(front(proxy.build()).await)
            .await
            .unwrap();
        let (mut read, mut write) = stream.into_split();
        let body = sent.clone();
        let writing = tokio::spawn(async move {
            write.write_all(&body).await.unwrap();
            write.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        timeout(SOON, read.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        writing.await.unwrap();
        assert!(got == *sent, "{} of {SIZE} bytes", got.len());
        assert_eq!(log.wait_for(1).await, [format!("{SIZE} {SIZE}")]);
    }
}

#[tokio::test]
async fn an_upstream_that_does_not_answer_is_an_error() {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let dead = socket.local_addr().unwrap();
    let log = Log::default();
    let (closed, errors) = (log.clone(), log.clone());
    let addr = front(
        TcpProxy::builder([dead.to_string()])
            .connect_timeout(Duration::from_millis(500))
            .retries(3)
            .on_close(move |_| {
                closed.add("close");
                async {}
            })
            .on_error(move |c, err| errors.add(format!("{:?} {err}", c.target())))
            .build(),
    )
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert!(ended(&mut stream).await);
    let lines = log.wait_for(1).await;
    assert!(
        lines.len() == 1 && lines[0].starts_with(&format!("None connect to {dead}: ")),
        "{lines:?}"
    );
}

#[test]
fn settings_that_make_no_sense_panic() {
    let panics = |f: fn()| std::panic::catch_unwind(f).is_err();
    assert!(panics(|| drop(
        TcpProxy::builder(["http://db:5432"]).build()
    )));
    assert!(panics(|| drop(
        TcpProxy::builder(["db:1"]).max_connections(0)
    )));
    assert!(panics(|| drop(
        TcpProxy::builder(["db:1"]).idle_timeout(Duration::ZERO)
    )));
    assert!(!panics(|| drop(TcpProxy::builder(["[::1]:1"]).build())));
}
