//! An app that is asked to stop lets the running requests finish.
#![cfg(unix)]

use std::net::SocketAddr;
use std::time::Duration;

use goichi::{App, Context};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// SIGTERM and SIGINT stop the process as a `Stopper` does. The test starts
/// itself again as the app, since a signal reaches a whole process.
#[tokio::test]
async fn signals_stop_the_app() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    const CHILD: &str = "GOICHI_STOP_TEST_CHILD";

    if std::env::var_os(CHILD).is_some() {
        let mut app = App::new();
        app.get("/slow", |c: Context| async move {
            tokio::time::sleep(Duration::from_millis(700)).await;
            c.text("done")
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        println!("\nlistening {}", listener.local_addr().unwrap());
        app.serve(listener).await.unwrap();
        println!("\nstopped in order");
        return;
    }

    for signal in ["-TERM", "-INT"] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "signals_stop_the_app", "--nocapture"])
            .env(CHILD, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let addr: SocketAddr = loop {
            let mut line = String::new();
            assert!(
                out.read_line(&mut line).unwrap() > 0,
                "the app did not start"
            );
            if let Some(addr) = line.trim().strip_prefix("listening ") {
                break addr.parse().unwrap();
            }
        };
        let answer = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(b"GET /slow HTTP/1.1\r\nHost: test\r\n\r\n")
                .await
                .unwrap();
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer).await;
            answer
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        let sent = Command::new("kill")
            .args([signal, &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        let answer = answer.await.unwrap();
        assert!(answer.ends_with("done"), "{signal}: got {answer:?}");
        let mut rest = String::new();
        out.read_to_string(&mut rest).unwrap();
        assert!(rest.contains("stopped in order"), "{signal}: {rest}");
        assert!(child.wait().unwrap().success(), "{signal}");
    }
}
