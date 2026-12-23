use std::time::{Duration, SystemTime, UNIX_EPOCH};

use goichi::middleware::Jwt;
use goichi::mqtt::Mqtt;
use rumqttc::{AsyncClient, ConnectReturnCode, Event, MqttOptions, Packet, QoS};
use tokio::sync::mpsc;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn token() -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    Jwt::new(SECRET)
        .sign(&serde_json::json!({ "sub": "device-1", "exp": exp }))
        .unwrap()
}

fn options(id: &str, port: u16, password: Option<&str>) -> MqttOptions {
    let mut options = MqttOptions::new(id, "127.0.0.1", port);
    options.set_keep_alive(Duration::from_secs(5));
    if let Some(password) = password {
        options.set_credentials("ignored", password);
    }
    options
}

async fn connect(id: &str, port: u16, password: Option<&str>) -> (AsyncClient, rumqttc::EventLoop) {
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    AsyncClient::new(options(id, port, password), 16)
}

#[tokio::test(flavor = "multi_thread")]
async fn handlers_and_publisher_talk_to_clients_with_a_valid_token() {
    let port = free_port();
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    let broker = Mqtt::new(&format!("127.0.0.1:{port}"))
        .jwt(Jwt::new(SECRET))
        .subscribe("sensors/+/temp", move |topic, payload| {
            let seen_tx = seen_tx.clone();
            async move {
                let _ = seen_tx.send(format!("{topic}={}", String::from_utf8_lossy(&payload)));
            }
        });
    let publisher = broker.publisher();
    broker.start().unwrap();

    let token = token();
    let (client, mut events) = connect("device-1", port, Some(&token)).await;
    client.subscribe("alerts/#", QoS::AtMostOnce).await.unwrap();
    client
        .publish("sensors/kitchen/temp", QoS::AtMostOnce, false, "21.5")
        .await
        .unwrap();

    let mut received = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut published = false;
    while received.is_none() && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), events.poll()).await {
            Ok(Ok(Event::Incoming(Packet::SubAck(_)))) if !published => {
                publisher.publish("alerts/fire", "kitchen");
                published = true;
            }
            Ok(Ok(Event::Incoming(Packet::Publish(p)))) => {
                received = Some((
                    p.topic.clone(),
                    String::from_utf8_lossy(&p.payload).into_owned(),
                ));
            }
            Ok(Err(err)) => panic!("connection failed: {err}"),
            _ => {}
        }
    }
    assert_eq!(
        received,
        Some(("alerts/fire".to_owned(), "kitchen".to_owned()))
    );
    let polling = tokio::spawn(async move { while events.poll().await.is_ok() {} });
    let handled = tokio::time::timeout(Duration::from_secs(5), seen.recv())
        .await
        .unwrap();
    polling.abort();
    assert_eq!(handled.as_deref(), Some("sensors/kitchen/temp=21.5"));
}

#[test]
fn a_broker_without_jwt_refuses_to_listen_beyond_loopback() {
    for addr in [":0", "0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        let err = Mqtt::new(addr).start().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{addr}");
        assert!(
            err.to_string().contains("allow_anonymous()"),
            "{addr}: {err}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broker_without_jwt_serves_anonymous_clients_on_loopback() {
    let port = free_port();
    Mqtt::new(&format!("127.0.0.1:{port}")).start().unwrap();

    let (_client, mut events) = connect("local", port, None).await;
    let outcome = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.poll().await {
                Ok(Event::Incoming(Packet::ConnAck(ack))) => return Ok(ack.code),
                Ok(_) => {}
                Err(err) => return Err(err.to_string()),
            }
        }
    })
    .await
    .expect("broker answered");
    assert_eq!(outcome, Ok(ConnectReturnCode::Success));
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_clients_without_a_valid_token() {
    let port = free_port();
    Mqtt::new(&format!("127.0.0.1:{port}"))
        .jwt(Jwt::new(SECRET))
        .start()
        .unwrap();

    for password in [None, Some("forged")] {
        let (_client, mut events) = connect("intruder", port, password).await;
        let outcome = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match events.poll().await {
                    Ok(Event::Incoming(Packet::ConnAck(ack))) => return Ok(ack.code),
                    Ok(_) => {}
                    Err(err) => return Err(err.to_string()),
                }
            }
        })
        .await
        .expect("broker answered");
        assert_ne!(outcome, Ok(ConnectReturnCode::Success), "{password:?}");
    }
}

#[test]
fn a_v5_listener_without_jwt_refuses_to_listen_beyond_loopback() {
    let err = Mqtt::new("127.0.0.1:0").v5(":0").start().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("allow_anonymous()"), "{err}");
}

async fn v5_connect(
    id: &str,
    port: u16,
    password: Option<&str>,
) -> (rumqttc::v5::AsyncClient, rumqttc::v5::EventLoop) {
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut options = rumqttc::v5::MqttOptions::new(id, "127.0.0.1", port);
    options.set_keep_alive(Duration::from_secs(5));
    if let Some(password) = password {
        options.set_credentials("ignored", password);
    }
    rumqttc::v5::AsyncClient::new(options, 16)
}

#[tokio::test(flavor = "multi_thread")]
async fn v5_clients_share_topics_with_handlers_and_the_publisher() {
    use rumqttc::v5::mqttbytes::QoS as QoS5;
    use rumqttc::v5::mqttbytes::v5::{ConnectReturnCode as Code5, Packet as Packet5};
    use rumqttc::v5::{ConnectionError, Event as Event5};

    let (port, port_v5) = (free_port(), free_port());
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    let broker = Mqtt::new(&format!("127.0.0.1:{port}"))
        .v5(&format!("127.0.0.1:{port_v5}"))
        .jwt(Jwt::new(SECRET))
        .subscribe("sensors/#", move |topic, payload| {
            let seen_tx = seen_tx.clone();
            async move {
                let _ = seen_tx.send(format!("{topic}={}", String::from_utf8_lossy(&payload)));
            }
        });
    let publisher = broker.publisher();
    broker.start().unwrap();

    let token = token();
    let (client, mut events) = v5_connect("device-5", port_v5, Some(&token)).await;
    client
        .subscribe("alerts/#", QoS5::AtMostOnce)
        .await
        .unwrap();
    client
        .publish("sensors/hall/temp", QoS5::AtMostOnce, false, "19")
        .await
        .unwrap();

    let mut connected = false;
    let mut received = None;
    let mut published = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while received.is_none() && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), events.poll()).await {
            Ok(Ok(Event5::Incoming(Packet5::ConnAck(ack)))) => {
                connected = ack.code == Code5::Success;
            }
            Ok(Ok(Event5::Incoming(Packet5::SubAck(_)))) if !published => {
                publisher.publish("alerts/fire", "hall");
                published = true;
            }
            Ok(Ok(Event5::Incoming(Packet5::Publish(p)))) => {
                received = Some(format!(
                    "{}={}",
                    String::from_utf8_lossy(&p.topic),
                    String::from_utf8_lossy(&p.payload)
                ));
            }
            Ok(Err(err)) => panic!("v5 client: {err}"),
            _ => {}
        }
    }
    assert!(connected);
    assert_eq!(received.as_deref(), Some("alerts/fire=hall"));
    let polling = tokio::spawn(async move { while events.poll().await.is_ok() {} });
    let handled = tokio::time::timeout(Duration::from_secs(5), seen.recv())
        .await
        .unwrap();
    polling.abort();
    assert_eq!(handled.as_deref(), Some("sensors/hall/temp=19"));

    for password in [None, Some("forged")] {
        let (_client, mut events) = v5_connect("intruder-5", port_v5, password).await;
        let outcome = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match events.poll().await {
                    Ok(Event5::Incoming(Packet5::ConnAck(ack))) => return Ok(ack.code),
                    Ok(_) => {}
                    Err(ConnectionError::ConnectionRefused(code)) => return Ok(code),
                    Err(err) => return Err(err.to_string()),
                }
            }
        })
        .await
        .expect("broker answered");
        assert_ne!(outcome, Ok(Code5::Success), "{password:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn both_protocol_versions_share_one_port() {
    use rumqttc::v5::Event as Event5;
    use rumqttc::v5::mqttbytes::QoS as QoS5;
    use rumqttc::v5::mqttbytes::v5::Packet as Packet5;

    let port = free_port();
    Mqtt::new(&format!("127.0.0.1:{port}"))
        .jwt(Jwt::new(SECRET))
        .start()
        .unwrap();
    let token = token();

    let (v5, mut v5_events) = v5_connect("listener-5", port, Some(&token)).await;
    v5.subscribe("chat/#", QoS5::AtLeastOnce).await.unwrap();
    let (v4, mut v4_events) = connect("talker-4", port, Some(&token)).await;
    tokio::spawn(async move { while v4_events.poll().await.is_ok() {} });

    let mut received = None;
    let mut published = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while received.is_none() && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), v5_events.poll()).await {
            Ok(Ok(Event5::Incoming(Packet5::SubAck(_)))) if !published => {
                v4.publish("chat/room", QoS::AtLeastOnce, false, "from v4")
                    .await
                    .unwrap();
                published = true;
            }
            Ok(Ok(Event5::Incoming(Packet5::Publish(p)))) => {
                received = Some(String::from_utf8_lossy(&p.payload).into_owned());
            }
            Ok(Err(err)) => panic!("v5 client: {err}"),
            _ => {}
        }
    }
    assert_eq!(received.as_deref(), Some("from v4"));
}

#[tokio::test(flavor = "multi_thread")]
async fn wills_are_published_only_when_a_client_vanishes() {
    let port = free_port();
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    Mqtt::new(&format!("127.0.0.1:{port}"))
        .jwt(Jwt::new(SECRET))
        .subscribe("status/#", move |topic, payload| {
            let seen_tx = seen_tx.clone();
            async move {
                let _ = seen_tx.send(format!("{topic}={}", String::from_utf8_lossy(&payload)));
            }
        })
        .start()
        .unwrap();
    let token = token();

    let with_will = |id: &str| {
        let mut o = options(id, port, Some(&token));
        o.set_last_will(rumqttc::LastWill::new(
            format!("status/{id}"),
            "offline",
            QoS::AtLeastOnce,
            false,
        ));
        AsyncClient::new(o, 16)
    };

    let (polite, mut polite_events) = with_will("polite");
    wait_connack(&mut polite_events).await;
    polite.disconnect().await.unwrap();
    while polite_events.poll().await.is_ok() {}

    let (_vanishing, mut vanishing_events) = with_will("vanishing");
    wait_connack(&mut vanishing_events).await;
    drop(vanishing_events);

    let got = tokio::time::timeout(Duration::from_secs(10), seen.recv())
        .await
        .expect("a will arrived");
    assert_eq!(got.as_deref(), Some("status/vanishing=offline"));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), seen.recv())
            .await
            .is_err(),
        "a clean disconnect must not publish the will"
    );
}

async fn wait_connack(events: &mut rumqttc::EventLoop) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Event::Incoming(Packet::ConnAck(ack)) = events.poll().await.unwrap() {
                assert_eq!(ack.code, ConnectReturnCode::Success);
                return;
            }
        }
    })
    .await
    .expect("connack");
}

#[tokio::test(flavor = "multi_thread")]
async fn silent_and_foreign_connections_do_not_hold_up_clients() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let port = free_port();
    Mqtt::new(&format!("127.0.0.1:{port}"))
        .jwt(Jwt::new(SECRET))
        .start()
        .unwrap();
    let _silent: Vec<_> = futures_join(port, 20).await;

    let mut http = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    http.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(2), http.read(&mut buf))
        .await
        .expect("a foreign protocol is closed at once");
    assert!(matches!(closed, Ok(0) | Err(_)));

    let token = token();
    let (_client, mut events) = connect("busy", port, Some(&token)).await;
    tokio::time::timeout(Duration::from_secs(2), wait_connack(&mut events))
        .await
        .expect("a real client is served next to silent ones");
}

async fn futures_join(port: u16, n: usize) -> Vec<tokio::net::TcpStream> {
    let mut held = Vec::new();
    for _ in 0..n {
        held.push(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap(),
        );
    }
    held
}

#[test]
fn a_taken_port_is_an_error_from_start() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _guard = runtime.enter();
    let err = Mqtt::new(&format!("127.0.0.1:{port}"))
        .jwt(Jwt::new(SECRET))
        .start()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse, "{err}");
}

#[tokio::test]
async fn a_handler_that_panics_does_not_end_its_subscription() {
    let port = free_port();
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    let broker =
        Mqtt::new(&format!("127.0.0.1:{port}")).subscribe("jobs/#", move |_topic, payload| {
            let seen_tx = seen_tx.clone();
            async move {
                assert_ne!(&payload[..], b"boom", "handler failed on purpose");
                let _ = seen_tx.send(String::from_utf8_lossy(&payload).into_owned());
            }
        });
    let publisher = broker.publisher();
    broker.start().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    publisher.publish("jobs/a", "boom");
    publisher.publish("jobs/a", "after");
    let got = tokio::time::timeout(Duration::from_secs(5), seen.recv()).await;
    assert_eq!(
        got.ok().flatten().as_deref(),
        Some("after"),
        "a panic in one call ended the subscription"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handler_gets_every_message_of_a_burst_and_those_after_it() {
    let port = free_port();
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    let broker = Mqtt::new(&format!("127.0.0.1:{port}")).subscribe("burst", move |_, payload| {
        let seen_tx = seen_tx.clone();
        async move {
            let _ = seen_tx.send(String::from_utf8_lossy(&payload).into_owned());
        }
    });
    let publisher = broker.publisher();
    broker.start().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    for round in 0..3 {
        for i in 0..2000 {
            publisher.publish("burst", format!("{round}/{i}"));
        }
        for i in 0..2000 {
            let got = tokio::time::timeout(Duration::from_secs(5), seen.recv())
                .await
                .unwrap_or_else(|_| panic!("the handler stopped before {round}/{i}"));
            assert_eq!(got, Some(format!("{round}/{i}")));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_cannot_take_the_place_of_a_handler() {
    let port = free_port();
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    Mqtt::new(&format!("127.0.0.1:{port}"))
        .subscribe("orders", move |_, payload| {
            let _ = seen_tx.send(payload);
            async {}
        })
        .start()
        .unwrap();
    for id in ["goichi-sub-0", "goichi-publisher", "goichi-will"] {
        let (client, mut events) = connect(id, port, None).await;
        let connected = async {
            while !matches!(
                events.poll().await.unwrap(),
                Event::Incoming(Packet::ConnAck(_))
            ) {}
        };
        tokio::time::timeout(Duration::from_secs(5), connected)
            .await
            .unwrap();
        client
            .publish("orders", QoS::AtMostOnce, false, id)
            .await
            .unwrap();
        let polling = tokio::spawn(async move { while events.poll().await.is_ok() {} });
        let handled = tokio::time::timeout(Duration::from_secs(5), seen.recv()).await;
        polling.abort();
        assert_eq!(handled.ok().flatten().as_deref(), Some(id.as_bytes()));
    }
}
