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
    let handled = tokio::time::timeout(Duration::from_secs(5), seen.recv())
        .await
        .unwrap();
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
    let handled = tokio::time::timeout(Duration::from_secs(5), seen.recv())
        .await
        .unwrap();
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
