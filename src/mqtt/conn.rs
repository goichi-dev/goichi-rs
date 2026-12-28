use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use rumqttd::local::{LinkRx, LinkTx};
use rumqttd::protocol::Error as CodecError;
use rumqttd::protocol::v4::V4;
use rumqttd::protocol::v5::V5;
use rumqttd::protocol::{
    ConnAck, ConnectReturnCode, Disconnect, DisconnectReasonCode, LastWill, LastWillProperties,
    Packet, Protocol, PublishProperties, QoS,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use super::{LinkOptions, NewLink};
use crate::middleware::Jwt;

const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECT_HEADER: usize = 14;

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

pub(crate) struct Shared {
    pub(crate) new_link: NewLink,
    pub(crate) jwt: Option<Jwt>,
    pub(crate) max_payload: usize,
    pub(crate) max_inflight: usize,
    pub(crate) connect_timeout: Duration,
    pub(crate) wills: Arc<Wills>,
    #[cfg(feature = "tls")]
    pub(crate) tls: Option<crate::tls::config::Acceptor>,
}

struct Network {
    io: Box<dyn Io>,
    read: BytesMut,
    write: BytesMut,
    codec: Box<dyn Protocol + Send>,
    max_size: usize,
    max_batch: usize,
    keepalive: Option<Duration>,
}

impl Network {
    async fn fill(&mut self, at_least: usize) -> io::Result<()> {
        self.read.reserve(at_least.min(self.max_size));
        let mut got = 0;
        while got < at_least {
            let n = match self.keepalive {
                Some(limit) => tokio::time::timeout(limit, self.io.read_buf(&mut self.read))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "keep alive"))??,
                None => self.io.read_buf(&mut self.read).await?,
            };
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            got += n;
        }
        Ok(())
    }

    async fn read(&mut self) -> io::Result<Packet> {
        loop {
            match self.codec.read_mut(&mut self.read, self.max_size) {
                Ok(packet) => return Ok(packet),
                Err(CodecError::InsufficientBytes(required)) => self.fill(required).await?,
                Err(e) => return Err(invalid(e)),
            }
        }
    }

    fn read_more(&mut self, batch: &mut VecDeque<Packet>) -> io::Result<()> {
        while batch.len() < self.max_batch {
            match self.codec.read_mut(&mut self.read, self.max_size) {
                Ok(packet) => batch.push_back(packet),
                Err(CodecError::InsufficientBytes(_)) => break,
                Err(e) => return Err(invalid(e)),
            }
        }
        Ok(())
    }

    async fn write(&mut self, packets: impl IntoIterator<Item = Packet>) -> io::Result<()> {
        for packet in packets {
            self.codec.write(packet, &mut self.write).map_err(invalid)?;
        }
        if self.write.is_empty() {
            return Ok(());
        }
        let io = &mut self.io;
        let buf = &self.write;
        tokio::time::timeout(WRITE_TIMEOUT, async {
            io.write_all(buf).await?;
            io.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write"))??;
        self.write.clear();
        Ok(())
    }
}

fn invalid(e: CodecError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Reads the protocol level of a CONNECT packet at the start of `buf`:
/// `Ok(None)` while more bytes are needed, `Err` when it is not a CONNECT.
fn connect_level(buf: &[u8]) -> Result<Option<u8>, ()> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    if first != 0x10 {
        return Err(());
    }
    let mut at = 1;
    loop {
        let Some(&byte) = buf.get(at) else {
            return Ok(None);
        };
        at += 1;
        if byte & 0x80 == 0 {
            break;
        }
        if at == 5 {
            return Err(());
        }
    }
    let Some(len) = buf.get(at..at + 2) else {
        return Ok(None);
    };
    let name = usize::from(u16::from_be_bytes([len[0], len[1]]));
    if name != 4 {
        return Err(());
    }
    Ok(buf.get(at + 2 + name).copied())
}

pub(crate) async fn serve(stream: TcpStream, peer: SocketAddr, shared: Arc<Shared>) {
    let Some(io) = wrap(stream, peer, &shared).await else {
        return;
    };
    let Ok(Some((network, packet))) =
        tokio::time::timeout(shared.connect_timeout, handshake(io, &shared)).await
    else {
        return;
    };
    session(network, packet, &shared).await;
}

#[cfg(feature = "tls")]
async fn wrap(stream: TcpStream, peer: SocketAddr, shared: &Shared) -> Option<Box<dyn Io>> {
    match &shared.tls {
        Some(acceptor) => {
            let (stream, _) = acceptor.accept(stream, peer).await?;
            Some(Box::new(stream))
        }
        None => Some(Box::new(stream)),
    }
}

#[cfg(not(feature = "tls"))]
async fn wrap(stream: TcpStream, _peer: SocketAddr, _shared: &Shared) -> Option<Box<dyn Io>> {
    Some(Box::new(stream))
}

async fn handshake(io: Box<dyn Io>, shared: &Shared) -> Option<(Network, Packet)> {
    let mut network = Network {
        io,
        read: BytesMut::with_capacity(4 * 1024),
        write: BytesMut::with_capacity(4 * 1024),
        codec: Box::new(V4),
        max_size: shared.max_payload,
        max_batch: shared.max_inflight,
        keepalive: None,
    };
    let level = loop {
        match connect_level(&network.read) {
            Ok(Some(level)) => break level,
            Ok(None) if network.read.len() < MAX_CONNECT_HEADER => network.fill(1).await.ok()?,
            _ => return None,
        }
    };
    network.codec = match level {
        4 => Box::new(V4),
        5 => Box::new(V5),
        _ => {
            let refused = ConnAck {
                session_present: false,
                code: ConnectReturnCode::RefusedProtocolVersion,
            };
            let _ = network.write([Packet::ConnAck(refused, None)]).await;
            return None;
        }
    };
    let packet = network.read().await.ok()?;
    let Packet::Connect(connect, _, _, _, login) = &packet else {
        return None;
    };

    let refuse = |code| {
        Packet::ConnAck(
            ConnAck {
                session_present: false,
                code,
            },
            None,
        )
    };
    if let Some(jwt) = &shared.jwt {
        let ok = match login {
            Some(login) => jwt.check(&login.password).await.is_ok(),
            None => false,
        };
        if !ok {
            let _ = network
                .write([refuse(ConnectReturnCode::BadUserNamePassword)])
                .await;
            return None;
        }
    }
    if connect.keep_alive == 0 {
        return None;
    }
    if connect.client_id.is_empty() && !connect.clean_session {
        let _ = network
            .write([refuse(ConnectReturnCode::ClientIdentifierNotValid)])
            .await;
        return None;
    }
    Some((network, packet))
}

enum End {
    Client(DisconnectReasonCode),
    Network,
    Router,
}

async fn session(mut network: Network, packet: Packet, shared: &Shared) {
    let Packet::Connect(connect, props, will, will_props, _) = packet else {
        return;
    };
    let mut client_id = connect.client_id;
    let assigned = client_id.is_empty().then(random_client_id);
    if let Some(id) = &assigned {
        client_id = id.clone();
    }
    shared.wills.take_over(&client_id, connect.clean_session);

    let options = LinkOptions {
        client_id: client_id.clone(),
        clean_session: connect.clean_session,
        dynamic_filters: true,
        topic_alias_max: props.as_ref().and_then(|p| p.topic_alias_max).unwrap_or(0),
    };
    let new_link = shared.new_link.clone();
    let Ok(Ok((mut link_tx, mut link_rx, ack))) =
        tokio::task::spawn_blocking(move || new_link(options)).await
    else {
        return;
    };
    let Some(mut ack) = Option::<Packet>::from(ack) else {
        return;
    };
    if let Packet::ConnAck(_, ack_props) = &mut ack
        && assigned.is_some()
    {
        ack_props
            .get_or_insert_with(Default::default)
            .assigned_client_identifier = assigned;
    }

    let pending_will = will.map(|will| {
        let session_expiry = props
            .as_ref()
            .and_then(|p| p.session_expiry_interval)
            .unwrap_or(0);
        let will_delay = will_props
            .as_ref()
            .and_then(|p| p.delay_interval)
            .unwrap_or(0);
        let delay = Duration::from_secs(u64::from(session_expiry.min(will_delay)));
        (shared.wills.register(&client_id), will, will_props, delay)
    });

    let end = if network.write([ack]).await.is_err() {
        End::Network
    } else {
        let keepalive = Duration::from_secs(u64::from(connect.keep_alive));
        network.keepalive = Some(keepalive + keepalive / 2);
        run(&mut network, &mut link_tx, &mut link_rx).await
    };

    let publish_will = match end {
        End::Client(DisconnectReasonCode::DisconnectWithWillMessage) => true,
        End::Client(_) => false,
        End::Network => {
            let gone = Disconnect {
                reason_code: DisconnectReasonCode::UnspecifiedError,
            };
            let _ = link_tx.send(Packet::Disconnect(gone, None)).await;
            true
        }
        End::Router => true,
    };
    drop(link_rx);
    drop(link_tx);

    if let Some(((id, signal), will, will_props, delay)) = pending_will {
        if publish_will {
            shared
                .wills
                .schedule(client_id, id, signal, will, will_props, delay);
        } else {
            shared.wills.forget(&client_id, id);
        }
    }
}

async fn run(network: &mut Network, link_tx: &mut LinkTx, link_rx: &mut LinkRx) -> End {
    let mut incoming = VecDeque::new();
    let mut outgoing = Vec::new();
    loop {
        tokio::select! {
            read = network.read() => {
                let Ok(packet) = read else {
                    return End::Network;
                };
                incoming.push_back(packet);
                if network.read_more(&mut incoming).is_err() {
                    return End::Network;
                }
                let disconnect = incoming.iter().position(|p| matches!(p, Packet::Disconnect(..)));
                let reason = disconnect.map(|at| {
                    incoming.truncate(at + 1);
                    match &incoming[at] {
                        Packet::Disconnect(d, _) => d.reason_code,
                        _ => DisconnectReasonCode::NormalDisconnection,
                    }
                });
                let last = incoming.pop_back().expect("one packet was read");
                link_tx.buffer().extend(incoming.drain(..));
                if link_tx.send(last).await.is_err() {
                    return End::Router;
                }
                if let Some(reason) = reason {
                    return End::Client(reason);
                }
            }
            notified = link_rx.next() => {
                let Ok(first) = notified else {
                    return End::Router;
                };
                let mut unscheduled = false;
                let mut next = first;
                loop {
                    if let Some(notification) = next {
                        match Option::<Packet>::from(notification) {
                            Some(packet) => outgoing.push(packet),
                            None => unscheduled = true,
                        }
                    }
                    match link_rx.recv_deadline(Instant::now()) {
                        Ok(Some(more)) => next = Some(more),
                        _ => break,
                    }
                }
                if network.write(outgoing.drain(..)).await.is_err() {
                    return End::Network;
                }
                if unscheduled && link_rx.wake().await.is_err() {
                    return End::Router;
                }
            }
        }
    }
}

pub(crate) fn random_client_id() -> String {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).expect("mqtt: no system randomness");
    let mut id = String::from("goichi-");
    for b in bytes {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

type Signal = oneshot::Receiver<bool>;

/// Last-will messages of clients that went away, published by goichi
/// rather than the router so that abnormal disconnects are reported.
pub(crate) struct Wills {
    pending: Mutex<HashMap<String, (u64, oneshot::Sender<bool>)>>,
    next_id: AtomicU64,
    tx: mpsc::UnboundedSender<(LastWill, Option<LastWillProperties>)>,
}

impl Wills {
    pub(crate) fn start(mut link_tx: LinkTx, mut link_rx: LinkRx) -> Arc<Self> {
        let (tx, mut rx) = mpsc::unbounded_channel::<(LastWill, Option<LastWillProperties>)>();
        tokio::spawn(async move {
            let mut pkid: u16 = 0;
            while let Some((will, props)) = rx.recv().await {
                pkid = pkid.wrapping_add(1).max(1);
                let Some(publish) = will_publish(will, props, pkid) else {
                    continue;
                };
                if link_tx.send(publish).await.is_err() {
                    return;
                }
            }
        });
        tokio::spawn(async move { while link_rx.next().await.is_ok() {} });
        Arc::new(Self {
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            tx,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, (u64, oneshot::Sender<bool>)>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn take_over(&self, client_id: &str, clean_session: bool) {
        if let Some((_, signal)) = self.lock().remove(client_id) {
            let _ = signal.send(clean_session);
        }
    }

    fn register(&self, client_id: &str) -> (u64, Signal) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.lock().insert(client_id.to_owned(), (id, tx));
        (id, rx)
    }

    fn forget(&self, client_id: &str, id: u64) {
        let mut pending = self.lock();
        if pending
            .get(client_id)
            .is_some_and(|(current, _)| *current == id)
        {
            pending.remove(client_id);
        }
    }

    fn schedule(
        self: &Arc<Self>,
        client_id: String,
        id: u64,
        signal: Signal,
        will: LastWill,
        props: Option<LastWillProperties>,
        delay: Duration,
    ) {
        let wills = self.clone();
        tokio::spawn(async move {
            let fire = match tokio::time::timeout(delay, signal).await {
                Ok(Ok(fire)) => fire,
                Ok(Err(_)) => return,
                Err(_) => {
                    wills.forget(&client_id, id);
                    true
                }
            };
            if fire {
                let _ = wills.tx.send((will, props));
            }
        });
    }
}

fn will_publish(will: LastWill, props: Option<LastWillProperties>, pkid: u16) -> Option<Packet> {
    let topic = std::str::from_utf8(&will.topic).ok()?;
    if topic.is_empty() || topic.contains(['+', '#']) || topic.len() > usize::from(u16::MAX) {
        return None;
    }
    let qos = match will.qos {
        QoS::AtMostOnce => 0u8,
        _ => 1,
    };
    let mut body = BytesMut::with_capacity(topic.len() + will.message.len() + 4);
    body.put_u16(topic.len() as u16);
    body.put_slice(topic.as_bytes());
    if qos > 0 {
        body.put_u16(pkid);
    }
    body.put_slice(&will.message);

    let mut frame = BytesMut::with_capacity(body.len() + 5);
    frame.put_u8(0x30 | (qos << 1) | u8::from(will.retain));
    let mut remaining = body.len();
    loop {
        let mut byte = (remaining % 128) as u8;
        remaining /= 128;
        if remaining > 0 {
            byte |= 0x80;
        }
        frame.put_u8(byte);
        if remaining == 0 {
            break;
        }
    }
    frame.put_slice(&body);
    let Ok(Packet::Publish(publish, _)) = V4.read_mut(&mut frame, usize::MAX) else {
        return None;
    };
    let properties = props.map(|p| PublishProperties {
        payload_format_indicator: p.payload_format_indicator,
        message_expiry_interval: p.message_expiry_interval,
        response_topic: p.response_topic,
        correlation_data: p.correlation_data,
        user_properties: p.user_properties,
        content_type: p.content_type,
        ..Default::default()
    });
    Some(Packet::Publish(publish, properties))
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    #[test]
    fn reads_the_connect_protocol_level() {
        let v4 = [0x10, 0x0c, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02];
        let v5 = [0x10, 0x80, 0x01, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x05];
        assert_eq!(connect_level(&v4), Ok(Some(4)));
        assert_eq!(connect_level(&v5), Ok(Some(5)));
        for cut in 0..v4.len() - 2 {
            assert_eq!(connect_level(&v4[..cut]), Ok(None), "{cut}");
        }
        assert_eq!(connect_level(b"GET / HTTP/1.1\r\n"), Err(()));
        assert_eq!(
            connect_level(&[0x10, 0x80, 0x80, 0x80, 0x80, 0x01]),
            Err(())
        );
        assert_eq!(
            connect_level(&[
                0x10, 0x0e, 0x00, 0x06, b'M', b'Q', b'I', b's', b'd', b'p', 0x03
            ]),
            Err(())
        );
    }

    #[test]
    fn builds_will_publishes() {
        let will = LastWill {
            topic: Bytes::from_static(b"status/dev-1"),
            message: Bytes::from_static(b"offline"),
            qos: QoS::ExactlyOnce,
            retain: true,
        };
        let Some(Packet::Publish(publish, None)) = will_publish(will.clone(), None, 7) else {
            panic!("no publish");
        };
        assert_eq!(&publish.topic[..], b"status/dev-1");
        assert_eq!(&publish.payload[..], b"offline");
        assert!(publish.retain);

        let wildcard = LastWill {
            topic: Bytes::from_static(b"status/#"),
            ..will
        };
        assert!(will_publish(wildcard, None, 1).is_none());
    }
}
