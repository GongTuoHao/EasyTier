use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
    time::Duration,
};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures::{sink, stream};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use sha2::Sha256;
use socket2::SockRef;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex as AsyncMutex, mpsc, oneshot},
    task::{AbortHandle, JoinSet},
    time::timeout,
};
use webrtc_dtls::{cipher_suite::CipherSuiteId, config::Config, conn::DTLSConn};
use webrtc_util::{Error as ConnError, conn::Conn};

use crate::{
    common::config::NetworkIdentity,
    proto::common::TunnelInfo,
    tunnel::{FromUrl, build_url_from_socket_addr},
};
use easytier_core::{
    packet::{PEER_MANAGER_HEADER_SIZE, ZCPacket, ZCPacketType},
    tunnel::{IpVersion, Tunnel, TunnelError, wrapper::TunnelWrapper},
};

const SCHEME: &str = "dtls";
const MAX_PAYLOAD: usize = 1400;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const PROBE_RETRY: Duration = Duration::from_millis(250);
const MAX_PENDING: usize = 32;
// A Sunshine keyframe burst can arrive before the relay has drained its first
// receive batch. Keep each association bounded without discarding that burst.
const MAX_DATAGRAMS: usize = 1024;
const READY: u8 = 1;

type Key = [u8; 32];
type Token = [u8; 4];
type PendingKey = (IpAddr, Token);
type Result<T> = std::result::Result<T, TunnelError>;

fn derive(key: &[u8], label: &[u8], pieces: &[&[u8]]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC supports arbitrary key lengths");
    mac.update(b"easytier-dtls-v1\0");
    mac.update(label);
    for piece in pieces {
        mac.update(piece);
    }
    mac
}

fn tag(key: &[u8], label: &[u8], pieces: &[&[u8]]) -> Key {
    derive(key, label, pieces).finalize().into_bytes().into()
}

pub(crate) fn network_key(identity: NetworkIdentity) -> Option<Key> {
    let secret = identity
        .network_secret
        .filter(|secret| !secret.is_empty())?;
    Some(tag(
        secret.as_bytes(),
        b"network\0",
        &[identity.network_name.as_bytes()],
    ))
}

fn invalid(detail: &str) -> TunnelError {
    TunnelError::InvalidPacket(detail.to_owned())
}

fn auth_error() -> TunnelError {
    invalid("DTLS transport control authentication failed")
}

fn dtls_error(error: webrtc_dtls::Error) -> TunnelError {
    TunnelError::Anyhow(error.into())
}

fn tune_buffer(socket: &UdpSocket) {
    let socket = SockRef::from(socket);
    if let Err(error) = socket.set_recv_buffer_size(2 * 1024 * 1024) {
        tracing::debug!(%error, "could not enlarge DTLS UDP receive buffer");
    }
    tracing::debug!(actual = ?socket.recv_buffer_size(), "DTLS UDP receive buffer");
}

#[derive(Default)]
struct Sessions {
    pending: HashMap<PendingKey, Option<oneshot::Sender<Arc<ServerDatagrams>>>>,
    active: HashMap<SocketAddr, Route>,
}

struct Route {
    token: Token,
    tx: mpsc::Sender<Bytes>,
    dropped: u64,
}

impl Route {
    fn enqueue(&mut self, data: &[u8], address: SocketAddr) {
        match self.tx.try_reserve() {
            Ok(permit) => permit.send(Bytes::copy_from_slice(data)),
            Err(mpsc::error::TrySendError::Full(())) => {
                self.dropped += 1;
                if self.dropped.is_power_of_two() {
                    tracing::warn!(
                        %address,
                        dropped = self.dropped,
                        capacity = MAX_DATAGRAMS,
                        "DTLS receive queue full",
                    );
                }
            }
            Err(mpsc::error::TrySendError::Closed(())) => {}
        }
    }
}

struct Reservation {
    sessions: Arc<Mutex<Sessions>>,
    key: PendingKey,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.sessions.lock().pending.remove(&self.key);
    }
}

struct ServerDatagrams {
    socket: Arc<UdpSocket>,
    address: SocketAddr,
    token: Token,
    sessions: Weak<Mutex<Sessions>>,
    rx: AsyncMutex<mpsc::Receiver<Bytes>>,
}

impl ServerDatagrams {
    fn release_route(&self) {
        if let Some(sessions) = self.sessions.upgrade() {
            let mut sessions = sessions.lock();
            if sessions
                .active
                .get(&self.address)
                .is_some_and(|route| route.token == self.token)
            {
                sessions.active.remove(&self.address);
            }
        }
    }
}

impl Drop for ServerDatagrams {
    fn drop(&mut self) {
        self.release_route();
    }
}

#[async_trait]
impl Conn for ServerDatagrams {
    async fn connect(&self, target: SocketAddr) -> std::result::Result<(), ConnError> {
        if target != self.address {
            return Err(ConnError::ErrAddrNotUdpAddr);
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> std::result::Result<usize, ConnError> {
        let data = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(ConnError::ErrUseClosedNetworkConn)?;
        if data.len() > buf.len() {
            return Err(ConnError::ErrBufferShort);
        }
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }

    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> std::result::Result<(usize, SocketAddr), ConnError> {
        Ok((self.recv(buf).await?, self.address))
    }

    async fn send(&self, buf: &[u8]) -> std::result::Result<usize, ConnError> {
        Ok(self.socket.send_to(buf, self.address).await?)
    }

    async fn send_to(
        &self,
        buf: &[u8],
        target: SocketAddr,
    ) -> std::result::Result<usize, ConnError> {
        self.connect(target).await?;
        self.send(buf).await
    }

    fn local_addr(&self) -> std::result::Result<SocketAddr, ConnError> {
        Ok(self.socket.local_addr()?)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    async fn close(&self) -> std::result::Result<(), ConnError> {
        self.release_route();
        Ok(())
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

async fn receive_datagrams(
    socket: Arc<UdpSocket>,
    sessions: Arc<Mutex<Sessions>>,
) -> io::Result<()> {
    // Windows reports WSAEMSGSIZE on oversized datagrams. Drain them without
    // shutting down the shared listener or forwarding truncated records.
    let mut buf = vec![0; u16::MAX as usize];
    loop {
        let (len, address) = socket.recv_from(&mut buf).await?;
        if len > 2048 {
            continue;
        }
        let data = &buf[..len];
        let Ok(token) = Token::try_from(data) else {
            if let Some(route) = sessions.lock().active.get_mut(&address) {
                route.enqueue(data, address);
            }
            continue;
        };
        let (echo, new_route) = {
            let mut sessions_guard = sessions.lock();
            if let Some(route) = sessions_guard.active.get(&address) {
                (route.token == token, None)
            } else if let Some(ready) = sessions_guard
                .pending
                .get_mut(&(address.ip(), token))
                .and_then(Option::take)
            {
                let (tx, rx) = mpsc::channel(MAX_DATAGRAMS);
                sessions_guard.active.insert(
                    address,
                    Route {
                        token,
                        tx,
                        dropped: 0,
                    },
                );
                let datagrams = Arc::new(ServerDatagrams {
                    socket: socket.clone(),
                    address,
                    token,
                    sessions: Arc::downgrade(&sessions),
                    rx: AsyncMutex::new(rx),
                });
                (true, Some((ready, datagrams)))
            } else {
                (false, None)
            }
        };
        if echo {
            if let Some((ready, datagrams)) = new_route {
                let _ = ready.send(datagrams);
            }
            let _ = socket.send_to(&token, address).await;
        }
    }
}

struct SecureDatagrams(Arc<DTLSConn>);

impl Drop for SecureDatagrams {
    fn drop(&mut self) {
        let dtls = self.0.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = timeout(Duration::from_secs(1), dtls.close()).await;
            });
        }
    }
}

async fn secure_tunnel(
    socket: Arc<dyn Conn + Send + Sync>,
    remote: SocketAddr,
    key: Key,
    is_client: bool,
) -> Result<Box<dyn Tunnel>> {
    let local = socket
        .local_addr()
        .map_err(|error| TunnelError::Anyhow(error.into()))?;
    let config = Config {
        cipher_suites: vec![CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256],
        psk: Some(Arc::new(move |_| Ok(key.to_vec()))),
        psk_identity_hint: Some(b"easytier-dtls-v1".to_vec()),
        flight_interval: PROBE_RETRY,
        replay_protection_window: 512,
        ..Default::default()
    };
    let conn = DTLSConn::new(socket, config, is_client, None)
        .await
        .map_err(dtls_error)?;
    let datagrams = Arc::new(SecureDatagrams(Arc::new(conn)));
    let stream = stream::unfold(datagrams.clone(), |conn| async move {
        let mut buf = [0; MAX_PAYLOAD];
        let result = match conn.0.read(&mut buf, None).await {
            Ok(size) if size >= PEER_MANAGER_HEADER_SIZE => Ok(ZCPacket::new_from_buf(
                BytesMut::from(&buf[..size]),
                ZCPacketType::DummyTunnel,
            )),
            Ok(_) => Err(invalid("short DTLS tunnel packet")),
            Err(error) => Err(dtls_error(error)),
        };
        Some((result, conn))
    });
    let sink = sink::unfold(datagrams, |conn, packet: ZCPacket| async move {
        let payload = packet.tunnel_payload_bytes();
        if payload.len() > MAX_PAYLOAD {
            return Err(invalid(
                "DTLS tunnel packet exceeds 1400-byte payload budget",
            ));
        }
        conn.0.write(&payload, None).await.map_err(dtls_error)?;
        Ok(conn)
    });
    let info = TunnelInfo {
        tunnel_type: SCHEME.to_owned(),
        local_addr: Some(build_url_from_socket_addr(&local.to_string(), SCHEME).into()),
        remote_addr: Some(build_url_from_socket_addr(&remote.to_string(), SCHEME).into()),
        resolved_remote_addr: Some(build_url_from_socket_addr(&remote.to_string(), SCHEME).into()),
    };
    Ok(Box::new(TunnelWrapper::new(stream, sink, Some(info))))
}

async fn server_connect(
    mut control: TcpStream,
    address: SocketAddr,
    key: Key,
    sessions: Arc<Mutex<Sessions>>,
) -> Result<Box<dyn Tunnel>> {
    control.set_nodelay(true)?;
    let server_nonce: Key = rand::random();
    control.write_all(&server_nonce).await?;
    let mut client_nonce = [0; 32];
    let mut proof = [0; 32];
    control.read_exact(&mut client_nonce).await?;
    control.read_exact(&mut proof).await?;
    let transcript: &[&[u8]] = &[&server_nonce, &client_nonce];
    derive(&key, b"client\0", transcript)
        .verify_slice(&proof)
        .map_err(|_| auth_error())?;

    let (reservation, udp_ready) = {
        let mut sessions_guard = sessions.lock();
        loop {
            let candidate = (address.ip(), rand::random());
            if !sessions_guard.pending.contains_key(&candidate) {
                let (tx, rx) = oneshot::channel();
                sessions_guard.pending.insert(candidate, Some(tx));
                break (
                    Reservation {
                        sessions: sessions.clone(),
                        key: candidate,
                    },
                    rx,
                );
            }
        }
    };
    let token = reservation.key.1;
    let proof = tag(&key, b"server\0", &[&server_nonce, &client_nonce, &token]);
    control.write_all(&token).await?;
    control.write_all(&proof).await?;
    let (udp, _) = tokio::try_join!(
        async { udp_ready.await.map_err(|_| TunnelError::Shutdown) },
        async {
            if control.read_u8().await? == READY {
                Ok(())
            } else {
                Err(auth_error())
            }
        }
    )?;
    control.write_u8(READY).await?;
    let peer = udp.address;
    secure_tunnel(udp, peer, tag(&key, b"session\0", transcript), false).await
}

pub(crate) struct DtlsTunnelListener {
    url: url::Url,
    key: Option<Key>,
    accepted: Option<mpsc::Receiver<Box<dyn Tunnel>>>,
    task: Option<AbortHandle>,
}

impl DtlsTunnelListener {
    pub(crate) fn new(url: url::Url, key: Option<Key>) -> Self {
        Self {
            url,
            key,
            accepted: None,
            task: None,
        }
    }
}

impl Drop for DtlsTunnelListener {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl DtlsTunnelListener {
    pub(crate) async fn listen(&mut self) -> Result<()> {
        if self.task.as_ref().is_some_and(|task| !task.is_finished()) {
            return Ok(());
        }
        let key = self
            .key
            .ok_or_else(|| TunnelError::InvalidAddr("DTLS requires a network secret".into()))?;
        let address = SocketAddr::from_url(self.url.clone(), IpVersion::Both).await?;
        let tcp = TcpListener::bind(address).await?;
        let address = tcp.local_addr()?;
        let udp = Arc::new(UdpSocket::bind(address).await?);
        tune_buffer(&udp);

        let (accepted, rx) = mpsc::channel(MAX_PENDING);
        self.accepted = Some(rx);
        self.url = build_url_from_socket_addr(&address.to_string(), SCHEME);
        self.task = Some(tokio::spawn(async move {
            let sessions = Arc::new(Mutex::new(Sessions::default()));
            let mut connections = JoinSet::new();
            let datagrams = receive_datagrams(udp, sessions.clone());
            tokio::pin!(datagrams);
            loop {
                tokio::select! {
                    result = &mut datagrams => {
                        tracing::debug!(?result, "DTLS datagram listener stopped");
                        break;
                    }
                    result = tcp.accept() => {
                        let (control, address) = match result {
                            Ok(connection) => connection,
                            Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => continue,
                            Err(error) => {
                                tracing::warn!(%error, "DTLS control listener stopped");
                                break;
                            }
                        };
                        if connections.len() < MAX_PENDING {
                            let tx = accepted.clone();
                            let sessions = sessions.clone();
                            connections.spawn(async move {
                                match timeout(HANDSHAKE_TIMEOUT, server_connect(control, address, key, sessions)).await {
                                    Ok(Ok(tunnel)) => {
                                        if tx.try_send(tunnel).is_err() {
                                            tracing::warn!(%address, "DTLS accept queue unavailable");
                                        }
                                    }
                                    Ok(Err(error)) => tracing::debug!(%address, %error, "DTLS connection ended during setup"),
                                    Err(_) => tracing::debug!(%address, "DTLS connection setup timed out"),
                                }
                            });
                        }
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        }).abort_handle());
        Ok(())
    }

    pub(crate) async fn accept(&mut self) -> Result<Box<dyn Tunnel>> {
        self.accepted
            .as_mut()
            .ok_or(TunnelError::Shutdown)?
            .recv()
            .await
            .ok_or(TunnelError::Shutdown)
    }

    pub(crate) fn local_url(&self) -> url::Url {
        self.url.clone()
    }
}

pub(crate) async fn upgrade_client(
    control: TcpStream,
    key: Key,
) -> anyhow::Result<Box<dyn Tunnel>> {
    Ok(timeout(HANDSHAKE_TIMEOUT, client_connect(control, key)).await??)
}

async fn client_connect(mut control: TcpStream, key: Key) -> Result<Box<dyn Tunnel>> {
    let address = control.peer_addr()?;
    control.set_nodelay(true)?;
    let mut server_nonce = [0; 32];
    control.read_exact(&mut server_nonce).await?;
    let client_nonce: Key = rand::random();
    let transcript: &[&[u8]] = &[&server_nonce, &client_nonce];
    let proof = tag(&key, b"client\0", transcript);
    control.write_all(&client_nonce).await?;
    control.write_all(&proof).await?;

    let mut token = [0; 4];
    let mut proof = [0; 32];
    control.read_exact(&mut token).await?;
    control.read_exact(&mut proof).await?;
    derive(&key, b"server\0", &[&server_nonce, &client_nonce, &token])
        .verify_slice(&proof)
        .map_err(|_| auth_error())?;

    let local = SocketAddr::new(control.local_addr()?.ip(), 0);
    let udp = Arc::new(UdpSocket::bind(local).await?);
    tune_buffer(&udp);
    udp.connect(address).await?;
    let mut echo = [0; 32];
    loop {
        udp.send(&token).await?;
        if let Ok(received) = timeout(PROBE_RETRY, udp.recv(&mut echo)).await {
            if &echo[..received?] == token.as_slice() {
                break;
            }
        }
    }
    control.write_u8(READY).await?;
    if control.read_u8().await? != READY {
        return Err(auth_error());
    }
    secure_tunnel(udp, address, tag(&key, b"session\0", transcript), true).await
}

use crate::socket::tcp::RuntimeTcpSocket;
use easytier_core::{
    connectivity::{protocol::ClientProtocolUpgrader, transport::ConnectedTransport},
    listener::transport::AcceptedTransport,
    socket::SocketListener,
};

use easytier_core::{connectivity::transport::ConnectedUdpSession, socket::udp::UdpSessionSocket};

// Keep the session layer and the punched NAT binding alive for the tunnel lifetime.
struct PunchDatagrams {
    socket: ConnectedUdpSession,
    address: SocketAddr,
}

#[async_trait]
impl Conn for PunchDatagrams {
    async fn connect(&self, target: SocketAddr) -> std::result::Result<(), ConnError> {
        if target != self.address {
            return Err(ConnError::ErrAddrNotUdpAddr);
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> std::result::Result<usize, ConnError> {
        Ok(self.socket.session().recv(buf).await?)
    }

    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> std::result::Result<(usize, SocketAddr), ConnError> {
        Ok((self.recv(buf).await?, self.address))
    }

    async fn send(&self, buf: &[u8]) -> std::result::Result<usize, ConnError> {
        Ok(self.socket.session().send(buf).await?)
    }

    async fn send_to(
        &self,
        buf: &[u8],
        target: SocketAddr,
    ) -> std::result::Result<usize, ConnError> {
        self.connect(target).await?;
        self.send(buf).await
    }

    fn local_addr(&self) -> std::result::Result<SocketAddr, ConnError> {
        Ok(self.socket.session().local_addr()?)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    async fn close(&self) -> std::result::Result<(), ConnError> {
        Ok(())
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

struct DtlsClient(Option<Key>);

pub(crate) fn client_adapter(
    global_ctx: &crate::common::global_ctx::ArcGlobalCtx,
) -> Arc<dyn ClientProtocolUpgrader<RuntimeTcpSocket>> {
    Arc::new(DtlsClient(network_key(global_ctx.get_network_identity())))
}

#[async_trait]
impl ClientProtocolUpgrader<RuntimeTcpSocket> for DtlsClient {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == SCHEME || (scheme == "dtls-punch" && self.0.is_some())
    }
    fn connect_timeout(&self, scheme: &str) -> Option<Duration> {
        self.supports_scheme(scheme).then_some(HANDSHAKE_TIMEOUT)
    }
    async fn upgrade_client(
        &self,
        connected: ConnectedTransport<RuntimeTcpSocket>,
        url: url::Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        if let ConnectedTransport::Udp(socket) = connected {
            anyhow::ensure!(
                url.scheme() == "dtls-punch",
                "expected DTLS punch negotiation"
            );
            let client = match url.query() {
                Some("client") => true,
                Some("server") => false,
                _ => anyhow::bail!("missing DTLS punch role"),
            };
            let nonce = socket
                .session()
                .punch_dtls_nonce()
                .ok_or_else(|| anyhow::anyhow!("missing DTLS punch nonce"))?;
            let secret = self
                .0
                .ok_or_else(|| anyhow::anyhow!("missing DTLS network secret"))?;
            let key = tag(&secret, b"udp-punch-v1", &[&nonce.to_le_bytes()]);
            let address = socket.session().peer_addr()?;
            let conn = Arc::new(PunchDatagrams { socket, address });
            return timeout(HANDSHAKE_TIMEOUT, secure_tunnel(conn, address, key, client))
                .await
                .map_err(|_| anyhow::anyhow!("DTLS punch timeout"))
                .and_then(|result| result.map_err(anyhow::Error::from))
                .inspect_err(|reason| tracing::warn!(?address, client, %reason, "DTLS punch failed; retaining existing routes"));
        }
        let ConnectedTransport::Tcp(socket) = connected else {
            anyhow::bail!("DTLS requires TCP control")
        };
        let key = self
            .0
            .ok_or_else(|| anyhow::anyhow!("DTLS requires a network secret"))?;
        upgrade_client(socket.into_tcp()?, key).await
    }
}

impl std::fmt::Debug for DtlsTunnelListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DtlsTunnelListener")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SocketListener for DtlsTunnelListener {
    type Accepted = AcceptedTransport<RuntimeTcpSocket>;
    async fn listen(&mut self) -> anyhow::Result<()> {
        Ok(DtlsTunnelListener::listen(self).await?)
    }
    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        Ok(AcceptedTransport::Tunnel {
            tunnel: DtlsTunnelListener::accept(self).await?,
            local_url: self.local_url(),
        })
    }
    fn local_url(&self) -> url::Url {
        self.url.clone()
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};

    use super::*;

    #[test]
    fn relay_receive_queue_holds_a_startup_burst() {
        let address = "127.0.0.1:5004".parse().unwrap();
        let (tx, mut rx) = mpsc::channel(MAX_DATAGRAMS);
        let mut route = Route {
            token: [0; 4],
            tx,
            dropped: 0,
        };

        for sequence in 0u32..900 {
            route.enqueue(&sequence.to_be_bytes(), address);
        }
        assert_eq!(route.dropped, 0);
        for sequence in 0u32..900 {
            assert_eq!(rx.try_recv().unwrap().as_ref(), &sequence.to_be_bytes());
        }
    }

    #[tokio::test]
    async fn dtls_requires_nonempty_secret() {
        let identity = NetworkIdentity::new("relay".into(), String::new());
        assert!(network_key(identity).is_none());
        let mut listener = DtlsTunnelListener::new("dtls://127.0.0.1:0".parse().unwrap(), None);
        assert!(matches!(
            listener.listen().await,
            Err(TunnelError::InvalidAddr(_))
        ));
    }

    #[tokio::test]
    async fn authenticated_datagrams_preserve_boundaries_after_reconnect() {
        use crate::{
            common::global_ctx::tests::get_mock_global_ctx_with_network,
            instance::listeners::RuntimeExternalListenerFactory,
            tunnel::protocol::runtime_client_protocol_upgrader,
        };
        use easytier_core::listener::{ExternalListenerFactory, ExternalListenerRequest};
        let identity = NetworkIdentity::new("test".into(), "relay-secret".into());
        let factory = RuntimeExternalListenerFactory {
            dtls_key: network_key(identity.clone()),
        };
        let upgrader =
            runtime_client_protocol_upgrader(get_mock_global_ctx_with_network(Some(identity)));
        assert!(upgrader.supports_scheme(SCHEME));
        let mut listener = factory.create(ExternalListenerRequest {
            url: "dtls://127.0.0.1:0".parse().unwrap(),
            socket_context: Default::default(),
        });
        listener.listen().await.unwrap();
        let url = listener.local_url();

        let addr = url.socket_addrs(|| None).unwrap()[0];
        let noise = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        noise.send_to(&[0; 4096], addr).await.unwrap();
        assert!(
            upgrade_client(TcpStream::connect(addr).await.unwrap(), [18; 32])
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );

        for _ in 0..2 {
            let socket = TcpStream::connect(addr).await.unwrap();
            let (server, client) = timeout(Duration::from_secs(8), async {
                tokio::try_join!(
                    listener.accept(),
                    upgrader.upgrade_client(
                        ConnectedTransport::Tcp(RuntimeTcpSocket::new(socket)),
                        url.clone()
                    )
                )
            })
            .await
            .unwrap()
            .unwrap();
            let AcceptedTransport::Tunnel {
                tunnel: server,
                local_url,
            } = server
            else {
                panic!("expected DTLS tunnel")
            };
            assert_eq!(local_url, url);
            let (mut server_rx, mut server_tx) = server.split();
            let (mut client_rx, mut client_tx) = client.split();
            for payload in [
                vec![7; MAX_PAYLOAD - PEER_MANAGER_HEADER_SIZE],
                vec![19; 64],
                vec![8; 1024],
            ] {
                let mut packet = ZCPacket::new_with_payload(&payload);
                packet.fill_peer_manager_hdr(1, 2, 0);
                client_tx.send(packet.clone()).await.unwrap();
                let received = timeout(Duration::from_secs(1), server_rx.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(received.tunnel_payload(), packet.tunnel_payload());
                server_tx.send(received).await.unwrap();
                let echoed = timeout(Duration::from_secs(1), client_rx.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(echoed.tunnel_payload(), packet.tunnel_payload());
            }
        }
    }
}
