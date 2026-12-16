use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock, mpsc as std_mpsc},
    thread,
    time::{Duration, Instant},
};

use arboard::Clipboard;
use lan_mouse_ipc::DEFAULT_PORT;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError, ServerConfig,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, ring, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::{JoinHandle, spawn_local},
    time,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use webrtc_dtls::crypto::Certificate;

use crate::{client::ClientManager, crypto};

const FRAME_VERSION: u8 = 1;
const MSG_TEXT: u8 = 1;
const MSG_KEEPALIVE: u8 = 2;
const FRAME_HEADER_LEN: usize = 8;
pub(crate) const MAX_CLIPBOARD_BYTES: usize = 4 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(45);
const RECONNECT_SCAN_INTERVAL: Duration = Duration::from_secs(3);
const PEER_SEND_QUEUE: usize = 8;

#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(150);
#[cfg(not(windows))]
const POLL_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClipboardFrame {
    Text(String),
    KeepAlive,
}

#[derive(Debug, Error)]
enum ClipboardProtoError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("unsupported clipboard protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("clipboard payload too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("invalid utf-8 clipboard payload: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

#[derive(Debug, Error)]
enum ClipboardTlsError {
    #[error("rustls config error: {0}")]
    Rustls(#[from] rustls::Error),
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ClipboardFrame,
) -> Result<(), ClipboardProtoError> {
    let (msg_type, payload): (u8, &[u8]) = match frame {
        ClipboardFrame::Text(text) => (MSG_TEXT, text.as_bytes()),
        ClipboardFrame::KeepAlive => (MSG_KEEPALIVE, &[]),
    };
    if payload.len() > MAX_CLIPBOARD_BYTES {
        return Err(ClipboardProtoError::PayloadTooLarge(payload.len()));
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    let header = [
        FRAME_VERSION,
        msg_type,
        0,
        0,
        len_bytes[0],
        len_bytes[1],
        len_bytes[2],
        len_bytes[3],
    ];
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn read_header_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<[u8; FRAME_HEADER_LEN]>, io::Error> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut read = 0usize;
    while read < FRAME_HEADER_LEN {
        let n = reader.read(&mut header[read..]).await?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated clipboard frame header",
            ));
        }
        read += n;
    }
    Ok(Some(header))
}

async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ClipboardFrame>, ClipboardProtoError> {
    loop {
        let Some(header) = read_header_or_eof(reader).await? else {
            return Ok(None);
        };
        let version = header[0];
        if version != FRAME_VERSION {
            return Err(ClipboardProtoError::UnsupportedVersion(version));
        }
        let msg_type = header[1];
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if len > MAX_CLIPBOARD_BYTES {
            return Err(ClipboardProtoError::PayloadTooLarge(len));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        match msg_type {
            MSG_TEXT => {
                let text = String::from_utf8(payload)?;
                return Ok(Some(ClipboardFrame::Text(text)));
            }
            MSG_KEEPALIVE => return Ok(Some(ClipboardFrame::KeepAlive)),
            unknown => {
                log::debug!("ignoring unknown clipboard frame type {unknown} ({len} bytes)");
            }
        }
    }
}

#[derive(Debug)]
struct AuthorizedClientCertVerifier {
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl AuthorizedClientCertVerifier {
    fn new(authorized_keys: Arc<RwLock<HashMap<String, String>>>) -> Self {
        Self {
            authorized_keys,
            supported_algs: ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for AuthorizedClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let fp = crypto::generate_fingerprint(end_entity.as_ref());
        if self.authorized_keys.read().expect("lock").contains_key(&fp) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(RustlsError::General(format!(
                "unauthorized clipboard peer certificate: {fp}"
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

#[derive(Debug)]
struct SelfSignedServerCertVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl SelfSignedServerCertVerifier {
    fn new() -> Self {
        Self {
            supported_algs: ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for SelfSignedServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // Matches DTLS client behavior in src/connect.rs: server presents a
        // self-signed peer certificate and validates the client's certificate
        // against its authorized_fingerprints allowlist.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn cert_to_rustls(cert: &Certificate) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let certs = cert.certificate.clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        cert.private_key.serialized_der.clone(),
    ));
    (certs, key)
}

fn build_server_config(
    cert: &Certificate,
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
) -> Result<Arc<ServerConfig>, ClipboardTlsError> {
    let (certs, key) = cert_to_rustls(cert);
    let verifier = Arc::new(AuthorizedClientCertVerifier::new(authorized_keys));
    let provider = Arc::new(ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

fn build_client_config(cert: &Certificate) -> Result<Arc<ClientConfig>, ClipboardTlsError> {
    let (certs, key) = cert_to_rustls(cert);
    let verifier = Arc::new(SelfSignedServerCertVerifier::new());
    let provider = Arc::new(ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

fn sha256_bytes(text: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher.finalize().into()
}

#[derive(Default)]
struct ClipboardDeduper {
    last_seen_hash: Option<[u8; 32]>,
    last_remote_hash: Option<[u8; 32]>,
}

impl ClipboardDeduper {
    fn seed_local(&mut self, text: &str) {
        if !text.is_empty() && text.len() <= MAX_CLIPBOARD_BYTES {
            self.last_seen_hash = Some(sha256_bytes(text));
        }
    }

    fn should_emit_local(&mut self, text: &str) -> Option<[u8; 32]> {
        if text.is_empty() || text.len() > MAX_CLIPBOARD_BYTES {
            return None;
        }
        let hash = sha256_bytes(text);
        if self.last_seen_hash == Some(hash) || self.last_remote_hash == Some(hash) {
            return None;
        }
        self.last_seen_hash = Some(hash);
        Some(hash)
    }

    fn accept_remote(&mut self, hash: [u8; 32]) -> bool {
        if self.last_seen_hash == Some(hash) {
            self.last_remote_hash = Some(hash);
            return false;
        }
        self.last_seen_hash = Some(hash);
        self.last_remote_hash = Some(hash);
        true
    }
}

#[derive(Debug)]
enum WorkerCmd {
    SetRemote { hash: [u8; 32], text: String },
    SyncNow,
    Shutdown,
}

#[derive(Debug)]
struct ClipboardUpdate {
    hash: [u8; 32],
    text: String,
}

#[cfg(windows)]
fn clipboard_seq_number() -> u32 {
    unsafe { windows::Win32::System::DataExchange::GetClipboardSequenceNumber() }
}

fn get_clipboard_text_with_retry(clipboard: &mut Clipboard) -> Option<String> {
    const RETRIES: usize = 5;
    for attempt in 0..RETRIES {
        match clipboard.get_text() {
            Ok(text) => return Some(text),
            Err(arboard::Error::ClipboardOccupied) if attempt + 1 < RETRIES => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(arboard::Error::ContentNotAvailable) => return None,
            Err(e) => {
                log::debug!("clipboard read failed: {e}");
                return None;
            }
        }
    }
    None
}

fn set_clipboard_text_with_retry(clipboard: &mut Clipboard, text: &str) -> bool {
    const RETRIES: usize = 5;
    for attempt in 0..RETRIES {
        match clipboard.set_text(text.to_owned()) {
            Ok(()) => return true,
            Err(arboard::Error::ClipboardOccupied) if attempt + 1 < RETRIES => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                log::warn!("clipboard write failed: {e}");
                return false;
            }
        }
    }
    false
}

fn run_clipboard_worker(
    cmd_rx: std_mpsc::Receiver<WorkerCmd>,
    update_tx: mpsc::UnboundedSender<ClipboardUpdate>,
) {
    let mut clipboard = match Clipboard::new() {
        Ok(cb) => cb,
        Err(e) => {
            log::warn!("clipboard sync disabled: failed to initialize clipboard: {e}");
            return;
        }
    };

    let mut deduper = ClipboardDeduper::default();
    if let Some(initial) = get_clipboard_text_with_retry(&mut clipboard) {
        deduper.seed_local(&initial);
    }

    #[cfg(windows)]
    let mut last_seq = clipboard_seq_number();

    loop {
        let cmd = match cmd_rx.recv_timeout(POLL_INTERVAL) {
            Ok(cmd) => Some(cmd),
            Err(std_mpsc::RecvTimeoutError::Timeout) => None,
            Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
        };

        #[cfg(windows)]
        let mut force_poll = false;
        let mut should_exit = false;

        let mut handle_cmd = |c: WorkerCmd| match c {
            WorkerCmd::SetRemote { hash, text } => {
                if deduper.accept_remote(hash)
                    && set_clipboard_text_with_retry(&mut clipboard, &text)
                {
                    #[cfg(windows)]
                    {
                        last_seq = clipboard_seq_number();
                    }
                    log::debug!("applied remote clipboard text ({} bytes)", text.len());
                }
            }
            WorkerCmd::SyncNow => {
                #[cfg(windows)]
                {
                    force_poll = true;
                }
            }
            WorkerCmd::Shutdown => should_exit = true,
        };

        if let Some(c) = cmd {
            handle_cmd(c);
        }
        while let Ok(c) = cmd_rx.try_recv() {
            handle_cmd(c);
        }
        if should_exit {
            break;
        }

        #[cfg(windows)]
        let should_read = {
            let seq = clipboard_seq_number();
            if seq != last_seq || force_poll {
                last_seq = seq;
                true
            } else {
                false
            }
        };
        #[cfg(not(windows))]
        let should_read = true;

        if should_read {
            if let Some(text) = get_clipboard_text_with_retry(&mut clipboard) {
                if let Some(hash) = deduper.should_emit_local(&text) {
                    if update_tx.send(ClipboardUpdate { hash, text }).is_err() {
                        break;
                    }
                }
            }
        }
    }
}

enum ServiceCmd {
    ChangePort(u16),
    SyncNow,
    SyncClient(Option<SocketAddr>),
}

struct PeerHandle {
    ip: IpAddr,
    tx: mpsc::Sender<Arc<String>>,
    last_sent_hash: Option<[u8; 32]>,
}

enum InternalEvent {
    PeerConnected {
        id: u64,
        ip: IpAddr,
        tx: mpsc::Sender<Arc<String>>,
    },
    PeerText {
        text: String,
    },
    PeerDisconnected {
        id: u64,
        ip: IpAddr,
    },
    ConnectFailed {
        ip: IpAddr,
    },
}

#[derive(Default)]
struct BackoffState {
    failures: u32,
    next_attempt: Option<Instant>,
}

impl BackoffState {
    fn can_attempt(&self, now: Instant) -> bool {
        self.next_attempt.is_none_or(|t| now >= t)
    }

    fn record_failure(&mut self, now: Instant) {
        let secs = match self.failures {
            0 => 2,
            1 => 5,
            2 => 15,
            _ => 30,
        };
        self.failures = self.failures.saturating_add(1);
        self.next_attempt = Some(now + Duration::from_secs(secs));
    }

    fn reset(&mut self) {
        self.failures = 0;
        self.next_attempt = None;
    }
}

pub(crate) struct ClipboardService {
    enabled: bool,
    cmd_tx: Option<mpsc::UnboundedSender<ServiceCmd>>,
    worker_tx: Option<std_mpsc::Sender<WorkerCmd>>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
    worker_thread: Option<thread::JoinHandle<()>>,
}

impl ClipboardService {
    pub(crate) fn new(
        enabled: bool,
        port: u16,
        cert: Certificate,
        authorized_keys: Arc<RwLock<HashMap<String, String>>>,
        client_manager: ClientManager,
    ) -> Self {
        let cancel = CancellationToken::new();
        if !enabled {
            log::info!("clipboard sync disabled by configuration");
            return Self {
                enabled: false,
                cmd_tx: None,
                worker_tx: None,
                cancel,
                task: None,
                worker_thread: None,
            };
        }

        let server_cfg = match build_server_config(&cert, authorized_keys) {
            Ok(cfg) => cfg,
            Err(e) => {
                log::warn!("clipboard sync disabled: failed to build TLS server config: {e}");
                return Self {
                    enabled: false,
                    cmd_tx: None,
                    worker_tx: None,
                    cancel,
                    task: None,
                    worker_thread: None,
                };
            }
        };
        let client_cfg = match build_client_config(&cert) {
            Ok(cfg) => cfg,
            Err(e) => {
                log::warn!("clipboard sync disabled: failed to build TLS client config: {e}");
                return Self {
                    enabled: false,
                    cmd_tx: None,
                    worker_tx: None,
                    cancel,
                    task: None,
                    worker_thread: None,
                };
            }
        };

        let (worker_tx, worker_rx) = std_mpsc::channel();
        let (update_tx, update_rx) = mpsc::unbounded_channel();
        let worker_thread = match thread::Builder::new()
            .name("clipboard".into())
            .spawn(move || run_clipboard_worker(worker_rx, update_tx))
        {
            Ok(handle) => Some(handle),
            Err(e) => {
                log::warn!("clipboard sync disabled: failed to spawn clipboard thread: {e}");
                return Self {
                    enabled: false,
                    cmd_tx: None,
                    worker_tx: None,
                    cancel,
                    task: None,
                    worker_thread: None,
                };
            }
        };

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let worker_tx_clone = worker_tx.clone();
        let cancel_clone = cancel.clone();
        let task = spawn_local(run_coordinator(
            port,
            TlsAcceptor::from(server_cfg),
            TlsConnector::from(client_cfg),
            client_manager,
            cmd_rx,
            update_rx,
            worker_tx_clone,
            cancel_clone,
        ));

        Self {
            enabled: true,
            cmd_tx: Some(cmd_tx),
            worker_tx: Some(worker_tx),
            cancel,
            task: Some(task),
            worker_thread,
        }
    }

    pub(crate) fn change_port(&self, port: u16) {
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(ServiceCmd::ChangePort(port));
        }
    }

    pub(crate) fn sync_now(&self) {
        if !self.enabled {
            return;
        }
        if let Some(tx) = &self.worker_tx {
            let _ = tx.send(WorkerCmd::SyncNow);
        }
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(ServiceCmd::SyncNow);
        }
    }

    pub(crate) fn sync_client(&self, addr: Option<SocketAddr>) {
        if !self.enabled {
            return;
        }
        if let Some(tx) = &self.worker_tx {
            let _ = tx.send(WorkerCmd::SyncNow);
        }
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(ServiceCmd::SyncClient(addr));
        }
    }

    pub(crate) async fn terminate(&mut self) {
        self.cancel.cancel();
        if let Some(tx) = self.worker_tx.take() {
            let _ = tx.send(WorkerCmd::Shutdown);
        }
        if let Some(mut task) = self.task.take() {
            task.abort();
            let _ = (&mut task).await;
        }
        if let Some(handle) = self.worker_thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
    }
}

async fn bind_listener(port: u16) -> Option<TcpListener> {
    let addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port);
    match TcpListener::bind(addr).await {
        Ok(listener) => {
            log::info!("clipboard mTLS listener bound on {addr}");
            Some(listener)
        }
        Err(e) => {
            log::warn!("failed to bind clipboard TCP listener on {addr}: {e}");
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_coordinator(
    initial_port: u16,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    client_manager: ClientManager,
    mut cmd_rx: mpsc::UnboundedReceiver<ServiceCmd>,
    mut update_rx: mpsc::UnboundedReceiver<ClipboardUpdate>,
    worker_tx: std_mpsc::Sender<WorkerCmd>,
    cancel: CancellationToken,
) {
    let mut listener = bind_listener(initial_port).await;
    let (internal_tx, mut internal_rx) = mpsc::unbounded_channel::<InternalEvent>();

    let mut peers: HashMap<u64, PeerHandle> = HashMap::new();
    let mut connecting_ips: HashSet<IpAddr> = HashSet::new();
    let mut backoffs: HashMap<IpAddr, BackoffState> = HashMap::new();
    let mut latest_local: Option<([u8; 32], Arc<String>)> = None;
    let mut next_peer_id: u64 = 1;

    let mut scan_timer = time::interval(RECONNECT_SCAN_INTERVAL);
    scan_timer.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accept_res = accept_next(&listener) => {
                match accept_res {
                    Ok((stream, addr)) => {
                        let id = next_peer_id;
                        next_peer_id = next_peer_id.wrapping_add(1);
                        let acceptor = acceptor.clone();
                        let internal_tx = internal_tx.clone();
                        let cancel = cancel.clone();
                        spawn_local(async move {
                            handle_inbound(id, stream, addr, acceptor, internal_tx, cancel).await;
                        });
                    }
                    Err(e) => {
                        log::debug!("clipboard TCP accept error: {e}");
                    }
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    ServiceCmd::ChangePort(port) => {
                        listener = bind_listener(port).await;
                    }
                    ServiceCmd::SyncNow => {
                        send_latest_to_peers(&mut peers, latest_local.as_ref());
                    }
                    ServiceCmd::SyncClient(addr) => {
                        if let Some(addr) = addr {
                            let ip = addr.ip();
                            if !has_connected_ip(&peers, ip) && !connecting_ips.contains(&ip) {
                                if let Some(b) = backoffs.get_mut(&ip) {
                                    b.reset();
                                }
                                spawn_outbound(
                                    &mut next_peer_id,
                                    addr,
                                    &connector,
                                    &internal_tx,
                                    &mut connecting_ips,
                                    &cancel,
                                );
                            }
                        }
                        send_latest_to_peers(&mut peers, latest_local.as_ref());
                    }
                }
            }
            Some(update) = update_rx.recv() => {
                let text = Arc::new(update.text);
                latest_local = Some((update.hash, text.clone()));
                send_latest_to_peers(&mut peers, latest_local.as_ref());
            }
            Some(ev) = internal_rx.recv() => {
                match ev {
                    InternalEvent::PeerConnected { id, ip, tx } => {
                        connecting_ips.remove(&ip);
                        backoffs.entry(ip).or_default().reset();
                        peers.insert(id, PeerHandle {
                            ip,
                            tx,
                            last_sent_hash: None,
                        });
                        send_latest_to_peers(&mut peers, latest_local.as_ref());
                    }
                    InternalEvent::PeerText { text } => {
                        if !text.is_empty() && text.len() <= MAX_CLIPBOARD_BYTES {
                            let hash = sha256_bytes(&text);
                            let _ = worker_tx.send(WorkerCmd::SetRemote { hash, text });
                        }
                    }
                    InternalEvent::PeerDisconnected { id, ip } => {
                        peers.remove(&id);
                        connecting_ips.remove(&ip);
                    }
                    InternalEvent::ConnectFailed { ip } => {
                        connecting_ips.remove(&ip);
                        backoffs.entry(ip).or_default().record_failure(Instant::now());
                    }
                }
            }
            _ = scan_timer.tick() => {
                let now = Instant::now();
                let targets = collect_active_peer_addrs(&client_manager);
                for addr in targets {
                    let ip = addr.ip();
                    if has_connected_ip(&peers, ip) || connecting_ips.contains(&ip) {
                        continue;
                    }
                    let allowed = backoffs
                        .get(&ip)
                        .is_none_or(|b| b.can_attempt(now));
                    if allowed {
                        spawn_outbound(
                            &mut next_peer_id,
                            addr,
                            &connector,
                            &internal_tx,
                            &mut connecting_ips,
                            &cancel,
                        );
                    }
                }
            }
        }
    }
}

async fn accept_next(listener: &Option<TcpListener>) -> io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

fn has_connected_ip(peers: &HashMap<u64, PeerHandle>, ip: IpAddr) -> bool {
    peers.values().any(|p| p.ip == ip)
}

fn collect_active_peer_addrs(client_manager: &ClientManager) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut addrs = Vec::new();
    for (_handle, cfg, state) in client_manager.get_client_states() {
        if !state.active {
            continue;
        }
        if let Some(active) = state.active_addr {
            let port = if cfg.port == 0 {
                DEFAULT_PORT
            } else {
                cfg.port
            };
            let target = SocketAddr::new(active.ip(), port);
            if seen.insert(target.ip()) {
                addrs.push(target);
            }
        }
    }
    addrs
}

fn send_latest_to_peers(
    peers: &mut HashMap<u64, PeerHandle>,
    latest_local: Option<&([u8; 32], Arc<String>)>,
) {
    let Some((hash, text)) = latest_local else {
        return;
    };
    for peer in peers.values_mut() {
        if peer.last_sent_hash == Some(*hash) {
            continue;
        }
        match peer.tx.try_send(text.clone()) {
            Ok(()) => peer.last_sent_hash = Some(*hash),
            Err(mpsc::error::TrySendError::Full(_)) => {
                log::debug!("clipboard send queue full for {}", peer.ip);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

fn spawn_outbound(
    next_peer_id: &mut u64,
    addr: SocketAddr,
    connector: &TlsConnector,
    internal_tx: &mpsc::UnboundedSender<InternalEvent>,
    connecting_ips: &mut HashSet<IpAddr>,
    cancel: &CancellationToken,
) {
    let id = *next_peer_id;
    *next_peer_id = next_peer_id.wrapping_add(1);
    let ip = addr.ip();
    connecting_ips.insert(ip);
    let connector = connector.clone();
    let internal_tx = internal_tx.clone();
    let cancel = cancel.clone();
    spawn_local(async move {
        handle_outbound(id, addr, connector, internal_tx, cancel).await;
    });
}

async fn handle_inbound(
    id: u64,
    stream: TcpStream,
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    internal_tx: mpsc::UnboundedSender<InternalEvent>,
    cancel: CancellationToken,
) {
    let _ = stream.set_nodelay(true);
    let ip = addr.ip();
    let tls_stream = match time::timeout(CONNECT_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::debug!("clipboard inbound TLS handshake failed from {addr}: {e}");
            return;
        }
        Err(_) => {
            log::debug!("clipboard inbound TLS handshake timed out from {addr}");
            return;
        }
    };
    log::info!("clipboard mTLS peer connected (inbound): {addr}");
    run_tls_peer_loop(id, ip, tls_stream, internal_tx, cancel).await;
}

async fn handle_outbound(
    id: u64,
    addr: SocketAddr,
    connector: TlsConnector,
    internal_tx: mpsc::UnboundedSender<InternalEvent>,
    cancel: CancellationToken,
) {
    let ip = addr.ip();
    let stream = match time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::debug!("clipboard TCP connect to {addr} failed: {e}");
            let _ = internal_tx.send(InternalEvent::ConnectFailed { ip });
            return;
        }
        Err(_) => {
            log::debug!("clipboard TCP connect to {addr} timed out");
            let _ = internal_tx.send(InternalEvent::ConnectFailed { ip });
            return;
        }
    };
    let _ = stream.set_nodelay(true);
    let server_name = ServerName::IpAddress(ip.into());
    let tls_stream =
        match time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                log::debug!("clipboard outbound TLS handshake to {addr} failed: {e}");
                let _ = internal_tx.send(InternalEvent::ConnectFailed { ip });
                return;
            }
            Err(_) => {
                log::debug!("clipboard outbound TLS handshake to {addr} timed out");
                let _ = internal_tx.send(InternalEvent::ConnectFailed { ip });
                return;
            }
        };
    log::info!("clipboard mTLS peer connected (outbound): {addr}");
    run_tls_peer_loop(id, ip, tls_stream, internal_tx, cancel).await;
}

async fn run_tls_peer_loop<S>(
    id: u64,
    ip: IpAddr,
    stream: S,
    internal_tx: mpsc::UnboundedSender<InternalEvent>,
    cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (tx, mut rx) = mpsc::channel::<Arc<String>>(PEER_SEND_QUEUE);
    if internal_tx
        .send(InternalEvent::PeerConnected { id, ip, tx })
        .is_err()
    {
        return;
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    let peer_cancel = cancel.child_token();

    let read_cancel = peer_cancel.clone();
    let read_tx = internal_tx.clone();
    let read_fut = async move {
        loop {
            tokio::select! {
                _ = read_cancel.cancelled() => break,
                read_res = time::timeout(READ_TIMEOUT, read_frame(&mut reader)) => match read_res {
                    Ok(Ok(Some(ClipboardFrame::Text(text)))) => {
                        let _ = read_tx.send(InternalEvent::PeerText { text });
                    }
                    Ok(Ok(Some(ClipboardFrame::KeepAlive))) => {}
                    Ok(Ok(None)) => {
                        log::debug!("clipboard peer {ip} closed connection");
                        break;
                    }
                    Ok(Err(e)) => {
                        log::debug!("clipboard read from {ip} failed: {e}");
                        break;
                    }
                    Err(_) => {
                        log::debug!("clipboard peer {ip} timed out");
                        break;
                    }
                }
            }
        }
        read_cancel.cancel();
    };

    let write_cancel = peer_cancel.clone();
    let write_fut = async move {
        let mut keepalive = time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = write_cancel.cancelled() => break,
                msg = rx.recv() => match msg {
                    Some(text) => {
                        if let Err(e) = write_frame(&mut writer, &ClipboardFrame::Text((*text).clone())).await {
                            log::debug!("clipboard write to {ip} failed: {e}");
                            break;
                        }
                    }
                    None => break,
                },
                _ = keepalive.tick() => {
                    if let Err(e) = write_frame(&mut writer, &ClipboardFrame::KeepAlive).await {
                        log::debug!("clipboard keepalive to {ip} failed: {e}");
                        break;
                    }
                }
            }
        }
        write_cancel.cancel();
    };

    tokio::join!(read_fut, write_fut);

    let _ = internal_tx.send(InternalEvent::PeerDisconnected { id, ip });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn frame_roundtrip_ascii_unicode_large_and_keepalive() {
        let (mut tx, mut rx) = duplex(2 * 1024 * 1024);

        let ascii = "hello lan-mouse".to_owned();
        let unicode = "こんにちは 🚀 café naïve 🦀".to_owned();
        let large = "x".repeat(1024 * 1024);

        let writer = tokio::spawn(async move {
            write_frame(&mut tx, &ClipboardFrame::Text(ascii))
                .await
                .unwrap();
            write_frame(&mut tx, &ClipboardFrame::KeepAlive)
                .await
                .unwrap();
            write_frame(&mut tx, &ClipboardFrame::Text(unicode))
                .await
                .unwrap();
            write_frame(&mut tx, &ClipboardFrame::Text(large))
                .await
                .unwrap();
        });

        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::Text("hello lan-mouse".to_owned()))
        );
        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::KeepAlive)
        );
        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::Text(
                "こんにちは 🚀 café naïve 🦀".to_owned()
            ))
        );
        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::Text("x".repeat(1024 * 1024)))
        );
        assert_eq!(read_frame(&mut rx).await.unwrap(), None);

        writer.await.unwrap();
    }

    #[tokio::test]
    async fn frame_skips_unknown_type_and_rejects_invalid_cases() {
        let (mut tx, mut rx) = duplex(1024);
        // Unknown msg type 99 with 3-byte payload, followed by valid Text("ok")
        tx.write_all(&[FRAME_VERSION, 99, 0, 0, 0, 0, 0, 3, 1, 2, 3])
            .await
            .unwrap();
        write_frame(&mut tx, &ClipboardFrame::Text("ok".to_owned()))
            .await
            .unwrap();
        drop(tx);
        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::Text("ok".to_owned()))
        );

        // Invalid version
        let (mut tx, mut rx) = duplex(64);
        tx.write_all(&[99, MSG_KEEPALIVE, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        assert!(matches!(
            read_frame(&mut rx).await,
            Err(ClipboardProtoError::UnsupportedVersion(99))
        ));

        // Oversized payload
        let (mut tx, mut rx) = duplex(64);
        let too_big = ((MAX_CLIPBOARD_BYTES + 1) as u32).to_be_bytes();
        tx.write_all(&[
            FRAME_VERSION,
            MSG_TEXT,
            0,
            0,
            too_big[0],
            too_big[1],
            too_big[2],
            too_big[3],
        ])
        .await
        .unwrap();
        assert!(matches!(
            read_frame(&mut rx).await,
            Err(ClipboardProtoError::PayloadTooLarge(_))
        ));

        // Invalid UTF-8
        let (mut tx, mut rx) = duplex(64);
        tx.write_all(&[FRAME_VERSION, MSG_TEXT, 0, 0, 0, 0, 0, 2, 0xff, 0xfe])
            .await
            .unwrap();
        assert!(matches!(
            read_frame(&mut rx).await,
            Err(ClipboardProtoError::InvalidUtf8(_))
        ));
    }

    #[test]
    fn deduper_suppresses_echo_and_empty_text() {
        let mut d = ClipboardDeduper::default();
        d.seed_local("initial");
        assert_eq!(d.should_emit_local("initial"), None);
        assert_eq!(d.should_emit_local(""), None);

        let h = sha256_bytes("from peer");
        assert!(d.accept_remote(h));
        // Applying remote text updates local clipboard, so polling it must not re-emit
        assert_eq!(d.should_emit_local("from peer"), None);
        // Receiving same remote hash again is a no-op
        assert!(!d.accept_remote(h));

        // New local copy emits once
        let local_hash = d.should_emit_local("local copy");
        assert!(local_hash.is_some());
        assert_eq!(d.should_emit_local("local copy"), None);
    }

    #[tokio::test]
    async fn mtls_rejects_unauthorized_and_transfers_bidirectionally() {
        let server_cert = Certificate::generate_self_signed(["server".to_owned()]).unwrap();
        let auth_client_cert = Certificate::generate_self_signed(["client".to_owned()]).unwrap();
        let unauth_client_cert = Certificate::generate_self_signed(["rogue".to_owned()]).unwrap();

        let mut authorized = HashMap::new();
        authorized.insert(
            crypto::certificate_fingerprint(&auth_client_cert),
            "authorized-peer".to_owned(),
        );
        let authorized_keys = Arc::new(RwLock::new(authorized));

        let server_cfg = build_server_config(&server_cert, authorized_keys).unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);
        let auth_connector = TlsConnector::from(build_client_config(&auth_client_cert).unwrap());
        let unauth_connector =
            TlsConnector::from(build_client_config(&unauth_client_cert).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            // 1. Expect unauthorized connection to fail handshake
            let (stream1, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(stream1).await.is_err());

            // 2. Expect authorized connection to succeed and exchange frames both ways
            let (stream2, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream2).await.unwrap();
            let received = read_frame(&mut tls).await.unwrap();
            assert_eq!(
                received,
                Some(ClipboardFrame::Text("client -> server 📋".to_owned()))
            );
            write_frame(
                &mut tls,
                &ClipboardFrame::Text("server -> client ✅".to_owned()),
            )
            .await
            .unwrap();
        });

        let server_name = ServerName::IpAddress(addr.ip().into());

        // Unauthorized attempt
        let rogue_tcp = TcpStream::connect(addr).await.unwrap();
        let rogue_res = unauth_connector
            .connect(server_name.clone(), rogue_tcp)
            .await;
        // Note: in TLS 1.3, server alert may surface on connect or first read/write
        if let Ok(mut tls) = rogue_res {
            let err = read_frame(&mut tls).await;
            assert!(err.is_err() || matches!(err, Ok(None)));
        }

        // Authorized bidirectional exchange
        let auth_tcp = TcpStream::connect(addr).await.unwrap();
        let mut auth_tls = auth_connector.connect(server_name, auth_tcp).await.unwrap();
        write_frame(
            &mut auth_tls,
            &ClipboardFrame::Text("client -> server 📋".to_owned()),
        )
        .await
        .unwrap();
        let reply = read_frame(&mut auth_tls).await.unwrap();
        assert_eq!(
            reply,
            Some(ClipboardFrame::Text("server -> client ✅".to_owned()))
        );

        server_task.await.unwrap();
    }
}
