use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    env, fs, io,
    io::Cursor,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use arboard::{Clipboard, ImageData};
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
    task::{JoinHandle, spawn_blocking, spawn_local},
    time,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use webrtc_dtls::crypto::Certificate;

use crate::{client::ClientManager, crypto};

const FRAME_VERSION: u8 = 1;
const MSG_TEXT: u8 = 1;
const MSG_KEEPALIVE: u8 = 2;
const MSG_IMAGE_PNG: u8 = 3;
const MSG_PING: u8 = 4;
const MSG_PONG: u8 = 5;
const MSG_FILE_START: u8 = 6;
const MSG_FILE_CHUNK: u8 = 7;
const MSG_FILE_END: u8 = 8;

const FRAME_HEADER_LEN: usize = 8;
pub(crate) const MAX_CLIPBOARD_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_IMAGE_BYTES: usize = 16 * 1024 * 1024;
const FILE_CHUNK_BYTES: usize = 256 * 1024;
const MAX_FILE_FRAME_BYTES: usize = 512 * 1024;
const MAX_FILENAME_BYTES: usize = 512;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const PING_INTERVAL: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(45);
const RECONNECT_SCAN_INTERVAL: Duration = Duration::from_secs(3);
const PEER_SEND_QUEUE: usize = 16;

#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(150);
#[cfg(not(windows))]
const POLL_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClipboardFrame {
    Text(String),
    KeepAlive,
    ImagePng(Vec<u8>),
    Ping(u64),
    Pong(u64),
    FileStart {
        transfer_id: u64,
        total_size: u64,
        filename: String,
    },
    FileChunk {
        transfer_id: u64,
        data: Vec<u8>,
    },
    FileEnd {
        transfer_id: u64,
        sha256: [u8; 32],
    },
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
    #[error("malformed frame payload: {0}")]
    Malformed(&'static str),
}

#[derive(Debug, Error)]
enum ClipboardTlsError {
    #[error("rustls config error: {0}")]
    Rustls(#[from] rustls::Error),
}

fn max_len_for_msg(msg_type: u8) -> usize {
    match msg_type {
        MSG_TEXT => MAX_CLIPBOARD_BYTES,
        MSG_IMAGE_PNG => MAX_IMAGE_BYTES,
        MSG_KEEPALIVE => 0,
        MSG_PING | MSG_PONG => 8,
        MSG_FILE_START | MSG_FILE_CHUNK | MSG_FILE_END => MAX_FILE_FRAME_BYTES,
        _ => MAX_IMAGE_BYTES,
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ClipboardFrame,
) -> Result<(), ClipboardProtoError> {
    let mut owned_buf = Vec::new();
    let (msg_type, payload): (u8, &[u8]) = match frame {
        ClipboardFrame::Text(text) => {
            if text.len() > MAX_CLIPBOARD_BYTES {
                return Err(ClipboardProtoError::PayloadTooLarge(text.len()));
            }
            (MSG_TEXT, text.as_bytes())
        }
        ClipboardFrame::KeepAlive => (MSG_KEEPALIVE, &[]),
        ClipboardFrame::ImagePng(bytes) => {
            if bytes.len() > MAX_IMAGE_BYTES {
                return Err(ClipboardProtoError::PayloadTooLarge(bytes.len()));
            }
            (MSG_IMAGE_PNG, bytes.as_slice())
        }
        ClipboardFrame::Ping(nonce) => {
            owned_buf.extend_from_slice(&nonce.to_be_bytes());
            (MSG_PING, owned_buf.as_slice())
        }
        ClipboardFrame::Pong(nonce) => {
            owned_buf.extend_from_slice(&nonce.to_be_bytes());
            (MSG_PONG, owned_buf.as_slice())
        }
        ClipboardFrame::FileStart {
            transfer_id,
            total_size,
            filename,
        } => {
            let name_bytes = filename.as_bytes();
            if name_bytes.len() > MAX_FILENAME_BYTES {
                return Err(ClipboardProtoError::PayloadTooLarge(name_bytes.len()));
            }
            owned_buf.extend_from_slice(&transfer_id.to_be_bytes());
            owned_buf.extend_from_slice(&total_size.to_be_bytes());
            owned_buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            owned_buf.extend_from_slice(name_bytes);
            (MSG_FILE_START, owned_buf.as_slice())
        }
        ClipboardFrame::FileChunk { transfer_id, data } => {
            if data.len() + 8 > MAX_FILE_FRAME_BYTES {
                return Err(ClipboardProtoError::PayloadTooLarge(data.len() + 8));
            }
            owned_buf.extend_from_slice(&transfer_id.to_be_bytes());
            owned_buf.extend_from_slice(data);
            (MSG_FILE_CHUNK, owned_buf.as_slice())
        }
        ClipboardFrame::FileEnd {
            transfer_id,
            sha256,
        } => {
            owned_buf.extend_from_slice(&transfer_id.to_be_bytes());
            owned_buf.extend_from_slice(sha256);
            (MSG_FILE_END, owned_buf.as_slice())
        }
    };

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
        let max_len = max_len_for_msg(msg_type);
        if len > max_len {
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
            MSG_IMAGE_PNG => return Ok(Some(ClipboardFrame::ImagePng(payload))),
            MSG_PING => {
                let bytes: [u8; 8] = payload
                    .try_into()
                    .map_err(|_| ClipboardProtoError::Malformed("ping payload must be 8 bytes"))?;
                return Ok(Some(ClipboardFrame::Ping(u64::from_be_bytes(bytes))));
            }
            MSG_PONG => {
                let bytes: [u8; 8] = payload
                    .try_into()
                    .map_err(|_| ClipboardProtoError::Malformed("pong payload must be 8 bytes"))?;
                return Ok(Some(ClipboardFrame::Pong(u64::from_be_bytes(bytes))));
            }
            MSG_FILE_START => {
                if payload.len() < 18 {
                    return Err(ClipboardProtoError::Malformed("truncated FileStart"));
                }
                let transfer_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let total_size = u64::from_be_bytes(payload[8..16].try_into().unwrap());
                let name_len = u16::from_be_bytes(payload[16..18].try_into().unwrap()) as usize;
                if payload.len() != 18 + name_len {
                    return Err(ClipboardProtoError::Malformed("invalid FileStart length"));
                }
                let filename = String::from_utf8(payload[18..].to_vec())?;
                return Ok(Some(ClipboardFrame::FileStart {
                    transfer_id,
                    total_size,
                    filename,
                }));
            }
            MSG_FILE_CHUNK => {
                if payload.len() < 8 {
                    return Err(ClipboardProtoError::Malformed("truncated FileChunk"));
                }
                let transfer_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let data = payload[8..].to_vec();
                return Ok(Some(ClipboardFrame::FileChunk { transfer_id, data }));
            }
            MSG_FILE_END => {
                if payload.len() != 40 {
                    return Err(ClipboardProtoError::Malformed("invalid FileEnd length"));
                }
                let transfer_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let sha256: [u8; 32] = payload[8..40].try_into().unwrap();
                return Ok(Some(ClipboardFrame::FileEnd {
                    transfer_id,
                    sha256,
                }));
            }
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

fn sha256_slice(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn sha256_bytes(text: &str) -> [u8; 32] {
    sha256_slice(text.as_bytes())
}

fn encode_rgba_to_png(width: usize, height: usize, rgba: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || rgba.len() != width.saturating_mul(height).saturating_mul(4) {
        return None;
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width as u32, height as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    if out.len() > MAX_IMAGE_BYTES {
        log::warn!(
            "skipping oversized PNG clipboard image ({} bytes > {} byte limit)",
            out.len(),
            MAX_IMAGE_BYTES
        );
        return None;
    }
    Some(out)
}

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(off..off + 4)?.try_into().ok()?))
}

fn read_i32_le(bytes: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_le_bytes(bytes.get(off..off + 4)?.try_into().ok()?))
}

fn extract_masked_u8(val: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    if max_val == 0 {
        return 0;
    }
    let raw = (val & mask) >> shift;
    if max_val == 255 {
        raw as u8
    } else {
        ((raw as u64 * 255 + (max_val as u64 / 2)) / max_val as u64).min(255) as u8
    }
}

/// Decodes Windows `CF_DIB` / `CF_DIBV4` / `CF_DIBV5` memory into tightly-packed RGBA8 pixels.
fn decode_dib_to_rgba(dib: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    const BI_RGB: u32 = 0;
    const BI_BITFIELDS: u32 = 3;
    const MAX_DIM: usize = 16_384;

    if dib.len() < 40 {
        return None;
    }
    let header_size = read_u32_le(dib, 0)? as usize;
    if header_size < 40 || header_size > dib.len() {
        return None;
    }
    let width_i = read_i32_le(dib, 4)?;
    let height_i = read_i32_le(dib, 8)?;
    let planes = read_u16_le(dib, 12)?;
    let bit_count = read_u16_le(dib, 14)?;
    let compression = read_u32_le(dib, 16)?;
    let clr_used = read_u32_le(dib, 32)? as usize;

    if planes != 1 || width_i <= 0 || height_i == 0 {
        return None;
    }
    let width = width_i as usize;
    let top_down = height_i < 0;
    let height = height_i.unsigned_abs() as usize;
    if width > MAX_DIM || height > MAX_DIM {
        return None;
    }
    if compression != BI_RGB && compression != BI_BITFIELDS {
        return None;
    }

    let (r_mask, g_mask, b_mask, a_mask, masks_len) = if compression == BI_BITFIELDS {
        if header_size == 40 {
            if dib.len() < 52 {
                return None;
            }
            (
                read_u32_le(dib, 40)?,
                read_u32_le(dib, 44)?,
                read_u32_le(dib, 48)?,
                0u32,
                12usize,
            )
        } else if header_size >= 56 {
            (
                read_u32_le(dib, 40)?,
                read_u32_le(dib, 44)?,
                read_u32_le(dib, 48)?,
                read_u32_le(dib, 52)?,
                0usize,
            )
        } else {
            return None;
        }
    } else if header_size >= 56 && bit_count == 32 {
        let rm = read_u32_le(dib, 40)?;
        let gm = read_u32_le(dib, 44)?;
        let bm = read_u32_le(dib, 48)?;
        let am = read_u32_le(dib, 52)?;
        if rm != 0 || gm != 0 || bm != 0 {
            (rm, gm, bm, am, 0usize)
        } else {
            (0x00ff_0000, 0x0000_ff00, 0x0000_00ff, am, 0usize)
        }
    } else {
        (0x00ff_0000, 0x0000_ff00, 0x0000_00ff, 0x0000_0000, 0usize)
    };

    let palette_bytes = if header_size == 40 && compression == BI_BITFIELDS {
        0
    } else {
        clr_used.saturating_mul(4)
    };
    let pixel_offset = header_size
        .checked_add(masks_len)?
        .checked_add(palette_bytes)?;
    let pixels = dib.get(pixel_offset..)?;

    let out_len = width.checked_mul(height)?.checked_mul(4)?;
    let mut out = vec![0u8; out_len];

    match bit_count {
        32 => {
            let stride = width.checked_mul(4)?;
            let needed = stride.checked_mul(height)?;
            if pixels.len() < needed {
                return None;
            }
            let mut any_nonzero_alpha = false;
            for dst_y in 0..height {
                let src_y = if top_down { dst_y } else { height - 1 - dst_y };
                let src_row = &pixels[src_y * stride..(src_y + 1) * stride];
                let dst_row = &mut out[dst_y * width * 4..(dst_y + 1) * width * 4];
                for x in 0..width {
                    let s = &src_row[x * 4..x * 4 + 4];
                    let d = &mut dst_row[x * 4..x * 4 + 4];
                    if compression == BI_RGB && a_mask == 0 {
                        d[0] = s[2];
                        d[1] = s[1];
                        d[2] = s[0];
                        d[3] = 255;
                        any_nonzero_alpha = true;
                    } else {
                        let px = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                        d[0] = extract_masked_u8(px, r_mask);
                        d[1] = extract_masked_u8(px, g_mask);
                        d[2] = extract_masked_u8(px, b_mask);
                        let a = if a_mask != 0 {
                            extract_masked_u8(px, a_mask)
                        } else {
                            255
                        };
                        if a != 0 {
                            any_nonzero_alpha = true;
                        }
                        d[3] = a;
                    }
                }
            }
            if !any_nonzero_alpha {
                for px in out.chunks_exact_mut(4) {
                    px[3] = 255;
                }
            }
        }
        24 => {
            let stride = ((width.checked_mul(3)? + 3) / 4) * 4;
            let needed = stride.checked_mul(height)?;
            if pixels.len() < needed {
                return None;
            }
            for dst_y in 0..height {
                let src_y = if top_down { dst_y } else { height - 1 - dst_y };
                let src_row = &pixels[src_y * stride..(src_y + 1) * stride];
                let dst_row = &mut out[dst_y * width * 4..(dst_y + 1) * width * 4];
                for x in 0..width {
                    let s = &src_row[x * 3..x * 3 + 3];
                    let d = &mut dst_row[x * 4..x * 4 + 4];
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 255;
                }
            }
        }
        _ => return None,
    }

    Some((width, height, out))
}

fn decode_png_to_rgba(png_bytes: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let raw = &buf[..info.buffer_size()];
    let width = info.width as usize;
    let height = info.height as usize;

    let rgba = match info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(width * height * 4);
            for chunk in raw.as_chunks::<3>().0 {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(width * height * 4);
            for &g in raw {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(width * height * 4);
            for chunk in raw.as_chunks::<2>().0 {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        png::ColorType::Indexed => return None,
    };

    Some((width, height, rgba))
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

#[derive(Default)]
struct ImageDeduper {
    last_seen_png: Option<[u8; 32]>,
    last_seen_rgba: Option<[u8; 32]>,
    last_remote_png: Option<[u8; 32]>,
    last_remote_rgba: Option<[u8; 32]>,
}

impl ImageDeduper {
    fn seed_local_png(&mut self, png_hash: [u8; 32]) {
        self.last_seen_png = Some(png_hash);
    }

    fn seed_local_rgba(&mut self, rgba_hash: [u8; 32]) {
        self.last_seen_rgba = Some(rgba_hash);
    }

    fn should_emit_png(&mut self, png_hash: [u8; 32], rgba_hash: Option<[u8; 32]>) -> bool {
        if self.last_seen_png == Some(png_hash) || self.last_remote_png == Some(png_hash) {
            return false;
        }
        if let Some(rh) = rgba_hash {
            if self.last_seen_rgba == Some(rh) || self.last_remote_rgba == Some(rh) {
                return false;
            }
        }
        self.last_seen_png = Some(png_hash);
        self.last_seen_rgba = rgba_hash;
        true
    }

    fn should_emit_rgba(&mut self, rgba_hash: [u8; 32]) -> bool {
        if self.last_seen_rgba == Some(rgba_hash) || self.last_remote_rgba == Some(rgba_hash) {
            return false;
        }
        self.last_seen_rgba = Some(rgba_hash);
        true
    }

    fn record_emitted_png(&mut self, png_hash: [u8; 32], rgba_hash: [u8; 32]) {
        self.last_seen_png = Some(png_hash);
        self.last_seen_rgba = Some(rgba_hash);
    }

    fn accept_remote(&mut self, png_hash: [u8; 32], rgba_hash: [u8; 32]) -> bool {
        if self.last_seen_png == Some(png_hash)
            || self.last_remote_png == Some(png_hash)
            || self.last_seen_rgba == Some(rgba_hash)
        {
            self.last_remote_png = Some(png_hash);
            self.last_remote_rgba = Some(rgba_hash);
            return false;
        }
        self.last_seen_png = Some(png_hash);
        self.last_seen_rgba = Some(rgba_hash);
        self.last_remote_png = Some(png_hash);
        self.last_remote_rgba = Some(rgba_hash);
        true
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ClipboardServiceEvent {
    PeerChannelStatus {
        ip: IpAddr,
        connected: bool,
        rtt_ms: Option<u32>,
    },
    ClipboardActivity {
        kind: String,
        direction: String,
        bytes: usize,
        peer_ip: Option<IpAddr>,
    },
    FileTransferStatus {
        filename: String,
        bytes_done: u64,
        total_bytes: u64,
        direction: String,
        peer_ip: IpAddr,
        completed: bool,
        error: Option<String>,
    },
}

#[derive(Debug)]
enum WorkerCmd {
    SetRemoteText { hash: [u8; 32], text: String },
    SetRemoteImage { hash: [u8; 32], png: Vec<u8> },
    SyncNow,
    Shutdown,
}

#[derive(Debug)]
enum ClipboardUpdate {
    Text { hash: [u8; 32], text: String },
    Image { hash: [u8; 32], png: Vec<u8> },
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

enum ImageReadResult {
    Png(Vec<u8>),
    Rgba(usize, usize, Vec<u8>),
    Empty,
    Occupied,
}

#[cfg(windows)]
fn read_windows_clipboard_raw(format: u32) -> Result<Option<Vec<u8>>, ()> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    unsafe {
        if IsClipboardFormatAvailable(format).is_err() {
            return Ok(None);
        }
        let mut opened = false;
        for attempt in 0..8 {
            if OpenClipboard(None).is_ok() {
                opened = true;
                break;
            }
            if attempt + 1 < 8 {
                thread::sleep(Duration::from_millis(25));
            }
        }
        if !opened {
            return Err(());
        }

        let result = (|| {
            let Ok(handle) = GetClipboardData(format) else {
                return None;
            };
            let hglobal = HGLOBAL(handle.0);
            let size = GlobalSize(hglobal);
            if size == 0 || size > MAX_IMAGE_BYTES.saturating_mul(8) {
                return None;
            }
            let ptr = GlobalLock(hglobal) as *const u8;
            if ptr.is_null() {
                return None;
            }
            let data = std::slice::from_raw_parts(ptr, size).to_vec();
            let _ = GlobalUnlock(hglobal);
            Some(data)
        })();

        let _ = CloseClipboard();
        Ok(result)
    }
}

#[cfg(windows)]
fn read_clipboard_image_platform(clipboard: &mut Clipboard) -> ImageReadResult {
    use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
    use windows::core::w;

    const CF_DIB: u32 = 8;
    const CF_DIBV5: u32 = 17;

    let png_fmt = unsafe { RegisterClipboardFormatW(w!("PNG")) };
    if png_fmt != 0 {
        match read_windows_clipboard_raw(png_fmt) {
            Ok(Some(bytes)) if bytes.starts_with(&PNG_MAGIC) => {
                if bytes.len() <= MAX_IMAGE_BYTES {
                    return ImageReadResult::Png(bytes);
                }
                log::warn!(
                    "skipping oversized clipboard PNG ({} bytes > {} byte limit)",
                    bytes.len(),
                    MAX_IMAGE_BYTES
                );
                return ImageReadResult::Empty;
            }
            Ok(_) => {}
            Err(()) => return ImageReadResult::Occupied,
        }
    }

    let has_dibv5 = unsafe {
        windows::Win32::System::DataExchange::IsClipboardFormatAvailable(CF_DIBV5).is_ok()
    };
    if has_dibv5 {
        match get_clipboard_image_with_retry_status(clipboard) {
            ImageReadResult::Rgba(w, h, rgba) => return ImageReadResult::Rgba(w, h, rgba),
            ImageReadResult::Occupied => return ImageReadResult::Occupied,
            ImageReadResult::Png(bytes) => return ImageReadResult::Png(bytes),
            ImageReadResult::Empty => {}
        }
    }

    match read_windows_clipboard_raw(CF_DIB) {
        Ok(Some(dib)) => match decode_dib_to_rgba(&dib) {
            Some((w, h, rgba)) => ImageReadResult::Rgba(w, h, rgba),
            None => {
                log::warn!(
                    "failed to decode Windows CF_DIB clipboard image ({} bytes)",
                    dib.len()
                );
                ImageReadResult::Empty
            }
        },
        Ok(None) => ImageReadResult::Empty,
        Err(()) => ImageReadResult::Occupied,
    }
}

#[cfg(not(windows))]
fn read_clipboard_image_platform(clipboard: &mut Clipboard) -> ImageReadResult {
    get_clipboard_image_with_retry_status(clipboard)
}

fn get_clipboard_image_with_retry_status(clipboard: &mut Clipboard) -> ImageReadResult {
    const RETRIES: usize = 8;
    for attempt in 0..RETRIES {
        match clipboard.get_image() {
            Ok(img) => return ImageReadResult::Rgba(img.width, img.height, img.bytes.into_owned()),
            Err(arboard::Error::ClipboardOccupied) => {
                if attempt + 1 < RETRIES {
                    thread::sleep(Duration::from_millis(25));
                } else {
                    return ImageReadResult::Occupied;
                }
            }
            Err(arboard::Error::ContentNotAvailable) => return ImageReadResult::Empty,
            Err(e) => {
                log::warn!("clipboard image read failed: {e}");
                return ImageReadResult::Empty;
            }
        }
    }
    ImageReadResult::Occupied
}

fn set_clipboard_image_with_retry(
    clipboard: &mut Clipboard,
    width: usize,
    height: usize,
    rgba: &[u8],
) -> bool {
    const RETRIES: usize = 5;
    for attempt in 0..RETRIES {
        let img = ImageData {
            width,
            height,
            bytes: Cow::Borrowed(rgba),
        };
        match clipboard.set_image(img) {
            Ok(()) => return true,
            Err(arboard::Error::ClipboardOccupied) if attempt + 1 < RETRIES => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                log::warn!("clipboard image write failed: {e}");
                return false;
            }
        }
    }
    false
}

fn run_clipboard_worker(
    cmd_rx: std_mpsc::Receiver<WorkerCmd>,
    update_tx: mpsc::UnboundedSender<ClipboardUpdate>,
    text_enabled: Arc<AtomicBool>,
    images_enabled: Arc<AtomicBool>,
) {
    let mut clipboard = match Clipboard::new() {
        Ok(cb) => cb,
        Err(e) => {
            log::warn!("clipboard sync disabled: failed to initialize clipboard: {e}");
            return;
        }
    };

    let mut text_deduper = ClipboardDeduper::default();
    let mut img_deduper = ImageDeduper::default();
    if let Some(initial) = get_clipboard_text_with_retry(&mut clipboard).filter(|t| !t.is_empty()) {
        text_deduper.seed_local(&initial);
    } else {
        match read_clipboard_image_platform(&mut clipboard) {
            ImageReadResult::Png(bytes) => {
                img_deduper.seed_local_png(sha256_slice(&bytes));
            }
            ImageReadResult::Rgba(_, _, rgba) => {
                img_deduper.seed_local_rgba(sha256_slice(&rgba));
            }
            ImageReadResult::Empty | ImageReadResult::Occupied => {}
        }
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
            WorkerCmd::SetRemoteText { hash, text } => {
                if !text_enabled.load(Ordering::Relaxed) {
                    return;
                }
                if text_deduper.accept_remote(hash)
                    && set_clipboard_text_with_retry(&mut clipboard, &text)
                {
                    #[cfg(windows)]
                    {
                        last_seq = clipboard_seq_number();
                    }
                    log::debug!("applied remote clipboard text ({} bytes)", text.len());
                }
            }
            WorkerCmd::SetRemoteImage { hash, png } => {
                if !text_enabled.load(Ordering::Relaxed) || !images_enabled.load(Ordering::Relaxed)
                {
                    return;
                }
                if let Some((w, h, rgba)) = decode_png_to_rgba(&png) {
                    let rgba_hash = sha256_slice(&rgba);
                    if img_deduper.accept_remote(hash, rgba_hash)
                        && set_clipboard_image_with_retry(&mut clipboard, w, h, &rgba)
                    {
                        #[cfg(windows)]
                        {
                            last_seq = clipboard_seq_number();
                        }
                        log::info!(
                            "applied remote clipboard image ({}x{}, {} bytes PNG)",
                            w,
                            h,
                            png.len()
                        );
                    }
                } else {
                    log::warn!(
                        "failed to decode incoming clipboard PNG image ({} bytes)",
                        png.len()
                    );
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

        if !text_enabled.load(Ordering::Relaxed) {
            #[cfg(windows)]
            {
                last_seq = clipboard_seq_number();
            }
            continue;
        }

        #[cfg(windows)]
        let (should_read, current_seq) = {
            let seq = clipboard_seq_number();
            (seq != last_seq || force_poll, seq)
        };
        #[cfg(not(windows))]
        let should_read = true;

        if should_read {
            let mut keep_seq_for_retry = false;
            if let Some(text) =
                get_clipboard_text_with_retry(&mut clipboard).filter(|t| !t.is_empty())
            {
                if let Some(hash) = text_deduper.should_emit_local(&text) {
                    if update_tx
                        .send(ClipboardUpdate::Text { hash, text })
                        .is_err()
                    {
                        break;
                    }
                }
            } else if images_enabled.load(Ordering::Relaxed) {
                match read_clipboard_image_platform(&mut clipboard) {
                    ImageReadResult::Png(png) => {
                        let png_hash = sha256_slice(&png);
                        if img_deduper.should_emit_png(png_hash, None) {
                            log::info!("captured local clipboard PNG image ({} bytes)", png.len());
                            if update_tx
                                .send(ClipboardUpdate::Image {
                                    hash: png_hash,
                                    png,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    ImageReadResult::Rgba(w, h, rgba) => {
                        let rgba_hash = sha256_slice(&rgba);
                        if img_deduper.should_emit_rgba(rgba_hash) {
                            if let Some(png) = encode_rgba_to_png(w, h, &rgba) {
                                let png_hash = sha256_slice(&png);
                                img_deduper.record_emitted_png(png_hash, rgba_hash);
                                log::info!(
                                    "captured local clipboard image ({w}x{h}, {} bytes PNG)",
                                    png.len()
                                );
                                if update_tx
                                    .send(ClipboardUpdate::Image {
                                        hash: png_hash,
                                        png,
                                    })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                    ImageReadResult::Occupied => {
                        keep_seq_for_retry = true;
                    }
                    ImageReadResult::Empty => {}
                }
            }
            #[cfg(windows)]
            if !keep_seq_for_retry {
                last_seq = current_seq;
            }
            #[cfg(not(windows))]
            let _ = keep_seq_for_retry;
        }
    }
}

#[derive(Debug, Clone)]
enum OutboundPayload {
    Text(Arc<String>),
    ImagePng(Arc<Vec<u8>>),
    FileFrame(ClipboardFrame),
}

enum ServiceCmd {
    ChangePort(u16),
    SyncNow,
    SyncClient(Option<SocketAddr>),
    SendFile {
        peer_ip: Option<IpAddr>,
        path: PathBuf,
    },
}

struct PeerHandle {
    ip: IpAddr,
    tx: mpsc::Sender<OutboundPayload>,
    last_sent_text_hash: Option<[u8; 32]>,
    last_sent_image_hash: Option<[u8; 32]>,
}

enum InternalEvent {
    PeerConnected {
        id: u64,
        ip: IpAddr,
        tx: mpsc::Sender<OutboundPayload>,
    },
    PeerText {
        ip: IpAddr,
        text: String,
    },
    PeerImage {
        ip: IpAddr,
        png: Vec<u8>,
    },
    PeerRtt {
        ip: IpAddr,
        rtt_ms: u32,
    },
    PeerDisconnected {
        id: u64,
        ip: IpAddr,
    },
    ConnectFailed {
        ip: IpAddr,
    },
    FileEvent(ClipboardServiceEvent),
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
    enabled: Arc<AtomicBool>,
    images_enabled: Arc<AtomicBool>,
    cmd_tx: Option<mpsc::UnboundedSender<ServiceCmd>>,
    worker_tx: Option<std_mpsc::Sender<WorkerCmd>>,
    event_rx: mpsc::UnboundedReceiver<ClipboardServiceEvent>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
    worker_thread: Option<thread::JoinHandle<()>>,
}

impl ClipboardService {
    pub(crate) fn new(
        enabled: bool,
        images_enabled: bool,
        port: u16,
        cert: Certificate,
        authorized_keys: Arc<RwLock<HashMap<String, String>>>,
        client_manager: ClientManager,
    ) -> Self {
        let cancel = CancellationToken::new();
        let enabled_flag = Arc::new(AtomicBool::new(enabled));
        let images_flag = Arc::new(AtomicBool::new(images_enabled));
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        if !enabled {
            log::info!(
                "clipboard sync paused by configuration (mTLS channel still active for file/ping)"
            );
        }

        let server_cfg = match build_server_config(&cert, authorized_keys) {
            Ok(cfg) => cfg,
            Err(e) => {
                log::warn!(
                    "clipboard/file channel disabled: failed to build TLS server config: {e}"
                );
                return Self {
                    enabled: enabled_flag,
                    images_enabled: images_flag,
                    cmd_tx: None,
                    worker_tx: None,
                    event_rx,
                    cancel,
                    task: None,
                    worker_thread: None,
                };
            }
        };
        let client_cfg = match build_client_config(&cert) {
            Ok(cfg) => cfg,
            Err(e) => {
                log::warn!(
                    "clipboard/file channel disabled: failed to build TLS client config: {e}"
                );
                return Self {
                    enabled: enabled_flag,
                    images_enabled: images_flag,
                    cmd_tx: None,
                    worker_tx: None,
                    event_rx,
                    cancel,
                    task: None,
                    worker_thread: None,
                };
            }
        };

        let (worker_tx, worker_rx) = std_mpsc::channel();
        let (update_tx, update_rx) = mpsc::unbounded_channel();
        let worker_enabled = Arc::clone(&enabled_flag);
        let worker_images = Arc::clone(&images_flag);
        let worker_thread = match thread::Builder::new()
            .name("clipboard".into())
            .spawn(move || {
                run_clipboard_worker(worker_rx, update_tx, worker_enabled, worker_images)
            }) {
            Ok(handle) => Some(handle),
            Err(e) => {
                log::warn!("clipboard sync disabled: failed to spawn clipboard thread: {e}");
                return Self {
                    enabled: enabled_flag,
                    images_enabled: images_flag,
                    cmd_tx: None,
                    worker_tx: None,
                    event_rx,
                    cancel,
                    task: None,
                    worker_thread: None,
                };
            }
        };

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let worker_tx_clone = worker_tx.clone();
        let cancel_clone = cancel.clone();
        let coord_enabled = Arc::clone(&enabled_flag);
        let coord_images = Arc::clone(&images_flag);
        let task = spawn_local(run_coordinator(
            port,
            TlsAcceptor::from(server_cfg),
            TlsConnector::from(client_cfg),
            client_manager,
            cmd_rx,
            update_rx,
            worker_tx_clone,
            event_tx,
            coord_enabled,
            coord_images,
            cancel_clone,
        ));

        Self {
            enabled: enabled_flag,
            images_enabled: images_flag,
            cmd_tx: Some(cmd_tx),
            worker_tx: Some(worker_tx),
            event_rx,
            cancel,
            task: Some(task),
            worker_thread,
        }
    }

    pub(crate) async fn event(&mut self) -> ClipboardServiceEvent {
        match self.event_rx.recv().await {
            Some(ev) => ev,
            None => std::future::pending().await,
        }
    }

    pub(crate) fn set_config(&self, enabled: bool, images_enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
        self.images_enabled.store(images_enabled, Ordering::Relaxed);
        if enabled {
            self.sync_now();
        }
    }

    pub(crate) fn send_file(&self, peer_ip: Option<IpAddr>, path: PathBuf) {
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(ServiceCmd::SendFile { peer_ip, path });
        }
    }

    pub(crate) fn change_port(&self, port: u16) {
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(ServiceCmd::ChangePort(port));
        }
    }

    pub(crate) fn sync_now(&self) {
        if !self.enabled.load(Ordering::Relaxed) {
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
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.send(ServiceCmd::SyncClient(addr));
        }
        if self.enabled.load(Ordering::Relaxed) {
            if let Some(tx) = &self.worker_tx {
                let _ = tx.send(WorkerCmd::SyncNow);
            }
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
            log::info!("clipboard/transfer mTLS listener bound on {addr}");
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
    event_tx: mpsc::UnboundedSender<ClipboardServiceEvent>,
    enabled: Arc<AtomicBool>,
    images_enabled: Arc<AtomicBool>,
    cancel: CancellationToken,
) {
    let mut listener = bind_listener(initial_port).await;
    let (internal_tx, mut internal_rx) = mpsc::unbounded_channel::<InternalEvent>();

    let mut peers: HashMap<u64, PeerHandle> = HashMap::new();
    let mut connecting_ips: HashSet<IpAddr> = HashSet::new();
    let mut backoffs: HashMap<IpAddr, BackoffState> = HashMap::new();
    let mut latest_text: Option<([u8; 32], Arc<String>)> = None;
    let mut latest_image: Option<([u8; 32], Arc<Vec<u8>>)> = None;
    let mut next_peer_id: u64 = 1;
    let mut next_transfer_id: u64 = 1;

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
                        if enabled.load(Ordering::Relaxed) {
                            send_latest_text_to_peers(&mut peers, latest_text.as_ref());
                            if images_enabled.load(Ordering::Relaxed) {
                                send_latest_image_to_peers(&mut peers, latest_image.as_ref());
                            }
                        }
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
                        if enabled.load(Ordering::Relaxed) {
                            send_latest_text_to_peers(&mut peers, latest_text.as_ref());
                            if images_enabled.load(Ordering::Relaxed) {
                                send_latest_image_to_peers(&mut peers, latest_image.as_ref());
                            }
                        }
                    }
                    ServiceCmd::SendFile { peer_ip, path } => {
                        let targets: Vec<(IpAddr, mpsc::Sender<OutboundPayload>)> = peers
                            .values()
                            .filter(|p| peer_ip.is_none_or(|target| target == p.ip))
                            .map(|p| (p.ip, p.tx.clone()))
                            .collect();
                        if targets.is_empty() {
                            let filename = path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| path.to_string_lossy().into_owned());
                            let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
                                filename,
                                bytes_done: 0,
                                total_bytes: 0,
                                direction: "send".to_owned(),
                                peer_ip: peer_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                                completed: true,
                                error: Some("no connected mTLS peer available".to_owned()),
                            });
                        } else {
                            let mut seen_ips = HashSet::new();
                            for (ip, tx) in targets {
                                if !seen_ips.insert(ip) {
                                    continue;
                                }
                                let transfer_id = next_transfer_id;
                                next_transfer_id = next_transfer_id.wrapping_add(1);
                                let path_clone = path.clone();
                                let ev_tx = event_tx.clone();
                                spawn_local(async move {
                                    send_file_to_peer(transfer_id, ip, path_clone, tx, ev_tx).await;
                                });
                            }
                        }
                    }
                }
            }
            Some(update) = update_rx.recv() => {
                match update {
                    ClipboardUpdate::Text { hash, text } => {
                        let bytes = text.len();
                        let text = Arc::new(text);
                        latest_text = Some((hash, text));
                        if enabled.load(Ordering::Relaxed) {
                            let sent = send_latest_text_to_peers(&mut peers, latest_text.as_ref());
                            if sent > 0 {
                                let _ = event_tx.send(ClipboardServiceEvent::ClipboardActivity {
                                    kind: "text".to_owned(),
                                    direction: "sent".to_owned(),
                                    bytes,
                                    peer_ip: None,
                                });
                            }
                        }
                    }
                    ClipboardUpdate::Image { hash, png } => {
                        let bytes = png.len();
                        let png = Arc::new(png);
                        latest_image = Some((hash, png));
                        if enabled.load(Ordering::Relaxed) && images_enabled.load(Ordering::Relaxed) {
                            let sent = send_latest_image_to_peers(&mut peers, latest_image.as_ref());
                            if sent > 0 {
                                let _ = event_tx.send(ClipboardServiceEvent::ClipboardActivity {
                                    kind: "image".to_owned(),
                                    direction: "sent".to_owned(),
                                    bytes,
                                    peer_ip: None,
                                });
                            }
                        }
                    }
                }
            }
            Some(ev) = internal_rx.recv() => {
                match ev {
                    InternalEvent::PeerConnected { id, ip, tx } => {
                        connecting_ips.remove(&ip);
                        backoffs.entry(ip).or_default().reset();
                        peers.insert(id, PeerHandle {
                            ip,
                            tx,
                            last_sent_text_hash: None,
                            last_sent_image_hash: None,
                        });
                        let _ = event_tx.send(ClipboardServiceEvent::PeerChannelStatus {
                            ip,
                            connected: true,
                            rtt_ms: None,
                        });
                        if enabled.load(Ordering::Relaxed) {
                            send_latest_text_to_peers(&mut peers, latest_text.as_ref());
                            if images_enabled.load(Ordering::Relaxed) {
                                send_latest_image_to_peers(&mut peers, latest_image.as_ref());
                            }
                        }
                    }
                    InternalEvent::PeerText { ip, text } => {
                        if enabled.load(Ordering::Relaxed)
                            && !text.is_empty()
                            && text.len() <= MAX_CLIPBOARD_BYTES
                        {
                            let bytes = text.len();
                            let hash = sha256_bytes(&text);
                            let _ = worker_tx.send(WorkerCmd::SetRemoteText { hash, text });
                            let _ = event_tx.send(ClipboardServiceEvent::ClipboardActivity {
                                kind: "text".to_owned(),
                                direction: "received".to_owned(),
                                bytes,
                                peer_ip: Some(ip),
                            });
                        }
                    }
                    InternalEvent::PeerImage { ip, png } => {
                        if enabled.load(Ordering::Relaxed)
                            && images_enabled.load(Ordering::Relaxed)
                            && !png.is_empty()
                            && png.len() <= MAX_IMAGE_BYTES
                        {
                            let bytes = png.len();
                            let hash = sha256_slice(&png);
                            let _ = worker_tx.send(WorkerCmd::SetRemoteImage { hash, png });
                            let _ = event_tx.send(ClipboardServiceEvent::ClipboardActivity {
                                kind: "image".to_owned(),
                                direction: "received".to_owned(),
                                bytes,
                                peer_ip: Some(ip),
                            });
                        }
                    }
                    InternalEvent::PeerRtt { ip, rtt_ms } => {
                        let _ = event_tx.send(ClipboardServiceEvent::PeerChannelStatus {
                            ip,
                            connected: true,
                            rtt_ms: Some(rtt_ms),
                        });
                    }
                    InternalEvent::PeerDisconnected { id, ip } => {
                        peers.remove(&id);
                        connecting_ips.remove(&ip);
                        if !has_connected_ip(&peers, ip) {
                            let _ = event_tx.send(ClipboardServiceEvent::PeerChannelStatus {
                                ip,
                                connected: false,
                                rtt_ms: None,
                            });
                        }
                    }
                    InternalEvent::ConnectFailed { ip } => {
                        connecting_ips.remove(&ip);
                        backoffs.entry(ip).or_default().record_failure(Instant::now());
                    }
                    InternalEvent::FileEvent(ev) => {
                        let _ = event_tx.send(ev);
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

fn send_latest_text_to_peers(
    peers: &mut HashMap<u64, PeerHandle>,
    latest: Option<&([u8; 32], Arc<String>)>,
) -> usize {
    let Some((hash, text)) = latest else {
        return 0;
    };
    let mut sent = 0usize;
    for peer in peers.values_mut() {
        if peer.last_sent_text_hash == Some(*hash) {
            continue;
        }
        match peer.tx.try_send(OutboundPayload::Text(text.clone())) {
            Ok(()) => {
                peer.last_sent_text_hash = Some(*hash);
                sent += 1;
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                log::debug!("clipboard send queue full for {}", peer.ip);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
    sent
}

fn send_latest_image_to_peers(
    peers: &mut HashMap<u64, PeerHandle>,
    latest: Option<&([u8; 32], Arc<Vec<u8>>)>,
) -> usize {
    let Some((hash, png)) = latest else {
        return 0;
    };
    let mut sent = 0usize;
    for peer in peers.values_mut() {
        if peer.last_sent_image_hash == Some(*hash) {
            continue;
        }
        match peer.tx.try_send(OutboundPayload::ImagePng(png.clone())) {
            Ok(()) => {
                peer.last_sent_image_hash = Some(*hash);
                sent += 1;
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                log::debug!("clipboard image send queue full for {}", peer.ip);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
    sent
}

fn downloads_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(profile) = env::var("USERPROFILE") {
        return PathBuf::from(profile).join("Downloads");
    }
    #[cfg(not(windows))]
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join("Downloads");
    }
    env::temp_dir()
}

fn sanitize_filename(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let name = Path::new(trimmed)
        .file_name()?
        .to_string_lossy()
        .into_owned();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some(name)
}

fn unique_dest_path(dir: &Path, filename: &str) -> PathBuf {
    let candidate = dir.join(filename);
    if !candidate.exists() {
        return candidate;
    }
    let path = Path::new(filename);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let ext = path.extension().and_then(|e| e.to_str());
    for i in 1..10_000 {
        let numbered = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({i}).{e}"),
            _ => format!("{stem} ({i})"),
        };
        let p = dir.join(numbered);
        if !p.exists() {
            return p;
        }
    }
    dir.join(format!("{filename}.recv"))
}

async fn send_file_to_peer(
    transfer_id: u64,
    ip: IpAddr,
    path: PathBuf,
    tx: mpsc::Sender<OutboundPayload>,
    event_tx: mpsc::UnboundedSender<ClipboardServiceEvent>,
) {
    let filename = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".to_owned());

    let meta_res = spawn_blocking({
        let path = path.clone();
        move || fs::metadata(&path)
    })
    .await;

    let total_size = match meta_res {
        Ok(Ok(m)) if m.is_file() => m.len(),
        Ok(Ok(_)) => {
            let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
                filename,
                bytes_done: 0,
                total_bytes: 0,
                direction: "send".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some("selected path is not a regular file".to_owned()),
            });
            return;
        }
        Ok(Err(e)) => {
            let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
                filename,
                bytes_done: 0,
                total_bytes: 0,
                direction: "send".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some(format!("cannot read file: {e}")),
            });
            return;
        }
        Err(e) => {
            let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
                filename,
                bytes_done: 0,
                total_bytes: 0,
                direction: "send".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some(format!("task failed: {e}")),
            });
            return;
        }
    };

    if tx
        .send(OutboundPayload::FileFrame(ClipboardFrame::FileStart {
            transfer_id,
            total_size,
            filename: filename.clone(),
        }))
        .await
        .is_err()
    {
        return;
    }

    let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
        filename: filename.clone(),
        bytes_done: 0,
        total_bytes: total_size,
        direction: "send".to_owned(),
        peer_ip: ip,
        completed: false,
        error: None,
    });

    let read_res = spawn_blocking({
        let path = path.clone();
        move || -> io::Result<(Vec<Vec<u8>>, [u8; 32])> {
            use io::Read;
            let mut file = fs::File::open(&path)?;
            let mut hasher = Sha256::new();
            let mut chunks = Vec::new();
            let mut buf = vec![0u8; FILE_CHUNK_BYTES];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                chunks.push(buf[..n].to_vec());
            }
            Ok((chunks, hasher.finalize().into()))
        }
    })
    .await;

    let (chunks, sha256) = match read_res {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
                filename,
                bytes_done: 0,
                total_bytes: total_size,
                direction: "send".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some(format!("file read error: {e}")),
            });
            return;
        }
        Err(e) => {
            let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
                filename,
                bytes_done: 0,
                total_bytes: total_size,
                direction: "send".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some(format!("file read join error: {e}")),
            });
            return;
        }
    };

    let mut sent_bytes = 0u64;
    for chunk in chunks {
        sent_bytes += chunk.len() as u64;
        if tx
            .send(OutboundPayload::FileFrame(ClipboardFrame::FileChunk {
                transfer_id,
                data: chunk,
            }))
            .await
            .is_err()
        {
            let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
                filename,
                bytes_done: sent_bytes,
                total_bytes: total_size,
                direction: "send".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some("peer disconnected during transfer".to_owned()),
            });
            return;
        }
        let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
            filename: filename.clone(),
            bytes_done: sent_bytes,
            total_bytes: total_size,
            direction: "send".to_owned(),
            peer_ip: ip,
            completed: false,
            error: None,
        });
    }

    if tx
        .send(OutboundPayload::FileFrame(ClipboardFrame::FileEnd {
            transfer_id,
            sha256,
        }))
        .await
        .is_err()
    {
        return;
    }

    log::info!("sent file '{filename}' ({total_size} bytes) to {ip}");
    let _ = event_tx.send(ClipboardServiceEvent::FileTransferStatus {
        filename,
        bytes_done: total_size,
        total_bytes: total_size,
        direction: "send".to_owned(),
        peer_ip: ip,
        completed: true,
        error: None,
    });
}

struct IncomingFileTransfer {
    filename: String,
    temp_path: PathBuf,
    final_path: PathBuf,
    total_size: u64,
    bytes_done: u64,
    file: fs::File,
    hasher: Sha256,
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
    let (tx, mut rx) = mpsc::channel::<OutboundPayload>(PEER_SEND_QUEUE);
    if internal_tx
        .send(InternalEvent::PeerConnected { id, ip, tx })
        .is_err()
    {
        return;
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    let peer_cancel = cancel.child_token();
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ClipboardFrame>();
    let pending_ping: Arc<std::sync::Mutex<Option<(u64, Instant)>>> =
        Arc::new(std::sync::Mutex::new(None));

    let read_cancel = peer_cancel.clone();
    let read_tx = internal_tx.clone();
    let read_ping = Arc::clone(&pending_ping);
    let read_fut = async move {
        let mut incoming_files: HashMap<u64, IncomingFileTransfer> = HashMap::new();
        loop {
            tokio::select! {
                _ = read_cancel.cancelled() => break,
                read_res = time::timeout(READ_TIMEOUT, read_frame(&mut reader)) => match read_res {
                    Ok(Ok(Some(ClipboardFrame::Text(text)))) => {
                        let _ = read_tx.send(InternalEvent::PeerText { ip, text });
                    }
                    Ok(Ok(Some(ClipboardFrame::ImagePng(png)))) => {
                        let _ = read_tx.send(InternalEvent::PeerImage { ip, png });
                    }
                    Ok(Ok(Some(ClipboardFrame::Ping(nonce)))) => {
                        let _ = ctrl_tx.send(ClipboardFrame::Pong(nonce));
                    }
                    Ok(Ok(Some(ClipboardFrame::Pong(nonce)))) => {
                        let rtt = {
                            let mut guard = read_ping.lock().unwrap();
                            match *guard {
                                Some((expected, sent_at)) if expected == nonce => {
                                    *guard = None;
                                    Some(sent_at.elapsed().as_millis().min(u32::MAX as u128) as u32)
                                }
                                _ => None,
                            }
                        };
                        if let Some(rtt_ms) = rtt {
                            let _ = read_tx.send(InternalEvent::PeerRtt { ip, rtt_ms });
                        }
                    }
                    Ok(Ok(Some(ClipboardFrame::FileStart { transfer_id, total_size, filename }))) => {
                        handle_incoming_file_start(
                            ip,
                            transfer_id,
                            total_size,
                            &filename,
                            &mut incoming_files,
                            &read_tx,
                        );
                    }
                    Ok(Ok(Some(ClipboardFrame::FileChunk { transfer_id, data }))) => {
                        handle_incoming_file_chunk(
                            ip,
                            transfer_id,
                            &data,
                            &mut incoming_files,
                            &read_tx,
                        );
                    }
                    Ok(Ok(Some(ClipboardFrame::FileEnd { transfer_id, sha256 }))) => {
                        handle_incoming_file_end(
                            ip,
                            transfer_id,
                            sha256,
                            &mut incoming_files,
                            &read_tx,
                        );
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
        for (_, transfer) in incoming_files.drain() {
            drop(transfer.file);
            let _ = fs::remove_file(&transfer.temp_path);
        }
        read_cancel.cancel();
    };

    let write_cancel = peer_cancel.clone();
    let write_ping = Arc::clone(&pending_ping);
    let write_fut = async move {
        let mut keepalive = time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut ping_timer = time::interval(PING_INTERVAL);
        ping_timer.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut nonce_counter = 1u64;

        loop {
            tokio::select! {
                _ = write_cancel.cancelled() => break,
                Some(ctrl) = ctrl_rx.recv() => {
                    if let Err(e) = write_frame(&mut writer, &ctrl).await {
                        log::debug!("clipboard ctrl write to {ip} failed: {e}");
                        break;
                    }
                }
                msg = rx.recv() => match msg {
                    Some(OutboundPayload::Text(text)) => {
                        if let Err(e) = write_frame(&mut writer, &ClipboardFrame::Text((*text).clone())).await {
                            log::debug!("clipboard write to {ip} failed: {e}");
                            break;
                        }
                    }
                    Some(OutboundPayload::ImagePng(png)) => {
                        if let Err(e) = write_frame(&mut writer, &ClipboardFrame::ImagePng((*png).clone())).await {
                            log::debug!("clipboard image write to {ip} failed: {e}");
                            break;
                        }
                    }
                    Some(OutboundPayload::FileFrame(frame)) => {
                        if let Err(e) = write_frame(&mut writer, &frame).await {
                            log::debug!("file frame write to {ip} failed: {e}");
                            break;
                        }
                    }
                    None => break,
                },
                _ = ping_timer.tick() => {
                    let nonce = nonce_counter;
                    nonce_counter = nonce_counter.wrapping_add(1);
                    {
                        let mut guard = write_ping.lock().unwrap();
                        *guard = Some((nonce, Instant::now()));
                    }
                    if let Err(e) = write_frame(&mut writer, &ClipboardFrame::Ping(nonce)).await {
                        log::debug!("clipboard ping to {ip} failed: {e}");
                        break;
                    }
                }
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

fn handle_incoming_file_start(
    ip: IpAddr,
    transfer_id: u64,
    total_size: u64,
    raw_filename: &str,
    incoming_files: &mut HashMap<u64, IncomingFileTransfer>,
    internal_tx: &mpsc::UnboundedSender<InternalEvent>,
) {
    let Some(filename) = sanitize_filename(raw_filename) else {
        let _ = internal_tx.send(InternalEvent::FileEvent(
            ClipboardServiceEvent::FileTransferStatus {
                filename: raw_filename.to_owned(),
                bytes_done: 0,
                total_bytes: total_size,
                direction: "receive".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some("rejected invalid filename".to_owned()),
            },
        ));
        return;
    };

    let dir = downloads_dir();
    if let Err(e) = fs::create_dir_all(&dir) {
        let _ = internal_tx.send(InternalEvent::FileEvent(
            ClipboardServiceEvent::FileTransferStatus {
                filename,
                bytes_done: 0,
                total_bytes: total_size,
                direction: "receive".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some(format!("failed to access Downloads directory: {e}")),
            },
        ));
        return;
    }

    let final_path = unique_dest_path(&dir, &filename);
    let temp_path = dir.join(format!(".lan-mouse-tmp-{transfer_id}-{filename}"));
    match fs::File::create(&temp_path) {
        Ok(file) => {
            incoming_files.insert(
                transfer_id,
                IncomingFileTransfer {
                    filename: filename.clone(),
                    temp_path,
                    final_path,
                    total_size,
                    bytes_done: 0,
                    file,
                    hasher: Sha256::new(),
                },
            );
            let _ = internal_tx.send(InternalEvent::FileEvent(
                ClipboardServiceEvent::FileTransferStatus {
                    filename,
                    bytes_done: 0,
                    total_bytes: total_size,
                    direction: "receive".to_owned(),
                    peer_ip: ip,
                    completed: false,
                    error: None,
                },
            ));
        }
        Err(e) => {
            let _ = internal_tx.send(InternalEvent::FileEvent(
                ClipboardServiceEvent::FileTransferStatus {
                    filename,
                    bytes_done: 0,
                    total_bytes: total_size,
                    direction: "receive".to_owned(),
                    peer_ip: ip,
                    completed: true,
                    error: Some(format!("failed to create file: {e}")),
                },
            ));
        }
    }
}

fn handle_incoming_file_chunk(
    ip: IpAddr,
    transfer_id: u64,
    data: &[u8],
    incoming_files: &mut HashMap<u64, IncomingFileTransfer>,
    internal_tx: &mpsc::UnboundedSender<InternalEvent>,
) {
    use io::Write;
    let Some(transfer) = incoming_files.get_mut(&transfer_id) else {
        return;
    };
    if let Err(e) = transfer.file.write_all(data) {
        let filename = transfer.filename.clone();
        let total_bytes = transfer.total_size;
        let bytes_done = transfer.bytes_done;
        if let Some(t) = incoming_files.remove(&transfer_id) {
            drop(t.file);
            let _ = fs::remove_file(&t.temp_path);
        }
        let _ = internal_tx.send(InternalEvent::FileEvent(
            ClipboardServiceEvent::FileTransferStatus {
                filename,
                bytes_done,
                total_bytes,
                direction: "receive".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some(format!("write failed: {e}")),
            },
        ));
        return;
    }
    transfer.hasher.update(data);
    transfer.bytes_done += data.len() as u64;
    let _ = internal_tx.send(InternalEvent::FileEvent(
        ClipboardServiceEvent::FileTransferStatus {
            filename: transfer.filename.clone(),
            bytes_done: transfer.bytes_done,
            total_bytes: transfer.total_size,
            direction: "receive".to_owned(),
            peer_ip: ip,
            completed: false,
            error: None,
        },
    ));
}

fn handle_incoming_file_end(
    ip: IpAddr,
    transfer_id: u64,
    expected_sha256: [u8; 32],
    incoming_files: &mut HashMap<u64, IncomingFileTransfer>,
    internal_tx: &mpsc::UnboundedSender<InternalEvent>,
) {
    use io::Write;
    let Some(mut transfer) = incoming_files.remove(&transfer_id) else {
        return;
    };
    let _ = transfer.file.flush();
    drop(transfer.file);

    let actual_sha256: [u8; 32] = transfer.hasher.finalize().into();
    if actual_sha256 != expected_sha256 {
        let _ = fs::remove_file(&transfer.temp_path);
        let _ = internal_tx.send(InternalEvent::FileEvent(
            ClipboardServiceEvent::FileTransferStatus {
                filename: transfer.filename,
                bytes_done: transfer.bytes_done,
                total_bytes: transfer.total_size,
                direction: "receive".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some("SHA-256 checksum mismatch".to_owned()),
            },
        ));
        return;
    }

    if let Err(e) = fs::rename(&transfer.temp_path, &transfer.final_path) {
        let _ = fs::remove_file(&transfer.temp_path);
        let _ = internal_tx.send(InternalEvent::FileEvent(
            ClipboardServiceEvent::FileTransferStatus {
                filename: transfer.filename,
                bytes_done: transfer.bytes_done,
                total_bytes: transfer.total_size,
                direction: "receive".to_owned(),
                peer_ip: ip,
                completed: true,
                error: Some(format!("failed to save file: {e}")),
            },
        ));
        return;
    }

    let saved_name = transfer
        .final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or(transfer.filename);
    log::info!(
        "received file '{}' ({} bytes) from {} -> {:?}",
        saved_name,
        transfer.bytes_done,
        ip,
        transfer.final_path
    );
    let _ = internal_tx.send(InternalEvent::FileEvent(
        ClipboardServiceEvent::FileTransferStatus {
            filename: saved_name,
            bytes_done: transfer.bytes_done,
            total_bytes: transfer.total_size,
            direction: "receive".to_owned(),
            peer_ip: ip,
            completed: true,
            error: None,
        },
    ));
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
    async fn frame_roundtrip_image_ping_pong_and_file_transfer() {
        let (mut tx, mut rx) = duplex(2 * 1024 * 1024);
        let rgba = vec![
            255, 143, 171, 255, 199, 146, 234, 255, 128, 237, 153, 255, 20, 16, 27, 255,
        ];
        let png = encode_rgba_to_png(2, 2, &rgba).expect("png encode");
        let file_data = b"sakura-lan-mouse-transfer-payload".to_vec();
        let file_sha = sha256_slice(&file_data);

        let png_clone = png.clone();
        let file_data_clone = file_data.clone();
        let writer = tokio::spawn(async move {
            write_frame(&mut tx, &ClipboardFrame::ImagePng(png_clone))
                .await
                .unwrap();
            write_frame(&mut tx, &ClipboardFrame::Ping(42))
                .await
                .unwrap();
            write_frame(&mut tx, &ClipboardFrame::Pong(42))
                .await
                .unwrap();
            write_frame(
                &mut tx,
                &ClipboardFrame::FileStart {
                    transfer_id: 7,
                    total_size: file_data_clone.len() as u64,
                    filename: "screenshot.png".to_owned(),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut tx,
                &ClipboardFrame::FileChunk {
                    transfer_id: 7,
                    data: file_data_clone,
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut tx,
                &ClipboardFrame::FileEnd {
                    transfer_id: 7,
                    sha256: file_sha,
                },
            )
            .await
            .unwrap();
        });

        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::ImagePng(png.clone()))
        );
        let (w, h, decoded) = decode_png_to_rgba(&png).expect("png decode");
        assert_eq!((w, h, decoded), (2, 2, rgba));

        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::Ping(42))
        );
        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::Pong(42))
        );
        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::FileStart {
                transfer_id: 7,
                total_size: file_data.len() as u64,
                filename: "screenshot.png".to_owned(),
            })
        );
        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::FileChunk {
                transfer_id: 7,
                data: file_data,
            })
        );
        assert_eq!(
            read_frame(&mut rx).await.unwrap(),
            Some(ClipboardFrame::FileEnd {
                transfer_id: 7,
                sha256: file_sha,
            })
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

    #[test]
    fn image_deduper_tracks_png_and_rgba_without_echo() {
        let mut d = ImageDeduper::default();
        let png1 = sha256_slice(b"png-1");
        let rgba1 = sha256_slice(b"rgba-1");
        let png2 = sha256_slice(b"png-2");
        let rgba2 = sha256_slice(b"rgba-2");

        // Remote image accepted once, duplicate ignored
        assert!(d.accept_remote(png1, rgba1));
        assert!(!d.accept_remote(png1, rgba1));
        // Polling back the applied image (whether as PNG or RGBA) must not echo
        assert!(!d.should_emit_png(png1, None));
        assert!(!d.should_emit_rgba(rgba1));

        // New local image emits once
        assert!(d.should_emit_rgba(rgba2));
        d.record_emitted_png(png2, rgba2);
        assert!(!d.should_emit_rgba(rgba2));
        assert!(!d.should_emit_png(png2, None));
        assert!(!d.accept_remote(png2, rgba2));
    }

    #[test]
    fn decode_dib_24bit_bottom_up_and_32bit_zero_alpha() {
        // 2x2 24-bit BI_RGB bottom-up DIB (stride = ((2*3+3)/4)*4 = 8 bytes)
        let mut dib24 = vec![0u8; 40 + 16];
        dib24[0..4].copy_from_slice(&40u32.to_le_bytes()); // biSize
        dib24[4..8].copy_from_slice(&2i32.to_le_bytes()); // biWidth
        dib24[8..12].copy_from_slice(&2i32.to_le_bytes()); // biHeight (bottom-up)
        dib24[12..14].copy_from_slice(&1u16.to_le_bytes()); // biPlanes
        dib24[14..16].copy_from_slice(&24u16.to_le_bytes()); // biBitCount
        // Row 0 (bottom): Blue (255,0,0 BGR), Green (0,255,0 BGR)
        dib24[40..46].copy_from_slice(&[255, 0, 0, 0, 255, 0]);
        // Row 1 (top): Red (0,0,255 BGR), White (255,255,255 BGR)
        dib24[48..54].copy_from_slice(&[0, 0, 255, 255, 255, 255]);
        let (w, h, rgba) = decode_dib_to_rgba(&dib24).expect("decode 24-bit dib");
        assert_eq!((w, h), (2, 2));
        assert_eq!(
            rgba,
            vec![
                255, 0, 0, 255, 255, 255, 255, 255, // top row
                0, 0, 255, 255, 0, 255, 0, 255, // bottom row
            ]
        );

        // 1x1 32-bit BI_RGB top-down DIB with zero alpha -> normalized to 255
        let mut dib32 = vec![0u8; 40 + 4];
        dib32[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib32[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib32[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        dib32[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib32[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib32[40..44].copy_from_slice(&[10, 20, 30, 0]); // BGR0
        let (w, h, rgba) = decode_dib_to_rgba(&dib32).expect("decode 32-bit dib");
        assert_eq!((w, h, rgba), (1, 1, vec![30, 20, 10, 255]));
    }

    #[test]
    fn sanitize_filename_blocks_traversal() {
        assert_eq!(sanitize_filename(""), None);
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("."), None);
        assert_eq!(
            sanitize_filename("/tmp/../../evil/notes.txt"),
            Some("notes.txt".to_owned())
        );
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
