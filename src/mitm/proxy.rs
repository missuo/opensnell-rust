//! The MITM side of one intercepted Snell TCP session.
//!
//! The Snell relay sees a plain duplex stream; on the other end we terminate
//! TLS with the malformed leaf chain, speak HTTP/1.1 to the client, and dial
//! the real target with normal certificate validation.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    DuplexStream, ReadBuf,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::client;

use super::MitmContext;
use super::capture::{BODY_PREVIEW_LIMIT, BodyCapture, CaptureEntry, Header, TlsInfo, now_ms};
use super::cert;
use crate::server::{ConnInfo, Direct, Outbound};

const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEAD: usize = 64 * 1024;
const MAX_LINE: usize = 16 * 1024;

pub(crate) async fn handle(
    mut io: DuplexStream,
    ctx: Arc<MitmContext>,
    info: ConnInfo,
    host: String,
    port: u16,
) -> io::Result<()> {
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let client = info.peer.map(|p| p.to_string());
    let user = info.user.as_ref().map(|u| u.to_string());

    let first = match read_client_hello(&mut io, CLIENT_HELLO_TIMEOUT).await {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(target = %target, error = %e, "mitm: no client hello");
            return Ok(());
        }
    };

    if ctx.is_bypassed(&target) {
        let note = "Cached auto-bypass: host previously rejected interception; raw TCP passthrough";
        ctx.store.record(CaptureEntry::bypass(
            client.clone(),
            user.clone(),
            target.clone(),
            note,
        ));
        let prefix = match &first {
            FirstBytes::Tls(v) | FirstBytes::Other(v) => v.clone(),
        };
        return passthrough(io, &ctx.direct, &info, &host, port, &prefix).await;
    }

    let client_hello = match first {
        FirstBytes::Tls(v) => v,
        FirstBytes::Other(prefix) => {
            ctx.store.record(CaptureEntry::bypass(
                client,
                user,
                target,
                "Non-TLS bytes on an intercepted port; raw TCP passthrough",
            ));
            return passthrough(io, &ctx.direct, &info, &host, port, &prefix).await;
        }
    };

    tracing::debug!(
        target = %target,
        client_hello_len = client_hello.len(),
        "mitm: received TLS ClientHello"
    );
    let (config, chain_len) = match ctx.cert.server_config(&host, port).await {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(target = %target, error = %e, "mitm: upstream chain fetch failed");
            ctx.store.record(CaptureEntry::bypass(
                client,
                user,
                target,
                format!("Upstream chain fetch failed ({e}); raw TCP passthrough"),
            ));
            return passthrough(io, &ctx.direct, &info, &host, port, &client_hello).await;
        }
    };

    let wrote = Arc::new(AtomicBool::new(false));
    let tracked = TrackingStream {
        inner: io,
        wrote: wrote.clone(),
    };
    let prefixed = PrefixStream::new(client_hello.clone(), tracked);
    let accept = TlsAcceptor::from(config).accept(prefixed).into_fallible();
    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, accept).await {
        Ok(Ok(tls)) => {
            tracing::debug!(target = %target, chain_len, "mitm: TLS handshake completed");
            serve_http(tls, ctx, info, host, port, target, chain_len).await
        }
        Ok(Err((err, prefixed))) => {
            tracing::debug!(
                target = %target,
                error = %err,
                wrote = wrote.load(Ordering::SeqCst),
                "mitm: TLS handshake failed"
            );
            if !wrote.load(Ordering::SeqCst) {
                let io_back = prefixed.into_inner().inner;
                ctx.store.record(CaptureEntry::bypass(
                    client,
                    user,
                    target,
                    format!(
                        "TLS handshake failed before any server reply ({err}); raw TCP passthrough"
                    ),
                ));
                return passthrough(io_back, &ctx.direct, &info, &host, port, &client_hello).await;
            }
            ctx.mark_bypass(&target);
            ctx.store.record(CaptureEntry::bypass(
                client,
                user,
                target.clone(),
                format!(
                    "Client rejected forged certificate ({err}); marked {target} for raw passthrough"
                ),
            ));
            Ok(())
        }
        Err(_) => {
            tracing::debug!(target = %target, "mitm: TLS handshake timed out");
            ctx.mark_bypass(&target);
            ctx.store.record(CaptureEntry::bypass(
                client,
                user,
                target.clone(),
                format!("TLS handshake timed out; marked {target} for raw passthrough"),
            ));
            Ok(())
        }
    }
}

async fn passthrough(
    mut client_io: DuplexStream,
    direct: &Direct,
    info: &ConnInfo,
    host: &str,
    port: u16,
    prefix: &[u8],
) -> io::Result<()> {
    let mut upstream = direct.connect(info, host, port).await?;
    if !prefix.is_empty() {
        upstream.write_all(prefix).await?;
    }
    tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await?;
    Ok(())
}

enum FirstBytes {
    Tls(Vec<u8>),
    Other(Vec<u8>),
}

async fn read_client_hello(io: &mut DuplexStream, timeout: Duration) -> io::Result<FirstBytes> {
    tokio::time::timeout(timeout, async {
        let mut out = Vec::new();
        let mut handshake_len: Option<usize> = None;
        loop {
            let mut header = [0u8; 5];
            io.read_exact(&mut header).await?;
            if header[0] != 0x16 || header[1] != 0x03 {
                if out.is_empty() {
                    return Ok(FirstBytes::Other(header.to_vec()));
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-handshake record inside ClientHello",
                ));
            }
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if len == 0 || len > 32 * 1024 {
                if out.is_empty() {
                    return Ok(FirstBytes::Other(header.to_vec()));
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized TLS handshake record",
                ));
            }
            out.extend_from_slice(&header);
            let start = out.len();
            out.resize(start + len, 0);
            io.read_exact(&mut out[start..]).await?;
            if handshake_len.is_none() {
                if out.len() < 9 || out[5] != 0x01 {
                    return Ok(FirstBytes::Other(out));
                }
                let hs_len =
                    (usize::from(out[6]) << 16) | (usize::from(out[7]) << 8) | usize::from(out[8]);
                handshake_len = Some(4 + hs_len);
            }
            // Record payloads start after each 5-byte record header; count
            // handshake bytes across records (assume one ClientHello record in
            // practice, but handle fragmentation too).
            let handshake_bytes = handshake_bytes_in(&out);
            if handshake_bytes >= handshake_len.unwrap_or(usize::MAX) {
                return Ok(FirstBytes::Tls(out));
            }
            if out.len() > 64 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS ClientHello too large",
                ));
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "waiting for TLS ClientHello"))?
}

fn handshake_bytes_in(records: &[u8]) -> usize {
    let mut pos = 0;
    let mut total = 0;
    while pos + 5 <= records.len() {
        let len = u16::from_be_bytes([records[pos + 3], records[pos + 4]]) as usize;
        pos += 5;
        if pos + len > records.len() {
            break;
        }
        total += len;
        pos += len;
    }
    total
}

struct TrackingStream<S> {
    inner: S,
    wrote: Arc<AtomicBool>,
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.wrote.store(true, Ordering::SeqCst);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct PrefixStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn serve_http<S>(
    tls: tokio_rustls::server::TlsStream<S>,
    ctx: Arc<MitmContext>,
    info: ConnInfo,
    host: String,
    port: u16,
    target: String,
    chain_len: usize,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let client_addr = info.peer.map(|p| p.to_string());
    let user = info.user.as_ref().map(|u| u.to_string());
    let tls_info = TlsInfo {
        mode: "malformed-leaf".to_owned(),
        chain_len,
        alpn: "http/1.1".to_owned(),
        note: format!(
            "Malformed self-signed leaf (signature stripped) + {} genuine upstream certificate(s)",
            chain_len.saturating_sub(1)
        ),
    };
    let mut client = BufReader::new(tls);
    let mut upstream: Option<BufReader<client::TlsStream<TcpStream>>> = None;

    loop {
        let head = match read_head(&mut client, MAX_HEAD).await {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(()),
            Err(e) => {
                tracing::debug!(target = %target, error = %e, "mitm: request head read failed");
                return Ok(());
            }
        };
        let started = Instant::now();
        let req = match parse_request_head(&head) {
            Ok(r) => r,
            Err(e) => {
                let resp =
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = client.get_mut().write_all(resp).await;
                let _ = client.get_mut().flush().await;
                shutdown_client(&mut client).await;
                let mut entry =
                    CaptureEntry::http(client_addr.clone(), user.clone(), target.clone());
                entry.tls = Some(tls_info.clone());
                entry.error = Some(format!("bad request: {e}"));
                entry.duration_ms = started.elapsed().as_millis() as u64;
                ctx.store.record(entry);
                return Ok(());
            }
        };

        let mut entry = CaptureEntry::http(client_addr.clone(), user.clone(), target.clone());
        entry.timestamp_ms = now_ms();
        entry.method = Some(req.method.clone());
        entry.http_version = Some(req.version.clone());
        entry.url = Some(build_url(&host, port, &req.target));
        entry.request_headers = req.headers.iter().map(header_from_pair).collect();
        entry.tls = Some(tls_info.clone());

        let req_framing = request_framing(&req.headers);

        if upstream.is_none() {
            match connect_upstream(&ctx.cert.client_config(), &host, port).await {
                Ok(s) => upstream = Some(BufReader::new(s)),
                Err(e) => {
                    let resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = client.get_mut().write_all(resp).await;
                    let _ = client.get_mut().flush().await;
                    shutdown_client(&mut client).await;
                    entry.error = Some(format!("upstream connect failed: {e}"));
                    entry.duration_ms = started.elapsed().as_millis() as u64;
                    ctx.store.record(entry);
                    return Ok(());
                }
            }
        }

        let up = upstream.as_mut().expect("upstream connected above");
        if let Err(e) = up.get_mut().write_all(&head).await {
            shutdown_client(&mut client).await;
            entry.error = Some(format!("upstream write failed: {e}"));
            entry.duration_ms = started.elapsed().as_millis() as u64;
            ctx.store.record(entry);
            return Ok(());
        }

        let mut req_preview = Vec::new();
        let mut req_truncated = false;
        let mut req_total = 0u64;
        if let Err(e) = forward_body(
            &mut client,
            up.get_mut(),
            req_framing,
            &mut req_preview,
            &mut req_truncated,
            &mut req_total,
        )
        .await
        {
            shutdown_client(&mut client).await;
            entry.error = Some(format!("request body failed: {e}"));
            entry.duration_ms = started.elapsed().as_millis() as u64;
            ctx.store.record(entry);
            return Ok(());
        }
        if let Err(e) = up.get_mut().flush().await {
            shutdown_client(&mut client).await;
            entry.error = Some(format!("upstream flush failed: {e}"));
            entry.duration_ms = started.elapsed().as_millis() as u64;
            ctx.store.record(entry);
            return Ok(());
        }
        let req_ct = header_value(&req.headers, "content-type");
        let req_ce = header_value(&req.headers, "content-encoding");
        entry.request_body = BodyCapture::from_bytes(
            &req_preview,
            req_total,
            req_truncated,
            req_ct.as_deref(),
            req_ce.as_deref(),
        );

        // Read response head(s), forwarding 1xx interim responses.
        let (resp_head, resp) = loop {
            let up = upstream.as_mut().expect("upstream connected above");
            let resp_head = match read_head(up, MAX_HEAD).await {
                Ok(Some(h)) => h,
                Ok(None) => {
                    let resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = client.get_mut().write_all(resp).await;
                    let _ = client.get_mut().flush().await;
                    shutdown_client(&mut client).await;
                    entry.error = Some("upstream closed before sending a response".to_owned());
                    entry.duration_ms = started.elapsed().as_millis() as u64;
                    ctx.store.record(entry);
                    return Ok(());
                }
                Err(e) => {
                    let resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = client.get_mut().write_all(resp).await;
                    let _ = client.get_mut().flush().await;
                    shutdown_client(&mut client).await;
                    entry.error = Some(format!("upstream response head failed: {e}"));
                    entry.duration_ms = started.elapsed().as_millis() as u64;
                    ctx.store.record(entry);
                    return Ok(());
                }
            };
            let parsed = match parse_response_head(&resp_head) {
                Ok(p) => p,
                Err(e) => {
                    shutdown_client(&mut client).await;
                    entry.error = Some(format!("bad upstream response: {e}"));
                    entry.duration_ms = started.elapsed().as_millis() as u64;
                    ctx.store.record(entry);
                    return Ok(());
                }
            };
            if (100..200).contains(&parsed.status) && parsed.status != 101 {
                if let Err(e) = client.get_mut().write_all(&resp_head).await {
                    shutdown_client(&mut client).await;
                    entry.error = Some(format!("client write failed: {e}"));
                    entry.duration_ms = started.elapsed().as_millis() as u64;
                    ctx.store.record(entry);
                    return Ok(());
                }
                continue;
            }
            break (resp_head, parsed);
        };

        entry.status = Some(resp.status);
        entry.reason = Some(resp.reason.clone());
        entry.response_headers = resp.headers.iter().map(header_from_pair).collect();
        let resp_framing = response_framing(&req.method, resp.status, &resp.headers);

        if let Err(e) = client.get_mut().write_all(&resp_head).await {
            shutdown_client(&mut client).await;
            entry.error = Some(format!("client write failed: {e}"));
            entry.duration_ms = started.elapsed().as_millis() as u64;
            ctx.store.record(entry);
            return Ok(());
        }
        let mut resp_preview = Vec::new();
        let mut resp_truncated = false;
        let mut resp_total = 0u64;
        let up = upstream.as_mut().expect("upstream connected above");
        if let Err(e) = forward_body(
            up,
            client.get_mut(),
            resp_framing,
            &mut resp_preview,
            &mut resp_truncated,
            &mut resp_total,
        )
        .await
        {
            let _ = client.get_mut().flush().await;
            shutdown_client(&mut client).await;
            entry.error = Some(format!("response body failed: {e}"));
            entry.duration_ms = started.elapsed().as_millis() as u64;
            ctx.store.record(entry);
            return Ok(());
        }
        if let Err(e) = client.get_mut().flush().await {
            shutdown_client(&mut client).await;
            entry.error = Some(format!("client flush failed: {e}"));
            entry.duration_ms = started.elapsed().as_millis() as u64;
            ctx.store.record(entry);
            return Ok(());
        }
        let resp_ct = header_value(&resp.headers, "content-type");
        let resp_ce = header_value(&resp.headers, "content-encoding");
        entry.response_body = BodyCapture::from_bytes(
            &resp_preview,
            resp_total,
            resp_truncated,
            resp_ct.as_deref(),
            resp_ce.as_deref(),
        );
        entry.duration_ms = started.elapsed().as_millis() as u64;
        ctx.store.record(entry);

        let req_close = header_has_token(&req.headers, "connection", "close")
            || (req.version == "HTTP/1.0"
                && !header_has_token(&req.headers, "connection", "keep-alive"));
        let resp_close = header_has_token(&resp.headers, "connection", "close");
        let until_eof = matches!(resp_framing, Framing::UntilEof);
        let upgrade = resp.status == 101;
        if req_close || resp_close || until_eof || upgrade {
            upstream = None;
        }
        if req_close || resp_close || until_eof || upgrade {
            shutdown_client(&mut client).await;
            return Ok(());
        }
    }
}

async fn shutdown_client<S>(client: &mut BufReader<tokio_rustls::server::TlsStream<S>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = client.get_mut().flush().await;
    let _ = client.get_mut().shutdown().await;
}

async fn connect_upstream(
    config: &Arc<rustls::ClientConfig>,
    host: &str,
    port: u16,
) -> io::Result<client::TlsStream<TcpStream>> {
    let tcp = tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream connect timed out"))??;
    tcp.set_nodelay(true)?;
    let name = cert::server_name(host)?;
    let connector = tokio_rustls::TlsConnector::from(config.clone());
    tokio::time::timeout(UPSTREAM_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream TLS timed out"))?
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("upstream TLS: {e}")))
}

fn build_url(host: &str, port: u16, target: &str) -> String {
    if target.starts_with("http://") || target.starts_with("https://") {
        return target.to_owned();
    }
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let authority = if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    };
    if target.starts_with('/') {
        format!("https://{authority}{target}")
    } else {
        format!("https://{authority}/{target}")
    }
}

fn header_from_pair((name, value): &(String, String)) -> Header {
    Header {
        name: name.clone(),
        value: value.clone(),
    }
}

struct RequestHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

struct ResponseHead {
    #[allow(dead_code)]
    version: String,
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

fn parse_request_head(raw: &[u8]) -> io::Result<RequestHead> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| invalid("missing request method"))?
        .to_owned();
    let target = parts
        .next()
        .ok_or_else(|| invalid("missing request target"))?
        .to_owned();
    let version = parts
        .next()
        .ok_or_else(|| invalid("missing request version"))?
        .to_owned();
    let headers = parse_headers(lines)?;
    Ok(RequestHead {
        method,
        target,
        version,
        headers,
    })
}

fn parse_response_head(raw: &[u8]) -> io::Result<ResponseHead> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.splitn(3, ' ');
    let version = parts.next().unwrap_or_default().to_owned();
    let status_str = parts.next().ok_or_else(|| invalid("missing status"))?;
    let status = status_str
        .parse::<u16>()
        .map_err(|_| invalid("invalid status code"))?;
    let reason = parts.next().unwrap_or_default().to_owned();
    let headers = parse_headers(lines)?;
    Ok(ResponseHead {
        version,
        status,
        reason,
        headers,
    })
}

fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> io::Result<Vec<(String, String)>> {
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        headers.push((name.trim().to_owned(), value.trim().to_owned()));
    }
    Ok(headers)
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn header_has_token(headers: &[(String, String)], name: &str, token: &str) -> bool {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .any(|(_, v)| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
}

#[derive(Clone, Copy)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    UntilEof,
}

fn request_framing(headers: &[(String, String)]) -> Framing {
    if header_has_token(headers, "transfer-encoding", "chunked") {
        return Framing::Chunked;
    }
    match header_value(headers, "content-length").and_then(|v| v.parse::<u64>().ok()) {
        Some(0) | None => Framing::None,
        Some(n) => Framing::Length(n),
    }
}

fn response_framing(method: &str, status: u16, headers: &[(String, String)]) -> Framing {
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Framing::None;
    }
    if header_has_token(headers, "transfer-encoding", "chunked") {
        return Framing::Chunked;
    }
    match header_value(headers, "content-length").and_then(|v| v.parse::<u64>().ok()) {
        Some(0) => Framing::None,
        Some(n) => Framing::Length(n),
        None => Framing::UntilEof,
    }
}

async fn forward_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    framing: Framing,
    preview: &mut Vec<u8>,
    truncated: &mut bool,
    total: &mut u64,
) -> io::Result<()>
where
    R: AsyncBufRead + AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        Framing::None => Ok(()),
        Framing::Length(n) => {
            *total = n;
            forward_fixed(reader, writer, n, preview, truncated).await
        }
        Framing::Chunked => forward_chunked(reader, writer, preview, truncated, total).await,
        Framing::UntilEof => forward_until_eof(reader, writer, preview, truncated, total).await,
    }
}

async fn forward_fixed<R, W>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    preview: &mut Vec<u8>,
    truncated: &mut bool,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "body ended early",
            ));
        }
        writer.write_all(&buf[..n]).await?;
        append_preview(preview, &buf[..n], truncated);
        remaining -= n as u64;
    }
    Ok(())
}

async fn forward_until_eof<R, W>(
    reader: &mut R,
    writer: &mut W,
    preview: &mut Vec<u8>,
    truncated: &mut bool,
    total: &mut u64,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        writer.write_all(&buf[..n]).await?;
        append_preview(preview, &buf[..n], truncated);
        *total += n as u64;
    }
}

async fn forward_chunked<R, W>(
    reader: &mut R,
    writer: &mut W,
    preview: &mut Vec<u8>,
    truncated: &mut bool,
    total: &mut u64,
) -> io::Result<()>
where
    R: AsyncBufRead + AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = read_line_limited(reader, MAX_LINE).await?;
        writer.write_all(&line).await?;
        let trimmed = line.trim_ascii();
        let size_str = trimmed.split(|&b| b == b';').next().unwrap_or_default();
        let size_str = std::str::from_utf8(size_str)
            .map_err(|_| invalid("chunk size is not UTF-8"))?
            .trim();
        let size = u64::from_str_radix(size_str, 16).map_err(|_| invalid("bad chunk size"))?;
        if size == 0 {
            loop {
                let trailer = read_line_limited(reader, MAX_LINE).await?;
                writer.write_all(&trailer).await?;
                if trailer.trim_ascii().is_empty() {
                    return Ok(());
                }
            }
        }
        let mut remaining = size;
        let mut buf = [0u8; 16 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = reader.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "chunk ended early",
                ));
            }
            writer.write_all(&buf[..n]).await?;
            append_preview(preview, &buf[..n], truncated);
            *total += n as u64;
            remaining -= n as u64;
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        writer.write_all(&crlf).await?;
        if &crlf != b"\r\n" {
            return Err(invalid("chunk is not followed by CRLF"));
        }
    }
}

fn append_preview(preview: &mut Vec<u8>, data: &[u8], truncated: &mut bool) {
    if preview.len() >= BODY_PREVIEW_LIMIT {
        if !data.is_empty() {
            *truncated = true;
        }
        return;
    }
    let room = BODY_PREVIEW_LIMIT - preview.len();
    let take = room.min(data.len());
    preview.extend_from_slice(&data[..take]);
    if take < data.len() {
        *truncated = true;
    }
}

async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let (found, take) = {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                if out.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed in headers",
                ));
            }
            match find_subslice(buf, b"\r\n\r\n") {
                Some(pos) => {
                    let n = pos + 4;
                    out.extend_from_slice(&buf[..n]);
                    (true, n)
                }
                None => {
                    let n = buf.len();
                    out.extend_from_slice(buf);
                    (false, n)
                }
            }
        };
        reader.consume(take);
        if found {
            return Ok(Some(out));
        }
        if out.len() > max {
            return Err(invalid("headers too large"));
        }
    }
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let (found, take) = {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed in line",
                ));
            }
            match buf.iter().position(|&b| b == b'\n') {
                Some(pos) => {
                    let n = pos + 1;
                    out.extend_from_slice(&buf[..n]);
                    (true, n)
                }
                None => {
                    let n = buf.len();
                    out.extend_from_slice(buf);
                    (false, n)
                }
            }
        };
        reader.consume(take);
        if out.len() > limit {
            return Err(invalid("line too long"));
        }
        if found {
            return Ok(out);
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_and_framing() {
        let raw =
            b"POST /submit?x=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
        let req = parse_request_head(raw).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/submit?x=1");
        assert_eq!(req.version, "HTTP/1.1");
        assert_eq!(
            header_value(&req.headers, "host").as_deref(),
            Some("example.com")
        );
        assert!(matches!(request_framing(&req.headers), Framing::Length(5)));
    }

    #[test]
    fn response_framing_handles_no_body_and_chunked() {
        let headers = vec![("Transfer-Encoding".to_owned(), "gzip, chunked".to_owned())];
        assert!(matches!(
            response_framing("GET", 200, &headers),
            Framing::Chunked
        ));
        assert!(matches!(
            response_framing("HEAD", 200, &headers),
            Framing::None
        ));
        assert!(matches!(
            response_framing("GET", 304, &headers),
            Framing::None
        ));
        let none: Vec<(String, String)> = Vec::new();
        assert!(matches!(
            response_framing("GET", 200, &none),
            Framing::UntilEof
        ));
    }

    #[test]
    fn builds_urls_from_origin_form() {
        assert_eq!(
            build_url("example.com", 443, "/a?b=1"),
            "https://example.com/a?b=1"
        );
        assert_eq!(
            build_url("example.com", 8443, "/"),
            "https://example.com:8443/"
        );
        assert_eq!(build_url("2001:db8::1", 443, "/"), "https://[2001:db8::1]/");
    }
}
