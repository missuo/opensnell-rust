//! Capture records and the in-memory store the dashboard reads from.

use std::collections::VecDeque;
use std::io::Read;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::Serialize;
use tokio::sync::broadcast;

/// Largest body preview kept per request or response.
pub const BODY_PREVIEW_LIMIT: usize = 64 * 1024;

/// One HTTP header, in wire order.
#[derive(Debug, Clone, Serialize)]
pub struct Header {
    /// Header name as sent on the wire.
    pub name: String,
    /// Header value.
    pub value: String,
}

/// A captured body preview.
#[derive(Debug, Clone, Serialize)]
pub struct BodyCapture {
    /// Full body length (decoded from chunked framing, before compression).
    pub len: u64,
    /// Number of bytes kept in `data` before encoding.
    pub captured_len: usize,
    /// Whether the body was cut at [`BODY_PREVIEW_LIMIT`].
    pub truncated: bool,
    /// Content-Type header, when present.
    pub content_type: Option<String>,
    /// `"empty"`, `"text"` or `"base64"`.
    pub encoding: String,
    /// Preview data.
    pub data: String,
}

impl BodyCapture {
    /// An empty body.
    pub fn empty() -> Self {
        Self {
            len: 0,
            captured_len: 0,
            truncated: false,
            content_type: None,
            encoding: "empty".to_owned(),
            data: String::new(),
        }
    }

    /// Builds a preview from raw (de-chunked) bytes and the total body length.
    pub fn from_bytes(
        bytes: &[u8],
        total_len: u64,
        truncated: bool,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
    ) -> Self {
        if total_len == 0 {
            return Self::empty();
        }
        let mut data = bytes.to_vec();
        if let Some(enc) = content_encoding {
            let enc = enc.to_ascii_lowercase();
            if enc.split(',').any(|part| part.trim() == "gzip") {
                if let Some(gunzipped) = gunzip_prefix(&data, BODY_PREVIEW_LIMIT) {
                    data = gunzipped;
                }
            }
        }
        let captured_len = data.len();
        let looks_text = content_type.is_some_and(is_text_content_type) || looks_like_text(&data);
        let (encoding, data) = if looks_text {
            (
                "text".to_owned(),
                String::from_utf8_lossy(&data).into_owned(),
            )
        } else {
            (
                "base64".to_owned(),
                base64::engine::general_purpose::STANDARD.encode(&data),
            )
        };
        Self {
            len: total_len,
            captured_len,
            truncated,
            content_type: content_type.map(ToOwned::to_owned),
            encoding,
            data,
        }
    }
}

fn is_text_content_type(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ct.starts_with("text/")
        || ct.contains("json")
        || ct.contains("xml")
        || ct.contains("javascript")
        || ct.contains("x-www-form-urlencoded")
        || ct.contains("svg")
        || ct.contains("graphql")
        || ct.contains("yaml")
}

fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    if std::str::from_utf8(sample).is_err() {
        return false;
    }
    let printable = sample
        .iter()
        .filter(|&&b| {
            b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80
        })
        .count();
    printable * 10 >= sample.len() * 9
}

fn gunzip_prefix(bytes: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut decoder = flate2::read::GzDecoder::new(bytes);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = (limit - out.len()).min(n);
                out.extend_from_slice(&buf[..take]);
                if out.len() >= limit {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    (!out.is_empty()).then_some(out)
}

/// How the TLS session was handled.
#[derive(Debug, Clone, Serialize)]
pub struct TlsInfo {
    /// `"malformed-leaf"` for intercepted sessions.
    pub mode: String,
    /// Number of certificates sent to the client (malformed leaf included).
    pub chain_len: usize,
    /// ALPN protocol selected for the client side.
    pub alpn: String,
    /// Human-readable description for the dashboard.
    pub note: String,
}

/// One captured transaction, bypass, or error.
#[derive(Debug, Clone, Serialize)]
pub struct CaptureEntry {
    /// Monotonic id assigned by the store.
    pub id: u64,
    /// `"http"`, `"bypass"` or `"error"`.
    pub kind: String,
    /// Unix epoch milliseconds when the entry was recorded.
    pub timestamp_ms: u64,
    /// Time spent handling the request, in milliseconds.
    pub duration_ms: u64,
    /// Client address as seen by the Snell server.
    pub client: Option<String>,
    /// User label assigned by [`crate::server::Identifier`], if any.
    pub user: Option<String>,
    /// Target `host:port` requested through Snell.
    pub target: String,
    /// HTTP method.
    pub method: Option<String>,
    /// Full URL reconstructed from the target and request target.
    pub url: Option<String>,
    /// HTTP version from the request line.
    pub http_version: Option<String>,
    /// Response status code.
    pub status: Option<u16>,
    /// Response reason phrase.
    pub reason: Option<String>,
    /// Request headers.
    pub request_headers: Vec<Header>,
    /// Request body preview.
    pub request_body: BodyCapture,
    /// Response headers.
    pub response_headers: Vec<Header>,
    /// Response body preview.
    pub response_body: BodyCapture,
    /// TLS details for intercepted sessions.
    pub tls: Option<TlsInfo>,
    /// Short note shown for bypass entries.
    pub note: Option<String>,
    /// Error text, when something failed.
    pub error: Option<String>,
}

impl CaptureEntry {
    /// A blank HTTP entry to fill in while proxying.
    pub fn http(client: Option<String>, user: Option<String>, target: String) -> Self {
        Self {
            id: 0,
            kind: "http".to_owned(),
            timestamp_ms: 0,
            duration_ms: 0,
            client,
            user,
            target,
            method: None,
            url: None,
            http_version: None,
            status: None,
            reason: None,
            request_headers: Vec::new(),
            request_body: BodyCapture::empty(),
            response_headers: Vec::new(),
            response_body: BodyCapture::empty(),
            tls: None,
            note: None,
            error: None,
        }
    }

    /// A bypass entry (client rejected interception, or passthrough chosen).
    pub fn bypass(
        client: Option<String>,
        user: Option<String>,
        target: String,
        note: impl Into<String>,
    ) -> Self {
        Self {
            kind: "bypass".to_owned(),
            note: Some(note.into()),
            ..Self::http(client, user, target)
        }
    }
}

/// Events streamed to the dashboard.
#[derive(Debug, Clone)]
pub enum CaptureEvent {
    /// A new capture entry.
    Capture(CaptureEntry),
    /// The store was cleared.
    Clear,
}

struct StoreInner {
    entries: VecDeque<CaptureEntry>,
    next_id: u64,
    max: usize,
}

/// Bounded in-memory capture store with a broadcast channel for live viewers.
pub struct CaptureStore {
    inner: Mutex<StoreInner>,
    tx: broadcast::Sender<CaptureEvent>,
}

impl CaptureStore {
    /// Creates a store holding at most `max` entries.
    pub fn new(max: usize) -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            inner: Mutex::new(StoreInner {
                entries: VecDeque::new(),
                next_id: 1,
                max: max.max(1),
            }),
            tx,
        }
    }

    /// Records an entry, assigning its id and timestamp, and broadcasts it.
    pub fn record(&self, mut entry: CaptureEntry) -> CaptureEntry {
        let now = now_ms();
        let mut inner = self.inner.lock().expect("capture store poisoned");
        entry.id = inner.next_id;
        inner.next_id += 1;
        if entry.timestamp_ms == 0 {
            entry.timestamp_ms = now;
        }
        inner.entries.push_front(entry.clone());
        while inner.entries.len() > inner.max {
            inner.entries.pop_back();
        }
        let _ = self.tx.send(CaptureEvent::Capture(entry.clone()));
        entry
    }

    /// Returns entries, newest first.
    pub fn list(&self, limit: Option<usize>) -> Vec<CaptureEntry> {
        let inner = self.inner.lock().expect("capture store poisoned");
        inner
            .entries
            .iter()
            .take(limit.unwrap_or(usize::MAX))
            .cloned()
            .collect()
    }

    /// Looks up one entry by id.
    pub fn get(&self, id: u64) -> Option<CaptureEntry> {
        let inner = self.inner.lock().expect("capture store poisoned");
        inner.entries.iter().find(|e| e.id == id).cloned()
    }

    /// Clears all entries and notifies viewers.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().expect("capture store poisoned");
        inner.entries.clear();
        let _ = self.tx.send(CaptureEvent::Clear);
    }

    /// Subscribes to live capture events for embedding or custom dashboards.
    pub fn subscribe(&self) -> broadcast::Receiver<CaptureEvent> {
        self.tx.subscribe()
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
