//! Token-protected live capture dashboard.

use std::convert::Infallible;
use std::io;
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt as _;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio_stream::wrappers::BroadcastStream;

use super::capture::{CaptureEntry, CaptureEvent, CaptureStore};

const INDEX_HTML: &str = include_str!("dashboard.html");

struct DashState {
    store: Arc<CaptureStore>,
    token: Arc<str>,
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<usize>,
}

pub(crate) async fn serve(
    listener: TcpListener,
    store: Arc<CaptureStore>,
    token: Arc<str>,
) -> io::Result<()> {
    let state = Arc::new(DashState { store, token });
    let api = Router::new()
        .route("/captures", get(list_captures))
        .route("/captures/{id}", get(get_capture))
        .route("/events", get(events))
        .route("/clear", post(clear_captures))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_token));
    let app = Router::new()
        .route("/", get(index))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .nest("/api", api)
        .with_state(state);
    axum::serve(listener, app).await
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn list_captures(
    State(state): State<Arc<DashState>>,
    Query(query): Query<ListQuery>,
) -> Json<Vec<CaptureEntry>> {
    Json(state.store.list(query.limit))
}

async fn get_capture(
    State(state): State<Arc<DashState>>,
    Path(id): Path<u64>,
) -> Result<Json<CaptureEntry>, StatusCode> {
    state.store.get(id).map(Json).ok_or(StatusCode::NOT_FOUND)
}

async fn clear_captures(State(state): State<Arc<DashState>>) -> StatusCode {
    state.store.clear();
    StatusCode::NO_CONTENT
}

async fn events(
    State(state): State<Arc<DashState>>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.store.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| async move {
        let event = match msg {
            Ok(CaptureEvent::Capture(entry)) => Event::default()
                .event("capture")
                .json_data(entry)
                .unwrap_or_else(|_| Event::default().comment("serialize error")),
            Ok(CaptureEvent::Clear) => Event::default().event("clear").data(""),
            Err(_) => return None,
        };
        Some(Ok(event))
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn require_token(
    State(state): State<Arc<DashState>>,
    request: Request,
    next: Next,
) -> Response {
    match request_token(&request) {
        Some(token) if constant_time_eq(token.as_bytes(), state.token.as_bytes()) => {
            next.run(request).await
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "unauthorized"})),
        )
            .into_response(),
    }
}

fn request_token(request: &Request) -> Option<String> {
    if let Some(value) = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
        {
            return Some(token.trim().to_owned());
        }
    }
    let query = request.uri().query()?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "token" {
            return Some(percent_decode(value));
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_comparison_and_decoding() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secre"));
        assert_eq!(percent_decode("abc%2Fdef+ghi"), "abc/def ghi");
    }
}
