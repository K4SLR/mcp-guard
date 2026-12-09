//! Local Streamable HTTP + legacy HTTP/SSE proxy.
//!
//! Client-to-server JSON-RPC goes through `GuardPipeline`. Upstream responses are streamed
//! back chunk by chunk, never buffered whole. Legacy SSE streams are only rewritten line by line.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{Stream, StreamExt};
use reqwest::Url;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::mcp::{
    ERR_INVALID_REQUEST, ERR_PARSE_ERROR, JsonRpcMessage, JsonRpcResponse, MAX_FRAME_BYTES,
    McpError, parse_frame,
};
use crate::transport::{GuardAction, GuardPipeline};

const MAX_SESSIONS: usize = 1024;
const MAX_SSE_LINE: usize = 1024 * 1024;
const MAX_SESSION_ID: usize = 256;
/// Request headers copied to the upstream. Host, Origin, Cookie and the rest are dropped.
const FORWARD_REQ: &[&str] = &[
    "content-type",
    "accept",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
    "authorization",
];
const FORWARD_RESP: &[&str] = &[
    "content-type",
    "mcp-session-id",
    "cache-control",
    "www-authenticate",
    "retry-after",
];

#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub upstream: Url,
    /// Accepted `Host` names (no port). Anything else gets 403.
    pub allowed_hosts: Vec<String>,
}

impl HttpConfig {
    /// Loopback names only, plus the bound address when non-loopback was explicitly allowed.
    pub fn new(upstream: &str, listen: SocketAddr) -> Result<Self, String> {
        let upstream = Url::parse(upstream).map_err(|e| format!("invalid --upstream: {e}"))?;
        if upstream.scheme() != "http" {
            // reqwest is built without a TLS backend (no CMake/NASM on Windows).
            return Err("only http:// upstreams are supported in this build".into());
        }
        let mut allowed_hosts = vec!["127.0.0.1".to_string(), "localhost".to_string()];
        if !listen.ip().is_loopback() {
            allowed_hosts.push(match listen.ip() {
                std::net::IpAddr::V4(a) => a.to_string(),
                std::net::IpAddr::V6(a) => format!("[{a}]"),
            });
        }
        Ok(Self {
            upstream,
            allowed_hosts,
        })
    }
}

/// Refuse non-loopback binds unless the user opted in.
pub fn check_bind(addr: SocketAddr, allow_non_loopback: bool) -> Result<(), String> {
    if addr.ip().is_loopback() || allow_non_loopback {
        Ok(())
    } else {
        Err(format!(
            "refusing to bind {addr}: not loopback (pass --allow-non-loopback to override)"
        ))
    }
}

struct LegacySession {
    path: String,
    tx: mpsc::Sender<Bytes>,
}

struct Shared {
    client: reqwest::Client,
    upstream: Url,
    allowed_hosts: Vec<String>,
    base: GuardPipeline,
    /// Per-session breaker state. Keys are only ever created from upstream-issued ids.
    sessions: Mutex<HashMap<String, Arc<GuardPipeline>>>,
    legacy: Mutex<HashMap<String, LegacySession>>,
    anon: Arc<GuardPipeline>,
}

type St = Arc<Shared>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn pipeline_for(&self, key: &str) -> Option<Arc<GuardPipeline>> {
        if key == ANON {
            return Some(Arc::clone(&self.anon));
        }
        lock(&self.sessions).get(key).cloned()
    }

    fn register(&self, key: String) {
        let mut m = lock(&self.sessions);
        if !m.contains_key(&key)
            && m.len() >= MAX_SESSIONS
            && let Some(k) = m.keys().next().cloned()
        {
            m.remove(&k);
        }
        m.entry(key)
            .or_insert_with(|| Arc::new(self.base.fork_session()));
    }

    fn forget(&self, key: &str) {
        lock(&self.sessions).remove(key);
        lock(&self.legacy).remove(key);
    }

    fn req(&self, method: Method, url: Url, headers: &HeaderMap) -> reqwest::RequestBuilder {
        let mut rb = self.client.request(method, url);
        for n in FORWARD_REQ {
            if let Some(v) = headers.get(*n) {
                rb = rb.header(*n, v.clone());
            }
        }
        rb
    }
}

const ANON: &str = "";

fn mcp_key(sid: &str) -> String {
    format!("m:{sid}")
}

fn legacy_key(query: &str) -> String {
    format!("l:{query}")
}

pub fn router(cfg: HttpConfig, pipeline: GuardPipeline) -> Router {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("http client");
    let anon = Arc::new(pipeline.fork_session());
    let st: St = Arc::new(Shared {
        client,
        upstream: cfg.upstream,
        allowed_hosts: cfg.allowed_hosts,
        base: pipeline,
        sessions: Mutex::new(HashMap::new()),
        legacy: Mutex::new(HashMap::new()),
        anon,
    });
    Router::new()
        .route("/mcp", post(post_mcp).get(get_mcp).delete(delete_mcp))
        .route("/sse", get(get_sse))
        .route("/message", post(post_message))
        .layer(middleware::from_fn_with_state(Arc::clone(&st), guard_headers))
        .with_state(st)
}

pub async fn serve(
    listener: TcpListener,
    cfg: HttpConfig,
    pipeline: GuardPipeline,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    axum::serve(listener, router(cfg, pipeline))
        .with_graceful_shutdown(shutdown)
        .await
}

// ------------------------------------------------------------ header checks

/// `Host`/`Origin` authority -> lowercase host without port.
fn host_of(authority: &str) -> String {
    let a = authority.trim().to_ascii_lowercase();
    if a.starts_with('[') {
        return a.find(']').map_or(a.clone(), |i| a[..=i].to_string());
    }
    a.split(':').next().unwrap_or("").to_string()
}

fn origin_host(origin: &str) -> Option<String> {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    Some(host_of(rest.split('/').next().unwrap_or("")))
}

fn forbidden(msg: &str) -> Response {
    (StatusCode::FORBIDDEN, msg.to_string()).into_response()
}

/// DNS-rebinding and local-CSRF defense: exact Host allowlist, no foreign Origin.
async fn guard_headers(State(st): State<St>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let mut hosts = h.get_all(header::HOST).iter();
    let host_ok = match (hosts.next(), hosts.next()) {
        (Some(v), None) => v
            .to_str()
            .is_ok_and(|v| st.allowed_hosts.contains(&host_of(v))),
        _ => false,
    };
    if !host_ok {
        return forbidden("forbidden Host");
    }
    for o in h.get_all(header::ORIGIN) {
        let ok = o
            .to_str()
            .ok()
            .and_then(origin_host)
            .is_some_and(|oh| st.allowed_hosts.contains(&oh));
        if !ok {
            return forbidden("forbidden Origin");
        }
    }
    next.run(req).await
}

// ----------------------------------------------------------------- helpers

fn valid_sid(v: &HeaderValue) -> Option<String> {
    let s = v.to_str().ok()?;
    (!s.is_empty() && s.len() <= MAX_SESSION_ID && s.bytes().all(|b| (0x21..=0x7e).contains(&b)))
        .then(|| s.to_string())
}

fn text(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

fn json_body(status: StatusCode, body: String) -> Response {
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn rpc_error(status: StatusCode, code: i64, msg: String) -> Response {
    let body = JsonRpcResponse::error(Value::Null, code, msg, None);
    json_body(status, serde_json::to_string(&body).unwrap_or_default())
}

/// Resolve the session for a streamable request: Ok(key) or the error reply.
fn session_key(st: &Shared, headers: &HeaderMap) -> Result<String, Response> {
    let Some(v) = headers.get("mcp-session-id") else {
        return Ok(ANON.to_string());
    };
    let Some(sid) = valid_sid(v) else {
        return Err(text(StatusCode::BAD_REQUEST, "invalid Mcp-Session-Id"));
    };
    let key = mcp_key(&sid);
    // Unknown ids were never issued by the upstream through this proxy: refuse, so a client
    // cannot mint fresh ids to reset its breaker. Clients re-initialize on 404 (MCP spec).
    if st.pipeline_for(&key).is_none() {
        return Err(text(StatusCode::NOT_FOUND, "unknown session"));
    }
    Ok(key)
}

fn relay_with(resp: &reqwest::Response, body: Body) -> Response {
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out = Response::new(body);
    *out.status_mut() = status;
    for n in FORWARD_RESP {
        if let Some(v) = resp.headers().get(*n) {
            out.headers_mut().insert(HeaderName::from_static(n), v.clone());
        }
    }
    out
}

fn relay(resp: reqwest::Response) -> Response {
    let out = relay_with(&resp, Body::empty());
    let (parts, _) = out.into_parts();
    Response::from_parts(parts, Body::from_stream(resp.bytes_stream()))
}

fn is_event_stream(resp: &reqwest::Response) -> bool {
    resp.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("text/event-stream"))
}

fn bad_gateway(err: reqwest::Error) -> Response {
    tracing::warn!(error = %err, "upstream request failed");
    text(StatusCode::BAD_GATEWAY, "upstream unavailable")
}

// ------------------------------------------------------- streamable HTTP

enum PostRoute {
    Mcp(String),
    Legacy(String),
}

async fn post_mcp(State(st): State<St>, headers: HeaderMap, body: Body) -> Response {
    match session_key(&st, &headers) {
        Ok(key) => handle_post(st, headers, body, PostRoute::Mcp(key)).await,
        Err(r) => r,
    }
}

async fn handle_post(st: St, headers: HeaderMap, body: Body, route: PostRoute) -> Response {
    let (key, legacy) = match &route {
        PostRoute::Mcp(k) => (k.clone(), false),
        PostRoute::Legacy(q) => (legacy_key(q), true),
    };
    let Some(pipeline) = st.pipeline_for(&key) else {
        return text(StatusCode::NOT_FOUND, "unknown session");
    };
    let bytes = match to_bytes(body, MAX_FRAME_BYTES).await {
        Ok(b) => b,
        Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "body too large"),
    };
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return rpc_error(StatusCode::BAD_REQUEST, ERR_PARSE_ERROR, "body is not UTF-8".into());
    };
    let messages = match parse_frame(raw) {
        Ok(m) => m,
        Err(McpError::InvalidMessage(m)) => {
            return rpc_error(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST, format!("Invalid Request: {m}"));
        }
        Err(e) => {
            return rpc_error(StatusCode::BAD_REQUEST, ERR_PARSE_ERROR, format!("Parse error: {e}"));
        }
    };
    let is_batch = raw.trim_start().starts_with('[');
    if let Some(resp) = pipeline.inspect_raw_client_frame(raw) {
        return reply_blocked(&st, &key, legacy, vec![resp], is_batch);
    }

    let mut blocked = Vec::new();
    let mut pending_ids = Vec::new();
    let mut forwards = 0usize;
    for msg in messages {
        let id = match &msg {
            JsonRpcMessage::Request(r) => Some(r.id.clone()),
            _ => None,
        };
        match pipeline.inspect_client_to_server(msg) {
            GuardAction::Forward(_) => {
                forwards += 1;
                pending_ids.extend(id);
            }
            GuardAction::Block(r) => blocked.push(r),
            GuardAction::Drop => {}
        }
    }
    if !blocked.is_empty() {
        // One blocked call rejects the whole batch: replies can't be merged with upstream's.
        if is_batch {
            blocked.extend(pending_ids.into_iter().map(|id| {
                JsonRpcResponse::guard_blocked(id, "Batch rejected: it contains a blocked call", None)
            }));
        }
        return reply_blocked(&st, &key, legacy, blocked, is_batch);
    }
    if forwards == 0 {
        return text(StatusCode::ACCEPTED, "");
    }

    let url = match &route {
        PostRoute::Mcp(_) => st.upstream.clone(),
        PostRoute::Legacy(q) => {
            let Some(path) = lock(&st.legacy).get(&key).map(|s| s.path.clone()) else {
                return text(StatusCode::NOT_FOUND, "unknown session");
            };
            let mut u = st.upstream.clone();
            u.set_path(&path);
            u.set_query((!q.is_empty()).then_some(q.as_str()));
            u
        }
    };
    let resp = match st.req(Method::POST, url, &headers).body(bytes).send().await {
        Ok(r) => r,
        Err(e) => return bad_gateway(e),
    };
    if !legacy
        && resp.status().is_success()
        && let Some(sid) = resp.headers().get("mcp-session-id").and_then(valid_sid)
    {
        st.register(mcp_key(&sid));
    }
    relay(resp)
}

/// Blocked calls: 200 + JSON for streamable; for legacy SSE the reply belongs on the event stream.
fn reply_blocked(st: &Shared, key: &str, legacy: bool, resps: Vec<JsonRpcResponse>, batch: bool) -> Response {
    let body = if batch {
        serde_json::to_string(&resps)
    } else {
        serde_json::to_string(&resps[0])
    }
    .unwrap_or_default();
    if legacy {
        let tx = lock(&st.legacy).get(key).map(|s| s.tx.clone());
        let event = Bytes::from(format!("event: message\ndata: {body}\n\n"));
        if tx.is_some_and(|tx| tx.try_send(event).is_ok()) {
            return text(StatusCode::ACCEPTED, "Accepted");
        }
    }
    json_body(StatusCode::OK, body)
}

async fn get_mcp(State(st): State<St>, headers: HeaderMap) -> Response {
    if let Err(r) = session_key(&st, &headers) {
        return r;
    }
    match st.req(Method::GET, st.upstream.clone(), &headers).send().await {
        Ok(r) => relay(r),
        Err(e) => bad_gateway(e),
    }
}

async fn delete_mcp(State(st): State<St>, headers: HeaderMap) -> Response {
    let key = match session_key(&st, &headers) {
        Ok(k) => k,
        Err(r) => return r,
    };
    match st.req(Method::DELETE, st.upstream.clone(), &headers).send().await {
        Ok(r) => {
            if r.status().is_success() && key != ANON {
                st.forget(&key);
            }
            relay(r)
        }
        Err(e) => bad_gateway(e),
    }
}

// ------------------------------------------------------------ legacy SSE

async fn post_message(
    State(st): State<St>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_post(st, headers, body, PostRoute::Legacy(q.unwrap_or_default())).await
}

async fn get_sse(State(st): State<St>, headers: HeaderMap) -> Response {
    let resp = match st.req(Method::GET, st.upstream.clone(), &headers).send().await {
        Ok(r) => r,
        Err(e) => return bad_gateway(e),
    };
    if !resp.status().is_success() || !is_event_stream(&resp) {
        return relay(resp);
    }
    // Host was validated by `guard_headers`; echo it so the client posts back to what it used.
    let authority = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1")
        .to_string();
    let (tx, rx) = mpsc::channel(16);
    let rw = SseRewriter {
        buf: Vec::new(),
        in_event: false,
        event: None,
        authority,
        upstream: st.upstream.clone(),
        shared: Arc::downgrade(&st),
        tx,
        key: None,
    };
    let mut out = relay_with(&resp, Body::empty());
    let up: UpStream = Box::pin(resp.bytes_stream());
    *out.body_mut() = Body::from_stream(sse_stream(up, rw, rx));
    out.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    out.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    out
}

type UpStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;

/// Line-wise rewriter: only the `data:` of `event: endpoint` is changed.
struct SseRewriter {
    buf: Vec<u8>,
    in_event: bool,
    event: Option<String>,
    authority: String,
    upstream: Url,
    shared: Weak<Shared>,
    tx: mpsc::Sender<Bytes>,
    key: Option<String>,
}

impl SseRewriter {
    fn at_boundary(&self) -> bool {
        self.buf.is_empty() && !self.in_event
    }

    fn push(&mut self, chunk: &[u8]) -> io::Result<Vec<u8>> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            out.extend(self.line(&line)?);
        }
        if self.buf.len() > MAX_SSE_LINE {
            return Err(io::Error::other("SSE line too long"));
        }
        Ok(out)
    }

    fn line(&mut self, raw: &[u8]) -> io::Result<Vec<u8>> {
        let trimmed = raw.strip_suffix(b"\n").unwrap_or(raw);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if trimmed.is_empty() {
            self.in_event = false;
            self.event = None;
            return Ok(raw.to_vec());
        }
        self.in_event = true;
        let Ok(s) = std::str::from_utf8(trimmed) else {
            return Ok(raw.to_vec());
        };
        if let Some(v) = s.strip_prefix("event:") {
            self.event = Some(v.trim().to_string());
        } else if let Some(v) = s.strip_prefix("data:")
            && self.event.as_deref() == Some("endpoint")
        {
            let new = self.rewrite_endpoint(v.trim())?;
            return Ok(format!("data: {new}\n").into_bytes());
        }
        Ok(raw.to_vec())
    }

    /// Upstream endpoint -> `http://<proxy>/message?<same query>`. Foreign origins are fatal.
    fn rewrite_endpoint(&mut self, value: &str) -> io::Result<String> {
        let u = self
            .upstream
            .join(value)
            .ok()
            .filter(|u| u.origin() == self.upstream.origin())
            .ok_or_else(|| io::Error::other("endpoint event points outside the upstream"))?;
        let query = u.query().unwrap_or("").to_string();
        let key = legacy_key(&query);
        if let Some(st) = self.shared.upgrade() {
            st.register(key.clone());
            lock(&st.legacy).insert(
                key.clone(),
                LegacySession {
                    path: u.path().to_string(),
                    tx: self.tx.clone(),
                },
            );
        }
        self.key = Some(key);
        let q = if query.is_empty() { String::new() } else { format!("?{query}") };
        Ok(format!("http://{}/message{q}", self.authority))
    }
}

impl Drop for SseRewriter {
    fn drop(&mut self) {
        if let (Some(key), Some(st)) = (&self.key, self.shared.upgrade()) {
            st.forget(key);
        }
    }
}

enum Ev {
    Chunk(Option<Result<Bytes, reqwest::Error>>),
    Inject(Bytes),
}

/// Upstream bytes in, rewritten bytes out. Locally generated events (block replies) are
/// only emitted between SSE events so they never split an upstream event.
fn sse_stream(
    up: UpStream,
    rw: SseRewriter,
    rx: mpsc::Receiver<Bytes>,
) -> impl Stream<Item = io::Result<Bytes>> {
    futures_util::stream::unfold(
        (up, rw, rx, VecDeque::<Bytes>::new()),
        |(mut up, mut rw, mut rx, mut pending)| async move {
            loop {
                if rw.at_boundary()
                    && let Some(b) = pending.pop_front()
                {
                    return Some((Ok(b), (up, rw, rx, pending)));
                }
                let ev = tokio::select! {
                    c = up.next() => Ev::Chunk(c),
                    Some(i) = rx.recv() => Ev::Inject(i),
                };
                match ev {
                    Ev::Inject(b) => pending.push_back(b),
                    Ev::Chunk(None) => return None,
                    Ev::Chunk(Some(Err(e))) => {
                        return Some((Err(io::Error::other(e)), (up, rw, rx, pending)));
                    }
                    Ev::Chunk(Some(Ok(c))) => match rw.push(&c) {
                        Ok(out) if out.is_empty() => {}
                        Ok(out) => return Some((Ok(Bytes::from(out)), (up, rw, rx, pending))),
                        Err(e) => return Some((Err(e), (up, rw, rx, pending))),
                    },
                }
            }
        },
    )
}
