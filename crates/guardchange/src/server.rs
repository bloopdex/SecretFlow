//! The HTTP API (docs/api.md). A thin adapter: it authenticates, parses, calls the service and maps errors. All rules
//! live in `guardchange-core`. Request bodies are never logged; the access log carries method, route, status, latency.

use axum::Router;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::anchor::Place;
use crate::oidc::Trust;
use guardchange_core::Error;
use guardchange_core::audit::Anchor;
use guardchange_core::model::IdentityKind;
use guardchange_core::service::{CreateSecret, NewApproval, NewGrant, Principal, RotateRequest, Service};

type Shared = Arc<Mutex<Service>>;

pub struct ApiError(Error);

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.kind.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            status,
            axum::Json(json!({"error": {"code": self.0.code, "message": self.0.message}})),
        )
            .into_response()
    }
}

type ApiResult = Result<axum::Json<Value>, ApiError>;

fn ok<T: serde::Serialize>(v: T) -> ApiResult {
    Ok(axum::Json(
        serde_json::to_value(v).map_err(|_| Error::internal("response serialization failed"))?,
    ))
}

/// Runs a service call on the blocking pool (SQLite and Argon-free crypto are synchronous).
async fn call<T: Send + 'static>(
    st: &Shared,
    f: impl FnOnce(&mut Service) -> guardchange_core::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    let st = st.clone();
    tokio::task::spawn_blocking(move || {
        let mut svc = st.lock().map_err(|_| Error::internal("service lock poisoned"))?;
        f(&mut svc)
    })
    .await
    .map_err(|_| Error::internal("worker task failed"))?
    .map_err(ApiError)
}

fn bearer(headers: &HeaderMap) -> Result<String, ApiError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty() && t.len() <= 128)
        .ok_or_else(|| ApiError(Error::unauthenticated()))
}

/// Authenticates, then runs `f` with the principal, under one lock acquisition.
async fn with_principal<T: Send + 'static>(
    st: &Shared,
    headers: &HeaderMap,
    f: impl FnOnce(&mut Service, &Principal) -> guardchange_core::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    let token = zeroize::Zeroizing::new(bearer(headers)?);
    call(st, move |svc| {
        let p = svc.authenticate(&token)?;
        f(svc, &p)
    })
    .await
}

// The dashboard (Phase 7): static files compiled into the binary, same origin as the API.
const UI_INDEX: &str = include_str!("../ui/index.html");
const UI_JS: &str = include_str!("../ui/app.js");
const UI_CSS: &str = include_str!("../ui/app.css");
const UI_ICON: &str = include_str!("../ui/icon.svg");
/// No inline code, no third-party origins, no framing: injected markup could not run or exfiltrate a token.
const UI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
                      base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn ui(body: &'static str, content_type: &'static str) -> Response {
    let headers = [
        (header::CONTENT_TYPE, content_type),
        (header::CONTENT_SECURITY_POLICY, UI_CSP),
    ];
    (headers, body).into_response()
}

fn router(st: Shared, oidc: Option<Arc<Trust>>) -> Router {
    Router::new()
        .route("/ui", get(|| async { axum::response::Redirect::permanent("/ui/") }))
        .route("/ui/", get(|| async { ui(UI_INDEX, "text/html; charset=utf-8") }))
        .route(
            "/ui/app.js",
            get(|| async { ui(UI_JS, "text/javascript; charset=utf-8") }),
        )
        .route("/ui/app.css", get(|| async { ui(UI_CSS, "text/css; charset=utf-8") }))
        .route("/ui/icon.svg", get(|| async { ui(UI_ICON, "image/svg+xml") }))
        .route("/v1/health", get(health))
        .route("/v1/ready", get(ready))
        .route("/v1/metrics", get(metrics))
        .route("/v1/status", get(status))
        .route("/v1/secrets", get(list_secrets).post(create_secret))
        .route("/v1/secrets/{*rest}", get(secret_get).post(secret_post))
        .route("/v1/rotations", get(list_rotations))
        .route("/v1/approvals", get(list_approvals).post(request_approval))
        .route("/v1/approvals/{rest}", post(approval_post))
        .route("/v1/identities", get(list_identities).post(create_identity))
        .route("/v1/identities/{name}", post(identity_post))
        .route("/v1/identities/{name}/tokens", get(list_tokens).post(create_token))
        .route("/v1/tokens/{id}", post(token_post))
        .route("/v1/grants", get(list_grants).post(create_grant))
        .route("/v1/grants/{id}", axum::routing::delete(delete_grant))
        .route("/v1/access/{identity}", get(inspect))
        // ADR-024. Not under /v1/access/, where any name is an identity.
        .route("/v1/access:review", get(access_review))
        .route("/v1/access:simulate", post(access_simulate))
        .route("/v1/audit", get(audit_list))
        .route("/v1/audit/verify", get(audit_verify))
        .route(
            "/v1/auth/oidc",
            post(move |State(st): State<Shared>, body: axum::Json<OidcRequest>| oidc_exchange(st, oidc, body.0)),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(middleware::from_fn(|req, next| {
            read_body_in_time(req, next, BODY_TIMEOUT)
        }))
        .layer(middleware::from_fn(access_log))
        .with_state(st)
}

const BODY_LIMIT: usize = 128 * 1024;
/// How long a client has to send its whole request body.
const BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// The body is read before any handler runs, and only for so long: handlers read it before they check the token, and
/// hyper has no body timeout, so a client that announces a body and never sends it would hold its connection (and
/// delay a graceful shutdown) forever (review finding before 1.10).
async fn read_body_in_time(req: Request, next: Next, timeout: Duration) -> Response {
    let (parts, body) = req.into_parts();
    match tokio::time::timeout(
        timeout,
        http_body_util::BodyExt::collect(http_body_util::Limited::new(body, BODY_LIMIT)),
    )
    .await
    {
        Ok(Ok(body)) => {
            next.run(Request::from_parts(parts, axum::body::Body::from(body.to_bytes())))
                .await
        }
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response()
        }
        Ok(Err(_)) => (StatusCode::BAD_REQUEST, "request body could not be read").into_response(),
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "request body not received in time").into_response(),
    }
}

async fn access_log(req: Request, next: Next) -> Response {
    let (method, path) = (req.method().clone(), req.uri().path().to_owned());
    let start = Instant::now();
    let mut res = next.run(req).await;
    // Responses can carry values and tokens: never cache them anywhere.
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res.headers_mut()
        .insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    let took = start.elapsed();
    crate::metrics::record(res.status().as_u16(), took);
    tracing::info!(target: "guardchange::access", %method, path, status = res.status().as_u16(),
        ms = took.as_secs_f64() * 1000.0);
    res
}

async fn health() -> ApiResult {
    ok(json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")}))
}

/// Readiness (ADR-017): the database answers and the seal verifies. The reason goes to the log, not to the caller.
async fn ready(State(st): State<Shared>) -> Response {
    match call(&st, |svc| svc.ready()).await {
        Ok(()) => axum::Json(json!({"status": "ready"})).into_response(),
        Err(ApiError(e)) => {
            tracing::warn!(target: "guardchange::server", code = e.code, "not ready");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(json!({"status": "not_ready"})),
            )
                .into_response()
        }
    }
}

/// Prometheus text format for any valid token: create a scraper identity without grants (ADR-017).
async fn metrics(State(st): State<Shared>, h: HeaderMap) -> Result<Response, ApiError> {
    with_principal(&st, &h, |_, _| Ok(())).await?;
    let ct = "text/plain; version=0.0.4; charset=utf-8";
    Ok(([(header::CONTENT_TYPE, ct)], crate::metrics::render()).into_response())
}

async fn status(State(st): State<Shared>, h: HeaderMap) -> ApiResult {
    ok(with_principal(&st, &h, |s, p| s.status(p)).await?)
}

async fn list_secrets(State(st): State<Shared>, h: HeaderMap) -> ApiResult {
    ok(with_principal(&st, &h, |s, p| s.list_secrets(p)).await?)
}

async fn create_secret(State(st): State<Shared>, h: HeaderMap, body: axum::Json<CreateSecret>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.create_secret(p, body.0)).await?)
}

/// `/v1/secrets/<path>` or `/v1/secrets/<path>:<verb>`. `:` is not allowed in paths, so the split is unambiguous.
fn split_verb(rest: &str) -> (String, Option<String>) {
    match rest.rsplit_once(':') {
        Some((p, v)) => (p.to_owned(), Some(v.to_owned())),
        None => (rest.to_owned(), None),
    }
}

#[derive(Deserialize)]
struct VersionQuery {
    version: Option<i64>,
}

async fn secret_get(
    State(st): State<Shared>,
    h: HeaderMap,
    Path(rest): Path<String>,
    Query(q): Query<VersionQuery>,
) -> ApiResult {
    let (path, verb) = split_verb(&rest);
    match verb.as_deref() {
        None => ok(with_principal(&st, &h, move |s, p| s.describe(p, &path)).await?),
        Some("value") => ok(with_principal(&st, &h, move |s, p| s.fetch_value(p, &path, q.version)).await?),
        Some("rotation") => ok(with_principal(&st, &h, move |s, p| s.rotation_status(p, &path)).await?),
        Some(_) => Err(Error::not_found("operation").into()),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VerbBody {
    reason: String,
    force: bool,
    version: Option<i64>,
    identity: Option<String>,
    /// Emergency access on a protected secret (ADR-011): needs admin on the path and a reason.
    break_glass: bool,
}

async fn secret_post(
    State(st): State<Shared>,
    h: HeaderMap,
    Path(rest): Path<String>,
    body: axum::body::Bytes,
) -> ApiResult {
    let (path, verb) = split_verb(&rest);
    let parse = |b: &[u8]| -> Result<VerbBody, ApiError> {
        if b.is_empty() {
            Ok(VerbBody::default())
        } else {
            serde_json::from_slice(b)
                .map_err(|_| Error::invalid("request body is not valid JSON for this operation").into())
        }
    };
    match verb.as_deref() {
        Some("rotate") => {
            let req: RotateRequest = if body.is_empty() {
                RotateRequest::default()
            } else {
                serde_json::from_slice(&body)
                    .map_err(|_| Error::invalid("request body is not a valid rotation request"))?
            };
            ok(with_principal(&st, &h, move |s, p| s.rotate(p, &path, req)).await?)
        }
        Some("promote") => ok(with_principal(&st, &h, move |s, p| s.promote(p, &path)).await?),
        Some("protect") => {
            with_principal(&st, &h, move |s, p| s.protect(p, &path)).await?;
            ok(json!({"protected": true}))
        }
        Some("complete") => {
            let b = parse(&body)?;
            ok(with_principal(&st, &h, move |s, p| {
                let run = |s: &mut Service| s.complete_rotation(p, &path, b.force, &b.reason);
                if b.break_glass {
                    s.break_glass(p, &path, "rotation.force_complete", &b.reason, run)
                } else {
                    run(s)
                }
            })
            .await?)
        }
        Some("cancel") => {
            let b = parse(&body)?;
            ok(with_principal(&st, &h, move |s, p| {
                let run = |s: &mut Service| s.cancel_rotation(p, &path, &b.reason);
                if b.break_glass {
                    s.break_glass(p, &path, "rotation.cancel", &b.reason, run)
                } else {
                    run(s)
                }
            })
            .await?)
        }
        Some("revoke") => {
            let b = parse(&body)?;
            with_principal(&st, &h, move |s, p| {
                let run = |s: &mut Service| match b.version {
                    Some(v) => s.revoke_version(p, &path, v, &b.reason),
                    None => s.revoke_secret(p, &path, &b.reason),
                };
                if b.break_glass {
                    let op = if b.version.is_some() {
                        "version.revoke"
                    } else {
                        "secret.revoke"
                    };
                    s.break_glass(p, &path, op, &b.reason, run)
                } else {
                    run(s)
                }
            })
            .await?;
            ok(json!({"revoked": true}))
        }
        Some("ack") => {
            let b = parse(&body)?;
            let v = b.version.ok_or_else(|| Error::invalid("version is required"))?;
            ok(with_principal(&st, &h, move |s, p| s.acknowledge(p, &path, v)).await?)
        }
        Some("register") | Some("deregister") => {
            let register = verb.as_deref() == Some("register");
            let b = parse(&body)?;
            let id = b.identity.ok_or_else(|| Error::invalid("identity is required"))?;
            with_principal(&st, &h, move |s, p| {
                if register {
                    s.register_consumer(p, &path, &id)
                } else if b.break_glass {
                    s.break_glass(p, &path, "consumer.deregister", &b.reason, |s| {
                        s.deregister_consumer(p, &path, &id, &b.reason)
                    })
                } else {
                    s.deregister_consumer(p, &path, &id, &b.reason)
                }
            })
            .await?;
            ok(json!({"ok": true}))
        }
        _ => Err(Error::not_found("operation").into()),
    }
}

#[derive(Deserialize)]
struct Limit {
    limit: Option<i64>,
}

async fn list_rotations(State(st): State<Shared>, h: HeaderMap, Query(q): Query<Limit>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.list_rotations(p, q.limit.unwrap_or(50))).await?)
}

async fn list_approvals(State(st): State<Shared>, h: HeaderMap) -> ApiResult {
    ok(with_principal(&st, &h, |s, p| s.list_approvals(p)).await?)
}

async fn request_approval(State(st): State<Shared>, h: HeaderMap, body: axum::Json<NewApproval>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.request_approval(p, body.0)).await?)
}

async fn approval_post(State(st): State<Shared>, h: HeaderMap, Path(rest): Path<String>) -> ApiResult {
    let (id, verb) = split_verb(&rest);
    let id: i64 = id.parse().map_err(|_| Error::invalid("approval id must be a number"))?;
    match verb.as_deref() {
        Some("approve") => ok(with_principal(&st, &h, move |s, p| s.approve(p, id)).await?),
        Some("reject") => ok(with_principal(&st, &h, move |s, p| s.reject(p, id)).await?),
        _ => Err(Error::not_found("operation").into()),
    }
}

async fn list_identities(State(st): State<Shared>, h: HeaderMap) -> ApiResult {
    ok(with_principal(&st, &h, |s, p| s.list_identities(p)).await?)
}

#[derive(Deserialize)]
struct NewIdentity {
    name: String,
    kind: IdentityKind,
}

async fn create_identity(State(st): State<Shared>, h: HeaderMap, body: axum::Json<NewIdentity>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.create_identity(p, &body.name, body.kind)).await?)
}

async fn identity_post(State(st): State<Shared>, h: HeaderMap, Path(rest): Path<String>) -> ApiResult {
    let (name, verb) = split_verb(&rest);
    let disabled = match verb.as_deref() {
        Some("disable") => true,
        Some("enable") => false,
        _ => return Err(Error::not_found("operation").into()),
    };
    with_principal(&st, &h, move |s, p| s.set_identity_disabled(p, &name, disabled)).await?;
    ok(json!({"disabled": disabled}))
}

async fn list_tokens(State(st): State<Shared>, h: HeaderMap, Path(name): Path<String>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.list_tokens(p, &name)).await?)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct NewToken {
    ttl_seconds: Option<i64>,
    description: String,
}

async fn create_token(
    State(st): State<Shared>,
    h: HeaderMap,
    Path(name): Path<String>,
    body: Option<axum::Json<NewToken>>,
) -> ApiResult {
    let b = body.map(|b| b.0).unwrap_or_default();
    ok(with_principal(&st, &h, move |s, p| {
        s.create_token(p, &name, b.ttl_seconds, &b.description)
    })
    .await?)
}

async fn token_post(State(st): State<Shared>, h: HeaderMap, Path(rest): Path<String>) -> ApiResult {
    let (id, verb) = split_verb(&rest);
    let id: i64 = id.parse().map_err(|_| Error::invalid("token id must be a number"))?;
    if verb.as_deref() != Some("revoke") {
        return Err(Error::not_found("operation").into());
    }
    with_principal(&st, &h, move |s, p| s.revoke_token(p, id)).await?;
    ok(json!({"revoked": true}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcRequest {
    token: zeroize::Zeroizing<String>,
    identity: Option<String>,
}

/// ADR-020: a verified workload JWT buys a short-lived token of the identity a trust rule maps it to. Verification
/// (which may fetch issuer keys) runs outside the service lock; why a token was refused goes to the audit log only.
async fn oidc_exchange(st: Shared, trust: Option<Arc<Trust>>, req: OidcRequest) -> ApiResult {
    let Some(trust) = trust else {
        return Err(Error::not_found("operation").into());
    };
    let verified = tokio::task::spawn_blocking(move || trust.verify(&req.token, req.identity.as_deref()))
        .await
        .map_err(|_| Error::internal("worker task failed"))?;
    match verified {
        Ok(x) => ok(call(&st, move |s| s.exchange_oidc(&x)).await?),
        Err(reason) => {
            tracing::info!(target: "guardchange::server", reason, "oidc exchange refused");
            call(&st, move |s| Err(s.refuse_exchange(reason))).await
        }
    }
}

#[derive(Deserialize)]
struct IdentityQuery {
    identity: Option<String>,
}

async fn list_grants(State(st): State<Shared>, h: HeaderMap, Query(q): Query<IdentityQuery>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.list_grants(p, q.identity.as_deref())).await?)
}

async fn create_grant(State(st): State<Shared>, h: HeaderMap, body: axum::Json<NewGrant>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.add_grant(p, body.0)).await?)
}

async fn delete_grant(State(st): State<Shared>, h: HeaderMap, Path(id): Path<i64>) -> ApiResult {
    with_principal(&st, &h, move |s, p| s.remove_grant(p, id)).await?;
    ok(json!({"deleted": true}))
}

#[derive(Deserialize)]
struct PathQuery {
    path: Option<String>,
}

async fn inspect(
    State(st): State<Shared>,
    h: HeaderMap,
    Path(identity): Path<String>,
    Query(q): Query<PathQuery>,
) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.inspect(p, &identity, q.path.as_deref())).await?)
}

#[derive(Deserialize)]
struct ReviewQuery {
    unused_days: Option<i64>,
}

async fn access_review(State(st): State<Shared>, h: HeaderMap, Query(q): Query<ReviewQuery>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.access_review(p, q.unused_days.unwrap_or(90))).await?)
}

#[derive(Deserialize)]
struct SimulateRequest {
    grants: Vec<NewGrant>,
}

async fn access_simulate(State(st): State<Shared>, h: HeaderMap, body: axum::Json<SimulateRequest>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.simulate(p, body.0.grants)).await?)
}

#[derive(Deserialize)]
struct AuditQuery {
    after: Option<i64>,
    limit: Option<i64>,
    target: Option<String>,
    expect_seq: Option<i64>,
    expect_mac: Option<String>,
}

async fn audit_list(State(st): State<Shared>, h: HeaderMap, Query(q): Query<AuditQuery>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| {
        s.audit_list(p, q.after.unwrap_or(0), q.limit.unwrap_or(100), q.target.as_deref())
    })
    .await?)
}

async fn audit_verify(State(st): State<Shared>, h: HeaderMap, Query(q): Query<AuditQuery>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| {
        s.audit_verify(p, q.expect_seq, q.expect_mac.as_deref())
    })
    .await?)
}

/// Plain HTTP exposes tokens and values on the network. It is accepted on loopback, with native TLS, or elsewhere only
/// when the operator states that a TLS-terminating proxy sits in front.
pub fn check_listen(addr: &SocketAddr, tls: bool, behind_tls_proxy: bool) -> Result<(), Error> {
    if tls || addr.ip().is_loopback() || behind_tls_proxy {
        Ok(())
    } else {
        Err(Error::invalid(
            "refusing to serve plain HTTP on a non-loopback address; pass --tls-cert/--tls-key, or put a TLS-terminating proxy in front and pass --behind-tls-proxy",
        ))
    }
}

/// Loads a PEM certificate chain and private key into a rustls server configuration: TLS 1.2 and 1.3, aws-lc-rs, whose
/// default key exchange prefers the hybrid post-quantum X25519MLKEM768 (ADR-009).
pub fn tls_config(cert: &std::path::Path, key: &std::path::Path) -> Result<Arc<ServerConfig>, Error> {
    let certs = CertificateDer::pem_file_iter(cert)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(|_| Error::invalid("cannot read the TLS certificate chain (PEM)"))?;
    if certs.is_empty() {
        return Err(Error::invalid("the TLS certificate file holds no certificate"));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|_| Error::invalid("cannot read the TLS private key (PEM)"))?;
    let mut cfg =
        ServerConfig::builder_with_provider(Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::internal(format!("TLS provider: {e}")))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| Error::invalid(format!("TLS certificate and key are not usable together: {e}")))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Seconds a client gets to finish the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A TLS listener for `axum::serve`. Handshakes run in their own tasks with a timeout, so a slow or silent client
/// cannot stall the accept loop; finished streams arrive through a bounded channel.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, cfg: Arc<ServerConfig>) -> std::io::Result<Self> {
        let local = tcp.local_addr()?;
        let (tx, rx) = mpsc::channel(64);
        let acceptor = TlsAcceptor::from(cfg);
        tokio::spawn(async move {
            loop {
                let (stream, peer) = match tcp.accept().await {
                    Ok(x) => x,
                    Err(e) => {
                        // e.g. too many open files: back off instead of spinning.
                        tracing::warn!(target: "guardchange::server", error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => {
                            let _ = tx.send((tls, peer)).await;
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(target: "guardchange::server", %peer, error = %e, "TLS handshake failed")
                        }
                        Err(_) => tracing::debug!(target: "guardchange::server", %peer, "TLS handshake timed out"),
                    }
                });
            }
        });
        Ok(Self { rx, local })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(x) => x,
            // The accept task never ends while the listener lives.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// Ctrl-C, or SIGTERM on Unix (what systemd and container runtimes send to stop a service).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let term = async {
            match signal(SignalKind::terminate()) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!(target: "guardchange::server", "shutting down");
}

/// Once a minute, audits rotations whose adoption deadline has passed (ADR-010) and summarizes throttled
/// authentication failures.
async fn sweep_deadlines(st: Shared) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
    loop {
        tick.tick().await;
        match call(&st, |svc| {
            svc.flush_auth_failures();
            svc.sweep_deadlines()
        })
        .await
        {
            Ok(0) => {}
            Ok(n) => tracing::warn!(target: "guardchange::server", rotations = n, "adoption deadline passed"),
            Err(e) => tracing::error!(target: "guardchange::server", code = e.0.code, "deadline sweep failed"),
        }
    }
}

/// Re-anchors the audit head when it moved (ADR-015), checking only the events since the last anchor. A database that
/// no longer extends the anchor stops the server, as it would refuse to start: it never anchors over it. Blocking: the
/// check holds the service lock, the write (a network call for a witness) does not.
fn reanchor(st: &Shared, place: &Place, last: &Mutex<Anchor>) {
    let mut last = last.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let checked = match st.lock() {
        Ok(svc) => svc.check_anchor(&last, false),
        Err(_) => Err(Error::internal("service lock poisoned")),
    };
    match checked {
        Ok(v) if v.ok && v.head_seq > last.seq => match place.write(&v, false) {
            Ok(a) => *last = a,
            Err(e) if place.is_witness() && e.code == crate::client::exit::CONFLICT => {
                crate::metrics::witness_failed();
                tracing::error!(
                    target: "guardchange::server",
                    code = "witness_newer_entries",
                    error = %e.message,
                    "the audit witness holds entries newer than this database (a rollback under the server, or \
                     entries added by whoever holds its credential); serving on"
                )
            }
            Err(e) if place.is_witness() => {
                crate::metrics::witness_failed();
                tracing::error!(
                    target: "guardchange::server",
                    code = "witness_unavailable",
                    error = %e.message,
                    "cannot write to the audit witness; serving on, retrying at the next interval"
                )
            }
            Err(e) => {
                tracing::error!(target: "guardchange::server", error = %e.message, "cannot write the audit anchor")
            }
        },
        Ok(v) if v.ok => {}
        Ok(v) => {
            tracing::error!(
                target: "guardchange::server",
                code = "anchor_mismatch",
                problem = v.problem.as_deref().unwrap_or_default(),
                "the database no longer extends the audit anchor (rolled back or rewritten under the server); stopping"
            );
            std::process::exit(1);
        }
        Err(e) => tracing::error!(target: "guardchange::server", code = e.code, "audit anchor check failed"),
    }
}

async fn keep_anchor(st: Shared, place: Arc<Place>, last: Arc<Mutex<Anchor>>) {
    let mut tick = tokio::time::interval(ANCHOR_INTERVAL);
    loop {
        tick.tick().await;
        let (st, place, last) = (st.clone(), place.clone(), last.clone());
        if tokio::task::spawn_blocking(move || reanchor(&st, &place, &last))
            .await
            .is_err()
        {
            tracing::error!(target: "guardchange::server", "audit anchor task failed");
        }
    }
}

/// How stale the anchor may be while the server runs; a rollback within this window goes unnoticed (ADR-015).
const ANCHOR_INTERVAL: Duration = Duration::from_secs(10);

pub async fn serve(
    svc: Service,
    addr: SocketAddr,
    tls: Option<Arc<ServerConfig>>,
    anchor: Option<(Place, Anchor)>,
    oidc: Option<Arc<Trust>>,
) -> std::io::Result<()> {
    let tcp = TcpListener::bind(addr).await?;
    tracing::info!(target: "guardchange::server", addr = %tcp.local_addr()?, tls = tls.is_some(), "listening");
    let st: Shared = Arc::new(Mutex::new(svc));
    crate::metrics::started();
    if let Some(t) = oidc.clone() {
        tokio::task::spawn_blocking(move || t.prefetch());
    }
    tokio::spawn(sweep_deadlines(st.clone()));
    let anchor = anchor.map(|(p, a)| (Arc::new(p), Arc::new(Mutex::new(a))));
    if let Some((p, a)) = &anchor {
        tokio::spawn(keep_anchor(st.clone(), p.clone(), a.clone()));
    }
    let served = serve_until_shutdown(st.clone(), tcp, tls, oidc).await;
    if let Some((p, a)) = anchor {
        // A clean shutdown leaves no window: the anchor holds the final head.
        let st = st.clone();
        if tokio::task::spawn_blocking(move || reanchor(&st, &p, &a))
            .await
            .is_err()
        {
            tracing::error!(target: "guardchange::server", "final audit anchor failed");
        }
    }
    served
}

async fn serve_until_shutdown(
    st: Shared,
    tcp: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    oidc: Option<Arc<Trust>>,
) -> std::io::Result<()> {
    match tls {
        Some(cfg) => {
            serve_connections(
                TlsListener::new(tcp, cfg)?,
                router(st, oidc),
                HEADER_TIMEOUT,
                shutdown_signal(),
            )
            .await
        }
        None => serve_connections(tcp, router(st, oidc), HEADER_TIMEOUT, shutdown_signal()).await,
    }
    Ok(())
}

/// A client must finish each request head this soon after the server starts waiting for it, idle keep-alive time
/// included.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// What `axum::serve` does, plus hyper's timer: without one hyper drops its header-read timeout, and a client that
/// never finishes a request head (or sends nothing) holds its connection forever, so a few hundred of them exhaust
/// the server's file descriptors (review finding before 1.10).
async fn serve_connections<L: axum::serve::Listener>(
    mut listener: L,
    app: Router,
    header_timeout: Duration,
    shutdown: impl std::future::Future<Output = ()>,
) {
    use hyper_util::rt::{TokioIo, TokioTimer};
    let (stop, stopped) = tokio::sync::watch::channel(());
    let mut shutdown = std::pin::pin!(shutdown);
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let (io, _) = tokio::select! {
            c = listener.accept() => c,
            _ = &mut shutdown => break,
        };
        let svc = hyper_util::service::TowerToHyperService::new(app.clone());
        let mut stopped = stopped.clone();
        conns.spawn(async move {
            let mut conn = std::pin::pin!(
                hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(header_timeout)
                    .serve_connection(TokioIo::new(io), svc)
            );
            tokio::select! {
                _ = conn.as_mut() => return,
                _ = stopped.changed() => conn.as_mut().graceful_shutdown(),
            }
            let _ = conn.await;
        });
        while conns.try_join_next().is_some() {}
    }
    drop(listener);
    // Open requests finish; idle connections close.
    drop(stop);
    while conns.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_client_that_never_finishes_its_request_head_is_disconnected() {
        use std::io::{Read, Write};
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/",
                get(|| async { "ok" }).post(|b: axum::body::Bytes| async move { b.len().to_string() }),
            )
            .layer(middleware::from_fn(|req, next| {
                read_body_in_time(req, next, Duration::from_millis(300))
            }));
        tokio::spawn(serve_connections(
            tcp,
            app,
            Duration::from_millis(300),
            std::future::pending(),
        ));
        tokio::task::spawn_blocking(move || {
            let send = |bytes: &[u8]| {
                let mut s = std::net::TcpStream::connect(addr).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.write_all(bytes).unwrap();
                let mut rest = Vec::new();
                // A read that times out is an error here: the server kept the connection open.
                s.read_to_end(&mut rest).expect("the server closes the connection");
                String::from_utf8_lossy(&rest).into_owned()
            };
            assert!(send(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").starts_with("HTTP/1.1 200"));
            // Half a request head, then nothing; and a connection that sends nothing at all.
            send(b"GET / HTTP/1.1\r\nhost:");
            send(b"");
            // A body announced and never sent, a body over the limit, and one that arrives.
            let post = |len: usize, body: &[u8]| {
                let head = format!("POST / HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: {len}\r\n\r\n");
                send(&[head.as_bytes(), body].concat())
            };
            assert!(post(10, b"").starts_with("HTTP/1.1 408"));
            assert!(post(BODY_LIMIT + 1, &vec![b'a'; BODY_LIMIT + 1]).starts_with("HTTP/1.1 413"));
            assert!(post(3, b"abc").ends_with("\r\n\r\n3"));
        })
        .await
        .unwrap();
    }

    #[test]
    fn the_dashboard_never_requests_values_or_writes_html() {
        assert!(!UI_JS.contains(":value") && !UI_JS.contains("innerHTML") && !UI_JS.contains("outerHTML"));
        assert!(
            !UI_INDEX.contains("<script>") && !UI_INDEX.contains("style="),
            "inline code is blocked by the CSP"
        );
    }

    #[test]
    fn post_quantum_key_exchange_is_preferred() {
        let p = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(p.kx_groups[0].name(), tokio_rustls::rustls::NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn verbs_split_on_the_last_colon() {
        assert_eq!(split_verb("db/prod:value"), ("db/prod".into(), Some("value".into())));
        assert_eq!(split_verb("db/prod"), ("db/prod".into(), None));
    }

    #[test]
    fn plain_http_only_on_loopback_unless_proxied() {
        assert!(check_listen(&"127.0.0.1:8200".parse().unwrap(), false, false).is_ok());
        assert!(check_listen(&"[::1]:8200".parse().unwrap(), false, false).is_ok());
        assert!(check_listen(&"0.0.0.0:8200".parse().unwrap(), false, false).is_err());
        assert!(check_listen(&"0.0.0.0:8200".parse().unwrap(), false, true).is_ok());
        assert!(check_listen(&"0.0.0.0:8200".parse().unwrap(), true, false).is_ok());
    }
}
