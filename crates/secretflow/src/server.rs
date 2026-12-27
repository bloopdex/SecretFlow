//! The HTTP API (docs/api.md). A thin adapter: it authenticates, parses, calls the service and maps errors. All rules
//! live in `secretflow-core`. Request bodies are never logged; the access log carries method, route, status, latency.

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
use std::time::Instant;

use secretflow_core::Error;
use secretflow_core::model::IdentityKind;
use secretflow_core::service::{CreateSecret, NewGrant, Principal, RotateRequest, Service};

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
    f: impl FnOnce(&mut Service) -> secretflow_core::Result<T> + Send + 'static,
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
    f: impl FnOnce(&mut Service, &Principal) -> secretflow_core::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    let token = zeroize::Zeroizing::new(bearer(headers)?);
    call(st, move |svc| {
        let p = svc.authenticate(&token)?;
        f(svc, &p)
    })
    .await
}

pub fn router(svc: Service) -> Router {
    let st: Shared = Arc::new(Mutex::new(svc));
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/status", get(status))
        .route("/v1/secrets", get(list_secrets).post(create_secret))
        .route("/v1/secrets/{*rest}", get(secret_get).post(secret_post))
        .route("/v1/rotations", get(list_rotations))
        .route("/v1/identities", get(list_identities).post(create_identity))
        .route("/v1/identities/{name}", post(identity_post))
        .route("/v1/identities/{name}/tokens", get(list_tokens).post(create_token))
        .route("/v1/tokens/{id}", post(token_post))
        .route("/v1/grants", get(list_grants).post(create_grant))
        .route("/v1/grants/{id}", axum::routing::delete(delete_grant))
        .route("/v1/access/{identity}", get(inspect))
        .route("/v1/audit", get(audit_list))
        .route("/v1/audit/verify", get(audit_verify))
        .layer(DefaultBodyLimit::max(128 * 1024))
        .layer(middleware::from_fn(access_log))
        .with_state(st)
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
    tracing::info!(target: "secretflow::access", %method, path, status = res.status().as_u16(),
        ms = start.elapsed().as_secs_f64() * 1000.0);
    res
}

async fn health() -> ApiResult {
    ok(json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")}))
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
        Some("complete") => {
            let b = parse(&body)?;
            ok(with_principal(&st, &h, move |s, p| s.complete_rotation(p, &path, b.force, &b.reason)).await?)
        }
        Some("cancel") => {
            let b = parse(&body)?;
            ok(with_principal(&st, &h, move |s, p| s.cancel_rotation(p, &path, &b.reason)).await?)
        }
        Some("revoke") => {
            let b = parse(&body)?;
            with_principal(&st, &h, move |s, p| match b.version {
                Some(v) => s.revoke_version(p, &path, v, &b.reason),
                None => s.revoke_secret(p, &path, &b.reason),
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
struct AuditQuery {
    after: Option<i64>,
    limit: Option<i64>,
    target: Option<String>,
    expect_seq: Option<i64>,
}

async fn audit_list(State(st): State<Shared>, h: HeaderMap, Query(q): Query<AuditQuery>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| {
        s.audit_list(p, q.after.unwrap_or(0), q.limit.unwrap_or(100), q.target.as_deref())
    })
    .await?)
}

async fn audit_verify(State(st): State<Shared>, h: HeaderMap, Query(q): Query<AuditQuery>) -> ApiResult {
    ok(with_principal(&st, &h, move |s, p| s.audit_verify(p, q.expect_seq)).await?)
}

/// Plain HTTP exposes tokens and values on the network. It is accepted on loopback, or elsewhere only when the
/// operator states that a TLS-terminating proxy sits in front.
pub fn check_listen(addr: &SocketAddr, behind_tls_proxy: bool) -> Result<(), Error> {
    if addr.ip().is_loopback() || behind_tls_proxy {
        Ok(())
    } else {
        Err(Error::invalid(
            "refusing to serve plain HTTP on a non-loopback address; put a TLS-terminating proxy in front and pass --behind-tls-proxy",
        ))
    }
}

pub async fn serve(svc: Service, addr: SocketAddr) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(target: "secretflow::server", addr = %listener.local_addr()?, "listening");
    axum::serve(listener, router(svc))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!(target: "secretflow::server", "shutting down");
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbs_split_on_the_last_colon() {
        assert_eq!(split_verb("db/prod:value"), ("db/prod".into(), Some("value".into())));
        assert_eq!(split_verb("db/prod"), ("db/prod".into(), None));
    }

    #[test]
    fn plain_http_only_on_loopback_unless_proxied() {
        assert!(check_listen(&"127.0.0.1:8200".parse().unwrap(), false).is_ok());
        assert!(check_listen(&"[::1]:8200".parse().unwrap(), false).is_ok());
        assert!(check_listen(&"0.0.0.0:8200".parse().unwrap(), false).is_err());
        assert!(check_listen(&"0.0.0.0:8200".parse().unwrap(), true).is_ok());
    }
}
