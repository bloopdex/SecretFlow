//! Workload identity (ADR-020): an operator's trust file, issuer keys, and verification of a JWT that a CI system or
//! orchestrator issued, up to the identity a rule maps it to. Issuing the token is the service's job.

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, errors::ErrorKind};
use serde::Deserialize;
use serde_json::{Map, Value};

use guardchange_core::service::{MAX_EXCHANGE_TTL, MIN_EXCHANGE_TTL, OIDC_LEEWAY, OidcExchange};

const MAX_JWT_LEN: usize = 16 * 1024;
/// How far ahead `exp` may be: a replay record is kept that long.
const MAX_JWT_LIFETIME: i64 = 86_400;
const LEEWAY: i64 = OIDC_LEEWAY;
const KEYS_FRESH: Duration = Duration::from_secs(3600);
/// Cached keys are not used past this age even when the issuer cannot be reached: a key the issuer withdrew stops
/// working within a day.
const KEYS_MAX_AGE: Duration = Duration::from_secs(86_400);
/// At most one fetch per issuer in this interval, so unknown `kid`s cannot make the server a request amplifier.
const REFETCH_AFTER: Duration = Duration::from_secs(60);
/// How long a request waits for a fetch another request started, before it is refused.
const FETCH_WAIT: Duration = Duration::from_secs(5);
const FETCH_LIMIT: u64 = 1024 * 1024;
const ALLOWED: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];
/// Claims a rule may not constrain: the verifier checks them, or they are numbers.
const RESERVED: &[&str] = &["iss", "aud", "exp", "nbf", "iat", "jti"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    issuers: Vec<IssuerFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerFile {
    issuer: String,
    audience: String,
    #[serde(default)]
    algorithms: Option<Vec<String>>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    jwks: Option<Value>,
    rules: Vec<RuleFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    name: String,
    identity: String,
    claims: BTreeMap<String, OneOrMany>,
    #[serde(default)]
    ttl_seconds: Option<i64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

pub struct Trust {
    issuers: Vec<Issuer>,
    agent: ureq::Agent,
}

struct Issuer {
    issuer: String,
    audience: String,
    algorithms: Vec<Algorithm>,
    source: Source,
    rules: Vec<Rule>,
    cache: Mutex<Cache>,
    /// Signalled when a fetch ends.
    fetched: Condvar,
}

enum Source {
    Pinned(JwkSet),
    Uri(String),
    Discover,
}

#[derive(Default)]
struct Cache {
    keys: Option<(JwkSet, Instant)>,
    last_fetch: Option<Instant>,
    in_flight: bool,
}

struct Rule {
    name: String,
    identity: String,
    claims: BTreeMap<String, Vec<String>>,
    ttl_seconds: i64,
}

impl Trust {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let file: TrustFile = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if file.issuers.is_empty() {
            return Err("no issuers".into());
        }
        let mut issuers: Vec<Issuer> = Vec::new();
        let mut names = std::collections::BTreeSet::new();
        for i in file.issuers {
            let at = |m: &str| format!("issuer {}: {m}", i.issuer);
            url_allowed(&i.issuer).map_err(at)?;
            if issuers.iter().any(|o| o.issuer == i.issuer) {
                return Err(at("listed twice"));
            }
            if i.audience.is_empty() {
                return Err(at("audience is empty"));
            }
            let algorithms = match i.algorithms {
                None => vec![Algorithm::RS256, Algorithm::ES256],
                Some(list) if list.is_empty() => return Err(at("algorithms is empty")),
                Some(list) => list
                    .iter()
                    .map(|a| {
                        Algorithm::from_str(a)
                            .ok()
                            .filter(|a| ALLOWED.contains(a))
                            .ok_or_else(|| at(&format!("algorithm {a} is not allowed (asymmetric signatures only)")))
                    })
                    .collect::<Result<_, _>>()?,
            };
            let source = match (i.jwks, i.jwks_uri) {
                (Some(_), Some(_)) => return Err(at("give jwks or jwks_uri, not both")),
                (Some(set), None) => {
                    let set = key_set(&set);
                    if set.keys.is_empty() {
                        return Err(at("jwks holds no usable public key"));
                    }
                    Source::Pinned(set)
                }
                (None, Some(uri)) => {
                    url_allowed(&uri).map_err(at)?;
                    Source::Uri(uri)
                }
                (None, None) => Source::Discover,
            };
            if i.rules.is_empty() {
                return Err(at("no rules"));
            }
            let mut rules = Vec::new();
            for r in i.rules {
                let at = |m: &str| format!("rule {}: {m}", r.name);
                guardchange_core::model::validate_name("rule", &r.name).map_err(|e| at(&e.message))?;
                if !names.insert(r.name.clone()) {
                    return Err(at("name used twice"));
                }
                guardchange_core::model::validate_name("identity", &r.identity).map_err(|e| at(&e.message))?;
                if !r.claims.contains_key("sub") {
                    return Err(at(
                        "must constrain sub (an audience alone accepts every subject of the issuer)",
                    ));
                }
                let mut claims = BTreeMap::new();
                for (k, v) in r.claims {
                    if RESERVED.contains(&k.as_str()) {
                        return Err(at(&format!(
                            "claim {k} is checked by the verifier and cannot be a rule"
                        )));
                    }
                    let v = match v {
                        OneOrMany::One(s) => vec![s],
                        OneOrMany::Many(v) => v,
                    };
                    if v.is_empty() || v.iter().any(String::is_empty) {
                        return Err(at(&format!("claim {k} needs non-empty values")));
                    }
                    claims.insert(k, v);
                }
                let ttl_seconds = r.ttl_seconds.unwrap_or(900);
                if !(MIN_EXCHANGE_TTL..=MAX_EXCHANGE_TTL).contains(&ttl_seconds) {
                    return Err(at(&format!(
                        "ttl_seconds must be {MIN_EXCHANGE_TTL} to {MAX_EXCHANGE_TTL}"
                    )));
                }
                rules.push(Rule {
                    name: r.name,
                    identity: r.identity,
                    claims,
                    ttl_seconds,
                });
            }
            issuers.push(Issuer {
                issuer: i.issuer,
                audience: i.audience,
                algorithms,
                source,
                rules,
                cache: Mutex::default(),
                fetched: Condvar::new(),
            });
        }
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .max_redirects(0)
            .build()
            .into();
        Ok(Self { issuers, agent })
    }

    /// Verifies a JWT and maps it to a rule's identity. Blocking: it may fetch an issuer's keys. The error is a fixed
    /// reason for the audit log, never shown to the client.
    pub fn verify(&self, jwt: &str, identity: Option<&str>) -> Result<OidcExchange, &'static str> {
        if jwt.len() > MAX_JWT_LEN {
            return Err("token too large");
        }
        let header = jsonwebtoken::decode_header(jwt).map_err(|_| "malformed token")?;
        let unverified: Map<String, Value> =
            jsonwebtoken::dangerous::insecure_decode_claims(jwt).map_err(|_| "malformed token")?;
        let iss = unverified.get("iss").and_then(Value::as_str).ok_or("no issuer")?;
        let issuer = self.issuers.iter().find(|i| i.issuer == iss).ok_or("unknown issuer")?;
        if !issuer.algorithms.contains(&header.alg) {
            return Err("algorithm not allowed");
        }
        let jwk = self.key(issuer, header.kid.as_deref())?;
        if jwk
            .common
            .public_key_use
            .as_ref()
            .is_some_and(|u| *u != PublicKeyUse::Signature)
        {
            return Err("key is not a signing key");
        }
        if let Some(a) = &jwk.common.key_algorithm
            && Algorithm::from_str(&a.to_string()).ok() != Some(header.alg)
        {
            return Err("key is for another algorithm");
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| "unusable key")?;
        if key.family() != header.alg.family() {
            return Err("key is for another algorithm");
        }
        let mut v = Validation::new(header.alg);
        v.algorithms = vec![header.alg];
        v.set_issuer(&[&issuer.issuer]);
        v.set_audience(&[&issuer.audience]);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.validate_nbf = true;
        v.leeway = LEEWAY as u64;
        let claims: Map<String, Value> = jsonwebtoken::decode(jwt, &key, &v)
            .map_err(|e| match e.kind() {
                ErrorKind::InvalidSignature => "bad signature",
                ErrorKind::ExpiredSignature => "expired",
                ErrorKind::ImmatureSignature => "not yet valid",
                ErrorKind::InvalidAudience => "wrong audience",
                ErrorKind::InvalidIssuer => "wrong issuer",
                ErrorKind::MissingRequiredClaim(_) => "missing claim",
                _ => "invalid token",
            })?
            .claims;
        let now = guardchange_core::model::now();
        let exp = claims.get("exp").and_then(Value::as_i64).ok_or("invalid exp")?;
        if exp > now + MAX_JWT_LIFETIME {
            return Err("token lives too long");
        }
        if claims
            .get("iat")
            .and_then(Value::as_i64)
            .is_some_and(|iat| iat > now + LEEWAY)
        {
            return Err("issued in the future");
        }
        let sub = claims.get("sub").and_then(Value::as_str).ok_or("invalid sub")?;
        let jti = claims
            .get("jti")
            .and_then(Value::as_str)
            .filter(|j| !j.is_empty() && j.len() <= 256)
            .ok_or("no jti")?;
        let rule = issuer
            .rules
            .iter()
            .filter(|r| identity.is_none_or(|i| i == r.identity))
            .find(|r| {
                r.claims.iter().all(|(k, ok)| {
                    claims
                        .get(k)
                        .and_then(Value::as_str)
                        .is_some_and(|c| ok.iter().any(|o| o == c))
                })
            })
            .ok_or("no rule matches")?;
        Ok(OidcExchange {
            identity: rule.identity.clone(),
            ttl_seconds: rule.ttl_seconds,
            issuer: issuer.issuer.clone(),
            subject: sub.to_owned(),
            jti: jti.to_owned(),
            jwt_expires_at: exp,
            rule: rule.name.clone(),
        })
    }

    /// Fetches every issuer's keys once at startup: exchanges that arrive while a fetch is in flight are refused rather
    /// than queued, so the first ones after a restart should not have to wait for it.
    pub fn prefetch(&self) {
        for i in self.issuers.iter().filter(|i| !matches!(i.source, Source::Pinned(_))) {
            let _ = self.key(i, Some(""));
        }
    }

    fn key(&self, issuer: &Issuer, kid: Option<&str>) -> Result<Jwk, &'static str> {
        let find = |set: &JwkSet| match kid {
            Some(k) => set.find(k).cloned(),
            None if set.keys.len() == 1 => set.keys.first().cloned(),
            None => None,
        };
        if let Source::Pinned(set) = &issuer.source {
            return find(set).ok_or("unknown key id");
        }
        let lookup = |cache: &Cache| {
            cache
                .keys
                .as_ref()
                .filter(|(_, at)| at.elapsed() < KEYS_MAX_AGE)
                .and_then(|(set, at)| find(set).map(|k| (k, at.elapsed() < KEYS_FRESH)))
        };
        // The lock is never held across a fetch. A request that needs keys while another request fetches them waits
        // for that fetch (at most FETCH_WAIT), then answers from what it brought; past the refetch interval it fetches.
        let poisoned = |_| "key cache poisoned";
        let mut cache = issuer.cache.lock().map_err(poisoned)?;
        if let Some((k, true)) = lookup(&cache) {
            return Ok(k);
        }
        cache = issuer
            .fetched
            .wait_timeout_while(cache, FETCH_WAIT, |c| c.in_flight)
            .map_err(|_| "key cache poisoned")?
            .0;
        let cached = lookup(&cache);
        if let Some((k, true)) = cached {
            return Ok(k);
        }
        if cache.in_flight || cache.last_fetch.is_some_and(|t| t.elapsed() < REFETCH_AFTER) {
            return cached.map(|(k, _)| k).ok_or("unknown key id");
        }
        cache.last_fetch = Some(Instant::now());
        cache.in_flight = true;
        drop(cache);
        let fetched = self.fetch(issuer);
        let mut cache = issuer.cache.lock().map_err(poisoned)?;
        cache.in_flight = false;
        issuer.fetched.notify_all();
        match fetched {
            Ok(set) => cache.keys = Some((set, Instant::now())),
            // A failed refetch keeps the previous keys, up to their maximum age.
            Err(e) => {
                tracing::warn!(target: "guardchange::oidc", issuer = %issuer.issuer, error = %e, "cannot fetch issuer keys")
            }
        }
        lookup(&cache).map(|(k, _)| k).ok_or("unknown key id")
    }

    fn fetch(&self, issuer: &Issuer) -> Result<JwkSet, String> {
        let uri = match &issuer.source {
            Source::Uri(u) => u.clone(),
            Source::Discover => {
                let url = format!(
                    "{}/.well-known/openid-configuration",
                    issuer.issuer.trim_end_matches('/')
                );
                let doc = self.get_json(&url)?;
                if doc.get("issuer").and_then(Value::as_str) != Some(issuer.issuer.as_str()) {
                    return Err("the discovery document names another issuer".into());
                }
                let uri = doc
                    .get("jwks_uri")
                    .and_then(Value::as_str)
                    .ok_or("no jwks_uri")?
                    .to_owned();
                url_allowed(&uri)?;
                uri
            }
            Source::Pinned(set) => return Ok(set.clone()),
        };
        Ok(key_set(&self.get_json(&uri)?))
    }

    fn get_json(&self, url: &str) -> Result<Value, String> {
        let mut res = self.agent.get(url).call().map_err(|e| e.to_string())?;
        res.body_mut()
            .with_config()
            .limit(FETCH_LIMIT)
            .read_json()
            .map_err(|e| e.to_string())
    }
}

/// The usable signing keys of a JWK set; entries this crate cannot parse (other key types, encryption keys) are
/// skipped instead of failing the whole set, and symmetric keys are never accepted.
fn key_set(v: &Value) -> JwkSet {
    let keys = v
        .get("keys")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    JwkSet {
        keys: keys
            .iter()
            .filter_map(|k| serde_json::from_value::<Jwk>(k.clone()).ok())
            .filter(|k| DecodingKey::from_jwk(k).is_ok_and(|d| d.family() != jsonwebtoken::AlgorithmFamily::Hmac))
            .collect(),
    }
}

fn url_allowed(url: &str) -> Result<(), &'static str> {
    if url.starts_with("https://") || (url.starts_with("http://") && guardchange_client::is_loopback_url(url)) {
        Ok(())
    } else {
        Err("must be https:// (http:// only on a loopback host)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;

    const ISS: &str = "https://issuer.test";
    const SUB: &str = "repo:o/r:ref:refs/heads/main";

    struct Key {
        enc: EncodingKey,
        jwk: Value,
    }

    fn key(kid: &str) -> Key {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let raw = kp.public_key_raw();
        let b = |s: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        Key {
            enc: EncodingKey::from_ec_der(&kp.serialize_der()),
            jwk: json!({"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
                        "x": b(&raw[1..33]), "y": b(&raw[33..65])}),
        }
    }

    fn sign(k: &Key, kid: &str, claims: &Value) -> String {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some(kid.into());
        jsonwebtoken::encode(&h, claims, &k.enc).unwrap()
    }

    fn claims(over: Value) -> Value {
        let now = guardchange_core::model::now();
        let mut c = json!({"iss": ISS, "aud": "guardchange", "sub": SUB, "exp": now + 300, "iat": now,
                           "jti": "j-1", "repository": "o/r"});
        for (k, v) in over.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
        c
    }

    fn trust(keys: Value, rules: Value) -> Trust {
        Trust::parse(
            &json!({"issuers": [{"issuer": ISS, "audience": "guardchange", "jwks": keys, "rules": rules}]}).to_string(),
        )
        .unwrap()
    }

    fn rules() -> Value {
        json!([{"name": "main", "identity": "deploy", "claims": {"sub": SUB, "repository": ["o/r", "o/other"]},
                "ttl_seconds": 600},
               {"name": "any-ref", "identity": "ci", "claims": {"sub": [SUB, "repo:o/r:pull_request"]}}])
    }

    fn b64(v: &Value) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
    }

    /// The negative cases of the M4 plan: each is refused with its own reason, and only a token that passes every
    /// check maps to a rule.
    #[test]
    fn only_a_valid_token_from_a_trusted_issuer_maps_to_a_rule() {
        let a = key("a");
        let t = trust(json!({"keys": [a.jwk]}), rules());
        let now = guardchange_core::model::now();

        let x = t.verify(&sign(&a, "a", &claims(json!({}))), None).unwrap();
        assert_eq!(
            (x.identity.as_str(), x.rule.as_str(), x.ttl_seconds),
            ("deploy", "main", 600)
        );
        assert_eq!(
            (x.subject.as_str(), x.jti.as_str(), x.issuer.as_str()),
            (SUB, "j-1", ISS)
        );
        // Naming an identity selects among matching rules; the second rule has the default TTL.
        let x = t.verify(&sign(&a, "a", &claims(json!({}))), Some("ci")).unwrap();
        assert_eq!((x.rule.as_str(), x.ttl_seconds), ("any-ref", 900));
        assert_eq!(
            t.verify(&sign(&a, "a", &claims(json!({}))), Some("root")).unwrap_err(),
            "no rule matches"
        );

        let refused = |c: Value| t.verify(&sign(&a, "a", &claims(c)), None).unwrap_err();
        assert_eq!(refused(json!({"exp": now - 120})), "expired");
        assert_eq!(refused(json!({"nbf": now + 600})), "not yet valid");
        assert_eq!(refused(json!({"iat": now + 600})), "issued in the future");
        assert_eq!(
            refused(json!({"exp": now + MAX_JWT_LIFETIME + 600})),
            "token lives too long"
        );
        assert_eq!(refused(json!({"iss": "https://elsewhere.test"})), "unknown issuer");
        assert_eq!(refused(json!({"aud": "someone-else"})), "wrong audience");
        // An audience list that contains ours is accepted.
        let list = claims(json!({"aud": ["someone-else", "guardchange"]}));
        assert!(t.verify(&sign(&a, "a", &list), None).is_ok());
    }

    #[test]
    fn forged_and_confused_tokens_are_refused() {
        let a = key("a");
        let other = key("b");
        let t = trust(json!({"keys": [a.jwk]}), rules());
        let refused = |jwt: &str| t.verify(jwt, None).unwrap_err();
        let good = sign(&a, "a", &claims(json!({})));

        // Signed by another key under the trusted key's id; under an unknown id.
        assert_eq!(refused(&sign(&other, "a", &claims(json!({})))), "bad signature");
        assert_eq!(refused(&sign(&other, "b", &claims(json!({})))), "unknown key id");
        // A changed payload under the original signature.
        let parts: Vec<&str> = good.split('.').collect();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            b64(&claims(json!({"sub": "repo:evil/r:ref:refs/heads/main"}))),
            parts[2]
        );
        assert_eq!(refused(&forged), "bad signature");
        // alg none, and HS256 keyed with the public key (key confusion): never configurable.
        let none = format!(
            "{}.{}.",
            b64(&json!({"alg": "none", "kid": "a"})),
            b64(&claims(json!({})))
        );
        assert_eq!(refused(&none), "malformed token");
        let x = a.jwk["x"].as_str().unwrap();
        let hs = jsonwebtoken::encode(
            &Header {
                kid: Some("a".into()),
                ..Header::new(Algorithm::HS256)
            },
            &claims(json!({})),
            &EncodingKey::from_secret(x.as_bytes()).unwrap(),
        )
        .unwrap();
        assert_eq!(refused(&hs), "algorithm not allowed");
        // Malformed input.
        for junk in ["", "a.b", "a.b.c", "....", &"x".repeat(MAX_JWT_LEN + 1)] {
            assert!(t.verify(junk, None).is_err(), "{junk:.20}");
        }
        // Missing claims, and claims that match no rule.
        assert_eq!(refused(&sign(&a, "a", &claims(json!({"jti": null})))), "no jti");
        assert_eq!(refused(&sign(&a, "a", &claims(json!({"sub": null})))), "missing claim");
        assert_eq!(
            refused(&sign(&a, "a", &claims(json!({"sub": "repo:o/r:environment:prod"})))),
            "no rule matches"
        );
        // A non-string subject is no subject; a non-string claim never matches a rule.
        assert_eq!(refused(&sign(&a, "a", &claims(json!({"sub": 5})))), "missing claim");
        let listed = t
            .verify(&sign(&a, "a", &claims(json!({"repository": ["o/r"]}))), None)
            .unwrap();
        assert_eq!(
            listed.rule, "any-ref",
            "the first rule needs a string repository; the second does not look"
        );
    }

    #[test]
    fn trust_files_that_would_widen_trust_are_refused() {
        let a = key("a");
        let ok = |issuer: Value| Trust::parse(&json!({"issuers": [issuer]}).to_string());
        let base = || {
            json!({"issuer": ISS, "audience": "guardchange", "jwks": {"keys": [a.jwk]},
                             "rules": [{"name": "r", "identity": "i", "claims": {"sub": SUB}}]})
        };
        assert!(ok(base()).is_ok());
        let with = |k: &str, v: Value| {
            let mut b = base();
            b[k] = v;
            ok(b).err().unwrap_or_default()
        };
        assert!(with("issuer", json!("http://issuer.test")).contains("https"));
        assert!(with("audience", json!("")).contains("audience"));
        assert!(with("algorithms", json!(["HS256"])).contains("not allowed"));
        assert!(with("algorithms", json!(["none"])).contains("not allowed"));
        assert!(with("jwks_uri", json!("https://issuer.test/keys")).contains("not both"));
        assert!(with("jwks", json!({"keys": [{"kty": "oct", "k": "c2VjcmV0", "kid": "s"}]})).contains("no usable"));
        assert!(
            with(
                "rules",
                json!([{"name": "r", "identity": "i", "claims": {"repository": "o/r"}}])
            )
            .contains("sub")
        );
        assert!(
            with(
                "rules",
                json!([{"name": "r", "identity": "i", "claims": {"sub": SUB, "aud": "x"}}])
            )
            .contains("verifier")
        );
        assert!(with("rules", json!([{"name": "r", "identity": "i", "claims": {"sub": []}}])).contains("non-empty"));
        assert!(
            with(
                "rules",
                json!([{"name": "r", "identity": "i", "claims": {"sub": SUB}, "ttl_seconds": 10}])
            )
            .contains("ttl")
        );
        assert!(
            with(
                "rules",
                json!([{"name": "r", "identity": "i", "claims": {"sub": SUB}, "subject": "x"}])
            )
            .contains("unknown field")
        );
        assert!(with("unexpected", json!(1)).contains("unknown field"));
        assert!(Trust::parse(r#"{"issuers": []}"#).is_err());
        // http:// on loopback is accepted, for tests and local issuers.
        assert!(with("issuer", json!("http://127.0.0.1:9")).is_empty());
    }

    /// Discovery fetches the issuer's keys once; an unknown `kid` within the refetch interval is refused without
    /// another request, so a stream of made-up ids costs the issuer nothing.
    #[test]
    fn keys_are_discovered_and_unknown_ids_do_not_refetch() {
        use std::io::{BufRead, BufReader, Write};
        let a = key("a");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (count, iss, jwk) = (served.clone(), base.clone(), a.jwk.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut s = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&s).read_line(&mut line).unwrap();
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Slow, so the first verification below arrives while the prefetch is in flight.
                std::thread::sleep(std::time::Duration::from_millis(300));
                let body = if line.contains("openid-configuration") {
                    json!({"issuer": iss, "jwks_uri": format!("{iss}/keys")})
                } else {
                    json!({"keys": [jwk, {"kty": "RSA", "kid": "enc", "use": "enc", "alg": "RSA-OAEP", "n": "AQAB", "e": "AQAB"}]})
                }
                .to_string();
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let t = Trust::parse(
            &json!({"issuers": [{"issuer": base, "audience": "guardchange",
            "rules": [{"name": "r", "identity": "i", "claims": {"sub": SUB}}]}]})
            .to_string(),
        )
        .unwrap();
        let c = claims(json!({"iss": base}));
        let t = std::sync::Arc::new(t);
        let pre = std::thread::spawn({
            let t = t.clone();
            move || t.prefetch()
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        // Arrives while the prefetch is in flight: waits for it instead of being refused.
        assert_eq!(t.verify(&sign(&a, "a", &c), None).unwrap().identity, "i");
        pre.join().unwrap();
        assert_eq!(
            served.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "discovery document and key set"
        );
        assert_eq!(t.verify(&sign(&a, "a", &c), None).unwrap().identity, "i");
        assert_eq!(t.verify(&sign(&a, "a", &c), None).unwrap().identity, "i");
        for _ in 0..5 {
            assert_eq!(t.verify(&sign(&a, "unknown", &c), None).unwrap_err(), "unknown key id");
        }
        assert_eq!(
            served.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "cached, and no refetch within the interval"
        );
    }
}
