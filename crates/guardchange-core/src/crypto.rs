//! Key management and envelope encryption (ADR-003). No SQL, no business rules: callers pass the binding (path,
//! version) and get sealed bytes back. Only standard constructions from audited RustCrypto crates are used.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

const MASTER_KEY_PREFIX: &str = "secretflow-master-key-v1:";
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
/// Upper bound on a secret value. Secrets are credentials, not files; this also bounds memory per request.
pub const MAX_VALUE_LEN: usize = 64 * 1024;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // shortcut: an OS RNG failure is unrecoverable for a secrets manager; aborting is the safe outcome.
    getrandom::fill(&mut b).expect("the operating system RNG is unavailable");
    b
}

/// The root of trust: 32 random bytes kept in a file outside the database.
pub struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl MasterKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(random_bytes()))
    }

    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{MASTER_KEY_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(*self.0)))
    }

    pub fn decode(text: &str) -> Result<Self> {
        let body = text
            .trim()
            .strip_prefix(MASTER_KEY_PREFIX)
            .ok_or_else(|| Error::invalid("not a GuardChange master key file (missing header)"))?;
        let mut raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(body)
                .map_err(|_| Error::invalid("master key file is not valid base64url"))?,
        );
        if raw.len() != KEY_LEN {
            return Err(Error::invalid("master key must be 32 bytes"));
        }
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        k.copy_from_slice(&raw);
        raw.zeroize();
        Ok(Self(k))
    }

    /// Writes a new key file. Refuses to overwrite: overwriting a master key destroys every secret it protects.
    pub fn write_new(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let mut f = crate::store::create_private(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::conflict(
                    "key_exists",
                    "a master key file already exists at that path; refusing to overwrite",
                )
            } else {
                Error::internal(format!("cannot create master key file: {e}"))
            }
        })?;
        // The rotation commits right after this: a key whose directory entry a power loss could undo would lose
        // every secret, so the entry is synced too.
        let written = f
            .write_all(self.encode().as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| crate::store::sync_parent(path));
        if let Err(e) = written {
            // Nothing is sealed under this key yet: a partial file would only be mistaken for one.
            drop(f);
            let _ = std::fs::remove_file(path);
            return Err(Error::internal(format!("cannot write master key file: {}", e.kind())));
        }
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self> {
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| Error::invalid(format!("cannot read master key file: {}", e.kind())))?,
        );
        Self::decode(&text)
    }
}

/// Keys derived from the master key. Holds every known KEK by id so that sealed data from a previous master key can
/// still be opened during a master-key rotation; new data is always sealed with `active`.
pub struct Keyring {
    keks: Vec<(String, Zeroizing<[u8; KEY_LEN]>)>,
    /// Audit MAC keys, by the same key id: events written under an older master key still verify.
    audit_keys: Vec<Zeroizing<[u8; KEY_LEN]>>,
    /// Token row MAC keys, active first.
    token_keys: Vec<Zeroizing<[u8; KEY_LEN]>>,
    /// Authorization-seal keys (ADR-012), active first.
    authz_keys: Vec<Zeroizing<[u8; KEY_LEN]>>,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keyring(active={})", self.active_key_id())
    }
}

fn derive(master: &MasterKey, info: &str) -> Zeroizing<[u8; KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    // The salt is a format identifier, like the info strings: never rename it (ADR-014).
    Hkdf::<Sha256>::new(Some(b"secretflow"), &*master.0)
        .expand(info.as_bytes(), &mut *out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

fn key_id(kek: &[u8]) -> String {
    hex(&Sha256::digest(kek)[..8])
}

impl Keyring {
    /// `active` seals new data; `older` keys only open existing data (master-key rotation).
    pub fn new(active: &MasterKey, older: &[MasterKey]) -> Self {
        let all: Vec<&MasterKey> = std::iter::once(active).chain(older).collect();
        Self {
            keks: all
                .iter()
                .map(|m| {
                    let k = derive(m, "secretflow/kek/v1");
                    (key_id(&*k), k)
                })
                .collect(),
            audit_keys: all.iter().map(|m| derive(m, "secretflow/audit/v1")).collect(),
            token_keys: all.iter().map(|m| derive(m, "secretflow/token/v1")).collect(),
            authz_keys: all.iter().map(|m| derive(m, "secretflow/authz/v1")).collect(),
        }
    }

    pub fn active_key_id(&self) -> &str {
        &self.keks[0].0
    }

    /// Whether `key_id` names one of the master keys this keyring was built from.
    pub fn holds(&self, key_id: &str) -> bool {
        self.keks.iter().any(|(id, _)| id == key_id)
    }

    fn kek(&self, id: &str) -> Result<&[u8; KEY_LEN]> {
        self.keks
            .iter()
            .find(|(k, _)| k == id)
            .map(|(_, k)| &**k)
            .ok_or_else(|| Error::integrity("sealed value uses a key that is not loaded"))
    }

    pub fn seal(&self, path: &str, version: i64, plaintext: &[u8]) -> Result<Sealed> {
        if plaintext.len() > MAX_VALUE_LEN {
            return Err(Error::invalid("secret value exceeds 64 KiB"));
        }
        let key_id = self.active_key_id().to_owned();
        let dek = Zeroizing::new(random_bytes::<KEY_LEN>());
        let value = aead_seal(&dek, &value_aad(path, version), plaintext);
        let dek_sealed = aead_seal(self.kek(&key_id)?, &dek_aad(path, version, &key_id), &*dek);
        Ok(Sealed {
            key_id,
            dek: dek_sealed,
            value,
        })
    }

    pub fn open(&self, path: &str, version: i64, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
        let kek = self.kek(&sealed.key_id)?;
        let dek = aead_open(kek, &dek_aad(path, version, &sealed.key_id), &sealed.dek)?;
        let dek: &[u8; KEY_LEN] = dek
            .as_slice()
            .try_into()
            .map_err(|_| Error::integrity("sealed data key has the wrong length"))?;
        aead_open(dek, &value_aad(path, version), &sealed.value)
    }

    /// Re-wraps a data key under the active KEK without touching the value (master-key rotation).
    pub fn rewrap(&self, path: &str, version: i64, sealed: &Sealed) -> Result<Sealed> {
        let old = self.kek(&sealed.key_id)?;
        let dek = aead_open(old, &dek_aad(path, version, &sealed.key_id), &sealed.dek)?;
        let key_id = self.active_key_id().to_owned();
        Ok(Sealed {
            dek: aead_seal(self.kek(&key_id)?, &dek_aad(path, version, &key_id), &dek),
            key_id,
            value: sealed.value.clone(),
        })
    }

    fn audit_hmac(&self, key_id: &str, prev: &[u8], message: &[u8]) -> Option<Hmac<Sha256>> {
        let i = self.keks.iter().position(|(k, _)| k == key_id)?;
        let mut m =
            <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&*self.audit_keys[i]).expect("HMAC accepts any key length");
        m.update(prev);
        m.update(message);
        Some(m)
    }

    /// HMAC-SHA256 over `prev ‖ message` with the active audit key (ADR-007). Returns (key id, mac).
    pub fn audit_mac(&self, prev: &[u8], message: &[u8]) -> (String, Vec<u8>) {
        let id = self.active_key_id().to_owned();
        let mac = self.audit_hmac(&id, prev, message).expect("the active key is loaded");
        (id, mac.finalize().into_bytes().to_vec())
    }

    /// HMAC-SHA256 of a token row with the active token key: a database writer without the master key cannot add a
    /// token or change whose it is, when it expires or whether it is revoked.
    pub fn token_mac(&self, row: &str) -> Vec<u8> {
        token_hmac(&*self.token_keys[0], row).finalize().into_bytes().to_vec()
    }

    /// Constant-time check against every loaded key (an older one during master-key rotation).
    pub fn token_mac_matches(&self, row: &str, mac: &[u8]) -> bool {
        self.token_keys
            .iter()
            .any(|k| token_hmac(&**k, row).verify_slice(mac).is_ok())
    }

    /// HMAC-SHA256 of the canonical authorization state (ADR-012), with the active authorization key.
    pub fn authz_mac(&self, state: &str) -> Vec<u8> {
        token_hmac(&*self.authz_keys[0], state).finalize().into_bytes().to_vec()
    }

    /// Constant-time check against every loaded key (an older one during master-key rotation).
    pub fn authz_mac_matches(&self, state: &str, mac: &[u8]) -> bool {
        self.authz_keys
            .iter()
            .any(|k| token_hmac(&**k, state).verify_slice(mac).is_ok())
    }

    /// Constant-time check. False for an unknown key id.
    pub fn audit_mac_matches(&self, key_id: &str, prev: &[u8], message: &[u8], mac: &[u8]) -> bool {
        self.audit_hmac(key_id, prev, message)
            .is_some_and(|m| m.verify_slice(mac).is_ok())
    }
}

/// A sealed value as stored: the wrapped data key and the encrypted value, each `nonce ‖ ciphertext+tag`.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    pub key_id: String,
    pub dek: Vec<u8>,
    pub value: Vec<u8>,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sealed(key_id={}, {} bytes)", self.key_id, self.value.len())
    }
}

fn value_aad(path: &str, version: i64) -> Vec<u8> {
    format!("secretflow/v1|value|{path}|{version}").into_bytes()
}

fn dek_aad(path: &str, version: i64, key_id: &str) -> Vec<u8> {
    format!("secretflow/v1|dek|{path}|{version}|{key_id}").into_bytes()
}

fn aead_seal(key: &[u8; KEY_LEN], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let nonce = random_bytes::<NONCE_LEN>();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(
            &XNonce::try_from(&nonce[..]).expect("nonce length checked"),
            Payload { msg, aad },
        )
        .expect("XChaCha20-Poly1305 encryption of an in-memory buffer does not fail");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

fn aead_open(key: &[u8; KEY_LEN], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + 16 {
        return Err(Error::integrity("sealed data is truncated"));
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            &XNonce::try_from(nonce).expect("nonce length checked"),
            Payload { msg: ct, aad },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::integrity("sealed data failed authentication (wrong key, binding or corruption)"))
}

fn token_hmac(key: &[u8], row: &str) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(row.as_bytes());
    m
}

/// A new bearer token and the digest to store (ADR-005).
pub fn new_token() -> (Zeroizing<String>, String) {
    let token = Zeroizing::new(format!("sft_{}", URL_SAFE_NO_PAD.encode(random_bytes::<32>())));
    let digest = token_digest(&token);
    (token, digest)
}

pub fn token_digest(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A random alphanumeric value for `rotate --generate`. Rejection sampling keeps the distribution uniform.
pub fn generate_value(len: usize) -> Zeroizing<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = Zeroizing::new(String::with_capacity(len));
    while out.len() < len {
        for b in random_bytes::<64>() {
            // 62 * 4 = 248: bytes >= 248 would bias the first 8 symbols.
            if b < 248 && out.len() < len {
                out.push(ALPHABET[(b % 62) as usize] as char);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring() -> Keyring {
        Keyring::new(&MasterKey::generate(), &[])
    }

    #[test]
    fn seal_open_round_trip_and_no_plaintext_in_output() {
        let r = ring();
        let s = r.seal("db/prod", 1, b"hunter2-very-secret").unwrap();
        assert!(!s.value.windows(6).any(|w| w == b"hunter"));
        assert_eq!(&**r.open("db/prod", 1, &s).unwrap(), b"hunter2-very-secret");
    }

    #[test]
    fn sealed_values_are_bound_to_path_version_and_key() {
        let r = ring();
        let s = r.seal("db/prod", 1, b"v").unwrap();
        assert!(r.open("db/prod", 2, &s).is_err());
        assert!(r.open("db/staging", 1, &s).is_err());
        assert!(
            ring().open("db/prod", 1, &s).is_err(),
            "another master key must not open it"
        );
        let mut t = s.clone();
        t.value[30] ^= 1;
        assert_eq!(r.open("db/prod", 1, &t).unwrap_err().code, "integrity_error");
        let mut t = s.clone();
        t.dek.truncate(10);
        assert!(r.open("db/prod", 1, &t).is_err());
    }

    #[test]
    fn rewrap_moves_to_the_new_key_and_keeps_the_value() {
        let old = MasterKey::generate();
        let new = MasterKey::generate();
        let s = Keyring::new(&old, &[]).seal("a", 1, b"x").unwrap();
        let both = Keyring::new(&new, &[MasterKey::decode(&old.encode()).unwrap()]);
        let re = both.rewrap("a", 1, &s).unwrap();
        assert_eq!(re.key_id, both.active_key_id());
        assert_eq!(&**Keyring::new(&new, &[]).open("a", 1, &re).unwrap(), b"x");
    }

    #[test]
    fn master_key_file_round_trip_and_no_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("master.key");
        let k = MasterKey::generate();
        k.write_new(&p).unwrap();
        assert_eq!(k.write_new(&p).unwrap_err().code, "key_exists");
        let k2 = MasterKey::read(&p).unwrap();
        assert_eq!(*k.0, *k2.0);
        assert!(MasterKey::decode("nope").is_err());
        assert!(MasterKey::decode("secretflow-master-key-v1:AAAA").is_err());
        assert_eq!(format!("{k:?}"), "MasterKey(<redacted>)");
    }

    #[test]
    fn token_mac_binds_the_row_to_the_master_key() {
        let r = ring();
        let m = r.token_mac("token/v1\n1\nalice");
        assert!(r.token_mac_matches("token/v1\n1\nalice", &m));
        assert!(!r.token_mac_matches("token/v1\n1\nmallory", &m));
        assert!(!Keyring::new(&MasterKey::generate(), &[]).token_mac_matches("token/v1\n1\nalice", &m));
    }

    #[test]
    fn authz_seal_key_is_separate_from_the_token_key() {
        let r = ring();
        let m = r.authz_mac("state");
        assert!(r.authz_mac_matches("state", &m));
        assert!(!r.authz_mac_matches("state2", &m));
        assert!(!r.token_mac_matches("state", &m));
    }

    #[test]
    fn audit_mac_detects_changes() {
        let r = ring();
        let (id, m) = r.audit_mac(b"prev", b"event");
        assert!(r.audit_mac_matches(&id, b"prev", b"event", &m));
        assert!(!r.audit_mac_matches(&id, b"prev", b"evenT", &m));
        assert!(!r.audit_mac_matches(&id, b"other", b"event", &m));
        assert!(!r.audit_mac_matches("0000000000000000", b"prev", b"event", &m));
    }

    #[test]
    fn tokens_are_unique_and_digests_stable() {
        let (a, da) = new_token();
        let (b, _) = new_token();
        assert_ne!(*a, *b);
        assert!(a.starts_with("sft_") && a.len() == 47);
        assert_eq!(token_digest(&a), da);
    }

    #[test]
    fn generated_values_use_the_alphabet() {
        let v = generate_value(40);
        assert_eq!(v.len(), 40);
        assert!(v.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn oversized_values_are_refused() {
        assert!(ring().seal("a", 1, &vec![0u8; MAX_VALUE_LEN + 1]).is_err());
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Known-answer tests pin the primitives: a dependency upgrade that changes their output fails here.
    #[test]
    fn xchacha20poly1305_known_answer_draft_irtf_cfrg_xchacha_a_3_1() {
        let key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = unhex("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = unhex(concat!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb",
            "96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e",
            "c0875924c1c7987947deafd8780acf49"
        ));
        let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
        let ct = cipher
            .encrypt(
                &XNonce::try_from(&nonce[..]).expect("nonce length checked"),
                Payload { msg, aad: &aad },
            )
            .unwrap();
        assert_eq!(ct, expected);
        let pt = cipher
            .decrypt(
                &XNonce::try_from(&nonce[..]).expect("nonce length checked"),
                Payload { msg: &ct, aad: &aad },
            )
            .unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn hkdf_sha256_known_answer_rfc5869_case_1() {
        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(Some(&unhex("000102030405060708090a0b0c")), &[0x0b; 22])
            .expand(&unhex("f0f1f2f3f4f5f6f7f8f9"), &mut okm)
            .unwrap();
        assert_eq!(
            okm.to_vec(),
            unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
    }

    #[test]
    fn hmac_sha256_known_answer_rfc4231_case_2() {
        let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(b"Jefe").unwrap();
        m.update(b"what do ya want for nothing?");
        assert_eq!(
            m.finalize().into_bytes().to_vec(),
            unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }
    /// Every derivation and associated-data format that existing installations depend on (ADR-014). A rename or
    /// refactor that changes any of them makes every stored value and audit event unreadable; this pins them. The
    /// expected digest was computed by the v1.1.0 code as well as this one.
    #[test]
    fn on_disk_formats_are_frozen() {
        let mk = MasterKey(Zeroizing::new([7u8; KEY_LEN]));
        let keys = Keyring::new(&mk, &[]);
        let mut all = Vec::new();
        all.extend(keys.active_key_id().as_bytes());
        all.extend(keys.audit_mac(b"prev", b"message").1);
        all.extend(keys.token_mac("token row"));
        all.extend(keys.authz_keys.iter().flat_map(|k| k.to_vec()));
        all.extend(value_aad("a/b", 3));
        all.extend(dek_aad("a/b", 3, "0011223344556677"));
        all.extend(MASTER_KEY_PREFIX.as_bytes());
        assert_eq!(
            hex(&Sha256::digest(&all)),
            "87ac0e774dc735962e2894351de249080e9cff55d3f67eac42c21c5b48e0fdb3"
        );
    }
}
