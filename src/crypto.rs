use ed25519_dalek::{
    Signature as EdSignature, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa87, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub const DOMAIN_KEY_ED25519_V2: &[u8] = b"bsb-mesh:key:v2:ed25519:";
pub const DOMAIN_KEY_MLDSA_V2: &[u8] = b"bsb-mesh:key:v2:ml-dsa:";
pub const DOMAIN_KEY_ID_V2: &[u8] = b"bsb-mesh:key-id:v2:";
pub const DOMAIN_EVENT_V2: &[u8] = b"bsb-mesh:event:v2:";
pub const DOMAIN_STATS_ROLLUP_V3: &[u8] = b"bsb-mesh:stats-rollup:v3:";
pub const DOMAIN_NODE_PING_V1: &[u8] = b"bsb-mesh:node-ping:v1:";
pub const DOMAIN_NODE_BRIDGE_BIND_V1: &[u8] = b"bsb-mesh:node-bridge-bind:v1:";
pub const DOMAIN_NODE_HEARTBEAT_V1: &[u8] = b"bsb-mesh:node-heartbeat:v1:";
pub const DOMAIN_NODE_CENSUS_V1: &[u8] = b"bsb-mesh:node-census:v1:";
pub const DOMAIN_DISPLAY_PROFILE_V1: &[u8] = b"bsb-mesh:display-profile:v1:";
pub const DOMAIN_FED_ANNOUNCE_V1: &[u8] = b"bsb-mesh:fed-announce:v1:";
pub const DOMAIN_STATEMENT_V1: &[u8] = b"bsb-mesh:statement:v1:";

/// Hybrid Suite 1: Ed25519 + ML-DSA-44 (default for all node, bridge, and native keys).
pub const SUITE_HYBRID_44: u8 = 0x01;
/// Hybrid Suite 2: Ed25519 + ML-DSA-87 (genesis keys via `keygen --genesis`).
pub const SUITE_HYBRID_87: u8 = 0x02;

pub const ED25519_PUBKEY_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA44_PUBKEY_LEN: usize = 1312;
pub const MLDSA87_PUBKEY_LEN: usize = 2592;
pub const MLDSA44_SIG_LEN: usize = 2420;
pub const MLDSA87_SIG_LEN: usize = 4627;

/// Suite 1 public key wire length: `0x01 || ed_pk(32) || ml_dsa_44_pk(1312) = 1345` bytes.
pub const PUBKEY_LEN_S1: usize = 1 + ED25519_PUBKEY_LEN + MLDSA44_PUBKEY_LEN;
/// Suite 2 public key wire length: `0x02 || ed_pk(32) || ml_dsa_87_pk(2592) = 2625` bytes.
pub const PUBKEY_LEN_S2: usize = 1 + ED25519_PUBKEY_LEN + MLDSA87_PUBKEY_LEN;

/// Exact base64url (no padding) character length for Suite 1 public key (`ceil(1345 * 4 / 3) = 1794`).
pub const PUBKEY_B64_LEN_S1: usize = 1794;
/// Exact base64url (no padding) character length for Suite 2 public key (`2625 * 4 / 3 = 3500`).
pub const PUBKEY_B64_LEN_S2: usize = 3500;

/// Suite 1 signature wire length: `ed_sig(64) || ml_dsa_44_sig(2420) = 2484` bytes.
pub const SIG_LEN_S1: usize = ED25519_SIG_LEN + MLDSA44_SIG_LEN;
/// Suite 2 signature wire length: `ed_sig(64) || ml_dsa_87_sig(4627) = 4691` bytes.
pub const SIG_LEN_S2: usize = ED25519_SIG_LEN + MLDSA87_SIG_LEN;

/// Exact base64url (no padding) character length for Suite 1 signature (`2484 * 4 / 3 = 3312`).
pub const SIG_B64_LEN_S1: usize = 3312;
/// Exact base64url (no padding) character length for Suite 2 signature (`ceil(4691 * 4 / 3) = 6255`).
pub const SIG_B64_LEN_S2: usize = 6255;

/// Maximum number of parsed ML-DSA verifying keys held in memory (SPEC §5 / `docs/SIGNATURES.md`).
pub const PQ_KEY_CACHE_CAPACITY: usize = 1024;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("floating-point values are forbidden in bsb-mesh canonical protocol JSON")]
    FloatForbidden,
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid base64url encoding: {0}")]
    InvalidBase64Url(String),
    #[error("invalid secret key format: {0}")]
    InvalidKeyFormat(String),
    #[error("unsupported signature suite: 0x{0:02x}")]
    UnsupportedSuite(u8),
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("invalid signature length")]
    InvalidSigLength,
    #[error("key id does not match public key")]
    KeyIdMismatch,
    #[error("hybrid signature signing failed")]
    SigningFailed,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("ml-dsa verifier fault: {0}")]
    LibraryFault(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes as RFC 4648 base64url without padding.
pub fn base64url_encode(input: &[u8]) -> String {
    let out_len = (input.len() / 3) * 4
        + match input.len() % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
    let mut out = Vec::with_capacity(out_len);
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize]);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize]);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize]);
        out.push(B64URL_ALPHABET[(n & 0x3f) as usize]);
    }
    match chunks.remainder() {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize]);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize]);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize]);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize]);
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize]);
        }
        _ => {}
    }
    // Safety: all bytes come from ASCII `B64URL_ALPHABET`.
    String::from_utf8(out).expect("base64url alphabet is ASCII")
}

#[inline]
fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strictly decode RFC 4648 base64url without padding:
/// - Rejects any non-base64url byte (including `+`, `/`, `=`, whitespace)
/// - Rejects impossible `len % 4 == 1`
/// - Rejects non-zero unused trailing pad bits (non-canonical encodings)
pub fn base64url_decode_strict(s: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = s.as_bytes();
    let rem = bytes.len() % 4;
    if rem == 1 {
        return Err(CryptoError::InvalidBase64Url("invalid length (mod 4 == 1)".into()));
    }
    let out_len = (bytes.len() / 4) * 3
        + match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => unreachable!(),
        };
    let mut out = Vec::with_capacity(out_len);
    let mut chunks = bytes.chunks_exact(4);
    for c in &mut chunks {
        let (Some(a), Some(b), Some(x), Some(d)) = (
            b64url_val(c[0]),
            b64url_val(c[1]),
            b64url_val(c[2]),
            b64url_val(c[3]),
        ) else {
            return Err(CryptoError::InvalidBase64Url("non-base64url character".into()));
        };
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (x >> 2));
        out.push((x << 6) | d);
    }
    match chunks.remainder() {
        [] => {}
        [c0, c1] => {
            let (Some(a), Some(b)) = (b64url_val(*c0), b64url_val(*c1)) else {
                return Err(CryptoError::InvalidBase64Url("non-base64url character".into()));
            };
            if (b & 0x0f) != 0 {
                return Err(CryptoError::InvalidBase64Url(
                    "non-zero trailing pad bits".into(),
                ));
            }
            out.push((a << 2) | (b >> 4));
        }
        [c0, c1, c2] => {
            let (Some(a), Some(b), Some(x)) = (b64url_val(*c0), b64url_val(*c1), b64url_val(*c2))
            else {
                return Err(CryptoError::InvalidBase64Url("non-base64url character".into()));
            };
            if (x & 0x03) != 0 {
                return Err(CryptoError::InvalidBase64Url(
                    "non-zero trailing pad bits".into(),
                ));
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (x >> 2));
        }
        _ => unreachable!(),
    }
    Ok(out)
}

/// Derive `(ed_seed, pq_seed)` from a 32-byte master seed `m` and suite byte `s` (`0x01` or `0x02`).
pub fn derive_subseeds(
    master_seed: &[u8; 32],
    suite: u8,
) -> Result<([u8; 32], [u8; 32]), CryptoError> {
    if suite != SUITE_HYBRID_44 && suite != SUITE_HYBRID_87 {
        return Err(CryptoError::UnsupportedSuite(suite));
    }
    let mut ed_hasher = Sha256::new();
    ed_hasher.update(DOMAIN_KEY_ED25519_V2);
    ed_hasher.update([suite]);
    ed_hasher.update(master_seed);
    let ed_seed: [u8; 32] = ed_hasher.finalize().into();

    let mut pq_hasher = Sha256::new();
    pq_hasher.update(DOMAIN_KEY_MLDSA_V2);
    pq_hasher.update([suite]);
    pq_hasher.update(master_seed);
    let pq_seed: [u8; 32] = pq_hasher.finalize().into();

    Ok((ed_seed, pq_seed))
}

/// Compute `SHA-256("bsb-mesh:key-id:v2:" || pk_bytes)`.
pub fn compute_key_id(pk_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_KEY_ID_V2);
    hasher.update(pk_bytes);
    hasher.finalize().into()
}

pub fn compute_key_id_hex(pk_bytes: &[u8]) -> String {
    hex::encode(compute_key_id(pk_bytes))
}

/// Expected raw wire signature length for a suite byte.
pub fn sig_len_for_suite(suite: u8) -> Option<usize> {
    match suite {
        SUITE_HYBRID_44 => Some(SIG_LEN_S1),
        SUITE_HYBRID_87 => Some(SIG_LEN_S2),
        _ => None,
    }
}

/// Expected raw wire public key length for a suite byte.
pub fn pubkey_len_for_suite(suite: u8) -> Option<usize> {
    match suite {
        SUITE_HYBRID_44 => Some(PUBKEY_LEN_S1),
        SUITE_HYBRID_87 => Some(PUBKEY_LEN_S2),
        _ => None,
    }
}

/// Decode and validate shape of a base64url wire public key (`s || ed_pk(32) || pq_pk`).
pub fn decode_pubkey_b64(b64: &str) -> Result<(u8, Vec<u8>), CryptoError> {
    if b64.len() != PUBKEY_B64_LEN_S1 && b64.len() != PUBKEY_B64_LEN_S2 {
        return Err(CryptoError::InvalidKeyLength);
    }
    let bytes = base64url_decode_strict(b64)?;
    let Some(&suite) = bytes.first() else {
        return Err(CryptoError::InvalidKeyLength);
    };
    let expected_len = pubkey_len_for_suite(suite).ok_or(CryptoError::UnsupportedSuite(suite))?;
    if bytes.len() != expected_len {
        return Err(CryptoError::InvalidKeyLength);
    }
    Ok((suite, bytes))
}

/// Decode and validate shape of a base64url wire signature (`ed_sig(64) || pq_sig`).
pub fn decode_sig_b64(b64: &str) -> Result<Vec<u8>, CryptoError> {
    if b64.len() != SIG_B64_LEN_S1 && b64.len() != SIG_B64_LEN_S2 {
        return Err(CryptoError::InvalidSigLength);
    }
    let bytes = base64url_decode_strict(b64)?;
    if bytes.len() != SIG_LEN_S1 && bytes.len() != SIG_LEN_S2 {
        return Err(CryptoError::InvalidSigLength);
    }
    Ok(bytes)
}

#[derive(Clone)]
enum PqSigningKey {
    MlDsa44(Box<MlDsaSigningKey<MlDsa44>>),
    MlDsa87(Box<MlDsaSigningKey<MlDsa87>>),
}

#[derive(Clone)]
pub struct NodeKeyPair {
    master_seed: [u8; 32],
    suite: u8,
    ed_signing: EdSigningKey,
    pq_signing: PqSigningKey,
    pk_bytes: Vec<u8>,
    pk_b64: String,
    key_id_bytes: [u8; 32],
    key_id_hex: String,
}

impl NodeKeyPair {
    /// Generate a fresh Suite-1 (`Ed25519 + ML-DSA-44`) hybrid keypair.
    pub fn generate() -> Self {
        Self::generate_with_suite(SUITE_HYBRID_44).expect("suite 1 is valid")
    }

    /// Generate a fresh Suite-2 (`Ed25519 + ML-DSA-87`) hybrid keypair for a network's genesis key.
    pub fn generate_genesis() -> Self {
        Self::generate_with_suite(SUITE_HYBRID_87).expect("suite 2 is valid")
    }

    pub fn generate_with_suite(suite: u8) -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_master_seed(seed, suite)
    }

    /// Deterministically construct a hybrid keypair from a 32-byte master seed and suite byte (`0x01` or `0x02`).
    pub fn from_master_seed(master_seed: [u8; 32], suite: u8) -> Result<Self, CryptoError> {
        let (ed_seed, pq_seed) = derive_subseeds(&master_seed, suite)?;
        let ed_signing = EdSigningKey::from_bytes(&ed_seed);
        let ed_pk = ed_signing.verifying_key().to_bytes();

        let (pq_signing, pq_pk_vec) = match suite {
            SUITE_HYBRID_44 => {
                let sk = MlDsaSigningKey::<MlDsa44>::from_seed(&pq_seed.into());
                let vk: &MlDsaVerifyingKey<MlDsa44> = sk.as_ref();
                let pk_enc = vk.encode().as_slice().to_vec();
                (PqSigningKey::MlDsa44(Box::new(sk)), pk_enc)
            }
            SUITE_HYBRID_87 => {
                let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&pq_seed.into());
                let vk: &MlDsaVerifyingKey<MlDsa87> = sk.as_ref();
                let pk_enc = vk.encode().as_slice().to_vec();
                (PqSigningKey::MlDsa87(Box::new(sk)), pk_enc)
            }
            other => return Err(CryptoError::UnsupportedSuite(other)),
        };

        let mut pk_bytes = Vec::with_capacity(1 + ED25519_PUBKEY_LEN + pq_pk_vec.len());
        pk_bytes.push(suite);
        pk_bytes.extend_from_slice(&ed_pk);
        pk_bytes.extend_from_slice(&pq_pk_vec);

        let pk_b64 = base64url_encode(&pk_bytes);
        let key_id_bytes = compute_key_id(&pk_bytes);
        let key_id_hex = hex::encode(key_id_bytes);

        Ok(Self {
            master_seed,
            suite,
            ed_signing,
            pq_signing,
            pk_bytes,
            pk_b64,
            key_id_bytes,
            key_id_hex,
        })
    }

    /// Parse a secret key file strictly per `docs/SIGNATURES.md` §2:
    /// Line 1: 64 lowercase hex characters (uppercase refused).
    /// Optional line 2: `suite=2` (absent means suite 1).
    /// Optional single trailing newline.
    pub fn from_secret_file_str(raw: &str) -> Result<Self, CryptoError> {
        let body = raw.strip_suffix('\n').unwrap_or(raw);
        let mut lines = body.split('\n');
        let line1 = lines
            .next()
            .ok_or_else(|| CryptoError::InvalidKeyFormat("empty secret key file".into()))?;
        let seed = parse_hex_32(line1)?;
        let suite = match lines.next() {
            None => SUITE_HYBRID_44,
            Some("suite=2") => SUITE_HYBRID_87,
            Some(other) => {
                return Err(CryptoError::InvalidKeyFormat(format!(
                    "unexpected second line '{other}' (expected 'suite=2' or end of file)"
                )));
            }
        };
        if lines.next().is_some() {
            return Err(CryptoError::InvalidKeyFormat(
                "unexpected trailing lines in secret key file".into(),
            ));
        }
        Self::from_master_seed(seed, suite)
    }

    /// Alias for [`Self::from_secret_file_str`].
    pub fn from_secret_hex(secret_hex: &str) -> Result<Self, CryptoError> {
        Self::from_secret_file_str(secret_hex)
    }

    /// Load an existing secret key from disk (read-only; fails if missing).
    pub fn load(path: &Path) -> Result<Self, CryptoError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_secret_file_str(&raw)
    }

    /// Load an existing key or create a new Suite-1 key (`Ed25519 + ML-DSA-44`).
    pub fn load_or_create(path: &Path) -> Result<Self, CryptoError> {
        if path.exists() {
            Self::load(path)
        } else {
            let kp = Self::generate();
            kp.save_to_file(path)?;
            Ok(kp)
        }
    }

    /// Load an existing key or create a new Suite-2 genesis key (`Ed25519 + ML-DSA-87`).
    pub fn load_or_create_genesis(path: &Path) -> Result<Self, CryptoError> {
        if path.exists() {
            Self::load(path)
        } else {
            let kp = Self::generate_genesis();
            kp.save_to_file(path)?;
            Ok(kp)
        }
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), CryptoError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let contents = if self.suite == SUITE_HYBRID_87 {
            format!("{}\nsuite=2\n", self.secret_hex())
        } else {
            format!("{}\n", self.secret_hex())
        };
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            // Owner-only from the moment the file exists (no window in which it is world-readable).
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)?;
            f.write_all(contents.as_bytes())?;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, contents)?;
        }
        Ok(())
    }

    /// 64 lowercase hex characters of the 32-byte master seed.
    pub fn secret_hex(&self) -> String {
        hex::encode(self.master_seed)
    }

    /// Key ID (`SHA-256("bsb-mesh:key-id:v2:" || pk)` as 64 lowercase hex characters).
    /// This is what every rule, record, and config file means by "a key".
    pub fn pubkey_hex(&self) -> String {
        self.key_id_hex.clone()
    }

    /// Alias for [`Self::pubkey_hex`]: returns this key's 64-char hex key id.
    pub fn key_id(&self) -> &str {
        &self.key_id_hex
    }

    pub fn key_id_bytes(&self) -> [u8; 32] {
        self.key_id_bytes
    }

    /// Wire-encoded public key (`s || ed_pk(32) || pq_pk`) in base64url without padding.
    pub fn public_key_b64(&self) -> &str {
        &self.pk_b64
    }

    /// Raw wire public key bytes (`s || ed_pk(32) || pq_pk`).
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk_bytes
    }

    pub fn suite(&self) -> u8 {
        self.suite
    }

    /// Sign `domain || hash32` with BOTH Ed25519 and ML-DSA (deterministic FIPS 204 Algorithm 2,
    /// empty context) and return base64url (`ed_sig(64) || pq_sig`) without padding.
    pub fn sign_domain(&self, domain: &[u8], hash32: &[u8; 32]) -> Result<String, CryptoError> {
        let mut msg = Vec::with_capacity(domain.len() + 32);
        msg.extend_from_slice(domain);
        msg.extend_from_slice(hash32);

        let ed_sig: EdSignature = ed25519_dalek::Signer::sign(&self.ed_signing, &msg);
        let ed_bytes = ed_sig.to_bytes();

        let mut raw_sig = Vec::with_capacity(
            sig_len_for_suite(self.suite).ok_or(CryptoError::UnsupportedSuite(self.suite))?,
        );
        raw_sig.extend_from_slice(&ed_bytes);

        match &self.pq_signing {
            PqSigningKey::MlDsa44(sk) => {
                let pq_sig = ml_dsa::Signer::try_sign(sk.as_ref(), &msg)
                    .map_err(|_| CryptoError::SigningFailed)?;
                raw_sig.extend_from_slice(pq_sig.encode().as_slice());
            }
            PqSigningKey::MlDsa87(sk) => {
                let pq_sig = ml_dsa::Signer::try_sign(sk.as_ref(), &msg)
                    .map_err(|_| CryptoError::SigningFailed)?;
                raw_sig.extend_from_slice(pq_sig.encode().as_slice());
            }
        }

        Ok(base64url_encode(&raw_sig))
    }
}

/// Check RFC 8032 canonical encoding of an Ed25519 compressed public key `A`:
/// the 255-bit little-endian y-coordinate (with sign bit cleared) must satisfy `y < 2^255 - 19`.
/// (`ed25519-dalek` v2 `VerifyingKey::from_bytes` accepts ZIP-215 non-canonical `y >= p`;
/// this check closes that gap, while `verify_strict` rejects all small-order points including
/// the two `x == 0` torsion points.)
pub fn ed25519_pk_is_canonical(pk: &[u8; 32]) -> bool {
    let top = pk[31] & 0x7f;
    if top < 0x7f {
        return true;
    }
    for i in (1..31).rev() {
        if pk[i] < 0xff {
            return true;
        }
    }
    pk[0] < 0xed
}

/// Step 7 verification: strict RFC 8032 Ed25519 check (`y < p`, canonical `R`, non-small-order `A`
/// and `R`, `S < L`, cofactorless equation). Always run BEFORE ML-DSA verification.
pub fn verify_ed25519_half(
    ed_pk: &[u8; 32],
    domain: &[u8],
    hash32: &[u8; 32],
    ed_sig: &[u8; 64],
) -> Result<(), CryptoError> {
    let mut msg = Vec::with_capacity(domain.len() + 32);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(hash32);
    verify_ed25519_raw(ed_pk, &msg, ed_sig)
}

/// Strict RFC 8032 Ed25519 verification over an arbitrary message slice.
pub fn verify_ed25519_raw(
    ed_pk: &[u8; 32],
    msg: &[u8],
    ed_sig: &[u8; 64],
) -> Result<(), CryptoError> {
    if !ed25519_pk_is_canonical(ed_pk) {
        return Err(CryptoError::VerificationFailed);
    }
    let vk = EdVerifyingKey::from_bytes(ed_pk).map_err(|_| CryptoError::VerificationFailed)?;
    let sig = EdSignature::from_bytes(ed_sig);
    vk.verify_strict(msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

#[derive(Clone)]
enum ParsedPqVerifyingKey {
    MlDsa44(Arc<MlDsaVerifyingKey<MlDsa44>>),
    MlDsa87(Arc<MlDsaVerifyingKey<MlDsa87>>),
}

struct PqKeyLru {
    tick: u64,
    by_key: HashMap<[u8; 32], (u64, ParsedPqVerifyingKey)>,
    by_age: BTreeMap<u64, [u8; 32]>,
    capacity: usize,
}

impl PqKeyLru {
    fn new(capacity: usize) -> Self {
        Self {
            tick: 0,
            by_key: HashMap::new(),
            by_age: BTreeMap::new(),
            capacity: capacity.max(1),
        }
    }

    fn get(&mut self, key_id: &[u8; 32]) -> Option<ParsedPqVerifyingKey> {
        let (old_tick, val) = self.by_key.get_mut(key_id)?;
        self.by_age.remove(old_tick);
        self.tick = self.tick.wrapping_add(1);
        *old_tick = self.tick;
        self.by_age.insert(self.tick, *key_id);
        Some(val.clone())
    }

    fn insert(&mut self, key_id: [u8; 32], val: ParsedPqVerifyingKey) {
        if let Some((old_tick, _)) = self.by_key.remove(&key_id) {
            self.by_age.remove(&old_tick);
        }
        while self.by_key.len() >= self.capacity {
            if let Some((&oldest_tick, &oldest_key)) = self.by_age.iter().next() {
                self.by_age.remove(&oldest_tick);
                self.by_key.remove(&oldest_key);
            } else {
                break;
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.by_key.insert(key_id, (self.tick, val));
        self.by_age.insert(self.tick, key_id);
    }

    fn len(&self) -> usize {
        self.by_key.len()
    }
}

/// Bounded 1,024-entry LRU cache of parsed (matrix-precomputed) ML-DSA verifying keys,
/// keyed by verified `key_id`. Never populated before `compute_key_id(pk) == key_id`.
pub struct PqKeyCache {
    inner: Mutex<PqKeyLru>,
}

impl PqKeyCache {
    pub fn new() -> Self {
        Self::with_capacity(PQ_KEY_CACHE_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(PqKeyLru::new(capacity)),
        }
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, key_id: &[u8; 32]) -> Option<ParsedPqVerifyingKey> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key_id)
    }

    fn insert(&self, key_id: [u8; 32], val: ParsedPqVerifyingKey) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key_id, val);
    }
}

impl Default for PqKeyCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome of the ML-DSA verification half (Step 8).
/// A caught panic inside the ML-DSA crate is `LibraryFault` (declined + alarm, never penalizes a peer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlDsaVerifyOutcome {
    Valid,
    Invalid,
    LibraryFault(String),
}

pub fn format_panic_payload(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Run a closure that returns `bool` (`true` = valid, `false` = invalid) inside `catch_unwind`,
/// turning any unexpected panic into [`MlDsaVerifyOutcome::LibraryFault`].
pub fn run_mldsa_catching_panic<F: FnOnce() -> bool>(f: F) -> MlDsaVerifyOutcome {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(true) => MlDsaVerifyOutcome::Valid,
        Ok(false) => MlDsaVerifyOutcome::Invalid,
        Err(payload) => MlDsaVerifyOutcome::LibraryFault(format_panic_payload(&*payload)),
    }
}

/// Verify an ML-DSA signature over an arbitrary message without touching any cache (used by
/// direct vector/Wycheproof tests). Exact FIPS 204 Algorithm 3 with empty context.
pub fn verify_mldsa_raw_catching_panic(
    suite: u8,
    pq_pk_bytes: &[u8],
    msg: &[u8],
    pq_sig_bytes: &[u8],
) -> MlDsaVerifyOutcome {
    run_mldsa_catching_panic(|| match suite {
        SUITE_HYBRID_44 => {
            let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa44>::try_from(pq_pk_bytes) else {
                return false;
            };
            let Ok(sig) = MlDsaSignature::<MlDsa44>::try_from(pq_sig_bytes) else {
                return false;
            };
            let vk = MlDsaVerifyingKey::<MlDsa44>::decode(&enc_vk);
            ml_dsa::Verifier::verify(&vk, msg, &sig).is_ok()
        }
        SUITE_HYBRID_87 => {
            let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa87>::try_from(pq_pk_bytes) else {
                return false;
            };
            let Ok(sig) = MlDsaSignature::<MlDsa87>::try_from(pq_sig_bytes) else {
                return false;
            };
            let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&enc_vk);
            ml_dsa::Verifier::verify(&vk, msg, &sig).is_ok()
        }
        _ => false,
    })
}

/// Step 8 verification: verify ML-DSA half using the bounded 1,024-entry LRU of precomputed keys
/// wrapped in `catch_unwind`. Callers MUST verify `compute_key_id(pk) == key_id` and
/// `verify_ed25519_half(...)` BEFORE calling this function.
pub fn verify_mldsa_half_catching_panic(
    cache: &PqKeyCache,
    key_id: &[u8; 32],
    suite: u8,
    pq_pk_bytes: &[u8],
    domain: &[u8],
    hash32: &[u8; 32],
    pq_sig_bytes: &[u8],
) -> MlDsaVerifyOutcome {
    let mut msg = Vec::with_capacity(domain.len() + 32);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(hash32);

    run_mldsa_catching_panic(|| {
        let cached = cache.get(key_id);
        match suite {
            SUITE_HYBRID_44 => {
                let Ok(sig) = MlDsaSignature::<MlDsa44>::try_from(pq_sig_bytes) else {
                    return false;
                };
                let vk = match cached {
                    Some(ParsedPqVerifyingKey::MlDsa44(vk)) => vk,
                    _ => {
                        let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa44>::try_from(pq_pk_bytes)
                        else {
                            return false;
                        };
                        let parsed = Arc::new(MlDsaVerifyingKey::<MlDsa44>::decode(&enc_vk));
                        cache.insert(*key_id, ParsedPqVerifyingKey::MlDsa44(parsed.clone()));
                        parsed
                    }
                };
                ml_dsa::Verifier::verify(vk.as_ref(), &msg, &sig).is_ok()
            }
            SUITE_HYBRID_87 => {
                let Ok(sig) = MlDsaSignature::<MlDsa87>::try_from(pq_sig_bytes) else {
                    return false;
                };
                let vk = match cached {
                    Some(ParsedPqVerifyingKey::MlDsa87(vk)) => vk,
                    _ => {
                        let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa87>::try_from(pq_pk_bytes)
                        else {
                            return false;
                        };
                        let parsed = Arc::new(MlDsaVerifyingKey::<MlDsa87>::decode(&enc_vk));
                        cache.insert(*key_id, ParsedPqVerifyingKey::MlDsa87(parsed.clone()));
                        parsed
                    }
                };
                ml_dsa::Verifier::verify(vk.as_ref(), &msg, &sig).is_ok()
            }
            _ => false,
        }
    })
}

/// Standalone hybrid verification of `(pk_b64, expected_key_id_hex, domain, hash32, sig_b64)`.
/// Enforces key-id match, suite/length match, Ed25519 first, then ML-DSA inside `catch_unwind`.
pub fn verify_hybrid_signature(
    pk_b64: &str,
    expected_key_id_hex: &str,
    domain: &[u8],
    hash32: &[u8; 32],
    sig_b64: &str,
) -> Result<(), CryptoError> {
    let expected_id = parse_hex_32(expected_key_id_hex)?;
    let (suite, pk_bytes) = decode_pubkey_b64(pk_b64)?;
    if compute_key_id(&pk_bytes) != expected_id {
        return Err(CryptoError::KeyIdMismatch);
    }
    let sig_bytes = decode_sig_b64(sig_b64)?;
    if Some(sig_bytes.len()) != sig_len_for_suite(suite) {
        return Err(CryptoError::InvalidSigLength);
    }
    let ed_pk: &[u8; 32] = pk_bytes[1..1 + ED25519_PUBKEY_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let ed_sig: &[u8; 64] = sig_bytes[..ED25519_SIG_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidSigLength)?;
    verify_ed25519_half(ed_pk, domain, hash32, ed_sig)?;

    let mut msg = Vec::with_capacity(domain.len() + 32);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(hash32);
    match verify_mldsa_raw_catching_panic(
        suite,
        &pk_bytes[1 + ED25519_PUBKEY_LEN..],
        &msg,
        &sig_bytes[ED25519_SIG_LEN..],
    ) {
        MlDsaVerifyOutcome::Valid => Ok(()),
        MlDsaVerifyOutcome::Invalid => Err(CryptoError::VerificationFailed),
        MlDsaVerifyOutcome::LibraryFault(e) => Err(CryptoError::LibraryFault(e)),
    }
}

pub fn parse_hex_32(s: &str) -> Result<[u8; 32], CryptoError> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CryptoError::InvalidHex(
            "must be 64-char lowercase hex".to_string(),
        ));
    }
    let bytes = hex::decode(s).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)
}

pub fn parse_hex_64(s: &str) -> Result<[u8; 64], CryptoError> {
    if s.len() != 128 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CryptoError::InvalidHex(
            "must be 128-char lowercase hex".to_string(),
        ));
    }
    let bytes = hex::decode(s).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSigLength)
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Standard RFC 2104 HMAC-SHA256 using a 32-byte secret key (zero extra crate dependencies).
pub fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Constant-time 32-byte equality check (prevents timing leaks on HMAC tag verification).
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn video_id_sha256_hex(video_id: &str) -> String {
    sha256_hex(video_id.as_bytes())
}

/// Mainline SponsorBlock / BilibiliSponsorBlock compatible `getHash(value, times = 5000)`:
/// iteratively hashes the lowercase hex digest string `times` times with SHA-256 (unsalted).
/// Matches `BilibiliSponsorBlock/server/src/utils/HashCacheUtil.ts` and `database.zip` `userID` 1:1.
pub fn bsb_iterated_hash(value: &str, times: usize) -> String {
    if times == 0 {
        return String::new();
    }
    let mut cur = sha256_hex(value.as_bytes());
    for _ in 1..times {
        cur = sha256_hex(cur.as_bytes());
    }
    cur
}

pub fn bsb_public_user_id(private_user_id: &str) -> String {
    bsb_iterated_hash(private_user_id, 5000)
}

/// Check whether `ip` matches any exact IP or CIDR entry (e.g. `"127.0.0.1"`, `"10.0.0.0/8"`, `"::1/128"`).
pub fn ip_matches_trusted_proxies(ip: IpAddr, proxies: &[String]) -> bool {
    let norm_ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        other => other,
    };
    for raw in proxies {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((addr_s, prefix_s)) = entry.split_once('/') {
            let (Ok(net_ip), Ok(prefix)) = (addr_s.parse::<IpAddr>(), prefix_s.parse::<u32>())
            else {
                continue;
            };
            match (norm_ip, net_ip) {
                (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    if (u32::from(a) & mask) == (u32::from(b) & mask) {
                        return true;
                    }
                }
                (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0u128
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    if (u128::from(a) & mask) == (u128::from(b) & mask) {
                        return true;
                    }
                }
                _ => {}
            }
        } else if let Ok(exact) = entry.parse::<IpAddr>() {
            let norm_exact = match exact {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(exact),
                other => other,
            };
            if norm_ip == norm_exact {
                return true;
            }
        }
    }
    false
}

pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut zeros = 0u32;
    for &b in hash {
        if b == 0 {
            zeros += 8;
        } else {
            zeros += b.leading_zeros();
            break;
        }
    }
    zeros
}

/// Proof of work: the first nonce, counting from 0, whose canonical text `text(nonce)` hashes
/// (SHA-256) to at least `min_bits` leading zero bits, and that hash.
///
/// The text of one record differs between nonces only in the nonce's own decimal digits: it is one
/// integer member of a canonical JSON object. So the text is made just for nonces 0 and 1, which
/// shows where those digits sit. What comes before them is fed into SHA-256 once; each round then
/// hashes only the digits and what follows them, on top of a copy of that state. The nonce and hash
/// are the ones hashing every whole text would give (`mine_pow_matches_the_plain_way`): the
/// winner's whole text is made and hashed once more to be sure, and a text of any other shape is
/// hashed whole every round.
pub fn mine_pow<E>(
    text: impl Fn(u64) -> Result<String, E>,
    min_bits: u32,
) -> Result<(u64, [u8; 32]), E> {
    let zero = text(0)?;
    let zero_hash = sha256_bytes(zero.as_bytes());
    if leading_zero_bits(&zero_hash) >= min_bits {
        return Ok((0, zero_hash));
    }
    let one = text(1)?;
    if let Some((before, after)) = nonce_slot(zero.as_bytes(), one.as_bytes()) {
        let mut base = Sha256::new();
        base.update(before);
        let mut digits = [0u8; 20];
        let mut nonce: u64 = 1;
        while nonce != 0 {
            let mut hasher = base.clone();
            hasher.update(decimal_digits(nonce, &mut digits));
            hasher.update(after);
            let hash: [u8; 32] = hasher.finalize().into();
            if leading_zero_bits(&hash) >= min_bits {
                if sha256_bytes(text(nonce)?.as_bytes()) == hash {
                    return Ok((nonce, hash));
                }
                break;
            }
            nonce = nonce.wrapping_add(1);
        }
    }
    // The plain way: every round's text made and hashed whole.
    let mut nonce: u64 = 0;
    loop {
        let hash = sha256_bytes(text(nonce)?.as_bytes());
        if leading_zero_bits(&hash) >= min_bits {
            return Ok((nonce, hash));
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Where the nonce's digits sit, from the texts for nonces 0 and 1: what comes before and after
/// them. `None` if the texts differ in anything else, or the digit is part of a longer number.
fn nonce_slot<'a>(zero: &'a [u8], one: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    if zero.len() != one.len() {
        return None;
    }
    let at = zero.iter().zip(one).position(|(a, b)| a != b)?;
    let isolated = (at == 0 || !zero[at - 1].is_ascii_digit())
        && !zero.get(at + 1).is_some_and(u8::is_ascii_digit);
    (zero[at] == b'0' && one[at] == b'1' && zero[at + 1..] == one[at + 1..] && isolated)
        .then(|| (&zero[..at], &zero[at + 1..]))
}

/// `n` in decimal, as canonical JSON writes it, without an allocation.
fn decimal_digits(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[at..];
        }
    }
}

/// Strict zero-float RFC 8785 (JCS) canonical JSON serializer.
/// Rejects any non-integer JSON number to prevent cross-language float serialization drift.
pub fn canonical_json(value: &Value) -> Result<String, CryptoError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), CryptoError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(CryptoError::FloatForbidden);
            }
        }
        Value::String(s) => {
            let escaped = serde_json::to_string(s).expect("string serialization cannot fail");
            out.push_str(&escaped);
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785: sort keys by UTF-16 code units
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let escaped = serde_json::to_string(k).expect("key serialization cannot fail");
                out.push_str(&escaped);
                out.push(':');
                write_canonical(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_and_rejects_floats() {
        let v = json!({"b": 1, "a": {"d": true, "c": "hi"}});
        assert_eq!(
            canonical_json(&v).unwrap(),
            r#"{"a":{"c":"hi","d":true},"b":1}"#
        );

        let f = json!({"start": 177.5});
        assert!(matches!(canonical_json(&f), Err(CryptoError::FloatForbidden)));
    }

    #[test]
    fn base64url_round_trip_and_strict_rejection() {
        for len in [0, 1, 2, 3, 4, 5, 1345, 2484, 2625, 4691] {
            let raw: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let enc = base64url_encode(&raw);
            assert!(!enc.contains('='));
            assert!(!enc.contains('+'));
            assert!(!enc.contains('/'));
            assert_eq!(base64url_decode_strict(&enc).unwrap(), raw);
        }
        // Padding, standard base64 chars, whitespace, mod-4==1 all refused.
        assert!(base64url_decode_strict("AA==").is_err());
        assert!(base64url_decode_strict("ab+c").is_err());
        assert!(base64url_decode_strict("ab/c").is_err());
        assert!(base64url_decode_strict("A").is_err());
        assert!(base64url_decode_strict("AAAA ").is_err());
        // Non-zero trailing pad bits refused: "AB" encodes 1 byte with trailing low nibble 0x1.
        assert!(base64url_decode_strict("AA").is_ok());
        assert!(base64url_decode_strict("AB").is_err());
        // 3-char block with non-zero lower 2 bits refused ("AAB" has 1 in bottom 2 bits).
        assert!(base64url_decode_strict("AAA").is_ok());
        assert!(base64url_decode_strict("AAB").is_err());
    }

    #[test]
    fn hybrid_suites_sign_verify_and_key_file_strictness() {
        for suite in [SUITE_HYBRID_44, SUITE_HYBRID_87] {
            let seed = [0x42u8; 32];
            let kp = NodeKeyPair::from_master_seed(seed, suite).unwrap();
            assert_eq!(kp.suite(), suite);
            assert_eq!(kp.pubkey_hex(), kp.key_id());
            assert_eq!(kp.pubkey_hex().len(), 64);
            let expected_pk_len = if suite == SUITE_HYBRID_44 {
                PUBKEY_B64_LEN_S1
            } else {
                PUBKEY_B64_LEN_S2
            };
            assert_eq!(kp.public_key_b64().len(), expected_pk_len);

            let h = sha256_bytes(b"hello hybrid");
            let sig = kp.sign_domain(DOMAIN_EVENT_V2, &h).unwrap();
            let expected_sig_len = if suite == SUITE_HYBRID_44 {
                SIG_B64_LEN_S1
            } else {
                SIG_B64_LEN_S2
            };
            assert_eq!(sig.len(), expected_sig_len);

            // Deterministic signing
            assert_eq!(sig, kp.sign_domain(DOMAIN_EVENT_V2, &h).unwrap());

            // Valid verification
            verify_hybrid_signature(kp.public_key_b64(), kp.key_id(), DOMAIN_EVENT_V2, &h, &sig)
                .unwrap();

            // Wrong domain fails
            assert!(verify_hybrid_signature(
                kp.public_key_b64(),
                kp.key_id(),
                DOMAIN_STATS_ROLLUP_V3,
                &h,
                &sig,
            )
            .is_err());

            // Corrupt Ed25519 half only -> fails
            let mut raw = base64url_decode_strict(&sig).unwrap();
            raw[0] ^= 0x01;
            let bad_ed = base64url_encode(&raw);
            assert!(verify_hybrid_signature(
                kp.public_key_b64(),
                kp.key_id(),
                DOMAIN_EVENT_V2,
                &h,
                &bad_ed,
            )
            .is_err());

            // Corrupt ML-DSA half only -> fails
            let mut raw = base64url_decode_strict(&sig).unwrap();
            raw[ED25519_SIG_LEN + 10] ^= 0x01;
            let bad_pq = base64url_encode(&raw);
            assert!(verify_hybrid_signature(
                kp.public_key_b64(),
                kp.key_id(),
                DOMAIN_EVENT_V2,
                &h,
                &bad_pq,
            )
            .is_err());
        }

        // Secret file parsing strictness
        let seed_hex = "ab".repeat(32);
        let s1 = NodeKeyPair::from_secret_file_str(&seed_hex).unwrap();
        assert_eq!(s1.suite(), SUITE_HYBRID_44);
        let s1_nl = NodeKeyPair::from_secret_file_str(&format!("{seed_hex}\n")).unwrap();
        assert_eq!(s1_nl.key_id(), s1.key_id());
        let s2 = NodeKeyPair::from_secret_file_str(&format!("{seed_hex}\nsuite=2\n")).unwrap();
        assert_eq!(s2.suite(), SUITE_HYBRID_87);
        assert_ne!(s1.key_id(), s2.key_id());
        // Uppercase, trailing spaces, unknown suite line, extra lines all refused.
        assert!(NodeKeyPair::from_secret_file_str(&"AB".repeat(32)).is_err());
        assert!(NodeKeyPair::from_secret_file_str(&format!(" {seed_hex}")).is_err());
        assert!(NodeKeyPair::from_secret_file_str(&format!("{seed_hex}\nsuite=1\n")).is_err());
        assert!(NodeKeyPair::from_secret_file_str(&format!("{seed_hex}\nsuite=2\nextra\n")).is_err());
    }

    #[test]
    fn pq_key_cache_enforces_lru_bound_and_panic_catch() {
        let cache = PqKeyCache::with_capacity(2);
        let k1 = NodeKeyPair::from_master_seed([1u8; 32], SUITE_HYBRID_44).unwrap();
        let k2 = NodeKeyPair::from_master_seed([2u8; 32], SUITE_HYBRID_44).unwrap();
        let k3 = NodeKeyPair::from_master_seed([3u8; 32], SUITE_HYBRID_44).unwrap();
        let h = sha256_bytes(b"cache");

        for k in [&k1, &k2, &k3] {
            let sig = base64url_decode_strict(&k.sign_domain(DOMAIN_EVENT_V2, &h).unwrap()).unwrap();
            let out = verify_mldsa_half_catching_panic(
                &cache,
                &k.key_id_bytes(),
                k.suite(),
                &k.public_key_bytes()[1 + ED25519_PUBKEY_LEN..],
                DOMAIN_EVENT_V2,
                &h,
                &sig[ED25519_SIG_LEN..],
            );
            assert_eq!(out, MlDsaVerifyOutcome::Valid);
        }
        assert_eq!(cache.len(), 2);

        // Caught panic becomes LibraryFault, never unwinds out.
        let fault = run_mldsa_catching_panic(|| panic!("simulated ml-dsa bug"));
        assert_eq!(
            fault,
            MlDsaVerifyOutcome::LibraryFault("simulated ml-dsa bug".into())
        );
    }

    #[test]
    fn ed25519_canonical_pk_check_rejects_y_ge_p() {
        // p = 2^255 - 19 = [0xed, 0xff, ..., 0xff, 0x7f]
        let mut p_bytes = [0xffu8; 32];
        p_bytes[0] = 0xed;
        p_bytes[31] = 0x7f;
        assert!(!ed25519_pk_is_canonical(&p_bytes));
        // p + 1 with sign bit set
        let mut p_plus_1 = p_bytes;
        p_plus_1[0] = 0xee;
        p_plus_1[31] = 0xff;
        assert!(!ed25519_pk_is_canonical(&p_plus_1));
        // p - 1 is canonical (< p)
        let mut p_minus_1 = p_bytes;
        p_minus_1[0] = 0xec;
        assert!(ed25519_pk_is_canonical(&p_minus_1));
    }

    #[test]
    fn leading_zero_bits_works() {
        let mut h = [0u8; 32];
        h[0] = 0x00;
        h[1] = 0x00;
        h[2] = 0x3f; // 0011_1111 -> 2 leading zeros -> total 18
        assert_eq!(leading_zero_bits(&h), 18);
    }

    /// The way proof of work was done before `mine_pow`: every round's text made and hashed whole.
    fn mine_plain(text: impl Fn(u64) -> String, min_bits: u32) -> (u64, [u8; 32]) {
        let mut nonce = 0u64;
        loop {
            let hash = sha256_bytes(text(nonce).as_bytes());
            if leading_zero_bits(&hash) >= min_bits {
                return (nonce, hash);
            }
            nonce += 1;
        }
    }

    #[test]
    fn mine_pow_matches_the_plain_way() {
        let ok = |s: String| Ok::<String, CryptoError>(s);
        // Records as the protocol makes them: the nonce one member of a canonical object, among
        // members and payloads that hold digits, the word "pow_nonce" and escapes of their own.
        let payloads = [
            json!({}),
            json!({ "video_id": "BV1xx411c7mD", "start_ms": 1000, "end_ms": 20000 }),
            json!({ "note": "\"pow_nonce\":0 10 01", "list": [0, 1, 10, -1], "deep": { "pow_nonce": 7 } }),
            json!({ "text": "长一点的说明 ".repeat(40), "n": u64::MAX }),
        ];
        for (i, payload) in payloads.iter().enumerate() {
            let make = |nonce: u64| {
                canonical_json(&json!({
                    "v": 2, "kind": "segment.submit", "author": "ab".repeat(32),
                    "created_at": 1_766_000_000_000u64 + i as u64, "payload": payload,
                    "pow_nonce": nonce,
                }))
                .unwrap()
            };
            for bits in [0, 1, 4, 8, 11] {
                let fast = mine_pow(|n| ok(make(n)), bits).unwrap();
                assert_eq!(fast, mine_plain(make, bits), "payload {i}, {bits} bits");
                assert_eq!(fast.1, sha256_bytes(make(fast.0).as_bytes()));
            }
        }
        // The nonce where a sort puts it: first, last, alone.
        for make in [
            (|n: u64| canonical_json(&json!({ "a": 1, "pow_nonce": n })).unwrap()) as fn(u64) -> String,
            |n| canonical_json(&json!({ "pow_nonce": n, "z": "0" })).unwrap(),
            |n| canonical_json(&json!({ "pow_nonce": n })).unwrap(),
            // A nonce written as a string.
            |n| canonical_json(&json!({ "nonce": n.to_string(), "x": [1] })).unwrap(),
            // Shapes the shortcut does not take: the plain way, with the same result.
            |n| format!("{n}-{n}"),
            |n| format!("x{}", n * 10),
            |n| format!("{}{}", n, n + 1),
        ] {
            assert_eq!(mine_pow(|n| ok(make(n)), 9).unwrap(), mine_plain(make, 9));
        }
        // Digits as canonical JSON writes them.
        let mut buf = [0u8; 20];
        for n in [0, 1, 9, 10, 99, 100, 1_234_567_890, u64::MAX] {
            assert_eq!(decimal_digits(n, &mut buf), n.to_string().as_bytes());
        }
        // An error of the text is handed on.
        assert!(mine_pow(|_| Err::<String, _>("no"), 3).is_err());
    }

    #[test]
    fn bsb_public_user_id_matches_iterated_sha256() {
        let once = sha256_hex(b"test-user");
        let twice = sha256_hex(once.as_bytes());
        assert_eq!(bsb_iterated_hash("test-user", 1), once);
        assert_eq!(bsb_iterated_hash("test-user", 2), twice);
        assert_eq!(bsb_public_user_id("test-user").len(), 64);
    }

    #[test]
    fn trusted_proxy_cidr_matching_works() {
        let proxies = vec!["127.0.0.1".into(), "10.0.0.0/8".into(), "::1/128".into()];
        assert!(ip_matches_trusted_proxies(
            "127.0.0.1".parse().unwrap(),
            &proxies
        ));
        assert!(ip_matches_trusted_proxies(
            "::ffff:127.0.0.1".parse().unwrap(),
            &proxies
        ));
        assert!(ip_matches_trusted_proxies(
            "10.23.45.67".parse().unwrap(),
            &proxies
        ));
        assert!(!ip_matches_trusted_proxies(
            "203.0.113.5".parse().unwrap(),
            &proxies
        ));
        assert!(!ip_matches_trusted_proxies(
            "127.0.0.1".parse().unwrap(),
            &[]
        ));
    }
}
