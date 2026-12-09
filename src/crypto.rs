use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;

pub const DOMAIN_EVENT_V1: &[u8] = b"bsb-mesh:event:v1:";
pub const DOMAIN_TRUST_LIST_V1: &[u8] = b"bsb-mesh:trust-list:v1:";
pub const DOMAIN_STATS_ROLLUP_V1: &[u8] = b"bsb-mesh:stats-rollup:v1:";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("floating-point values are forbidden in bsb-mesh canonical protocol JSON")]
    FloatForbidden,
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid key length (expected 32 bytes)")]
    InvalidKeyLength,
    #[error("invalid signature length (expected 64 bytes)")]
    InvalidSigLength,
    #[error("ed25519 verification failed")]
    VerificationFailed,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone)]
pub struct NodeKeyPair {
    signing: SigningKey,
}

impl NodeKeyPair {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self { signing }
    }

    pub fn from_secret_hex(secret_hex: &str) -> Result<Self, CryptoError> {
        let bytes = hex::decode(secret_hex.trim())
            .map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        Ok(Self {
            signing: SigningKey::from_bytes(&arr),
        })
    }

    /// Load an existing secret key from disk (read-only; fails if missing instead of silently creating a new key).
    pub fn load(path: &Path) -> Result<Self, CryptoError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_secret_hex(&raw)
    }

    pub fn load_or_create(path: &Path) -> Result<Self, CryptoError> {
        if path.exists() {
            Self::load(path)
        } else {
            let kp = Self::generate();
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
        let contents = format!("{}\n", self.secret_hex());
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

    pub fn secret_hex(&self) -> String {
        hex::encode(self.signing.to_bytes())
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    pub fn sign_domain(&self, domain: &[u8], hash32: &[u8; 32]) -> String {
        let mut msg = Vec::with_capacity(domain.len() + 32);
        msg.extend_from_slice(domain);
        msg.extend_from_slice(hash32);
        let sig: Signature = self.signing.sign(&msg);
        hex::encode(sig.to_bytes())
    }
}

/// Strict Ed25519 domain-separated verification (`verify_strict`), rejecting small-order
/// torsion points and weak public keys so single-item and batch verification share 100% identical consensus rules.
pub fn verify_domain_signature(
    pubkey_hex: &str,
    domain: &[u8],
    hash32: &[u8; 32],
    sig_hex: &str,
) -> Result<(), CryptoError> {
    let pk_bytes = parse_hex_32(pubkey_hex)?;
    let sig_bytes = parse_hex_64(sig_hex)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| CryptoError::VerificationFailed)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::with_capacity(domain.len() + 32);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(hash32);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Strictly verify a batch of domain-separated Ed25519 signatures using uniform `verify_strict`
/// semantics (eliminates cofactor-8 discrepancy between `verify` and `verify_batch` across peers).
pub fn verify_domain_batch(
    domain: &[u8],
    items: &[([u8; 32], [u8; 32], [u8; 64])], // (pubkey, hash32, sig)
) -> Result<(), CryptoError> {
    if items.is_empty() {
        return Ok(());
    }
    let mut msg = Vec::with_capacity(domain.len() + 32);
    for (pk, h, sig) in items {
        let vk = VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::VerificationFailed)?;
        let s = Signature::from_bytes(sig);
        msg.clear();
        msg.extend_from_slice(domain);
        msg.extend_from_slice(h);
        vk.verify_strict(&msg, &s)
            .map_err(|_| CryptoError::VerificationFailed)?;
    }
    Ok(())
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
            let (Ok(net_ip), Ok(prefix)) = (addr_s.parse::<IpAddr>(), prefix_s.parse::<u32>()) else {
                continue;
            };
            match (norm_ip, net_ip) {
                (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                    let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
                    if (u32::from(a) & mask) == (u32::from(b) & mask) {
                        return true;
                    }
                }
                (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                    let mask = if prefix == 0 { 0u128 } else { !0u128 << (128 - prefix) };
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
        assert_eq!(canonical_json(&v).unwrap(), r#"{"a":{"c":"hi","d":true},"b":1}"#);

        let f = json!({"start": 177.5});
        assert!(matches!(canonical_json(&f), Err(CryptoError::FloatForbidden)));
    }

    #[test]
    fn domain_sign_and_batch_verify() {
        let kp1 = NodeKeyPair::generate();
        let kp2 = NodeKeyPair::generate();
        let h1 = sha256_bytes(b"hello");
        let h2 = sha256_bytes(b"world");
        let s1 = kp1.sign_domain(DOMAIN_EVENT_V1, &h1);
        let s2 = kp2.sign_domain(DOMAIN_EVENT_V1, &h2);

        verify_domain_signature(&kp1.pubkey_hex(), DOMAIN_EVENT_V1, &h1, &s1).unwrap();
        // Wrong domain must fail
        assert!(verify_domain_signature(&kp1.pubkey_hex(), DOMAIN_TRUST_LIST_V1, &h1, &s1).is_err());

        let batch = vec![
            (parse_hex_32(&kp1.pubkey_hex()).unwrap(), h1, parse_hex_64(&s1).unwrap()),
            (parse_hex_32(&kp2.pubkey_hex()).unwrap(), h2, parse_hex_64(&s2).unwrap()),
        ];
        verify_domain_batch(DOMAIN_EVENT_V1, &batch).unwrap();

        // Tamper one bit -> batch fails
        let mut bad = batch.clone();
        bad[1].2[0] ^= 0x01;
        assert!(verify_domain_batch(DOMAIN_EVENT_V1, &bad).is_err());
    }

    #[test]
    fn leading_zero_bits_works() {
        let mut h = [0u8; 32];
        h[0] = 0x00;
        h[1] = 0x00;
        h[2] = 0x3f; // 0011_1111 -> 2 leading zeros -> total 18
        assert_eq!(leading_zero_bits(&h), 18);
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
        assert!(ip_matches_trusted_proxies("127.0.0.1".parse().unwrap(), &proxies));
        assert!(ip_matches_trusted_proxies("::ffff:127.0.0.1".parse().unwrap(), &proxies));
        assert!(ip_matches_trusted_proxies("10.23.45.67".parse().unwrap(), &proxies));
        assert!(!ip_matches_trusted_proxies("203.0.113.5".parse().unwrap(), &proxies));
        assert!(!ip_matches_trusted_proxies("127.0.0.1".parse().unwrap(), &[]));
    }
}
