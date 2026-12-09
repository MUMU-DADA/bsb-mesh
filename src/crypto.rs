use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde_json::Value;
use sha2::{Digest, Sha256};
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

    pub fn load_or_create(path: &Path) -> Result<Self, CryptoError> {
        if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            Self::from_secret_hex(&raw)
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
        std::fs::write(path, format!("{}\n", self.secret_hex()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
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
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Batch verify multiple domain-separated signatures. Returns true only if every signature is valid.
pub fn verify_domain_batch(
    domain: &[u8],
    items: &[([u8; 32], [u8; 32], [u8; 64])], // (pubkey, hash32, sig)
) -> Result<(), CryptoError> {
    if items.is_empty() {
        return Ok(());
    }
    if items.len() == 1 {
        let (pk, h, sig) = &items[0];
        let vk = VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::VerificationFailed)?;
        let s = Signature::from_bytes(sig);
        let mut msg = Vec::with_capacity(domain.len() + 32);
        msg.extend_from_slice(domain);
        msg.extend_from_slice(h);
        return vk
            .verify(&msg, &s)
            .map_err(|_| CryptoError::VerificationFailed);
    }

    let mut owned_msgs: Vec<Vec<u8>> = Vec::with_capacity(items.len());
    let mut keys: Vec<VerifyingKey> = Vec::with_capacity(items.len());
    let mut sigs: Vec<Signature> = Vec::with_capacity(items.len());
    for (pk, h, sig) in items {
        let vk = VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::VerificationFailed)?;
        let mut msg = Vec::with_capacity(domain.len() + 32);
        msg.extend_from_slice(domain);
        msg.extend_from_slice(h);
        owned_msgs.push(msg);
        keys.push(vk);
        sigs.push(Signature::from_bytes(sig));
    }
    let msg_slices: Vec<&[u8]> = owned_msgs.iter().map(|m| m.as_slice()).collect();
    ed25519_dalek::verify_batch(&msg_slices, &sigs, &keys)
        .map_err(|_| CryptoError::VerificationFailed)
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
}
