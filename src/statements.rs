//! Signed statements: what a key says about itself or, for anchor nodes, to everybody.
//!
//! One small record type carries every presentation feature that is not part of the network's
//! results: a short introduction (`bio`), a pixel picture (`avatar`), switching one's own key off
//! (`account`), the address a node serves clients at (`service`), announcements (`announcement`)
//! and hiding introductions and pictures that break the rules (`hide`).
//!
//! What keeps this apart from the records that are counted:
//! - A statement NEVER enters votes, segments, the anchor list, bans or the totals of the
//!   statistics. Nodes that do not know the record type compute the same results, so adding a kind
//!   needs no rules upgrade.
//! - One row per `(kind, signer)`: the highest `(rev, updated_at, hash)` stays. Whether a row is
//!   stored never depends on who the signer is at that moment (an anchor node, banned, ...): that
//!   is asked when it is shown. So nodes end up with the same rows in whatever order they came.
//! - The network id is signed along, so a statement cannot be carried over to another network.
//!
//! A kind or version this software does not know is skipped, not an error: it is somebody newer.

use crate::crypto::{
    base64url_decode_strict, canonical_json, decode_sig_b64, leading_zero_bits, mine_pow, sha256_bytes, verify_hybrid_signature,
    NodeKeyPair, DOMAIN_STATEMENT_V1,
};
use crate::protocol::{ProtocolError, MAX_FUTURE_SKEW_MS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use url::Url;

pub const STATEMENT_FORMAT_VERSION: u32 = 1;
/// Highest revision. (With one row per key and kind there is no need for more.)
pub const MAX_STATEMENT_REV: u32 = 1_000_000;
pub const MAX_BIO_CHARS: usize = 160;
pub const MAX_ANNOUNCEMENT_TITLE_CHARS: usize = 80;
pub const MAX_ANNOUNCEMENT_TEXT_CHARS: usize = 1_000;
pub const MAX_ANNOUNCEMENT_DAYS: u64 = 30;
pub const MAX_LINK_BYTES: usize = 300;
/// The longest contact: an e-mail address (RFC 5321) or an `https://` page up to [`MAX_LINK_BYTES`].
pub const MAX_EMAIL_BYTES: usize = 254;
pub const MAX_HIDDEN_KEYS: usize = 100;
/// A picture is `AVATAR_SIDE` x `AVATAR_SIDE` pixels in 16 colours of its own choice.
pub const AVATAR_SIDE: usize = 32;
const AVATAR_PALETTE_HEX: usize = 16 * 3;
const AVATAR_PIXEL_BYTES: usize = AVATAR_SIDE * AVATAR_SIDE / 2;
/// A node repeats its `service` statement well before others stop believing it.
pub const SERVICE_RENEW_MS: u64 = 10 * 86_400_000;
pub const SERVICE_STALE_MS: u64 = 45 * 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StatementKind {
    Bio,
    Avatar,
    Account,
    Service,
    Announcement,
    Hide,
    Contact,
}

impl StatementKind {
    pub const ALL: [StatementKind; 7] = [
        Self::Bio,
        Self::Avatar,
        Self::Account,
        Self::Service,
        Self::Announcement,
        Self::Hide,
        Self::Contact,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bio => "bio",
            Self::Avatar => "avatar",
            Self::Account => "account",
            Self::Service => "service",
            Self::Announcement => "announcement",
            Self::Hide => "hide",
            Self::Contact => "contact",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnnouncementLevel {
    Info,
    Maintenance,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BioBody {
    /// Empty: no introduction (any more).
    pub text: String,
}

/// A picture as plain numbers: nothing to decode but colour indices, and no link to anywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvatarBody {
    /// 16 colours of 3 hex digits each (`rgb`, as in CSS `#rgb`). Both fields empty: no picture.
    pub palette: String,
    /// base64url of 512 bytes: 4 bits per pixel, row by row, the left pixel in the high bits.
    pub pixels: String,
}

impl AvatarBody {
    pub fn none() -> Self {
        AvatarBody { palette: String::new(), pixels: String::new() }
    }

    /// The colour number of every pixel, or `None` if this is not a picture.
    pub fn indices(&self) -> Option<Vec<u8>> {
        let palette_ok = self.palette.len() == AVATAR_PALETTE_HEX
            && self.palette.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let bytes = base64url_decode_strict(&self.pixels).ok()?;
        (palette_ok && bytes.len() == AVATAR_PIXEL_BYTES)
            .then(|| bytes.iter().flat_map(|b| [b >> 4, b & 15]).collect())
    }

    /// Does the picture hold a QR code? Small ones (21, 25 and 29 modules) fit into it pixel by
    /// pixel and would make it an advertisement. Looked for are the three squares in the corners,
    /// dark on light or the other way round, with a few wrong pixels allowed.
    ///
    /// This is asked when a picture is SHOWN, not when it is stored, so it can be improved without
    /// nodes holding different records.
    pub fn looks_like_a_qr_code(&self) -> bool {
        let Some(idx) = self.indices() else { return false };
        let light: Vec<i32> = self
            .palette
            .as_bytes()
            .chunks(3)
            .map(|c| {
                let v = |b: u8| (b as char).to_digit(16).unwrap_or(0) as i32;
                3 * v(c[0]) + 6 * v(c[1]) + v(c[2])
            })
            .collect();
        let at = |x: usize, y: usize| light[idx[y * AVATAR_SIDE + x] as usize];
        // One corner square: a 7x7 ring, a 5x5 ring of the other shade, a 3x3 core.
        let corner = |x0: usize, y0: usize| -> Option<bool> {
            let (mut ring, mut gap) = ((0, 0), (0, 0));
            let of_ring = |x: usize, y: usize| {
                let d = x.abs_diff(3).max(y.abs_diff(3));
                d != 2
            };
            for y in 0..7 {
                for x in 0..7 {
                    let part = if of_ring(x, y) { &mut ring } else { &mut gap };
                    part.0 += at(x0 + x, y0 + y);
                    part.1 += 1;
                }
            }
            let (ring, gap) = (ring.0 / ring.1, gap.0 / gap.1);
            // (Shades run from 0 to 150; scanners need some contrast.)
            if (ring - gap).abs() < 20 {
                return None;
            }
            let middle = (ring + gap) / 2;
            let wrong = (0..49)
                .filter(|i| {
                    let (x, y) = (i % 7, i / 7);
                    (at(x0 + x, y0 + y) > middle) != ((ring > gap) == of_ring(x, y))
                })
                .count();
            (wrong <= 6).then_some(ring > gap)
        };
        [21usize, 25, 29].into_iter().any(|n| {
            (0..=AVATAR_SIDE - n).any(|y| {
                (0..=AVATAR_SIDE - n).any(|x| {
                    let far = n - 7;
                    let found =
                        [corner(x, y), corner(x + far, y), corner(x, y + far), corner(x + far, y + far)];
                    [true, false]
                        .into_iter()
                        .any(|shade| found.iter().filter(|c| **c == Some(shade)).count() >= 3)
                })
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBody {
    /// `true`: the key's owner no longer uses it. Its name and introduction are not shown and it
    /// is left out of the leaderboards; what it signed stays and counts as before.
    pub deactivated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceBody {
    /// Where clients reach this node (several nodes may name the same address). Empty: this node
    /// does not serve clients.
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnouncementBody {
    pub level: AnnouncementLevel,
    /// Title and text both empty: withdrawn.
    pub title: String,
    pub text: String,
    /// Optional `https://` address with more details, or empty.
    pub link: String,
}

/// How to reach whoever runs the key's node, for instance to appeal against a ban or a limit. The
/// people to ask are the operators who decided (the anchor nodes for bans, the node itself for its
/// own limits), never the authors of the program. Saying nothing is just as normal: an operator who
/// keeps to themselves publishes no contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactBody {
    /// An e-mail address or a plain `https://` page. Empty: no contact (any more).
    pub address: String,
}

impl ContactBody {
    /// Is `address` an e-mail address (as opposed to a page)?
    pub fn is_email(&self) -> bool {
        !self.address.starts_with("https://")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HideBody {
    /// Keys whose introduction and picture are not to be shown; sorted, no duplicates.
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementBody {
    Bio(BioBody),
    Avatar(AvatarBody),
    Account(AccountBody),
    Service(ServiceBody),
    Announcement(AnnouncementBody),
    Hide(HideBody),
    Contact(ContactBody),
}

fn bad(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::InvalidPayload("statement".into(), msg.into())
}

/// Characters that reorder or hide the text around them.
fn is_deceptive_char(c: char) -> bool {
    matches!(
        c as u32,
        0x200B | 0x200E | 0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF | 0xFFF9..=0xFFFB
    )
}

fn check_text(what: &str, s: &str, max_chars: usize, lines: bool) -> Result<(), ProtocolError> {
    if s.trim() != s {
        return Err(bad(format!("{what} must not begin or end with blanks")));
    }
    // (The second limit keeps stacks of combining characters within reason.)
    if s.chars().count() > max_chars || s.len() > max_chars * 4 {
        return Err(bad(format!("{what} is longer than {max_chars} characters")));
    }
    if s.chars().any(|c| (c.is_control() && !(lines && c == '\n')) || is_deceptive_char(c)) {
        return Err(bad(format!("{what} contains control or invisible characters")));
    }
    Ok(())
}

fn check_link(s: &str) -> Result<(), ProtocolError> {
    if s.is_empty() {
        return Ok(());
    }
    let ok = s.len() <= MAX_LINK_BYTES
        && s.is_ascii()
        && Url::parse(s).is_ok_and(|u| {
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.host_str().is_some()
                && u.as_str() == s
        });
    if ok {
        Ok(())
    } else {
        Err(bad("link must be a plain https:// address in its normal form"))
    }
}

impl StatementBody {
    pub fn kind(&self) -> StatementKind {
        match self {
            Self::Bio(_) => StatementKind::Bio,
            Self::Avatar(_) => StatementKind::Avatar,
            Self::Account(_) => StatementKind::Account,
            Self::Service(_) => StatementKind::Service,
            Self::Announcement(_) => StatementKind::Announcement,
            Self::Hide(_) => StatementKind::Hide,
            Self::Contact(_) => StatementKind::Contact,
        }
    }

    pub fn to_value(&self) -> Result<Value, ProtocolError> {
        let v = match self {
            Self::Bio(b) => serde_json::to_value(b),
            Self::Avatar(b) => serde_json::to_value(b),
            Self::Account(b) => serde_json::to_value(b),
            Self::Service(b) => serde_json::to_value(b),
            Self::Announcement(b) => serde_json::to_value(b),
            Self::Hide(b) => serde_json::to_value(b),
            Self::Contact(b) => serde_json::to_value(b),
        };
        v.map_err(|e| bad(e.to_string()))
    }

    fn from_value(kind: StatementKind, v: &Value) -> Result<Self, ProtocolError> {
        fn typed<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, ProtocolError> {
            T::deserialize(v).map_err(|e| bad(format!("body: {e}")))
        }
        Ok(match kind {
            StatementKind::Bio => Self::Bio(typed(v)?),
            StatementKind::Avatar => Self::Avatar(typed(v)?),
            StatementKind::Account => Self::Account(typed(v)?),
            StatementKind::Service => Self::Service(typed(v)?),
            StatementKind::Announcement => Self::Announcement(typed(v)?),
            StatementKind::Hide => Self::Hide(typed(v)?),
            StatementKind::Contact => Self::Contact(typed(v)?),
        })
    }

    /// The check a contact must pass (for a form that wants to say so before signing anything).
    pub fn check_contact(&self) -> Result<(), ProtocolError> {
        self.check(0, None)
    }

    /// Does the statement say anything, or does it take an earlier one back?
    pub fn is_live(&self) -> bool {
        match self {
            Self::Bio(b) => !b.text.is_empty(),
            Self::Avatar(b) => !b.pixels.is_empty(),
            Self::Account(b) => b.deactivated,
            Self::Service(b) => !b.url.is_empty(),
            Self::Announcement(b) => !(b.title.is_empty() && b.text.is_empty()),
            Self::Hide(b) => !b.keys.is_empty(),
            Self::Contact(b) => !b.address.is_empty(),
        }
    }

    fn check(&self, updated_at: u64, expires_at: Option<u64>) -> Result<(), ProtocolError> {
        if let Self::Announcement(b) = self {
            check_text("title", &b.title, MAX_ANNOUNCEMENT_TITLE_CHARS, false)?;
            check_text("text", &b.text, MAX_ANNOUNCEMENT_TEXT_CHARS, true)?;
            check_link(&b.link)?;
            if self.is_live() && b.title.is_empty() {
                return Err(bad("an announcement needs a title"));
            }
            let until = expires_at.ok_or_else(|| bad("an announcement needs expires_at"))?;
            if until <= updated_at
                || until - updated_at > MAX_ANNOUNCEMENT_DAYS * 86_400_000
            {
                return Err(bad(format!(
                    "expires_at must be within {MAX_ANNOUNCEMENT_DAYS} days after updated_at"
                )));
            }
            return Ok(());
        }
        if expires_at.is_some() {
            return Err(bad("only announcements carry expires_at"));
        }
        match self {
            Self::Bio(b) => check_text("introduction", &b.text, MAX_BIO_CHARS, false),
            Self::Avatar(b) if *b != AvatarBody::none() && b.indices().is_none() => {
                Err(bad("a picture is 48 hex digits of palette and 512 bytes of pixels"))
            }
            Self::Service(b) if !b.url.is_empty() => {
                if b.url.len() > MAX_LINK_BYTES
                    || crate::state::normalize_peer_url(&b.url).as_deref() != Some(b.url.as_str())
                {
                    return Err(bad("service url must be a bare http(s)://host[:port]"));
                }
                Ok(())
            }
            Self::Hide(b) => {
                if b.keys.len() > MAX_HIDDEN_KEYS {
                    return Err(bad(format!("at most {MAX_HIDDEN_KEYS} keys")));
                }
                if !b.keys.iter().all(|k| is_key_id(k)) || !b.keys.windows(2).all(|w| w[0] < w[1]) {
                    return Err(bad("keys must be sorted 64-hex key ids without duplicates"));
                }
                Ok(())
            }
            Self::Contact(b) if !b.address.is_empty() => {
                if b.address.starts_with("https://") {
                    check_link(&b.address)
                } else if is_plain_email(&b.address) {
                    Ok(())
                } else {
                    Err(bad("a contact is an e-mail address or a plain https:// address"))
                }
            }
            _ => Ok(()),
        }
    }
}

/// A plain e-mail address: `local@domain`, ASCII, without quotes, comments or blanks (anything a
/// page could show as a `mailto:` link without surprises).
pub fn is_plain_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b));
    let labels: Vec<&str> = domain.split('.').collect();
    let domain_ok = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    s.len() <= MAX_EMAIL_BYTES && local_ok && domain_ok
}

pub fn is_key_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The record as it is stored and travels. `body` stays plain JSON here so that a reader can tell
/// "a kind I do not know" from "broken".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedStatement {
    pub v: u32,
    pub kind: String,
    pub network: String,
    /// Key id of the signer; a statement is always about or from its signer.
    pub signer: String,
    pub rev: u32,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub body: Value,
    pub pow_nonce: u64,
    /// SHA-256 of the canonical JSON of everything above.
    pub hash: String,
    pub sig: String,
    /// The signer's public key, always sent along (a signer need not have any other record).
    pub pubkey: String,
}

impl SignedStatement {
    fn canonical(&self) -> Result<String, ProtocolError> {
        self.canonical_with(self.pow_nonce)
    }

    /// The canonical text as it would be with another nonce (proof of work tries them).
    fn canonical_with(&self, pow_nonce: u64) -> Result<String, ProtocolError> {
        let mut m = Map::new();
        m.insert("v".into(), json!(self.v));
        m.insert("kind".into(), json!(self.kind));
        m.insert("network".into(), json!(self.network));
        m.insert("signer".into(), json!(self.signer));
        m.insert("rev".into(), json!(self.rev));
        m.insert("updated_at".into(), json!(self.updated_at));
        if let Some(t) = self.expires_at {
            m.insert("expires_at".into(), json!(t));
        }
        m.insert("body".into(), self.body.clone());
        m.insert("pow_nonce".into(), json!(pow_nonce));
        Ok(canonical_json(&Value::Object(m))?)
    }

    /// Is this a version and kind this software can judge at all?
    pub fn is_known(&self) -> bool {
        self.v == STATEMENT_FORMAT_VERSION && StatementKind::parse(&self.kind).is_some()
    }

    pub fn build_and_sign(
        kp: &NodeKeyPair,
        network: &str,
        body: &StatementBody,
        rev: u32,
        updated_at: u64,
        expires_at: Option<u64>,
        pow_bits: u32,
    ) -> Result<Self, ProtocolError> {
        if rev == 0 || rev > MAX_STATEMENT_REV {
            return Err(bad(format!("rev must be 1..={MAX_STATEMENT_REV}")));
        }
        body.check(updated_at, expires_at)?;
        let mut st = SignedStatement {
            v: STATEMENT_FORMAT_VERSION,
            kind: body.kind().as_str().to_string(),
            network: network.to_string(),
            signer: kp.pubkey_hex(),
            rev,
            updated_at,
            expires_at,
            body: body.to_value()?,
            pow_nonce: 0,
            hash: String::new(),
            sig: String::new(),
            pubkey: kp.public_key_b64().to_string(),
        };
        let (nonce, hash32) = mine_pow(|nonce| st.canonical_with(nonce), pow_bits)?;
        st.pow_nonce = nonce;
        st.hash = hex::encode(hash32);
        st.sig = kp.sign_domain(DOMAIN_STATEMENT_V1, &hash32)?;
        Ok(st)
    }

    /// Everything but the signature. `EventIdMismatch` and `Crypto` mean the record is broken (its
    /// relayer is at fault); every other error is this node not taking it.
    pub fn validate(
        &self,
        network: &str,
        now_ms: u64,
        pow_bits: u32,
    ) -> Result<(StatementBody, [u8; 32]), ProtocolError> {
        if self.v != STATEMENT_FORMAT_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        let kind =
            StatementKind::parse(&self.kind).ok_or_else(|| bad("unknown kind of statement"))?;
        if !is_key_id(&self.signer) || !is_key_id(&self.hash) {
            return Err(bad("signer and hash must be 64 lowercase hex characters"));
        }
        let hash32 = sha256_bytes(self.canonical()?.as_bytes());
        let computed = hex::encode(hash32);
        if computed != self.hash {
            return Err(ProtocolError::EventIdMismatch { computed, got: self.hash.clone() });
        }
        let _ = decode_sig_b64(&self.sig)?;
        if self.network != network {
            return Err(bad("made for another network"));
        }
        if self.rev == 0 || self.rev > MAX_STATEMENT_REV {
            return Err(bad(format!("rev must be 1..={MAX_STATEMENT_REV}")));
        }
        if self.updated_at > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(ProtocolError::FutureTimestamp {
                skew_ms: self.updated_at - now_ms,
                max_ms: MAX_FUTURE_SKEW_MS,
            });
        }
        let got = leading_zero_bits(&hash32);
        if got < pow_bits {
            return Err(ProtocolError::InsufficientPow { got, required: pow_bits });
        }
        let body = StatementBody::from_value(kind, &self.body)?;
        body.check(self.updated_at, self.expires_at)?;
        Ok((body, hash32))
    }

    pub fn verify_signature(&self, hash32: &[u8; 32]) -> Result<(), ProtocolError> {
        verify_hybrid_signature(&self.pubkey, &self.signer, DOMAIN_STATEMENT_V1, hash32, &self.sig)?;
        Ok(())
    }

    pub fn body(&self) -> Option<StatementBody> {
        StatementBody::from_value(StatementKind::parse(&self.kind)?, &self.body).ok()
    }

    /// Which of two statements of one key and kind stays. The same answer in any order.
    pub fn wins_over(&self, rev: u32, updated_at: u64, hash: &str) -> bool {
        (self.rev, self.updated_at, self.hash.as_str()) > (rev, updated_at, hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000_000;

    fn bio(text: &str) -> StatementBody {
        StatementBody::Bio(BioBody { text: text.into() })
    }

    fn announcement(title: &str, link: &str) -> StatementBody {
        StatementBody::Announcement(AnnouncementBody {
            level: AnnouncementLevel::Info,
            title: title.into(),
            text: "first line\nsecond line".into(),
            link: link.into(),
        })
    }

    #[test]
    fn proof_of_work_finds_the_first_nonce_as_before_and_the_record_holds() {
        // `mine_pow` hashes only the nonce and what follows it each round; the old loop hashed the
        // whole text. Same nonce, same hash, and the record passes every check.
        let kp = NodeKeyPair::generate();
        let st = SignedStatement::build_and_sign(&kp, "net", &bio("挖矿"), 3, T, None, 12).unwrap();
        let mut plain = st.clone();
        plain.pow_nonce = 0;
        let first = loop {
            let h = sha256_bytes(plain.canonical().unwrap().as_bytes());
            if leading_zero_bits(&h) >= 12 {
                break h;
            }
            plain.pow_nonce += 1;
        };
        assert_eq!((st.pow_nonce, st.hash.clone()), (plain.pow_nonce, hex::encode(first)));
        let (_, h) = st.validate("net", T, 12).unwrap();
        st.verify_signature(&h).unwrap();
    }

    #[test]
    fn a_statement_survives_the_wire_and_every_change_to_it_is_noticed() {
        let kp = NodeKeyPair::generate();
        let st =
            SignedStatement::build_and_sign(&kp, "net", &bio("hello"), 1, T, None, 4).unwrap();
        let back: SignedStatement =
            serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        let (body, h) = back.validate("net", T, 4).unwrap();
        back.verify_signature(&h).unwrap();
        assert_eq!(body, bio("hello"));

        let changed: [fn(&mut SignedStatement); 7] = [
            |s| s.body = json!({ "text": "other" }),
            |s| s.rev = 2,
            |s| s.updated_at += 1,
            |s| s.network = "other".into(),
            |s| s.kind = "account".into(),
            |s| s.expires_at = Some(T + 1),
            |s| s.pow_nonce += 1,
        ];
        for f in changed {
            let mut s = st.clone();
            f(&mut s);
            assert!(matches!(
                s.validate("net", T, 0),
                Err(ProtocolError::EventIdMismatch { .. })
            ));
        }
        // Another key's signature, or another key altogether.
        let other = NodeKeyPair::generate();
        let mut s = st.clone();
        s.sig = SignedStatement::build_and_sign(&other, "net", &bio("hello"), 1, T, None, 0)
            .unwrap()
            .sig;
        assert!(s.verify_signature(&h).is_err());
        let mut s = st.clone();
        s.pubkey = other.public_key_b64().to_string();
        assert!(s.verify_signature(&h).is_err());

        assert!(st.validate("another-network", T, 0).is_err());
        assert!(matches!(
            st.validate("net", T - MAX_FUTURE_SKEW_MS - 1, 0),
            Err(ProtocolError::FutureTimestamp { .. })
        ));
        assert!(matches!(
            st.validate("net", T, 60),
            Err(ProtocolError::InsufficientPow { .. })
        ));
    }

    #[test]
    fn bodies_are_held_to_their_limits() {
        let kp = NodeKeyPair::generate();
        let make = |b: &StatementBody, exp: Option<u64>| {
            SignedStatement::build_and_sign(&kp, "net", b, 1, T, exp, 0)
        };
        assert!(make(&bio(&"字".repeat(MAX_BIO_CHARS)), None).is_ok());
        assert!(make(&bio(&"字".repeat(MAX_BIO_CHARS + 1)), None).is_err());
        assert!(make(&bio(" blank"), None).is_err());
        assert!(make(&bio("two\nlines"), None).is_err());
        let reversed = format!("a{}b", char::from_u32(0x202E).unwrap());
        assert!(make(&bio(&reversed), None).is_err());
        assert!(make(&bio("x"), Some(T + 1)).is_err());

        let day = 86_400_000;
        assert!(make(&announcement("t", ""), Some(T + day)).is_ok());
        assert!(make(&announcement("t", "https://example.org/a?b=c"), Some(T + day)).is_ok());
        assert!(make(&announcement("t", "http://example.org/"), Some(T + day)).is_err());
        assert!(make(&announcement("t", "javascript:alert(1)"), Some(T + day)).is_err());
        assert!(make(&announcement("", ""), Some(T + day)).is_err());
        assert!(make(&announcement("t", ""), None).is_err());
        assert!(make(&announcement("t", ""), Some(T)).is_err());
        assert!(make(&announcement("t", ""), Some(T + 31 * day)).is_err());

        let service = |u: &str| StatementBody::Service(ServiceBody { url: u.into() });
        assert!(make(&service("https://example.org"), None).is_ok());
        assert!(make(&service(""), None).is_ok());
        assert!(make(&service("https://example.org/path"), None).is_err());
        assert!(make(&service("ftp://example.org"), None).is_err());

        let hide = |k: Vec<String>| StatementBody::Hide(HideBody { keys: k });
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        assert!(make(&hide(vec![a.clone(), b.clone()]), None).is_ok());
        assert!(make(&hide(vec![b, a.clone()]), None).is_err());
        assert!(make(&hide(vec![a.clone(), a]), None).is_err());
    }

    fn picture(shade: impl Fn(usize, usize) -> u8, palette: &str) -> AvatarBody {
        let px: Vec<u8> = (0..AVATAR_SIDE * AVATAR_SIDE / 2)
            .map(|i| {
                let (x, y) = (i * 2 % AVATAR_SIDE, i * 2 / AVATAR_SIDE);
                shade(x, y) << 4 | shade(x + 1, y)
            })
            .collect();
        AvatarBody {
            palette: palette.repeat(16).chars().take(48).collect(),
            pixels: crate::crypto::base64url_encode(&px),
        }
    }

    /// The modules of a QR code that the corner squares cover; anything else is "data".
    fn qr(n: usize, x0: usize, y0: usize, x: usize, y: usize) -> bool {
        if x < x0 || y < y0 || x >= x0 + n || y >= y0 + n {
            return false;
        }
        let (x, y) = (x - x0, y - y0);
        for (cx, cy) in [(3, 3), (n - 4, 3), (3, n - 4)] {
            let d = x.abs_diff(cx).max(y.abs_diff(cy));
            if d <= 4 {
                return d != 2 && d != 4;
            }
        }
        (x * 7 + y * 13 + x * y) % 3 == 0
    }

    #[test]
    fn pictures_are_held_to_their_format_and_qr_codes_are_recognised() {
        let kp = NodeKeyPair::generate();
        let make = |b: AvatarBody| {
            SignedStatement::build_and_sign(&kp, "net", &StatementBody::Avatar(b), 1, T, None, 0)
        };
        let fine = picture(|x, y| ((x / 4 + y / 4) % 16) as u8, "0123456789abcdef");
        assert!(!fine.looks_like_a_qr_code());
        assert_eq!(fine.indices().unwrap().len(), 1024);
        assert!(make(fine.clone()).is_ok());
        assert!(make(AvatarBody::none()).is_ok());
        for broken in [
            AvatarBody { palette: String::new(), ..fine.clone() },
            AvatarBody { palette: "g".repeat(48), ..fine.clone() },
            AvatarBody { pixels: fine.pixels[4..].to_string(), ..fine.clone() },
            AvatarBody { pixels: String::new(), ..fine.clone() },
        ] {
            assert!(make(broken).is_err());
        }

        // Every size and place, both ways round, also with low contrast and some wrong pixels.
        for palette in ["fff000", "000fff", "fea135", "888333"] {
            for n in [21, 25, 29] {
                for (x0, y0) in [(0, 0), (32 - n, 32 - n), (1, 2)] {
                    let code = picture(|x, y| qr(n, x0, y0, x, y) as u8, palette);
                    assert!(code.looks_like_a_qr_code(), "{palette} {n} {x0},{y0}");
                    let noisy = picture(
                        |x, y| (qr(n, x0, y0, x, y) ^ ((x * 5 + y * 3) % 23 == 0)) as u8,
                        palette,
                    );
                    assert!(noisy.looks_like_a_qr_code(), "noisy {palette} {n} {x0},{y0}");
                }
            }
        }

        // Faces, patterns and noise are not.
        let face = picture(
            |x, y| {
                let d = |cx: usize, cy: usize| x.abs_diff(cx).pow(2) + y.abs_diff(cy).pow(2);
                (d(16, 16) < 200 && d(11, 12) > 6 && d(21, 12) > 6 && !(y == 22 && x.abs_diff(16) < 6))
                    as u8
            },
            "222fc8",
        );
        assert!(!face.looks_like_a_qr_code());
        for step in 1..9 {
            assert!(!picture(|x, y| ((x / step + y / step) % 2) as u8, "000fff")
                .looks_like_a_qr_code());
            assert!(!picture(|x, _| ((x / step) % 2) as u8, "000fff").looks_like_a_qr_code());
        }
        let mut r = 1u32;
        for _ in 0..300 {
            let px: Vec<u8> = (0..1024)
                .map(|_| {
                    r = r.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (r >> 28) as u8 & 1
                })
                .collect();
            assert!(!picture(|x, y| px[y * 32 + x], "000fff").looks_like_a_qr_code());
        }
    }

    /// A contact is an e-mail address or a plain https:// page, or nothing; anything else is refused.
    #[test]
    fn contacts_are_an_address_a_page_or_nothing() {
        let kp = NodeKeyPair::generate();
        let sign = |address: &str| {
            SignedStatement::build_and_sign(
                &kp,
                "net",
                &StatementBody::Contact(ContactBody { address: address.into() }),
                1,
                T,
                None,
                0,
            )
        };
        for good in ["", "ops@example.org", "first.last+appeals@mail.example.co.uk", "https://example.org/appeals"] {
            assert!(sign(good).is_ok(), "{good}");
        }
        for bad in [
            "ops@example",
            "ops@@example.org",
            "ops at example.org",
            "\"ops\"@example.org",
            ".ops@example.org",
            "ops@-example.org",
            "http://example.org/appeals",
            "https://user:pw@example.org/",
            "mailto:ops@example.org",
            " ops@example.org",
            "联系@example.org",
        ] {
            assert!(sign(bad).is_err(), "{bad}");
        }
        let st = sign("ops@example.org").unwrap();
        assert_eq!(st.kind, "contact");
        assert!(st.is_known());
        assert!(matches!(st.body(), Some(StatementBody::Contact(c)) if c.is_email()));
    }

    #[test]
    fn unknown_kinds_and_fields_are_told_apart_from_broken_records() {
        let kp = NodeKeyPair::generate();
        let mut st =
            SignedStatement::build_and_sign(&kp, "net", &bio("x"), 1, T, None, 0).unwrap();
        assert!(st.is_known());
        st.kind = "something_new".into();
        assert!(!st.is_known());
        st.kind = "bio".into();
        st.v = 2;
        assert!(!st.is_known());
    }
}
