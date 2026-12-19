//! The network definition: everything that has to be identical on every node so that all of them
//! compute the same result from the same records.
//!
//! Two nodes belong to the same network exactly when their [`NetworkParams::network_id`] is equal.
//! The id covers the genesis data fingerprint, the genesis keys, the starting anchor nodes, and
//! every parameter of the rules that turn records into results. The code ships no key: whoever
//! deploys it with a genesis key of their own has a network of their own, unrelated to any other.
//! No per-node setting, no node identity and no arrival order may influence what a node serves;
//! per-node settings only decide what a node accepts at its own door and how fast it works. (A node's clock does enter, in two places: when a dated
//! rule expires, and when a record dated in the future becomes acceptable.)

use crate::crypto::parse_hex_32;
use crate::protocol::EventKind;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Version of the rules that turn records into results (vote weighting, who carries authority,
/// independent council resolutions, statistics, hybrid signatures, multi-site logical scoping).
/// Changing this baseline constant changes every network id; in-network future rule upgrades are
/// enacted via `active_rules_version` without changing `network_id`.
pub const RULES_VERSION: u32 = 8;
/// Highest in-network `active_rules_version` this binary knows how to evaluate.
/// If governance (`council.appoint` or `council.propose`) activates a higher rules version,
/// outdated nodes fail closed (`503`) until upgraded.
pub const MAX_SUPPORTED_RULES_VERSION: u32 = 9;
/// Rule set 9 (docs/ANCHORS.md): in force while `active_rules_version >= RULES_V9`. It is enacted
/// inside a network (a resolution of the anchor nodes or an appointment); `RULES_VERSION` above
/// stays what it is, so the network id does not change.
pub const RULES_V9: u32 = 9;
/// Rule set 9, community votes: the regular keys against a segment, less at most
/// `COMMUNITY_OFFSET_CAP` of those for it, take it out of service at `COMMUNITY_LINE` (and move
/// it to another category at the same numbers). Part of rule set 9, not of the network
/// definition (formal/BsbMeshRules/Rules9.lean).
pub const COMMUNITY_LINE: i64 = 3;
pub const COMMUNITY_OFFSET_CAP: i64 = 2;
/// Upper bound on valid `rules_version` values accepted in governance records.
pub const MAX_FUTURE_RULES_VERSION: u32 = 1_000;

/// Statistics rules shared by the whole network (part of `RULES_VERSION`).
pub const ROLLUP_MAX_ENTRIES: usize = 2_000;
pub const ROLLUP_MAX_SKIPS_PER_SEGMENT: u64 = 50_000;
pub const ROLLUP_MAX_SKIPS_PER_NODE_DAY: u64 = 500_000;

/// Node census & anti-Sybil caps (do not alter `RULES_VERSION` or `network_id`).
pub const CENSUS_MAX_ENTRIES: usize = 1_000;
pub const MAX_PUBLIC_NODES_PER_IP_DAY: usize = 2;
pub const MAX_NAT_NODES_PER_IP_DAY: usize = 1;

/// The `[network]` section of the config file. Every value here must be the same on all nodes of
/// one network; a node with a different value is, by definition, on a different network.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkConfig {
    /// Fingerprint of the genesis data this network continues from (printed by `import-genesis`).
    /// Empty: not pinned, the node uses whatever was imported (fine for a private test network).
    #[serde(default)]
    pub genesis_hash: String,
    /// Optional per-site genesis fingerprints (`site_name -> 64-hex SHA-256`).
    /// Empty by default (mainnet starts from Bilibili genesis and grows new sites incrementally).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub genesis_hashes: BTreeMap<String, String>,
    /// The genesis keys of the network (public keys, hex): the keys that can appoint the anchor
    /// nodes (`bsb-mesh appoint`). Their private halves belong offline. Empty: the anchor nodes
    /// are `seed_keys` for good.
    #[serde(default)]
    pub genesis_keys: Vec<String>,
    /// How many of the genesis keys have to sign the same appointment for it to count.
    #[serde(default = "default_genesis_keys_required")]
    pub genesis_keys_required: u32,
    /// The anchor nodes (node public keys, hex) until a genesis key appoints others.
    /// Empty and no appointment: the network has no anchor nodes, every voter is part of the
    /// anonymous crowd.
    #[serde(default)]
    pub seed_keys: Vec<String>,
    /// Proof-of-work (leading zero bits) every `segment.submit`, `segment.cid_migrate`,
    /// `trust.attest` and `council.appoint` event must carry.
    #[serde(default = "default_submit_pow_bits")]
    pub submit_pow_bits: u32,
    /// Proof-of-work every `segment.vote` event must carry.
    #[serde(default = "default_vote_pow_bits")]
    pub vote_pow_bits: u32,
    /// Weight of one legacy user's vote behind a bridge no anchor node answers for (1000 = one vote).
    #[serde(default = "default_bridge_crowd_vote_milli")]
    pub bridge_crowd_vote_milli: u32,
    /// Cap on the combined net effect of all voters no anchor node answers for on one segment
    /// (1000 = one vote). A segment stops being served at -2000.
    #[serde(default = "default_crowd_cap_milli")]
    pub crowd_cap_milli: u32,
    /// The notice period for changes the anchor nodes make to their own list, in seconds: an
    /// independent resolution that reaches council quorum enters this notice period and takes
    /// effect once it has been public this long without losing quorum (docs/ANCHORS.md section 3).
    /// 0: no notice period, the list follows from the records alone; for tests and for private
    /// networks whose anchor keys are all in one hand.
    #[serde(default = "default_council_notice_secs")]
    pub council_notice_secs: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            genesis_hash: String::new(),
            genesis_hashes: BTreeMap::new(),
            genesis_keys: Vec::new(),
            genesis_keys_required: default_genesis_keys_required(),
            seed_keys: Vec::new(),
            submit_pow_bits: default_submit_pow_bits(),
            vote_pow_bits: default_vote_pow_bits(),
            bridge_crowd_vote_milli: default_bridge_crowd_vote_milli(),
            crowd_cap_milli: default_crowd_cap_milli(),
            council_notice_secs: default_council_notice_secs(),
        }
    }
}

fn default_genesis_keys_required() -> u32 {
    1
}
fn default_submit_pow_bits() -> u32 {
    18
}
fn default_vote_pow_bits() -> u32 {
    14
}
fn default_bridge_crowd_vote_milli() -> u32 {
    300
}
fn default_crowd_cap_milli() -> u32 {
    1000
}
fn default_council_notice_secs() -> u64 {
    259_200
}

/// Longest notice period a network definition can ask for (90 days).
pub const MAX_COUNCIL_NOTICE_SECS: u64 = 90 * 86_400;

/// Most genesis keys a network definition can list.
pub const MAX_GENESIS_KEYS: usize = 16;

/// The validated, normalized network definition a running node works with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkParams {
    pub genesis_hash: String,
    /// Optional normalized per-site genesis hashes (`canonical_site -> 64-hex lowercase`).
    pub genesis_hashes: BTreeMap<String, String>,
    /// Sorted, de-duplicated, lowercase hex.
    pub genesis_keys: Vec<String>,
    pub genesis_keys_required: u32,
    /// Sorted, de-duplicated, lowercase hex.
    pub seed_keys: Vec<String>,
    pub submit_pow_bits: u32,
    pub vote_pow_bits: u32,
    pub bridge_crowd_vote_milli: u32,
    pub crowd_cap_milli: u32,
    pub council_notice_secs: u64,
    /// SHA-256 over [`NetworkParams::canonical_text`].
    pub network_id: String,
    /// A fingerprint of who founded the network: its genesis keys and the anchor nodes it starts
    /// with. Not an id nodes compare; the chain file of a network's creator carries it
    /// (`council.rs`).
    pub definition_id: String,
}

fn normalized_genesis_hashes(raw: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (raw_site, raw_hash) in raw {
        let Some(site) = crate::sites::lookup_site(raw_site) else {
            bail!(
                "[network] genesis_hashes: unsupported site '{raw_site}' (supported: {})",
                crate::sites::supported_service_names().join(", ")
            );
        };
        let hash = raw_hash.trim().to_ascii_lowercase();
        if hash.is_empty() {
            continue;
        }
        if hash.len() != 64 || parse_hex_32(&hash).is_err() {
            bail!(
                "[network] genesis_hashes.{}: '{raw_hash}' is not a 64-character hex fingerprint",
                site.name
            );
        }
        if let Some(prev) = out.insert(site.name.to_string(), hash.clone()) {
            if prev != hash {
                bail!(
                    "[network] genesis_hashes specifies conflicting fingerprints for site '{}'",
                    site.name
                );
            }
        }
    }
    Ok(out)
}

fn normalized_keys(what: &str, raw: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(raw.len());
    for r in raw {
        let k = r.trim().to_ascii_lowercase();
        if k.len() != 64 || parse_hex_32(&k).is_err() {
            bail!("[network] {what}: '{r}' is not a 64-character hex public key");
        }
        out.push(k);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// A network as a file: its definition plus what a node needs to find it. `networks/mainnet.toml`
/// is one (compiled into the program as the network `init` joins by default), `bsb-mesh network
/// --export` prints one, and `bsb-mesh init --network-file` joins the network one describes.
/// Only the `[network]` section is the network definition; the rest is for convenience.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkFile {
    /// A name for people.
    #[serde(default)]
    pub name: String,
    /// Nodes to connect to first (public base URLs).
    #[serde(default)]
    pub bootstrap_peers: Vec<String>,
    /// Where the genesis data can be had.
    #[serde(default)]
    pub genesis_data: String,
    pub network: NetworkConfig,
}

/// The file the program was built with: the main network.
pub const MAIN_NETWORK_TOML: &str = include_str!("../networks/mainnet.toml");

impl NetworkFile {
    pub fn parse(text: &str) -> Result<Self> {
        let file: NetworkFile = toml::from_str(text)?;
        // Same checks a node applies at start (key shapes, counts, ranges). A pinned genesis
        // fingerprint cannot be checked here: it is compared with the imported data later.
        let mut probe = file.network.clone();
        probe.genesis_hash = String::new();
        NetworkParams::resolve(&probe, "none")?;
        let pinned = file.network.genesis_hash.trim();
        if !pinned.is_empty() && (pinned.len() != 64 || parse_hex_32(&pinned.to_ascii_lowercase()).is_err()) {
            bail!("[network] genesis_hash is not a 64-character hex fingerprint");
        }
        Ok(file)
    }

    /// Does the file describe a network somebody can join: a genesis key, a starting anchor node
    /// and pinned genesis data? (The file in the repository is a blank form until the main
    /// network exists.)
    pub fn is_filled_in(&self) -> bool {
        !self.network.genesis_keys.is_empty()
            && !self.network.seed_keys.is_empty()
            && (!self.network.genesis_hash.trim().is_empty()
                || !self.network.genesis_hashes.is_empty())
    }

    /// The network id, for a file that pins its genesis data.
    pub fn network_id(&self) -> Result<String> {
        let pinned = self.network.genesis_hash.trim().to_ascii_lowercase();
        let genesis = if pinned.is_empty() { "none".to_string() } else { pinned };
        Ok(NetworkParams::resolve(&self.network, &genesis)?.network_id)
    }

    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

/// The main network this program joins by default, if the build names one.
pub fn main_network() -> Result<Option<NetworkFile>> {
    let file = NetworkFile::parse(MAIN_NETWORK_TOML)?;
    Ok(file.is_filled_in().then_some(file))
}

impl NetworkParams {
    /// Combine the `[network]` section with the fingerprint of the genesis data that is actually in
    /// the database (`"none"` when nothing was imported).
    pub fn resolve(cfg: &NetworkConfig, db_genesis_hash: &str) -> Result<Self> {
        let pinned = cfg.genesis_hash.trim().to_ascii_lowercase();
        if !pinned.is_empty() && pinned != db_genesis_hash {
            bail!(
                "this node's config pins the genesis data fingerprint\n  {pinned}\nbut the database holds\n  {db_genesis_hash}\n\
                 Import the genesis data this network was started from (`bsb-mesh import-genesis`), \
                 or correct `[network] genesis_hash`."
            );
        }
        let genesis_hashes = normalized_genesis_hashes(&cfg.genesis_hashes)?;
        let genesis_keys = normalized_keys("genesis_keys", &cfg.genesis_keys)?;
        let seed_keys = normalized_keys("seed_keys", &cfg.seed_keys)?;
        if genesis_keys.len() > MAX_GENESIS_KEYS {
            bail!("[network] genesis_keys lists more than {MAX_GENESIS_KEYS} keys");
        }
        if seed_keys.len() > crate::protocol::MAX_ANCHORS {
            bail!("[network] seed_keys lists more than {} anchor nodes", crate::protocol::MAX_ANCHORS);
        }
        if cfg.genesis_keys_required == 0
            || (!genesis_keys.is_empty() && cfg.genesis_keys_required as usize > genesis_keys.len())
        {
            bail!(
                "[network] genesis_keys_required must be between 1 and the number of genesis keys ({})",
                genesis_keys.len()
            );
        }
        if cfg.submit_pow_bits > 40 || cfg.vote_pow_bits > 40 {
            bail!("[network] proof-of-work bits above 40 cannot be mined in practice");
        }
        if cfg.bridge_crowd_vote_milli > 1000 {
            bail!("[network] bridge_crowd_vote_milli cannot exceed 1000 (one vote)");
        }
        if cfg.crowd_cap_milli > 1_000_000 {
            bail!("[network] crowd_cap_milli is out of range");
        }
        if cfg.council_notice_secs > MAX_COUNCIL_NOTICE_SECS {
            bail!("[network] council_notice_secs cannot exceed {MAX_COUNCIL_NOTICE_SECS} (90 days)");
        }
        // When a multi-site network pins per-site hashes under `[network.genesis_hashes]` while
        // leaving top-level `[network] genesis_hash` empty, pin top-level `genesis=` to `"none"`
        // so full-genesis anchors and selective single-site community nodes derive the exact same
        // `network_id` (matching `NetworkFile::network_id()`). Single-site networks without
        // `[network.genesis_hashes]` continue embedding `db_genesis_hash` unchanged.
        let effective_genesis_hash = if pinned.is_empty() && !genesis_hashes.is_empty() {
            "none".to_string()
        } else {
            db_genesis_hash.to_string()
        };
        let mut p = Self {
            genesis_hash: effective_genesis_hash,
            genesis_hashes,
            genesis_keys,
            genesis_keys_required: cfg.genesis_keys_required,
            seed_keys,
            submit_pow_bits: cfg.submit_pow_bits,
            vote_pow_bits: cfg.vote_pow_bits,
            bridge_crowd_vote_milli: cfg.bridge_crowd_vote_milli,
            crowd_cap_milli: cfg.crowd_cap_milli,
            council_notice_secs: cfg.council_notice_secs,
            network_id: String::new(),
            definition_id: String::new(),
        };
        p.network_id = hex::encode(Sha256::digest(p.canonical_text().as_bytes()));
        p.definition_id = hex::encode(Sha256::digest(
            format!(
                "bsb-mesh-founding-v1\ngenesis_keys={}\nseeds={}\n",
                p.genesis_keys.join(","),
                p.seed_keys.join(",")
            )
            .as_bytes(),
        ));
        Ok(p)
    }

    /// The founding fingerprint of a `[network]` section: its genesis keys and the anchor nodes
    /// it starts with. This is what the creator of a network knows for certain at `init`; the
    /// genesis data are imported later, and the other parameters may still be tuned before the
    /// first start.
    pub fn definition_id_of(cfg: &NetworkConfig) -> Result<String> {
        let mut probe = cfg.clone();
        probe.genesis_hash = String::new();
        Ok(Self::resolve(&probe, "")?.definition_id)
    }

    /// The exact text the network id is the SHA-256 of. One `key=value` per line, fixed order.
    pub fn canonical_text(&self) -> String {
        let mut text = format!(
            "bsb-mesh-network-v2\n\
             rules={}\n\
             genesis={}\n\
             genesis_keys={}\n\
             genesis_keys_required={}\n\
             seeds={}\n\
             submit_pow_bits={}\n\
             vote_pow_bits={}\n\
             bridge_crowd_vote_milli={}\n\
             crowd_cap_milli={}\n\
             council_notice_secs={}\n",
            RULES_VERSION,
            self.genesis_hash,
            self.genesis_keys.join(","),
            self.genesis_keys_required,
            self.seed_keys.join(","),
            self.submit_pow_bits,
            self.vote_pow_bits,
            self.bridge_crowd_vote_milli,
            self.crowd_cap_milli,
            self.council_notice_secs,
        );
        if !self.genesis_hashes.is_empty() {
            let pairs: Vec<String> = self
                .genesis_hashes
                .iter()
                .map(|(k, v)| format!("{k}:{v}"))
                .collect();
            text.push_str(&format!("genesis_hashes={}\n", pairs.join(",")));
        }
        text
    }

    /// Proof-of-work every event of this kind must carry, whoever signed it and however it arrived.
    pub fn pow_bits(&self, kind: EventKind) -> u32 {
        match kind {
            EventKind::SegmentSubmit
            | EventKind::SegmentCidMigrate
            | EventKind::TrustAttest
            | EventKind::CouncilAppoint
            | EventKind::CouncilPropose => self.submit_pow_bits,
            EventKind::SegmentVote | EventKind::CouncilVote => self.vote_pow_bits,
        }
    }

    /// Returns true when `peer_genesis_hash` is valid for a peer sharing `self.network_id`:
    /// - Always true if `peer_genesis_hash == local_db_genesis_hash`.
    /// - On single-hash networks (`self.genesis_hashes.is_empty()` or top-level `self.genesis_hash != "none"`),
    ///   peers must match `local_db_genesis_hash` exactly.
    /// - On multi-site `[network.genesis_hashes]` networks with empty top-level `genesis_hash`
    ///   (`self.genesis_hash == "none"`), selective nodes may hold any valid non-empty subset combination
    ///   of `self.genesis_hashes` (computed via `db::genesis::combine_site_fingerprints`), or `"none"`
    ///   only when `self.genesis_hashes.len() < crate::sites::SUPPORTED_SITES.len()`.
    pub fn accepts_peer_genesis_hash(
        &self,
        local_db_genesis_hash: &str,
        peer_genesis_hash: &str,
    ) -> bool {
        if peer_genesis_hash == local_db_genesis_hash {
            return true;
        }
        if self.genesis_hashes.is_empty() || self.genesis_hash != "none" {
            return false;
        }
        if peer_genesis_hash == "none" {
            return self.genesis_hashes.len() < crate::sites::BUILTIN_SITES.len();
        }
        let entries: Vec<(&String, &String)> = self.genesis_hashes.iter().collect();
        if entries.len() > 8 {
            return false;
        }
        for mask in 1usize..(1usize << entries.len()) {
            let subset: BTreeMap<String, String> = entries
                .iter()
                .enumerate()
                .filter(|(i, _)| (mask & (1usize << i)) != 0)
                .map(|(_, (s, h))| ((*s).clone(), (*h).clone()))
                .collect();
            if crate::db::genesis::combine_site_fingerprints(&subset) == peer_genesis_hash {
                return true;
            }
        }
        false
    }

    /// For tools and tests that have no config file: the default rules, no anchor nodes.
    pub fn offline_defaults(db_genesis_hash: &str) -> Self {
        Self::resolve(&NetworkConfig::default(), db_genesis_hash)
            .expect("default network config is valid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_main_network_file_is_well_formed() {
        // Blank form or filled in: it must parse, and if it names a network that network must
        // have an id and somewhere to connect to.
        let file = NetworkFile::parse(MAIN_NETWORK_TOML).expect("networks/mainnet.toml");
        match main_network().unwrap() {
            None => assert!(!file.is_filled_in()),
            Some(main) => {
                assert_eq!(main.network_id().unwrap().len(), 64);
                assert!(!main.bootstrap_peers.is_empty(), "the main network needs a node to connect to");
                assert!(!main.name.is_empty());
            }
        }
    }

    #[test]
    fn a_network_file_round_trips_and_names_one_network() {
        let key = |c: char| c.to_string().repeat(64);
        let file = NetworkFile {
            name: "test".into(),
            bootstrap_peers: vec!["https://node.example".into()],
            genesis_data: String::new(),
            network: NetworkConfig {
                genesis_hash: key('1'),
                genesis_keys: vec![key('a')],
                seed_keys: vec![key('b')],
                ..NetworkConfig::default()
            },
        };
        let again = NetworkFile::parse(&file.to_toml().unwrap()).unwrap();
        assert_eq!(again, file);
        assert!(again.is_filled_in());
        let id = again.network_id().unwrap();
        // The convenience fields are not part of the definition; the keys are.
        let mut renamed = file.clone();
        renamed.name = "other".into();
        renamed.bootstrap_peers.clear();
        assert_eq!(renamed.network_id().unwrap(), id);
        let mut other_key = file.clone();
        other_key.network.genesis_keys = vec![key('c')];
        assert_ne!(other_key.network_id().unwrap(), id);
        // Malformed files are refused.
        assert!(NetworkFile::parse("name = 1").is_err());
        let mut bad = file.clone();
        bad.network.genesis_hash = "xyz".into();
        assert!(NetworkFile::parse(&bad.to_toml().unwrap()).is_err());
    }

    #[test]
    fn the_founding_fingerprint_names_the_founders_and_nothing_else() {
        // What `init --new-network` writes into the creator's chain file. The creator may still
        // tune parameters and import the genesis data before its first start; another genesis
        // key or other starting anchor nodes are another network.
        let base = NetworkConfig {
            genesis_keys: vec!["1".repeat(64)],
            seed_keys: vec!["a".repeat(64)],
            ..Default::default()
        };
        let fp = NetworkParams::definition_id_of(&base).unwrap();
        let mut tuned = base.clone();
        tuned.submit_pow_bits = 10;
        tuned.vote_pow_bits = 8;
        tuned.council_notice_secs = 24;
        tuned.genesis_hash = "f".repeat(64);
        assert_eq!(NetworkParams::definition_id_of(&tuned).unwrap(), fp);
        assert_eq!(NetworkParams::resolve(&base, "anything").unwrap().definition_id, fp);
        let mut other_key = base.clone();
        other_key.genesis_keys = vec!["2".repeat(64)];
        assert_ne!(NetworkParams::definition_id_of(&other_key).unwrap(), fp);
        let mut other_seed = base.clone();
        other_seed.seed_keys = vec!["b".repeat(64)];
        assert_ne!(NetworkParams::definition_id_of(&other_seed).unwrap(), fp);
    }

    #[test]
    fn network_id_covers_every_parameter_and_ignores_key_order() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let g = "1".repeat(64);
        let g2 = "2".repeat(64);
        let base = NetworkConfig {
            genesis_keys: vec![g.clone(), g2.clone()],
            seed_keys: vec![a.clone(), b.clone()],
            ..Default::default()
        };
        let id = |c: &NetworkConfig, gen: &str| NetworkParams::resolve(c, gen).unwrap().network_id;
        let id0 = id(&base, "g1");

        // Same definition written differently is the same network.
        let reordered = NetworkConfig {
            genesis_keys: vec![g2.clone(), g.clone(), g.clone()],
            seed_keys: vec![b.to_uppercase(), a.clone(), a.clone()],
            ..base.clone()
        };
        assert_eq!(id0, id(&reordered, "g1"));

        // Anything that changes results, or who holds the last word, makes a different network.
        assert_ne!(id0, id(&base, "g2"));
        let variants = [
            NetworkConfig { genesis_keys: vec![g.clone()], ..base.clone() },
            NetworkConfig { genesis_keys: vec![g.clone(), "3".repeat(64)], ..base.clone() },
            NetworkConfig { genesis_keys_required: 2, ..base.clone() },
            NetworkConfig { seed_keys: vec![a.clone()], ..base.clone() },
            NetworkConfig { submit_pow_bits: 17, ..base.clone() },
            NetworkConfig { vote_pow_bits: 13, ..base.clone() },
            NetworkConfig { bridge_crowd_vote_milli: 500, ..base.clone() },
            NetworkConfig { crowd_cap_milli: 2000, ..base.clone() },
        ];
        for v in variants {
            assert_ne!(id0, id(&v, "g1"), "{v:?}");
        }
    }

    #[test]
    fn pinned_genesis_must_match_the_database() {
        let cfg = NetworkConfig {
            genesis_hash: "AB".repeat(32),
            ..Default::default()
        };
        assert!(NetworkParams::resolve(&cfg, &"ab".repeat(32)).is_ok());
        assert!(NetworkParams::resolve(&cfg, &"cd".repeat(32)).is_err());
        assert!(NetworkParams::resolve(&cfg, "none").is_err());
        // Not pinned: whatever is there.
        assert!(NetworkParams::resolve(&NetworkConfig::default(), "none").is_ok());
    }

    #[test]
    fn bad_keys_and_impossible_thresholds_are_refused() {
        let bad = |c: NetworkConfig| NetworkParams::resolve(&c, "none").is_err();
        assert!(bad(NetworkConfig { seed_keys: vec!["not-a-key".into()], ..Default::default() }));
        assert!(bad(NetworkConfig { genesis_keys: vec!["zz".repeat(32)], ..Default::default() }));
        assert!(bad(NetworkConfig { genesis_keys_required: 0, ..Default::default() }));
        // Two signatures asked of one key.
        assert!(bad(NetworkConfig {
            genesis_keys: vec!["1".repeat(64)],
            genesis_keys_required: 2,
            ..Default::default()
        }));
        assert!(!bad(NetworkConfig {
            genesis_keys: vec!["1".repeat(64), "2".repeat(64)],
            genesis_keys_required: 2,
            ..Default::default()
        }));
    }

    #[test]
    fn rules_version_8_and_per_site_genesis_hashes_validation() {
        assert_eq!(RULES_VERSION, 8);
        let mut cfg = NetworkConfig::default();
        let base_id = NetworkParams::resolve(&cfg, "none").unwrap().network_id;

        cfg.genesis_hashes.insert("youtube".into(), "AB".repeat(32));
        let p = NetworkParams::resolve(&cfg, "none").unwrap();
        assert_eq!(p.genesis_hashes.get("YouTube").map(String::as_str), Some("ab".repeat(32).as_str()));
        assert_ne!(p.network_id, base_id);

        let mut bad_site = NetworkConfig::default();
        bad_site.genesis_hashes.insert("Twitch".into(), "11".repeat(32));
        assert!(NetworkParams::resolve(&bad_site, "none").is_err());

        let mut bad_hex = NetworkConfig::default();
        bad_hex.genesis_hashes.insert("Bilibili".into(), "not-hex".into());
        assert!(NetworkParams::resolve(&bad_hex, "none").is_err());
    }
}
