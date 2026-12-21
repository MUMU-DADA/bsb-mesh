//! The crates that compute what the network hashes and signs stay at the versions the network was
//! tested with, until somebody moves them on purpose.
//!
//! `ml-dsa` is pinned in `Cargo.toml` (`=0.1.3`), but the arithmetic and the SHAKE under it are
//! not (`module-lattice`, `keccak` through `shake`): a plain `cargo update` would move them without
//! a word, and newer `keccak` releases switch on AVX2 and AVX-512 code by themselves (2026-12).
//! Ed25519 and SHA-2 choose their code by the processor too. A hash or a signature check that
//! comes out differently on one kind of processor splits the network, and the vectors only show it
//! on the processors they run on. So: before taking a new version of one of these, run the vectors
//! (`formal_vectors`, `pq_signatures`) on x86 with and without AVX2 / AVX-512 and on ARM, then
//! write the new version here.
//!
//! 2026-12-21: `ml-dsa` 0.1.3, `module-lattice` 0.2.7 and `keccak` 0.2.4 were taken after such a
//! run. `keccak` 0.2.4 picks one of four codes for Keccak-f[1600] by the processor: x86 without
//! AVX2 and ARM without SHA3 run the portable code, x86 with AVX2 + BMI the same code compiled for
//! BMI, x86 with AVX-512VL an AVX-512 one, ARM with SHA3 the SHA3 one. On each of them (Intel SDE
//! and QEMU: Nehalem to Diamond Rapids, Cortex-A72 to `max`) public keys, key ids, signatures and
//! verdicts came out byte for byte as with 0.1.2 / 0.2.4 / 0.2.2, the published vectors and
//! Wycheproof held, and a fault planted in one of the four codes showed on its processors only.

use std::collections::BTreeMap;
use std::path::Path;

/// Crate -> the versions `Cargo.lock` holds (every version, when two are in the tree).
const TESTED: &[(&str, &[&str])] = &[
    // ML-DSA, the post-quantum half of every signature, and what it runs on.
    ("ml-dsa", &["0.1.3"]),
    ("module-lattice", &["0.2.7"]),
    ("shake", &["0.1.0"]),
    ("keccak", &["0.2.4"]),
    // Ed25519, the classical half.
    ("ed25519-dalek", &["2.2.0"]),
    ("curve25519-dalek", &["4.1.3"]),
    // SHA-256 (event ids, proof of work, genesis); 0.10 is the one Ed25519 uses for SHA-512.
    ("sha2", &["0.10.9", "0.11.3"]),
];

#[test]
fn the_crates_that_hash_and_sign_stay_where_the_network_was_tested() {
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock"))
        .expect("Cargo.lock");
    let lock: toml::Value = toml::from_str(&text).expect("Cargo.lock is TOML");
    let mut held: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for package in lock["package"].as_array().expect("[[package]] entries") {
        let name = package["name"].as_str().expect("name");
        let version = package["version"].as_str().expect("version");
        held.entry(name).or_default().push(version);
    }

    let mut moved = Vec::new();
    for (name, tested) in TESTED {
        let mut now = held.get(name).cloned().unwrap_or_default();
        now.sort_unstable();
        let mut then = tested.to_vec();
        then.sort_unstable();
        if now != then {
            let now = if now.is_empty() { "gone".to_string() } else { now.join(", ") };
            moved.push(format!("{name}: {} -> {now}", then.join(", ")));
        }
    }
    assert!(
        moved.is_empty(),
        "crates that compute the network's hashes and signatures moved in Cargo.lock:\n  {}\n\
         Before taking that: run the vectors (formal_vectors, pq_signatures) on x86 with and \
         without AVX2 / AVX-512 and on ARM, then write the new versions into \
         tests/suite/crypto_versions.rs.",
        moved.join("\n  ")
    );
}
