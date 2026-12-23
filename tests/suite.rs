//! Unified integration test binary: compiles and links once instead of 18 times, and runs all
//! 140 integration tests in parallel across CPU cores under standard `cargo test`.
//!
//! Filter any individual suite by module name, e.g.:
//!   cargo test --locked review7_census
//!   cargo test --locked council_rules

pub mod common;

#[path = "suite/answer_timing.rs"]
mod answer_timing;
#[path = "suite/audit_2026_12_12.rs"]
mod audit_2026_12_12;
#[path = "suite/causal_and_disorder_matrix.rs"]
mod causal_and_disorder_matrix;
#[path = "suite/client_compat.rs"]
mod client_compat;
#[path = "suite/council_rules.rs"]
mod council_rules;
#[path = "suite/crypto_versions.rs"]
mod crypto_versions;
#[path = "suite/e2e_federation.rs"]
mod e2e_federation;
#[path = "suite/formal_vectors.rs"]
mod formal_vectors;
#[path = "suite/i18n_support.rs"]
mod i18n_support;
#[path = "suite/identities_and_node_submit.rs"]
mod identities_and_node_submit;
#[path = "suite/ipv6_and_db_hardening.rs"]
mod ipv6_and_db_hardening;
#[path = "suite/label_answers.rs"]
mod label_answers;
#[path = "suite/mesh_routes_logging_and_tunnel.rs"]
mod mesh_routes_logging_and_tunnel;
#[path = "suite/multisite_scoping.rs"]
mod multisite_scoping;
#[path = "suite/network_rules.rs"]
mod network_rules;
#[path = "suite/node_census.rs"]
mod node_census;
#[path = "suite/clients_page.rs"]
mod clients_page;
#[path = "suite/node_identity.rs"]
mod node_identity;
#[path = "suite/onboarding_cli.rs"]
mod onboarding_cli;
#[path = "suite/openapi_spec.rs"]
mod openapi_spec;
#[path = "suite/pq_signatures.rs"]
mod pq_signatures;
#[path = "suite/restart_and_kept_answers.rs"]
mod restart_and_kept_answers;
#[path = "suite/review6_node.rs"]
mod review6_node;
#[path = "suite/review6_rule.rs"]
mod review6_rule;
#[path = "suite/review7_census.rs"]
mod review7_census;
#[path = "suite/review7_node.rs"]
mod review7_node;
#[path = "suite/review7_rule.rs"]
mod review7_rule;
#[path = "suite/review_regression.rs"]
mod review_regression;
#[path = "suite/review_round2.rs"]
mod review_round2;
#[path = "suite/review_round3.rs"]
mod review_round3;
#[path = "suite/review_round4.rs"]
mod review_round4;
#[path = "suite/review_round4_orders.rs"]
mod review_round4_orders;
#[path = "suite/review_round5.rs"]
mod review_round5;
#[path = "suite/review_round5_orders.rs"]
mod review_round5_orders;
#[path = "suite/risk_door.rs"]
mod risk_door;
#[path = "suite/settlement.rs"]
mod settlement;
#[path = "suite/statements_and_discovery.rs"]
mod statements_and_discovery;
#[path = "suite/storage_backends.rs"]
mod storage_backends;
#[path = "suite/upstream_compat_and_export.rs"]
mod upstream_compat_and_export;
#[path = "suite/view_equals_recompute.rs"]
mod view_equals_recompute;
#[path = "suite/vote_door.rs"]
mod vote_door;
#[path = "suite/votes_equal_recompute.rs"]
mod votes_equal_recompute;
