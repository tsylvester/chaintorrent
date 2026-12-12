//! Upstream shared-product multi-family protocol boundary products providing closed bounded form descriptors, private canonical encodings over `canonical-codec`, secret and single-use custody over `boundary-wrappers`, form encoders, receipt-decoder conformance checks, and `test-support` `proptest`-backed multi-sample seeded form builders with shrinking malformed-encoding generators across deployment identity, piece geometry, Merkle commitments, key commitments, swarm locators, credential forms, capsule and key forms, envelope and proof-of-possession forms, delivery statements, signed intents and claim vouchers, and compatibility-suite statements.

pub mod deployment_identity;

pub mod piece_geometry;

pub mod merkle_commitment;

pub mod key_commitment;

pub mod swarm_locators;

pub mod credential_forms;

pub mod capsule_and_key_forms;

pub mod envelope_and_pop_forms;

pub mod delivery_statements;

pub mod intent_and_voucher_forms;

pub mod compatibility_suite;
