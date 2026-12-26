//! Reusable `kdf-port` producer and consumer contract runner verification against the real [`super::Kmac256Kdf`] concrete implementation.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use kdf_port::call::{
    KdfCallDepsOverrides, KdfConsumerContractDepsOverrides, KdfConsumerContractParamsOverrides,
    KdfConsumerContractPayloadOverrides, KdfProducerContractDepsOverrides,
    KdfProducerContractParamsOverrides, KdfProducerContractPayloadOverrides, build_kdf_call_deps,
    build_kdf_consumer_contract_deps, build_kdf_consumer_contract_params,
    build_kdf_consumer_contract_payload, build_kdf_producer_contract_deps,
    build_kdf_producer_contract_params, build_kdf_producer_contract_payload,
    run_kdf_consumer_contract, run_kdf_producer_contract,
};
use kdf_port::declaration::KdfIdentifier;

use super::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};

/// Covers: CR-05@v2, CR-11, E93, BRANCH-DERIVE-SINGLE-KEY-DOMAIN-SEPARATED-SUCCESS@v2, BRANCH-DERIVE-DUAL-PRF-COMBINE-SUCCESS@v2
/// Contract: real Kmac256Kdf wired into KdfCallDeps passes run_kdf_producer_contract across all accepted Option H1 domain profiles, receipt conformance, custody/single-use commit discipline, provenance inheritance, repeatability, and domain separation.
/// Arrange: real Kmac256Kdf registered under KdfIdentifier::Kmac256 in KdfCallDeps paired with its canonical KdfMemberDeclaration and deterministic ChaCha seed.
/// Act: invoke run_kdf_producer_contract over KdfProducerContractDeps, KdfProducerContractParams, and empty persisted regressions.
/// Assert: runner returns Ok(summary) with member == KdfIdentifier::Kmac256, all accepted profiles verified, and positive verified sample count.
#[test]
fn producer_contract_runner_passes_for_kmac256_kdf() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let declaration = kdf.member_declaration().clone();
    let expected_profiles = declaration.accepted_domain_profiles().len();
    let mut members = BTreeMap::new();
    members.insert(KdfIdentifier::Kmac256, kdf.into_port_handle());
    let deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(members, KdfCallDepsOverrides),
        KdfProducerContractDepsOverrides,
    );
    let params = build_kdf_producer_contract_params(KdfProducerContractParamsOverrides {
        member: Some(KdfIdentifier::Kmac256),
        declaration: Some(declaration),
        proptest_cases_per_profile: Some(4),
        deterministic_seed: Some([0x5A_u8; 32]),
    });
    let payload =
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides::default());

    // Act
    let summary = run_kdf_producer_contract(&deps, params, payload)
        .expect("real Kmac256Kdf satisfies kdf-port producer contract");

    // Assert
    assert_eq!(summary.member, KdfIdentifier::Kmac256);
    assert_eq!(summary.profiles_verified, expected_profiles);
    assert!(summary.samples_verified >= expected_profiles);
} // producer_contract_runner_passes_for_kmac256_kdf

/// Covers: CR-05@v2, CR-11, E93, BRANCH-DERIVE-RESUME-BY-KEY-REFUSED@v2, BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSAL@v2, BRANCH-DERIVE-KEY-INPUT-RECEIPT-DECODE-REFUSAL@v2, BRANCH-DERIVE-CONTEXT-EMPTY-OR-EXCEEDS-CEILING-REFUSAL@v2, BRANCH-DERIVE-STRUCTURED-CONTEXT-RECEIPT-DECODE-REFUSAL@v2
/// Contract: real Kmac256Kdf wired into KdfCallDeps passes run_kdf_consumer_contract across accepted tuples, unaccepted descriptor/envelope variants, exact-bound acceptances and outside-bound refusals, and malformed-encoding ValueRefusal with constant-time single-use recovery.
/// Arrange: real Kmac256Kdf registered under KdfIdentifier::Kmac256 in KdfCallDeps paired with its canonical KdfMemberDeclaration and deterministic ChaCha seed.
/// Act: invoke run_kdf_consumer_contract over KdfConsumerContractDeps, KdfConsumerContractParams, and empty persisted regressions.
/// Assert: runner returns Ok(summary) with member == KdfIdentifier::Kmac256 and positive counts across accepted combinations, unaccepted variants, boundary cases, and malformed cases.
#[test]
fn consumer_contract_runner_passes_for_kmac256_kdf() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let declaration = kdf.member_declaration().clone();
    let mut members = BTreeMap::new();
    members.insert(KdfIdentifier::Kmac256, kdf.into_port_handle());
    let deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(members, KdfCallDepsOverrides),
        KdfConsumerContractDepsOverrides,
    );
    let params = build_kdf_consumer_contract_params(KdfConsumerContractParamsOverrides {
        member: Some(KdfIdentifier::Kmac256),
        declaration: Some(declaration),
        proptest_cases_per_check: Some(4),
        deterministic_seed: Some([0xA5_u8; 32]),
    });
    let payload =
        build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default());

    // Act
    let summary = run_kdf_consumer_contract(&deps, params, payload)
        .expect("real Kmac256Kdf satisfies kdf-port consumer contract");

    // Assert
    assert_eq!(summary.member, KdfIdentifier::Kmac256);
    assert!(summary.accepted_combinations_verified > 0);
    assert!(summary.unaccepted_variants_refused > 0);
    assert!(summary.boundary_cases_verified > 0);
    assert!(summary.malformed_cases_refused > 0);
} // consumer_contract_runner_passes_for_kmac256_kdf
