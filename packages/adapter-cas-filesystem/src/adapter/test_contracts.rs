//! Port-contract runner tests verifying [`super::FilesystemCasAdapter`] via [`super::FilesystemCasPortContractSubjectFactory`], `run_cas_port_contract`, `concrete-hashing-ct-merkle`, and `telemetry_capture::capture::arm`.

use std::sync::Arc;

use cas_port::call::CasVerifiedTarballFixture;
use cas_port::declaration::CasIdentifier;
use cas_port::port_substitute::{
    AdvanceCasContractClockParams, AdvanceCasContractClockPayload,
    CasPortContractRunnerDepsOverrides, CasPortContractRunnerParamsOverrides,
    CasPortContractRunnerPayloadOverrides, CasPortContractSubjectScenario, ICasPortContractClock,
    ICasPortContractSubjectFactory, PrepareCasPortContractSubjectParams,
    PrepareCasPortContractSubjectPayload, build_cas_port_contract_runner_deps,
    build_cas_port_contract_runner_params, build_cas_port_contract_runner_payload,
    run_cas_port_contract,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use protocol_products::merkle_commitment::MerkleCodecKind;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::test::make_ct_merkle_hashing_deps;
use super::test_operations::build_verified_ct_merkle_fixture;
use super::{
    FILESYSTEM_CAS_SPAN_INVOKE, FILESYSTEM_CAS_TRACING_TARGET,
    FilesystemCasPortContractSubjectFactory, build_default_cas_fingerprint_key,
    build_default_cas_settings,
};

fn make_contract_subject_factory() -> FilesystemCasPortContractSubjectFactory {
    let settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })
    .expect("empty ct-merkle settings valid");
    let decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(settings),
    })
    .expect("canonical ct-merkle declaration valid");
    let member_decl = decl.member_declaration().clone();
    let concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
        settings,
        declaration: decl,
    });
    FilesystemCasPortContractSubjectFactory::new(
        member_decl,
        Arc::new(concrete),
        build_default_cas_settings(),
        build_default_cas_fingerprint_key(),
    )
}

fn build_ct_merkle_contract_fixture_corpus() -> Vec<CasVerifiedTarballFixture> {
    let hashing_deps = make_ct_merkle_hashing_deps();
    let multi_slice_payload = vec![0xA1_u8; 8_192];
    let second_payload = vec![0xB2_u8; 4_096];
    let third_payload = vec![0xC3_u8; 2_048];
    let evm_payload = vec![0xD4_u8; 4_096];
    vec![
        build_verified_ct_merkle_fixture(
            &hashing_deps,
            &multi_slice_payload,
            MerkleCodecKind::FieldFrame,
            4_096,
        ),
        build_verified_ct_merkle_fixture(
            &hashing_deps,
            &second_payload,
            MerkleCodecKind::FieldFrame,
            4_096,
        ),
        build_verified_ct_merkle_fixture(
            &hashing_deps,
            &third_payload,
            MerkleCodecKind::FieldFrame,
            2_048,
        ),
        build_verified_ct_merkle_fixture(
            &hashing_deps,
            &evm_payload,
            MerkleCodecKind::EvmAbi,
            4_096,
        ),
    ]
}

/// Covers: PR-04, PR-05, PR-06, XA-03@v3, BRANCH-CONTRACT-SUBJECT-FACTORY-PREPARE-AND-CLOCK
/// Contract: FilesystemCasPortContractSubjectFactory prepares Healthy and SymlinkContaminatedStaging subjects, advances virtual clocks via checked_add, refuses invalid timing and overflow, and formats metadata-only Debug.
/// Arrange: FilesystemCasPortContractSubjectFactory over CtMerkleHashingConcrete.
/// Act: test invalid timestamp, Healthy/SymlinkContaminatedStaging preparation, clock advancement, and u64::MAX overflow.
/// Assert: Debug contains factory name, invalid timing and overflow fail, prepared subjects match Filesystem, and clocks advance deterministically.
#[test]
fn contract_subject_factory_prepares_scenarios_advances_clock_and_rejects_invalid_timing() {
    // Arrange
    let factory = make_contract_subject_factory();
    let debug_text = format!("{factory:?}");

    // Act
    let invalid_ts = factory.prepare_port_contract_subject(
        PrepareCasPortContractSubjectParams {
            scenario: CasPortContractSubjectScenario::Healthy,
            initial_unix_millis: 0,
            lease_duration_millis: 30_000,
        },
        PrepareCasPortContractSubjectPayload,
    );
    let healthy = factory
        .prepare_port_contract_subject(
            PrepareCasPortContractSubjectParams {
                scenario: CasPortContractSubjectScenario::Healthy,
                initial_unix_millis: 1_700_000_000_000,
                lease_duration_millis: 30_000,
            },
            PrepareCasPortContractSubjectPayload,
        )
        .expect("healthy subject prepares");
    let symlink = factory
        .prepare_port_contract_subject(
            PrepareCasPortContractSubjectParams {
                scenario: CasPortContractSubjectScenario::SymlinkContaminatedStaging,
                initial_unix_millis: 1_700_000_000_000,
                lease_duration_millis: 30_000,
            },
            PrepareCasPortContractSubjectPayload,
        )
        .expect("symlink-contaminated subject prepares");
    let advanced = healthy
        .clock_driver
        .advance_subject_clock(
            AdvanceCasContractClockParams {
                delta_millis: 5_000,
            },
            AdvanceCasContractClockPayload,
        )
        .expect("clock advances");
    let overflow = healthy.clock_driver.advance_subject_clock(
        AdvanceCasContractClockParams {
            delta_millis: u64::MAX,
        },
        AdvanceCasContractClockPayload,
    );
    let factory_clock = factory
        .advance_subject_clock(
            AdvanceCasContractClockParams {
                delta_millis: 1_000,
            },
            AdvanceCasContractClockPayload,
        )
        .expect("factory clock advances latest prepared store");

    // Assert
    assert!(debug_text.contains("FilesystemCasPortContractSubjectFactory"));
    assert!(invalid_ts.is_err());
    assert_eq!(
        healthy.call_member.declaration.identifier(),
        CasIdentifier::Filesystem
    );
    assert_eq!(
        symlink.reconcile_member.declaration.identifier(),
        CasIdentifier::Filesystem
    );
    assert_eq!(advanced, 1_700_000_005_000);
    assert!(overflow.is_err());
    assert_eq!(factory_clock, 1_700_000_001_000);
} // contract_subject_factory_prepares_scenarios_advances_clock_and_rejects_invalid_timing

/// Covers: PR-04, PR-05, PR-06, XA-03@v3, XA-04, RO-04, RO-05@v2, BRANCH-CONTRACT-SUBJECT-FACTORY-PREPARE-AND-CLOCK, BRANCH-INVOKE-COMMIT-ARTIFACT-ATOMIC-TEMP-THEN-RENAME-SUCCESS, BRANCH-INVOKE-COMMIT-ARTIFACT-QUOTA-AND-EVICTION-PRESSURE, BRANCH-INVOKE-COMMIT-ARTIFACT-REFUSE-SYMLINK-STREAM-CEILING-OR-MERKLE-MISMATCH, BRANCH-INVOKE-FINALIZE-AND-COMPENSATE-COMMIT, BRANCH-INVOKE-SERVE-HIT-ZERO-NETWORK-LOCAL-ONLY, BRANCH-INVOKE-PIN-AND-UNPIN-PROJECT, BRANCH-INVOKE-ENFORCE-QUOTA-EVICTION-AND-INSPECT-POLICY, BRANCH-INVOKE-STAGE-KEY-LEASE-FENCING-AND-REPLAY
/// Contract: FilesystemCasAdapter passes all seven cas-port contract checks (producer, consumer, atomic verified commit, zero-symlink rejection, cross-codec offline hit, quota/LRU/non-re-authorizable warnings, fencing/idempotency, and lapsed-lease reconcile_cas) while emitting secret-free direct tracing telemetry.
/// Arrange: FilesystemCasPortContractSubjectFactory, CT-MERKLE-512-4K-V1 FieldFrame and EvmAbi fixtures, and armed telemetry capture.
/// Act: execute run_cas_port_contract and finish telemetry capture.
/// Assert: all 7 contract checks pass with >= 20 verified cases and invoke spans/events are captured.
#[test]
fn filesystem_cas_adapter_passes_full_cas_port_contract_suite_with_telemetry() {
    // Arrange
    let factory = Arc::new(make_contract_subject_factory());
    let deps = build_cas_port_contract_runner_deps(factory, CasPortContractRunnerDepsOverrides);
    let params = build_cas_port_contract_runner_params(CasPortContractRunnerParamsOverrides {
        seeded_cases: Some(1),
        ..CasPortContractRunnerParamsOverrides::default()
    });
    let payload = build_cas_port_contract_runner_payload(CasPortContractRunnerPayloadOverrides {
        verified_tarball_fixtures: Some(build_ct_merkle_contract_fixture_corpus()),
        ..CasPortContractRunnerPayloadOverrides::default()
    });
    let guard = arm(ArmCaptureParams {
        targets: vec![FILESYSTEM_CAS_TRACING_TARGET.to_owned()],
        max_records: 8_192,
    });

    // Act
    let report = run_cas_port_contract(&deps, params, payload)
        .expect("FilesystemCasAdapter must pass all seven cas-port contract checks");
    let captured = guard.finish();

    // Assert
    assert_eq!(report.member_identifier, CasIdentifier::Filesystem);
    assert_eq!(report.verified_check_count, 7);
    assert!(report.verified_case_count >= 20);
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == FILESYSTEM_CAS_SPAN_INVOKE)
    );
    assert!(!captured.events.is_empty());
} // filesystem_cas_adapter_passes_full_cas_port_contract_suite_with_telemetry
