//! Unit tests for closed-set ordering/spellings and secret-free `Debug`/`Display`/`Error::source` in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, MAX_LEASE_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS,
};
use idempotency_store_port::error::build_idempotency_store_error;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleCommitmentError};

use crate::call::{CasConsumerContractError, CasProducerContractError};
use crate::declaration::{CasDeclarationError, CasIdentifier, CasOperationKind};
use crate::error::{CasDisposition, build_cas_error};
use crate::port::CasPortValidationError;
use crate::reconcile::CasReconcileError;

use super::interface::{
    AdvanceCasSubstituteClockParams, CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
    CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES, CasPortContractCheck, CasPortContractHarnessError,
    CasPortContractInvariant, CasPortContractReport, CasPortContractRunnerDeps,
    CasPortContractRunnerParams, CasPortContractSubjectScenario, CasPortContractViolation,
    CasPortSubstitute, CasSubstituteControlError, CasSubstituteFromFactoryParams,
    CasSubstituteMemberError, CasSubstituteSetupError, CasSubstituteState,
    CasSubstituteSubjectFactory, ICasPortContractSubjectFactory,
    PrepareCasPortContractSubjectParams, PrepareCasPortContractSubjectPayload,
};
use super::mock::{
    CasPortSubstituteConstructorParamsOverrides,
    CasSubstituteSubjectFactoryConstructorParamsOverrides,
    build_cas_port_substitute_constructor_params,
    build_cas_substitute_subject_factory_constructor_params,
};
use super::test::TEST_BASE_TS;

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING
/// Contract: Every closed enum's ALL slice is strictly ascending under Ord with distinct canonical snake-case name() spellings, and ordered parameter/response structs sort deterministically.
/// Arrange: all four closed enum ALL slices and pairs of ordered parameter/response structs.
/// Act: collect reversed ALL slices into BTreeSets, inspect name() on every variant, and compare ordered struct pairs.
/// Assert: BTreeSet iteration matches ALL identically, all spellings match module docs, and struct comparisons are deterministic.
#[test]
fn closed_sets_and_ordered_structs_follow_strictly_ascending_ord_and_canonical_spellings() {
    // Arrange
    let expected_state_names = [
        "healthy",
        "pre_custody_backend_offline",
        "pre_custody_policy_denied",
        "corrupt_staged_tarball_root",
        "symlink_entry_detected",
        "live_project_pin_locked",
        "ambiguous_after_custody_commit",
        "post_commit_response_dropped",
        "settled_post_effect_fault",
    ];

    // Act
    let states: Vec<_> = CasSubstituteState::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let actual_state_names: Vec<_> = CasSubstituteState::ALL.iter().map(|s| s.name()).collect();
    let scenarios: Vec<_> = CasPortContractSubjectScenario::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let checks: Vec<_> = CasPortContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_names: BTreeSet<_> = CasPortContractCheck::ALL.iter().map(|c| c.name()).collect();
    let invariants: Vec<_> = CasPortContractInvariant::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let invariant_names: BTreeSet<_> = CasPortContractInvariant::ALL
        .iter()
        .map(|inv| inv.name())
        .collect();
    let reports = BTreeSet::from([
        CasPortContractReport {
            member_identifier: CasIdentifier::Filesystem,
            verified_check_count: 7,
            verified_case_count: 20,
        },
        CasPortContractReport {
            member_identifier: CasIdentifier::Filesystem,
            verified_check_count: 7,
            verified_case_count: 10,
        },
    ]);

    // Assert
    assert_eq!(states.as_slice(), &CasSubstituteState::ALL);
    assert_eq!(actual_state_names.as_slice(), &expected_state_names);
    assert_eq!(scenarios.as_slice(), &CasPortContractSubjectScenario::ALL);
    assert_eq!(CasPortContractSubjectScenario::Healthy.name(), "healthy");
    assert_eq!(
        CasPortContractSubjectScenario::SymlinkContaminatedStaging.name(),
        "symlink_contaminated_staging"
    );
    assert_eq!(checks.as_slice(), &CasPortContractCheck::ALL);
    assert_eq!(check_names.len(), CasPortContractCheck::ALL.len());
    assert_eq!(
        CasPortContractCheck::BaselineProducerAndConsumerContracts.name(),
        "baseline_producer_and_consumer_contracts"
    );
    assert_eq!(
        CasPortContractCheck::LapsedLeaseReconciliationAndCustodySettlement.name(),
        "lapsed_lease_reconciliation_and_custody_settlement"
    );
    assert_eq!(invariants.as_slice(), &CasPortContractInvariant::ALL);
    assert_eq!(invariant_names.len(), CasPortContractInvariant::ALL.len());
    assert_eq!(
        CasPortContractInvariant::ProvisionalVisibilityIsolation.name(),
        "provisional_visibility_isolation"
    );
    assert_eq!(
        CasPortContractInvariant::SettledReplayEquivalence.name(),
        "settled_replay_equivalence"
    );
    assert_eq!(
        reports.into_iter().next().map(|r| r.verified_case_count),
        Some(10)
    );
    assert!(
        AdvanceCasSubstituteClockParams { delta_millis: 10 }
            < AdvanceCasSubstituteClockParams { delta_millis: 20 }
    );
    assert!(
        CasPortContractRunnerParams {
            seed: [1; 32],
            seeded_cases: 1,
            initial_unix_millis: TEST_BASE_TS,
            lease_duration_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
        } < CasPortContractRunnerParams {
            seed: [2; 32],
            seeded_cases: 1,
            initial_unix_millis: TEST_BASE_TS,
            lease_duration_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
        }
    );
} // closed_sets_and_ordered_structs_follow_strictly_ascending_ord_and_canonical_spellings

/// Covers: PR-04@v3, XA-03@v3, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-VIOLATION-AND-ERROR-SOURCE-DELEGATION
/// Contract: Debug/Display across substitute, factory, harness, and error types omit raw secret bytes while delegating Error::source across all 11 CasPortContractHarnessError and 7 nested CasPortContractViolation variants.
/// Arrange: fingerprint key carrying an identifiable sentinel byte pattern, substitute/factory/deps/prepared subject, and every error variant.
/// Act: format Debug and Display outputs and inspect Error::source() on local and nested error variants.
/// Assert: zero formatted strings contain sentinel bytes, local errors return source() == None with non-empty Display, and all 11 harness + 7 nested violation variants return Some(_).
#[test]
fn debug_display_and_error_source_omit_raw_secret_bytes_and_delegate_sources() {
    // Arrange
    let sentinel = b"SECRET_CAS_KEY_DO_NOT_LEAK_12345";
    let key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES,
        }),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let ctor =
        build_cas_port_substitute_constructor_params(CasPortSubstituteConstructorParamsOverrides {
            fingerprint_key: Some(key.clone()),
            ..Default::default()
        });
    let factory_ctor = build_cas_substitute_subject_factory_constructor_params(
        CasSubstituteSubjectFactoryConstructorParamsOverrides {
            fingerprint_key: Some(key),
            ..Default::default()
        },
    );
    let substitute = CasPortSubstitute::try_new(ctor.clone()).expect("valid substitute");
    let factory =
        CasSubstituteSubjectFactory::try_new(factory_ctor.clone()).expect("valid factory");
    let from_factory = CasSubstituteFromFactoryParams {
        factory: factory.clone(),
        initial_state: CasSubstituteState::Healthy,
        initial_unix_millis: factory.default_initial_nonzero_unix_millis(),
    };
    let prepared = factory
        .prepare_port_contract_subject(
            PrepareCasPortContractSubjectParams {
                scenario: CasPortContractSubjectScenario::Healthy,
                initial_unix_millis: TEST_BASE_TS,
                lease_duration_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
            },
            PrepareCasPortContractSubjectPayload,
        )
        .expect("prepared subject");
    let deps = CasPortContractRunnerDeps {
        subject_factory: Arc::new(factory.clone()),
    };

    // Act
    let debug_outputs = [
        format!("{ctor:?}"),
        format!("{factory_ctor:?}"),
        format!("{substitute:?}"),
        format!("{factory:?}"),
        format!("{from_factory:?}"),
        format!("{prepared:?}"),
        format!("{deps:?}"),
    ];
    let setup_err = CasSubstituteSetupError::ZeroInitialTimestamp;
    let control_err = CasSubstituteControlError::VirtualClockOverflow {
        current_unix_millis: u64::MAX,
        delta_millis: 1,
    };
    let member_err = CasSubstituteMemberError::StorageBackendOffline {
        operation: CasOperationKind::CommitArtifact,
    };

    // Assert
    for rendered in debug_outputs {
        assert!(!rendered.contains("SECRET_CAS_KEY"));
        assert!(!rendered.contains("DO_NOT_LEAK"));
    }

    assert!(setup_err.source().is_none());
    assert!(!setup_err.to_string().is_empty());
    assert!(control_err.source().is_none());
    assert!(!control_err.to_string().is_empty());
    assert!(member_err.source().is_none());
    assert!(!member_err.to_string().is_empty());

    let harness_variants: [CasPortContractHarnessError; 11] = [
        CasPortContractHarnessError::CasDeclaration(Box::new(CasDeclarationError::SecretWrapper(
            SecretWrapperError::ZeroDeclaredByteLength,
        ))),
        CasPortContractHarnessError::CasPortValidation(Box::new(
            CasPortValidationError::EmptyServedSliceStream,
        )),
        CasPortContractHarnessError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength),
        CasPortContractHarnessError::SingleUseWrapper(
            SingleUseWrapperError::ZeroDeclaredByteLength,
        ),
        CasPortContractHarnessError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::UnknownScopeKindTag { tag: 0 },
        ),
        CasPortContractHarnessError::DeploymentIdentity(Box::new(
            DeploymentIdentityError::EmptyProductEncoding,
        )),
        CasPortContractHarnessError::MerkleCommitment(Box::new(
            MerkleCommitmentError::ViewDoesNotMatchForm,
        )),
        CasPortContractHarnessError::StoreDeclaration(Box::new(
            IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
        )),
        CasPortContractHarnessError::StoreCall(Box::new(build_idempotency_store_error(
            Default::default(),
        ))),
        CasPortContractHarnessError::StoreSubstituteSetup(
            IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp,
        ),
        CasPortContractHarnessError::StoreSubstituteControl(Box::new(
            IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: u64::MAX,
                delta_millis: 1,
            },
        )),
    ];
    for variant in &harness_variants {
        assert!(variant.source().is_some());
        assert!(!variant.to_string().is_empty());
    }

    let nested_violations: [CasPortContractViolation; 7] = [
        CasPortContractViolation::ProducerBaseline(Box::new(
            CasProducerContractError::ZeroSeededCaseCount,
        )),
        CasPortContractViolation::ConsumerBaseline(Box::new(
            CasConsumerContractError::ZeroSeededCaseCount,
        )),
        CasPortContractViolation::SubjectPreparation {
            check: CasPortContractCheck::BaselineProducerAndConsumerContracts,
            source: Box::new(build_cas_error(Default::default())),
        },
        CasPortContractViolation::ClockAdvancement {
            check: CasPortContractCheck::LapsedLeaseReconciliationAndCustodySettlement,
            source: Box::new(build_cas_error(Default::default())),
        },
        CasPortContractViolation::IdempotencyStoreHarness {
            check: CasPortContractCheck::LapsedLeaseReconciliationAndCustodySettlement,
            source: Box::new(CasPortContractHarnessError::SecretWrapper(
                SecretWrapperError::ZeroDeclaredByteLength,
            )),
        },
        CasPortContractViolation::UnexpectedCasCallError {
            check: CasPortContractCheck::AtomicVerifiedCommitAndCompensableVisibility,
            operation: CasOperationKind::CommitArtifact,
            source: Box::new(build_cas_error(Default::default())),
        },
        CasPortContractViolation::UnexpectedReconcileError {
            check: CasPortContractCheck::LapsedLeaseReconciliationAndCustodySettlement,
            source: Box::new(CasReconcileError::ZeroObservationTimestamp),
        },
    ];
    for violation in &nested_violations {
        assert!(violation.source().is_some());
        assert!(!violation.to_string().is_empty());
    }

    let local_violations: [CasPortContractViolation; 9] = [
        CasPortContractViolation::ZeroSeededCasesConfigured,
        CasPortContractViolation::ZeroInitialTimestampConfigured,
        CasPortContractViolation::LeaseDurationConfiguration {
            requested_millis: 1,
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        },
        CasPortContractViolation::EmptyVerifiedTarballFixtures,
        CasPortContractViolation::MissingAcceptedCodecFixture {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        CasPortContractViolation::ExpectedRefusalMissing {
            check: CasPortContractCheck::ZeroSymlinkRejectionAndSingleUseRecovery,
            operation: CasOperationKind::CommitArtifact,
        },
        CasPortContractViolation::RefusalDispositionOrDetailMismatch {
            check: CasPortContractCheck::ZeroSymlinkRejectionAndSingleUseRecovery,
            operation: CasOperationKind::CommitArtifact,
            expected_disposition: CasDisposition::ValueRefusal,
            actual_disposition: CasDisposition::PreEffectFailure,
        },
        CasPortContractViolation::SingleUseTicketRecoveryMismatch {
            check: CasPortContractCheck::ZeroSymlinkRejectionAndSingleUseRecovery,
            operation: CasOperationKind::CommitArtifact,
        },
        CasPortContractViolation::StateOrPolicyInvariantViolation {
            check: CasPortContractCheck::OfflineLocalHitAndCrossProjectReuse,
            operation: CasOperationKind::ServeHit,
            invariant: CasPortContractInvariant::CrossCodecOfflineHitIntegrity,
        },
    ];
    for violation in &local_violations {
        assert!(violation.source().is_none());
        assert!(!violation.to_string().is_empty());
    }
} // debug_display_and_error_source_omit_raw_secret_bytes_and_delegate_sources
