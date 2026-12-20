//! Unit tests for infallible [`super::IngestError`] constructors and fallible [`super::IngestError::try_new`] boundary validation.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::{IngestIdentifier, IngestInputSlot, IngestOperationKind};

use super::interface::{
    IngestDisposition, IngestError, IngestErrorCauseInput, IngestErrorValidationError,
    IngestFailedCapability, IngestRecoveryAction, IngestRefusalDetail,
    NonRecoverableIngestRefusalDetail, PostCustodyIngestDisposition, PreEffectIngestDisposition,
    RecoverableIngestRefusalDetail, SyntheticIngestMemberError,
};
use super::mock::{
    IngestErrorConstructionErrorOverrides, IngestErrorConstructorParamsOverrides,
    NonRecoverableRefusalIngestErrorParamsOverrides, PostCustodyMemberIngestErrorParamsOverrides,
    PreEffectMemberIngestErrorParamsOverrides, RecoverableRefusalIngestErrorParamsOverrides,
    SyntheticIngestMemberErrorOverrides, build_ingest_error, build_ingest_error_construction_error,
    build_ingest_error_constructor_params, build_non_recoverable_refusal_ingest_error,
    build_post_custody_member_ingest_error, build_pre_effect_member_ingest_error,
    build_recoverable_refusal_ingest_error, build_synthetic_ingest_member_error,
};

/// Covers: XA-04, BRANCH-FROM-PRE-EFFECT-MEMBER-SOURCE
/// Contract: IngestError::from_pre_effect_member_source widens PreEffectIngestDisposition, preserves the opaque member source intact for reference downcasting, and retains moved single-use inputs.
/// Arrange: PreEffectMemberIngestErrorParams carrying ValueRefusal, a SyntheticIngestMemberError with detail_code 777, and one single-use input on TarballFetchRequest.
/// Act: construct IngestError via build_pre_effect_member_ingest_error, downcast the opaque member error, and extract single-use inputs.
/// Assert: metadata matches, downcast recovers exact SyntheticIngestMemberError, and extracted single-use map equals the original wrapper.
#[test]
fn from_pre_effect_member_source_preserves_member_error_and_single_use_inputs() {
    // Arrange
    let expected_member =
        build_synthetic_ingest_member_error(SyntheticIngestMemberErrorOverrides {
            failed_operation: Some(IngestOperationKind::FetchUpstreamTarball),
            detail_code: Some(777),
        });
    let expected_inputs = BTreeMap::from([(
        IngestInputSlot::TarballFetchRequest,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
    )]);
    let passed_inputs = BTreeMap::from([(
        IngestInputSlot::TarballFetchRequest,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
    )]);
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let error = build_pre_effect_member_ingest_error(PreEffectMemberIngestErrorParamsOverrides {
        source_id: Some(IngestIdentifier::Npm),
        operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
        stage_idempotency_key: Some(Some(key)),
        disposition: Some(PreEffectIngestDisposition::ValueRefusal),
        failed_capability: Some(IngestFailedCapability::UpstreamTransport),
        recovery_action: Some(IngestRecoveryAction::FallbackToSwarmGrantOrCache),
        member_source: Some(Box::new(expected_member.clone())),
        unconsumed_single_use_inputs: Some(passed_inputs),
    });

    // Assert
    assert_eq!(error.source_id(), IngestIdentifier::Npm);
    assert_eq!(
        error.operation_kind(),
        IngestOperationKind::FetchUpstreamTarball
    );
    assert_eq!(error.stage_idempotency_key(), Some(&key));
    assert_eq!(error.disposition(), IngestDisposition::ValueRefusal);
    assert_eq!(
        error.failed_capability(),
        IngestFailedCapability::UpstreamTransport
    );
    assert_eq!(
        error.recovery_action(),
        IngestRecoveryAction::FallbackToSwarmGrantOrCache
    );
    assert_eq!(
        error.downcast_member_source::<SyntheticIngestMemberError>(),
        Some(&expected_member)
    );
    assert_eq!(error.unconsumed_single_use_slot_count(), 1);
    assert_eq!(error.into_unconsumed_single_use_inputs(), expected_inputs);
} // from_pre_effect_member_source_preserves_member_error_and_single_use_inputs

/// Covers: XA-04, BRANCH-FROM-POST-CUSTODY-MEMBER-SOURCE
/// Contract: IngestError::from_post_custody_member_source widens PostCustodyIngestDisposition, preserves the opaque member source, and seals an empty unconsumed single-use input map.
/// Arrange: PostCustodyMemberIngestErrorParams for both SettledPostEffectFailure and AmbiguousInFlightFailure with distinct SyntheticIngestMemberError detail codes.
/// Act: construct both errors via build_post_custody_member_ingest_error and inspect disposition, downcast source, and unconsumed single-use inputs.
/// Assert: both errors carry their widened post-custody disposition, downcast to their exact member error, and report zero unconsumed single-use inputs.
#[test]
fn from_post_custody_member_source_seals_empty_single_use_map() {
    // Arrange
    let settled_member = build_synthetic_ingest_member_error(SyntheticIngestMemberErrorOverrides {
        failed_operation: Some(IngestOperationKind::BindEscrowProvenance),
        detail_code: Some(801),
    });
    let ambiguous_member =
        build_synthetic_ingest_member_error(SyntheticIngestMemberErrorOverrides {
            failed_operation: Some(IngestOperationKind::VerifyReleaseAttestation),
            detail_code: Some(802),
        });

    // Act
    let settled =
        build_post_custody_member_ingest_error(PostCustodyMemberIngestErrorParamsOverrides {
            operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
            disposition: Some(PostCustodyIngestDisposition::SettledPostEffectFailure),
            member_source: Some(Box::new(settled_member.clone())),
            ..Default::default()
        });
    let ambiguous =
        build_post_custody_member_ingest_error(PostCustodyMemberIngestErrorParamsOverrides {
            operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
            disposition: Some(PostCustodyIngestDisposition::AmbiguousInFlightFailure),
            member_source: Some(Box::new(ambiguous_member.clone())),
            ..Default::default()
        });

    // Assert
    assert_eq!(
        settled.disposition(),
        IngestDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled.downcast_member_source::<SyntheticIngestMemberError>(),
        Some(&settled_member)
    );
    assert!(!settled.has_unconsumed_single_use_inputs());
    assert!(settled.into_unconsumed_single_use_inputs().is_empty());

    assert_eq!(
        ambiguous.disposition(),
        IngestDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous.downcast_member_source::<SyntheticIngestMemberError>(),
        Some(&ambiguous_member)
    );
    assert!(!ambiguous.has_unconsumed_single_use_inputs());
    assert!(ambiguous.into_unconsumed_single_use_inputs().is_empty());
} // from_post_custody_member_source_seals_empty_single_use_map

/// Covers: FF-01, PC-02, XA-04, LC08, S30, BRANCH-FROM-RECOVERABLE-REFUSAL
/// Contract: IngestError::from_recoverable_refusal projects canonical disposition, capability, and safe recovery action from RecoverableIngestRefusalDetail and moves unconsumed single-use inputs into private custody.
/// Arrange: RecoverableRefusalIngestErrorParams carrying MutableUpstreamResponse and one public single-use wrapper on AttestationVerificationQuery.
/// Act: construct IngestError via build_recoverable_refusal_ingest_error and inspect metadata, refusal detail, and extracted single-use inputs.
/// Assert: projections match MutableUpstreamResponse, refusal_detail equals the widened detail, and extracted single-use map equals the expected wrapper.
#[test]
fn from_recoverable_refusal_projects_canonical_metadata_and_retains_single_use_inputs() {
    // Arrange
    let mut passed_inputs = BTreeMap::new();
    passed_inputs.insert(
        IngestInputSlot::AttestationVerificationQuery,
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
    );
    let mut expected_inputs = BTreeMap::new();
    expected_inputs.insert(
        IngestInputSlot::AttestationVerificationQuery,
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
    );

    // Act
    let error =
        build_recoverable_refusal_ingest_error(RecoverableRefusalIngestErrorParamsOverrides {
            operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
            detail: Some(RecoverableIngestRefusalDetail::MutableUpstreamResponse {
                source_id: IngestIdentifier::Npm,
            }),
            unconsumed_single_use_inputs: Some(passed_inputs),
            ..Default::default()
        });

    // Assert
    assert_eq!(error.disposition(), IngestDisposition::ValueRefusal);
    assert_eq!(
        error.failed_capability(),
        IngestFailedCapability::TarballIntegrity
    );
    assert_eq!(
        error.recovery_action(),
        IngestRecoveryAction::InspectPackageSpecifierAndLockfile
    );
    assert_eq!(
        error.refusal_detail(),
        Some(&IngestRefusalDetail::MutableUpstreamResponse {
            source_id: IngestIdentifier::Npm,
        })
    );
    assert_eq!(error.into_unconsumed_single_use_inputs(), expected_inputs);
} // from_recoverable_refusal_projects_canonical_metadata_and_retains_single_use_inputs

/// Covers: XA-04, BRANCH-FROM-NON-RECOVERABLE-REFUSAL
/// Contract: IngestError::from_non_recoverable_refusal projects canonical metadata for ReplayedFailure and AlreadyClaimedSingleUseOutput and seals an empty unconsumed single-use input map.
/// Arrange: NonRecoverableRefusalIngestErrorParams for ReplayedFailure (CounterpartyStateOccupied) and AlreadyClaimedSingleUseOutput.
/// Act: construct both errors via build_non_recoverable_refusal_ingest_error and inspect metadata, refusal detail, and unconsumed single-use inputs.
/// Assert: both carry SettledPostEffectFailure, FamilyDispatch, ReconcileOrEscalateInFlightKey, exact refusal details, and zero unconsumed single-use inputs.
#[test]
fn from_non_recoverable_refusal_projects_metadata_and_seals_empty_single_use_map() {
    // Arrange
    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            ..Default::default()
        });
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(observation),
            ..Default::default()
        });

    // Act
    let replayed = build_non_recoverable_refusal_ingest_error(
        NonRecoverableRefusalIngestErrorParamsOverrides {
            detail: Some(NonRecoverableIngestRefusalDetail::ReplayedFailure {
                outcome: outcome.clone(),
            }),
            ..Default::default()
        },
    );
    let claimed = build_non_recoverable_refusal_ingest_error(
        NonRecoverableRefusalIngestErrorParamsOverrides {
            detail: Some(NonRecoverableIngestRefusalDetail::AlreadyClaimedSingleUseOutput),
            ..Default::default()
        },
    );

    // Assert
    assert_eq!(
        replayed.disposition(),
        IngestDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replayed.failed_capability(),
        IngestFailedCapability::FamilyDispatch
    );
    assert_eq!(
        replayed.recovery_action(),
        IngestRecoveryAction::ReconcileOrEscalateInFlightKey
    );
    assert_eq!(
        replayed.refusal_detail(),
        Some(&IngestRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(!replayed.has_unconsumed_single_use_inputs());
    assert!(replayed.into_unconsumed_single_use_inputs().is_empty());

    assert_eq!(
        claimed.disposition(),
        IngestDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        claimed.refusal_detail(),
        Some(&IngestRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(!claimed.has_unconsumed_single_use_inputs());
    assert!(claimed.into_unconsumed_single_use_inputs().is_empty());
} // from_non_recoverable_refusal_projects_metadata_and_seals_empty_single_use_map

/// Covers: XA-04, BRANCH-TRY-NEW-SINGLE-USE-FORBIDDEN-FOR-DISPOSITION
/// Contract: IngestError::try_new refuses non-empty single-use inputs on SettledPostEffectFailure and AmbiguousInFlightFailure and returns rejected wrappers intact by move inside IngestErrorConstructionError.
/// Arrange: IngestErrorConstructorParams for SettledPostEffectFailure and AmbiguousInFlightFailure each carrying one SingleUseWrapper on TarballFetchRequest.
/// Act: invoke IngestError::try_new on both parameter records and extract recovered wrappers from the returned IngestErrorConstructionError.
/// Assert: each call returns Err matching the whole expected IngestErrorConstructionError with SingleUseInputsForbiddenForDisposition { disposition, slot_count: 1 }, exact unconsumed_single_use_forms, and intact recovered SingleUseWrapper.
#[test]
fn try_new_refuses_single_use_inputs_on_post_custody_dispositions_and_preserves_them_by_move() {
    // Arrange
    let expected_inputs = BTreeMap::from([(
        IngestInputSlot::TarballFetchRequest,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
    )]);
    let expected_forms: BTreeMap<_, _> = expected_inputs
        .iter()
        .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
        .collect();
    let settled_params =
        build_ingest_error_constructor_params(IngestErrorConstructorParamsOverrides {
            disposition: Some(IngestDisposition::SettledPostEffectFailure),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )])),
            ..Default::default()
        });
    let ambiguous_params =
        build_ingest_error_constructor_params(IngestErrorConstructorParamsOverrides {
            disposition: Some(IngestDisposition::AmbiguousInFlightFailure),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )])),
            ..Default::default()
        });

    // Act
    let settled_err = IngestError::try_new(settled_params)
        .expect_err("SettledPostEffectFailure must refuse non-empty single-use inputs");
    let ambiguous_err = IngestError::try_new(ambiguous_params)
        .expect_err("AmbiguousInFlightFailure must refuse non-empty single-use inputs");

    // Assert
    for (disposition, err) in [
        (IngestDisposition::SettledPostEffectFailure, settled_err),
        (IngestDisposition::AmbiguousInFlightFailure, ambiguous_err),
    ] {
        let expected_reason = IngestErrorValidationError::SingleUseInputsForbiddenForDisposition {
            disposition,
            slot_count: 1,
        };
        let expected_err =
            build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
                reason: Some(expected_reason.clone()),
                unconsumed_single_use_inputs: None,
            });
        assert_eq!(err, expected_err);
        assert_eq!(err.reason(), &expected_reason);
        assert_eq!(err.unconsumed_single_use_forms(), expected_forms);
        assert_eq!(err.into_unconsumed_single_use_inputs(), expected_inputs);
    }
} // try_new_refuses_single_use_inputs_on_post_custody_dispositions_and_preserves_them_by_move

/// Covers: XA-04, BRANCH-TRY-NEW-SINGLE-USE-FORBIDDEN-FOR-REFUSAL-DETAIL
/// Contract: IngestError::try_new refuses non-empty single-use inputs on ReplayedFailure (even under ValueRefusal) and preserves rejected wrappers intact by move inside IngestErrorConstructionError.
/// Arrange: IngestErrorConstructorParams with ValueRefusal, ReplayedFailure (NoEffectObserved), and one SingleUseWrapper on EscrowProvenanceBindingInput.
/// Act: invoke IngestError::try_new and inspect reason(), unconsumed_single_use_forms(), and into_unconsumed_single_use_inputs().
/// Assert: returns Err matching the whole expected IngestErrorConstructionError with SingleUseInputsForbiddenForRefusalDetail { slot_count: 1 }, exact unconsumed_single_use_forms, and recovered SingleUseWrapper by move.
#[test]
fn try_new_refuses_single_use_inputs_on_non_recoverable_refusal_detail() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let expected_inputs = BTreeMap::from([(
        IngestInputSlot::EscrowProvenanceBindingInput,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
    )]);
    let expected_forms: BTreeMap<_, _> = expected_inputs
        .iter()
        .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
        .collect();
    let expected_err =
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
            reason: Some(
                IngestErrorValidationError::SingleUseInputsForbiddenForRefusalDetail {
                    slot_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::EscrowProvenanceBindingInput,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )])),
        });
    let params = build_ingest_error_constructor_params(IngestErrorConstructorParamsOverrides {
        disposition: Some(IngestDisposition::ValueRefusal),
        cause: Some(IngestErrorCauseInput::RefusalDetail(
            IngestRefusalDetail::ReplayedFailure { outcome },
        )),
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            IngestInputSlot::EscrowProvenanceBindingInput,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        )])),
        ..Default::default()
    });

    // Act
    let err = IngestError::try_new(params)
        .expect_err("ReplayedFailure must refuse non-empty single-use inputs");
    let forms = err.unconsumed_single_use_forms();

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(
        err.reason(),
        &IngestErrorValidationError::SingleUseInputsForbiddenForRefusalDetail { slot_count: 1 }
    );
    assert_eq!(forms, expected_forms);
    assert_eq!(err.into_unconsumed_single_use_inputs(), expected_inputs);
} // try_new_refuses_single_use_inputs_on_non_recoverable_refusal_detail

/// Covers: XA-04, BRANCH-TRY-NEW-REFUSAL-DETAIL-METADATA-MISMATCH
/// Contract: IngestError::try_new refuses contradictory disposition, failed_capability, or recovery_action on a RefusalDetail and preserves unconsumed single-use inputs intact by move.
/// Arrange: three IngestErrorConstructorParams for UpstreamPackageNotFound mismatching disposition, failed_capability, or recovery_action while carrying one SingleUseWrapper.
/// Act: invoke IngestError::try_new on each contradictory parameter record.
/// Assert: each returns Err matching the whole expected IngestErrorConstructionError with exact RefusalDetailMetadataMismatch fields and recovers the moved SingleUseWrapper intact.
#[test]
fn try_new_refuses_contradictory_refusal_detail_metadata_and_preserves_single_use_inputs() {
    // Arrange
    let expected_inputs = BTreeMap::from([(
        IngestInputSlot::TarballFetchRequest,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
    )]);
    let bad_disposition =
        build_ingest_error_constructor_params(IngestErrorConstructorParamsOverrides {
            disposition: Some(IngestDisposition::PreEffectFailure),
            cause: Some(IngestErrorCauseInput::RefusalDetail(
                IngestRefusalDetail::UpstreamPackageNotFound {
                    source_id: IngestIdentifier::Npm,
                },
            )),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )])),
            ..Default::default()
        });
    let bad_capability =
        build_ingest_error_constructor_params(IngestErrorConstructorParamsOverrides {
            failed_capability: Some(IngestFailedCapability::FamilyDispatch),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )])),
            ..Default::default()
        });
    let bad_recovery =
        build_ingest_error_constructor_params(IngestErrorConstructorParamsOverrides {
            recovery_action: Some(IngestRecoveryAction::RefreshGovernanceSourceKeys),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )])),
            ..Default::default()
        });

    // Act
    let err_disp = IngestError::try_new(bad_disposition)
        .expect_err("mismatched disposition on refusal detail must fail");
    let err_cap = IngestError::try_new(bad_capability)
        .expect_err("mismatched failed_capability on refusal detail must fail");
    let err_rec = IngestError::try_new(bad_recovery)
        .expect_err("mismatched recovery_action on refusal detail must fail");

    // Assert
    let expected_disp_reason = IngestErrorValidationError::RefusalDetailMetadataMismatch {
        expected_disposition: IngestDisposition::ValueRefusal,
        actual_disposition: IngestDisposition::PreEffectFailure,
        expected_capability: IngestFailedCapability::UpstreamTransport,
        actual_capability: IngestFailedCapability::UpstreamTransport,
        expected_recovery: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
        actual_recovery: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
    };
    assert_eq!(
        err_disp,
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
            reason: Some(expected_disp_reason.clone()),
            unconsumed_single_use_inputs: None,
        })
    );
    assert_eq!(err_disp.reason(), &expected_disp_reason);
    assert_eq!(
        err_disp.into_unconsumed_single_use_inputs(),
        expected_inputs
    );

    let expected_cap_reason = IngestErrorValidationError::RefusalDetailMetadataMismatch {
        expected_disposition: IngestDisposition::ValueRefusal,
        actual_disposition: IngestDisposition::ValueRefusal,
        expected_capability: IngestFailedCapability::UpstreamTransport,
        actual_capability: IngestFailedCapability::FamilyDispatch,
        expected_recovery: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
        actual_recovery: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
    };
    assert_eq!(
        err_cap,
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
            reason: Some(expected_cap_reason.clone()),
            unconsumed_single_use_inputs: None,
        })
    );
    assert_eq!(err_cap.reason(), &expected_cap_reason);
    assert_eq!(err_cap.into_unconsumed_single_use_inputs(), expected_inputs);

    let expected_rec_reason = IngestErrorValidationError::RefusalDetailMetadataMismatch {
        expected_disposition: IngestDisposition::ValueRefusal,
        actual_disposition: IngestDisposition::ValueRefusal,
        expected_capability: IngestFailedCapability::UpstreamTransport,
        actual_capability: IngestFailedCapability::UpstreamTransport,
        expected_recovery: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
        actual_recovery: IngestRecoveryAction::RefreshGovernanceSourceKeys,
    };
    assert_eq!(
        err_rec,
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
            reason: Some(expected_rec_reason.clone()),
            unconsumed_single_use_inputs: None,
        })
    );
    assert_eq!(err_rec.reason(), &expected_rec_reason);
    assert_eq!(err_rec.into_unconsumed_single_use_inputs(), expected_inputs);
} // try_new_refuses_contradictory_refusal_detail_metadata_and_preserves_single_use_inputs

/// Covers: XA-04, BRANCH-TRY-NEW-VALID
/// Contract: IngestError::try_new admits valid pre-effect refusal, post-custody member, and non-recoverable refusal combinations matching infallible constructors identically.
/// Arrange: valid IngestErrorConstructorParams for a pre-effect refusal with single-use input, a post-custody member error, and a non-recoverable AlreadyClaimedSingleUseOutput refusal.
/// Act: construct via build_ingest_error (IngestError::try_new) and compare whole-error equality against equivalent infallible constructor outputs.
/// Assert: all three try_new errors equal their corresponding infallible constructor results.
#[test]
fn try_new_admits_valid_refusal_and_member_source_combinations() {
    // Arrange
    let refusal_via_infallible =
        build_recoverable_refusal_ingest_error(RecoverableRefusalIngestErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )])),
            ..Default::default()
        });
    let post_via_infallible =
        build_post_custody_member_ingest_error(PostCustodyMemberIngestErrorParamsOverrides {
            disposition: Some(PostCustodyIngestDisposition::SettledPostEffectFailure),
            failed_capability: Some(IngestFailedCapability::UpstreamTransport),
            recovery_action: Some(IngestRecoveryAction::FallbackToSwarmGrantOrCache),
            ..Default::default()
        });
    let non_recoverable_via_infallible = build_non_recoverable_refusal_ingest_error(
        NonRecoverableRefusalIngestErrorParamsOverrides {
            detail: Some(NonRecoverableIngestRefusalDetail::AlreadyClaimedSingleUseOutput),
            ..Default::default()
        },
    );

    // Act
    let refusal_via_try_new = build_ingest_error(IngestErrorConstructorParamsOverrides {
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            IngestInputSlot::TarballFetchRequest,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        )])),
        ..Default::default()
    });
    let post_via_try_new = build_ingest_error(IngestErrorConstructorParamsOverrides {
        disposition: Some(IngestDisposition::SettledPostEffectFailure),
        failed_capability: Some(IngestFailedCapability::UpstreamTransport),
        recovery_action: Some(IngestRecoveryAction::FallbackToSwarmGrantOrCache),
        ..Default::default()
    });
    let non_recoverable_via_try_new = build_ingest_error(IngestErrorConstructorParamsOverrides {
        cause: Some(IngestErrorCauseInput::RefusalDetail(
            IngestRefusalDetail::AlreadyClaimedSingleUseOutput,
        )),
        ..Default::default()
    });

    // Assert
    assert_eq!(refusal_via_try_new, refusal_via_infallible);
    assert_eq!(post_via_try_new, post_via_infallible);
    assert_eq!(non_recoverable_via_try_new, non_recoverable_via_infallible);
} // try_new_admits_valid_refusal_and_member_source_combinations
