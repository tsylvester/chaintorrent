//! Unit tests for `CasReconcileError` inspection, escalation, recovery action, opaque CAS and store member-source downcasting, single-use extraction/splitting, secret-free `Debug`/`Display` + `Error::source`, and `test-support` outer equality in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyMemberErrorParamsOverrides,
    PreCustodyRefusalErrorParamsOverrides, SampleIdempotencyMemberError,
    SampleIdempotencyMemberErrorOverrides, SupersededFencingTokenContextOverrides,
    build_pre_custody_member_error_params, build_pre_custody_refusal_error_params,
    build_sample_idempotency_member_error, build_superseded_fencing_token_context,
};

use crate::acceptance::CasCompositionRefusal;
use crate::declaration::{
    CasIdentifier, CasOperationKind, CasReadOnlyOperationKind, CasSymlinkPolicyForm,
};
use crate::error::{
    CasDisposition, CasError, CasErrorCauseInput, CasErrorConstructorParamsOverrides,
    CasPreEffectDisposition, CasPreEffectMemberErrorParamsOverrides, CasRecoveryAction,
    CasRefusalDetail, CasSampleMemberError, CasSampleMemberErrorOverrides, build_cas_error,
    build_cas_pre_effect_member_error_params, build_cas_sample_member_error,
};

use super::interface::{
    CasReconcileError, CasReconcileFailureKind, CasReconcileOutcomeCodecError,
    CasReconcileRecordViolation, CasReconcileRetryInputRefusal, CasReconcileUnresolvedCause,
};
use super::mock::{
    CasReconcileErrorRecoverySplitOverrides, CasReconcileSettledFailureOverrides,
    CasReconcileUnresolvedFailureOverrides, build_cas_reconcile_error_recovery_split,
    build_cas_reconcile_settled_failure, build_cas_reconcile_unresolved_failure,
};

struct ExpectedVariantSurface {
    error: CasReconcileError,
    expected_kind: CasReconcileFailureKind,
    expected_settled: bool,
    expected_escalation: bool,
    expected_recovery: CasRecoveryAction,
    expected_cas_disposition: Option<CasDisposition>,
    expected_store_disposition: Option<IdempotencyStoreDisposition>,
    expected_ticket_form: Option<SingleUseFormDescriptor>,
    has_source: bool,
}

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-RECONCILE-ERROR-INSPECT-ESCALATION-AND-DOWNCAST
/// Contract: CasReconcileError projects kind, is_settled_in_store, requires_operator_escalation, recovery_action, borrowed cas_error/store_error, typed opaque member-source downcasts, borrowed single-use ticket metadata, and Error::source across all 14 variants.
/// Arrange: representative values spanning all 14 CasReconcileError variants including opaque CAS and store member sources, a released single-use ticket on SettledCasFailure, and a SupersededFencingToken settlement conflict.
/// Act: query kind, is_settled_in_store, requires_operator_escalation, recovery_action, cas_error, store_error, downcast_cas_member_source, downcast_store_member_source, unconsumed_single_use_ticket, unconsumed_single_use_ticket_form, and Error::source.
/// Assert: every variant yields its exact CasReconcileFailureKind, store-settlement boolean, escalation boolean, safe CasRecoveryAction, optional inner CAS and store dispositions, optional borrowed single-use ticket and form descriptor, typed member downcast, and Error::source.
#[test]
fn reconcile_error_inspection_escalation_and_member_downcasting_cover_all_variants() {
    // Arrange
    let cas_member_err =
        build_cas_sample_member_error(CasSampleMemberErrorOverrides { code: Some(503) });
    let store_sample_err =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides::default());
    let store_err_member = IdempotencyStoreError::from_pre_custody_member(
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            source: Some(Box::new(store_sample_err.clone())),
            unconsumed_single_use_slots: Some(Vec::new()),
        }),
    );
    let superseded_store_err = IdempotencyStoreError::from_pre_custody_refusal(
        build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            refusal: Some(IdempotencyStorePreCustodyRefusal::SupersededFencingToken(
                Box::new(build_superseded_fencing_token_context(
                    SupersededFencingTokenContextOverrides::default(),
                )),
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
        }),
    );
    let cas_err_member = CasError::from_pre_effect_member(
        build_cas_pre_effect_member_error_params(CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(CasIdentifier::Filesystem),
            source: Some(Box::new(cas_member_err)),
            unconsumed_single_use_ticket: Some(None),
        }),
    );
    let inspect_ticket_bytes = b"INSPECT_TICKET16";
    let inspect_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: inspect_ticket_bytes.len(),
    };
    let inspect_ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(inspect_ticket_form),
        material: Some(SingleUseMaterial::Public(inspect_ticket_bytes.to_vec())),
    });
    let expected_inspect_ticket =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(inspect_ticket_form),
            material: Some(SingleUseMaterial::Public(inspect_ticket_bytes.to_vec())),
        });

    let variants = vec![
        ExpectedVariantSurface {
            error: CasReconcileError::UnselectedCasMember {
                identifier: CasIdentifier::Filesystem,
            },
            expected_kind: CasReconcileFailureKind::UnselectedCasMember,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: false,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::UnselectedStoreMember {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            expected_kind: CasReconcileFailureKind::UnselectedStoreMember,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: false,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::ZeroObservationTimestamp,
            expected_kind: CasReconcileFailureKind::ZeroObservationTimestamp,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: false,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::SagaRunScopeRejected,
            expected_kind: CasReconcileFailureKind::SagaRunScopeRejected,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: false,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::ReadOnlyOperationRejected {
                operation: CasReadOnlyOperationKind::InspectCachePolicy,
            },
            expected_kind: CasReconcileFailureKind::ReadOnlyOperationRejected,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: false,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::CasAcceptance(Box::new(
                CasCompositionRefusal::SymlinkPolicyViolation {
                    requested_policy: CasSymlinkPolicyForm::SymlinksPermitted,
                },
            )),
            expected_kind: CasReconcileFailureKind::CasAcceptance,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: true,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::StoreHolderPermissionMissing {
                missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            },
            expected_kind: CasReconcileFailureKind::StoreHolderPermissionMissing,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: false,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::UnsupportedStoreRecordVersion {
                required_version: SettlementOutcomeRecordVersion::V1,
            },
            expected_kind: CasReconcileFailureKind::UnsupportedStoreRecordVersion,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: false,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::RetryInputMismatch(Box::new(
                CasReconcileRetryInputRefusal::OperationMismatch {
                    expected_operation: CasOperationKind::CommitArtifact,
                    actual_operation: CasOperationKind::PinProject,
                },
            )),
            expected_kind: CasReconcileFailureKind::RetryInputMismatch,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::VerifyPlanAndMemberWiring,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: true,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::IdempotencyStore(Box::new(store_err_member)),
            expected_kind: CasReconcileFailureKind::IdempotencyStore,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect,
            expected_cas_disposition: None,
            expected_store_disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            expected_ticket_form: None,
            has_source: true,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::UnexpectedStoreOutputArm {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            },
            expected_kind: CasReconcileFailureKind::UnexpectedStoreOutputArm,
            expected_settled: false,
            expected_escalation: true,
            expected_recovery: CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: false,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::ReclaimedRecordViolation(Box::new(
                CasReconcileRecordViolation::UnexpectedDeduplicationOnRootlessOperation,
            )),
            expected_kind: CasReconcileFailureKind::ReclaimedRecordViolation,
            expected_settled: false,
            expected_escalation: true,
            expected_recovery: CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate,
            expected_cas_disposition: None,
            expected_store_disposition: None,
            expected_ticket_form: None,
            has_source: true,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::SettledCasFailure(Box::new(
                build_cas_reconcile_settled_failure(CasReconcileSettledFailureOverrides {
                    released_single_use_ticket: Some(Some(inspect_ticket)),
                    ..Default::default()
                }),
            )),
            expected_kind: CasReconcileFailureKind::SettledCasFailure,
            expected_settled: true,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource,
            expected_cas_disposition: Some(CasDisposition::ValueRefusal),
            expected_store_disposition: None,
            expected_ticket_form: Some(inspect_ticket_form),
            has_source: true,
        },
        ExpectedVariantSurface {
            error: CasReconcileError::UnresolvedInFlight(Box::new(
                build_cas_reconcile_unresolved_failure(CasReconcileUnresolvedFailureOverrides {
                    cause: Some(CasReconcileUnresolvedCause::SettlementStoreCall(Box::new(
                        superseded_store_err,
                    ))),
                    ..Default::default()
                }),
            )),
            expected_kind: CasReconcileFailureKind::UnresolvedInFlight,
            expected_settled: false,
            expected_escalation: false,
            expected_recovery: CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey,
            expected_cas_disposition: None,
            expected_store_disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
            expected_ticket_form: None,
            has_source: true,
        },
    ];

    let unresolved_cas = CasReconcileError::UnresolvedInFlight(Box::new(
        build_cas_reconcile_unresolved_failure(CasReconcileUnresolvedFailureOverrides {
            cause: Some(CasReconcileUnresolvedCause::CasExecution(Box::new(
                cas_err_member,
            ))),
            ..Default::default()
        }),
    ));

    // Act
    let unresolved_cas_escalation = unresolved_cas.requires_operator_escalation();
    let unresolved_cas_disposition = unresolved_cas.cas_error().map(CasError::disposition);
    let unresolved_store_disposition = unresolved_cas
        .store_error()
        .map(IdempotencyStoreError::disposition);
    let unresolved_cas_downcast = unresolved_cas
        .downcast_cas_member_source::<CasSampleMemberError>()
        .copied();
    let unresolved_store_downcast = unresolved_cas
        .downcast_store_member_source::<SampleIdempotencyMemberError>()
        .cloned();
    let unresolved_cas_recovery = unresolved_cas.recovery_action();

    // Assert
    for case in variants {
        assert_eq!(case.error.kind(), case.expected_kind);
        assert_eq!(case.error.is_settled_in_store(), case.expected_settled);
        assert_eq!(
            case.error.requires_operator_escalation(),
            case.expected_escalation
        );
        assert_eq!(case.error.recovery_action(), case.expected_recovery);
        assert_eq!(
            case.error.cas_error().map(CasError::disposition),
            case.expected_cas_disposition
        );
        assert_eq!(
            case.error
                .store_error()
                .map(IdempotencyStoreError::disposition),
            case.expected_store_disposition
        );
        assert_eq!(
            case.error.unconsumed_single_use_ticket_form(),
            case.expected_ticket_form
        );
        if case.expected_kind == CasReconcileFailureKind::SettledCasFailure {
            assert_eq!(
                case.error.unconsumed_single_use_ticket(),
                Some(&expected_inspect_ticket)
            );
        } else {
            assert!(case.error.unconsumed_single_use_ticket().is_none());
        }
        assert_eq!(case.error.source().is_some(), case.has_source);
        if case.expected_kind == CasReconcileFailureKind::IdempotencyStore {
            assert_eq!(
                case.error
                    .downcast_store_member_source::<SampleIdempotencyMemberError>(),
                Some(&store_sample_err)
            );
            assert!(
                case.error
                    .downcast_cas_member_source::<CasSampleMemberError>()
                    .is_none()
            );
        }
    }

    assert!(unresolved_cas_escalation);
    assert_eq!(
        unresolved_cas_disposition,
        Some(CasDisposition::PreEffectFailure)
    );
    assert_eq!(unresolved_store_disposition, None);
    assert_eq!(unresolved_cas_downcast, Some(cas_member_err));
    assert_eq!(unresolved_store_downcast, None);
    assert_eq!(
        unresolved_cas_recovery,
        CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect
    );
} // reconcile_error_inspection_escalation_and_member_downcasting_cover_all_variants

/// Covers: XA-03@v3, PR-04@v3, BRANCH-RECONCILE-ERROR-EXTRACT-AND-SPLIT-SINGLE-USE, BRANCH-RECONCILE-ERROR-DIAGNOSTICS-SECRET-FREE, BRANCH-TEST-RECONCILE-ERROR-OUTER-EQ
/// Contract: single-use extraction moves released_single_use_ticket out of SettledCasFailure preserving opaque member sources while returning None on non-SettledCasFailure; Debug, Display, and Error::source across outer and sub-errors emit secret-free diagnostics; test-support PartialEq/Eq compares outer fields and single-use payload bytes in constant time.
/// Arrange: SettledCasFailure instances carrying marker-filled SingleUseWrapper values (including an opaque CasSampleMemberError instance), UnselectedCasMember, UnresolvedInFlight, retry/codec/record sub-errors, and CasReconcileErrorRecoverySplit values.
/// Act: format Debug and Display and query Error::source across error types, compare equal and unequal CasReconcileError and CasReconcileErrorRecoverySplit values via PartialEq, and consume SettledCasFailure and UnselectedCasMember via into_recovery_split and into_unconsumed_single_use_ticket.
/// Assert: Debug/Display across outer, unresolved, retry, codec, and record errors format secret-free diagnostics with exact Error::source posture; PartialEq matches identical outer/ticket structures and rejects differing ticket bytes or split payloads; into_recovery_split and into_unconsumed_single_use_ticket move Some(ticket) from SettledCasFailure preserving opaque member downcasting and return None ticket on UnselectedCasMember.
#[test]
fn reconcile_error_recovery_split_secret_free_diagnostics_and_outer_eq_hold() {
    // Arrange
    let marker = b"TICKET_SECRET_M!";
    let other_marker = b"TICKET_OTHER__M!";
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: marker.len(),
    };
    let ticket_a1 = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ticket_form),
        material: Some(SingleUseMaterial::Public(marker.to_vec())),
    });
    let ticket_a2 = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ticket_form),
        material: Some(SingleUseMaterial::Public(marker.to_vec())),
    });
    let ticket_member = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ticket_form),
        material: Some(SingleUseMaterial::Public(marker.to_vec())),
    });
    let expected_ticket_split =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Public(marker.to_vec())),
        });
    let expected_ticket_direct =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Public(marker.to_vec())),
        });
    let expected_ticket_member =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Public(marker.to_vec())),
        });
    let ticket_b = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ticket_form),
        material: Some(SingleUseMaterial::Public(other_marker.to_vec())),
    });
    let settled_a1 = CasReconcileError::SettledCasFailure(Box::new(
        build_cas_reconcile_settled_failure(CasReconcileSettledFailureOverrides {
            observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            cas_error: Some(build_cas_error(CasErrorConstructorParamsOverrides {
                disposition: Some(CasDisposition::ValueRefusal),
                operation: Some(CasOperationKind::CommitArtifact),
                cause: Some(CasErrorCauseInput::Refusal {
                    member: Some(CasIdentifier::Filesystem),
                    detail: CasRefusalDetail::SymlinkEntryRejected,
                }),
                unconsumed_single_use_ticket: Some(None),
            })),
            released_single_use_ticket: Some(Some(ticket_a1)),
            ..Default::default()
        }),
    ));
    let settled_a2 = CasReconcileError::SettledCasFailure(Box::new(
        build_cas_reconcile_settled_failure(CasReconcileSettledFailureOverrides {
            observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            cas_error: Some(build_cas_error(CasErrorConstructorParamsOverrides {
                disposition: Some(CasDisposition::ValueRefusal),
                operation: Some(CasOperationKind::CommitArtifact),
                cause: Some(CasErrorCauseInput::Refusal {
                    member: Some(CasIdentifier::Filesystem),
                    detail: CasRefusalDetail::SymlinkEntryRejected,
                }),
                unconsumed_single_use_ticket: Some(None),
            })),
            released_single_use_ticket: Some(Some(ticket_a2)),
            ..Default::default()
        }),
    ));
    let settled_b = CasReconcileError::SettledCasFailure(Box::new(
        build_cas_reconcile_settled_failure(CasReconcileSettledFailureOverrides {
            observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            released_single_use_ticket: Some(Some(ticket_b)),
            ..Default::default()
        }),
    ));
    let cas_member_err =
        build_cas_sample_member_error(CasSampleMemberErrorOverrides { code: Some(504) });
    let settled_member = CasReconcileError::SettledCasFailure(Box::new(
        build_cas_reconcile_settled_failure(CasReconcileSettledFailureOverrides {
            observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            cas_error: Some(CasError::from_pre_effect_member(
                build_cas_pre_effect_member_error_params(CasPreEffectMemberErrorParamsOverrides {
                    disposition: Some(CasPreEffectDisposition::ValueRefusal),
                    operation: Some(CasOperationKind::CommitArtifact),
                    member: Some(CasIdentifier::Filesystem),
                    source: Some(Box::new(cas_member_err)),
                    unconsumed_single_use_ticket: Some(None),
                }),
            )),
            released_single_use_ticket: Some(Some(ticket_member)),
            ..Default::default()
        }),
    ));
    let unselected_direct = CasReconcileError::UnselectedCasMember {
        identifier: CasIdentifier::Filesystem,
    };
    let unselected_for_split = CasReconcileError::UnselectedCasMember {
        identifier: CasIdentifier::Filesystem,
    };
    let unresolved_err = CasReconcileError::UnresolvedInFlight(Box::new(
        build_cas_reconcile_unresolved_failure(CasReconcileUnresolvedFailureOverrides {
            cause: Some(CasReconcileUnresolvedCause::ResumableCommitRemainsProvisional),
            ..Default::default()
        }),
    ));
    let retry_err = CasReconcileRetryInputRefusal::OperationMismatch {
        expected_operation: CasOperationKind::CommitArtifact,
        actual_operation: CasOperationKind::PinProject,
    };
    let codec_err = CasReconcileOutcomeCodecError::TrailingOutcomeBytes { remaining_bytes: 3 };
    let record_err = CasReconcileRecordViolation::SecretCustodyForbiddenInPlaintextCas {
        secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
    };
    let split_default = build_cas_reconcile_error_recovery_split(
        CasReconcileErrorRecoverySplitOverrides::default(),
    );
    let expected_split =
        build_cas_reconcile_error_recovery_split(CasReconcileErrorRecoverySplitOverrides {
            unconsumed_single_use_ticket: Some(Some(expected_ticket_split)),
            ..Default::default()
        });

    // Act
    let debug_text = format!("{settled_a1:?}");
    let display_text = format!("{settled_a1}");
    let unresolved_debug = format!("{unresolved_err:?}");
    let unresolved_display = format!("{unresolved_err}");
    let retry_display = format!("{retry_err}");
    let codec_display = format!("{codec_err}");
    let record_display = format!("{record_err}");
    let eq_same = settled_a1 == settled_a2;
    let eq_diff = settled_a1 == settled_b;
    let split = settled_a1.into_recovery_split();
    let member_split = settled_member.into_recovery_split();
    let extracted_direct = settled_a2.into_unconsumed_single_use_ticket();
    let none_extracted = unselected_direct.into_unconsumed_single_use_ticket();
    let unselected_split = unselected_for_split.into_recovery_split();

    // Assert
    assert!(display_text.contains("cas_reconcile"));
    assert!(
        display_text.contains(CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource.name())
    );
    assert!(!debug_text.contains("TICKET_SECRET_M!"));
    assert!(!display_text.contains("TICKET_SECRET_M!"));
    assert!(unresolved_debug.contains("ResumableCommitRemainsProvisional"));
    assert!(unresolved_display.contains("cas_reconcile"));
    assert!(unresolved_err.source().is_some());
    assert!(retry_display.contains("commit_artifact"));
    assert!(retry_err.source().is_none());
    assert!(codec_display.contains("3"));
    assert!(codec_err.source().is_none());
    assert!(record_display.contains("holder_seed"));
    assert!(record_err.source().is_none());
    assert!(eq_same);
    assert!(!eq_diff);
    assert_eq!(split, expected_split);
    assert_ne!(split, split_default);
    assert_eq!(split.error, split_default.error);
    assert!(split.error.unconsumed_single_use_ticket().is_none());
    assert_eq!(
        member_split
            .error
            .downcast_cas_member_source::<CasSampleMemberError>(),
        Some(&cas_member_err)
    );
    assert_eq!(
        member_split.unconsumed_single_use_ticket,
        Some(expected_ticket_member)
    );
    assert_eq!(extracted_direct, Some(expected_ticket_direct));
    assert!(none_extracted.is_none());
    assert_eq!(
        unselected_split.error,
        CasReconcileError::UnselectedCasMember {
            identifier: CasIdentifier::Filesystem,
        }
    );
    assert!(unselected_split.unconsumed_single_use_ticket.is_none());
} // reconcile_error_recovery_split_secret_free_diagnostics_and_outer_eq_hold
