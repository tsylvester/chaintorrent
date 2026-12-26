//! Unit tests covering `IpcOperatorEscalationError` construction, inspection, inner-error reference accessors, `Error::source`, family-error conversion, and `test-support` builders (`XA-04`, `RO-05`).

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind, build_fencing_token,
};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, SampleIdempotencyMemberError,
    SampleIdempotencyMemberErrorOverrides, build_idempotency_store_error,
    build_sample_idempotency_member_error,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, OperatorEscalationDeclarationError,
    OperatorEscalationIdentifier, OperatorEscalationReceiptFormDescriptor, OperatorRecoveryAction,
};
use operator_escalation_port::error::{
    OperatorEscalationDisposition, OperatorEscalationErrorCause,
    OperatorEscalationErrorConstructorParamsOverrides, OperatorEscalationTypedFailure,
    build_operator_escalation_error,
};

use crate::declaration::ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX;

use super::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationDiagnostics,
    IpcOperatorEscalationDiagnosticsOverrides, IpcOperatorEscalationError,
    IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorKind,
    IpcOperatorEscalationErrorOverrides, IpcOperatorEscalationErrorParams,
    IpcOperatorEscalationErrorParamsOverrides, IpcReceiptMismatchKind, IpcSettledOutcomeFaultKind,
    IpcTransportFailureKind, IpcTransportPhase, build_ipc_operator_escalation_diagnostics,
    build_ipc_operator_escalation_error, build_ipc_operator_escalation_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04@v4, RO-05@v2, BRANCH-ERROR-NEW, BRANCH-ERROR-INSPECT-AND-DIAGNOSTICS
/// Contract: IpcOperatorEscalationError::new moves cause, escalated_capability, and durable_job_state into private fields, exposes exact non-consuming inspectors and expected_receipt_outcome_slot_index(), and builds matching copyable IpcOperatorEscalationDiagnostics.
/// Arrange: default and overridden IpcOperatorEscalationErrorParams built via test-support builders.
/// Act: construct IpcOperatorEscalationError::new, query every accessor, and compare diagnostics() with build_ipc_operator_escalation_diagnostics.
/// Assert: all four error/diagnostics types satisfy Send + Sync + 'static, member_identifier is Ipc, expected_receipt_outcome_slot_index equals ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX (0_u16), all accessors and diagnostics match expected values, and builders honor Some(None) overrides.
#[test]
fn error_new_inspectors_diagnostics_and_builders_satisfy_contract() {
    // Arrange
    assert_send_sync_static::<IpcOperatorEscalationErrorCause>();
    assert_send_sync_static::<IpcOperatorEscalationErrorParams>();
    assert_send_sync_static::<IpcOperatorEscalationError>();
    assert_send_sync_static::<IpcOperatorEscalationDiagnostics>();

    let default_params = build_ipc_operator_escalation_error_params(
        IpcOperatorEscalationErrorParamsOverrides::default(),
    );
    let expected_default_diagnostics = build_ipc_operator_escalation_diagnostics(
        IpcOperatorEscalationDiagnosticsOverrides::default(),
    );

    // Act
    let default_error = IpcOperatorEscalationError::new(default_params);
    let built_default =
        build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides::default());
    let overridden_none =
        build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
            cause: Some(IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                fault_kind: IpcSettledOutcomeFaultKind::UnexpectedCustodyMode,
            }),
            escalated_capability: Some(None),
            durable_job_state: Some(None),
        });
    let expected_overridden_diagnostics =
        build_ipc_operator_escalation_diagnostics(IpcOperatorEscalationDiagnosticsOverrides {
            error_kind: Some(IpcOperatorEscalationErrorKind::SettledOutcomeCorrupt),
            call_phase: Some(IpcEscalationCallPhase::ReplayVerification),
            disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
            degraded_dependency: Some(DegradedDependencyKind::DurableStore),
            recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
            escalated_capability: Some(None),
            durable_job_state: Some(None),
            ..Default::default()
        });

    // Assert
    assert_eq!(default_error, built_default);
    assert_eq!(
        IpcOperatorEscalationError::expected_receipt_outcome_slot_index(),
        ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
    );
    assert_eq!(
        default_error.member_identifier(),
        OperatorEscalationIdentifier::Ipc
    );
    assert_eq!(
        default_error.kind(),
        IpcOperatorEscalationErrorKind::Transport
    );
    assert_eq!(
        default_error.call_phase(),
        IpcEscalationCallPhase::PreDispatch
    );
    assert_eq!(
        default_error.cause(),
        &IpcOperatorEscalationErrorCause::Transport {
            phase: IpcTransportPhase::ConnectBeforeTransmit,
            failure_kind: IpcTransportFailureKind::ConnectionRefused,
        }
    );
    assert_eq!(
        default_error.disposition(),
        OperatorEscalationDisposition::PreEffectFailure
    );
    assert_eq!(
        default_error.degraded_dependency(),
        DegradedDependencyKind::LocalIpcChannel
    );
    assert_eq!(
        default_error.compatibility_status(),
        EscalationCompatibilityStatus::SuiteAdmitted
    );
    assert_eq!(
        default_error.recovery_action(),
        OperatorRecoveryAction::RunGuidedRepair
    );
    assert_eq!(
        default_error.escalated_capability(),
        Some(EscalatedCapabilityKind::IdempotencyCustody)
    );
    assert_eq!(
        default_error.durable_job_state(),
        Some(EscalatedDurableJobState::LapsedInFlightUnresolvable)
    );
    assert_eq!(default_error.diagnostics(), expected_default_diagnostics);
    assert_eq!(overridden_none.escalated_capability(), None);
    assert_eq!(overridden_none.durable_job_state(), None);
    assert_eq!(
        overridden_none.diagnostics(),
        expected_overridden_diagnostics
    );
} // error_new_inspectors_diagnostics_and_builders_satisfy_contract

/// Covers: XA-04@v4, RO-05@v2, BRANCH-ERROR-INNER-IDEMPOTENCY-STORE, BRANCH-ERROR-INNER-CLOCK, BRANCH-ERROR-INNER-DECLARATION-CODEC, BRANCH-ERROR-INNER-NONE
/// Contract: typed inner-error accessors and std::error::Error::source expose IdempotencyStoreError, ClockError, and OperatorEscalationDeclarationError unchanged on their respective variants and return None across all 11 adapter-local variants.
/// Arrange: errors wrapping IdempotencyStoreError (carrying SampleIdempotencyMemberError), ClockError (carrying SyntheticClockMemberError), OperatorEscalationDeclarationError, plus all 11 adapter-local causes.
/// Act: query idempotency_store_error(), clock_error(), declaration_error(), and Error::source() on each error.
/// Assert: each wrapped cause matches whole-error equality and downcasts via Error::source() (including nested member errors), non-matching typed accessors return None, and all 11 adapter-local causes return None everywhere.
#[test]
fn error_inner_accessors_and_std_source_preserve_callee_errors_unchanged() {
    // Arrange
    let sample_store_member =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
            code: Some(42_u32),
            detail: Some("redb_page_fault".to_owned()),
        });
    let expected_store_error = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
            sample_store_member.clone(),
        ))),
        ..Default::default()
    });
    let store_error_wrapper =
        build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
            cause: Some(IpcOperatorEscalationErrorCause::IdempotencyStore {
                phase: IpcEscalationCallPhase::PreDispatch,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                        operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                            sample_store_member.clone(),
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            ..Default::default()
        });

    let sample_clock_member =
        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::WallClockSample),
            diagnostic_code: Some(707_u32),
        });
    let expected_clock_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(sample_clock_member)),
    });
    let clock_error_wrapper =
        build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
            cause: Some(IpcOperatorEscalationErrorCause::Clock {
                phase: IpcEscalationCallPhase::PreDispatch,
                operation: IpcEscalationClockOperation::WallClock,
                source: Box::new(build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::PreEffectFailure),
                    cause: Some(ClockErrorCause::from_member_error(sample_clock_member)),
                })),
            }),
            ..Default::default()
        });

    let expected_decl_error =
        OperatorEscalationDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 };
    let decl_error_wrapper =
        build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
            cause: Some(IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                source: Box::new(expected_decl_error.clone()),
            }),
            ..Default::default()
        });

    let presented =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });
    let active = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(6) });
    let adapter_local_errors: Vec<(&'static str, IpcOperatorEscalationError)> = vec![
        (
            "BRANCH-ERROR-INNER-NONE transport",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::Transport {
                    phase: IpcTransportPhase::ConnectBeforeTransmit,
                    failure_kind: IpcTransportFailureKind::ConnectionRefused,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE call_deadline_elapsed",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                    phase: IpcEscalationCallPhase::PreDispatch,
                    deadline_millis: 500,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE call_cancelled",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::CallCancelled {
                    phase: IpcEscalationCallPhase::InFlightDispatch,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE alert_frame_too_large",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                    encoded_bytes: 8_500,
                    max_frame_bytes: 8_192,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE receipt_frame_too_large",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
                    announced_bytes: 300,
                    max_frame_bytes: 256,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE receipt_identity_mismatch",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                    mismatch_kind: IpcReceiptMismatchKind::FormDescriptor,
                    expected_form:
                        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE settled_outcome_corrupt",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                    fault_kind: IpcSettledOutcomeFaultKind::MissingReceiptSlot,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE superseded_reconcile_token",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::SupersededReconcileToken {
                    presented_token: presented,
                    active_token: active,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE sink_policy_rejected",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::SinkPolicyRejected),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE observed_rejection_settled",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ERROR-INNER-NONE notification_delivery_failed",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::NotificationDeliveryFailed),
                ..Default::default()
            }),
        ),
    ];

    // Act
    let store_via_accessor = store_error_wrapper.idempotency_store_error();
    let store_via_source = store_error_wrapper
        .source()
        .and_then(|source| source.downcast_ref::<IdempotencyStoreError>());
    let store_nested = store_via_accessor
        .and_then(IdempotencyStoreError::downcast_member_source::<SampleIdempotencyMemberError>);

    let clock_via_accessor = clock_error_wrapper.clock_error();
    let clock_via_source = clock_error_wrapper
        .source()
        .and_then(|source| source.downcast_ref::<ClockError>());
    let clock_nested = clock_via_accessor
        .and_then(ClockError::downcast_member_source::<SyntheticClockMemberError>);

    let decl_via_accessor = decl_error_wrapper.declaration_error();
    let decl_via_source = decl_error_wrapper
        .source()
        .and_then(|source| source.downcast_ref::<OperatorEscalationDeclarationError>());

    let adapter_local_results: Vec<_> = adapter_local_errors
        .iter()
        .map(|&(label, ref local_error)| {
            (
                label,
                local_error.idempotency_store_error().is_none(),
                local_error.clock_error().is_none(),
                local_error.declaration_error().is_none(),
                local_error.source().is_none(),
            )
        })
        .collect();

    // Assert
    assert_eq!(store_via_accessor, Some(&expected_store_error));
    assert_eq!(store_via_source, Some(&expected_store_error));
    assert_eq!(store_nested, Some(&sample_store_member));
    assert_eq!(store_error_wrapper.clock_error(), None);
    assert_eq!(store_error_wrapper.declaration_error(), None);

    assert_eq!(clock_via_accessor, Some(&expected_clock_error));
    assert_eq!(clock_via_source, Some(&expected_clock_error));
    assert_eq!(clock_nested, Some(&sample_clock_member));
    assert_eq!(clock_error_wrapper.idempotency_store_error(), None);
    assert_eq!(clock_error_wrapper.declaration_error(), None);

    assert_eq!(decl_via_accessor, Some(&expected_decl_error));
    assert_eq!(decl_via_source, Some(&expected_decl_error));
    assert_eq!(decl_error_wrapper.idempotency_store_error(), None);
    assert_eq!(decl_error_wrapper.clock_error(), None);

    for (label, no_store, no_clock, no_decl, no_source) in adapter_local_results {
        assert!(no_store, "{label}: idempotency_store_error");
        assert!(no_clock, "{label}: clock_error");
        assert!(no_decl, "{label}: declaration_error");
        assert!(no_source, "{label}: Error::source");
    }
} // error_inner_accessors_and_std_source_preserve_callee_errors_unchanged

/// Covers: XA-04@v4, RO-05@v2, BRANCH-ERROR-INTO-TYPED-FAILURE, BRANCH-ERROR-INTO-FAMILY-ERROR
/// Contract: into_typed_failure boxes IpcOperatorEscalationError unchanged under OperatorEscalationTypedFailure::MemberSource with Some(Ipc) and derived disposition, and into_family_error constructs an OperatorEscalationError whose downcast_member_source_ref recovers the unchanged IpcOperatorEscalationError and nested inner callee errors.
/// Arrange: IdempotencyStore-backed IpcOperatorEscalationError instances (carrying SampleIdempotencyMemberError) and expected outer OperatorEscalationTypedFailure and OperatorEscalationError fixtures built directly from owning builders.
/// Act: convert one instance via into_typed_failure() and another via into_family_error(), then downcast opaque member sources on both and reach nested store and leaf member errors.
/// Assert: typed failure matches MemberSource with Some(Ipc) and exact disposition and downcasts to expected IpcOperatorEscalationError; family error equals expected OperatorEscalationError and recovers IpcOperatorEscalationError, inner IdempotencyStoreError, and SampleIdempotencyMemberError unchanged.
#[test]
fn error_converts_into_typed_failure_and_family_error_with_intact_nested_recovery() {
    // Arrange
    let sample_store_member =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
            code: Some(909_u32),
            detail: Some("durable_lock_busy".to_owned()),
        });
    let expected_store_error = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
            sample_store_member.clone(),
        ))),
        ..Default::default()
    });
    let expected_ipc_error =
        build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
            cause: Some(IpcOperatorEscalationErrorCause::IdempotencyStore {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                        operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                            sample_store_member.clone(),
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            escalated_capability: Some(Some(EscalatedCapabilityKind::FilesystemCommit)),
            durable_job_state: Some(Some(EscalatedDurableJobState::FinalizerBlocked)),
        });
    let error_for_typed_failure =
        build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
            cause: Some(IpcOperatorEscalationErrorCause::IdempotencyStore {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                        operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                            sample_store_member.clone(),
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            escalated_capability: Some(Some(EscalatedCapabilityKind::FilesystemCommit)),
            durable_job_state: Some(Some(EscalatedDurableJobState::FinalizerBlocked)),
        });
    let error_for_family_error =
        build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
            cause: Some(IpcOperatorEscalationErrorCause::IdempotencyStore {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                        operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                            sample_store_member.clone(),
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            escalated_capability: Some(Some(EscalatedCapabilityKind::FilesystemCommit)),
            durable_job_state: Some(Some(EscalatedDurableJobState::FinalizerBlocked)),
        });
    let expected_typed_failure = OperatorEscalationTypedFailure::MemberSource {
        disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
        source: Box::new(build_ipc_operator_escalation_error(
            IpcOperatorEscalationErrorOverrides::default(),
        )),
        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
    };
    let expected_family_error =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::AmbiguousInFlightFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides::default()),
            ))),
            degraded_dependency: Some(DegradedDependencyKind::DurableStore),
            recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
            member_identifier: Some(Some(OperatorEscalationIdentifier::Ipc)),
            idempotency_key: Some(None),
            escalated_capability: Some(Some(EscalatedCapabilityKind::FilesystemCommit)),
        });

    // Act
    let typed_failure = error_for_typed_failure.into_typed_failure();
    let typed_failure_member = match &typed_failure {
        OperatorEscalationTypedFailure::MemberSource { source, .. } => {
            source.downcast_ref::<IpcOperatorEscalationError>()
        }
        OperatorEscalationTypedFailure::ReceiptFormRefusal { .. }
        | OperatorEscalationTypedFailure::UnselectedIdentifier { .. }
        | OperatorEscalationTypedFailure::ReplayedFailure { .. }
        | OperatorEscalationTypedFailure::LiveLeaseConflict { .. }
        | OperatorEscalationTypedFailure::KeyPayloadMismatch { .. }
        | OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput { .. } => None,
    };
    let family_error = error_for_family_error.into_family_error();
    let recovered_member = family_error.downcast_member_source_ref::<IpcOperatorEscalationError>();
    let recovered_nested_store =
        recovered_member.and_then(IpcOperatorEscalationError::idempotency_store_error);
    let recovered_leaf_member = recovered_nested_store
        .and_then(IdempotencyStoreError::downcast_member_source::<SampleIdempotencyMemberError>);

    // Assert
    assert_eq!(typed_failure, expected_typed_failure);
    assert_eq!(typed_failure_member, Some(&expected_ipc_error));
    assert_eq!(family_error, expected_family_error);
    assert_eq!(family_error.idempotency_key(), None);
    assert_eq!(
        family_error.member_identifier(),
        Some(OperatorEscalationIdentifier::Ipc)
    );
    assert_eq!(recovered_member, Some(&expected_ipc_error));
    assert_eq!(recovered_nested_store, Some(&expected_store_error));
    assert_eq!(recovered_leaf_member, Some(&sample_store_member));
} // error_converts_into_typed_failure_and_family_error_with_intact_nested_recovery
