//! Unit tests covering `IpcOperatorEscalationErrorCause` kind, call-phase, and `RO-05` diagnostics projections (`XA-04`, `RO-05`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind, build_fencing_token,
};
use clock_port::error::{ClockErrorConstructorParamsOverrides, build_clock_error};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides,
    build_idempotency_store_cause, build_idempotency_store_error,
    build_sample_idempotency_member_error,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalationCompatibilityStatus, OperatorEscalationDeclarationError,
    OperatorEscalationReceiptFormDescriptor, OperatorRecoveryAction,
};

use super::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationErrorCause,
    IpcOperatorEscalationErrorKind, IpcReceiptMismatchKind, IpcSettledOutcomeFaultKind,
    IpcTransportFailureKind, IpcTransportPhase,
};

/// Covers: XA-04@v4, RO-05@v2, BRANCH-CAUSE-KIND-AND-PHASE
/// Contract: IpcOperatorEscalationErrorCause::kind and call_phase map all 14 variants to their matching IpcOperatorEscalationErrorKind and resolved IpcEscalationCallPhase.
/// Arrange: labeled table of representative causes covering all 14 IpcOperatorEscalationErrorCause variants (plus both IpcTransportPhase values).
/// Act: evaluate kind() and call_phase() on every cause.
/// Assert: every labeled row yields its exact declared IpcOperatorEscalationErrorKind and IpcEscalationCallPhase, covering all 14 IpcOperatorEscalationErrorKind::ALL entries.
#[test]
fn cause_projects_kind_and_call_phase_across_all_fourteen_variants() {
    // Arrange
    let presented =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let active = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let cases = vec![
        (
            "BRANCH-CAUSE-KIND-AND-PHASE idempotency_store",
            IpcOperatorEscalationErrorCause::IdempotencyStore {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                        ..Default::default()
                    },
                )),
            },
            IpcOperatorEscalationErrorKind::IdempotencyStore,
            IpcEscalationCallPhase::OutcomeSettlement,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE clock",
            IpcOperatorEscalationErrorCause::Clock {
                phase: IpcEscalationCallPhase::PreDispatch,
                operation: IpcEscalationClockOperation::WallClock,
                source: Box::new(build_clock_error(
                    ClockErrorConstructorParamsOverrides::default(),
                )),
            },
            IpcOperatorEscalationErrorKind::Clock,
            IpcEscalationCallPhase::PreDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE product_codec",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::ReplayVerification,
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            IpcOperatorEscalationErrorKind::ProductCodec,
            IpcEscalationCallPhase::ReplayVerification,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE transport connect_before_transmit",
            IpcOperatorEscalationErrorCause::Transport {
                phase: IpcTransportPhase::ConnectBeforeTransmit,
                failure_kind: IpcTransportFailureKind::ConnectionRefused,
            },
            IpcOperatorEscalationErrorKind::Transport,
            IpcEscalationCallPhase::PreDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE transport active_frame_exchange",
            IpcOperatorEscalationErrorCause::Transport {
                phase: IpcTransportPhase::ActiveFrameExchange,
                failure_kind: IpcTransportFailureKind::PeerDisconnected,
            },
            IpcOperatorEscalationErrorKind::Transport,
            IpcEscalationCallPhase::InFlightDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE call_deadline_elapsed",
            IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                deadline_millis: 5_000,
            },
            IpcOperatorEscalationErrorKind::CallDeadlineElapsed,
            IpcEscalationCallPhase::InFlightDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE call_cancelled",
            IpcOperatorEscalationErrorCause::CallCancelled {
                phase: IpcEscalationCallPhase::PostSettlement,
            },
            IpcOperatorEscalationErrorKind::CallCancelled,
            IpcEscalationCallPhase::PostSettlement,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE alert_frame_too_large",
            IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                encoded_bytes: 9_000,
                max_frame_bytes: 8_192,
            },
            IpcOperatorEscalationErrorKind::AlertFrameTooLarge,
            IpcEscalationCallPhase::PreDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE receipt_frame_too_large",
            IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
                announced_bytes: 512,
                max_frame_bytes: 256,
            },
            IpcOperatorEscalationErrorKind::ReceiptFrameTooLarge,
            IpcEscalationCallPhase::InFlightDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE receipt_identity_mismatch",
            IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::FencingToken,
                expected_form:
                    OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            },
            IpcOperatorEscalationErrorKind::ReceiptIdentityMismatch,
            IpcEscalationCallPhase::InFlightDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE settled_outcome_corrupt",
            IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                fault_kind: IpcSettledOutcomeFaultKind::MissingReceiptSlot,
            },
            IpcOperatorEscalationErrorKind::SettledOutcomeCorrupt,
            IpcEscalationCallPhase::ReplayVerification,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE superseded_reconcile_token",
            IpcOperatorEscalationErrorCause::SupersededReconcileToken {
                presented_token: presented,
                active_token: active,
            },
            IpcOperatorEscalationErrorKind::SupersededReconcileToken,
            IpcEscalationCallPhase::PreDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE sink_policy_rejected",
            IpcOperatorEscalationErrorCause::SinkPolicyRejected,
            IpcOperatorEscalationErrorKind::SinkPolicyRejected,
            IpcEscalationCallPhase::PreDispatch,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE observed_rejection_settled",
            IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
                fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
            },
            IpcOperatorEscalationErrorKind::ObservedRejectionSettled,
            IpcEscalationCallPhase::PostSettlement,
        ),
        (
            "BRANCH-CAUSE-KIND-AND-PHASE notification_delivery_failed",
            IpcOperatorEscalationErrorCause::NotificationDeliveryFailed,
            IpcOperatorEscalationErrorKind::NotificationDeliveryFailed,
            IpcEscalationCallPhase::PostSettlement,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(label, ref cause, _, _)| (label, cause.kind(), cause.call_phase()))
        .collect();
    let seen_kinds: BTreeSet<_> = actual.iter().map(|&(_, kind, _)| kind).collect();

    // Assert
    for ((label, _, expected_kind, expected_phase), (_, kind, phase)) in cases.iter().zip(actual) {
        assert_eq!(kind, *expected_kind, "{label}");
        assert_eq!(phase, *expected_phase, "{label}");
    }
    assert_eq!(
        seen_kinds,
        BTreeSet::from(IpcOperatorEscalationErrorKind::ALL)
    );
} // cause_projects_kind_and_call_phase_across_all_fourteen_variants

/// Covers: XA-04@v4, RO-05@v2, BRANCH-CAUSE-DIAGNOSTICS-IDEMPOTENCY-STORE, BRANCH-CAUSE-DIAGNOSTICS-CLOCK, BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-UNSUPPORTED-VERSION, BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-OTHER, BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL, BRANCH-CAUSE-DIAGNOSTICS-SETTLED-OUTCOME-CORRUPT
/// Contract: every IpcOperatorEscalationErrorCause variant binds its exact RO-05 DegradedDependencyKind, EscalationCompatibilityStatus, and safe non-bypass OperatorRecoveryAction.
/// Arrange: labeled table of MemberSource and RefusalDetail IdempotencyStore causes, Clock cause, UnsupportedEncodingVersion and non-version ProductCodec causes across all five phases, all ten local-IPC-channel causes, and all three SettledOutcomeCorrupt fault kinds with independent literal expectations.
/// Act: evaluate (degraded_dependency(), compatibility_status(), recovery_action()) on each cause.
/// Assert: every labeled row yields its exact declared diagnostic triple.
#[test]
fn cause_projects_ro05_degraded_dependency_compatibility_and_recovery_action() {
    // Arrange
    let presented =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(1) });
    let active = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let cases: Vec<(
        &'static str,
        IpcOperatorEscalationErrorCause,
        (
            DegradedDependencyKind,
            EscalationCompatibilityStatus,
            OperatorRecoveryAction,
        ),
    )> = vec![
        (
            "BRANCH-CAUSE-DIAGNOSTICS-IDEMPOTENCY-STORE member_source",
            IpcOperatorEscalationErrorCause::IdempotencyStore {
                phase: IpcEscalationCallPhase::PreDispatch,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                            build_sample_idempotency_member_error(Default::default()),
                        ))),
                        ..Default::default()
                    },
                )),
            },
            (
                DegradedDependencyKind::DurableStore,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::InspectStoreRootPermissions,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-IDEMPOTENCY-STORE refusal_detail",
            IpcOperatorEscalationErrorCause::IdempotencyStore {
                phase: IpcEscalationCallPhase::PreDispatch,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                        cause: Some(build_idempotency_store_cause(Default::default())),
                        ..Default::default()
                    },
                )),
            },
            (
                DegradedDependencyKind::DurableStore,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-CLOCK",
            IpcOperatorEscalationErrorCause::Clock {
                phase: IpcEscalationCallPhase::PreDispatch,
                operation: IpcEscalationClockOperation::WallClock,
                source: Box::new(build_clock_error(
                    ClockErrorConstructorParamsOverrides::default(),
                )),
            },
            (
                DegradedDependencyKind::OsServiceManager,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-UNSUPPORTED-VERSION pre_dispatch",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::PreDispatch,
                source: Box::new(
                    OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                        wire_code: 99_u8,
                    },
                ),
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SchemaVersionUnsupported,
                OperatorRecoveryAction::UpgradeCompatibleRelease,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-UNSUPPORTED-VERSION in_flight_dispatch",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                source: Box::new(
                    OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                        wire_code: 99_u8,
                    },
                ),
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SchemaVersionUnsupported,
                OperatorRecoveryAction::UpgradeCompatibleRelease,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-UNSUPPORTED-VERSION outcome_settlement",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                source: Box::new(
                    OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                        wire_code: 99_u8,
                    },
                ),
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SchemaVersionUnsupported,
                OperatorRecoveryAction::UpgradeCompatibleRelease,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-UNSUPPORTED-VERSION post_settlement",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::PostSettlement,
                source: Box::new(
                    OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                        wire_code: 99_u8,
                    },
                ),
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SchemaVersionUnsupported,
                OperatorRecoveryAction::UpgradeCompatibleRelease,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-UNSUPPORTED-VERSION replay_verification",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::ReplayVerification,
                source: Box::new(
                    OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                        wire_code: 99_u8,
                    },
                ),
            },
            (
                DegradedDependencyKind::DurableStore,
                EscalationCompatibilityStatus::SchemaVersionUnsupported,
                OperatorRecoveryAction::UpgradeCompatibleRelease,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-OTHER pre_dispatch",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::PreDispatch,
                source: Box::new(OperatorEscalationDeclarationError::TrailingCanonicalBytes {
                    trailing_bytes: 3,
                }),
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-OTHER in_flight_dispatch",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                source: Box::new(OperatorEscalationDeclarationError::TrailingCanonicalBytes {
                    trailing_bytes: 3,
                }),
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-OTHER outcome_settlement",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                source: Box::new(OperatorEscalationDeclarationError::TrailingCanonicalBytes {
                    trailing_bytes: 3,
                }),
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-OTHER post_settlement",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::PostSettlement,
                source: Box::new(OperatorEscalationDeclarationError::TrailingCanonicalBytes {
                    trailing_bytes: 3,
                }),
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-OTHER replay_verification",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::ReplayVerification,
                source: Box::new(OperatorEscalationDeclarationError::TrailingCanonicalBytes {
                    trailing_bytes: 3,
                }),
            },
            (
                DegradedDependencyKind::DurableStore,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::InspectStoreRootPermissions,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL transport",
            IpcOperatorEscalationErrorCause::Transport {
                phase: IpcTransportPhase::ConnectBeforeTransmit,
                failure_kind: IpcTransportFailureKind::AccessDenied,
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL call_deadline_elapsed",
            IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                deadline_millis: 2_500,
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL call_cancelled",
            IpcOperatorEscalationErrorCause::CallCancelled {
                phase: IpcEscalationCallPhase::PreDispatch,
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL alert_frame_too_large",
            IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                encoded_bytes: 9_000,
                max_frame_bytes: 8_192,
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL receipt_frame_too_large",
            IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
                announced_bytes: 400,
                max_frame_bytes: 256,
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL receipt_identity_mismatch",
            IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::IdempotencyKey,
                expected_form:
                    OperatorEscalationReceiptFormDescriptor::ChainPqUnresolvableLeaseRecorded,
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL superseded_reconcile_token",
            IpcOperatorEscalationErrorCause::SupersededReconcileToken {
                presented_token: presented,
                active_token: active,
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL sink_policy_rejected",
            IpcOperatorEscalationErrorCause::SinkPolicyRejected,
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL observed_rejection_settled",
            IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
                fact_kind: ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
            },
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL notification_delivery_failed",
            IpcOperatorEscalationErrorCause::NotificationDeliveryFailed,
            (
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::RunGuidedRepair,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-SETTLED-OUTCOME-CORRUPT missing_receipt_slot",
            IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                fault_kind: IpcSettledOutcomeFaultKind::MissingReceiptSlot,
            },
            (
                DegradedDependencyKind::DurableStore,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::InspectStoreRootPermissions,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-SETTLED-OUTCOME-CORRUPT unexpected_custody_mode",
            IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                fault_kind: IpcSettledOutcomeFaultKind::UnexpectedCustodyMode,
            },
            (
                DegradedDependencyKind::DurableStore,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::InspectStoreRootPermissions,
            ),
        ),
        (
            "BRANCH-CAUSE-DIAGNOSTICS-SETTLED-OUTCOME-CORRUPT empty_receipt_payload",
            IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                fault_kind: IpcSettledOutcomeFaultKind::EmptyReceiptPayload,
            },
            (
                DegradedDependencyKind::DurableStore,
                EscalationCompatibilityStatus::SuiteAdmitted,
                OperatorRecoveryAction::InspectStoreRootPermissions,
            ),
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(label, ref cause, expected)| {
            (
                label,
                (
                    cause.degraded_dependency(),
                    cause.compatibility_status(),
                    cause.recovery_action(),
                ),
                expected,
            )
        })
        .collect();

    // Assert
    for (label, triple, expected) in actual {
        assert_eq!(triple, expected, "{label}");
    }
} // cause_projects_ro05_degraded_dependency_compatibility_and_recovery_action
