//! Unit tests for [`super::OperatorEscalationErrorParams`] and infallible [`super::OperatorEscalationError::new`] construction across every [`super::OperatorEscalationTypedFailure`] variant.

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIdentifier, OperatorEscalationInputSlot, OperatorRecoveryAction,
};

use super::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorCause,
    OperatorEscalationErrorConstructorParamsOverrides, OperatorEscalationErrorParams,
    OperatorEscalationErrorParamsOverrides, OperatorEscalationRefusalDetail,
    OperatorEscalationReplayDisposition, OperatorEscalationTypedFailure,
    build_operator_escalation_error, build_operator_escalation_error_params,
};

struct InfallibleErrorCase {
    name: &'static str,
    params: OperatorEscalationErrorParams,
    expected: OperatorEscalationError,
}

/// Covers: XA-04, BRANCH-ERROR-NEW
/// Contract: OperatorEscalationError::new infallibly constructs valid OperatorEscalationError values across all seven OperatorEscalationTypedFailure variants with zero runtime checks, preserving opaque member downcasting, fixing PreEffectFailure and member_identifier None on UnselectedIdentifier, and widening OperatorEscalationReplayDisposition on ReplayedFailure and AlreadyClaimedSingleUseOutput.
/// Arrange: default OperatorEscalationErrorParams pair, a MemberSource OperatorEscalationErrorParams moved across std::thread::spawn, and an 8-row refusal table covering ReceiptFormRefusal, UnselectedIdentifier, ReplayedFailure (ValueRefusal and SettledPostEffectFailure), LiveLeaseConflict, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput (ValueRefusal and SettledPostEffectFailure).
/// Act: compare default OperatorEscalationErrorParams instances, construct each OperatorEscalationError via OperatorEscalationError::new, and downcast the opaque MemberSource error.
/// Assert: default params compare equal, default new() equals default build_operator_escalation_error, MemberSource equals its whole expected outer error and downcasts to Some(&SecretWrapperError::EmptyDigestKey), and all eight refusal rows equal their whole expected outer OperatorEscalationError values.
#[test]
fn error_new_constructs_every_typed_failure_arm_infallibly() {
    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        issued_at_unix_millis: Some(1_700_000_777_888),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let replay_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let default_params_left =
        build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides::default());
    let default_params_right =
        build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides::default());
    let member_params =
        build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
            failure: Some(OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
                source: Box::new(SecretWrapperError::EmptyDigestKey),
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            }),
            degraded_dependency: Some(DegradedDependencyKind::DurableStore),
            recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
            idempotency_key: Some(Some(stage_key)),
            escalated_capability: Some(Some(EscalatedCapabilityKind::PaymentLock)),
        });
    let expected_member_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::AmbiguousInFlightFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                SecretWrapperError::EmptyDigestKey,
            ))),
            degraded_dependency: Some(DegradedDependencyKind::DurableStore),
            recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
            member_identifier: Some(Some(OperatorEscalationIdentifier::Ipc)),
            idempotency_key: Some(Some(stage_key)),
            escalated_capability: Some(Some(EscalatedCapabilityKind::PaymentLock)),
        });
    let refusal_cases = [
        InfallibleErrorCase {
            name: "BRANCH-ERROR-NEW: ReceiptFormRefusal",
            params: build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::ReceiptFormRefusal {
                    expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                    received_form:
                        OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                }),
                ..OperatorEscalationErrorParamsOverrides::default()
            }),
            expected: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::ValueRefusal),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                            received_form:
                                OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
                        },
                    )),
                    member_identifier: Some(Some(OperatorEscalationIdentifier::Ipc)),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
        },
        InfallibleErrorCase {
            name: "BRANCH-ERROR-NEW: UnselectedIdentifier",
            params: build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::UnselectedIdentifier {
                    identifier: OperatorEscalationIdentifier::Ipc,
                }),
                ..OperatorEscalationErrorParamsOverrides::default()
            }),
            expected: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::UnselectedIdentifier {
                            identifier: OperatorEscalationIdentifier::Ipc,
                        },
                    )),
                    member_identifier: Some(None),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
        },
        InfallibleErrorCase {
            name: "BRANCH-ERROR-NEW: ReplayedFailure (ValueRefusal)",
            params: build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::ReplayedFailure {
                    disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                    outcome: replay_outcome.clone(),
                    member_identifier: None,
                }),
                ..OperatorEscalationErrorParamsOverrides::default()
            }),
            expected: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::ValueRefusal),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::ReplayedFailure {
                            outcome: replay_outcome.clone(),
                        },
                    )),
                    member_identifier: Some(None),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
        },
        InfallibleErrorCase {
            name: "BRANCH-ERROR-NEW: ReplayedFailure (SettledPostEffectFailure)",
            params: build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::ReplayedFailure {
                    disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                    outcome: replay_outcome.clone(),
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                }),
                ..OperatorEscalationErrorParamsOverrides::default()
            }),
            expected: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::ReplayedFailure {
                            outcome: replay_outcome,
                        },
                    )),
                    member_identifier: Some(Some(OperatorEscalationIdentifier::Ipc)),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
        },
        InfallibleErrorCase {
            name: "BRANCH-ERROR-NEW: LiveLeaseConflict",
            params: build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::LiveLeaseConflict {
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                }),
                ..OperatorEscalationErrorParamsOverrides::default()
            }),
            expected: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::LiveLeaseConflict,
                    )),
                    member_identifier: Some(Some(OperatorEscalationIdentifier::Ipc)),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
        },
        InfallibleErrorCase {
            name: "BRANCH-ERROR-NEW: KeyPayloadMismatch",
            params: build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::KeyPayloadMismatch {
                    member_identifier: None,
                }),
                ..OperatorEscalationErrorParamsOverrides::default()
            }),
            expected: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::ValueRefusal),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::KeyPayloadMismatch,
                    )),
                    member_identifier: Some(None),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
        },
        InfallibleErrorCase {
            name: "BRANCH-ERROR-NEW: AlreadyClaimedSingleUseOutput (ValueRefusal)",
            params: build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
                    disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                }),
                ..OperatorEscalationErrorParamsOverrides::default()
            }),
            expected: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::ValueRefusal),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput,
                    )),
                    member_identifier: Some(Some(OperatorEscalationIdentifier::Ipc)),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
        },
        InfallibleErrorCase {
            name: "BRANCH-ERROR-NEW: AlreadyClaimedSingleUseOutput (SettledPostEffectFailure)",
            params: build_operator_escalation_error_params(OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
                    disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                    member_identifier: None,
                }),
                ..OperatorEscalationErrorParamsOverrides::default()
            }),
            expected: build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput,
                    )),
                    member_identifier: Some(None),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
        },
    ];

    // Act
    let default_params_equal = default_params_left == default_params_right;
    let default_new_err = OperatorEscalationError::new(default_params_left);
    let moved_member_err = std::thread::spawn(move || OperatorEscalationError::new(member_params))
        .join()
        .expect("thread constructing OperatorEscalationError::new completes cleanly");
    let recovered_member_source =
        moved_member_err.downcast_member_source_ref::<SecretWrapperError>();
    let evaluated_refusals = refusal_cases.map(|case| {
        (
            case.name,
            OperatorEscalationError::new(case.params),
            case.expected,
        )
    });

    // Assert
    assert!(default_params_equal);
    assert_eq!(
        default_new_err,
        build_operator_escalation_error(
            OperatorEscalationErrorConstructorParamsOverrides::default(),
        )
    );
    assert_eq!(moved_member_err, expected_member_err);
    assert_eq!(
        recovered_member_source,
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    for (case_name, actual, expected) in evaluated_refusals {
        assert_eq!(actual, expected, "{case_name}");
    }
} // error_new_constructs_every_typed_failure_arm_infallibly
