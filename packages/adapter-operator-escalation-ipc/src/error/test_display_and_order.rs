//! Unit tests covering secret-free `IpcOperatorEscalationError::fmt` (`Display`) across all 14 causes and canonical closed-set `Ord` ordering (`XA-04`, `RO-05`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind, build_fencing_token,
};
use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use operator_escalation_port::declaration::{
    OperatorEscalationDeclarationError, OperatorEscalationDomain, OperatorEscalationIdentifier,
    OperatorEscalationReceiptFormDescriptor,
};
use operator_escalation_port::error::OPERATOR_ESCALATION_CAPABILITY_NAME;

use super::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationDiagnosticsOverrides,
    IpcOperatorEscalationError, IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorKind,
    IpcOperatorEscalationErrorOverrides, IpcReceiptMismatchKind, IpcSettledOutcomeFaultKind,
    IpcTransportFailureKind, IpcTransportPhase, build_ipc_operator_escalation_diagnostics,
    build_ipc_operator_escalation_error,
};

fn assert_strictly_ascending_ord<T: Copy + Ord + std::fmt::Debug>(slice: &[T]) {
    assert!(slice.windows(2).all(|pair| pair[0] < pair[1]));
    let reversed: BTreeSet<T> = slice.iter().rev().copied().collect();
    let collected: Vec<T> = reversed.into_iter().collect();
    assert_eq!(collected.as_slice(), slice);
}

/// Covers: XA-04@v4, RO-05@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: IpcOperatorEscalationError::fmt renders canonical capability, member, kind, phase, disposition, RO-05 diagnostics, optional capability/job state (omitting those fields when None), and cause-specific canonical identifiers or numeric bounds across all 14 variants without echoing raw endpoints, untrusted boundary strings, or secrets.
/// Arrange: labeled table of all 14 IpcOperatorEscalationErrorCause variants (including ProductCodec carrying UnknownIdentifierName with an untrusted sentinel string) plus one None-context case.
/// Act: format every error via std::fmt::Display (to_string()).
/// Assert: every labeled row's rendered string contains canonical capability/member/kind/phase/disposition/RO-05 tokens, optional context presence or absence, and exact cause-specific key=value tokens while omitting untrusted raw text.
#[test]
fn error_display_renders_secret_free_canonical_summary_across_all_fourteen_variants() {
    // Arrange
    let untrusted_sentinel = "UNTRUSTED_RAW_ENDPOINT_OR_SECRET_TOKEN";
    let presented =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(11) });
    let active = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(12) });
    let cases: Vec<(&'static str, IpcOperatorEscalationError, Vec<&str>)> = vec![
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE idempotency_store",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::IdempotencyStore {
                    phase: IpcEscalationCallPhase::PreDispatch,
                    source: Box::new(build_idempotency_store_error(
                        IdempotencyStoreErrorOverrides {
                            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                            ..Default::default()
                        },
                    )),
                }),
                ..Default::default()
            }),
            vec![
                "kind=idempotency_store",
                "store_operation=acquire_stage_lease",
                "store_disposition=pre_effect_failure",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE clock",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::Clock {
                    phase: IpcEscalationCallPhase::PreDispatch,
                    operation: IpcEscalationClockOperation::Monotonic,
                    source: Box::new(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::PreEffectFailure),
                        ..Default::default()
                    })),
                }),
                ..Default::default()
            }),
            vec![
                "kind=clock",
                "clock_operation=monotonic_sample",
                "clock_disposition=pre_effect_failure",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE product_codec",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::ProductCodec {
                    phase: IpcEscalationCallPhase::InFlightDispatch,
                    source: Box::new(OperatorEscalationDeclarationError::UnknownIdentifierName {
                        domain: OperatorEscalationDomain::RecoveryAction,
                        unrecognized_name: untrusted_sentinel.to_owned(),
                    }),
                }),
                ..Default::default()
            }),
            vec![
                "kind=product_codec",
                "phase=in_flight_dispatch",
                "compatibility_status=suite_admitted",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE transport",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::Transport {
                    phase: IpcTransportPhase::ActiveFrameExchange,
                    failure_kind: IpcTransportFailureKind::ChannelTimeout,
                }),
                ..Default::default()
            }),
            vec![
                "kind=transport",
                "transport_failure=channel_timeout",
                "phase=in_flight_dispatch",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE call_deadline_elapsed",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                    phase: IpcEscalationCallPhase::OutcomeSettlement,
                    deadline_millis: 4_321,
                }),
                ..Default::default()
            }),
            vec![
                "kind=call_deadline_elapsed",
                "deadline_millis=4321",
                "phase=outcome_settlement",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE call_cancelled_none_context",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::CallCancelled {
                    phase: IpcEscalationCallPhase::PreDispatch,
                }),
                escalated_capability: Some(None),
                durable_job_state: Some(None),
            }),
            vec!["kind=call_cancelled", "phase=pre_dispatch"],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE alert_frame_too_large",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                    encoded_bytes: 9_001,
                    max_frame_bytes: 8_192,
                }),
                ..Default::default()
            }),
            vec![
                "kind=alert_frame_too_large",
                "encoded_bytes=9001",
                "max_frame_bytes=8192",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE receipt_frame_too_large",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
                    announced_bytes: 513,
                    max_frame_bytes: 256,
                }),
                ..Default::default()
            }),
            vec![
                "kind=receipt_frame_too_large",
                "announced_bytes=513",
                "max_frame_bytes=256",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE receipt_identity_mismatch",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                    mismatch_kind: IpcReceiptMismatchKind::AlertFingerprint,
                    expected_form:
                        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
                }),
                ..Default::default()
            }),
            vec![
                "kind=receipt_identity_mismatch",
                "mismatch_kind=alert_fingerprint",
                "expected_form=receipt_host_unresolvable_lease_recorded",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE settled_outcome_corrupt",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                    fault_kind: IpcSettledOutcomeFaultKind::EmptyReceiptPayload,
                }),
                ..Default::default()
            }),
            vec![
                "kind=settled_outcome_corrupt",
                "fault_kind=empty_receipt_payload",
                "receipt_slot_index=0",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE superseded_reconcile_token",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::SupersededReconcileToken {
                    presented_token: presented,
                    active_token: active,
                }),
                ..Default::default()
            }),
            vec![
                "kind=superseded_reconcile_token",
                "presented_token=11",
                "active_token=12",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE sink_policy_rejected",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::SinkPolicyRejected),
                ..Default::default()
            }),
            vec!["kind=sink_policy_rejected", "disposition=value_refusal"],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE observed_rejection_settled",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
                    fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                }),
                ..Default::default()
            }),
            vec![
                "kind=observed_rejection_settled",
                "phase=post_settlement",
                "fact_kind=reverted_on_service_state",
            ],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE notification_delivery_failed",
            build_ipc_operator_escalation_error(IpcOperatorEscalationErrorOverrides {
                cause: Some(IpcOperatorEscalationErrorCause::NotificationDeliveryFailed),
                ..Default::default()
            }),
            vec![
                "kind=notification_delivery_failed",
                "phase=post_settlement",
                "disposition=settled_post_effect_failure",
            ],
        ),
    ];

    // Act
    let rendered_cases: Vec<_> = cases
        .iter()
        .map(|&(label, ref error, ref expected_tokens)| {
            (label, error, error.to_string(), expected_tokens.as_slice())
        })
        .collect();

    // Assert
    for (label, error, rendered, expected_tokens) in rendered_cases {
        assert!(
            rendered.contains(OPERATOR_ESCALATION_CAPABILITY_NAME),
            "{label}: capability"
        );
        assert!(
            rendered.contains(OperatorEscalationIdentifier::Ipc.name()),
            "{label}: member"
        );
        assert!(rendered.contains(error.kind().name()), "{label}: kind");
        assert!(
            rendered.contains(error.call_phase().name()),
            "{label}: phase"
        );
        assert!(
            rendered.contains(error.disposition().name()),
            "{label}: disposition"
        );
        assert!(
            rendered.contains(error.degraded_dependency().name()),
            "{label}: degraded_dependency"
        );
        assert!(
            rendered.contains(error.compatibility_status().name()),
            "{label}: compatibility_status"
        );
        assert!(
            rendered.contains(error.recovery_action().name()),
            "{label}: recovery_action"
        );
        if let Some(cap) = error.escalated_capability() {
            assert!(
                rendered.contains(cap.name()),
                "{label}: escalated_capability"
            );
        } else {
            assert!(
                !rendered.contains("escalated_capability="),
                "{label}: unexpected escalated_capability in `{rendered}`",
            );
        }
        if let Some(job_state) = error.durable_job_state() {
            assert!(
                rendered.contains(job_state.name()),
                "{label}: durable_job_state"
            );
        } else {
            assert!(
                !rendered.contains("durable_job_state="),
                "{label}: unexpected durable_job_state in `{rendered}`",
            );
        }
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "{label}: missing `{token}` in `{rendered}`",
            );
        }
        assert!(
            !rendered.contains(untrusted_sentinel),
            "{label}: leaked untrusted text in `{rendered}`",
        );
    }
} // error_display_renders_secret_free_canonical_summary_across_all_fourteen_variants

/// Covers: XA-04@v4, RO-05@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed error enum's ALL slice is strictly ascending under derived Ord and BTreeSet round-trips reversed ALL slices identically, and IpcOperatorEscalationDiagnostics orders lexicographically across its fields.
/// Arrange: ALL slices for all seven closed error enums and three distinct IpcOperatorEscalationDiagnostics values in ascending order.
/// Act: collect each reversed slice into a BTreeSet and inspect pairwise Ord relations.
/// Assert: every enum ALL slice is strictly ascending and BTreeSet restores canonical ascending order for every enum and for IpcOperatorEscalationDiagnostics.
#[test]
fn closed_error_enums_and_diagnostics_satisfy_canonical_ascending_ord() {
    // Arrange
    let first_diag =
        build_ipc_operator_escalation_diagnostics(IpcOperatorEscalationDiagnosticsOverrides {
            error_kind: Some(IpcOperatorEscalationErrorKind::IdempotencyStore),
            ..Default::default()
        });
    let second_diag =
        build_ipc_operator_escalation_diagnostics(IpcOperatorEscalationDiagnosticsOverrides {
            error_kind: Some(IpcOperatorEscalationErrorKind::Transport),
            call_phase: Some(IpcEscalationCallPhase::PreDispatch),
            ..Default::default()
        });
    let third_diag =
        build_ipc_operator_escalation_diagnostics(IpcOperatorEscalationDiagnosticsOverrides {
            error_kind: Some(IpcOperatorEscalationErrorKind::Transport),
            call_phase: Some(IpcEscalationCallPhase::InFlightDispatch),
            ..Default::default()
        });
    let diag_slice = [first_diag, second_diag, third_diag];

    // Act
    let diag_round_trip: Vec<_> = diag_slice
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_strictly_ascending_ord(&IpcEscalationCallPhase::ALL);
    assert_strictly_ascending_ord(&IpcTransportPhase::ALL);
    assert_strictly_ascending_ord(&IpcEscalationClockOperation::ALL);
    assert_strictly_ascending_ord(&IpcTransportFailureKind::ALL);
    assert_strictly_ascending_ord(&IpcReceiptMismatchKind::ALL);
    assert_strictly_ascending_ord(&IpcSettledOutcomeFaultKind::ALL);
    assert_strictly_ascending_ord(&IpcOperatorEscalationErrorKind::ALL);
    assert_eq!(diag_round_trip.as_slice(), &diag_slice);
    assert!(diag_slice.windows(2).all(|pair| pair[0] < pair[1]));
} // closed_error_enums_and_diagnostics_satisfy_canonical_ascending_ord
