//! Unit tests covering `IpcOperatorEscalationErrorCause::disposition` across inner store/clock phase matrices, product codec phases, and adapter-local causes (`XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind, build_fencing_token,
};
use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use operator_escalation_port::declaration::{
    OperatorEscalationDeclarationError, OperatorEscalationReceiptFormDescriptor,
};
use operator_escalation_port::error::OperatorEscalationDisposition;

use super::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationErrorCause,
    IpcReceiptMismatchKind, IpcSettledOutcomeFaultKind, IpcTransportFailureKind, IpcTransportPhase,
};

/// Covers: XA-04@v4, RO-05@v2, BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE, BRANCH-CAUSE-DISPOSITION-CLOCK
/// Contract: IdempotencyStore and Clock causes preserve inner disposition on PreDispatch, elevate every disposition to AmbiguousInFlightFailure on InFlightDispatch and OutcomeSettlement, and map PreEffectFailure and SettledPostEffectFailure to SettledPostEffectFailure while preserving ValueRefusal and AmbiguousInFlightFailure on PostSettlement and ReplayVerification.
/// Arrange: labeled tables listing all 20 (phase, IdempotencyStoreDisposition) pairs and all 20 (phase, ClockDisposition) pairs with independent literal expectations.
/// Act: evaluate disposition() on each constructed IdempotencyStore and Clock cause.
/// Assert: all 20 labeled IdempotencyStore rows and all 20 labeled Clock rows match their exact expected OperatorEscalationDisposition.
#[test]
fn cause_disposition_projects_inner_store_and_clock_dispositions_by_phase() {
    // Arrange
    let store_cases = [
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE pre_dispatch value_refusal",
            IpcEscalationCallPhase::PreDispatch,
            IdempotencyStoreDisposition::ValueRefusal,
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE pre_dispatch pre_effect_failure",
            IpcEscalationCallPhase::PreDispatch,
            IdempotencyStoreDisposition::PreEffectFailure,
            OperatorEscalationDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE pre_dispatch settled_post_effect_failure",
            IpcEscalationCallPhase::PreDispatch,
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE pre_dispatch ambiguous_in_flight_failure",
            IpcEscalationCallPhase::PreDispatch,
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE in_flight_dispatch value_refusal",
            IpcEscalationCallPhase::InFlightDispatch,
            IdempotencyStoreDisposition::ValueRefusal,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE in_flight_dispatch pre_effect_failure",
            IpcEscalationCallPhase::InFlightDispatch,
            IdempotencyStoreDisposition::PreEffectFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE in_flight_dispatch settled_post_effect_failure",
            IpcEscalationCallPhase::InFlightDispatch,
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE in_flight_dispatch ambiguous_in_flight_failure",
            IpcEscalationCallPhase::InFlightDispatch,
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE outcome_settlement value_refusal",
            IpcEscalationCallPhase::OutcomeSettlement,
            IdempotencyStoreDisposition::ValueRefusal,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE outcome_settlement pre_effect_failure",
            IpcEscalationCallPhase::OutcomeSettlement,
            IdempotencyStoreDisposition::PreEffectFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE outcome_settlement settled_post_effect_failure",
            IpcEscalationCallPhase::OutcomeSettlement,
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE outcome_settlement ambiguous_in_flight_failure",
            IpcEscalationCallPhase::OutcomeSettlement,
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE post_settlement value_refusal",
            IpcEscalationCallPhase::PostSettlement,
            IdempotencyStoreDisposition::ValueRefusal,
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE post_settlement pre_effect_failure",
            IpcEscalationCallPhase::PostSettlement,
            IdempotencyStoreDisposition::PreEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE post_settlement settled_post_effect_failure",
            IpcEscalationCallPhase::PostSettlement,
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE post_settlement ambiguous_in_flight_failure",
            IpcEscalationCallPhase::PostSettlement,
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE replay_verification value_refusal",
            IpcEscalationCallPhase::ReplayVerification,
            IdempotencyStoreDisposition::ValueRefusal,
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE replay_verification pre_effect_failure",
            IpcEscalationCallPhase::ReplayVerification,
            IdempotencyStoreDisposition::PreEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE replay_verification settled_post_effect_failure",
            IpcEscalationCallPhase::ReplayVerification,
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE replay_verification ambiguous_in_flight_failure",
            IpcEscalationCallPhase::ReplayVerification,
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let clock_cases = [
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK pre_dispatch value_refusal",
            IpcEscalationCallPhase::PreDispatch,
            ClockDisposition::ValueRefusal,
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK pre_dispatch pre_effect_failure",
            IpcEscalationCallPhase::PreDispatch,
            ClockDisposition::PreEffectFailure,
            OperatorEscalationDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK pre_dispatch settled_post_effect_failure",
            IpcEscalationCallPhase::PreDispatch,
            ClockDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK pre_dispatch ambiguous_in_flight_failure",
            IpcEscalationCallPhase::PreDispatch,
            ClockDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK in_flight_dispatch value_refusal",
            IpcEscalationCallPhase::InFlightDispatch,
            ClockDisposition::ValueRefusal,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK in_flight_dispatch pre_effect_failure",
            IpcEscalationCallPhase::InFlightDispatch,
            ClockDisposition::PreEffectFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK in_flight_dispatch settled_post_effect_failure",
            IpcEscalationCallPhase::InFlightDispatch,
            ClockDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK in_flight_dispatch ambiguous_in_flight_failure",
            IpcEscalationCallPhase::InFlightDispatch,
            ClockDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK outcome_settlement value_refusal",
            IpcEscalationCallPhase::OutcomeSettlement,
            ClockDisposition::ValueRefusal,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK outcome_settlement pre_effect_failure",
            IpcEscalationCallPhase::OutcomeSettlement,
            ClockDisposition::PreEffectFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK outcome_settlement settled_post_effect_failure",
            IpcEscalationCallPhase::OutcomeSettlement,
            ClockDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK outcome_settlement ambiguous_in_flight_failure",
            IpcEscalationCallPhase::OutcomeSettlement,
            ClockDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK post_settlement value_refusal",
            IpcEscalationCallPhase::PostSettlement,
            ClockDisposition::ValueRefusal,
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK post_settlement pre_effect_failure",
            IpcEscalationCallPhase::PostSettlement,
            ClockDisposition::PreEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK post_settlement settled_post_effect_failure",
            IpcEscalationCallPhase::PostSettlement,
            ClockDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK post_settlement ambiguous_in_flight_failure",
            IpcEscalationCallPhase::PostSettlement,
            ClockDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK replay_verification value_refusal",
            IpcEscalationCallPhase::ReplayVerification,
            ClockDisposition::ValueRefusal,
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK replay_verification pre_effect_failure",
            IpcEscalationCallPhase::ReplayVerification,
            ClockDisposition::PreEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK replay_verification settled_post_effect_failure",
            IpcEscalationCallPhase::ReplayVerification,
            ClockDisposition::SettledPostEffectFailure,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-CLOCK replay_verification ambiguous_in_flight_failure",
            IpcEscalationCallPhase::ReplayVerification,
            ClockDisposition::AmbiguousInFlightFailure,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let mut results = Vec::new();
    for (label, phase, inner, expected) in store_cases {
        let cause = IpcOperatorEscalationErrorCause::IdempotencyStore {
            phase,
            source: Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(inner),
                    ..Default::default()
                },
            )),
        };
        results.push((label, cause.disposition(), expected));
    }
    for (label, phase, inner, expected) in clock_cases {
        let cause = IpcOperatorEscalationErrorCause::Clock {
            phase,
            operation: IpcEscalationClockOperation::Monotonic,
            source: Box::new(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(inner),
                ..Default::default()
            })),
        };
        results.push((label, cause.disposition(), expected));
    }

    // Assert
    assert_eq!(results.len(), 40);
    for (label, actual, expected) in results {
        assert_eq!(actual, expected, "{label}");
    }
} // cause_disposition_projects_inner_store_and_clock_dispositions_by_phase

/// Covers: XA-04@v4, RO-05@v2, BRANCH-CAUSE-DISPOSITION-PRODUCT-CODEC, BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL
/// Contract: ProductCodec maps PreDispatch -> ValueRefusal, InFlightDispatch | OutcomeSettlement -> AmbiguousInFlightFailure, and PostSettlement | ReplayVerification -> SettledPostEffectFailure; every adapter-local cause maps to its declared fixed or phase-derived OperatorEscalationDisposition.
/// Arrange: labeled table of ProductCodec across all five phases plus every adapter-local cause variant across its admitted phases.
/// Act: evaluate disposition() on each cause.
/// Assert: every labeled row yields its exact expected OperatorEscalationDisposition.
#[test]
fn cause_disposition_projects_product_codec_and_adapter_local_variants() {
    // Arrange
    let presented =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let active = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(7) });
    let cases: Vec<(
        &'static str,
        IpcOperatorEscalationErrorCause,
        OperatorEscalationDisposition,
    )> = vec![
        (
            "BRANCH-CAUSE-DISPOSITION-PRODUCT-CODEC pre_dispatch",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::PreDispatch,
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-PRODUCT-CODEC in_flight_dispatch",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-PRODUCT-CODEC outcome_settlement",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-PRODUCT-CODEC post_settlement",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::PostSettlement,
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-PRODUCT-CODEC replay_verification",
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::ReplayVerification,
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL transport connect_before_transmit",
            IpcOperatorEscalationErrorCause::Transport {
                phase: IpcTransportPhase::ConnectBeforeTransmit,
                failure_kind: IpcTransportFailureKind::EndpointMissing,
            },
            OperatorEscalationDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL transport active_frame_exchange",
            IpcOperatorEscalationErrorCause::Transport {
                phase: IpcTransportPhase::ActiveFrameExchange,
                failure_kind: IpcTransportFailureKind::TruncatedStream,
            },
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL call_deadline_elapsed pre_dispatch",
            IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                phase: IpcEscalationCallPhase::PreDispatch,
                deadline_millis: 1_000,
            },
            OperatorEscalationDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL call_deadline_elapsed outcome_settlement",
            IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                deadline_millis: 1_000,
            },
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL call_deadline_elapsed post_settlement",
            IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                phase: IpcEscalationCallPhase::PostSettlement,
                deadline_millis: 1_000,
            },
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL call_cancelled pre_dispatch",
            IpcOperatorEscalationErrorCause::CallCancelled {
                phase: IpcEscalationCallPhase::PreDispatch,
            },
            OperatorEscalationDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL call_cancelled in_flight_dispatch",
            IpcOperatorEscalationErrorCause::CallCancelled {
                phase: IpcEscalationCallPhase::InFlightDispatch,
            },
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL call_cancelled replay_verification",
            IpcOperatorEscalationErrorCause::CallCancelled {
                phase: IpcEscalationCallPhase::ReplayVerification,
            },
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL alert_frame_too_large",
            IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                encoded_bytes: 10_000,
                max_frame_bytes: 8_192,
            },
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL sink_policy_rejected",
            IpcOperatorEscalationErrorCause::SinkPolicyRejected,
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL superseded_reconcile_token",
            IpcOperatorEscalationErrorCause::SupersededReconcileToken {
                presented_token: presented,
                active_token: active,
            },
            OperatorEscalationDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL receipt_frame_too_large",
            IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
                announced_bytes: 300,
                max_frame_bytes: 256,
            },
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL receipt_identity_mismatch",
            IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::AlertFingerprint,
                expected_form:
                    OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
            },
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL settled_outcome_corrupt",
            IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                fault_kind: IpcSettledOutcomeFaultKind::EmptyReceiptPayload,
            },
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL observed_rejection_settled",
            IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            },
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL notification_delivery_failed",
            IpcOperatorEscalationErrorCause::NotificationDeliveryFailed,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(label, ref cause, expected)| (label, cause.disposition(), expected))
        .collect();

    // Assert
    for (label, disposition, expected) in actual {
        assert_eq!(disposition, expected, "{label}");
    }
} // cause_disposition_projects_product_codec_and_adapter_local_variants
