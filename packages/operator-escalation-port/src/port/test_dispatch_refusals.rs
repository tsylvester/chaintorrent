//! Unit tests proving [`super::IOperatorEscalationPort`] `dyn` refusal, opaque-source downcasting, live-lease conflict, data-only `ReplayedFailure`, and injected clock timestamp contracts (`XA-04@v2`, `RO-05@v2`).

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, build_fencing_token, build_input_fingerprint,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorEscalationReceiptProductReceiptParamsOverrides,
    build_operator_escalation_receipt_product_receipt_params,
    build_raw_operator_escalation_alert_product,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};

use super::test_dispatch::{
    PROBE_CLOCK_UNIX_MILLIS, ProbeEscalationSink, key_with_correlation, poll_ready, probe_error,
};
use super::{
    EscalateIncidentParamsOverrides, EscalateIncidentPayloadOverrides, IOperatorEscalationPort,
    OperatorEscalationInputOverrides, OperatorEscalationInvocationEnvelope,
    ReconcileIncidentParamsOverrides, ReconcileIncidentPayloadOverrides,
    build_escalate_incident_params, build_escalate_incident_payload,
    build_operator_escalation_input, build_reconcile_incident_params,
    build_reconcile_incident_payload,
};

/// Covers: XA-04@v2, RO-05@v2
/// Contract: dyn IOperatorEscalationPort surfaces pre-decode ReceiptFormRefusal ahead of payload decoding, preserves decode_receipt failures intact as downcastable OperatorEscalationDeclarationError member sources, and refuses key reuse under a divergent InputFingerprint with KeyPayloadMismatch.
/// Arrange: &dyn IOperatorEscalationPort over ProbeEscalationSink, default HostOnly UnresolvableLease params, a mismatched-form raw empty alert, a matching-form raw empty alert, and a recorded key replayed under a divergent [0xAB; 64] fingerprint.
/// Act: invoke escalate_incident on the mismatched-form raw empty alert, invoke reconcile_incident with retry_alert carrying the matching-form raw empty alert, and invoke reconcile_incident on a recorded key with the divergent fingerprint.
/// Assert: mismatched form returns whole-equal ReceiptFormRefusal without reading empty bytes, malformed encoding returns whole-equal ValueRefusal MemberSource whose downcast_member_source_ref recovers &EmptyProductEncoding, and divergent fingerprint returns whole-equal KeyPayloadMismatch.
#[test]
fn dyn_operator_escalation_port_surfaces_whole_outer_errors_and_recoverable_opaque_member_sources()
{
    // Arrange
    let sink = ProbeEscalationSink::default();
    let port: &dyn IOperatorEscalationPort = &sink;
    let escalate_params =
        build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let reconcile_params =
        build_reconcile_incident_params(ReconcileIncidentParamsOverrides::default());
    let mismatched_empty_payload =
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                build_operator_escalation_input(OperatorEscalationInputOverrides {
                    incident_alert: Some(build_raw_operator_escalation_alert_product(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                        Vec::new(),
                    )),
                }),
            )),
            ..EscalateIncidentPayloadOverrides::default()
        });
    let malformed_reconcile_payload =
        build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
            retry_alert: Some(Some(build_raw_operator_escalation_alert_product(
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                Vec::new(),
            ))),
            ..ReconcileIncidentPayloadOverrides::default()
        });
    let valid_fresh_payload =
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides::default());
    let recorded_key = valid_fresh_payload.idempotency_key;
    let divergent_reconcile_payload =
        build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
            idempotency_key: Some(recorded_key),
            expected_alert_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0xAB_u8; KEYED_DIGEST_BYTE_LENGTH]),
                    })),
                },
            )),
            retry_alert: Some(None),
            ..ReconcileIncidentPayloadOverrides::default()
        });

    // Act
    let form_refusal =
        poll_ready(port.escalate_incident(escalate_params, mismatched_empty_payload))
            .expect_err("mismatched alert form must refuse before decode");
    let decode_failure =
        poll_ready(port.reconcile_incident(reconcile_params, malformed_reconcile_payload))
            .expect_err("empty canonical alert frame must fail decode_receipt");
    let _recorded = poll_ready(port.escalate_incident(escalate_params, valid_fresh_payload))
        .expect("initial valid alert records cleanly");
    let key_mismatch =
        poll_ready(port.reconcile_incident(reconcile_params, divergent_reconcile_payload))
            .expect_err("divergent expected_alert_fingerprint must refuse with KeyPayloadMismatch");

    // Assert
    let expected_form_refusal = probe_error(
        OperatorEscalationTypedFailure::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        recorded_key,
        None,
    );
    let expected_decode_outer = probe_error(
        OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::ValueRefusal,
            source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        recorded_key,
        None,
    );
    let expected_key_mismatch = probe_error(
        OperatorEscalationTypedFailure::KeyPayloadMismatch {
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::DurableStore,
        recorded_key,
        Some(EscalatedCapabilityKind::FilesystemCommit),
    );
    assert_eq!(form_refusal, expected_form_refusal);
    assert_eq!(decode_failure, expected_decode_outer);
    assert_eq!(
        decode_failure.downcast_member_source_ref::<OperatorEscalationDeclarationError>(),
        Some(&OperatorEscalationDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(key_mismatch, expected_key_mismatch);
} // dyn_operator_escalation_port_surfaces_whole_outer_errors_and_recoverable_opaque_member_sources

/// Covers: XA-04@v2, RO-05@v2
/// Contract: dyn IOperatorEscalationPort refuses concurrent live leases with PreEffectFailure LiveLeaseConflict, replays settled data-only SettlementOutcomeEnvelope observations via ReplayedFailure without stored errors, and stamps injected-clock recorded_at_unix_millis >= issued_at_unix_millis on both escalate_incident and reconcile_incident receipts.
/// Arrange: ProbeEscalationSink with injected clock 1_700_000_010_000, an active live-lease key ([0x61; 32]), a settled CounterpartyStateOccupied data-only envelope key ([0x62; 32]) narrowed to ObservedSettlementOutcome at token 5, and fresh escalate ([0x63; 32]) and fenced reconcile ([0x64; 32]) keys issued at 1_700_000_000_000 with escalated_at 1_700_000_005_000.
/// Act: invoke escalate_incident on the live-lease key, ResumeByKey on the settled-failure key, Fresh escalate_incident on [0x63; 32], and Some(retry_alert) reconcile_incident on [0x64; 32], then decode both recorded receipts.
/// Assert: live-lease call returns whole-equal PreEffectFailure LiveLeaseConflict, settled-failure replay returns whole-equal SettledPostEffectFailure ReplayedFailure carrying the exact data-only ObservedSettlementOutcome with no member source, and both receipts decode with recorded_at_unix_millis == 1_700_000_010_000 >= issued_at_unix_millis.
#[test]
fn dyn_operator_escalation_port_enforces_live_lease_conflict_data_only_replayed_failure_and_injected_clock_timestamps()
 {
    // Arrange
    let live_key = key_with_correlation(0x61_u8);
    let settled_failure_key = key_with_correlation(0x62_u8);
    let escalate_key = key_with_correlation(0x63_u8);
    let reconcile_key = key_with_correlation(0x64_u8);
    let settled_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(5) },
            )),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
                        ..ObservedServiceSettlementConstructorParamsOverrides::default()
                    },
                ),
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let settled_outcome = match settled_envelope.into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(outcome) => Some(outcome),
        SettlementOutcomeNarrowing::OutputProducts(_) => None,
    }
    .expect("observed-settlement envelope narrows to ObservedSettlement");
    let sink = ProbeEscalationSink::default();
    sink.insert_live_lease(live_key);
    sink.insert_settled_failure(settled_failure_key, settled_outcome.clone());
    let port: &dyn IOperatorEscalationPort = &sink;
    let escalate_params =
        build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let reconcile_params =
        build_reconcile_incident_params(ReconcileIncidentParamsOverrides::default());
    let live_payload = build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
        idempotency_key: Some(live_key),
        ..EscalateIncidentPayloadOverrides::default()
    });
    let replay_failure_payload =
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            idempotency_key: Some(settled_failure_key),
            envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
        });
    let fresh_payload = build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
        idempotency_key: Some(escalate_key),
        ..EscalateIncidentPayloadOverrides::default()
    });
    let reconcile_payload = build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
        idempotency_key: Some(reconcile_key),
        ..ReconcileIncidentPayloadOverrides::default()
    });

    // Act
    let live_conflict = poll_ready(port.escalate_incident(escalate_params, live_payload))
        .expect_err("active live lease must refuse with LiveLeaseConflict");
    let replayed_failure =
        poll_ready(port.escalate_incident(escalate_params, replay_failure_payload))
            .expect_err("settled observed failure must replay as ReplayedFailure");
    let escalated = poll_ready(port.escalate_incident(escalate_params, fresh_payload))
        .expect("fresh escalation records with injected clock timestamp");
    let reconciled = poll_ready(port.reconcile_incident(reconcile_params, reconcile_payload))
        .expect("fenced reconcile retry records with injected clock timestamp");
    let receipt_params = build_operator_escalation_receipt_product_receipt_params(
        OperatorEscalationReceiptProductReceiptParamsOverrides {
            accepted_form: Some(escalate_params.plan_params.expected_receipt_form()),
        },
    );
    let escalated_view = escalated
        .acknowledgement_receipt
        .decode_receipt(receipt_params)
        .expect("escalated receipt decodes cleanly");
    let reconciled_view = reconciled
        .recorded_receipt
        .expect("fenced reconcile retry returns recorded receipt")
        .decode_receipt(receipt_params)
        .expect("reconciled receipt decodes cleanly");

    // Assert
    let expected_live_conflict = probe_error(
        OperatorEscalationTypedFailure::LiveLeaseConflict {
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::DurableStore,
        live_key,
        Some(EscalatedCapabilityKind::FilesystemCommit),
    );
    let expected_replayed_failure = probe_error(
        OperatorEscalationTypedFailure::ReplayedFailure {
            disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
            outcome: settled_outcome,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::DurableStore,
        settled_failure_key,
        None,
    );
    assert_eq!(live_conflict, expected_live_conflict);
    assert_eq!(
        live_conflict.disposition(),
        OperatorEscalationDisposition::PreEffectFailure
    );
    assert_eq!(replayed_failure, expected_replayed_failure);
    assert_eq!(
        replayed_failure.disposition(),
        OperatorEscalationDisposition::SettledPostEffectFailure
    );
    assert!(replayed_failure.member_source().is_none());
    assert_eq!(
        escalated_view.recorded_at_unix_millis,
        PROBE_CLOCK_UNIX_MILLIS
    );
    assert!(escalated_view.recorded_at_unix_millis >= escalate_key.issued_at_unix_millis());
    assert_eq!(
        reconciled_view.recorded_at_unix_millis,
        PROBE_CLOCK_UNIX_MILLIS
    );
    assert!(reconciled_view.recorded_at_unix_millis >= reconcile_key.issued_at_unix_millis());
} // dyn_operator_escalation_port_enforces_live_lease_conflict_data_only_replayed_failure_and_injected_clock_timestamps
