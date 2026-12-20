//! Unit tests proving [`super`] boundary input, invocation-envelope, and output types, `Option`-override builders, and total ordering on method parameter structs (`XA-04@v2`, `RO-05@v2`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};

use crate::declaration::{
    EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationIncidentKind,
    OperatorEscalationPlanParamsOverrides, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProductConstructorParamsOverrides,
    build_operator_escalation_alert_product, build_operator_escalation_plan_params,
    build_operator_escalation_receipt_product,
};

use super::{
    EscalateIncidentParams, EscalateIncidentParamsOverrides, EscalateIncidentPayloadOverrides,
    OperatorEscalationInputOverrides, OperatorEscalationInvocationEnvelope,
    OperatorEscalationOutputOverrides, ReconcileIncidentOutputOverrides, ReconcileIncidentParams,
    ReconcileIncidentParamsOverrides, ReconcileIncidentPayloadOverrides,
    build_escalate_incident_params, build_escalate_incident_payload,
    build_operator_escalation_input, build_operator_escalation_output,
    build_reconcile_incident_output, build_reconcile_incident_params,
    build_reconcile_incident_payload,
};

/// Covers: XA-04@v2, RO-05@v2
/// Contract: build_operator_escalation_input and build_operator_escalation_output construct Clone secret-free host-unresolvable-lease boundary objects by default and preserve explicit form overrides intact.
/// Arrange: default input and output instances alongside overridden ChainPqProtocolCompensationAlert input and ChainPqCompensationAlertDispatched output instances.
/// Act: clone all four boundary objects and inspect their carried product form descriptors.
/// Assert: default input has HostProcessUnresolvableLease, overridden input has ChainPqProtocolCompensationAlert and differs from default, default output has HostUnresolvableLeaseRecorded, overridden output has ChainPqCompensationAlertDispatched and differs from default, and each clone equals its source.
#[test]
fn operator_escalation_input_and_output_builders_preserve_default_and_overridden_products() {
    // Arrange
    let default_input =
        build_operator_escalation_input(OperatorEscalationInputOverrides::default());
    let overridden_input = build_operator_escalation_input(OperatorEscalationInputOverrides {
        incident_alert: Some(build_operator_escalation_alert_product(
            OperatorEscalationAlertProductConstructorParamsOverrides {
                form_descriptor: Some(
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
                ),
                view: None,
            },
        )),
    });
    let default_output =
        build_operator_escalation_output(OperatorEscalationOutputOverrides::default());
    let overridden_output = build_operator_escalation_output(OperatorEscalationOutputOverrides {
        acknowledgement_receipt: Some(build_operator_escalation_receipt_product(
            OperatorEscalationReceiptProductConstructorParamsOverrides {
                form_descriptor: Some(
                    OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched,
                ),
                view: None,
            },
        )),
    });

    // Act
    let cloned_default_input = default_input.clone();
    let cloned_overridden_input = overridden_input.clone();
    let cloned_default_output = default_output.clone();
    let cloned_overridden_output = overridden_output.clone();

    // Assert
    assert_eq!(cloned_default_input, default_input);
    assert_eq!(cloned_overridden_input, overridden_input);
    assert_eq!(
        default_input.incident_alert.form_descriptor(),
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease
    );
    assert_eq!(
        overridden_input.incident_alert.form_descriptor(),
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert
    );
    assert_ne!(default_input, overridden_input);
    assert_eq!(cloned_default_output, default_output);
    assert_eq!(cloned_overridden_output, overridden_output);
    assert_eq!(
        default_output.acknowledgement_receipt.form_descriptor(),
        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
    );
    assert_eq!(
        overridden_output.acknowledgement_receipt.form_descriptor(),
        OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched
    );
    assert_ne!(default_output, overridden_output);
} // operator_escalation_input_and_output_builders_preserve_default_and_overridden_products

/// Covers: XA-04@v2, RO-05@v2
/// Contract: OperatorEscalationInvocationEnvelope distinguishes Fresh incident-alert envelopes across alert forms from key-only ResumeByKey resumptions while preserving Clone and Eq.
/// Arrange: a Fresh HostProcessUnresolvableLease envelope, a Fresh EvmProtocolUnresolvableLease envelope, and a ResumeByKey envelope.
/// Act: clone all three envelopes and evaluate value equality across matching and distinct arms.
/// Assert: each cloned envelope equals its source, distinct Fresh alert forms compare unequal, and Fresh envelopes compare unequal to ResumeByKey.
#[test]
fn operator_escalation_invocation_envelope_distinguishes_fresh_alert_from_resume_by_key() {
    // Arrange
    let fresh_host = OperatorEscalationInvocationEnvelope::Fresh(build_operator_escalation_input(
        OperatorEscalationInputOverrides::default(),
    ));
    let fresh_evm = OperatorEscalationInvocationEnvelope::Fresh(build_operator_escalation_input(
        OperatorEscalationInputOverrides {
            incident_alert: Some(build_operator_escalation_alert_product(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                    ),
                    view: None,
                },
            )),
        },
    ));
    let resume_by_key = OperatorEscalationInvocationEnvelope::ResumeByKey;

    // Act
    let cloned_fresh_host = fresh_host.clone();
    let cloned_fresh_evm = fresh_evm.clone();
    let cloned_resume = resume_by_key.clone();

    // Assert
    assert_eq!(cloned_fresh_host, fresh_host);
    assert_eq!(cloned_fresh_evm, fresh_evm);
    assert_eq!(cloned_resume, resume_by_key);
    assert_ne!(fresh_host, fresh_evm);
    assert_ne!(fresh_host, resume_by_key);
    assert_ne!(fresh_evm, resume_by_key);
} // operator_escalation_invocation_envelope_distinguishes_fresh_alert_from_resume_by_key

/// Covers: XA-04@v2, RO-05@v2
/// Contract: build_escalate_incident_params and build_reconcile_incident_params default to (UnresolvableLease, HostOnly), honor explicit plan_params overrides, and order deterministically in BTreeSet by (expected_incident_kind, expected_protocol_profile).
/// Arrange: default and overridden EscalateIncidentParams and ReconcileIncidentParams across (UnresolvableLease, HostOnly), (UnresolvableLease, BaseEvm), (CompensationFailure, HostOnly), and (CompensationFailure, ChainPq) inserted out of order with duplicates.
/// Act: collect EscalateIncidentParams and ReconcileIncidentParams into BTreeSet instances.
/// Assert: both defaults equal (UnresolvableLease, HostOnly), both overrides preserve (CompensationFailure, ChainPq), duplicates collapse to four escalate and two reconcile entries, and BTreeSet iteration is strictly ascending in declared (incident_kind, protocol_profile) order.
#[test]
fn escalate_and_reconcile_params_builders_and_total_order_follow_plan_params() {
    // Arrange
    let default_escalate =
        build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let evm_lease_escalate = build_escalate_incident_params(EscalateIncidentParamsOverrides {
        plan_params: Some(build_operator_escalation_plan_params(
            OperatorEscalationPlanParamsOverrides {
                expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
                expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
            },
        )),
    });
    let host_comp_escalate = build_escalate_incident_params(EscalateIncidentParamsOverrides {
        plan_params: Some(build_operator_escalation_plan_params(
            OperatorEscalationPlanParamsOverrides {
                expected_incident_kind: Some(OperatorEscalationIncidentKind::CompensationFailure),
                expected_protocol_profile: Some(EscalationProtocolProfile::HostOnly),
            },
        )),
    });
    let pq_comp_escalate = build_escalate_incident_params(EscalateIncidentParamsOverrides {
        plan_params: Some(build_operator_escalation_plan_params(
            OperatorEscalationPlanParamsOverrides {
                expected_incident_kind: Some(OperatorEscalationIncidentKind::CompensationFailure),
                expected_protocol_profile: Some(EscalationProtocolProfile::ChainPq),
            },
        )),
    });
    let default_reconcile =
        build_reconcile_incident_params(ReconcileIncidentParamsOverrides::default());
    let pq_comp_reconcile = build_reconcile_incident_params(ReconcileIncidentParamsOverrides {
        plan_params: Some(build_operator_escalation_plan_params(
            OperatorEscalationPlanParamsOverrides {
                expected_incident_kind: Some(OperatorEscalationIncidentKind::CompensationFailure),
                expected_protocol_profile: Some(EscalationProtocolProfile::ChainPq),
            },
        )),
    });

    // Act
    let escalate_ordered: Vec<EscalateIncidentParams> = BTreeSet::from([
        pq_comp_escalate,
        host_comp_escalate,
        default_escalate,
        evm_lease_escalate,
        default_escalate,
    ])
    .into_iter()
    .collect();
    let reconcile_ordered: Vec<ReconcileIncidentParams> =
        BTreeSet::from([pq_comp_reconcile, default_reconcile, pq_comp_reconcile])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(
        default_escalate.plan_params.expected_incident_kind,
        OperatorEscalationIncidentKind::UnresolvableLease
    );
    assert_eq!(
        default_escalate.plan_params.expected_protocol_profile,
        EscalationProtocolProfile::HostOnly
    );
    assert_eq!(
        default_reconcile.plan_params.expected_incident_kind,
        OperatorEscalationIncidentKind::UnresolvableLease
    );
    assert_eq!(
        default_reconcile.plan_params.expected_protocol_profile,
        EscalationProtocolProfile::HostOnly
    );
    assert_eq!(
        pq_comp_escalate.plan_params.expected_incident_kind,
        OperatorEscalationIncidentKind::CompensationFailure
    );
    assert_eq!(
        pq_comp_escalate.plan_params.expected_protocol_profile,
        EscalationProtocolProfile::ChainPq
    );
    assert_eq!(
        pq_comp_reconcile.plan_params.expected_incident_kind,
        OperatorEscalationIncidentKind::CompensationFailure
    );
    assert_eq!(
        pq_comp_reconcile.plan_params.expected_protocol_profile,
        EscalationProtocolProfile::ChainPq
    );
    assert_eq!(
        escalate_ordered,
        vec![
            default_escalate,
            evm_lease_escalate,
            host_comp_escalate,
            pq_comp_escalate,
        ]
    );
    assert_eq!(
        reconcile_ordered,
        vec![default_reconcile, pq_comp_reconcile]
    );
} // escalate_and_reconcile_params_builders_and_total_order_follow_plan_params

/// Covers: XA-04@v2, RO-05@v2
/// Contract: build_escalate_incident_payload, build_reconcile_incident_payload, and build_reconcile_incident_output produce populated StageExecution defaults and honor ResumeByKey, custom fencing context, and Some(None) absent options.
/// Arrange: default payload and output instances alongside a ResumeByKey escalate payload, a SagaFinalizer token-7 read-only reconcile payload (retry_alert: Some(None)), and an absent-sink reconcile output (recorded_receipt: Some(None)).
/// Act: inspect scope kinds, envelope variants, fencing-token sequence, fingerprint bytes, and Option states across default and overridden values.
/// Assert: default escalate payload has StageExecution and Fresh, overridden escalate payload has ResumeByKey, default reconcile payload has token 1 and Some retry_alert, overridden reconcile payload has SagaFinalizer, token 7, [0x9C; 64] fingerprint, and None retry_alert, default reconcile output has Some recorded_receipt, and overridden reconcile output has None recorded_receipt.
#[test]
fn escalate_and_reconcile_payload_and_output_builders_support_populated_and_absent_options() {
    // Arrange
    let default_escalate_payload =
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides::default());
    let resume_escalate_payload =
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
            ..EscalateIncidentPayloadOverrides::default()
        });
    let default_reconcile_payload =
        build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides::default());
    let lookup_reconcile_payload =
        build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
            idempotency_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                    ..StageIdempotencyKeyConstructorParamsOverrides::default()
                },
            )),
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(7) },
            )),
            expected_alert_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0x9C_u8; KEYED_DIGEST_BYTE_LENGTH]),
                    })),
                },
            )),
            retry_alert: Some(None),
        });
    let default_reconcile_output =
        build_reconcile_incident_output(ReconcileIncidentOutputOverrides::default());
    let absent_reconcile_output =
        build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
            recorded_receipt: Some(None),
        });

    // Act
    let is_default_fresh = match &default_escalate_payload.envelope {
        OperatorEscalationInvocationEnvelope::Fresh(_) => true,
        OperatorEscalationInvocationEnvelope::ResumeByKey => false,
    };

    // Assert
    assert_eq!(
        default_escalate_payload.idempotency_key.scope_kind(),
        IdempotencyScopeKind::StageExecution
    );
    assert!(is_default_fresh);
    assert_eq!(
        resume_escalate_payload.envelope,
        OperatorEscalationInvocationEnvelope::ResumeByKey
    );
    assert_eq!(default_reconcile_payload.fencing_token.sequence(), 1);
    assert!(default_reconcile_payload.retry_alert.is_some());
    assert_eq!(
        lookup_reconcile_payload.idempotency_key.scope_kind(),
        IdempotencyScopeKind::SagaFinalizer
    );
    assert_eq!(lookup_reconcile_payload.fencing_token.sequence(), 7);
    assert_eq!(
        lookup_reconcile_payload
            .expected_alert_fingerprint
            .as_bytes(),
        &[0x9C_u8; KEYED_DIGEST_BYTE_LENGTH]
    );
    assert_eq!(lookup_reconcile_payload.retry_alert, None);
    assert!(default_reconcile_output.recorded_receipt.is_some());
    assert_eq!(absent_reconcile_output.recorded_receipt, None);
} // escalate_and_reconcile_payload_and_output_builders_support_populated_and_absent_options
