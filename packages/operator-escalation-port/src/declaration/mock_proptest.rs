//! Multi-sample deterministic `proptest` form strategies (`arb_operator_escalation_*`) for [`super::OperatorEscalationAlertProduct`] and [`super::OperatorEscalationReceiptProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample::select;
use proptest::strategy::Union;

use super::interface::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalationCompatibilityStatus,
    EscalationRecordDisposition, OperatorRecoveryAction,
};
use super::interface_forms_and_products::{
    HostCompensationAlertView, HostUnresolvableLeaseAlertView,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParams, OperatorEscalationAlertView,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams, OperatorEscalationReceiptView,
    ProtocolCompensationAlertView, ProtocolUnresolvableLeaseAlertView,
};
use super::mock_proptest_helpers::{
    arb_admitted_job_state, arb_compensation_steps, arb_diagnostic_context, arb_fencing_token,
    arb_input_fingerprint, arb_protocol_escalation_anchor, arb_stage_key,
};

/// Multi-sample deterministic `proptest` form strategy for [`OperatorEscalationAlertProduct`] under `form_descriptor`.
pub fn arb_operator_escalation_alert_product_for_form(
    form_descriptor: OperatorEscalationAlertFormDescriptor,
) -> BoxedStrategy<OperatorEscalationAlertProduct> {
    let incident_kind = form_descriptor.incident_kind();
    let profile = form_descriptor.protocol_profile();
    let view_strategy: BoxedStrategy<OperatorEscalationAlertView> = match form_descriptor {
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease => {
            arb_diagnostic_context(incident_kind)
                .prop_map(|diagnostic| {
                    OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        HostUnresolvableLeaseAlertView { diagnostic },
                    )
                })
                .boxed()
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease => (
            arb_diagnostic_context(incident_kind),
            arb_protocol_escalation_anchor(profile),
        )
            .prop_map(|(diagnostic, protocol_anchor)| {
                OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                    ProtocolUnresolvableLeaseAlertView {
                        diagnostic,
                        protocol_anchor,
                    },
                )
            })
            .boxed(),
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease => (
            arb_diagnostic_context(incident_kind),
            arb_protocol_escalation_anchor(profile),
        )
            .prop_map(|(diagnostic, protocol_anchor)| {
                OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(
                    ProtocolUnresolvableLeaseAlertView {
                        diagnostic,
                        protocol_anchor,
                    },
                )
            })
            .boxed(),
        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert => {
            arb_diagnostic_context(incident_kind)
                .prop_flat_map(|diagnostic| {
                    let corr = *diagnostic.idempotency_key.correlation_id();
                    let issued = diagnostic.idempotency_key.issued_at_unix_millis();
                    arb_compensation_steps(corr, issued).prop_map(move |compensation_steps| {
                        OperatorEscalationAlertView::HostProcessCompensationAlert(
                            HostCompensationAlertView {
                                diagnostic,
                                compensation_steps,
                            },
                        )
                    })
                })
                .boxed()
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert => (
            arb_diagnostic_context(incident_kind),
            arb_protocol_escalation_anchor(profile),
        )
            .prop_flat_map(|(diagnostic, protocol_anchor)| {
                let corr = *diagnostic.idempotency_key.correlation_id();
                let issued = diagnostic.idempotency_key.issued_at_unix_millis();
                arb_compensation_steps(corr, issued).prop_map(move |compensation_steps| {
                    OperatorEscalationAlertView::EvmProtocolCompensationAlert(
                        ProtocolCompensationAlertView {
                            diagnostic,
                            protocol_anchor: protocol_anchor.clone(),
                            compensation_steps,
                        },
                    )
                })
            })
            .boxed(),
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert => (
            arb_diagnostic_context(incident_kind),
            arb_protocol_escalation_anchor(profile),
        )
            .prop_flat_map(|(diagnostic, protocol_anchor)| {
                let corr = *diagnostic.idempotency_key.correlation_id();
                let issued = diagnostic.idempotency_key.issued_at_unix_millis();
                arb_compensation_steps(corr, issued).prop_map(move |compensation_steps| {
                    OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(
                        ProtocolCompensationAlertView {
                            diagnostic,
                            protocol_anchor: protocol_anchor.clone(),
                            compensation_steps,
                        },
                    )
                })
            })
            .boxed(),
    };
    view_strategy
        .prop_map(move |view| {
            OperatorEscalationAlertProduct::try_new(
                OperatorEscalationAlertProductConstructorParams {
                    form_descriptor,
                    view,
                },
            )
            .expect("generated OperatorEscalationAlertView satisfies alert form invariants")
        })
        .boxed()
}

/// Multi-sample deterministic `proptest` form strategy spanning all six [`OperatorEscalationAlertFormDescriptor::ALL`] variants.
pub fn arb_operator_escalation_alert_product() -> BoxedStrategy<OperatorEscalationAlertProduct> {
    Union::new(
        OperatorEscalationAlertFormDescriptor::ALL
            .iter()
            .copied()
            .map(arb_operator_escalation_alert_product_for_form),
    )
    .boxed()
}

/// Multi-sample deterministic `proptest` form strategy for [`OperatorEscalationReceiptProduct`] under `form_descriptor`.
pub fn arb_operator_escalation_receipt_product_for_form(
    form_descriptor: OperatorEscalationReceiptFormDescriptor,
) -> BoxedStrategy<OperatorEscalationReceiptProduct> {
    let incident_kind = form_descriptor.incident_kind();
    (
        (
            arb_stage_key(incident_kind),
            arb_fencing_token(),
            arb_input_fingerprint(),
            select(EscalatedCapabilityKind::ALL.to_vec()),
            select(DegradedDependencyKind::ALL.to_vec()),
        ),
        (
            select(EscalationCompatibilityStatus::ALL.to_vec()),
            arb_admitted_job_state(incident_kind),
            select(OperatorRecoveryAction::ALL.to_vec()),
            select(EscalationRecordDisposition::ALL.to_vec()),
            prop_oneof![Just(0_u64), 1_u64..10_000_u64],
        ),
    )
        .prop_map(
            move |(
                (
                    idempotency_key,
                    fencing_token,
                    alert_fingerprint,
                    failed_capability,
                    degraded_dependency,
                ),
                (
                    compatibility_status,
                    durable_job_state,
                    recovery_action,
                    record_disposition,
                    ts_delta,
                ),
            )| {
                let recorded_at_unix_millis = idempotency_key
                    .issued_at_unix_millis()
                    .saturating_add(ts_delta);
                OperatorEscalationReceiptProduct::try_new(
                    OperatorEscalationReceiptProductConstructorParams {
                        form_descriptor,
                        view: OperatorEscalationReceiptView {
                            idempotency_key,
                            fencing_token,
                            alert_fingerprint,
                            failed_capability,
                            degraded_dependency,
                            compatibility_status,
                            durable_job_state,
                            recovery_action,
                            record_disposition,
                            recorded_at_unix_millis,
                        },
                    },
                )
                .expect("generated OperatorEscalationReceiptView satisfies receipt form invariants")
            },
        )
        .boxed()
}

/// Multi-sample deterministic `proptest` form strategy spanning all six [`OperatorEscalationReceiptFormDescriptor::ALL`] variants.
pub fn arb_operator_escalation_receipt_product() -> BoxedStrategy<OperatorEscalationReceiptProduct>
{
    Union::new(
        OperatorEscalationReceiptFormDescriptor::ALL
            .iter()
            .copied()
            .map(arb_operator_escalation_receipt_product_for_form),
    )
    .boxed()
}
