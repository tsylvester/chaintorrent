//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_operator_escalation_*`) for [`super::OperatorEscalationAlertProduct`] and [`super::OperatorEscalationReceiptProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    EscalatedDurableJobState, MAX_ESCALATION_ATTEMPT_COUNT,
    MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES,
    OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES, OperatorEscalationIncidentKind,
};
use super::interface_forms_and_products::{
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
};
use super::mock::DEFAULT_ISSUED_AT_UNIX_MILLIS;
use super::mock_views_and_products::{
    OperatorEscalationAlertProductConstructorParamsOverrides,
    OperatorEscalationReceiptProductConstructorParamsOverrides,
    build_operator_escalation_alert_product, build_operator_escalation_receipt_product,
    build_raw_operator_escalation_alert_product, build_raw_operator_escalation_receipt_product,
};

fn other_alert_form_wire_code(form_descriptor: OperatorEscalationAlertFormDescriptor) -> u8 {
    match form_descriptor {
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease => {
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease.wire_code()
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease
        | OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease
        | OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert
        | OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert
        | OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert => {
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease.wire_code()
        }
    }
}

fn other_receipt_form_wire_code(form_descriptor: OperatorEscalationReceiptFormDescriptor) -> u8 {
    match form_descriptor {
        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded => {
            OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded.wire_code()
        }
        OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded
        | OperatorEscalationReceiptFormDescriptor::ChainPqUnresolvableLeaseRecorded
        | OperatorEscalationReceiptFormDescriptor::HostCompensationAlertDispatched
        | OperatorEscalationReceiptFormDescriptor::EvmCompensationAlertDispatched
        | OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched => {
            OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded.wire_code()
        }
    }
}

fn incompatible_scope_tag(incident_kind: OperatorEscalationIncidentKind) -> u8 {
    match incident_kind {
        OperatorEscalationIncidentKind::UnresolvableLease => {
            IdempotencyScopeKind::SagaCompensation.tag()
        }
        OperatorEscalationIncidentKind::CompensationFailure => {
            IdempotencyScopeKind::StageExecution.tag()
        }
    }
}

fn incompatible_job_state_wire_code(incident_kind: OperatorEscalationIncidentKind) -> u8 {
    match incident_kind {
        OperatorEscalationIncidentKind::UnresolvableLease => {
            EscalatedDurableJobState::CompensationHalted.wire_code()
        }
        OperatorEscalationIncidentKind::CompensationFailure => {
            EscalatedDurableJobState::LapsedInFlightUnresolvable.wire_code()
        }
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`OperatorEscalationAlertProduct`] under `form_descriptor`.
pub fn arb_malformed_operator_escalation_alert_product_for_form(
    form_descriptor: OperatorEscalationAlertFormDescriptor,
) -> BoxedStrategy<OperatorEscalationAlertProduct> {
    let seed = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        },
    )
    .encoding;
    let seed_len = seed.len();
    let incident = form_descriptor.incident_kind();
    let wrong_form = other_alert_form_wire_code(form_descriptor);
    let bad_scope = incompatible_scope_tag(incident);
    let bad_job_state = incompatible_job_state_wire_code(incident);

    let s_ver = seed.clone();
    let bad_version = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |ver| {
        let mut b = s_ver.clone();
        b[0] = ver;
        b
    });

    let s_form = seed.clone();
    let bad_form_wire =
        prop_oneof![Just(0_u8), Just(wrong_form), 7_u8..=u8::MAX].prop_map(move |code| {
            let mut b = s_form.clone();
            b[1] = code;
            b
        });

    let s_trunc = seed.clone();
    let truncated = (1_usize..seed_len).prop_map(move |prefix| s_trunc[..prefix].to_vec());

    let s_trail = seed.clone();
    let trailing = collection::vec(any::<u8>(), 1..=16).prop_map(move |tail| {
        let mut b = s_trail.clone();
        b.extend_from_slice(&tail);
        b
    });

    let oversized = ((MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1)
        ..=(MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 16))
        .prop_map(|len| vec![1_u8; len]);

    let s_dom = seed;
    let domain_and_tag_mutations = (0_u8..13_u8, 2_u8..=u8::MAX).prop_map(move |(kind, hi_tag)| {
        let mut b = s_dom.clone();
        match kind {
            0 => b[2] = bad_scope,
            1 => b[2] = 0_u8,
            2 => b[3..35].fill(0_u8),
            3 => b[107..115].fill(0_u8),
            4 => b[115..179].fill(0_u8),
            5 => {
                let earlier = DEFAULT_ISSUED_AT_UNIX_MILLIS - 1;
                b[179..187].copy_from_slice(&earlier.to_le_bytes());
            }
            6 => b[187..191].copy_from_slice(&0_u32.to_le_bytes()),
            7 => {
                let over = MAX_ESCALATION_ATTEMPT_COUNT + 1;
                b[187..191].copy_from_slice(&over.to_le_bytes());
            }
            8 => b[191] = hi_tag,
            9 => b[196] = bad_job_state,
            10 => b[199] = SecretMaterialKind::DecryptedCredential.tag(),
            11 => b[209] = 0_u8,
            _ => b[220] = 0_u8,
        }
        b
    });

    prop_oneof![
        Just(Vec::new()),
        oversized,
        bad_version,
        bad_form_wire,
        truncated,
        trailing,
        domain_and_tag_mutations,
    ]
    .prop_map(move |encoding| {
        build_raw_operator_escalation_alert_product(form_descriptor, encoding)
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`OperatorEscalationReceiptProduct`] under `form_descriptor`.
pub fn arb_malformed_operator_escalation_receipt_product_for_form(
    form_descriptor: OperatorEscalationReceiptFormDescriptor,
) -> BoxedStrategy<OperatorEscalationReceiptProduct> {
    let seed = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        },
    )
    .encoding;
    let incident = form_descriptor.incident_kind();
    let wrong_form = other_receipt_form_wire_code(form_descriptor);
    let bad_scope = incompatible_scope_tag(incident);
    let bad_job_state = incompatible_job_state_wire_code(incident);

    let s_ver = seed.clone();
    let bad_version = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |ver| {
        let mut b = s_ver.clone();
        b[0] = ver;
        b
    });

    let s_form = seed.clone();
    let bad_form_wire =
        prop_oneof![Just(0_u8), Just(wrong_form), 7_u8..=u8::MAX].prop_map(move |code| {
            let mut b = s_form.clone();
            b[1] = code;
            b
        });

    let s_trunc = seed.clone();
    let truncated = (1_usize..OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES)
        .prop_map(move |prefix| s_trunc[..prefix].to_vec());

    let s_trail = seed.clone();
    let trailing = collection::vec(any::<u8>(), 1..=16).prop_map(move |tail| {
        let mut b = s_trail.clone();
        b.extend_from_slice(&tail);
        b
    });

    let oversized = ((MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES + 1)
        ..=(MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES + 16))
        .prop_map(|len| vec![1_u8; len]);

    let s_dom = seed;
    let domain_mutations = (0_u8..10_u8).prop_map(move |kind| {
        let mut b = s_dom.clone();
        match kind {
            0 => b[2] = bad_scope,
            1 => b[2] = 0_u8,
            2 => b[3..35].fill(0_u8),
            3 => b[99..107].fill(0_u8),
            4 => b[107..115].fill(0_u8),
            5 => b[115..179].fill(0_u8),
            6 => b[179] = 0_u8,
            7 => b[182] = bad_job_state,
            8 => b[184] = 99_u8,
            _ => {
                let earlier = DEFAULT_ISSUED_AT_UNIX_MILLIS - 1;
                b[185..193].copy_from_slice(&earlier.to_le_bytes());
            }
        }
        b
    });

    prop_oneof![
        Just(Vec::new()),
        oversized,
        bad_version,
        bad_form_wire,
        truncated,
        trailing,
        domain_mutations,
    ]
    .prop_map(move |encoding| {
        build_raw_operator_escalation_receipt_product(form_descriptor, encoding)
    })
    .boxed()
}
