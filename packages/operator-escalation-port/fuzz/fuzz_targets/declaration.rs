//! Coverage-guided `libfuzzer-sys` fuzz target for `operator_escalation_port::declaration` untrusted boundary intakes (`XA-04`, `RO-05`).

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationCrashRepetition, EscalationInheritedProperty,
    EscalationProtocolProfile, EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProduct, OperatorEscalationAlertProductConstructorParams,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationDomain,
    OperatorEscalationEncodingVersion, OperatorEscalationFinalityMode,
    OperatorEscalationIdentifier, OperatorEscalationIncidentKind, OperatorEscalationInputSlot,
    OperatorEscalationMemberDeclaration, OperatorEscalationMemberDeclarationParams,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductReceiptParams, OperatorRecoveryAction,
    arb_malformed_operator_escalation_alert_product_for_form,
    arb_malformed_operator_escalation_receipt_product_for_form,
    arb_operator_escalation_alert_product_for_form,
    arb_operator_escalation_receipt_product_for_form, build_raw_operator_escalation_alert_product,
    build_raw_operator_escalation_receipt_product,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xE4_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

macro_rules! check_closed_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
            }
        )*
    };
}

fn exercise_boundary_identifiers(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_wire_codes!(
            b,
            [
                OperatorEscalationDomain,
                OperatorEscalationEncodingVersion,
                OperatorEscalationIdentifier,
                OperatorEscalationInputSlot,
                OperatorEscalationFinalityMode,
                EscalationCrashRepetition,
                OperatorEscalationIncidentKind,
                EscalationProtocolProfile,
                EscalationInheritedProperty,
                EscalatedCapabilityKind,
                DegradedDependencyKind,
                EscalationCompatibilityStatus,
                EscalatedDurableJobState,
                OperatorRecoveryAction,
                EscalationRecordDisposition,
                OperatorEscalationAlertFormDescriptor,
                OperatorEscalationReceiptFormDescriptor,
            ]
        );
    }
    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                OperatorEscalationDomain,
                OperatorEscalationEncodingVersion,
                OperatorEscalationIdentifier,
                OperatorEscalationInputSlot,
                OperatorEscalationFinalityMode,
                EscalationCrashRepetition,
                OperatorEscalationIncidentKind,
                EscalationProtocolProfile,
                EscalationInheritedProperty,
                EscalatedCapabilityKind,
                DegradedDependencyKind,
                EscalationCompatibilityStatus,
                EscalatedDurableJobState,
                OperatorRecoveryAction,
                EscalationRecordDisposition,
                OperatorEscalationAlertFormDescriptor,
                OperatorEscalationReceiptFormDescriptor,
            ]
        );
    }
}

fn exercise_member_declaration(data: &[u8]) {
    let b0 = data.first().copied().unwrap_or(0);
    let b1 = data.get(1).copied().unwrap_or(0);
    let mut accepted_forms = BTreeSet::new();
    for (idx, form) in OperatorEscalationAlertFormDescriptor::ALL
        .iter()
        .enumerate()
    {
        let shift = u32::try_from(idx).unwrap_or(0);
        if (b0 >> shift) & 1 == 1 {
            accepted_forms.insert(*form);
        }
    }
    let finality_mode = select_from_slice(
        &OperatorEscalationFinalityMode::ALL,
        b1,
        OperatorEscalationFinalityMode::Resumable,
    );
    let crash_repetition = select_from_slice(
        &EscalationCrashRepetition::ALL,
        b1.rotate_right(2),
        EscalationCrashRepetition::KeyDeduplicated,
    );
    let params = OperatorEscalationMemberDeclarationParams {
        identifier: OperatorEscalationIdentifier::Ipc,
        accepted_incident_alert_forms: accepted_forms,
        requires_cross_slot_relation: (b1 & 0x04) != 0,
        has_inner_family_selections: (b1 & 0x08) != 0,
        performs_irreversible_side_effect: (b1 & 0x10) != 0,
        finality_mode,
        crash_repetition,
        can_fail_after_plan_admission: (b1 & 0x20) != 0,
        refusal_can_follow_own_effect: (b1 & 0x40) != 0,
    };
    if let Ok(decl) = OperatorEscalationMemberDeclaration::try_new(params) {
        assert!(!decl.accepted_incident_alert_forms().is_empty());
        assert_eq!(
            decl.finality_mode(),
            OperatorEscalationFinalityMode::Resumable
        );
        assert!(decl.performs_irreversible_side_effect());
        assert!(!decl.refusal_can_follow_own_effect());
    }
}

fn exercise_raw_and_seeded_decoders(data: &[u8], seed: &[u8; 32]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let payload = data.get(2..).unwrap_or(data);

    let alert_form = select_from_slice(
        &OperatorEscalationAlertFormDescriptor::ALL,
        s0,
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
    );
    let raw_alert = build_raw_operator_escalation_alert_product(alert_form, payload.to_vec());
    if let Ok(decoded_view) =
        raw_alert.decode_receipt(OperatorEscalationAlertProductReceiptParams {
            accepted_form: alert_form,
        })
    {
        assert_eq!(
            OperatorEscalationAlertProduct::try_new(
                OperatorEscalationAlertProductConstructorParams {
                    form_descriptor: alert_form,
                    view: decoded_view,
                },
            ),
            Ok(raw_alert)
        );
    }

    let receipt_form = select_from_slice(
        &OperatorEscalationReceiptFormDescriptor::ALL,
        s1,
        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
    );
    let raw_receipt = build_raw_operator_escalation_receipt_product(receipt_form, payload.to_vec());
    if let Ok(decoded_view) =
        raw_receipt.decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: receipt_form,
        })
    {
        assert_eq!(
            OperatorEscalationReceiptProduct::try_new(
                OperatorEscalationReceiptProductConstructorParams {
                    form_descriptor: receipt_form,
                    view: decoded_view,
                },
            ),
            Ok(raw_receipt)
        );
    }

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) =
        arb_malformed_operator_escalation_alert_product_for_form(alert_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(OperatorEscalationAlertProductReceiptParams {
                    accepted_form: alert_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) =
        arb_operator_escalation_alert_product_for_form(alert_form).new_tree(&mut runner)
    {
        let valid_alert = tree.current();
        let view = valid_alert
            .decode_receipt(OperatorEscalationAlertProductReceiptParams {
                accepted_form: alert_form,
            })
            .expect("valid alert sample decodes");
        assert_eq!(
            OperatorEscalationAlertProduct::try_new(
                OperatorEscalationAlertProductConstructorParams {
                    form_descriptor: alert_form,
                    view,
                },
            ),
            Ok(valid_alert)
        );
    }
    if let Ok(tree) = arb_malformed_operator_escalation_receipt_product_for_form(receipt_form)
        .new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
                    accepted_form: receipt_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) =
        arb_operator_escalation_receipt_product_for_form(receipt_form).new_tree(&mut runner)
    {
        let valid_receipt = tree.current();
        let view = valid_receipt
            .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
                accepted_form: receipt_form,
            })
            .expect("valid receipt sample decodes");
        assert_eq!(
            OperatorEscalationReceiptProduct::try_new(
                OperatorEscalationReceiptProductConstructorParams {
                    form_descriptor: receipt_form,
                    view,
                },
            ),
            Ok(valid_receipt)
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers(data);
    exercise_member_declaration(data);
    exercise_raw_and_seeded_decoders(data, &seed);
});
