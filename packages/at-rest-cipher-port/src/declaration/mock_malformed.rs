//! Shrinking `proptest` malformed-encoding generators for [`super`] boundary products.

use proptest::collection::vec;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    AT_REST_CIPHERTEXT_FIXED_HEADER_BYTES, AT_REST_ERASURE_RECEIPT_ENCODED_BYTES,
    AtRestAssociatedDataContext, AtRestCiphertextFormDescriptor, AtRestCiphertextProduct,
    AtRestCiphertextStrategy, AtRestContextFormDescriptor, AtRestContextStrategy,
    AtRestCustodyPurpose, AtRestErasureReason, AtRestErasureReceiptFormDescriptor,
    AtRestErasureReceiptProduct, AtRestErasureReceiptStrategy, BYTES64_IDENTIFIER_BYTES,
    EVM_PRINCIPAL_ID_BYTES, MAX_SETTLED_OUTPUT_SLOTS,
};
use super::mock::{AtRestContextConstructorParamsOverrides, build_at_rest_associated_data_context};
use super::mock_products::{
    AtRestCiphertextConstructorParamsOverrides, AtRestErasureReceiptConstructorParamsOverrides,
    build_at_rest_ciphertext_product, build_at_rest_erasure_receipt_product,
};

fn mismatched_context_wire_code(form_descriptor: AtRestContextFormDescriptor) -> u8 {
    if form_descriptor.wire_code() == 1_u8 {
        2_u8
    } else {
        1_u8
    }
}

fn corrupt_context_domain_bytes(
    form_descriptor: AtRestContextFormDescriptor,
    base: &[u8],
) -> Vec<u8> {
    let mut bytes = base.to_vec();
    match form_descriptor.purpose() {
        AtRestCustodyPurpose::HolderKeyring => {
            let len = bytes.len();
            if let Some(version_start) = len.checked_sub(4) {
                bytes[version_start..len].fill(0_u8);
            }
        }
        AtRestCustodyPurpose::InFlightLease => {
            let len = bytes.len();
            if let Some(fp_end) = len.checked_sub(2)
                && let Some(fp_start) = fp_end.checked_sub(BYTES64_IDENTIFIER_BYTES)
            {
                bytes[fp_start..fp_end].fill(0_u8);
            }
        }
        AtRestCustodyPurpose::SettledOutcomeSlot => {
            let len = bytes.len();
            if let Some(slot_start) = len.checked_sub(2) {
                let bad_slot = u16::try_from(MAX_SETTLED_OUTPUT_SLOTS).unwrap_or(16);
                bytes[slot_start..len].copy_from_slice(&bad_slot.to_be_bytes());
            }
        }
        AtRestCustodyPurpose::PairwiseReaderSync => {
            if let Some(slot) = bytes.get_mut(2) {
                *slot = 1_u8;
            }
        }
    }
    bytes
}

fn zero_context_principal_bytes(
    form_descriptor: AtRestContextFormDescriptor,
    base: &[u8],
) -> Vec<u8> {
    let mut bytes = base.to_vec();
    let start = match form_descriptor.purpose() {
        AtRestCustodyPurpose::PairwiseReaderSync => 3_usize,
        AtRestCustodyPurpose::HolderKeyring
        | AtRestCustodyPurpose::InFlightLease
        | AtRestCustodyPurpose::SettledOutcomeSlot => 2_usize,
    };
    let width = match form_descriptor.principal_form() {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    };
    if let Some(end) = start.checked_add(width)
        && let Some(slice) = bytes.get_mut(start..end)
    {
        slice.fill(0_u8);
    }
    bytes
}

/// Emits shrinking malformed [`AtRestAssociatedDataContext`] encodings wrapped under valid `form_descriptor`.
pub fn arb_malformed_at_rest_associated_data_context(
    form_descriptor: AtRestContextFormDescriptor,
) -> AtRestContextStrategy {
    let baseline = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    })
    .encoding;
    let max_trunc = baseline.len().saturating_sub(1).max(1);
    let wrong_form_code = mismatched_context_wire_code(form_descriptor);

    let empty_arm = Just(Vec::new());
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map({
        let base = baseline.clone();
        move |ver| {
            let mut b = base.clone();
            if let Some(first) = b.first_mut() {
                *first = ver;
            }
            b
        }
    });
    let bad_form_arm = prop_oneof![Just(0_u8), Just(wrong_form_code), 15_u8..=u8::MAX].prop_map({
        let base = baseline.clone();
        move |code| {
            let mut b = base.clone();
            if let Some(slot) = b.get_mut(1) {
                *slot = code;
            }
            b
        }
    });
    let trunc_arm = (1_usize..=max_trunc).prop_map({
        let base = baseline.clone();
        move |len| base.get(..len).unwrap_or(&[]).to_vec()
    });
    let trailing_arm = vec(any::<u8>(), 1..=16).prop_map({
        let base = baseline.clone();
        move |extra| {
            let mut b = base.clone();
            b.extend_from_slice(&extra);
            b
        }
    });
    let zero_principal_arm = Just(zero_context_principal_bytes(form_descriptor, &baseline));
    let domain_corrupt_arm = Just(corrupt_context_domain_bytes(form_descriptor, &baseline));

    prop_oneof![
        empty_arm,
        bad_version_arm,
        bad_form_arm,
        trunc_arm,
        trailing_arm,
        zero_principal_arm,
        domain_corrupt_arm,
    ]
    .prop_map(move |encoding| AtRestAssociatedDataContext {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Emits shrinking malformed [`AtRestCiphertextProduct`] encodings wrapped under valid `form_descriptor`.
pub fn arb_malformed_at_rest_ciphertext_product(
    form_descriptor: AtRestCiphertextFormDescriptor,
) -> AtRestCiphertextStrategy {
    let baseline = build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    })
    .encoding;
    let max_trunc = baseline.len().saturating_sub(1).max(1);
    let wrong_kind = if form_descriptor.form_kind().wire_code() == 1_u8 {
        2_u8
    } else {
        1_u8
    };

    let empty_arm = Just(Vec::new());
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map({
        let base = baseline.clone();
        move |ver| {
            let mut b = base.clone();
            if let Some(first) = b.first_mut() {
                *first = ver;
            }
            b
        }
    });
    let bad_header_tag_arm = prop_oneof![
        (
            Just(1_usize),
            prop_oneof![Just(0_u8), Just(wrong_kind), 5_u8..=u8::MAX]
        ),
        (Just(2_usize), prop_oneof![Just(0_u8), 2_u8..=u8::MAX]),
        (Just(8_usize), 1_u8..=u8::MAX),
    ]
    .prop_map({
        let base = baseline.clone();
        move |(idx, val)| {
            let mut b = base.clone();
            if let Some(slot) = b.get_mut(idx) {
                *slot = val;
            }
            b
        }
    });
    let trunc_arm = (1_usize..=max_trunc).prop_map({
        let base = baseline.clone();
        move |len| base.get(..len).unwrap_or(&[]).to_vec()
    });
    let trailing_arm = vec(any::<u8>(), 1..=16).prop_map({
        let base = baseline.clone();
        move |extra| {
            let mut b = base.clone();
            b.extend_from_slice(&extra);
            b
        }
    });
    let zero_field_arm = (0_u8..=4_u8).prop_map({
        let base = baseline.clone();
        move |which| {
            let mut b = base.clone();
            match which {
                0 => {
                    if let Some(s) = b.get_mut(14..78) {
                        s.fill(0_u8);
                    }
                }
                1 => {
                    if let Some(s) = b.get_mut(78..142) {
                        s.fill(0_u8);
                    }
                }
                2 => {
                    if let Some(s) = b.get_mut(142..206) {
                        s.fill(0_u8);
                    }
                }
                3 => {
                    if let Some(s) = b.get_mut(206..218) {
                        s.fill(0_u8);
                    }
                }
                _ => {
                    if let Some(s) = b.get_mut(AT_REST_CIPHERTEXT_FIXED_HEADER_BYTES..) {
                        s.fill(0_u8);
                    }
                }
            }
            b
        }
    });

    prop_oneof![
        empty_arm,
        bad_version_arm,
        bad_header_tag_arm,
        trunc_arm,
        trailing_arm,
        zero_field_arm,
    ]
    .prop_map(move |encoding| AtRestCiphertextProduct {
        form_descriptor,
        encoding,
    })
    .boxed()
}

fn forbidden_erasure_reason_wire_code(purpose: AtRestCustodyPurpose) -> u8 {
    match purpose {
        AtRestCustodyPurpose::HolderKeyring => AtRestErasureReason::LeaseExpired.wire_code(),
        AtRestCustodyPurpose::InFlightLease
        | AtRestCustodyPurpose::SettledOutcomeSlot
        | AtRestCustodyPurpose::PairwiseReaderSync => {
            AtRestErasureReason::UpgradeRetired.wire_code()
        }
    }
}

/// Emits shrinking malformed [`AtRestErasureReceiptProduct`] encodings wrapped under valid `form_descriptor`.
pub fn arb_malformed_at_rest_erasure_receipt_product(
    form_descriptor: AtRestErasureReceiptFormDescriptor,
) -> AtRestErasureReceiptStrategy {
    let baseline =
        build_at_rest_erasure_receipt_product(AtRestErasureReceiptConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        })
        .encoding;
    let max_trunc = AT_REST_ERASURE_RECEIPT_ENCODED_BYTES.saturating_sub(1);
    let wrong_kind = if form_descriptor.form_kind().wire_code() == 1_u8 {
        2_u8
    } else {
        1_u8
    };
    let forbidden_reason = forbidden_erasure_reason_wire_code(form_descriptor.purpose());

    let empty_arm = Just(Vec::new());
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map({
        let base = baseline.clone();
        move |ver| {
            let mut b = base.clone();
            if let Some(first) = b.first_mut() {
                *first = ver;
            }
            b
        }
    });
    let bad_tag_or_flag_arm = prop_oneof![
        (
            Just(1_usize),
            prop_oneof![Just(0_u8), Just(wrong_kind), 5_u8..=u8::MAX]
        ),
        (Just(2_usize), prop_oneof![Just(0_u8), 2_u8..=u8::MAX]),
        (
            Just(3_usize),
            Just(mismatched_context_wire_code(form_descriptor.context_form())),
        ),
        (
            Just(196_usize),
            prop_oneof![Just(0_u8), Just(forbidden_reason), 6_u8..=u8::MAX],
        ),
        (Just(197_usize), prop_oneof![Just(0_u8), 2_u8..=u8::MAX]),
    ]
    .prop_map({
        let base = baseline.clone();
        move |(idx, val)| {
            let mut b = base.clone();
            if let Some(slot) = b.get_mut(idx) {
                *slot = val;
            }
            b
        }
    });
    let trunc_arm = (1_usize..=max_trunc).prop_map({
        let base = baseline.clone();
        move |len| base.get(..len).unwrap_or(&[]).to_vec()
    });
    let trailing_arm = vec(any::<u8>(), 1..=16).prop_map({
        let base = baseline.clone();
        move |extra| {
            let mut b = base.clone();
            b.extend_from_slice(&extra);
            b
        }
    });
    let zero_id_arm = (0_u8..=2_u8).prop_map({
        let base = baseline.clone();
        move |which| {
            let mut b = base.clone();
            let range = match which {
                0 => 4..68,
                1 => 68..132,
                _ => 132..196,
            };
            if let Some(s) = b.get_mut(range) {
                s.fill(0_u8);
            }
            b
        }
    });

    prop_oneof![
        empty_arm,
        bad_version_arm,
        bad_tag_or_flag_arm,
        trunc_arm,
        trailing_arm,
        zero_id_arm,
    ]
    .prop_map(move |encoding| AtRestErasureReceiptProduct {
        form_descriptor,
        encoding,
    })
    .boxed()
}
