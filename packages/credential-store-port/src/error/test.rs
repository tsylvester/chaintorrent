//! Unit tests proving closed-set ordering, spellings, tags, and disposition widening/narrowing of [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreInputSlot, CredentialStoreOutputSlot,
    WrappingKeyWidthClass,
};

use super::{
    CredentialStoreDisposition, CredentialStoreDispositionNarrowing,
    CredentialStoreReceiptFormMismatch, CredentialStoreReceiptSlot, CredentialStoreRecoveryAction,
    CredentialStoreRefusalDetail, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    SettledCredentialStoreDisposition,
};

fn assert_strict_all_order_and_tags<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    tag_of: fn(T) -> u8,
) {
    let expected_len = all.len();
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(tag_of(pair[0]) < tag_of(pair[1]));
    }
    let collected: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected, all);
    for (index, item) in all.iter().copied().enumerate() {
        let expected_tag = u8::try_from(index.saturating_add(1)).expect("closed set fits in u8");
        assert_eq!(tag_of(item), expected_tag);
    }
    assert!(expected_len > 0);
}

/// Covers: IW-04, XA-04@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed set's ALL matches strictly ascending Ord, BTreeSet order, and nonzero tags 1..=N, and parameterized closed sets order deterministically by variant then fields.
/// Arrange: ALL arrays for all five unit closed sets plus reversed variant slices for the four parameterized closed sets.
/// Act: compare adjacent ALL pairs, collect into BTreeSet, and check ascending tags and sorted parameterized variants.
/// Assert: every unit closed set matches BTreeSet iteration with tags 1..=N and every parameterized closed set sorts in declared variant and field order.
#[test]
fn closed_sets_follow_canonical_ord_all_and_tag_order() {
    // Arrange
    let narrowings = [
        CredentialStoreDispositionNarrowing::PostCustody(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
        ),
        CredentialStoreDispositionNarrowing::PostCustody(
            PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
        ),
        CredentialStoreDispositionNarrowing::PreEffect(
            PreEffectCredentialStoreDisposition::PreEffectFailure,
        ),
        CredentialStoreDispositionNarrowing::PreEffect(
            PreEffectCredentialStoreDisposition::ValueRefusal,
        ),
    ];
    let slots = [
        CredentialStoreReceiptSlot::Output(CredentialStoreOutputSlot::LoadedWrappingKey),
        CredentialStoreReceiptSlot::Output(CredentialStoreOutputSlot::SlotReceipt),
        CredentialStoreReceiptSlot::Input(CredentialStoreInputSlot::SingleUseWrappingKey),
        CredentialStoreReceiptSlot::Input(CredentialStoreInputSlot::HolderPrincipal),
    ];
    let mismatches = [
        CredentialStoreReceiptFormMismatch::LoadedWrappingKeyOutput {
            expected_form: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
            received_form: None,
        },
        CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
            expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            received_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        },
        CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
            expected_form: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
            received_form: None,
        },
        CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
            received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
            received_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
    ];
    let pre_refusals = [
        PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
        PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
        PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
        PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
            identifier: CredentialStoreIdentifier::LinuxSecretService,
        },
        PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
            identifier: CredentialStoreIdentifier::MacosKeychain,
        },
        PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
            mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                received_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
    ];

    // Act
    let sorted_narrowings: Vec<_> = narrowings
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_slots: Vec<_> = slots
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_mismatches: Vec<_> = mismatches
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_pre_refusals: Vec<_> = pre_refusals
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_strict_all_order_and_tags(
        &CredentialStoreDisposition::ALL,
        CredentialStoreDisposition::tag,
    );
    assert_strict_all_order_and_tags(
        &PreEffectCredentialStoreDisposition::ALL,
        PreEffectCredentialStoreDisposition::tag,
    );
    assert_strict_all_order_and_tags(
        &PostCustodyCredentialStoreDisposition::ALL,
        PostCustodyCredentialStoreDisposition::tag,
    );
    assert_strict_all_order_and_tags(
        &SettledCredentialStoreDisposition::ALL,
        SettledCredentialStoreDisposition::tag,
    );
    assert_strict_all_order_and_tags(
        &CredentialStoreRecoveryAction::ALL,
        CredentialStoreRecoveryAction::tag,
    );
    assert_eq!(
        sorted_narrowings,
        vec![
            CredentialStoreDispositionNarrowing::PreEffect(
                PreEffectCredentialStoreDisposition::ValueRefusal
            ),
            CredentialStoreDispositionNarrowing::PreEffect(
                PreEffectCredentialStoreDisposition::PreEffectFailure
            ),
            CredentialStoreDispositionNarrowing::PostCustody(
                PostCustodyCredentialStoreDisposition::SettledPostEffectFailure
            ),
            CredentialStoreDispositionNarrowing::PostCustody(
                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure
            ),
        ]
    );
    assert_eq!(
        sorted_slots,
        vec![
            CredentialStoreReceiptSlot::Input(CredentialStoreInputSlot::HolderPrincipal),
            CredentialStoreReceiptSlot::Input(CredentialStoreInputSlot::SingleUseWrappingKey),
            CredentialStoreReceiptSlot::Output(CredentialStoreOutputSlot::SlotReceipt),
            CredentialStoreReceiptSlot::Output(CredentialStoreOutputSlot::LoadedWrappingKey),
        ]
    );
    assert_eq!(
        sorted_mismatches,
        vec![
            CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                received_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                expected_form: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
                received_form: None,
            },
            CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
                expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                received_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            },
            CredentialStoreReceiptFormMismatch::LoadedWrappingKeyOutput {
                expected_form: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                received_form: None,
            },
        ]
    );
    assert_eq!(
        sorted_pre_refusals,
        vec![
            PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                    received_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            },
            PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
                identifier: CredentialStoreIdentifier::MacosKeychain,
            },
            PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
            },
            PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
            PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
            PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
        ]
    );
} // closed_sets_follow_canonical_ord_all_and_tag_order

/// Covers: IW-04, XA-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// Contract: every closed disposition, recovery action, and refusal detail returns its canonical snake-case spelling and distinct nonzero u8 tag, preserving spelling agreement across narrowed disposition subsets.
/// Arrange: ALL variants of all five unit closed sets plus all six CredentialStoreRefusalDetail variants.
/// Act: read name() and tag() on every unit variant and kind_name() on every CredentialStoreRefusalDetail variant.
/// Assert: every name, tag, narrowed-subset spelling match, and refusal kind_name matches the module specification verbatim.
#[test]
fn closed_identifiers_and_refusal_details_expose_canonical_spellings_and_tags() {
    // Arrange
    let replayed_outcome = build_observed_settlement_outcome(Default::default());
    let refusal_details = [
        CredentialStoreRefusalDetail::ReceiptFormRefusal {
            mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                received_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        CredentialStoreRefusalDetail::UnselectedIdentifier {
            identifier: CredentialStoreIdentifier::WindowsDpapi,
        },
        CredentialStoreRefusalDetail::ReplayedFailure {
            outcome: replayed_outcome,
        },
        CredentialStoreRefusalDetail::LiveLeaseConflict,
        CredentialStoreRefusalDetail::KeyPayloadMismatch,
        CredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    let disp_pairs = CredentialStoreDisposition::ALL.map(|d| (d.name(), d.tag()));
    let pre_pairs = PreEffectCredentialStoreDisposition::ALL.map(|d| (d.name(), d.tag()));
    let post_pairs = PostCustodyCredentialStoreDisposition::ALL.map(|d| (d.name(), d.tag()));
    let settled_pairs = SettledCredentialStoreDisposition::ALL.map(|d| (d.name(), d.tag()));
    let action_pairs = CredentialStoreRecoveryAction::ALL.map(|a| (a.name(), a.tag()));
    let kind_names: Vec<&'static str> = refusal_details
        .iter()
        .map(CredentialStoreRefusalDetail::kind_name)
        .collect();

    // Assert
    assert_eq!(
        disp_pairs,
        [
            ("value_refusal", 1_u8),
            ("pre_effect_failure", 2_u8),
            ("settled_post_effect_failure", 3_u8),
            ("ambiguous_in_flight_failure", 4_u8),
        ]
    );
    assert_eq!(
        pre_pairs,
        [("value_refusal", 1_u8), ("pre_effect_failure", 2_u8)]
    );
    assert_eq!(
        post_pairs,
        [
            ("settled_post_effect_failure", 1_u8),
            ("ambiguous_in_flight_failure", 2_u8),
        ]
    );
    assert_eq!(
        settled_pairs,
        [
            ("value_refusal", 1_u8),
            ("pre_effect_failure", 2_u8),
            ("settled_post_effect_failure", 3_u8),
        ]
    );
    assert_eq!(
        action_pairs,
        [
            ("inspect_inputs_without_side_effect", 1_u8),
            ("verify_keystore_availability", 2_u8),
            ("inspect_settlement_or_compensate_saga", 3_u8),
            ("reconcile_lapsed_lease", 4_u8),
        ]
    );
    assert_eq!(
        kind_names,
        vec![
            "receipt_form_refusal",
            "unselected_identifier",
            "replayed_failure",
            "live_lease_conflict",
            "key_payload_mismatch",
            "already_claimed_single_use_output",
        ]
    );
} // closed_identifiers_and_refusal_details_expose_canonical_spellings_and_tags

/// Covers: IW-04, CR-07, BRANCH-DISPOSITION-PRESERVES-PRE-EFFECT-TRUE
/// Contract: ValueRefusal and PreEffectFailure return true from preserves_pre_effect_inputs.
/// Arrange: CredentialStoreDisposition::ValueRefusal and CredentialStoreDisposition::PreEffectFailure.
/// Act: invoke preserves_pre_effect_inputs on both pre-effect dispositions.
/// Assert: both return true.
#[test]
fn pre_effect_dispositions_preserve_pre_effect_inputs() {
    // Arrange
    let pre_effect = [
        CredentialStoreDisposition::ValueRefusal,
        CredentialStoreDisposition::PreEffectFailure,
    ];

    // Act
    let results = pre_effect.map(CredentialStoreDisposition::preserves_pre_effect_inputs);

    // Assert
    assert_eq!(results, [true, true]);
} // pre_effect_dispositions_preserve_pre_effect_inputs

/// Covers: IW-04, CR-07, BRANCH-DISPOSITION-PRESERVES-PRE-EFFECT-FALSE
/// Contract: SettledPostEffectFailure and AmbiguousInFlightFailure return false from preserves_pre_effect_inputs.
/// Arrange: CredentialStoreDisposition::SettledPostEffectFailure and CredentialStoreDisposition::AmbiguousInFlightFailure.
/// Act: invoke preserves_pre_effect_inputs on both post-custody dispositions.
/// Assert: both return false.
#[test]
fn post_custody_dispositions_forbid_pre_effect_inputs() {
    // Arrange
    let post_custody = [
        CredentialStoreDisposition::SettledPostEffectFailure,
        CredentialStoreDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let results = post_custody.map(CredentialStoreDisposition::preserves_pre_effect_inputs);

    // Assert
    assert_eq!(results, [false, false]);
} // post_custody_dispositions_forbid_pre_effect_inputs

/// Covers: IW-04, BRANCH-DISPOSITION-WIDENING
/// Contract: every narrowed disposition subset widens infallibly via into_disposition onto its matching CredentialStoreDisposition variant preserving name().
/// Arrange: ALL variants of PreEffectCredentialStoreDisposition, PostCustodyCredentialStoreDisposition, and SettledCredentialStoreDisposition.
/// Act: invoke into_disposition across every narrowed variant.
/// Assert: widened variants match the exact CredentialStoreDisposition variants and preserve canonical name() spelling.
#[test]
fn narrowed_dispositions_widen_infallibly_preserving_name() {
    // Arrange
    let pre_all = PreEffectCredentialStoreDisposition::ALL;
    let post_all = PostCustodyCredentialStoreDisposition::ALL;
    let settled_all = SettledCredentialStoreDisposition::ALL;

    // Act
    let pre_widened = pre_all.map(PreEffectCredentialStoreDisposition::into_disposition);
    let post_widened = post_all.map(PostCustodyCredentialStoreDisposition::into_disposition);
    let settled_widened = settled_all.map(SettledCredentialStoreDisposition::into_disposition);

    // Assert
    assert_eq!(
        pre_widened,
        [
            CredentialStoreDisposition::ValueRefusal,
            CredentialStoreDisposition::PreEffectFailure,
        ]
    );
    assert_eq!(
        post_widened,
        [
            CredentialStoreDisposition::SettledPostEffectFailure,
            CredentialStoreDisposition::AmbiguousInFlightFailure,
        ]
    );
    assert_eq!(
        settled_widened,
        [
            CredentialStoreDisposition::ValueRefusal,
            CredentialStoreDisposition::PreEffectFailure,
            CredentialStoreDisposition::SettledPostEffectFailure,
        ]
    );
    for (narrow, wide) in pre_all.into_iter().zip(pre_widened) {
        assert_eq!(narrow.name(), wide.name());
    }
    for (narrow, wide) in post_all.into_iter().zip(post_widened) {
        assert_eq!(narrow.name(), wide.name());
    }
    for (narrow, wide) in settled_all.into_iter().zip(settled_widened) {
        assert_eq!(narrow.name(), wide.name());
    }
} // narrowed_dispositions_widen_infallibly_preserving_name

/// Covers: IW-04, CR-07, BRANCH-DISPOSITION-NARROW-PRE-EFFECT
/// Contract: ValueRefusal and PreEffectFailure narrow via into_narrowing to CredentialStoreDispositionNarrowing::PreEffect.
/// Arrange: CredentialStoreDisposition::ValueRefusal and CredentialStoreDisposition::PreEffectFailure.
/// Act: invoke into_narrowing on both variants.
/// Assert: returns PreEffect(ValueRefusal) and PreEffect(PreEffectFailure).
#[test]
fn disposition_into_narrowing_partitions_pre_effect_variants() {
    // Arrange
    let pre_effect = [
        CredentialStoreDisposition::ValueRefusal,
        CredentialStoreDisposition::PreEffectFailure,
    ];

    // Act
    let narrowed = pre_effect.map(CredentialStoreDisposition::into_narrowing);

    // Assert
    assert_eq!(
        narrowed,
        [
            CredentialStoreDispositionNarrowing::PreEffect(
                PreEffectCredentialStoreDisposition::ValueRefusal
            ),
            CredentialStoreDispositionNarrowing::PreEffect(
                PreEffectCredentialStoreDisposition::PreEffectFailure
            ),
        ]
    );
} // disposition_into_narrowing_partitions_pre_effect_variants

/// Covers: IW-04, CR-07, BRANCH-DISPOSITION-NARROW-POST-CUSTODY
/// Contract: SettledPostEffectFailure and AmbiguousInFlightFailure narrow via into_narrowing to CredentialStoreDispositionNarrowing::PostCustody.
/// Arrange: CredentialStoreDisposition::SettledPostEffectFailure and CredentialStoreDisposition::AmbiguousInFlightFailure.
/// Act: invoke into_narrowing on both variants.
/// Assert: returns PostCustody(SettledPostEffectFailure) and PostCustody(AmbiguousInFlightFailure).
#[test]
fn disposition_into_narrowing_partitions_post_custody_variants() {
    // Arrange
    let post_custody = [
        CredentialStoreDisposition::SettledPostEffectFailure,
        CredentialStoreDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let narrowed = post_custody.map(CredentialStoreDisposition::into_narrowing);

    // Assert
    assert_eq!(
        narrowed,
        [
            CredentialStoreDispositionNarrowing::PostCustody(
                PostCustodyCredentialStoreDisposition::SettledPostEffectFailure
            ),
            CredentialStoreDispositionNarrowing::PostCustody(
                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure
            ),
        ]
    );
} // disposition_into_narrowing_partitions_post_custody_variants
