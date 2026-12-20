//! Unit tests for closed-set ordering and canonical identifier spellings and tags in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use super::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreFinalityMode, CredentialStoreIdentifier,
    CredentialStoreInnerSelectionPolicy, CredentialStoreInputSlot, CredentialStoreOperationKind,
    CredentialStoreOutputSlot, CredentialStorePostEffectRefusalCapability,
    CredentialStoreSlotRelation, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
    WrappingKeyWidthProvenance,
};

fn assert_unit_closed_set_ordering<T>(label: &str, all: &[T], tag_fn: fn(T) -> u8)
where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    assert_eq!(tag_fn(all[0]), 1_u8, "{label}: tags must start at 1_u8");
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must ascend strictly under Ord: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
        assert!(
            tag_fn(pair[0]) < tag_fn(pair[1]),
            "{label}: tags must ascend strictly over ALL: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().rev().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered, all, "{label}: BTreeSet order must equal ALL");
}

fn assert_unique_spellings_match_all<T>(
    label: &str,
    all: &[T],
    expected: &[&str],
    name_fn: fn(T) -> &'static str,
) where
    T: Copy + Eq + std::fmt::Debug,
{
    let actual: Vec<&str> = all.iter().copied().map(name_fn).collect();
    assert_eq!(actual, expected, "{label}: canonical spellings mismatch");
    let unique: BTreeSet<&str> = actual.iter().copied().collect();
    assert_eq!(
        unique.len(),
        all.len(),
        "{label}: duplicate spellings detected"
    );
    for &variant in all {
        let matched: Vec<T> = all
            .iter()
            .copied()
            .filter(|candidate| name_fn(*candidate) == name_fn(variant))
            .collect();
        assert_eq!(
            matched,
            vec![variant],
            "{label}: scanning ALL by spelling must match one unique variant"
        );
    }
}

/// Covers: IW-04, CR-07, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed set's ALL matches strictly ascending derived Ord, tags 1..=N, and BTreeSet order, and WrappingKeyWidthProvenance orders InheritedFromInputSlot ahead of FixedByStagePlanParams.
/// Arrange: ALL slices for all eleven unit closed-set enums and all three WrappingKeyWidthProvenance values.
/// Act: compare adjacent ALL pairs, verify tags and BTreeSet iteration order, and collect WrappingKeyWidthProvenance in reverse into BTreeSet.
/// Assert: every unit closed set matches ALL with ascending Ord and tags, and provenance orders HolderPrincipal < SingleUseWrappingKey < FixedByStagePlanParams.
#[test]
fn closed_sets_and_provenance_order_deterministically() {
    // Arrange
    let provenance_expected = vec![
        WrappingKeyWidthProvenance::InheritedFromInputSlot(
            CredentialStoreInputSlot::HolderPrincipal,
        ),
        WrappingKeyWidthProvenance::InheritedFromInputSlot(
            CredentialStoreInputSlot::SingleUseWrappingKey,
        ),
        WrappingKeyWidthProvenance::FixedByStagePlanParams,
    ];

    // Act
    let provenance_set: BTreeSet<WrappingKeyWidthProvenance> =
        provenance_expected.iter().copied().rev().collect();
    let provenance_actual: Vec<WrappingKeyWidthProvenance> = provenance_set.into_iter().collect();

    // Assert
    assert_eq!(provenance_actual, provenance_expected);
    assert_unit_closed_set_ordering(
        "CredentialStoreIdentifier",
        &CredentialStoreIdentifier::ALL,
        CredentialStoreIdentifier::tag,
    );
    assert_unit_closed_set_ordering(
        "WrappingKeyWidthClass",
        &WrappingKeyWidthClass::ALL,
        WrappingKeyWidthClass::tag,
    );
    assert_unit_closed_set_ordering(
        "WrappingKeySlotLifecycleState",
        &WrappingKeySlotLifecycleState::ALL,
        WrappingKeySlotLifecycleState::tag,
    );
    assert_unit_closed_set_ordering(
        "CredentialStoreFinalityMode",
        &CredentialStoreFinalityMode::ALL,
        CredentialStoreFinalityMode::tag,
    );
    assert_unit_closed_set_ordering(
        "CredentialStoreCrashRepetitionPolicy",
        &CredentialStoreCrashRepetitionPolicy::ALL,
        CredentialStoreCrashRepetitionPolicy::tag,
    );
    assert_unit_closed_set_ordering(
        "CredentialStoreOperationKind",
        &CredentialStoreOperationKind::ALL,
        CredentialStoreOperationKind::tag,
    );
    assert_unit_closed_set_ordering(
        "CredentialStoreInputSlot",
        &CredentialStoreInputSlot::ALL,
        CredentialStoreInputSlot::tag,
    );
    assert_unit_closed_set_ordering(
        "CredentialStoreOutputSlot",
        &CredentialStoreOutputSlot::ALL,
        CredentialStoreOutputSlot::tag,
    );
    assert_unit_closed_set_ordering(
        "CredentialStoreSlotRelation",
        &CredentialStoreSlotRelation::ALL,
        CredentialStoreSlotRelation::tag,
    );
    assert_unit_closed_set_ordering(
        "CredentialStoreInnerSelectionPolicy",
        &CredentialStoreInnerSelectionPolicy::ALL,
        CredentialStoreInnerSelectionPolicy::tag,
    );
    assert_unit_closed_set_ordering(
        "CredentialStorePostEffectRefusalCapability",
        &CredentialStorePostEffectRefusalCapability::ALL,
        CredentialStorePostEffectRefusalCapability::tag,
    );
} // closed_sets_and_provenance_order_deterministically

/// Covers: IW-04, CR-07, BRANCH-IDENTIFIER-SPELLING
/// Contract: every closed variant across all eleven unit closed sets maps via name() to its exact distinct lowercase snake-case spelling and uniquely matches when scanning ALL.
/// Arrange: all eleven unit closed-set ALL slices and their declared expected spelling tables.
/// Act: read name() across each ALL slice and scan ALL by spelling.
/// Assert: every enum's spellings equal its declared canonical spelling table with zero collisions.
#[test]
fn unit_closed_sets_expose_canonical_distinct_spellings() {
    // Arrange
    let identifier_expected = ["macos_keychain", "windows_dpapi", "linux_secret_service"];
    let width_expected = ["wrapping_key_256_bit", "wrapping_key_512_bit"];
    let lifecycle_expected = ["provisional", "active", "compensated_removed", "retired"];
    let finality_expected = ["compensable", "resumable"];
    let crash_expected = ["deduplicated_by_slot_id", "may_repeat_after_crash"];
    let operation_expected = [
        "store_wrapping_key",
        "load_wrapping_key",
        "rotate_wrapping_key",
        "finalize_wrapping_key",
        "compensate_wrapping_key",
        "retire_wrapping_key",
    ];
    let input_slot_expected = ["holder_principal", "single_use_wrapping_key"];
    let output_slot_expected = ["slot_receipt", "loaded_wrapping_key"];
    let relation_expected = [
        "holder_principal_within_declared_scope",
        "single_use_wrapping_key_matches_expected_width",
        "transition_target_slot_distinct_from_prior_or_replacement",
    ];
    let inner_expected = ["zero_inner_family_selections"];
    let refusal_expected = [
        "refusal_precedes_or_ambiguates_effect_only",
        "refusal_may_follow_provisional_effect",
    ];

    // Act
    let identifier_actual: Vec<&str> = CredentialStoreIdentifier::ALL
        .into_iter()
        .map(CredentialStoreIdentifier::name)
        .collect();
    let width_actual: Vec<&str> = WrappingKeyWidthClass::ALL
        .into_iter()
        .map(WrappingKeyWidthClass::name)
        .collect();
    let lifecycle_actual: Vec<&str> = WrappingKeySlotLifecycleState::ALL
        .into_iter()
        .map(WrappingKeySlotLifecycleState::name)
        .collect();
    let finality_actual: Vec<&str> = CredentialStoreFinalityMode::ALL
        .into_iter()
        .map(CredentialStoreFinalityMode::name)
        .collect();
    let crash_actual: Vec<&str> = CredentialStoreCrashRepetitionPolicy::ALL
        .into_iter()
        .map(CredentialStoreCrashRepetitionPolicy::name)
        .collect();
    let operation_actual: Vec<&str> = CredentialStoreOperationKind::ALL
        .into_iter()
        .map(CredentialStoreOperationKind::name)
        .collect();
    let input_slot_actual: Vec<&str> = CredentialStoreInputSlot::ALL
        .into_iter()
        .map(CredentialStoreInputSlot::name)
        .collect();
    let output_slot_actual: Vec<&str> = CredentialStoreOutputSlot::ALL
        .into_iter()
        .map(CredentialStoreOutputSlot::name)
        .collect();
    let relation_actual: Vec<&str> = CredentialStoreSlotRelation::ALL
        .into_iter()
        .map(CredentialStoreSlotRelation::name)
        .collect();
    let inner_actual: Vec<&str> = CredentialStoreInnerSelectionPolicy::ALL
        .into_iter()
        .map(CredentialStoreInnerSelectionPolicy::name)
        .collect();
    let refusal_actual: Vec<&str> = CredentialStorePostEffectRefusalCapability::ALL
        .into_iter()
        .map(CredentialStorePostEffectRefusalCapability::name)
        .collect();

    // Assert
    assert_eq!(identifier_actual, identifier_expected);
    assert_eq!(width_actual, width_expected);
    assert_eq!(lifecycle_actual, lifecycle_expected);
    assert_eq!(finality_actual, finality_expected);
    assert_eq!(crash_actual, crash_expected);
    assert_eq!(operation_actual, operation_expected);
    assert_eq!(input_slot_actual, input_slot_expected);
    assert_eq!(output_slot_actual, output_slot_expected);
    assert_eq!(relation_actual, relation_expected);
    assert_eq!(inner_actual, inner_expected);
    assert_eq!(refusal_actual, refusal_expected);
    assert_unique_spellings_match_all(
        "CredentialStoreIdentifier",
        &CredentialStoreIdentifier::ALL,
        &identifier_expected,
        CredentialStoreIdentifier::name,
    );
    assert_unique_spellings_match_all(
        "WrappingKeyWidthClass",
        &WrappingKeyWidthClass::ALL,
        &width_expected,
        WrappingKeyWidthClass::name,
    );
    assert_unique_spellings_match_all(
        "WrappingKeySlotLifecycleState",
        &WrappingKeySlotLifecycleState::ALL,
        &lifecycle_expected,
        WrappingKeySlotLifecycleState::name,
    );
    assert_unique_spellings_match_all(
        "CredentialStoreFinalityMode",
        &CredentialStoreFinalityMode::ALL,
        &finality_expected,
        CredentialStoreFinalityMode::name,
    );
    assert_unique_spellings_match_all(
        "CredentialStoreCrashRepetitionPolicy",
        &CredentialStoreCrashRepetitionPolicy::ALL,
        &crash_expected,
        CredentialStoreCrashRepetitionPolicy::name,
    );
    assert_unique_spellings_match_all(
        "CredentialStoreOperationKind",
        &CredentialStoreOperationKind::ALL,
        &operation_expected,
        CredentialStoreOperationKind::name,
    );
    assert_unique_spellings_match_all(
        "CredentialStoreInputSlot",
        &CredentialStoreInputSlot::ALL,
        &input_slot_expected,
        CredentialStoreInputSlot::name,
    );
    assert_unique_spellings_match_all(
        "CredentialStoreOutputSlot",
        &CredentialStoreOutputSlot::ALL,
        &output_slot_expected,
        CredentialStoreOutputSlot::name,
    );
    assert_unique_spellings_match_all(
        "CredentialStoreSlotRelation",
        &CredentialStoreSlotRelation::ALL,
        &relation_expected,
        CredentialStoreSlotRelation::name,
    );
    assert_unique_spellings_match_all(
        "CredentialStoreInnerSelectionPolicy",
        &CredentialStoreInnerSelectionPolicy::ALL,
        &inner_expected,
        CredentialStoreInnerSelectionPolicy::name,
    );
    assert_unique_spellings_match_all(
        "CredentialStorePostEffectRefusalCapability",
        &CredentialStorePostEffectRefusalCapability::ALL,
        &refusal_expected,
        CredentialStorePostEffectRefusalCapability::name,
    );
} // unit_closed_sets_expose_canonical_distinct_spellings

/// Covers: IW-04, CR-07, BRANCH-IDENTIFIER-TAG
/// Contract: every closed variant across all eleven unit closed sets maps via tag() to its distinct nonzero u8 discriminant in 1_u8..=N_u8.
/// Arrange: all eleven unit closed-set ALL slices.
/// Act: collect tag(variant) for every variant in each ALL slice.
/// Assert: each collected tag sequence equals the exact contiguous range 1_u8..=N_u8.
#[test]
fn unit_closed_sets_expose_contiguous_nonzero_tags() {
    // Arrange
    let expected_tags = |len: usize| -> Vec<u8> {
        let end = u8::try_from(len).expect("closed set fits in u8");
        (1_u8..=end).collect()
    };

    // Act
    let id_tags: Vec<u8> = CredentialStoreIdentifier::ALL
        .into_iter()
        .map(CredentialStoreIdentifier::tag)
        .collect();
    let width_tags: Vec<u8> = WrappingKeyWidthClass::ALL
        .into_iter()
        .map(WrappingKeyWidthClass::tag)
        .collect();
    let lifecycle_tags: Vec<u8> = WrappingKeySlotLifecycleState::ALL
        .into_iter()
        .map(WrappingKeySlotLifecycleState::tag)
        .collect();
    let finality_tags: Vec<u8> = CredentialStoreFinalityMode::ALL
        .into_iter()
        .map(CredentialStoreFinalityMode::tag)
        .collect();
    let crash_tags: Vec<u8> = CredentialStoreCrashRepetitionPolicy::ALL
        .into_iter()
        .map(CredentialStoreCrashRepetitionPolicy::tag)
        .collect();
    let op_tags: Vec<u8> = CredentialStoreOperationKind::ALL
        .into_iter()
        .map(CredentialStoreOperationKind::tag)
        .collect();
    let in_tags: Vec<u8> = CredentialStoreInputSlot::ALL
        .into_iter()
        .map(CredentialStoreInputSlot::tag)
        .collect();
    let out_tags: Vec<u8> = CredentialStoreOutputSlot::ALL
        .into_iter()
        .map(CredentialStoreOutputSlot::tag)
        .collect();
    let rel_tags: Vec<u8> = CredentialStoreSlotRelation::ALL
        .into_iter()
        .map(CredentialStoreSlotRelation::tag)
        .collect();
    let inner_tags: Vec<u8> = CredentialStoreInnerSelectionPolicy::ALL
        .into_iter()
        .map(CredentialStoreInnerSelectionPolicy::tag)
        .collect();
    let refusal_tags: Vec<u8> = CredentialStorePostEffectRefusalCapability::ALL
        .into_iter()
        .map(CredentialStorePostEffectRefusalCapability::tag)
        .collect();

    // Assert
    assert_eq!(id_tags, expected_tags(3));
    assert_eq!(width_tags, expected_tags(2));
    assert_eq!(lifecycle_tags, expected_tags(4));
    assert_eq!(finality_tags, expected_tags(2));
    assert_eq!(crash_tags, expected_tags(2));
    assert_eq!(op_tags, expected_tags(6));
    assert_eq!(in_tags, expected_tags(2));
    assert_eq!(out_tags, expected_tags(2));
    assert_eq!(rel_tags, expected_tags(3));
    assert_eq!(inner_tags, expected_tags(1));
    assert_eq!(refusal_tags, expected_tags(2));
} // unit_closed_sets_expose_contiguous_nonzero_tags
