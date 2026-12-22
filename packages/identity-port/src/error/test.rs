//! Unit tests for closed disposition sets, narrowed disposition subsets, `IdentityDispositionNarrowing` ordering, safe recovery actions, and test-support builders in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use super::interface::{
    IdentityDisposition, IdentityDispositionNarrowing, IdentityError,
    IdentityNonRecoverableDisposition, IdentityRecoverableDisposition, IdentityRecoveryAction,
    IdentityReplayedFailureDisposition,
};
use super::mock::{
    IdentityNonRecoverableMemberSourceErrorParamsOverrides,
    IdentityNonRecoverableRefusalErrorParamsOverrides,
    IdentityRecoverableMemberSourceErrorParamsOverrides,
    IdentityRecoverableRefusalErrorParamsOverrides, IdentityReplayedFailureErrorParamsOverrides,
    StubIdentityMemberError, StubIdentityMemberErrorOverrides, build_identity_error,
    build_identity_member_source_error, build_identity_non_recoverable_member_source_error_params,
    build_identity_non_recoverable_refusal_error_params,
    build_identity_recoverable_member_source_error_params,
    build_identity_recoverable_refusal_error_params, build_identity_replayed_failure_error,
    build_identity_replayed_failure_error_params, build_stub_identity_member_error,
};

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "expected strictly ascending order: {:?} < {:?}",
            pair[0],
            pair[1]
        );
    }
    let set: BTreeSet<T> = all.iter().copied().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
}

/// Covers: XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: Every closed disposition set and IdentityRecoveryAction ranks strictly ascending in ALL and BTreeSet order, narrowed disposition subsets preserve widened IdentityDisposition order, and IdentityDispositionNarrowing orders Recoverable ahead of SettledOrAmbiguous and inner variants in ascending order.
/// Arrange: ALL arrays for all five parameterless closed enums and all four IdentityDispositionNarrowing arms.
/// Act: check adjacent Ord comparisons, BTreeSet iteration order, widened disposition order, and narrowing arm comparisons.
/// Assert: every closed set matches BTreeSet iteration identically, narrowed subsets match widened order, and narrowing arms sort Recoverable before SettledOrAmbiguous.
#[test]
fn closed_disposition_and_recovery_sets_match_strictly_ascending_ord_order() {
    // Arrange
    let narrowing_ordered = [
        IdentityDispositionNarrowing::Recoverable(IdentityRecoverableDisposition::ValueRefusal),
        IdentityDispositionNarrowing::Recoverable(IdentityRecoverableDisposition::PreEffectFailure),
        IdentityDispositionNarrowing::SettledOrAmbiguous(
            IdentityNonRecoverableDisposition::SettledPostEffect,
        ),
        IdentityDispositionNarrowing::SettledOrAmbiguous(
            IdentityNonRecoverableDisposition::AmbiguousInFlight,
        ),
    ];

    // Act
    let widened_recoverable: Vec<IdentityDisposition> = IdentityRecoverableDisposition::ALL
        .iter()
        .map(|d| d.into_disposition())
        .collect();
    let widened_non_recoverable: Vec<IdentityDisposition> = IdentityNonRecoverableDisposition::ALL
        .iter()
        .map(|d| d.into_disposition())
        .collect();
    let widened_replayed: Vec<IdentityDisposition> = IdentityReplayedFailureDisposition::ALL
        .iter()
        .map(|d| d.into_disposition())
        .collect();

    // Assert
    assert_strictly_ascending_all(&IdentityDisposition::ALL);
    assert_strictly_ascending_all(&IdentityRecoverableDisposition::ALL);
    assert_strictly_ascending_all(&IdentityNonRecoverableDisposition::ALL);
    assert_strictly_ascending_all(&IdentityReplayedFailureDisposition::ALL);
    assert_strictly_ascending_all(&IdentityRecoveryAction::ALL);
    assert_strictly_ascending_all(&narrowing_ordered);
    assert_strictly_ascending_all(&widened_recoverable);
    assert_strictly_ascending_all(&widened_non_recoverable);
    assert_strictly_ascending_all(&widened_replayed);
} // closed_disposition_and_recovery_sets_match_strictly_ascending_ord_order

/// Covers: XA-04, BRANCH-DISPOSITION-SPELLING
/// Contract: IdentityDisposition::name maps all four variants to their distinct canonical lowercase snake-case spellings.
/// Arrange: IdentityDisposition::ALL.
/// Act: call name() on each variant.
/// Assert: the returned slice matches the exact four canonical spellings with zero duplicates.
#[test]
fn identity_disposition_names_match_canonical_snake_case_spellings() {
    // Arrange
    let expected = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];

    // Act
    let actual: Vec<&str> = IdentityDisposition::ALL
        .iter()
        .map(|disposition| disposition.name())
        .collect();
    let unique: BTreeSet<&str> = actual.iter().copied().collect();

    // Assert
    assert_eq!(actual.as_slice(), expected.as_slice());
    assert_eq!(unique.len(), 4);
} // identity_disposition_names_match_canonical_snake_case_spellings

/// Covers: XA-04, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY
/// Contract: IdentityDisposition::admits_single_use_recovery returns true for ValueRefusal and PreEffectFailure.
/// Arrange: ValueRefusal and PreEffectFailure variants.
/// Act: evaluate admits_single_use_recovery on both variants.
/// Assert: both return true.
#[test]
fn recoverable_dispositions_admit_single_use_recovery() {
    // Arrange
    let recoverable = [
        IdentityDisposition::ValueRefusal,
        IdentityDisposition::PreEffectFailure,
    ];

    // Act
    let flags: Vec<bool> = recoverable
        .iter()
        .map(|d| d.admits_single_use_recovery())
        .collect();

    // Assert
    assert_eq!(flags, vec![true, true]);
} // recoverable_dispositions_admit_single_use_recovery

/// Covers: XA-04, BRANCH-DISPOSITION-REFUSES-SINGLE-USE-RECOVERY
/// Contract: IdentityDisposition::admits_single_use_recovery returns false for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure variants.
/// Act: evaluate admits_single_use_recovery on both variants.
/// Assert: both return false.
#[test]
fn non_recoverable_dispositions_refuse_single_use_recovery() {
    // Arrange
    let non_recoverable = [
        IdentityDisposition::SettledPostEffectFailure,
        IdentityDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let flags: Vec<bool> = non_recoverable
        .iter()
        .map(|d| d.admits_single_use_recovery())
        .collect();

    // Assert
    assert_eq!(flags, vec![false, false]);
} // non_recoverable_dispositions_refuse_single_use_recovery

/// Covers: XA-04, BRANCH-DISPOSITION-NARROW-RECOVERABLE
/// Contract: IdentityDisposition::into_narrowing maps ValueRefusal and PreEffectFailure onto IdentityDispositionNarrowing::Recoverable.
/// Arrange: ValueRefusal and PreEffectFailure variants.
/// Act: invoke into_narrowing on each variant.
/// Assert: each returns the exact matching IdentityRecoverableDisposition wrapped in Recoverable.
#[test]
fn identity_disposition_narrows_recoverable_variants() {
    // Arrange
    let value_refusal = IdentityDisposition::ValueRefusal;
    let pre_effect = IdentityDisposition::PreEffectFailure;

    // Act
    let narrowed_value = value_refusal.into_narrowing();
    let narrowed_pre = pre_effect.into_narrowing();

    // Assert
    assert_eq!(
        narrowed_value,
        IdentityDispositionNarrowing::Recoverable(IdentityRecoverableDisposition::ValueRefusal)
    );
    assert_eq!(
        narrowed_pre,
        IdentityDispositionNarrowing::Recoverable(IdentityRecoverableDisposition::PreEffectFailure)
    );
} // identity_disposition_narrows_recoverable_variants

/// Covers: XA-04, BRANCH-DISPOSITION-NARROW-SETTLED-OR-AMBIGUOUS
/// Contract: IdentityDisposition::into_narrowing maps SettledPostEffectFailure and AmbiguousInFlightFailure onto IdentityDispositionNarrowing::SettledOrAmbiguous.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure variants.
/// Act: invoke into_narrowing on each variant.
/// Assert: each returns the exact matching IdentityNonRecoverableDisposition wrapped in SettledOrAmbiguous.
#[test]
fn identity_disposition_narrows_settled_and_ambiguous_variants() {
    // Arrange
    let settled = IdentityDisposition::SettledPostEffectFailure;
    let ambiguous = IdentityDisposition::AmbiguousInFlightFailure;

    // Act
    let narrowed_settled = settled.into_narrowing();
    let narrowed_ambiguous = ambiguous.into_narrowing();

    // Assert
    assert_eq!(
        narrowed_settled,
        IdentityDispositionNarrowing::SettledOrAmbiguous(
            IdentityNonRecoverableDisposition::SettledPostEffect
        )
    );
    assert_eq!(
        narrowed_ambiguous,
        IdentityDispositionNarrowing::SettledOrAmbiguous(
            IdentityNonRecoverableDisposition::AmbiguousInFlight
        )
    );
} // identity_disposition_narrows_settled_and_ambiguous_variants

/// Covers: XA-04, BRANCH-NARROWED-DISPOSITION-WIDENING-AND-SPELLING
/// Contract: Every variant of IdentityRecoverableDisposition, IdentityNonRecoverableDisposition, and IdentityReplayedFailureDisposition widens totally onto its IdentityDisposition and matches its exact canonical name().
/// Arrange: ALL variants of all three narrowed disposition enums.
/// Act: call into_disposition() and name() on every variant.
/// Assert: widened dispositions match exact targets and each narrowed name() equals its widened disposition name().
#[test]
fn narrowed_dispositions_widen_and_delegate_canonical_names() {
    // Arrange
    let expected_recoverable = [
        (
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityDisposition::ValueRefusal,
            "value_refusal",
        ),
        (
            IdentityRecoverableDisposition::PreEffectFailure,
            IdentityDisposition::PreEffectFailure,
            "pre_effect_failure",
        ),
    ];
    let expected_non_recoverable = [
        (
            IdentityNonRecoverableDisposition::SettledPostEffect,
            IdentityDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
        (
            IdentityNonRecoverableDisposition::AmbiguousInFlight,
            IdentityDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
        ),
    ];
    let expected_replayed = [
        (
            IdentityReplayedFailureDisposition::ValueRefusal,
            IdentityDisposition::ValueRefusal,
            "value_refusal",
        ),
        (
            IdentityReplayedFailureDisposition::SettledPostEffectFailure,
            IdentityDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
    ];

    // Act
    let recoverable_results: Vec<(IdentityDisposition, &str, IdentityDisposition, &str)> =
        expected_recoverable
            .into_iter()
            .map(|(narrow, wide, spelling)| {
                (narrow.into_disposition(), narrow.name(), wide, spelling)
            })
            .collect();
    let non_recoverable_results: Vec<(IdentityDisposition, &str, IdentityDisposition, &str)> =
        expected_non_recoverable
            .into_iter()
            .map(|(narrow, wide, spelling)| {
                (narrow.into_disposition(), narrow.name(), wide, spelling)
            })
            .collect();
    let replayed_results: Vec<(IdentityDisposition, &str, IdentityDisposition, &str)> =
        expected_replayed
            .into_iter()
            .map(|(narrow, wide, spelling)| {
                (narrow.into_disposition(), narrow.name(), wide, spelling)
            })
            .collect();

    // Assert
    for (actual_wide, actual_name, expected_wide, expected_spelling) in recoverable_results
        .into_iter()
        .chain(non_recoverable_results)
        .chain(replayed_results)
    {
        assert_eq!(actual_wide, expected_wide);
        assert_eq!(actual_name, expected_spelling);
        assert_eq!(actual_name, expected_wide.name());
    }
} // narrowed_dispositions_widen_and_delegate_canonical_names

/// Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-RECOVERY-ACTION-SPELLING
/// Contract: IdentityRecoveryAction::name maps all 8 closed recovery actions to distinct canonical snake-case spellings.
/// Arrange: IdentityRecoveryAction::ALL.
/// Act: collect name() across all 8 variants.
/// Assert: the spellings match the exact 8 canonical snake-case strings with zero duplicates.
#[test]
fn identity_recovery_action_names_match_canonical_spellings() {
    // Arrange
    let expected = [
        "select_admitted_identity_member",
        "provide_accepted_slot_form",
        "separate_capability_layer_keys",
        "supply_valid_did_anchor_commitments",
        "prove_explicit_publisher_authority",
        "record_zero_maintainer_escrow",
        "retry_with_fresh_idempotency_key",
        "inspect_member_diagnostic",
    ];

    // Act
    let actual: Vec<&str> = IdentityRecoveryAction::ALL
        .iter()
        .map(|action| action.name())
        .collect();
    let unique: BTreeSet<&str> = actual.iter().copied().collect();

    // Assert
    assert_eq!(actual.as_slice(), expected.as_slice());
    assert_eq!(unique.len(), 8);
} // identity_recovery_action_names_match_canonical_spellings

/// Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// Contract: IdentityRecoveryAction::guidance returns non-empty, secret-free XA-04 guidance covering every identity domain obligation without suggesting any insecure bypass.
/// Arrange: all 8 variants of IdentityRecoveryAction::ALL and a forbidden insecure-bypass phrase table.
/// Act: evaluate guidance() across all 8 variants and lowercase each message for bypass checks.
/// Assert: every guidance text is distinct, non-empty, domain-specific, and contains none of the forbidden insecure-bypass phrases.
#[test]
fn identity_recovery_action_guidance_is_non_empty_domain_specific_and_bypass_free() {
    // Arrange
    let forbidden_bypass_phrases = [
        "skip verification",
        "disable verification",
        "bypass",
        "ignore signature",
        "allow priv",
        "reuse key across layers",
    ];

    // Act
    let guidances: Vec<(IdentityRecoveryAction, &str)> = IdentityRecoveryAction::ALL
        .iter()
        .copied()
        .map(|action| (action, action.guidance()))
        .collect();
    let unique: BTreeSet<&str> = guidances.iter().map(|(_, text)| *text).collect();

    // Assert
    assert_eq!(unique.len(), 8);
    for (_, text) in &guidances {
        assert!(!text.is_empty());
        let lowered = text.to_ascii_lowercase();
        for forbidden in &forbidden_bypass_phrases {
            assert!(
                !lowered.contains(forbidden),
                "guidance must not suggest insecure bypass {forbidden:?}: {text}"
            );
        }
    }
    assert!(
        IdentityRecoveryAction::SeparateCapabilityLayerKeys
            .guidance()
            .contains("IW-01")
    );
    assert!(
        IdentityRecoveryAction::SupplyValidDidAnchorCommitments
            .guidance()
            .contains("RFC 9964")
    );
    assert!(
        IdentityRecoveryAction::SupplyValidDidAnchorCommitments
            .guidance()
            .contains("ChainTorrentModuleLweEnvelopeKey2026")
    );
    assert!(
        IdentityRecoveryAction::ProveExplicitPublisherAuthority
            .guidance()
            .contains("PC-01")
    );
    assert!(
        IdentityRecoveryAction::RecordZeroMaintainerEscrow
            .guidance()
            .contains("PC-02")
    );
} // identity_recovery_action_guidance_is_non_empty_domain_specific_and_bypass_free

/// Covers: XA-04, BRANCH-ERROR-CONTEXT-ACCESSORS
/// Contract: IdentityError and StubIdentityMemberError satisfy Send + Sync + 'static and all test-support builders construct valid default instances.
/// Arrange: default Overrides for every mock builder.
/// Act: invoke every builder and static Send + Sync + 'static trait bounds.
/// Assert: stub Display is non-empty, recoverable default params carry one single-use input, non-recoverable and replayed default params carry expected dispositions, built refusal and replayed errors carry expected dispositions with zero replayed single-use inputs, the built member-source error carries a member source, and both error types satisfy Send + Sync + 'static.
#[test]
fn error_types_are_thread_safe_and_mock_builders_construct_valid_defaults() {
    // Arrange
    fn assert_thread_safe_error<E: Error + Send + Sync + 'static>() {}
    assert_thread_safe_error::<IdentityError>();
    assert_thread_safe_error::<StubIdentityMemberError>();

    // Act
    let stub = build_stub_identity_member_error(StubIdentityMemberErrorOverrides::default());
    let rec_member_params = build_identity_recoverable_member_source_error_params(
        IdentityRecoverableMemberSourceErrorParamsOverrides::default(),
    );
    let non_rec_member_params = build_identity_non_recoverable_member_source_error_params(
        IdentityNonRecoverableMemberSourceErrorParamsOverrides::default(),
    );
    let rec_refusal_params = build_identity_recoverable_refusal_error_params(
        IdentityRecoverableRefusalErrorParamsOverrides::default(),
    );
    let non_rec_refusal_params = build_identity_non_recoverable_refusal_error_params(
        IdentityNonRecoverableRefusalErrorParamsOverrides::default(),
    );
    let replayed_params = build_identity_replayed_failure_error_params(
        IdentityReplayedFailureErrorParamsOverrides::default(),
    );
    let default_error =
        build_identity_error(IdentityRecoverableRefusalErrorParamsOverrides::default());
    let default_member_error = build_identity_member_source_error(
        IdentityRecoverableMemberSourceErrorParamsOverrides::default(),
    );
    let default_replayed_error = build_identity_replayed_failure_error(
        IdentityReplayedFailureErrorParamsOverrides::default(),
    );

    // Assert
    assert!(!stub.to_string().is_empty());
    assert_eq!(rec_member_params.unconsumed_single_use_inputs.len(), 1);
    assert_eq!(
        non_rec_member_params.disposition,
        IdentityNonRecoverableDisposition::SettledPostEffect
    );
    assert_eq!(rec_refusal_params.unconsumed_single_use_inputs.len(), 1);
    assert_eq!(
        non_rec_refusal_params.disposition,
        IdentityNonRecoverableDisposition::AmbiguousInFlight
    );
    assert_eq!(
        replayed_params.disposition,
        IdentityReplayedFailureDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        default_error.disposition(),
        IdentityDisposition::ValueRefusal
    );
    assert!(default_member_error.has_member_source());
    assert_eq!(
        default_replayed_error.disposition(),
        IdentityDisposition::SettledPostEffectFailure
    );
    assert!(!default_replayed_error.has_unconsumed_single_use_inputs());
} // error_types_are_thread_safe_and_mock_builders_construct_valid_defaults
