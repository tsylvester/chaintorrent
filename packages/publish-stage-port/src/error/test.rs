//! Unit tests proving closed-set `ALL` ordering, spellings, boundary admissions, disposition single-use gating, safe recovery guidance, and narrowed disposition projections for [`super`].

use std::collections::BTreeSet;

use super::interface::{
    ClaimVoucherRejectionReason, ContentTermsRejectionReason, KeyHierarchyRejectionReason,
    PublishStageDisposition, PublishStageErrorDomain, PublishStageErrorValidationError,
    PublishStageFailedCapability, PublishStagePostEffectDisposition,
    PublishStagePreEffectDisposition, PublishStageRecoveryAction, PublishStageRefusalDetailKind,
    PublishStageSettledOrValueDisposition, PublishStageSingleUseInputKind,
};

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_distinct_snake_case_and_round_trip<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    admit_fn: fn(&str) -> Result<T, PublishStageErrorValidationError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = PublishStageErrorValidationError>,
{
    let mut seen = BTreeSet::new();
    for &variant in all {
        let spelling = name_fn(variant);
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "spelling must be lowercase snake_case: {spelling}"
        );
        assert!(seen.insert(spelling), "duplicate spelling: {spelling}");
        assert_eq!(admit_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
    }
}

/// Covers: CR-05, LC-03, LI-01, PC-01, PC-02, PC-03, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: `ALL` on every parameterless closed identifier and narrowed disposition enum in `error` is strictly ascending under derived `Ord` and matches `BTreeSet` iteration order.
/// Arrange: the `ALL` arrays of all nine closed identifier enums and all three narrowed disposition enums.
/// Act: inspect adjacent `Ord` pairs and `BTreeSet` iteration order across all twelve enums.
/// Assert: every `ALL` array has the declared length, is strictly ascending under derived `Ord`, and equals `BTreeSet` iteration order.
#[test]
fn closed_set_all_arrays_are_strictly_ascending_and_match_btree_set_order() {
    // Arrange
    let domains = &PublishStageErrorDomain::ALL;
    let dispositions = &PublishStageDisposition::ALL;
    let capabilities = &PublishStageFailedCapability::ALL;
    let recovery_actions = &PublishStageRecoveryAction::ALL;
    let detail_kinds = &PublishStageRefusalDetailKind::ALL;
    let voucher_reasons = &ClaimVoucherRejectionReason::ALL;
    let key_reasons = &KeyHierarchyRejectionReason::ALL;
    let terms_reasons = &ContentTermsRejectionReason::ALL;
    let single_use_kinds = &PublishStageSingleUseInputKind::ALL;
    let pre_effect_dispositions = &PublishStagePreEffectDisposition::ALL;
    let post_effect_dispositions = &PublishStagePostEffectDisposition::ALL;
    let settled_or_value_dispositions = &PublishStageSettledOrValueDisposition::ALL;

    // Act
    let counts = (
        domains.len(),
        dispositions.len(),
        capabilities.len(),
        recovery_actions.len(),
        detail_kinds.len(),
        voucher_reasons.len(),
        key_reasons.len(),
        terms_reasons.len(),
        single_use_kinds.len(),
        pre_effect_dispositions.len(),
        post_effect_dispositions.len(),
        settled_or_value_dispositions.len(),
    );

    // Assert
    assert_eq!(counts, (9, 4, 10, 10, 16, 5, 5, 4, 8, 2, 2, 2));
    assert_strictly_ascending_all(domains);
    assert_strictly_ascending_all(dispositions);
    assert_strictly_ascending_all(capabilities);
    assert_strictly_ascending_all(recovery_actions);
    assert_strictly_ascending_all(detail_kinds);
    assert_strictly_ascending_all(voucher_reasons);
    assert_strictly_ascending_all(key_reasons);
    assert_strictly_ascending_all(terms_reasons);
    assert_strictly_ascending_all(single_use_kinds);
    assert_strictly_ascending_all(pre_effect_dispositions);
    assert_strictly_ascending_all(post_effect_dispositions);
    assert_strictly_ascending_all(settled_or_value_dispositions);
} // closed_set_all_arrays_are_strictly_ascending_and_match_btree_set_order

/// Covers: CR-05, LC-03, LI-01, PC-01, PC-02, PC-03, XA-04, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed unit identifier variant maps to a distinct lowercase snake-case `name()` spelling and round-trips via `try_from_name` and `TryFrom<&str>`.
/// Arrange: the `ALL` slices of all nine closed unit identifier enums in `error`.
/// Act: evaluate `name()`, `try_from_name`, and `TryFrom<&str>` across every variant in all nine enums.
/// Assert: every variant yields a distinct non-empty lowercase snake-case spelling that round-trips back to the exact variant through both admission paths.
#[test]
fn closed_identifiers_have_distinct_snake_case_spellings_and_round_trip() {
    // Arrange
    let domains = &PublishStageErrorDomain::ALL;

    // Act
    let domain_names: Vec<&'static str> = domains.iter().map(|d| d.name()).collect();

    // Assert
    assert_eq!(
        domain_names,
        vec![
            "domain",
            "disposition",
            "failed_capability",
            "recovery_action",
            "refusal_detail_kind",
            "claim_voucher_rejection_reason",
            "key_hierarchy_rejection_reason",
            "content_terms_rejection_reason",
            "single_use_input_kind",
        ]
    );
    assert_distinct_snake_case_and_round_trip(
        &PublishStageErrorDomain::ALL,
        PublishStageErrorDomain::name,
        PublishStageErrorDomain::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &PublishStageDisposition::ALL,
        PublishStageDisposition::name,
        PublishStageDisposition::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &PublishStageFailedCapability::ALL,
        PublishStageFailedCapability::name,
        PublishStageFailedCapability::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &PublishStageRecoveryAction::ALL,
        PublishStageRecoveryAction::name,
        PublishStageRecoveryAction::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &PublishStageRefusalDetailKind::ALL,
        PublishStageRefusalDetailKind::name,
        PublishStageRefusalDetailKind::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &ClaimVoucherRejectionReason::ALL,
        ClaimVoucherRejectionReason::name,
        ClaimVoucherRejectionReason::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &KeyHierarchyRejectionReason::ALL,
        KeyHierarchyRejectionReason::name,
        KeyHierarchyRejectionReason::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &ContentTermsRejectionReason::ALL,
        ContentTermsRejectionReason::name,
        ContentTermsRejectionReason::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &PublishStageSingleUseInputKind::ALL,
        PublishStageSingleUseInputKind::name,
        PublishStageSingleUseInputKind::try_from_name,
    );
} // closed_identifiers_have_distinct_snake_case_spellings_and_round_trip

/// Covers: PC-01, PC-03, CR-05, LI-01, XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: an unrecognized boundary name returns `UnknownIdentifierName` tagged with the target `PublishStageErrorDomain` across all nine closed identifier enums.
/// Arrange: an unrecognized boundary string `"unrecognized_publish_identifier"` for each of the nine closed identifier enums.
/// Act: invoke `try_from_name` and `TryFrom<&str>` on each enum with `"unrecognized_publish_identifier"`.
/// Assert: every call returns `Err(UnknownIdentifierName { domain, unrecognized_name })` with the exact target domain and preserved spelling.
#[test]
fn closed_identifiers_refuse_unknown_boundary_names_with_exact_domain() {
    // Arrange
    let bad = "unrecognized_publish_identifier";

    // Act
    let results = [
        (
            PublishStageErrorDomain::try_from_name(bad).map(|_| ()),
            PublishStageErrorDomain::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::Domain,
        ),
        (
            PublishStageDisposition::try_from_name(bad).map(|_| ()),
            PublishStageDisposition::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::Disposition,
        ),
        (
            PublishStageFailedCapability::try_from_name(bad).map(|_| ()),
            PublishStageFailedCapability::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::FailedCapability,
        ),
        (
            PublishStageRecoveryAction::try_from_name(bad).map(|_| ()),
            PublishStageRecoveryAction::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::RecoveryAction,
        ),
        (
            PublishStageRefusalDetailKind::try_from_name(bad).map(|_| ()),
            PublishStageRefusalDetailKind::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::RefusalDetailKind,
        ),
        (
            ClaimVoucherRejectionReason::try_from_name(bad).map(|_| ()),
            ClaimVoucherRejectionReason::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::ClaimVoucherRejectionReason,
        ),
        (
            KeyHierarchyRejectionReason::try_from_name(bad).map(|_| ()),
            KeyHierarchyRejectionReason::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::KeyHierarchyRejectionReason,
        ),
        (
            ContentTermsRejectionReason::try_from_name(bad).map(|_| ()),
            ContentTermsRejectionReason::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::ContentTermsRejectionReason,
        ),
        (
            PublishStageSingleUseInputKind::try_from_name(bad).map(|_| ()),
            PublishStageSingleUseInputKind::try_from(bad).map(|_| ()),
            PublishStageErrorDomain::SingleUseInputKind,
        ),
    ];

    // Assert
    for (from_name_result, try_from_result, expected_domain) in results {
        let expected = Err(PublishStageErrorValidationError::UnknownIdentifierName {
            domain: expected_domain,
            unrecognized_name: bad.to_owned(),
        });
        assert_eq!(from_name_result, expected);
        assert_eq!(try_from_result, expected);
    }
} // closed_identifiers_refuse_unknown_boundary_names_with_exact_domain

/// Covers: PC-01, PC-02, PC-03, CR-05, BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: `PublishStageDisposition::permits_single_use_recovery` returns `true` solely on `ValueRefusal` and `PreEffectFailure` and `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
/// Arrange: all four variants of `PublishStageDisposition::ALL`.
/// Act: evaluate `permits_single_use_recovery()` on every variant.
/// Assert: `ValueRefusal` and `PreEffectFailure` return `true` while `SettledPostEffectFailure` and `AmbiguousInFlightFailure` return `false`.
#[test]
fn disposition_gates_single_use_recovery_to_pre_effect_variants_only() {
    // Arrange
    let cases = [
        (PublishStageDisposition::ValueRefusal, true),
        (PublishStageDisposition::PreEffectFailure, true),
        (PublishStageDisposition::SettledPostEffectFailure, false),
        (PublishStageDisposition::AmbiguousInFlightFailure, false),
    ];

    // Act
    let observed: Vec<(PublishStageDisposition, bool)> = cases
        .iter()
        .map(|&(disposition, _)| (disposition, disposition.permits_single_use_recovery()))
        .collect();

    // Assert
    assert_eq!(observed.as_slice(), &cases);
} // disposition_gates_single_use_recovery_to_pre_effect_variants_only

/// Covers: XA-04, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// Contract: every `PublishStageRecoveryAction` variant emits a distinct, non-empty, secret-free guidance message that never recommends bypassing security controls.
/// Arrange: all ten variants of `PublishStageRecoveryAction::ALL` and a list of forbidden insecure-bypass phrases.
/// Act: collect `guidance_message()` across every variant.
/// Assert: every message is non-empty, distinct across variants, and contains none of the forbidden insecure-bypass phrases.
#[test]
fn recovery_actions_emit_distinct_safe_non_bypass_guidance_messages() {
    // Arrange
    let forbidden_phrases = [
        "skip verification",
        "disable verification",
        "bypass",
        "ignore authority",
        "skip content terms",
        "skip voucher",
        "disable guard",
    ];
    let actions = &PublishStageRecoveryAction::ALL;

    // Act
    let messages: Vec<&'static str> = actions.iter().map(|a| a.guidance_message()).collect();

    // Assert
    let mut seen = BTreeSet::new();
    for message in messages {
        assert!(!message.is_empty());
        assert!(
            seen.insert(message),
            "duplicate guidance message: {message}"
        );
        let lowered = message.to_ascii_lowercase();
        for phrase in forbidden_phrases {
            assert!(
                !lowered.contains(phrase),
                "guidance message must never suggest '{phrase}': {message}"
            );
        }
    }
} // recovery_actions_emit_distinct_safe_non_bypass_guidance_messages

/// Covers: PC-01, PC-02, PC-03, CR-05, XA-04, BRANCH-NARROWED-DISPOSITION-PROJECTIONS
/// Contract: every variant of `PublishStagePreEffectDisposition`, `PublishStagePostEffectDisposition`, and `PublishStageSettledOrValueDisposition` widens onto its exact `PublishStageDisposition` and matches its canonical spelling.
/// Arrange: all variants of the three narrowed disposition enums paired with their expected widened `PublishStageDisposition` values.
/// Act: evaluate `to_disposition()` and `name()` across all three narrowed enums.
/// Assert: every narrowed variant widens to the exact `PublishStageDisposition`, its `name()` equals `to_disposition().name()`, and `permits_single_use_recovery()` matches pre-effect vs post-effect expectations.
#[test]
fn narrowed_dispositions_widen_and_project_canonical_spellings() {
    // Arrange
    let pre_cases = [
        (
            PublishStagePreEffectDisposition::ValueRefusal,
            PublishStageDisposition::ValueRefusal,
            "value_refusal",
        ),
        (
            PublishStagePreEffectDisposition::PreEffectFailure,
            PublishStageDisposition::PreEffectFailure,
            "pre_effect_failure",
        ),
    ];
    let post_cases = [
        (
            PublishStagePostEffectDisposition::SettledPostEffect,
            PublishStageDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
        (
            PublishStagePostEffectDisposition::AmbiguousInFlight,
            PublishStageDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
        ),
    ];
    let settled_or_value_cases = [
        (
            PublishStageSettledOrValueDisposition::ValueRefusal,
            PublishStageDisposition::ValueRefusal,
            "value_refusal",
        ),
        (
            PublishStageSettledOrValueDisposition::SettledPostEffect,
            PublishStageDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
    ];

    // Act
    let pre_observed: Vec<_> = pre_cases
        .iter()
        .map(|&(n, _, _)| (n.to_disposition(), n.name()))
        .collect();
    let post_observed: Vec<_> = post_cases
        .iter()
        .map(|&(n, _, _)| (n.to_disposition(), n.name()))
        .collect();
    let sov_observed: Vec<_> = settled_or_value_cases
        .iter()
        .map(|&(n, _, _)| (n.to_disposition(), n.name()))
        .collect();

    // Assert
    for ((widened, spelling), &(_, expected_disp, expected_name)) in
        pre_observed.iter().zip(pre_cases.iter())
    {
        assert_eq!(*widened, expected_disp);
        assert_eq!(*spelling, expected_name);
        assert_eq!(*spelling, widened.name());
        assert!(widened.permits_single_use_recovery());
    }
    for ((widened, spelling), &(_, expected_disp, expected_name)) in
        post_observed.iter().zip(post_cases.iter())
    {
        assert_eq!(*widened, expected_disp);
        assert_eq!(*spelling, expected_name);
        assert_eq!(*spelling, widened.name());
        assert!(!widened.permits_single_use_recovery());
    }
    for ((widened, spelling), &(_, expected_disp, expected_name)) in
        sov_observed.iter().zip(settled_or_value_cases.iter())
    {
        assert_eq!(*widened, expected_disp);
        assert_eq!(*spelling, expected_name);
        assert_eq!(*spelling, widened.name());
    }
} // narrowed_dispositions_widen_and_project_canonical_spellings
