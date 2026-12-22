//! Unit tests proving closed-set `ALL` and `wire_code` ordering, spellings, boundary admissions, disposition single-use gating, and safe recovery guidance for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    CiphertextSourceStage, DefaultHedgedOnlyOperation, GrantRequestRefusalReason,
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageErrorDomain, ResolutionStageErrorValidationError,
    ResolutionStageRefusalDetailKind, UnreadyHealthProbeStatus,
};

struct ClosedSetOrderSnapshot {
    name: &'static str,
    is_empty: bool,
    pairs_strictly_ascending: bool,
    codes_strictly_ascending: bool,
    actual_codes: Vec<u8>,
    expected_codes: Vec<u8>,
    matches_btreeset: bool,
}

fn collect_closed_set_order<T: Copy + Ord>(
    name: &'static str,
    all: &[T],
    wire_code_fn: fn(T) -> u8,
) -> ClosedSetOrderSnapshot {
    let pairs_strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let codes_strictly_ascending = all
        .windows(2)
        .all(|pair| wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
    let expected_codes: Vec<u8> = (1_u8..=u8::try_from(all.len()).expect("len fits u8")).collect();
    let actual_codes: Vec<u8> = all.iter().copied().map(wire_code_fn).collect();
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    ClosedSetOrderSnapshot {
        name,
        is_empty: all.is_empty(),
        pairs_strictly_ascending,
        codes_strictly_ascending,
        actual_codes,
        expected_codes,
        matches_btreeset: ordered.as_slice() == all,
    }
}

struct VariantRoundTrip {
    enum_name: &'static str,
    spelling: &'static str,
    wire_code: u8,
    direct_name_ok: bool,
    trait_name_ok: bool,
    direct_code_ok: bool,
    trait_code_ok: bool,
}

fn collect_identifier_round_trips<T>(
    enum_name: &'static str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_code_fn: fn(T) -> u8,
    admit_name_fn: fn(&str) -> Result<T, ResolutionStageErrorValidationError>,
    admit_code_fn: fn(u8) -> Result<T, ResolutionStageErrorValidationError>,
) -> Vec<VariantRoundTrip>
where
    T: Copy
        + Eq
        + TryFrom<&'static str, Error = ResolutionStageErrorValidationError>
        + TryFrom<u8, Error = ResolutionStageErrorValidationError>,
{
    all.iter()
        .copied()
        .map(|variant| {
            let spelling = name_fn(variant);
            let wire_code = wire_code_fn(variant);
            VariantRoundTrip {
                enum_name,
                spelling,
                wire_code,
                direct_name_ok: admit_name_fn(spelling) == Ok(variant),
                trait_name_ok: T::try_from(spelling) == Ok(variant),
                direct_code_ok: admit_code_fn(wire_code) == Ok(variant),
                trait_code_ok: T::try_from(wire_code) == Ok(variant),
            }
        })
        .collect()
}

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, SI-20, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: `ALL` on every closed identifier enum in `error` is strictly ascending under derived `Ord`, assigns contiguous `1..=N` nonzero `wire_code`s, and matches `BTreeSet` iteration order.
/// Arrange: the `ALL` arrays of all nine closed identifier enums in `error`.
/// Act: inspect adjacent `Ord` pairs, `wire_code` sequences, and `BTreeSet` iteration order for each enum.
/// Assert: every `ALL` array is non-empty, strictly ascending in both `Ord` and `1..=N` `wire_code`, and identical to `BTreeSet` iteration order.
#[test]
fn closed_set_all_arrays_are_strictly_ascending_with_contiguous_wire_codes() {
    // Arrange
    let domains = &ResolutionStageErrorDomain::ALL;
    let dispositions = &ResolutionStageDisposition::ALL;
    let capabilities = &ResolutionFailedCapability::ALL;
    let recovery_actions = &ResolutionRecoveryAction::ALL;
    let detail_kinds = &ResolutionStageRefusalDetailKind::ALL;
    let ciphertext_sources = &CiphertextSourceStage::ALL;
    let hedged_only_ops = &DefaultHedgedOnlyOperation::ALL;
    let grant_reasons = &GrantRequestRefusalReason::ALL;
    let unready_statuses = &UnreadyHealthProbeStatus::ALL;

    // Act
    let snapshots = [
        collect_closed_set_order(
            "ResolutionStageErrorDomain",
            domains,
            ResolutionStageErrorDomain::wire_code,
        ),
        collect_closed_set_order(
            "ResolutionStageDisposition",
            dispositions,
            ResolutionStageDisposition::wire_code,
        ),
        collect_closed_set_order(
            "ResolutionFailedCapability",
            capabilities,
            ResolutionFailedCapability::wire_code,
        ),
        collect_closed_set_order(
            "ResolutionRecoveryAction",
            recovery_actions,
            ResolutionRecoveryAction::wire_code,
        ),
        collect_closed_set_order(
            "ResolutionStageRefusalDetailKind",
            detail_kinds,
            ResolutionStageRefusalDetailKind::wire_code,
        ),
        collect_closed_set_order(
            "CiphertextSourceStage",
            ciphertext_sources,
            CiphertextSourceStage::wire_code,
        ),
        collect_closed_set_order(
            "DefaultHedgedOnlyOperation",
            hedged_only_ops,
            DefaultHedgedOnlyOperation::wire_code,
        ),
        collect_closed_set_order(
            "GrantRequestRefusalReason",
            grant_reasons,
            GrantRequestRefusalReason::wire_code,
        ),
        collect_closed_set_order(
            "UnreadyHealthProbeStatus",
            unready_statuses,
            UnreadyHealthProbeStatus::wire_code,
        ),
    ];

    // Assert
    for snapshot in snapshots {
        assert!(
            !snapshot.is_empty,
            "{} ALL must be non-empty",
            snapshot.name
        );
        assert!(
            snapshot.pairs_strictly_ascending,
            "{} ALL must be strictly ascending under Ord",
            snapshot.name
        );
        assert!(
            snapshot.codes_strictly_ascending,
            "{} wire_codes must be strictly ascending",
            snapshot.name
        );
        assert_eq!(
            snapshot.actual_codes, snapshot.expected_codes,
            "{} wire_codes must be contiguous 1..=N",
            snapshot.name
        );
        assert!(
            snapshot.matches_btreeset,
            "{} ALL must match BTreeSet iteration order",
            snapshot.name
        );
    }
} // closed_set_all_arrays_are_strictly_ascending_with_contiguous_wire_codes

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, SI-20, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed identifier variant maps to a distinct lowercase snake-case `name()` and distinct nonzero `wire_code()` and round-trips via `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>`.
/// Arrange: all nine closed identifier enum `ALL` slices.
/// Act: query `name()`, `wire_code()`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across every variant in every enum.
/// Assert: every spelling is distinct lowercase snake-case, every wire code is distinct nonzero `u8`, and all four admission paths round-trip to the exact variant.
#[test]
fn closed_identifiers_have_distinct_spellings_and_wire_codes_that_round_trip() {
    // Arrange
    let domains = &ResolutionStageErrorDomain::ALL;
    let dispositions = &ResolutionStageDisposition::ALL;
    let capabilities = &ResolutionFailedCapability::ALL;
    let recovery_actions = &ResolutionRecoveryAction::ALL;
    let detail_kinds = &ResolutionStageRefusalDetailKind::ALL;
    let ciphertext_sources = &CiphertextSourceStage::ALL;
    let hedged_only_ops = &DefaultHedgedOnlyOperation::ALL;
    let grant_reasons = &GrantRequestRefusalReason::ALL;
    let unready_statuses = &UnreadyHealthProbeStatus::ALL;

    // Act
    let batches = [
        collect_identifier_round_trips(
            "ResolutionStageErrorDomain",
            domains,
            ResolutionStageErrorDomain::name,
            ResolutionStageErrorDomain::wire_code,
            ResolutionStageErrorDomain::try_from_name,
            ResolutionStageErrorDomain::try_from_wire_code,
        ),
        collect_identifier_round_trips(
            "ResolutionStageDisposition",
            dispositions,
            ResolutionStageDisposition::name,
            ResolutionStageDisposition::wire_code,
            ResolutionStageDisposition::try_from_name,
            ResolutionStageDisposition::try_from_wire_code,
        ),
        collect_identifier_round_trips(
            "ResolutionFailedCapability",
            capabilities,
            ResolutionFailedCapability::name,
            ResolutionFailedCapability::wire_code,
            ResolutionFailedCapability::try_from_name,
            ResolutionFailedCapability::try_from_wire_code,
        ),
        collect_identifier_round_trips(
            "ResolutionRecoveryAction",
            recovery_actions,
            ResolutionRecoveryAction::name,
            ResolutionRecoveryAction::wire_code,
            ResolutionRecoveryAction::try_from_name,
            ResolutionRecoveryAction::try_from_wire_code,
        ),
        collect_identifier_round_trips(
            "ResolutionStageRefusalDetailKind",
            detail_kinds,
            ResolutionStageRefusalDetailKind::name,
            ResolutionStageRefusalDetailKind::wire_code,
            ResolutionStageRefusalDetailKind::try_from_name,
            ResolutionStageRefusalDetailKind::try_from_wire_code,
        ),
        collect_identifier_round_trips(
            "CiphertextSourceStage",
            ciphertext_sources,
            CiphertextSourceStage::name,
            CiphertextSourceStage::wire_code,
            CiphertextSourceStage::try_from_name,
            CiphertextSourceStage::try_from_wire_code,
        ),
        collect_identifier_round_trips(
            "DefaultHedgedOnlyOperation",
            hedged_only_ops,
            DefaultHedgedOnlyOperation::name,
            DefaultHedgedOnlyOperation::wire_code,
            DefaultHedgedOnlyOperation::try_from_name,
            DefaultHedgedOnlyOperation::try_from_wire_code,
        ),
        collect_identifier_round_trips(
            "GrantRequestRefusalReason",
            grant_reasons,
            GrantRequestRefusalReason::name,
            GrantRequestRefusalReason::wire_code,
            GrantRequestRefusalReason::try_from_name,
            GrantRequestRefusalReason::try_from_wire_code,
        ),
        collect_identifier_round_trips(
            "UnreadyHealthProbeStatus",
            unready_statuses,
            UnreadyHealthProbeStatus::name,
            UnreadyHealthProbeStatus::wire_code,
            UnreadyHealthProbeStatus::try_from_name,
            UnreadyHealthProbeStatus::try_from_wire_code,
        ),
    ];

    // Assert
    for batch in batches {
        let mut seen_names = BTreeSet::new();
        let mut seen_codes = BTreeSet::new();
        for entry in batch {
            assert!(
                !entry.spelling.is_empty(),
                "{} spelling must be non-empty",
                entry.enum_name
            );
            assert!(
                entry.spelling.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                }),
                "{} spelling must be lowercase snake_case: {}",
                entry.enum_name,
                entry.spelling
            );
            assert!(
                seen_names.insert(entry.spelling),
                "{} duplicate spelling: {}",
                entry.enum_name,
                entry.spelling
            );
            assert!(
                entry.wire_code > 0,
                "{} wire code must be nonzero for {}",
                entry.enum_name,
                entry.spelling
            );
            assert!(
                seen_codes.insert(entry.wire_code),
                "{} duplicate wire code: {}",
                entry.enum_name,
                entry.wire_code
            );
            assert!(
                entry.direct_name_ok,
                "{} try_from_name failed for {}",
                entry.enum_name, entry.spelling
            );
            assert!(
                entry.trait_name_ok,
                "{} TryFrom<&str> failed for {}",
                entry.enum_name, entry.spelling
            );
            assert!(
                entry.direct_code_ok,
                "{} try_from_wire_code failed for {}",
                entry.enum_name, entry.wire_code
            );
            assert!(
                entry.trait_code_ok,
                "{} TryFrom<u8> failed for {}",
                entry.enum_name, entry.wire_code
            );
        }
    }
} // closed_identifiers_have_distinct_spellings_and_wire_codes_that_round_trip

/// Covers: PR-03, XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: an unrecognized boundary name returns `UnknownIdentifierName` tagged with the exact target `ResolutionStageErrorDomain`.
/// Arrange: an unrecognized boundary string `"unrecognized_spelling"` for each of the nine closed identifier enums.
/// Act: invoke `try_from_name` and `TryFrom<&str>` on each enum with `"unrecognized_spelling"`.
/// Assert: every call returns `Err(UnknownIdentifierName { domain, unrecognized_name })` with the exact domain.
#[test]
fn closed_identifiers_refuse_unknown_boundary_names_with_exact_domain() {
    // Arrange
    let bad = "unrecognized_spelling";

    // Act
    let results = [
        (
            ResolutionStageErrorDomain::try_from_name(bad).map(|_| ()),
            ResolutionStageErrorDomain::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::Domain,
        ),
        (
            ResolutionStageDisposition::try_from_name(bad).map(|_| ()),
            ResolutionStageDisposition::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::Disposition,
        ),
        (
            ResolutionFailedCapability::try_from_name(bad).map(|_| ()),
            ResolutionFailedCapability::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::FailedCapability,
        ),
        (
            ResolutionRecoveryAction::try_from_name(bad).map(|_| ()),
            ResolutionRecoveryAction::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::RecoveryAction,
        ),
        (
            ResolutionStageRefusalDetailKind::try_from_name(bad).map(|_| ()),
            ResolutionStageRefusalDetailKind::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::RefusalDetailKind,
        ),
        (
            CiphertextSourceStage::try_from_name(bad).map(|_| ()),
            CiphertextSourceStage::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::CiphertextSource,
        ),
        (
            DefaultHedgedOnlyOperation::try_from_name(bad).map(|_| ()),
            DefaultHedgedOnlyOperation::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::DefaultHedgedOperation,
        ),
        (
            GrantRequestRefusalReason::try_from_name(bad).map(|_| ()),
            GrantRequestRefusalReason::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::GrantRequestRefusal,
        ),
        (
            UnreadyHealthProbeStatus::try_from_name(bad).map(|_| ()),
            UnreadyHealthProbeStatus::try_from(bad).map(|_| ()),
            ResolutionStageErrorDomain::UnreadyProbeStatus,
        ),
    ];

    // Assert
    for (direct, trait_res, domain) in results {
        let expected = Err(ResolutionStageErrorValidationError::UnknownIdentifierName {
            domain,
            unrecognized_name: bad.to_owned(),
        });
        assert_eq!(direct, expected);
        assert_eq!(trait_res, expected);
    }
} // closed_identifiers_refuse_unknown_boundary_names_with_exact_domain

/// Covers: PR-03, XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: boundary wire code `0_u8` or any code outside the declared range returns `UnknownWireCode { domain, wire_code }`.
/// Arrange: zero wire code `0_u8` and out-of-range wire code `255_u8` across all nine closed identifier enums.
/// Act: invoke `try_from_wire_code` and `TryFrom<u8>` with `0_u8` and `255_u8` on each enum.
/// Assert: every call returns `Err(UnknownWireCode { domain, wire_code })` matching the target domain and offending wire code.
#[test]
fn closed_identifiers_refuse_zero_and_unknown_wire_codes_with_exact_domain() {
    // Arrange
    let invalid_codes = [0_u8, 255_u8];

    // Act
    let mut results = Vec::new();
    for wire_code in invalid_codes {
        results.extend([
            (
                wire_code,
                ResolutionStageErrorDomain::try_from_wire_code(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::Domain,
            ),
            (
                wire_code,
                ResolutionStageDisposition::try_from_wire_code(wire_code).map(|_| ()),
                ResolutionStageDisposition::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::Disposition,
            ),
            (
                wire_code,
                ResolutionFailedCapability::try_from_wire_code(wire_code).map(|_| ()),
                ResolutionFailedCapability::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::FailedCapability,
            ),
            (
                wire_code,
                ResolutionRecoveryAction::try_from_wire_code(wire_code).map(|_| ()),
                ResolutionRecoveryAction::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::RecoveryAction,
            ),
            (
                wire_code,
                ResolutionStageRefusalDetailKind::try_from_wire_code(wire_code).map(|_| ()),
                ResolutionStageRefusalDetailKind::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::RefusalDetailKind,
            ),
            (
                wire_code,
                CiphertextSourceStage::try_from_wire_code(wire_code).map(|_| ()),
                CiphertextSourceStage::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::CiphertextSource,
            ),
            (
                wire_code,
                DefaultHedgedOnlyOperation::try_from_wire_code(wire_code).map(|_| ()),
                DefaultHedgedOnlyOperation::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::DefaultHedgedOperation,
            ),
            (
                wire_code,
                GrantRequestRefusalReason::try_from_wire_code(wire_code).map(|_| ()),
                GrantRequestRefusalReason::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::GrantRequestRefusal,
            ),
            (
                wire_code,
                UnreadyHealthProbeStatus::try_from_wire_code(wire_code).map(|_| ()),
                UnreadyHealthProbeStatus::try_from(wire_code).map(|_| ()),
                ResolutionStageErrorDomain::UnreadyProbeStatus,
            ),
        ]);
    }

    // Assert
    for (wire_code, direct, trait_res, domain) in results {
        let expected =
            Err(ResolutionStageErrorValidationError::UnknownWireCode { domain, wire_code });
        assert_eq!(direct, expected);
        assert_eq!(trait_res, expected);
    }
} // closed_identifiers_refuse_zero_and_unknown_wire_codes_with_exact_domain

/// Covers: XA-04, BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: `ResolutionStageDisposition::permits_single_use_recovery` returns `true` solely for `ValueRefusal` and `PreEffectFailure` and `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
/// Arrange: all four closed `ResolutionStageDisposition` variants.
/// Act: invoke `permits_single_use_recovery` on each variant.
/// Assert: `ValueRefusal` and `PreEffectFailure` return `true`; `SettledPostEffectFailure` and `AmbiguousInFlightFailure` return `false`.
#[test]
fn disposition_permits_single_use_recovery_solely_on_value_refusal_and_pre_effect() {
    // Arrange
    let cases = [
        (ResolutionStageDisposition::ValueRefusal, true),
        (ResolutionStageDisposition::PreEffectFailure, true),
        (ResolutionStageDisposition::SettledPostEffectFailure, false),
        (ResolutionStageDisposition::AmbiguousInFlightFailure, false),
    ];

    // Act
    let actual: Vec<(bool, bool)> = cases
        .iter()
        .map(|&(disposition, expected)| (disposition.permits_single_use_recovery(), expected))
        .collect();

    // Assert
    for (observed, expected) in actual {
        assert_eq!(observed, expected);
    }
} // disposition_permits_single_use_recovery_solely_on_value_refusal_and_pre_effect

/// Covers: XA-04, SI-20, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// Contract: every closed `ResolutionRecoveryAction` emits a distinct non-empty secret-free concrete-independent safe recovery guidance string that never recommends bypassing integrity, decryption authorization, `SET_MATCH`, or `SI-20` isolation.
/// Arrange: `ResolutionRecoveryAction::ALL`.
/// Act: query `guidance_message()` across all thirteen variants.
/// Assert: every guidance message is non-empty, distinct, and free of unsafe bypass advice.
#[test]
fn recovery_action_guidance_messages_are_distinct_non_empty_and_safe() {
    // Arrange
    let actions = ResolutionRecoveryAction::ALL;
    let forbidden_phrases = [
        "skip integrity",
        "skip verification",
        "disable verification",
        "bypass authorization",
        "bypass decryption",
        "ignore set_match",
        "disable cache-only",
    ];

    // Act
    let messages: Vec<(ResolutionRecoveryAction, &'static str)> = actions
        .into_iter()
        .map(|action| (action, action.guidance_message()))
        .collect();

    // Assert
    let mut seen = BTreeSet::new();
    for (action, message) in messages {
        assert!(!message.is_empty(), "empty guidance for {:?}", action);
        assert!(
            seen.insert(message),
            "duplicate guidance message for {:?}",
            action
        );
        let lower = message.to_ascii_lowercase();
        for phrase in forbidden_phrases {
            assert!(
                !lower.contains(phrase),
                "unsafe recovery guidance '{message}' matched forbidden phrase '{phrase}'"
            );
        }
    }
} // recovery_action_guidance_messages_are_distinct_non_empty_and_safe
