//! Unit tests proving closed-set `ALL` ordering, spellings, boundary admissions, disposition single-use gating, safe recovery guidance, and quorum/device/interval narrowing and widening for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use crate::declaration::{
    DeviceAuthorizationStatus, IntervalZeroizationAction, QuorumAgreementOutcome,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageErrorDomain, ConsumptionStageErrorValidationError,
    ConsumptionStageRefusalDetailKind, DeviceRejectionReason, IntervalStopReason,
    QuorumRejectionReason,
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
    admit_fn: fn(&str) -> Result<T, ConsumptionStageErrorValidationError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = ConsumptionStageErrorValidationError>,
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

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-07, XA-04, XA-06, XA-10, BRANCH-CLOSED-SET-ORDER
/// Contract: `ALL` on every parameterless closed identifier enum in `error` is strictly ascending under derived `Ord` and matches `BTreeSet` iteration order.
/// Arrange: the `ALL` arrays of all eight closed identifier enums in `error`.
/// Act: inspect adjacent `Ord` pairs and `BTreeSet` iteration order for each enum.
/// Assert: every `ALL` array is non-empty, strictly ascending under `Ord`, and identical to `BTreeSet` iteration order.
#[test]
fn closed_set_all_arrays_are_strictly_ascending_and_match_btree_set_order() {
    // Arrange
    let domains = &ConsumptionStageErrorDomain::ALL;
    let dispositions = &ConsumptionStageDisposition::ALL;
    let capabilities = &ConsumptionFailedCapability::ALL;
    let recovery_actions = &ConsumptionRecoveryAction::ALL;
    let detail_kinds = &ConsumptionStageRefusalDetailKind::ALL;
    let quorum_reasons = &QuorumRejectionReason::ALL;
    let device_reasons = &DeviceRejectionReason::ALL;
    let stop_reasons = &IntervalStopReason::ALL;

    // Act & Assert
    assert_strictly_ascending_all(domains);
    assert_strictly_ascending_all(dispositions);
    assert_strictly_ascending_all(capabilities);
    assert_strictly_ascending_all(recovery_actions);
    assert_strictly_ascending_all(detail_kinds);
    assert_strictly_ascending_all(quorum_reasons);
    assert_strictly_ascending_all(device_reasons);
    assert_strictly_ascending_all(stop_reasons);
} // closed_set_all_arrays_are_strictly_ascending_and_match_btree_set_order

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-07, XA-04, XA-06, XA-10, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed identifier variant maps to a distinct lowercase snake-case `name()` spelling and round-trips via `try_from_name` and `TryFrom<&str>`.
/// Arrange: all eight closed identifier enum `ALL` slices.
/// Act: query `name()`, `try_from_name`, and `TryFrom<&str>` across every variant in every enum.
/// Assert: every spelling is distinct lowercase snake-case and round-trips to its exact variant.
#[test]
fn closed_identifiers_have_distinct_snake_case_spellings_and_round_trip() {
    // Arrange & Act & Assert
    assert_distinct_snake_case_and_round_trip(
        &ConsumptionStageErrorDomain::ALL,
        ConsumptionStageErrorDomain::name,
        ConsumptionStageErrorDomain::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &ConsumptionStageDisposition::ALL,
        ConsumptionStageDisposition::name,
        ConsumptionStageDisposition::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &ConsumptionFailedCapability::ALL,
        ConsumptionFailedCapability::name,
        ConsumptionFailedCapability::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &ConsumptionRecoveryAction::ALL,
        ConsumptionRecoveryAction::name,
        ConsumptionRecoveryAction::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &ConsumptionStageRefusalDetailKind::ALL,
        ConsumptionStageRefusalDetailKind::name,
        ConsumptionStageRefusalDetailKind::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &QuorumRejectionReason::ALL,
        QuorumRejectionReason::name,
        QuorumRejectionReason::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &DeviceRejectionReason::ALL,
        DeviceRejectionReason::name,
        DeviceRejectionReason::try_from_name,
    );
    assert_distinct_snake_case_and_round_trip(
        &IntervalStopReason::ALL,
        IntervalStopReason::name,
        IntervalStopReason::try_from_name,
    );
} // closed_identifiers_have_distinct_snake_case_spellings_and_round_trip

/// Covers: EC-03, XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: an unrecognized boundary name returns `UnknownIdentifierName` tagged with the target `ConsumptionStageErrorDomain`.
/// Arrange: an unrecognized boundary string `"unrecognized_spelling"` for each of the eight closed identifier enums.
/// Act: invoke `try_from_name` and `TryFrom<&str>` on each enum with `"unrecognized_spelling"`.
/// Assert: every call returns `Err(UnknownIdentifierName { domain, unrecognized_name })` with the exact domain.
#[test]
fn closed_identifiers_refuse_unknown_boundary_names_with_exact_domain() {
    // Arrange
    let bad = "unrecognized_spelling";

    // Act
    let results = [
        (
            ConsumptionStageErrorDomain::try_from_name(bad).map(|_| ()),
            ConsumptionStageErrorDomain::try_from(bad).map(|_| ()),
            ConsumptionStageErrorDomain::Domain,
        ),
        (
            ConsumptionStageDisposition::try_from_name(bad).map(|_| ()),
            ConsumptionStageDisposition::try_from(bad).map(|_| ()),
            ConsumptionStageErrorDomain::Disposition,
        ),
        (
            ConsumptionFailedCapability::try_from_name(bad).map(|_| ()),
            ConsumptionFailedCapability::try_from(bad).map(|_| ()),
            ConsumptionStageErrorDomain::FailedCapability,
        ),
        (
            ConsumptionRecoveryAction::try_from_name(bad).map(|_| ()),
            ConsumptionRecoveryAction::try_from(bad).map(|_| ()),
            ConsumptionStageErrorDomain::RecoveryAction,
        ),
        (
            ConsumptionStageRefusalDetailKind::try_from_name(bad).map(|_| ()),
            ConsumptionStageRefusalDetailKind::try_from(bad).map(|_| ()),
            ConsumptionStageErrorDomain::RefusalDetailKind,
        ),
        (
            QuorumRejectionReason::try_from_name(bad).map(|_| ()),
            QuorumRejectionReason::try_from(bad).map(|_| ()),
            ConsumptionStageErrorDomain::QuorumRejectionReason,
        ),
        (
            DeviceRejectionReason::try_from_name(bad).map(|_| ()),
            DeviceRejectionReason::try_from(bad).map(|_| ()),
            ConsumptionStageErrorDomain::DeviceRejectionReason,
        ),
        (
            IntervalStopReason::try_from_name(bad).map(|_| ()),
            IntervalStopReason::try_from(bad).map(|_| ()),
            ConsumptionStageErrorDomain::IntervalStopReason,
        ),
    ];

    // Assert
    for (direct_result, try_from_result, expected_domain) in results {
        let expected = Err(
            ConsumptionStageErrorValidationError::UnknownIdentifierName {
                domain: expected_domain,
                unrecognized_name: bad.to_owned(),
            },
        );
        assert_eq!(direct_result, expected);
        assert_eq!(try_from_result, expected);
    }
} // closed_identifiers_refuse_unknown_boundary_names_with_exact_domain

/// Covers: CR-07, EC-08, BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY
/// Contract: `ValueRefusal` and `PreEffectFailure` permit move recovery of unconsumed single-use decrypt inputs.
/// Arrange: `ConsumptionStageDisposition::ValueRefusal` and `ConsumptionStageDisposition::PreEffectFailure`.
/// Act: evaluate `permits_single_use_recovery()` on both dispositions.
/// Assert: both return `true`.
#[test]
fn disposition_permits_single_use_recovery_for_value_refusal_and_pre_effect_failure() {
    // Arrange
    let permitted = [
        ConsumptionStageDisposition::ValueRefusal,
        ConsumptionStageDisposition::PreEffectFailure,
    ];

    // Act
    let results = permitted.map(ConsumptionStageDisposition::permits_single_use_recovery);

    // Assert
    assert_eq!(results, [true, true]);
} // disposition_permits_single_use_recovery_for_value_refusal_and_pre_effect_failure

/// Covers: CR-07, EC-08, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: `SettledPostEffectFailure` and `AmbiguousInFlightFailure` forbid carrying single-use decrypt inputs.
/// Arrange: `ConsumptionStageDisposition::SettledPostEffectFailure` and `ConsumptionStageDisposition::AmbiguousInFlightFailure`.
/// Act: evaluate `permits_single_use_recovery()` on both dispositions.
/// Assert: both return `false`.
#[test]
fn disposition_forbids_single_use_recovery_for_settled_and_ambiguous_failures() {
    // Arrange
    let forbidden = [
        ConsumptionStageDisposition::SettledPostEffectFailure,
        ConsumptionStageDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let results = forbidden.map(ConsumptionStageDisposition::permits_single_use_recovery);

    // Assert
    assert_eq!(results, [false, false]);
} // disposition_forbids_single_use_recovery_for_settled_and_ambiguous_failures

/// Covers: XA-04, CR-07, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// Contract: every `ConsumptionRecoveryAction` variant emits a distinct, non-empty, secret-free actionable recovery guidance message that never suggests bypassing security controls.
/// Arrange: `ConsumptionRecoveryAction::ALL` and a list of forbidden insecure-bypass phrases.
/// Act: collect `guidance_message()` across every variant.
/// Assert: every message is non-empty, distinct, and contains no insecure bypass wording.
#[test]
fn recovery_action_guidance_messages_are_distinct_non_empty_and_safe() {
    // Arrange
    let forbidden_phrases = [
        "skip quorum",
        "bypass",
        "disable verification",
        "ignore custody",
    ];
    let mut seen_messages = BTreeSet::new();

    // Act
    let messages: Vec<&'static str> = ConsumptionRecoveryAction::ALL
        .iter()
        .map(|action| action.guidance_message())
        .collect();

    // Assert
    assert_eq!(messages.len(), ConsumptionRecoveryAction::ALL.len());
    for message in messages {
        assert!(!message.trim().is_empty());
        assert!(
            seen_messages.insert(message),
            "duplicate guidance: {message}"
        );
        let lowered = message.to_ascii_lowercase();
        for forbidden in forbidden_phrases {
            assert!(
                !lowered.contains(forbidden),
                "guidance must not contain '{forbidden}': {message}"
            );
        }
    }
} // recovery_action_guidance_messages_are_distinct_non_empty_and_safe

/// Covers: EC-04, XA-06, BRANCH-QUORUM-REJECTION-WIDEN, BRANCH-QUORUM-REJECTION-NARROW-REJECTED
/// Contract: every `QuorumRejectionReason` widens to a non-admitted `QuorumAgreementOutcome` and round-trips through `try_from_quorum_outcome`.
/// Arrange: all variants of `QuorumRejectionReason::ALL`.
/// Act: call `into_quorum_outcome()` and narrow back via `try_from_quorum_outcome()`.
/// Assert: each widened outcome reports `is_admitted_view() == false` and narrows back to the exact original `QuorumRejectionReason`.
#[test]
fn quorum_rejection_reason_widens_to_non_admitted_outcome_and_narrows_back() {
    // Arrange
    let reasons = QuorumRejectionReason::ALL;

    // Act
    let pairs: Vec<(
        QuorumRejectionReason,
        QuorumAgreementOutcome,
        Result<QuorumRejectionReason, ConsumptionStageErrorValidationError>,
    )> = reasons
        .iter()
        .map(|&reason| {
            let widened = reason.into_quorum_outcome();
            let narrowed = QuorumRejectionReason::try_from_quorum_outcome(widened);
            (reason, widened, narrowed)
        })
        .collect();

    // Assert
    for (reason, widened, narrowed) in pairs {
        assert!(!widened.is_admitted_view());
        assert_eq!(narrowed, Ok(reason));
    }
} // quorum_rejection_reason_widens_to_non_admitted_outcome_and_narrows_back

/// Covers: EC-04, XA-06, BRANCH-QUORUM-REJECTION-REFUSE-AGREED
/// Contract: `QuorumRejectionReason::try_from_quorum_outcome` refuses `QuorumAgreementOutcome::QuorumAgreed` with `AdmittedQuorumOutcomeNotARejection`.
/// Arrange: `QuorumAgreementOutcome::QuorumAgreed`.
/// Act: invoke `QuorumRejectionReason::try_from_quorum_outcome`.
/// Assert: returns `Err(ConsumptionStageErrorValidationError::AdmittedQuorumOutcomeNotARejection)`.
#[test]
fn quorum_rejection_reason_refuses_admitted_quorum_agreed_outcome() {
    // Arrange
    let admitted = QuorumAgreementOutcome::QuorumAgreed;

    // Act
    let result = QuorumRejectionReason::try_from_quorum_outcome(admitted);

    // Assert
    assert_eq!(
        result,
        Err(ConsumptionStageErrorValidationError::AdmittedQuorumOutcomeNotARejection)
    );
} // quorum_rejection_reason_refuses_admitted_quorum_agreed_outcome

/// Covers: EC-04, BRANCH-DEVICE-REJECTION-WIDEN, BRANCH-DEVICE-REJECTION-NARROW-REJECTED
/// Contract: every `DeviceRejectionReason` widens to a non-permitting `DeviceAuthorizationStatus` and round-trips through `try_from_device_status`.
/// Arrange: all variants of `DeviceRejectionReason::ALL`.
/// Act: call `into_device_status()` and narrow back via `try_from_device_status()`.
/// Assert: each widened status reports `permits_attempt() == false` and narrows back to the exact original `DeviceRejectionReason`.
#[test]
fn device_rejection_reason_widens_to_rejected_status_and_narrows_back() {
    // Arrange
    let reasons = DeviceRejectionReason::ALL;

    // Act
    let pairs: Vec<(
        DeviceRejectionReason,
        DeviceAuthorizationStatus,
        Result<DeviceRejectionReason, ConsumptionStageErrorValidationError>,
    )> = reasons
        .iter()
        .map(|&reason| {
            let widened = reason.into_device_status();
            let narrowed = DeviceRejectionReason::try_from_device_status(widened);
            (reason, widened, narrowed)
        })
        .collect();

    // Assert
    for (reason, widened, narrowed) in pairs {
        assert!(!widened.permits_attempt());
        assert_eq!(narrowed, Ok(reason));
    }
} // device_rejection_reason_widens_to_rejected_status_and_narrows_back

/// Covers: EC-04, BRANCH-DEVICE-REJECTION-REFUSE-ADMITTED
/// Contract: `DeviceRejectionReason::try_from_device_status` refuses `DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow` with `AdmittedDeviceStatusNotARejection`.
/// Arrange: `DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow`.
/// Act: invoke `DeviceRejectionReason::try_from_device_status`.
/// Assert: returns `Err(ConsumptionStageErrorValidationError::AdmittedDeviceStatusNotARejection)`.
#[test]
fn device_rejection_reason_refuses_admitted_device_status() {
    // Arrange
    let admitted = DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow;

    // Act
    let result = DeviceRejectionReason::try_from_device_status(admitted);

    // Assert
    assert_eq!(
        result,
        Err(ConsumptionStageErrorValidationError::AdmittedDeviceStatusNotARejection)
    );
} // device_rejection_reason_refuses_admitted_device_status

/// Covers: EC-04, BRANCH-DEVICE-REJECTION-PURGE-REQUIRED
/// Contract: `DeviceRejectionReason::RevokedPurgeRequired` returns `true` for `requires_local_envelope_purge()`.
/// Arrange: `DeviceRejectionReason::RevokedPurgeRequired`.
/// Act: call `requires_local_envelope_purge()`.
/// Assert: returns `true`.
#[test]
fn device_rejection_reason_flags_local_envelope_purge_for_revoked_device() {
    // Arrange
    let revoked = DeviceRejectionReason::RevokedPurgeRequired;

    // Act
    let purge_required = revoked.requires_local_envelope_purge();

    // Assert
    assert!(purge_required);
} // device_rejection_reason_flags_local_envelope_purge_for_revoked_device

/// Covers: EC-04, BRANCH-DEVICE-REJECTION-PURGE-NOT-REQUIRED
/// Contract: `AssertionExceedsTauWallet` and `AssertionMissing` return `false` for `requires_local_envelope_purge()`.
/// Arrange: `DeviceRejectionReason::AssertionExceedsTauWallet` and `DeviceRejectionReason::AssertionMissing`.
/// Act: evaluate `requires_local_envelope_purge()` on both variants.
/// Assert: both return `false`.
#[test]
fn device_rejection_reason_does_not_flag_purge_for_unrevoked_freshness_or_missing_failures() {
    // Arrange
    let unrevoked = [
        DeviceRejectionReason::AssertionExceedsTauWallet,
        DeviceRejectionReason::AssertionMissing,
    ];

    // Act
    let results = unrevoked.map(DeviceRejectionReason::requires_local_envelope_purge);

    // Assert
    assert_eq!(results, [false, false]);
} // device_rejection_reason_does_not_flag_purge_for_unrevoked_freshness_or_missing_failures

/// Covers: EC-04, EC-08, BRANCH-INTERVAL-STOP-WIDEN, BRANCH-INTERVAL-STOP-NARROW-STOPPED
/// Contract: every `IntervalStopReason` widens to a non-continuing `IntervalZeroizationAction` and round-trips through `try_from_zeroization_action`.
/// Arrange: all variants of `IntervalStopReason::ALL`.
/// Act: call `into_zeroization_action()` and narrow back via `try_from_zeroization_action()`.
/// Assert: each widened action differs from `ContinueAttempts` and narrows back to the exact original `IntervalStopReason`.
#[test]
fn interval_stop_reason_widens_to_stop_action_and_narrows_back() {
    // Arrange
    let reasons = IntervalStopReason::ALL;

    // Act
    let pairs: Vec<(
        IntervalStopReason,
        IntervalZeroizationAction,
        Result<IntervalStopReason, ConsumptionStageErrorValidationError>,
    )> = reasons
        .iter()
        .map(|&reason| {
            let widened = reason.into_zeroization_action();
            let narrowed = IntervalStopReason::try_from_zeroization_action(widened);
            (reason, widened, narrowed)
        })
        .collect();

    // Assert
    for (reason, widened, narrowed) in pairs {
        assert_ne!(widened, IntervalZeroizationAction::ContinueAttempts);
        assert_eq!(narrowed, Ok(reason));
    }
} // interval_stop_reason_widens_to_stop_action_and_narrows_back

/// Covers: EC-08, BRANCH-INTERVAL-STOP-REFUSE-CONTINUE
/// Contract: `IntervalStopReason::try_from_zeroization_action` refuses `IntervalZeroizationAction::ContinueAttempts` with `ContinueActionNotAnIntervalStop`.
/// Arrange: `IntervalZeroizationAction::ContinueAttempts`.
/// Act: invoke `IntervalStopReason::try_from_zeroization_action`.
/// Assert: returns `Err(ConsumptionStageErrorValidationError::ContinueActionNotAnIntervalStop)`.
#[test]
fn interval_stop_reason_refuses_continue_attempts_action() {
    // Arrange
    let continuing = IntervalZeroizationAction::ContinueAttempts;

    // Act
    let result = IntervalStopReason::try_from_zeroization_action(continuing);

    // Assert
    assert_eq!(
        result,
        Err(ConsumptionStageErrorValidationError::ContinueActionNotAnIntervalStop)
    );
} // interval_stop_reason_refuses_continue_attempts_action
