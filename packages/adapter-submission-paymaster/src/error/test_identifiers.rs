//! Unit tests covering closed-set identifier ordering, canonical spellings, `Display`, and fail-closed boundary admission for [`super`].

use std::collections::BTreeSet;
use std::fmt::{Debug, Display};

use super::{
    PaymasterErrorBuildError, PaymasterErrorBuildReason, PaymasterErrorDomain,
    PaymasterErrorOutcome, PaymasterFailureCategory, PaymasterInnerFamily,
    PaymasterSponsorshipPolicyFault, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
    PaymasterWireFaultKind,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn collect_sorted<T: Copy + Ord>(all: &[T]) -> Vec<T> {
    all.iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

type IdentifierRoundTripRow<T> = (
    &'static str,
    String,
    Result<T, PaymasterErrorBuildReason>,
    Result<T, PaymasterErrorBuildReason>,
);

fn evaluate_identifier_round_trips<T>(
    cases: &[(T, &'static str)],
    name_fn: fn(T) -> &'static str,
    try_from_name: fn(&str) -> Result<T, PaymasterErrorBuildReason>,
) -> Vec<IdentifierRoundTripRow<T>>
where
    T: Copy + Display + TryFrom<&'static str, Error = PaymasterErrorBuildReason>,
{
    cases
        .iter()
        .map(|&(v, s)| (name_fn(v), v.to_string(), try_from_name(s), T::try_from(s)))
        .collect()
}

fn assert_identifier_round_trips<T: Copy + Debug + Eq>(
    cases: &[(T, &'static str)],
    actual: Vec<IdentifierRoundTripRow<T>>,
) {
    for (&(variant, expected), (name, display, from_name, try_from)) in cases.iter().zip(actual) {
        assert_eq!(name, expected);
        assert_eq!(display, expected);
        assert_eq!(from_name, Ok(variant));
        assert_eq!(try_from, Ok(variant));
    }
}

fn assert_unknown_names_refused<T: Debug + Eq>(
    bad_names: &[&str],
    results: &[Result<T, PaymasterErrorBuildReason>],
    domain: PaymasterErrorDomain,
) {
    for (&bad, result) in bad_names.iter().zip(results) {
        assert_eq!(
            result,
            &Err(PaymasterErrorBuildReason::UnknownIdentifierName {
                domain,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
}

// Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-PAYMASTER-ERROR-CLOSED-SET-ORDER
// Contract: ALL on every closed identifier enum is strictly ascending under derived Ord and matches BTreeSet iteration identically, and all core error types satisfy Send + Sync + 'static.
// Arrange: ALL slices of PaymasterErrorDomain, PaymasterFailureCategory, PaymasterWireFaultKind, PaymasterSponsorshipPolicyFault, and PaymasterInnerFamily.
// Act: verify adjacent strict ordering and collect each ALL slice into a BTreeSet.
// Assert: adjacent pairs satisfy a < b, BTreeSet iteration equals ALL, and all owned error types are Send + Sync + 'static.
#[test]
fn closed_set_identifiers_order_matches_all_and_types_are_send_sync_static() {
    // Arrange
    let domains = PaymasterErrorDomain::ALL;
    let categories = PaymasterFailureCategory::ALL;
    let wire_faults = PaymasterWireFaultKind::ALL;
    let policy_faults = PaymasterSponsorshipPolicyFault::ALL;
    let inner_families = PaymasterInnerFamily::ALL;

    // Act
    let domains_set = collect_sorted(&domains);
    let categories_set = collect_sorted(&categories);
    let wire_set = collect_sorted(&wire_faults);
    let policy_set = collect_sorted(&policy_faults);
    let inner_set = collect_sorted(&inner_families);

    // Assert
    assert!(domains.windows(2).all(|w| w[0] < w[1]));
    assert!(categories.windows(2).all(|w| w[0] < w[1]));
    assert!(wire_faults.windows(2).all(|w| w[0] < w[1]));
    assert!(policy_faults.windows(2).all(|w| w[0] < w[1]));
    assert!(inner_families.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(domains_set, domains);
    assert_eq!(categories_set, categories);
    assert_eq!(wire_set, wire_faults);
    assert_eq!(policy_set, policy_faults);
    assert_eq!(inner_set, inner_families);
    assert_send_sync_static::<PaymasterSubmissionError>();
    assert_send_sync_static::<PaymasterSubmissionErrorKind>();
    assert_send_sync_static::<PaymasterErrorOutcome>();
    assert_send_sync_static::<PaymasterErrorBuildReason>();
    assert_send_sync_static::<PaymasterErrorBuildError>();
}

// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-PAYMASTER-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-PAYMASTER-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME
// Contract: every closed identifier variant maps to its distinct lowercase snake-case spelling, Display delegates to name(), and try_from_name / TryFrom<&str> round-trip every variant.
// Arrange: all variants across all five closed-set identifier enums.
// Act: evaluate name(), to_string(), try_from_name(), and TryFrom<&str> for each variant.
// Assert: names match declared spellings, Display equals name(), and both boundary admissions return Ok(variant).
#[test]
fn closed_set_identifiers_spelling_display_and_round_trip_admission() {
    // Arrange
    let domain_expected = [
        (PaymasterErrorDomain::Domain, "domain"),
        (PaymasterErrorDomain::FailureCategory, "failure_category"),
        (PaymasterErrorDomain::WireFault, "wire_fault"),
        (
            PaymasterErrorDomain::SponsorshipPolicyFault,
            "sponsorship_policy_fault",
        ),
        (PaymasterErrorDomain::InnerFamily, "inner_family"),
    ];
    let category_expected = [
        (PaymasterFailureCategory::Declaration, "declaration"),
        (
            PaymasterFailureCategory::SponsorshipPolicy,
            "sponsorship_policy",
        ),
        (PaymasterFailureCategory::TlsChannel, "tls_channel"),
        (PaymasterFailureCategory::WireTransport, "wire_transport"),
        (PaymasterFailureCategory::InnerFamily, "inner_family"),
    ];
    let wire_expected = [
        (
            PaymasterWireFaultKind::ConnectionRefused,
            "connection_refused",
        ),
        (
            PaymasterWireFaultKind::TlsHandshakeFailed,
            "tls_handshake_failed",
        ),
        (
            PaymasterWireFaultKind::ZeroRttAttempted,
            "zero_rtt_attempted",
        ),
        (
            PaymasterWireFaultKind::ResponseExceedsByteLimit,
            "response_exceeds_byte_limit",
        ),
        (
            PaymasterWireFaultKind::MalformedWireFrame,
            "malformed_wire_frame",
        ),
        (
            PaymasterWireFaultKind::HttpStatusRejected,
            "http_status_rejected",
        ),
        (PaymasterWireFaultKind::RequestTimedOut, "request_timed_out"),
        (
            PaymasterWireFaultKind::AmbiguousBroadcastOutcome,
            "ambiguous_broadcast_outcome",
        ),
    ];
    let policy_expected = [
        (
            PaymasterSponsorshipPolicyFault::NonzeroPaidIntent,
            "nonzero_paid_intent",
        ),
        (
            PaymasterSponsorshipPolicyFault::UnsponsorableLockAction,
            "unsponsorable_lock_action",
        ),
        (
            PaymasterSponsorshipPolicyFault::SponsorBudgetExceeded,
            "sponsor_budget_exceeded",
        ),
        (
            PaymasterSponsorshipPolicyFault::QuotaAllowanceExhausted,
            "quota_allowance_exhausted",
        ),
        (
            PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
            "sponsor_signature_invalid",
        ),
        (
            PaymasterSponsorshipPolicyFault::IntentNonceReplayed,
            "intent_nonce_replayed",
        ),
        (
            PaymasterSponsorshipPolicyFault::ChainNamespaceUnsupported,
            "chain_namespace_unsupported",
        ),
    ];
    let inner_expected = [
        (PaymasterInnerFamily::Clock, "clock"),
        (PaymasterInnerFamily::IdempotencyStore, "idempotency_store"),
        (PaymasterInnerFamily::Signature, "signature"),
        (PaymasterInnerFamily::ChainForms, "chain_forms"),
        (PaymasterInnerFamily::Chain, "chain"),
    ];

    // Act
    let domain_actual = evaluate_identifier_round_trips(
        &domain_expected,
        PaymasterErrorDomain::name,
        PaymasterErrorDomain::try_from_name,
    );
    let category_actual = evaluate_identifier_round_trips(
        &category_expected,
        PaymasterFailureCategory::name,
        PaymasterFailureCategory::try_from_name,
    );
    let wire_actual = evaluate_identifier_round_trips(
        &wire_expected,
        PaymasterWireFaultKind::name,
        PaymasterWireFaultKind::try_from_name,
    );
    let policy_actual = evaluate_identifier_round_trips(
        &policy_expected,
        PaymasterSponsorshipPolicyFault::name,
        PaymasterSponsorshipPolicyFault::try_from_name,
    );
    let inner_actual = evaluate_identifier_round_trips(
        &inner_expected,
        PaymasterInnerFamily::name,
        PaymasterInnerFamily::try_from_name,
    );

    // Assert
    assert_identifier_round_trips(&domain_expected, domain_actual);
    assert_identifier_round_trips(&category_expected, category_actual);
    assert_identifier_round_trips(&wire_expected, wire_actual);
    assert_identifier_round_trips(&policy_expected, policy_actual);
    assert_identifier_round_trips(&inner_expected, inner_actual);
}

// Covers: XA-04, BRANCH-PAYMASTER-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME
// Contract: unknown, empty, uppercase, or whitespace-padded spellings fail closed with UnknownIdentifierName carrying the exact PaymasterErrorDomain tag.
// Arrange: invalid candidate spellings "", "DOMAIN", " clock", and "unknown_fault".
// Act: invoke try_from_name across all five closed-set identifier enums.
// Assert: every call returns Err(PaymasterErrorBuildReason::UnknownIdentifierName { domain, unrecognized_name }).
#[test]
fn closed_set_identifiers_refuse_unknown_names_fail_closed() {
    // Arrange
    let bad_names = ["", "DOMAIN", " clock", "unknown_fault"];

    // Act
    let domain_results: Vec<_> = bad_names
        .iter()
        .map(|s| PaymasterErrorDomain::try_from_name(s))
        .collect();
    let category_results: Vec<_> = bad_names
        .iter()
        .map(|s| PaymasterFailureCategory::try_from_name(s))
        .collect();
    let wire_results: Vec<_> = bad_names
        .iter()
        .map(|s| PaymasterWireFaultKind::try_from_name(s))
        .collect();
    let policy_results: Vec<_> = bad_names
        .iter()
        .map(|s| PaymasterSponsorshipPolicyFault::try_from_name(s))
        .collect();
    let inner_results: Vec<_> = bad_names
        .iter()
        .map(|s| PaymasterInnerFamily::try_from_name(s))
        .collect();

    // Assert
    assert_unknown_names_refused(&bad_names, &domain_results, PaymasterErrorDomain::Domain);
    assert_unknown_names_refused(
        &bad_names,
        &category_results,
        PaymasterErrorDomain::FailureCategory,
    );
    assert_unknown_names_refused(&bad_names, &wire_results, PaymasterErrorDomain::WireFault);
    assert_unknown_names_refused(
        &bad_names,
        &policy_results,
        PaymasterErrorDomain::SponsorshipPolicyFault,
    );
    assert_unknown_names_refused(
        &bad_names,
        &inner_results,
        PaymasterErrorDomain::InnerFamily,
    );
}
