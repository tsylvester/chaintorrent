//! Unit tests proving closed-set identifiers, ordering, and `OsClockErrorDetail` classification for [`super`].

use std::collections::BTreeSet;

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockOperationKind, ClockRequestForm,
    FreshnessWindowBoundsOverrides, build_freshness_window_bounds,
};
use clock_port::error::ClockDisposition;

use super::interface::{OsClockDomain, OsClockErrorDetail, OsClockFailureKind};

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-DOMAIN-SPELLING
/// Contract: OsClockDomain::ALL enumerates all three closed domains and OsClockDomain::name maps each to its distinct canonical snake-case spelling.
/// Arrange: table of all three OsClockDomain variants paired with independent expected spellings alongside OsClockDomain::ALL.
/// Act: evaluate OsClockDomain::name across every row and collect unique spellings into a BTreeSet.
/// Assert: OsClockDomain::ALL equals [Wall, Monotonic, RetryTimer], every variant renders its exact canonical spelling, and all three spellings are distinct.
#[test]
fn os_clock_domain_name_and_all_map_all_three_variants_to_distinct_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-OS-CLOCK-DOMAIN-SPELLING: Wall",
            OsClockDomain::Wall,
            "wall",
        ),
        (
            "BRANCH-OS-CLOCK-DOMAIN-SPELLING: Monotonic",
            OsClockDomain::Monotonic,
            "monotonic",
        ),
        (
            "BRANCH-OS-CLOCK-DOMAIN-SPELLING: RetryTimer",
            OsClockDomain::RetryTimer,
            "retry_timer",
        ),
    ];
    let mut unique_spellings = BTreeSet::new();

    // Act
    let all = OsClockDomain::ALL;
    for (case_name, domain, expected_spelling) in cases {
        let actual_spelling = domain.name();
        unique_spellings.insert(actual_spelling);

        // Assert
        assert_eq!(actual_spelling, expected_spelling, "{case_name}");
    }
    assert_eq!(
        all,
        [
            OsClockDomain::Wall,
            OsClockDomain::Monotonic,
            OsClockDomain::RetryTimer,
        ]
    );
    assert_eq!(unique_spellings.len(), 3);
} // os_clock_domain_name_and_all_map_all_three_variants_to_distinct_spellings

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-VALUE-REFUSAL, BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT
/// Contract: OsClockFailureKind::name maps all eight closed variants to distinct canonical spellings, and OsClockFailureKind::disposition classifies post-admission refusals as ValueRefusal and operational/OS faults as PreEffectFailure.
/// Arrange: table of all eight OsClockFailureKind variants paired with branch-tagged case names, independent expected spellings, and expected ClockDispositions.
/// Act: evaluate OsClockFailureKind::name and OsClockFailureKind::disposition across every row and collect unique spellings and dispositions.
/// Assert: OsClockFailureKind::ALL matches all eight variants in order, each variant's spelling and disposition match, all eight spellings are distinct, and only ValueRefusal and PreEffectFailure occur.
#[test]
fn os_clock_failure_kind_name_and_disposition_classify_all_eight_variants() {
    // Arrange
    let cases = [
        (
            "BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-VALUE-REFUSAL: AuthorityScopeExceeded",
            OsClockFailureKind::AuthorityScopeExceeded,
            "authority_scope_exceeded",
            ClockDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-VALUE-REFUSAL: UnacceptedRequestForm",
            OsClockFailureKind::UnacceptedRequestForm,
            "unaccepted_request_form",
            ClockDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-VALUE-REFUSAL: ClockDeclaration",
            OsClockFailureKind::ClockDeclaration,
            "clock_declaration",
            ClockDisposition::ValueRefusal,
        ),
        (
            "BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT: CallDeadlineExceeded",
            OsClockFailureKind::CallDeadlineExceeded,
            "call_deadline_exceeded",
            ClockDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT: OperationCancelled",
            OsClockFailureKind::OperationCancelled,
            "operation_cancelled",
            ClockDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT: WallClockBeforeUnixEpoch",
            OsClockFailureKind::WallClockBeforeUnixEpoch,
            "wall_clock_before_unix_epoch",
            ClockDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT: ReadingOutOfRange",
            OsClockFailureKind::ReadingOutOfRange,
            "reading_out_of_range",
            ClockDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT: TimerUnavailable",
            OsClockFailureKind::TimerUnavailable,
            "timer_unavailable",
            ClockDisposition::PreEffectFailure,
        ),
    ];
    let mut unique_spellings = BTreeSet::new();
    let mut observed_dispositions = BTreeSet::new();

    // Act
    let all = OsClockFailureKind::ALL;
    for (case_name, kind, expected_spelling, expected_disposition) in cases {
        let actual_spelling = kind.name();
        let actual_disposition = kind.disposition();
        unique_spellings.insert(actual_spelling);
        observed_dispositions.insert(actual_disposition);

        // Assert
        assert_eq!(actual_spelling, expected_spelling, "{case_name}");
        assert_eq!(actual_disposition, expected_disposition, "{case_name}");
    }
    assert_eq!(
        all,
        [
            OsClockFailureKind::AuthorityScopeExceeded,
            OsClockFailureKind::UnacceptedRequestForm,
            OsClockFailureKind::ClockDeclaration,
            OsClockFailureKind::CallDeadlineExceeded,
            OsClockFailureKind::OperationCancelled,
            OsClockFailureKind::WallClockBeforeUnixEpoch,
            OsClockFailureKind::ReadingOutOfRange,
            OsClockFailureKind::TimerUnavailable,
        ]
    );
    assert_eq!(unique_spellings.len(), 8);
    assert_eq!(
        observed_dispositions,
        BTreeSet::from([
            ClockDisposition::ValueRefusal,
            ClockDisposition::PreEffectFailure,
        ])
    );
} // os_clock_failure_kind_name_and_disposition_classify_all_eight_variants

/// Covers: XA-06, XA-10, BRANCH-CLOSED-SET-ORDER
/// Contract: OsClockDomain::ALL and OsClockFailureKind::ALL are strictly ascending under derived Ord and collecting reversed ALL into BTreeSet reproduces ALL.
/// Arrange: OsClockDomain::ALL and OsClockFailureKind::ALL slices.
/// Act: check adjacent Ord strictness across both slices and collect reversed slices into BTreeSets.
/// Assert: every adjacent pair satisfies left < right and both BTreeSet reconstructions equal their respective ALL arrays.
#[test]
fn closed_set_ordering_matches_all_and_reconstructs_from_reversed_btreeset() {
    // Arrange
    let domains = OsClockDomain::ALL;
    let kinds = OsClockFailureKind::ALL;

    // Act
    let domain_ascending = domains.windows(2).all(|pair| pair[0] < pair[1]);
    let kind_ascending = kinds.windows(2).all(|pair| pair[0] < pair[1]);
    let domains_from_rev: Vec<OsClockDomain> = domains
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kinds_from_rev: Vec<OsClockFailureKind> = kinds
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(domain_ascending);
    assert!(kind_ascending);
    assert_eq!(domains_from_rev, domains.to_vec());
    assert_eq!(kinds_from_rev, kinds.to_vec());
} // closed_set_ordering_matches_all_and_reconstructs_from_reversed_btreeset

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-DETAIL-KIND
/// Contract: OsClockErrorDetail::kind maps every closed detail variant to its corresponding OsClockFailureKind.
/// Arrange: table covering all eight OsClockErrorDetail variants paired with expected OsClockFailureKind values.
/// Act: evaluate OsClockErrorDetail::kind across every row and collect observed kinds into a BTreeSet.
/// Assert: each detail maps to its exact OsClockFailureKind and all eight failure kinds are observed.
#[test]
fn os_clock_error_detail_kind_classifies_all_eight_variants() {
    // Arrange
    let freshness_form = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-OS-CLOCK-ERROR-DETAIL-KIND: AuthorityScopeExceeded",
            OsClockErrorDetail::AuthorityScopeExceeded {
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_operation: ClockOperationKind::MonotonicSample,
            },
            OsClockFailureKind::AuthorityScopeExceeded,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DETAIL-KIND: UnacceptedRequestForm",
            OsClockErrorDetail::UnacceptedRequestForm {
                rejected_form: freshness_form,
            },
            OsClockFailureKind::UnacceptedRequestForm,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DETAIL-KIND: ClockDeclaration",
            OsClockErrorDetail::ClockDeclaration(ClockDeclarationError::ZeroWallClockTimestamp),
            OsClockFailureKind::ClockDeclaration,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DETAIL-KIND: CallDeadlineExceeded",
            OsClockErrorDetail::CallDeadlineExceeded {
                operation: ClockOperationKind::RetryBackoffWait,
                deadline_millis: 2_500_u64,
            },
            OsClockFailureKind::CallDeadlineExceeded,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DETAIL-KIND: OperationCancelled",
            OsClockErrorDetail::OperationCancelled {
                operation: ClockOperationKind::RetryBackoffWait,
            },
            OsClockFailureKind::OperationCancelled,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DETAIL-KIND: WallClockBeforeUnixEpoch",
            OsClockErrorDetail::WallClockBeforeUnixEpoch {
                operation: ClockOperationKind::WallClockSample,
            },
            OsClockFailureKind::WallClockBeforeUnixEpoch,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DETAIL-KIND: ReadingOutOfRange",
            OsClockErrorDetail::ReadingOutOfRange {
                domain: OsClockDomain::Monotonic,
                operation: ClockOperationKind::MonotonicSample,
            },
            OsClockFailureKind::ReadingOutOfRange,
        ),
        (
            "BRANCH-OS-CLOCK-ERROR-DETAIL-KIND: TimerUnavailable",
            OsClockErrorDetail::TimerUnavailable {
                domain: OsClockDomain::RetryTimer,
                operation: ClockOperationKind::RetryBackoffWait,
            },
            OsClockFailureKind::TimerUnavailable,
        ),
    ];
    let mut observed_kinds = BTreeSet::new();

    for (case_name, detail, expected_kind) in cases {
        // Act
        let actual_kind = detail.kind();
        observed_kinds.insert(actual_kind);

        // Assert
        assert_eq!(actual_kind, expected_kind, "{case_name}");
    }
    assert_eq!(observed_kinds.len(), 8);
} // os_clock_error_detail_kind_classifies_all_eight_variants
