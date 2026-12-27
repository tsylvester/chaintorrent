//! Unit tests for closed-set identifiers and local/post-custody cause widening in [`super`].

use std::collections::BTreeSet;
use std::fmt::Debug;

use firewall_port::declaration::{FirewallOperationKind, FirewallPrivilegeScope};

use super::interface::{
    MacosFirewallBackendSurface, MacosFirewallCause, MacosFirewallErrorConstructionError,
    MacosFirewallErrorDomain, MacosFirewallFailureKind, MacosFirewallLocalCause,
    MacosFirewallPostCustodyCause,
};

type AdmissionResult<T> = Result<T, MacosFirewallErrorConstructionError>;

struct InvalidCodeOutcome<T> {
    code: u8,
    by_wire_code: AdmissionResult<T>,
    via_try_from: AdmissionResult<T>,
}

struct ClosedSetSpec<T: 'static> {
    all: &'static [T],
    expected_len: usize,
    domain: MacosFirewallErrorDomain,
    unknown_name: &'static str,
    invalid_codes: &'static [u8],
    name_fn: fn(T) -> &'static str,
    wire_code_fn: fn(T) -> u8,
    try_from_name_fn: fn(&str) -> AdmissionResult<T>,
    try_from_wire_code_fn: fn(u8) -> AdmissionResult<T>,
}

struct ClosedSetOutcome<T> {
    sorted_unique: Vec<T>,
    round_trips: Vec<(T, u8, T, T, T, T)>,
    unknown_name_results: (AdmissionResult<T>, AdmissionResult<T>),
    invalid_code_results: Vec<InvalidCodeOutcome<T>>,
}

fn exercise_closed_set_identifier<T>(
    spec: &ClosedSetSpec<T>,
) -> Result<ClosedSetOutcome<T>, MacosFirewallErrorConstructionError>
where
    T: Copy
        + Ord
        + TryFrom<&'static str, Error = MacosFirewallErrorConstructionError>
        + TryFrom<u8, Error = MacosFirewallErrorConstructionError>,
{
    let sorted_unique: Vec<T> = spec
        .all
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut round_trips = Vec::with_capacity(spec.all.len());
    for &variant in spec.all {
        let name = (spec.name_fn)(variant);
        let code = (spec.wire_code_fn)(variant);
        round_trips.push((
            variant,
            code,
            (spec.try_from_name_fn)(name)?,
            T::try_from(name)?,
            (spec.try_from_wire_code_fn)(code)?,
            T::try_from(code)?,
        ));
    }
    let unknown_name_results = (
        (spec.try_from_name_fn)(spec.unknown_name),
        T::try_from(spec.unknown_name),
    );
    let invalid_code_results = spec
        .invalid_codes
        .iter()
        .copied()
        .map(|code| InvalidCodeOutcome {
            code,
            by_wire_code: (spec.try_from_wire_code_fn)(code),
            via_try_from: T::try_from(code),
        })
        .collect();
    Ok(ClosedSetOutcome {
        sorted_unique,
        round_trips,
        unknown_name_results,
        invalid_code_results,
    })
}

fn assert_closed_set_outcome<T>(spec: &ClosedSetSpec<T>, outcome: &ClosedSetOutcome<T>)
where
    T: Copy + Ord + Debug,
{
    assert_eq!(outcome.sorted_unique.as_slice(), spec.all);
    assert_eq!(spec.all.len(), spec.expected_len);
    for pair in spec.all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!((spec.wire_code_fn)(pair[0]) < (spec.wire_code_fn)(pair[1]));
    }
    for &(variant, code, by_name, try_name, by_code, try_code) in &outcome.round_trips {
        assert!(code > 0);
        assert_eq!(by_name, variant);
        assert_eq!(try_name, variant);
        assert_eq!(by_code, variant);
        assert_eq!(try_code, variant);
    }
    let expected_name_err = Err(MacosFirewallErrorConstructionError::UnknownIdentifierName {
        domain: spec.domain,
        unrecognized_name: spec.unknown_name.to_owned(),
    });
    assert_eq!(outcome.unknown_name_results.0, expected_name_err);
    assert_eq!(outcome.unknown_name_results.1, expected_name_err);
    for check in &outcome.invalid_code_results {
        let expected_code_err = Err(MacosFirewallErrorConstructionError::UnknownWireCode {
            domain: spec.domain,
            unrecognized_code: check.code,
        });
        assert_eq!(check.by_wire_code, expected_code_err);
        assert_eq!(check.via_try_from, expected_code_err);
    }
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: MacosFirewallErrorDomain, MacosFirewallBackendSurface, and MacosFirewallFailureKind maintain strictly ascending Ord/ALL/nonzero wire_code order, round-trip canonical names and wire codes, and refuse unknown names and zero/out-of-range codes with typed domains.
/// Arrange: ALL slices for all three closed-set identifier enums plus unknown spellings and invalid wire codes 0_u8, 9_u8, and 255_u8.
/// Act: verify strictly ascending Ord and wire_code order, BTreeSet parity, TryFrom<&str>/try_from_name and TryFrom<u8>/try_from_wire_code round-trips, and boundary refusals.
/// Assert: every ALL slice matches BTreeSet order, every name and nonzero wire_code is distinct and round-trips, and every invalid input returns exact UnknownIdentifierName or UnknownWireCode.
#[test]
fn closed_set_identifiers_enforce_order_spelling_wire_code_and_refusals()
-> Result<(), MacosFirewallErrorConstructionError> {
    // Arrange
    let domain_spec = ClosedSetSpec {
        all: MacosFirewallErrorDomain::ALL,
        expected_len: 3,
        domain: MacosFirewallErrorDomain::Domain,
        unknown_name: "unknown_domain",
        invalid_codes: &[0_u8, 255_u8],
        name_fn: MacosFirewallErrorDomain::name,
        wire_code_fn: MacosFirewallErrorDomain::wire_code,
        try_from_name_fn: MacosFirewallErrorDomain::try_from_name,
        try_from_wire_code_fn: MacosFirewallErrorDomain::try_from_wire_code,
    };
    let surface_spec = ClosedSetSpec {
        all: MacosFirewallBackendSurface::ALL,
        expected_len: 3,
        domain: MacosFirewallErrorDomain::BackendSurface,
        unknown_name: "nftables",
        invalid_codes: &[0_u8],
        name_fn: MacosFirewallBackendSurface::name,
        wire_code_fn: MacosFirewallBackendSurface::wire_code,
        try_from_name_fn: MacosFirewallBackendSurface::try_from_name,
        try_from_wire_code_fn: MacosFirewallBackendSurface::try_from_wire_code,
    };
    let kind_spec = ClosedSetSpec {
        all: MacosFirewallFailureKind::ALL,
        expected_len: 8,
        domain: MacosFirewallErrorDomain::FailureKind,
        unknown_name: "posix_eacces",
        invalid_codes: &[9_u8],
        name_fn: MacosFirewallFailureKind::name,
        wire_code_fn: MacosFirewallFailureKind::wire_code,
        try_from_name_fn: MacosFirewallFailureKind::try_from_name,
        try_from_wire_code_fn: MacosFirewallFailureKind::try_from_wire_code,
    };

    // Act
    let domain_outcome = exercise_closed_set_identifier(&domain_spec)?;
    let surface_outcome = exercise_closed_set_identifier(&surface_spec)?;
    let kind_outcome = exercise_closed_set_identifier(&kind_spec)?;

    // Assert
    assert_closed_set_outcome(&domain_spec, &domain_outcome);
    assert_closed_set_outcome(&surface_spec, &surface_outcome);
    assert_closed_set_outcome(&kind_spec, &kind_outcome);
    Ok(())
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-LOCAL-CAUSE-PROJECTION-AND-WIDEN
/// Contract: Every MacosFirewallLocalCause and MacosFirewallPostCustodyCause variant projects its exact failure_kind and backend_surface and widens infallibly into MacosFirewallCause preserving all typed fields.
/// Arrange: all six MacosFirewallLocalCause variants and all four MacosFirewallPostCustodyCause variants paired with their expected projections and widened MacosFirewallCause values.
/// Act: query failure_kind(), backend_surface(), and into_cause() on each variant, plus failure_kind()/backend_surface() on the widened MacosFirewallCause.
/// Assert: pre-widening and post-widening projections match identically and every widened variant matches its expected MacosFirewallCause arm.
#[test]
fn local_and_post_custody_causes_project_and_widen_infallibly() {
    // Arrange
    let local_cases: [(
        MacosFirewallLocalCause,
        MacosFirewallFailureKind,
        MacosFirewallBackendSurface,
        MacosFirewallCause,
    ); 6] = [
        (
            MacosFirewallLocalCause::ConsentDenied {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
            },
            MacosFirewallFailureKind::ConsentDenied,
            MacosFirewallBackendSurface::ApplicationFirewall,
            MacosFirewallCause::ConsentDenied {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
            },
        ),
        (
            MacosFirewallLocalCause::PrivilegeRequired {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                required_scope: FirewallPrivilegeScope::ElevatedSystemRule,
            },
            MacosFirewallFailureKind::PrivilegeRequired,
            MacosFirewallBackendSurface::PacketFilterAnchor,
            MacosFirewallCause::PrivilegeRequired {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                required_scope: FirewallPrivilegeScope::ElevatedSystemRule,
            },
        ),
        (
            MacosFirewallLocalCause::AnchorUnavailable {
                operation: FirewallOperationKind::QueryRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                os_status_code: Some(2),
            },
            MacosFirewallFailureKind::AnchorUnavailable,
            MacosFirewallBackendSurface::PacketFilterAnchor,
            MacosFirewallCause::AnchorUnavailable {
                operation: FirewallOperationKind::QueryRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                os_status_code: Some(2),
            },
        ),
        (
            MacosFirewallLocalCause::RuleConflict {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
            },
            MacosFirewallFailureKind::RuleConflict,
            MacosFirewallBackendSurface::ApplicationFirewall,
            MacosFirewallCause::RuleConflict {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
            },
        ),
        (
            MacosFirewallLocalCause::CallDeadlineElapsed {
                operation: FirewallOperationKind::FinalizeRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                deadline_millis: 5_000,
            },
            MacosFirewallFailureKind::CallDeadlineElapsed,
            MacosFirewallBackendSurface::PacketFilterAnchor,
            MacosFirewallCause::CallDeadlineElapsed {
                operation: FirewallOperationKind::FinalizeRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                deadline_millis: 5_000,
            },
        ),
        (
            MacosFirewallLocalCause::BackendCommandRejected {
                operation: FirewallOperationKind::CompensateRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
                exit_code: Some(64),
            },
            MacosFirewallFailureKind::BackendCommandRejected,
            MacosFirewallBackendSurface::ApplicationFirewall,
            MacosFirewallCause::BackendCommandRejected {
                operation: FirewallOperationKind::CompensateRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
                exit_code: Some(64),
            },
        ),
    ];
    let post_cases: [(
        MacosFirewallPostCustodyCause,
        MacosFirewallFailureKind,
        MacosFirewallBackendSurface,
        MacosFirewallCause,
    ); 4] = [
        (
            MacosFirewallPostCustodyCause::AnchorUnavailable {
                operation: FirewallOperationKind::CompensateRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                os_status_code: None,
            },
            MacosFirewallFailureKind::AnchorUnavailable,
            MacosFirewallBackendSurface::PacketFilterAnchor,
            MacosFirewallCause::AnchorUnavailable {
                operation: FirewallOperationKind::CompensateRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                os_status_code: None,
            },
        ),
        (
            MacosFirewallPostCustodyCause::RuleConflict {
                operation: FirewallOperationKind::FinalizeRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
            },
            MacosFirewallFailureKind::RuleConflict,
            MacosFirewallBackendSurface::ApplicationFirewall,
            MacosFirewallCause::RuleConflict {
                operation: FirewallOperationKind::FinalizeRule,
                surface: MacosFirewallBackendSurface::ApplicationFirewall,
            },
        ),
        (
            MacosFirewallPostCustodyCause::CallDeadlineElapsed {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                deadline_millis: 10_000,
            },
            MacosFirewallFailureKind::CallDeadlineElapsed,
            MacosFirewallBackendSurface::PacketFilterAnchor,
            MacosFirewallCause::CallDeadlineElapsed {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                deadline_millis: 10_000,
            },
        ),
        (
            MacosFirewallPostCustodyCause::BackendCommandRejected {
                operation: FirewallOperationKind::CompensateRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                exit_code: Some(1),
            },
            MacosFirewallFailureKind::BackendCommandRejected,
            MacosFirewallBackendSurface::PacketFilterAnchor,
            MacosFirewallCause::BackendCommandRejected {
                operation: FirewallOperationKind::CompensateRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                exit_code: Some(1),
            },
        ),
    ];

    // Act
    let local_results: Vec<_> = local_cases
        .into_iter()
        .map(|(local, expected_kind, expected_surface, expected_cause)| {
            let pre_kind = local.failure_kind();
            let pre_surface = local.backend_surface();
            let widened = local.into_cause();
            (
                pre_kind,
                pre_surface,
                widened.failure_kind(),
                widened.backend_surface(),
                widened,
                expected_kind,
                expected_surface,
                expected_cause,
            )
        })
        .collect();
    let post_results: Vec<_> = post_cases
        .into_iter()
        .map(|(post, expected_kind, expected_surface, expected_cause)| {
            let pre_kind = post.failure_kind();
            let pre_surface = post.backend_surface();
            let widened = post.into_cause();
            (
                pre_kind,
                pre_surface,
                widened.failure_kind(),
                widened.backend_surface(),
                widened,
                expected_kind,
                expected_surface,
                expected_cause,
            )
        })
        .collect();

    // Assert
    for (
        pre_kind,
        pre_surface,
        widened_kind,
        widened_surface,
        widened,
        expected_kind,
        expected_surface,
        expected_cause,
    ) in local_results.into_iter().chain(post_results)
    {
        assert_eq!(pre_kind, expected_kind);
        assert_eq!(pre_surface, expected_surface);
        assert_eq!(widened_kind, expected_kind);
        assert_eq!(widened_surface, expected_surface);
        assert_eq!(widened, expected_cause);
    }
}
