//! Unit tests for closed-set identifiers, canonical ordering, [`LinuxFirewallOsDetail`], and [`LinuxFirewallErrorConstructionError`] in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use firewall_port::declaration::FirewallOperationKind;
use firewall_port::error::FirewallPostCustodyDisposition;

use super::{
    LinuxFirewallBackendKind, LinuxFirewallError, LinuxFirewallErrorConstructionError,
    LinuxFirewallErrorDomain, LinuxFirewallErrorSplit, LinuxFirewallFailureKind,
    LinuxFirewallOsDetail, LinuxFirewallOsDetailOverrides, LinuxFirewallOsDetailParamsOverrides,
    LinuxFirewallOsFailureCategory, LinuxFirewallPostCustodyOsFailureKind,
    LinuxFirewallPreEffectOsFailureKind, build_linux_firewall_os_detail,
    build_linux_firewall_os_detail_params,
};

fn assert_strictly_ascending_closed_set<T>(all: &[T])
where
    T: Copy + Ord + std::fmt::Debug,
{
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{:?} must precede {:?}",
            pair[0],
            pair[1]
        );
    }
    let set: BTreeSet<T> = all.iter().copied().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: Every unit closed-set identifier in this folder exposes ALL in strictly ascending Ord order matching BTreeSet iteration, and error types satisfy Send + Sync + 'static with pointer-sized LinuxFirewallError.
/// Arrange: ALL slices of all six unit closed-set identifiers in adapter-firewall-linux/error.
/// Act: verify adjacent strict ordering, BTreeSet iteration parity, static Send + Sync + 'static bounds, and size_of::<LinuxFirewallError>().
/// Assert: all six ALL slices match strictly ascending BTreeSet order, all error types are Send + Sync + 'static, and LinuxFirewallError is pointer-sized (< 128 bytes).
#[test]
fn closed_set_identifiers_follow_strictly_ascending_ord_and_thread_safety_bounds() {
    // Arrange
    let domains = &LinuxFirewallErrorDomain::ALL;
    let backends = &LinuxFirewallBackendKind::ALL;
    let failure_kinds = &LinuxFirewallFailureKind::ALL;
    let pre_kinds = &LinuxFirewallPreEffectOsFailureKind::ALL;
    let post_kinds = &LinuxFirewallPostCustodyOsFailureKind::ALL;
    let categories = &LinuxFirewallOsFailureCategory::ALL;

    // Act
    let error_size = std::mem::size_of::<LinuxFirewallError>();
    assert_send_sync_static::<LinuxFirewallError>();
    assert_send_sync_static::<LinuxFirewallErrorSplit>();
    assert_send_sync_static::<LinuxFirewallErrorConstructionError>();

    // Assert
    assert_strictly_ascending_closed_set(domains);
    assert_strictly_ascending_closed_set(backends);
    assert_strictly_ascending_closed_set(failure_kinds);
    assert_strictly_ascending_closed_set(pre_kinds);
    assert_strictly_ascending_closed_set(post_kinds);
    assert_strictly_ascending_closed_set(categories);
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN, BRANCH-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: Every closed-set identifier maps each variant to a distinct canonical lowercase snake-case spelling, round-trips through try_from_name and TryFrom<&str>, and refuses unknown spellings with its typed LinuxFirewallErrorDomain.
/// Arrange: all six unit closed-set identifier ALL slices and unrecognized boundary spelling "unknown_vendor_token".
/// Act: collect distinct spellings, round-trip every variant via try_from_name and TryFrom<&str>, and attempt admission of "unknown_vendor_token" on every identifier type.
/// Assert: every spelling is unique, non-empty lowercase snake-case, round-trips identically, and unknown admission returns exact UnknownIdentifierName with the owning LinuxFirewallErrorDomain.
#[test]
fn closed_set_identifiers_round_trip_spellings_and_refuse_unknown_names() {
    // Arrange
    let bad = "unknown_vendor_token";
    let is_canonical_snake_case = |spelling: &str| {
        !spelling.is_empty()
            && !spelling.starts_with('_')
            && !spelling.ends_with('_')
            && !spelling.contains("__")
            && spelling
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
    };

    // Act
    let domain_round_trips: Vec<_> = LinuxFirewallErrorDomain::ALL
        .iter()
        .copied()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                LinuxFirewallErrorDomain::try_from_name(spelling),
                LinuxFirewallErrorDomain::try_from(spelling),
            )
        })
        .collect();
    let domain_bad = LinuxFirewallErrorDomain::try_from_name(bad);

    let backend_round_trips: Vec<_> = LinuxFirewallBackendKind::ALL
        .iter()
        .copied()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                LinuxFirewallBackendKind::try_from_name(spelling),
                LinuxFirewallBackendKind::try_from(spelling),
            )
        })
        .collect();
    let backend_bad = LinuxFirewallBackendKind::try_from_name(bad);

    let failure_round_trips: Vec<_> = LinuxFirewallFailureKind::ALL
        .iter()
        .copied()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                LinuxFirewallFailureKind::try_from_name(spelling),
                LinuxFirewallFailureKind::try_from(spelling),
            )
        })
        .collect();
    let failure_bad = LinuxFirewallFailureKind::try_from_name(bad);

    let pre_round_trips: Vec<_> = LinuxFirewallPreEffectOsFailureKind::ALL
        .iter()
        .copied()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                LinuxFirewallPreEffectOsFailureKind::try_from_name(spelling),
                LinuxFirewallPreEffectOsFailureKind::try_from(spelling),
            )
        })
        .collect();
    let pre_bad = LinuxFirewallPreEffectOsFailureKind::try_from_name(bad);

    let post_round_trips: Vec<_> = LinuxFirewallPostCustodyOsFailureKind::ALL
        .iter()
        .copied()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                LinuxFirewallPostCustodyOsFailureKind::try_from_name(spelling),
                LinuxFirewallPostCustodyOsFailureKind::try_from(spelling),
            )
        })
        .collect();
    let post_bad = LinuxFirewallPostCustodyOsFailureKind::try_from_name(bad);

    let category_round_trips: Vec<_> = LinuxFirewallOsFailureCategory::ALL
        .iter()
        .copied()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                LinuxFirewallOsFailureCategory::try_from_name(spelling),
                LinuxFirewallOsFailureCategory::try_from(spelling),
            )
        })
        .collect();
    let category_bad = LinuxFirewallOsFailureCategory::try_from_name(bad);

    // Assert
    let mut domain_names = BTreeSet::new();
    for (variant, spelling, by_name, by_try_from) in domain_round_trips {
        assert!(is_canonical_snake_case(spelling));
        assert!(domain_names.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    assert_eq!(
        domain_bad,
        Err(LinuxFirewallErrorConstructionError::UnknownIdentifierName {
            domain: LinuxFirewallErrorDomain::Domain,
            unrecognized_name: bad.to_owned(),
        })
    );

    let mut backend_names = BTreeSet::new();
    for (variant, spelling, by_name, by_try_from) in backend_round_trips {
        assert!(is_canonical_snake_case(spelling));
        assert!(backend_names.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    assert_eq!(
        backend_bad,
        Err(LinuxFirewallErrorConstructionError::UnknownIdentifierName {
            domain: LinuxFirewallErrorDomain::BackendKind,
            unrecognized_name: bad.to_owned(),
        })
    );

    let mut failure_names = BTreeSet::new();
    for (variant, spelling, by_name, by_try_from) in failure_round_trips {
        assert!(is_canonical_snake_case(spelling));
        assert!(failure_names.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    assert_eq!(
        failure_bad,
        Err(LinuxFirewallErrorConstructionError::UnknownIdentifierName {
            domain: LinuxFirewallErrorDomain::FailureKind,
            unrecognized_name: bad.to_owned(),
        })
    );

    let mut pre_names = BTreeSet::new();
    for (variant, spelling, by_name, by_try_from) in pre_round_trips {
        assert!(is_canonical_snake_case(spelling));
        assert!(pre_names.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    assert_eq!(
        pre_bad,
        Err(LinuxFirewallErrorConstructionError::UnknownIdentifierName {
            domain: LinuxFirewallErrorDomain::PreEffectOsFailureKind,
            unrecognized_name: bad.to_owned(),
        })
    );

    let mut post_names = BTreeSet::new();
    for (variant, spelling, by_name, by_try_from) in post_round_trips {
        assert!(is_canonical_snake_case(spelling));
        assert!(post_names.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    assert_eq!(
        post_bad,
        Err(LinuxFirewallErrorConstructionError::UnknownIdentifierName {
            domain: LinuxFirewallErrorDomain::PostCustodyOsFailureKind,
            unrecognized_name: bad.to_owned(),
        })
    );

    let mut category_names = BTreeSet::new();
    for (variant, spelling, by_name, by_try_from) in category_round_trips {
        assert!(is_canonical_snake_case(spelling));
        assert!(category_names.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    assert_eq!(
        category_bad,
        Err(LinuxFirewallErrorConstructionError::UnknownIdentifierName {
            domain: LinuxFirewallErrorDomain::OsFailureCategory,
            unrecognized_name: bad.to_owned(),
        })
    );
}

/// Covers: XA-04@v2, BRANCH-OS-FAILURE-KIND-WIDEN
/// Contract: Narrowed pre-effect and post-custody OS failure kinds widen losslessly to LinuxFirewallFailureKind preserving canonical spelling identity.
/// Arrange: all variants of LinuxFirewallPreEffectOsFailureKind and LinuxFirewallPostCustodyOsFailureKind.
/// Act: call into_failure_kind() on every narrowed variant and compare its canonical name with the widened LinuxFirewallFailureKind.
/// Assert: every widened failure kind matches the exact expected variant and identical canonical spelling.
#[test]
fn narrowed_os_failure_kinds_widen_preserving_spelling_identity() {
    // Arrange
    let pre_cases = [
        (
            LinuxFirewallPreEffectOsFailureKind::ConsentDenied,
            LinuxFirewallFailureKind::ConsentDenied,
        ),
        (
            LinuxFirewallPreEffectOsFailureKind::PrivilegeEscalationRefused,
            LinuxFirewallFailureKind::PrivilegeEscalationRefused,
        ),
        (
            LinuxFirewallPreEffectOsFailureKind::BackendUnavailable,
            LinuxFirewallFailureKind::BackendUnavailable,
        ),
        (
            LinuxFirewallPreEffectOsFailureKind::RuleOperationTimeout,
            LinuxFirewallFailureKind::RuleOperationTimeout,
        ),
        (
            LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
            LinuxFirewallFailureKind::BackendCommandRejected,
        ),
    ];
    let post_cases = [
        (
            LinuxFirewallPostCustodyOsFailureKind::RuleOperationTimeout,
            LinuxFirewallFailureKind::RuleOperationTimeout,
        ),
        (
            LinuxFirewallPostCustodyOsFailureKind::BackendCommandRejected,
            LinuxFirewallFailureKind::BackendCommandRejected,
        ),
        (
            LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
            LinuxFirewallFailureKind::RuleStateAmbiguous,
        ),
    ];

    // Act
    let pre_results: Vec<_> = pre_cases
        .into_iter()
        .map(|(narrow, expected)| (narrow.into_failure_kind(), narrow.name(), expected))
        .collect();
    let post_results: Vec<_> = post_cases
        .into_iter()
        .map(|(narrow, expected)| (narrow.into_failure_kind(), narrow.name(), expected))
        .collect();

    // Assert
    for (widened, narrow_name, expected) in pre_results {
        assert_eq!(widened, expected);
        assert_eq!(widened.name(), narrow_name);
    }
    for (widened, narrow_name, expected) in post_results {
        assert_eq!(widened, expected);
        assert_eq!(widened.name(), narrow_name);
    }
}

/// Covers: XA-04@v2, BRANCH-OS-DETAIL-CONSTRUCT-AND-INSPECT, BRANCH-OS-DETAIL-DISPLAY-SECRET-FREE
/// Contract: LinuxFirewallOsDetail::from_parts seals closed OS identifiers and optional numeric codes, projects exact getters, and formats secret-free diagnostics across all four Option<i32> presence combinations.
/// Arrange: four LinuxFirewallOsDetail instances covering (None, None), (Some(13), None), (None, Some(1)), and (Some(110), Some(124)) across Nftables and Ufw.
/// Act: construct each LinuxFirewallOsDetail via from_parts/builder, query all five const getters, and format each via Display.
/// Assert: getters match exact fields and Display includes backend, operation, category, and only present numeric os_errno/exit_status markers.
#[test]
fn os_detail_constructs_inspects_and_displays_all_optional_code_combinations() {
    // Arrange
    let params = build_linux_firewall_os_detail_params(LinuxFirewallOsDetailParamsOverrides {
        backend: Some(LinuxFirewallBackendKind::Ufw),
        operation: Some(FirewallOperationKind::CompensateRule),
        category: Some(LinuxFirewallOsFailureCategory::DeadlineExceeded),
        os_errno: Some(Some(110)),
        exit_status: Some(Some(124)),
    });
    let both_none = build_linux_firewall_os_detail(LinuxFirewallOsDetailOverrides {
        backend: Some(LinuxFirewallBackendKind::Nftables),
        operation: Some(FirewallOperationKind::QueryRule),
        category: Some(LinuxFirewallOsFailureCategory::BinaryOrNetlinkUnavailable),
        os_errno: Some(None),
        exit_status: Some(None),
    });
    let errno_only = build_linux_firewall_os_detail(LinuxFirewallOsDetailOverrides {
        os_errno: Some(Some(13)),
        exit_status: Some(None),
        ..LinuxFirewallOsDetailOverrides::default()
    });
    let exit_only = build_linux_firewall_os_detail(LinuxFirewallOsDetailOverrides {
        backend: Some(LinuxFirewallBackendKind::Ufw),
        operation: Some(FirewallOperationKind::FinalizeRule),
        category: Some(LinuxFirewallOsFailureCategory::ChainOrTableMissing),
        os_errno: Some(None),
        exit_status: Some(Some(1)),
    });

    // Act
    let both_present = LinuxFirewallOsDetail::from_parts(params);
    let text_none = both_none.to_string();
    let text_errno = errno_only.to_string();
    let text_exit = exit_only.to_string();
    let text_both = both_present.to_string();

    // Assert
    assert_eq!(both_present.backend(), LinuxFirewallBackendKind::Ufw);
    assert_eq!(
        both_present.operation(),
        FirewallOperationKind::CompensateRule
    );
    assert_eq!(
        both_present.category(),
        LinuxFirewallOsFailureCategory::DeadlineExceeded
    );
    assert_eq!(both_present.os_errno(), Some(110));
    assert_eq!(both_present.exit_status(), Some(124));

    assert!(text_none.contains("nftables"));
    assert!(text_none.contains("query_rule"));
    assert!(text_none.contains("binary_or_netlink_unavailable"));
    assert!(!text_none.contains("os_errno="));
    assert!(!text_none.contains("exit_status="));

    assert!(text_errno.contains("os_errno=13"));
    assert!(!text_errno.contains("exit_status="));

    assert!(text_exit.contains("ufw"));
    assert!(text_exit.contains("finalize_rule"));
    assert!(text_exit.contains("chain_or_table_missing"));
    assert!(!text_exit.contains("os_errno="));
    assert!(text_exit.contains("exit_status=1"));

    assert!(text_both.contains("os_errno=110"));
    assert!(text_both.contains("exit_status=124"));
}

/// Covers: XA-04@v2, BRANCH-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every LinuxFirewallErrorConstructionError variant renders secret-free canonical domain or disposition diagnostics via Display and returns None from std::error::Error::source.
/// Arrange: UnknownIdentifierName, UnconsumedPresenceOnPostCustodyDisposition (both post-custody variants), and UnconsumedPresenceOnReplayedStoreFailure.
/// Act: format each variant via Display and query Error::source.
/// Assert: Display output contains canonical domain/disposition names and Error::source returns None on all variants.
#[test]
fn construction_error_display_is_canonical_and_source_is_none() {
    // Arrange
    let unknown = LinuxFirewallErrorConstructionError::UnknownIdentifierName {
        domain: LinuxFirewallErrorDomain::OsFailureCategory,
        unrecognized_name: "bogus_category".to_owned(),
    };
    let post_settled =
        LinuxFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
        };
    let post_ambiguous =
        LinuxFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
        };
    let replayed = LinuxFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure;

    // Act
    let unknown_text = unknown.to_string();
    let settled_text = post_settled.to_string();
    let ambiguous_text = post_ambiguous.to_string();
    let replayed_text = replayed.to_string();

    // Assert
    assert!(unknown_text.contains("os_failure_category"));
    assert!(unknown_text.contains("bogus_category"));
    assert!(settled_text.contains("settled_post_effect_failure"));
    assert!(ambiguous_text.contains("ambiguous_in_flight_failure"));
    assert!(replayed_text.contains("replayed_failure"));
    assert!(unknown.source().is_none());
    assert!(post_settled.source().is_none());
    assert!(post_ambiguous.source().is_none());
    assert!(replayed.source().is_none());
}
