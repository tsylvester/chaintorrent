//! Unit tests proving closed-set identifier spellings, framing tags, boundary admissions, and least-authority predicates of [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use super::interface::{
    CLOCK_PRODUCT_HEADER_BYTE_LENGTH, CLOCK_REQUEST_DOMAIN_MAGIC, CLOCK_REQUEST_INPUT_SLOT,
    CLOCK_TIMESTAMP_DOMAIN_MAGIC, CLOCK_TIMESTAMP_OUTPUT_SLOT, ClockAuthorityScope,
    ClockEncodingVersion, ClockFreshnessVerdict, ClockIdentifier, ClockOperationKind,
    MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH, MAX_DECLARED_CLOCK_FORMS,
    MAX_REPRESENTABLE_CLOCK_MILLIS, MAX_RETRY_ATTEMPT_INDEX, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_CEILING_MILLIS, MIN_FRESHNESS_WINDOW_MILLIS, MIN_RETRY_DELAY_MILLIS,
    MIN_WALL_CLOCK_UNIX_MILLIS,
};
use super::interface_error::ClockDeclarationError;

const ALL_OPERATION_KINDS: [ClockOperationKind; 4] = [
    ClockOperationKind::WallClockSample,
    ClockOperationKind::MonotonicSample,
    ClockOperationKind::FreshnessWindowCheck,
    ClockOperationKind::RetryBackoffWait,
];

const ALL_AUTHORITY_SCOPES: [ClockAuthorityScope; 5] = [
    ClockAuthorityScope::WallClockReadOnly,
    ClockAuthorityScope::MonotonicReadOnly,
    ClockAuthorityScope::WallAndMonotonicReadOnly,
    ClockAuthorityScope::MonotonicReadAndWait,
    ClockAuthorityScope::WallAndMonotonicReadAndWait,
];

const ALL_FRESHNESS_VERDICTS: [ClockFreshnessVerdict; 3] = [
    ClockFreshnessVerdict::FreshWithinWindow,
    ClockFreshnessVerdict::StalePastWindow,
    ClockFreshnessVerdict::ClockRegressionDetected,
];

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOCK-ID-SPELLING, BRANCH-CLOCK-ID-FROM-NAME-VALID
/// Contract: ClockIdentifier::name renders "os_clock", from_name admits "os_clock", and declared slot/framing/bound constants match specification.
/// Arrange: ClockIdentifier::OsClock and declared clock-port framing and representation constants.
/// Act: read ClockIdentifier::OsClock.name(), call ClockIdentifier::from_name("os_clock"), and compare i64::MAX conversion against MAX_REPRESENTABLE_CLOCK_MILLIS.
/// Assert: OsClock round-trips "os_clock" and all slot, magic, header, timestamp, freshness, and retry constants equal their declared literals.
#[test]
fn clock_identifier_name_and_from_name_round_trip_os_clock_and_anchor_constants() {
    // Arrange
    let identifier = ClockIdentifier::OsClock;

    // Act
    let spelling = identifier.name();
    let admitted = ClockIdentifier::from_name("os_clock");
    let signed_max_millis = u64::try_from(i64::MAX);

    // Assert
    assert_eq!(spelling, "os_clock");
    assert_eq!(admitted, Ok(ClockIdentifier::OsClock));
    assert_eq!(CLOCK_REQUEST_INPUT_SLOT, "clock_request");
    assert_eq!(CLOCK_TIMESTAMP_OUTPUT_SLOT, "clock_timestamp");
    assert_eq!(CLOCK_REQUEST_DOMAIN_MAGIC, *b"CR");
    assert_eq!(CLOCK_TIMESTAMP_DOMAIN_MAGIC, *b"CT");
    assert_eq!(CLOCK_PRODUCT_HEADER_BYTE_LENGTH, 4);
    assert_eq!(MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH, 256);
    assert_eq!(MIN_WALL_CLOCK_UNIX_MILLIS, MIN_ISSUED_AT_UNIX_MILLIS);
    assert_eq!(MIN_WALL_CLOCK_UNIX_MILLIS, 1_u64);
    assert_eq!(signed_max_millis, Ok(MAX_REPRESENTABLE_CLOCK_MILLIS));
    assert_eq!(
        MAX_REPRESENTABLE_CLOCK_MILLIS,
        9_223_372_036_854_775_807_u64
    );
    assert_eq!(MIN_FRESHNESS_WINDOW_MILLIS, 1_u64);
    assert_eq!(MIN_RETRY_DELAY_MILLIS, 1_u64);
    assert_eq!(MAX_RETRY_CEILING_MILLIS, 3_600_000_u64);
    assert_eq!(MAX_RETRY_ATTEMPTS, 63_u32);
    assert_eq!(MAX_RETRY_ATTEMPT_INDEX, 62_u32);
    assert_eq!(MAX_DECLARED_CLOCK_FORMS, 16_usize);
} // clock_identifier_name_and_from_name_round_trip_os_clock_and_anchor_constants

/// Covers: XA-06@v3, BRANCH-CLOCK-ID-FROM-NAME-UNKNOWN
/// Contract: ClockIdentifier::from_name refuses empty, test-double, case-altered, and whitespace-padded spellings with UnknownClockIdentifierName.
/// Arrange: table of non-canonical member spellings that differ from "os_clock".
/// Act: invoke ClockIdentifier::from_name on each unrecognized spelling.
/// Assert: every call returns Err(ClockDeclarationError::UnknownClockIdentifierName).
#[test]
fn clock_identifier_from_name_refuses_unrecognized_spellings() {
    // Arrange
    let cases = [
        ("BRANCH-CLOCK-ID-FROM-NAME-UNKNOWN: empty", ""),
        (
            "BRANCH-CLOCK-ID-FROM-NAME-UNKNOWN: mock double",
            "mock_clock",
        ),
        ("BRANCH-CLOCK-ID-FROM-NAME-UNKNOWN: uppercase", "OS_CLOCK"),
        ("BRANCH-CLOCK-ID-FROM-NAME-UNKNOWN: hyphenated", "os-clock"),
        (
            "BRANCH-CLOCK-ID-FROM-NAME-UNKNOWN: trailing space",
            "os_clock ",
        ),
    ];

    for (case_name, spelling) in cases {
        // Act
        let outcome = ClockIdentifier::from_name(spelling);

        // Assert
        assert_eq!(
            outcome,
            Err(ClockDeclarationError::UnknownClockIdentifierName),
            "{case_name}"
        );
    }
} // clock_identifier_from_name_refuses_unrecognized_spellings

/// Covers: XA-06@v3, XA-10@v3, BRANCH-OPERATION-KIND-SPELLING, BRANCH-OPERATION-KIND-TAG, BRANCH-OPERATION-KIND-FROM-TAG-VALID, BRANCH-OPERATION-KIND-IS-READ-TRUE, BRANCH-OPERATION-KIND-IS-READ-FALSE
/// Contract: ClockOperationKind maps all four variants to distinct canonical spellings, 1..=4 framing tags that round-trip via from_tag, and the read/wait partition via is_read().
/// Arrange: all four closed ClockOperationKind variants in declaration order.
/// Act: evaluate name(), tag(), ClockOperationKind::from_tag(tag), and is_read() across all four variants.
/// Assert: spellings and tags match their canonical literals, are pairwise distinct, decode back to their originating variants, and is_read() is true for WallClockSample, MonotonicSample, and FreshnessWindowCheck and false for RetryBackoffWait.
#[test]
fn operation_kind_name_tag_and_from_tag_round_trip_all_variants() {
    // Arrange
    let variants = ALL_OPERATION_KINDS;

    // Act
    let spellings = variants.map(ClockOperationKind::name);
    let tags = variants.map(ClockOperationKind::tag);
    let decoded = tags.map(ClockOperationKind::from_tag);
    let read_flags = variants.map(ClockOperationKind::is_read);

    // Assert
    assert_eq!(
        spellings,
        [
            "wall_clock_sample",
            "monotonic_sample",
            "freshness_window_check",
            "retry_backoff_wait",
        ]
    );
    let unique_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(unique_spellings.len(), 4);
    assert_eq!(tags, [1_u8, 2_u8, 3_u8, 4_u8]);
    let unique_tags: BTreeSet<u8> = tags.into_iter().collect();
    assert_eq!(unique_tags.len(), 4);
    assert_eq!(
        decoded,
        [
            Ok(ClockOperationKind::WallClockSample),
            Ok(ClockOperationKind::MonotonicSample),
            Ok(ClockOperationKind::FreshnessWindowCheck),
            Ok(ClockOperationKind::RetryBackoffWait),
        ]
    );
    assert_eq!(read_flags, [true, true, true, false]);
} // operation_kind_name_tag_and_from_tag_round_trip_all_variants

/// Covers: XA-06@v3, BRANCH-OPERATION-KIND-FROM-TAG-UNKNOWN
/// Contract: ClockOperationKind::from_tag refuses zero and out-of-range framing tags with UnknownClockOperationKindTag.
/// Arrange: table of invalid operation tags (0_u8, 5_u8, 255_u8) paired with their expected error values.
/// Act: call ClockOperationKind::from_tag on each invalid tag byte.
/// Assert: each call returns Err(ClockDeclarationError::UnknownClockOperationKindTag { tag }).
#[test]
fn operation_kind_from_tag_refuses_zero_and_out_of_range_tags() {
    // Arrange
    let cases = [
        (
            "BRANCH-OPERATION-KIND-FROM-TAG-UNKNOWN: zero tag",
            0_u8,
            ClockDeclarationError::UnknownClockOperationKindTag { tag: 0_u8 },
        ),
        (
            "BRANCH-OPERATION-KIND-FROM-TAG-UNKNOWN: tag 5",
            5_u8,
            ClockDeclarationError::UnknownClockOperationKindTag { tag: 5_u8 },
        ),
        (
            "BRANCH-OPERATION-KIND-FROM-TAG-UNKNOWN: tag 255",
            u8::MAX,
            ClockDeclarationError::UnknownClockOperationKindTag { tag: 255_u8 },
        ),
    ];

    for (case_name, tag, expected_error) in cases {
        // Act
        let outcome = ClockOperationKind::from_tag(tag);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // operation_kind_from_tag_refuses_zero_and_out_of_range_tags

/// Covers: XA-06@v3, XA-10@v3, BRANCH-AUTHORITY-SCOPE-SPELLING, BRANCH-AUTHORITY-SCOPE-FROM-NAME-VALID
/// Contract: ClockAuthorityScope::name renders five distinct canonical spellings and ClockAuthorityScope::from_name round-trips every variant.
/// Arrange: all five closed ClockAuthorityScope variants in declaration order.
/// Act: evaluate name() and ClockAuthorityScope::from_name(name) across all five variants.
/// Assert: spellings match the five canonical snake-case literals, are pairwise distinct, and decode back to their originating variants.
#[test]
fn authority_scope_name_and_from_name_round_trip_all_variants() {
    // Arrange
    let scopes = ALL_AUTHORITY_SCOPES;

    // Act
    let spellings = scopes.map(ClockAuthorityScope::name);
    let decoded = spellings.map(ClockAuthorityScope::from_name);

    // Assert
    assert_eq!(
        spellings,
        [
            "wall_clock_read_only",
            "monotonic_read_only",
            "wall_and_monotonic_read_only",
            "monotonic_read_and_wait",
            "wall_and_monotonic_read_and_wait",
        ]
    );
    let unique_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(unique_spellings.len(), 5);
    assert_eq!(
        decoded,
        [
            Ok(ClockAuthorityScope::WallClockReadOnly),
            Ok(ClockAuthorityScope::MonotonicReadOnly),
            Ok(ClockAuthorityScope::WallAndMonotonicReadOnly),
            Ok(ClockAuthorityScope::MonotonicReadAndWait),
            Ok(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        ]
    );
} // authority_scope_name_and_from_name_round_trip_all_variants

/// Covers: XA-06@v3, BRANCH-AUTHORITY-SCOPE-FROM-NAME-UNKNOWN
/// Contract: ClockAuthorityScope::from_name refuses empty, uppercase, and unrecognized authority spellings with UnknownClockAuthorityScopeName.
/// Arrange: table of unrecognized authority scope strings.
/// Act: invoke ClockAuthorityScope::from_name on each unrecognized string.
/// Assert: every call returns Err(ClockDeclarationError::UnknownClockAuthorityScopeName).
#[test]
fn authority_scope_from_name_refuses_unrecognized_spellings() {
    // Arrange
    let cases = [
        ("BRANCH-AUTHORITY-SCOPE-FROM-NAME-UNKNOWN: empty", ""),
        (
            "BRANCH-AUTHORITY-SCOPE-FROM-NAME-UNKNOWN: uppercase",
            "WALL_CLOCK_READ_ONLY",
        ),
        (
            "BRANCH-AUTHORITY-SCOPE-FROM-NAME-UNKNOWN: partial",
            "read_only",
        ),
        (
            "BRANCH-AUTHORITY-SCOPE-FROM-NAME-UNKNOWN: ungranted alias",
            "wall_clock_and_wait",
        ),
    ];

    for (case_name, spelling) in cases {
        // Act
        let outcome = ClockAuthorityScope::from_name(spelling);

        // Assert
        assert_eq!(
            outcome,
            Err(ClockDeclarationError::UnknownClockAuthorityScopeName),
            "{case_name}"
        );
    }
} // authority_scope_from_name_refuses_unrecognized_spellings

/// Covers: XA-06@v3, XA-10@v3, BRANCH-AUTHORITY-PERMITS-OPERATION-TRUE, BRANCH-AUTHORITY-PERMITS-OPERATION-FALSE
/// Contract: ClockAuthorityScope::permits_operation grants only each scope's declared clock domains and sleep capability across all 20 pairs.
/// Arrange: all five ClockAuthorityScope variants paired against all four ClockOperationKind variants with independent expected booleans.
/// Act: evaluate permits_operation for every (scope, operation) pair.
/// Assert: the resulting 5x4 boolean matrix equals the exact least-authority truth table.
#[test]
fn authority_scope_permits_operation_enforces_exact_least_authority_matrix() {
    // Arrange
    let expected_matrix = [
        [true, false, false, false],
        [false, true, false, false],
        [true, true, true, false],
        [false, true, false, true],
        [true, true, true, true],
    ];

    // Act
    let actual_matrix = ALL_AUTHORITY_SCOPES
        .map(|scope| ALL_OPERATION_KINDS.map(|operation| scope.permits_operation(operation)));

    // Assert
    assert_eq!(actual_matrix, expected_matrix);
} // authority_scope_permits_operation_enforces_exact_least_authority_matrix

/// Covers: XA-06@v3, XA-10@v3, BRANCH-AUTHORITY-PERMITS-SCOPE-TRUE, BRANCH-AUTHORITY-PERMITS-SCOPE-FALSE
/// Contract: ClockAuthorityScope::permits_scope admits reflexive and narrower scopes and denies any scope widening across all 25 pairs.
/// Arrange: all five ClockAuthorityScope variants paired as (granted, requested) with the independent 5x5 partial-order containment matrix.
/// Act: evaluate granted.permits_scope(requested) across all 25 (granted, requested) pairs.
/// Assert: the resulting 5x5 boolean matrix equals the exact partial-order containment truth table.
#[test]
fn authority_scope_permits_scope_enforces_partial_order_containment() {
    // Arrange
    let expected_containment = [
        [true, false, false, false, false],
        [false, true, false, false, false],
        [true, true, true, false, false],
        [false, true, false, true, false],
        [true, true, true, true, true],
    ];

    // Act
    let actual_containment = ALL_AUTHORITY_SCOPES
        .map(|granted| ALL_AUTHORITY_SCOPES.map(|requested| granted.permits_scope(requested)));

    // Assert
    assert_eq!(actual_containment, expected_containment);
} // authority_scope_permits_scope_enforces_partial_order_containment

/// Covers: XA-06@v3, BRANCH-ENCODING-VERSION-SPELLING, BRANCH-ENCODING-VERSION-TAG, BRANCH-ENCODING-VERSION-FROM-TAG-VALID
/// Contract: ClockEncodingVersion::V1 renders "v1", emits nonzero framing tag 1_u8, and round-trips through ClockEncodingVersion::from_tag.
/// Arrange: ClockEncodingVersion::V1.
/// Act: read V1.name(), V1.tag(), and ClockEncodingVersion::from_tag(1_u8).
/// Assert: name equals "v1", tag equals 1_u8, and from_tag(1_u8) returns Ok(ClockEncodingVersion::V1).
#[test]
fn encoding_version_name_tag_and_from_tag_round_trip_v1() {
    // Arrange
    let version = ClockEncodingVersion::V1;

    // Act
    let spelling = version.name();
    let tag = version.tag();
    let decoded = ClockEncodingVersion::from_tag(1_u8);

    // Assert
    assert_eq!(spelling, "v1");
    assert_eq!(tag, 1_u8);
    assert_eq!(decoded, Ok(ClockEncodingVersion::V1));
} // encoding_version_name_tag_and_from_tag_round_trip_v1

/// Covers: XA-06@v3, BRANCH-ENCODING-VERSION-FROM-TAG-UNSUPPORTED
/// Contract: ClockEncodingVersion::from_tag refuses zero and unrecognized version framing bytes with UnsupportedEncodingVersion.
/// Arrange: table of unsupported version bytes (0_u8, 2_u8, 255_u8) paired with their expected UnsupportedEncodingVersion errors.
/// Act: invoke ClockEncodingVersion::from_tag on each unsupported byte.
/// Assert: each call returns Err(ClockDeclarationError::UnsupportedEncodingVersion { version_tag }).
#[test]
fn encoding_version_from_tag_refuses_zero_and_unretained_tags() {
    // Arrange
    let cases = [
        (
            "BRANCH-ENCODING-VERSION-FROM-TAG-UNSUPPORTED: zero byte",
            0_u8,
            ClockDeclarationError::UnsupportedEncodingVersion { version_tag: 0_u8 },
        ),
        (
            "BRANCH-ENCODING-VERSION-FROM-TAG-UNSUPPORTED: future v2 byte",
            2_u8,
            ClockDeclarationError::UnsupportedEncodingVersion { version_tag: 2_u8 },
        ),
        (
            "BRANCH-ENCODING-VERSION-FROM-TAG-UNSUPPORTED: max byte",
            u8::MAX,
            ClockDeclarationError::UnsupportedEncodingVersion {
                version_tag: 255_u8,
            },
        ),
    ];

    for (case_name, tag, expected_error) in cases {
        // Act
        let outcome = ClockEncodingVersion::from_tag(tag);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // encoding_version_from_tag_refuses_zero_and_unretained_tags

/// Covers: XA-06@v3, BRANCH-FRESHNESS-VERDICT-SPELLING, BRANCH-FRESHNESS-VERDICT-TAG, BRANCH-FRESHNESS-VERDICT-FROM-TAG-VALID
/// Contract: ClockFreshnessVerdict maps all three variants to distinct canonical spellings and 1..=3 framing tags that round-trip via from_tag.
/// Arrange: all three closed ClockFreshnessVerdict variants in declaration order.
/// Act: evaluate name(), tag(), and ClockFreshnessVerdict::from_tag(tag) across all three variants.
/// Assert: spellings and tags match their canonical literals, are pairwise distinct, and decode back to their originating variants.
#[test]
fn freshness_verdict_name_tag_and_from_tag_round_trip_all_variants() {
    // Arrange
    let verdicts = ALL_FRESHNESS_VERDICTS;

    // Act
    let spellings = verdicts.map(ClockFreshnessVerdict::name);
    let tags = verdicts.map(ClockFreshnessVerdict::tag);
    let decoded = tags.map(ClockFreshnessVerdict::from_tag);

    // Assert
    assert_eq!(
        spellings,
        [
            "fresh_within_window",
            "stale_past_window",
            "clock_regression_detected",
        ]
    );
    let unique_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(unique_spellings.len(), 3);
    assert_eq!(tags, [1_u8, 2_u8, 3_u8]);
    let unique_tags: BTreeSet<u8> = tags.into_iter().collect();
    assert_eq!(unique_tags.len(), 3);
    assert_eq!(
        decoded,
        [
            Ok(ClockFreshnessVerdict::FreshWithinWindow),
            Ok(ClockFreshnessVerdict::StalePastWindow),
            Ok(ClockFreshnessVerdict::ClockRegressionDetected),
        ]
    );
} // freshness_verdict_name_tag_and_from_tag_round_trip_all_variants

/// Covers: XA-06@v3, BRANCH-FRESHNESS-VERDICT-FROM-TAG-UNKNOWN
/// Contract: ClockFreshnessVerdict::from_tag refuses zero and out-of-range verdict tags with UnknownClockFreshnessVerdictTag.
/// Arrange: table of unrecognized verdict framing bytes (0_u8, 4_u8, 255_u8) paired with their expected errors.
/// Act: invoke ClockFreshnessVerdict::from_tag on each unrecognized byte.
/// Assert: each call returns Err(ClockDeclarationError::UnknownClockFreshnessVerdictTag { tag }).
#[test]
fn freshness_verdict_from_tag_refuses_zero_and_out_of_range_tags() {
    // Arrange
    let cases = [
        (
            "BRANCH-FRESHNESS-VERDICT-FROM-TAG-UNKNOWN: zero tag",
            0_u8,
            ClockDeclarationError::UnknownClockFreshnessVerdictTag { tag: 0_u8 },
        ),
        (
            "BRANCH-FRESHNESS-VERDICT-FROM-TAG-UNKNOWN: tag 4",
            4_u8,
            ClockDeclarationError::UnknownClockFreshnessVerdictTag { tag: 4_u8 },
        ),
        (
            "BRANCH-FRESHNESS-VERDICT-FROM-TAG-UNKNOWN: tag 255",
            u8::MAX,
            ClockDeclarationError::UnknownClockFreshnessVerdictTag { tag: 255_u8 },
        ),
    ];

    for (case_name, tag, expected_error) in cases {
        // Act
        let outcome = ClockFreshnessVerdict::from_tag(tag);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // freshness_verdict_from_tag_refuses_zero_and_out_of_range_tags

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier and form descriptor in declaration derives total Ord matching its ALL slice (and ascending u8 tag where present) and orders parameterized form descriptors deterministically in BTreeSet.
/// Arrange: ALL slices of ClockIdentifier, ClockOperationKind, ClockAuthorityScope, ClockEncodingVersion, and ClockFreshnessVerdict, plus distinct parameterized ClockRequestForm and ClockTimestampForm sequences.
/// Act: verify strict ascending Ord (and tag) windows across each ALL slice and collect reversed slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces canonical ascending order.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use super::interface::{ClockRequestForm, ClockTimestampForm};
    use super::mock::{
        FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_freshness_window_bounds,
        build_retry_backoff_bounds,
    };

    fn assert_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange
    let fb_low = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(10_000),
        stricter_local_cap_millis: Some(None),
    });
    let fb_high = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(60_000),
        stricter_local_cap_millis: Some(None),
    });
    let rb = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let request_forms = [
        ClockRequestForm::WallClockSample,
        ClockRequestForm::MonotonicSample,
        ClockRequestForm::FreshnessWindowCheck(fb_low),
        ClockRequestForm::FreshnessWindowCheck(fb_high),
        ClockRequestForm::RetryBackoffWait(rb),
    ];
    let timestamp_forms = [
        ClockTimestampForm::WallClock,
        ClockTimestampForm::Monotonic,
        ClockTimestampForm::FreshnessEvaluated(fb_low),
        ClockTimestampForm::FreshnessEvaluated(fb_high),
        ClockTimestampForm::RetryWindowCompleted(rb),
    ];

    // Act / Assert
    assert_ord(&ClockIdentifier::ALL);
    assert_ord(&ClockOperationKind::ALL);
    assert!(
        ClockOperationKind::ALL
            .windows(2)
            .all(|w| w[0].tag() < w[1].tag())
    );
    assert_ord(&ClockAuthorityScope::ALL);
    assert_ord(&ClockEncodingVersion::ALL);
    assert_ord(&ClockFreshnessVerdict::ALL);
    assert!(
        ClockFreshnessVerdict::ALL
            .windows(2)
            .all(|w| w[0].tag() < w[1].tag())
    );
    assert_ord(&request_forms);
    assert_ord(&timestamp_forms);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
