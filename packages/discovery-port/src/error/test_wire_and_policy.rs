//! Unit tests proving nonzero `u8` wire codes, boundary wire-code admissions, and non-authoritative failure-disposition policies for [`super`].

use super::{
    DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryErrorCauseKind,
    DiscoveryErrorDomain, DiscoveryErrorIdentifierAdmissionError, DiscoveryRefusalKind,
};

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-WIRE-CODE
/// Contract: wire_code() maps every variant across all five closed identifier enums to its distinct nonzero u8 code starting at 1_u8 in declaration order.
/// Arrange: ALL slices of DiscoveryErrorDomain, DiscoveryDisposition, DiscoveryAggregationFailurePolicy, DiscoveryErrorCauseKind, and DiscoveryRefusalKind.
/// Act: project wire_code() across each ALL slice.
/// Assert: wire codes equal 1..=5, 1..=4, 1..=2, 1..=3, and 1..=15 respectively with zero 0_u8 codes.
#[test]
fn closed_identifiers_map_every_variant_to_distinct_nonzero_wire_codes() {
    // Arrange
    let domain_all = DiscoveryErrorDomain::ALL;
    let disposition_all = DiscoveryDisposition::ALL;
    let policy_all = DiscoveryAggregationFailurePolicy::ALL;
    let cause_all = DiscoveryErrorCauseKind::ALL;
    let refusal_all = DiscoveryRefusalKind::ALL;

    // Act
    let domain_codes = domain_all.map(DiscoveryErrorDomain::wire_code);
    let disposition_codes = disposition_all.map(DiscoveryDisposition::wire_code);
    let policy_codes = policy_all.map(DiscoveryAggregationFailurePolicy::wire_code);
    let cause_codes = cause_all.map(DiscoveryErrorCauseKind::wire_code);
    let refusal_codes = refusal_all.map(DiscoveryRefusalKind::wire_code);

    // Assert
    assert_eq!(domain_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
    assert_eq!(disposition_codes, [1_u8, 2_u8, 3_u8, 4_u8]);
    assert_eq!(policy_codes, [1_u8, 2_u8]);
    assert_eq!(cause_codes, [1_u8, 2_u8, 3_u8]);
    assert_eq!(
        refusal_codes,
        [
            1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8, 8_u8, 9_u8, 10_u8, 11_u8, 12_u8, 13_u8,
            14_u8, 15_u8,
        ]
    );
} // closed_identifiers_map_every_variant_to_distinct_nonzero_wire_codes

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8> admit every nonzero wire code 1_u8..=N_u8 across all five closed identifier enums.
/// Arrange: independent (wire_code, expected_variant) pairs for each of the five closed identifier enums.
/// Act: admit each wire code through try_from_wire_code and TryFrom<u8>.
/// Assert: every call returns Ok(expected_variant).
#[test]
fn closed_identifiers_admit_every_known_nonzero_wire_code() {
    // Arrange
    let domain_cases = [
        (1_u8, DiscoveryErrorDomain::Domain),
        (2_u8, DiscoveryErrorDomain::Disposition),
        (3_u8, DiscoveryErrorDomain::AggregationFailurePolicy),
        (4_u8, DiscoveryErrorDomain::CauseKind),
        (5_u8, DiscoveryErrorDomain::RefusalKind),
    ];
    let disposition_cases = [
        (1_u8, DiscoveryDisposition::ValueRefusal),
        (2_u8, DiscoveryDisposition::PreEffectFailure),
        (3_u8, DiscoveryDisposition::SettledPostEffectFailure),
        (4_u8, DiscoveryDisposition::AmbiguousInFlightFailure),
    ];

    // Act
    let refusal_first = DiscoveryRefusalKind::try_from_wire_code(1_u8);
    let refusal_last = DiscoveryRefusalKind::try_from(15_u8);

    // Assert
    assert_eq!(refusal_first, Ok(DiscoveryRefusalKind::ReceiptFormRefusal));
    assert_eq!(
        refusal_last,
        Ok(DiscoveryRefusalKind::DisallowedCandidatePeerEndpoint)
    );
    for (code, expected) in domain_cases {
        assert_eq!(DiscoveryErrorDomain::try_from_wire_code(code), Ok(expected));
        assert_eq!(DiscoveryErrorDomain::try_from(code), Ok(expected));
    }
    for (code, expected) in disposition_cases {
        assert_eq!(DiscoveryDisposition::try_from_wire_code(code), Ok(expected));
        assert_eq!(DiscoveryDisposition::try_from(code), Ok(expected));
    }
    for (code, expected) in [
        (
            1_u8,
            DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource,
        ),
        (
            2_u8,
            DiscoveryAggregationFailurePolicy::AbortStageImmediately,
        ),
    ] {
        assert_eq!(
            DiscoveryAggregationFailurePolicy::try_from_wire_code(code),
            Ok(expected)
        );
        assert_eq!(
            DiscoveryAggregationFailurePolicy::try_from(code),
            Ok(expected)
        );
    }
    for (code, expected) in [
        (1_u8, DiscoveryErrorCauseKind::OpaqueMemberSource),
        (2_u8, DiscoveryErrorCauseKind::FamilyRefusalDetail),
        (
            3_u8,
            DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources,
        ),
    ] {
        assert_eq!(
            DiscoveryErrorCauseKind::try_from_wire_code(code),
            Ok(expected)
        );
        assert_eq!(DiscoveryErrorCauseKind::try_from(code), Ok(expected));
    }
    for (index, expected) in DiscoveryRefusalKind::ALL.into_iter().enumerate() {
        let code = u8::try_from(index + 1).expect("1..=15 fits in u8");
        assert_eq!(DiscoveryRefusalKind::try_from_wire_code(code), Ok(expected));
        assert_eq!(DiscoveryRefusalKind::try_from(code), Ok(expected));
    }
} // closed_identifiers_admit_every_known_nonzero_wire_code

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8> refuse 0_u8 sentinel and out-of-range wire codes across all five closed identifier enums with DiscoveryErrorIdentifierAdmissionError::WireCode.
/// Arrange: zero sentinel 0_u8 and out-of-range codes (6_u8, 5_u8, 3_u8, 4_u8, 16_u8, u8::MAX) across all five identifier enums.
/// Act: attempt boundary admission via try_from_wire_code and TryFrom<u8>.
/// Assert: every call returns Err(DiscoveryErrorIdentifierAdmissionError::WireCode { domain, wire_code }).
#[test]
fn closed_identifiers_refuse_zero_and_out_of_range_wire_codes_fail_closed() {
    // Arrange
    let zero = 0_u8;

    // Act
    let domain_zero = DiscoveryErrorDomain::try_from_wire_code(zero);
    let domain_high = DiscoveryErrorDomain::try_from(6_u8);
    let disp_zero = DiscoveryDisposition::try_from_wire_code(zero);
    let disp_high = DiscoveryDisposition::try_from(5_u8);
    let policy_zero = DiscoveryAggregationFailurePolicy::try_from_wire_code(zero);
    let policy_high = DiscoveryAggregationFailurePolicy::try_from(3_u8);
    let cause_zero = DiscoveryErrorCauseKind::try_from_wire_code(zero);
    let cause_high = DiscoveryErrorCauseKind::try_from(4_u8);
    let refusal_zero = DiscoveryRefusalKind::try_from_wire_code(zero);
    let refusal_high = DiscoveryRefusalKind::try_from(16_u8);
    let refusal_max = DiscoveryRefusalKind::try_from_wire_code(u8::MAX);

    // Assert
    assert_eq!(
        domain_zero,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_high,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::Domain,
            wire_code: 6_u8,
        })
    );
    assert_eq!(
        disp_zero,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::Disposition,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        disp_high,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::Disposition,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        policy_zero,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::AggregationFailurePolicy,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        policy_high,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::AggregationFailurePolicy,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        cause_zero,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::CauseKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        cause_high,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::CauseKind,
            wire_code: 4_u8,
        })
    );
    assert_eq!(
        refusal_zero,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::RefusalKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        refusal_high,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::RefusalKind,
            wire_code: 16_u8,
        })
    );
    assert_eq!(
        refusal_max,
        Err(DiscoveryErrorIdentifierAdmissionError::WireCode {
            domain: DiscoveryErrorDomain::RefusalKind,
            wire_code: u8::MAX,
        })
    );
} // closed_identifiers_refuse_zero_and_out_of_range_wire_codes_fail_closed

/// Covers: SW-02@v2, BRANCH-DISPOSITION-ISOLATE-NON-AUTHORITATIVE
/// Contract: DiscoveryDisposition::ValueRefusal and DiscoveryDisposition::PreEffectFailure classify as IsolateNonAuthoritativeSource so sibling discovery sources continue.
/// Arrange: DiscoveryDisposition::ValueRefusal and DiscoveryDisposition::PreEffectFailure.
/// Act: evaluate aggregation_policy() on both dispositions.
/// Assert: both return DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource.
#[test]
fn value_refusal_and_pre_effect_failure_isolate_non_authoritative_sources() {
    // Arrange
    let value_refusal = DiscoveryDisposition::ValueRefusal;
    let pre_effect = DiscoveryDisposition::PreEffectFailure;

    // Act
    let value_policy = value_refusal.aggregation_policy();
    let pre_effect_policy = pre_effect.aggregation_policy();

    // Assert
    assert_eq!(
        value_policy,
        DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
    );
    assert_eq!(
        pre_effect_policy,
        DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
    );
} // value_refusal_and_pre_effect_failure_isolate_non_authoritative_sources

/// Covers: SW-02@v2, BRANCH-DISPOSITION-ABORT-STAGE-IMMEDIATELY
/// Contract: DiscoveryDisposition::SettledPostEffectFailure and DiscoveryDisposition::AmbiguousInFlightFailure classify as AbortStageImmediately so post-effect and ambiguous failures never mask fail-closed stage aborts.
/// Arrange: DiscoveryDisposition::SettledPostEffectFailure and DiscoveryDisposition::AmbiguousInFlightFailure.
/// Act: evaluate aggregation_policy() on both dispositions.
/// Assert: both return DiscoveryAggregationFailurePolicy::AbortStageImmediately.
#[test]
fn settled_post_effect_and_ambiguous_in_flight_failures_abort_stage_immediately() {
    // Arrange
    let settled = DiscoveryDisposition::SettledPostEffectFailure;
    let ambiguous = DiscoveryDisposition::AmbiguousInFlightFailure;

    // Act
    let settled_policy = settled.aggregation_policy();
    let ambiguous_policy = ambiguous.aggregation_policy();

    // Assert
    assert_eq!(
        settled_policy,
        DiscoveryAggregationFailurePolicy::AbortStageImmediately
    );
    assert_eq!(
        ambiguous_policy,
        DiscoveryAggregationFailurePolicy::AbortStageImmediately
    );
} // settled_post_effect_and_ambiguous_in_flight_failures_abort_stage_immediately
