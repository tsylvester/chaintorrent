//! Unit tests proving outer `PartialEq` evaluation and secret-free canonical `std::fmt::Display` diagnostics on [`super::ClockError`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_fencing_token, build_observed_service_settlement, build_settlement_outcome_envelope,
};

use crate::declaration::{ClockDeclarationError, ClockIdentifier, ClockOperationKind};

use super::interface::{ClockDisposition, ClockErrorCause, ClockProductSlot, ClockRefusalDetail};
use super::mock::{
    ClockErrorConstructorParamsOverrides, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOCK-ERROR-EQ-DISPOSITION-MISMATCH, BRANCH-CLOCK-ERROR-EQ-CAUSE-EVALUATED
/// Contract: ClockError::eq rejects mismatched dispositions regardless of cause and delegates matching dispositions to ClockErrorCause::eq.
/// Arrange: table of ClockError pairs built via build_clock_error covering disposition mismatches and matching dispositions across refusal-detail and member-source causes.
/// Act: evaluate PartialEq (left == right) across every row.
/// Assert: each ClockError comparison equals its expected boolean outcome.
#[test]
fn clock_error_partial_eq_evaluates_disposition_before_cause_and_stops_at_opaque_member_boundary() {
    // Arrange
    let cases = [
        (
            "BRANCH-CLOCK-ERROR-EQ-DISPOSITION-MISMATCH: differing dispositions with identical refusal detail",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::LiveLeaseConflict,
                )),
            }),
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::LiveLeaseConflict,
                )),
            }),
            false,
        ),
        (
            "BRANCH-CLOCK-ERROR-EQ-DISPOSITION-MISMATCH: differing dispositions with member sources",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::from_member_error(
                    build_synthetic_clock_member_error(
                        SyntheticClockMemberErrorOverrides::default(),
                    ),
                )),
            }),
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                cause: Some(ClockErrorCause::from_member_error(
                    build_synthetic_clock_member_error(
                        SyntheticClockMemberErrorOverrides::default(),
                    ),
                )),
            }),
            false,
        ),
        (
            "BRANCH-CLOCK-ERROR-EQ-CAUSE-EVALUATED: matching disposition and matching refusal detail",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::UnselectedIdentifier {
                        identifier: ClockIdentifier::OsClock,
                    },
                )),
            }),
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::UnselectedIdentifier {
                        identifier: ClockIdentifier::OsClock,
                    },
                )),
            }),
            true,
        ),
        (
            "BRANCH-CLOCK-ERROR-EQ-CAUSE-EVALUATED: matching disposition and differing refusal details",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ClockProductSlot::RequestInput,
                    },
                )),
            }),
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ClockProductSlot::TimestampOutput,
                    },
                )),
            }),
            false,
        ),
        (
            "BRANCH-CLOCK-ERROR-EQ-CAUSE-EVALUATED: matching disposition and distinct opaque member sources",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::from_member_error(
                    build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                        operation: Some(ClockOperationKind::FreshnessWindowCheck),
                        diagnostic_code: Some(7_u32),
                    }),
                )),
            }),
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::from_member_error(
                    ClockDeclarationError::ZeroRetryDelay,
                )),
            }),
            true,
        ),
        (
            "BRANCH-CLOCK-ERROR-EQ-CAUSE-EVALUATED: matching disposition with member source versus refusal detail",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::from_member_error(
                    build_synthetic_clock_member_error(
                        SyntheticClockMemberErrorOverrides::default(),
                    ),
                )),
            }),
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::KeyPayloadMismatch,
                )),
            }),
            false,
        ),
    ];

    for (case_name, left_error, right_error, expected_equal) in cases {
        // Act
        let actual_equal = left_error == right_error;

        // Assert
        assert_eq!(actual_equal, expected_equal, "{case_name}");
    }
} // clock_error_partial_eq_evaluates_disposition_before_cause_and_stops_at_opaque_member_boundary

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOCK-ERROR-DISPLAY-MEMBER-SOURCE, BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL
/// Contract: ClockError::fmt renders secret-free diagnostics using canonical .name() spellings and envelope metadata across MemberSource and all six ClockRefusalDetail variants while omitting raw outcome payload bytes.
/// Arrange: table of member-sourced and refusal-detail ClockError fixtures built via build_clock_error, including a ReplayedFailure envelope carrying sentinel fact bytes.
/// Act: format each ClockError via std::fmt::Display (to_string()).
/// Assert: each formatted string equals its exact independent canonical diagnostic summary and omits raw outcome payload sentinel bytes.
#[test]
fn clock_error_display_renders_canonical_names_and_omits_raw_outcome_bytes() {
    // Arrange
    let cases = [
        (
            "BRANCH-CLOCK-ERROR-DISPLAY-MEMBER-SOURCE: PreEffectFailure member source",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::from_member_error(
                    build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                        operation: Some(ClockOperationKind::MonotonicSample),
                        diagnostic_code: Some(77_u32),
                    }),
                )),
            }),
            "clock error (pre_effect_failure): synthetic clock member error on monotonic_sample (code 77)",
        ),
        (
            "BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL: ReceiptFormRefusal RequestInput",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ClockProductSlot::RequestInput,
                    },
                )),
            }),
            "clock error (value_refusal, receipt_form_refusal): expected_slot=clock_request",
        ),
        (
            "BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL: ReceiptFormRefusal TimestampOutput",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ClockProductSlot::TimestampOutput,
                    },
                )),
            }),
            "clock error (value_refusal, receipt_form_refusal): expected_slot=clock_timestamp",
        ),
        (
            "BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL: UnselectedIdentifier OsClock",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::UnselectedIdentifier {
                        identifier: ClockIdentifier::OsClock,
                    },
                )),
            }),
            "clock error (value_refusal, unselected_identifier): identifier=os_clock",
        ),
        (
            "BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL: ReplayedFailure omits raw payload bytes",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::SettledPostEffectFailure),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::ReplayedFailure {
                        outcome: build_settlement_outcome_envelope(
                            SettlementOutcomeEnvelopeConstructorParamsOverrides {
                                fencing_token: Some(build_fencing_token(
                                    FencingTokenConstructorParamsOverrides {
                                        sequence: Some(9_u64),
                                    },
                                )),
                                settled_at_unix_millis: Some(1_700_000_099_000_u64),
                                payload: Some(SettlementOutcomePayload::ObservedSettlement(
                                    build_observed_service_settlement(
                                        ObservedServiceSettlementConstructorParamsOverrides {
                                            observed_fact_bytes: Some(
                                                b"RAW_OUTCOME_FACT_SENTINEL_BYTES".to_vec(),
                                            ),
                                            ..Default::default()
                                        },
                                    ),
                                )),
                                ..Default::default()
                            },
                        ),
                    },
                )),
            }),
            "clock error (settled_post_effect_failure, replayed_failure): record_version=v1, outcome_kind=observed_service_settlement, fencing_token=FencingToken(9), settled_at_unix_millis=1700000099000",
        ),
        (
            "BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL: LiveLeaseConflict",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::LiveLeaseConflict,
                )),
            }),
            "clock error (ambiguous_in_flight_failure, live_lease_conflict)",
        ),
        (
            "BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL: KeyPayloadMismatch",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::KeyPayloadMismatch,
                )),
            }),
            "clock error (value_refusal, key_payload_mismatch)",
        ),
        (
            "BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL: AlreadyClaimedSingleUseOutput",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::AlreadyClaimedSingleUseOutput,
                )),
            }),
            "clock error (value_refusal, already_claimed_single_use_output)",
        ),
    ];

    for (case_name, error, expected_display) in cases {
        // Act
        let rendered = error.to_string();

        // Assert
        assert_eq!(rendered, expected_display, "{case_name}");
        assert!(
            !rendered.contains("RAW_OUTCOME_FACT_SENTINEL_BYTES"),
            "{case_name}"
        );
    }
} // clock_error_display_renders_canonical_names_and_omits_raw_outcome_bytes
