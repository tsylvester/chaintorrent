//! Unit tests proving `CipherReplayedDisposition` closed-set spellings, ordering, and projections plus narrow lifecycle cause conversions (`CipherValueRefusalCause`, `CipherPreEffectCause`, `CipherSettledPostEffectCause`, `CipherAmbiguousInFlightCause`) for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::declaration::{CipherIdentifier, CipherInputSlot};

use super::{
    CipherAlignmentRefusalReason, CipherAmbiguousInFlightCause, CipherCause,
    CipherCounterOverflowReason, CipherDisposition, CipherPreEffectCause,
    CipherReceiptRefusalReason, CipherRefusalDetail, CipherReplayedDisposition,
    CipherSettledPostEffectCause, CipherValueRefusalCause, SampleCipherMemberError,
    SampleCipherMemberErrorOverrides, build_sample_cipher_member_error,
};

/// Covers: CR-01@v2, CR-07@v2, BRANCH-FROM-VALID-LIFECYCLE-CONSTRUCTION
/// Contract: CipherReplayedDisposition maps all three closed settled or pre-effect variants in ALL to distinct canonical snake-case spellings with zero numeric codes, renders self.name() in Display, projects matching CipherDisposition values via into_disposition and From, and orders strictly ascending in ALL order.
/// Arrange: expected canonical snake-case spelling array, expected CipherDisposition array, and reversed CipherReplayedDisposition::ALL collected into a BTreeSet.
/// Act: evaluate name(), to_string(), into_disposition(), CipherDisposition::from, pairwise Ord comparisons across ALL, and BTreeSet iteration order.
/// Assert: name() and Display match expected snake-case strings with zero ASCII digits, unique spellings equal ALL.len(), into_disposition() and CipherDisposition::from match expected CipherDisposition variants while omitting AmbiguousInFlightFailure, adjacent ALL pairs satisfy a < b, and BTreeSet reproduces ALL.
#[test]
fn cipher_replayed_disposition_exposes_distinct_spellings_display_into_disposition_and_strict_order()
 {
    // Arrange
    let expected_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
    ];
    let expected_dispositions = [
        CipherDisposition::ValueRefusal,
        CipherDisposition::PreEffectFailure,
        CipherDisposition::SettledPostEffectFailure,
    ];

    // Act
    let actual_names = CipherReplayedDisposition::ALL.map(CipherReplayedDisposition::name);
    let actual_displays = CipherReplayedDisposition::ALL.map(|item| item.to_string());
    let actual_into_dispositions =
        CipherReplayedDisposition::ALL.map(CipherReplayedDisposition::into_disposition);
    let actual_from_dispositions = CipherReplayedDisposition::ALL.map(CipherDisposition::from);
    let ordered: Vec<CipherReplayedDisposition> = CipherReplayedDisposition::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(actual_names, expected_names);
    assert_eq!(
        actual_displays
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        expected_names
    );
    assert_eq!(
        actual_names.into_iter().collect::<BTreeSet<_>>().len(),
        CipherReplayedDisposition::ALL.len()
    );
    assert!(
        actual_names
            .iter()
            .all(|spelling| !spelling.chars().any(|ch| ch.is_ascii_digit()))
    );
    assert_eq!(actual_into_dispositions, expected_dispositions);
    assert_eq!(actual_from_dispositions, expected_dispositions);
    assert!(!actual_into_dispositions.contains(&CipherDisposition::AmbiguousInFlightFailure));
    assert!(
        CipherReplayedDisposition::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(ordered.as_slice(), &CipherReplayedDisposition::ALL);
} // cipher_replayed_disposition_exposes_distinct_spellings_display_into_disposition_and_strict_order

/// Covers: CR-01@v2, CR-07@v2, BRANCH-FROM-VALID-LIFECYCLE-CONSTRUCTION
/// Contract: CipherValueRefusalCause, CipherPreEffectCause, CipherSettledPostEffectCause, and CipherAmbiguousInFlightCause project every closed arm onto its exact CipherCause via into_cause and From while preserving opaque member error downcasting on MemberSource.
/// Arrange: sample member error fixtures and every closed variant of CipherValueRefusalCause (6), CipherPreEffectCause (7), CipherSettledPostEffectCause (2), and CipherAmbiguousInFlightCause (2) paired with expected CipherCause values.
/// Act: convert each narrow lifecycle cause through into_cause() and CipherCause::from and downcast MemberSource arms to SampleCipherMemberError.
/// Assert: every converted CipherCause equals its expected CipherCause and admits its governing CipherDisposition, and every MemberSource conversion downcasts to its exact SampleCipherMemberError.
#[test]
fn narrow_lifecycle_causes_convert_into_expected_cipher_causes_and_preserve_member_downcast() {
    // Arrange
    let receipt_reason =
        CipherReceiptRefusalReason::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let overflow_reason = CipherCounterOverflowReason::CheckedArithmeticOverflow;
    let alignment_reason = CipherAlignmentRefusalReason::EmptySlicePayload;

    let value_member_sample = build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
        failure_sequence: Some(11),
    });
    let pre_member_sample = build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
        failure_sequence: Some(22),
    });
    let settled_member_sample =
        build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
            failure_sequence: Some(33),
        });
    let ambiguous_member_sample =
        build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
            failure_sequence: Some(44),
        });

    let value_cases = [
        (
            "value_member_source",
            CipherValueRefusalCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(value_member_sample),
            },
            CipherCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(value_member_sample),
            },
            Some(value_member_sample),
        ),
        (
            "value_receipt_form_refusal",
            CipherValueRefusalCause::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGroupKey,
                reason: receipt_reason.clone(),
            },
            CipherCause::FamilyRefusal(CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGroupKey,
                reason: receipt_reason.clone(),
            }),
            None,
        ),
        (
            "value_counter_overflow",
            CipherValueRefusalCause::CounterOverflow {
                reason: overflow_reason,
            },
            CipherCause::FamilyRefusal(CipherRefusalDetail::CounterOverflow {
                reason: overflow_reason,
            }),
            None,
        ),
        (
            "value_alignment_refusal",
            CipherValueRefusalCause::AlignmentRefusal {
                reason: alignment_reason,
            },
            CipherCause::FamilyRefusal(CipherRefusalDetail::AlignmentRefusal {
                reason: alignment_reason,
            }),
            None,
        ),
        (
            "value_unselected_identifier",
            CipherValueRefusalCause::UnselectedIdentifier {
                identifier: CipherIdentifier::Aes256Ctr,
            },
            CipherCause::FamilyRefusal(CipherRefusalDetail::UnselectedIdentifier {
                identifier: CipherIdentifier::Aes256Ctr,
            }),
            None,
        ),
        (
            "value_key_payload_mismatch",
            CipherValueRefusalCause::KeyPayloadMismatch,
            CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch),
            None,
        ),
    ];

    let pre_cases = [
        (
            "pre_member_source",
            CipherPreEffectCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(pre_member_sample),
            },
            CipherCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(pre_member_sample),
            },
            Some(pre_member_sample),
        ),
        (
            "pre_receipt_form_refusal",
            CipherPreEffectCause::ReceiptFormRefusal {
                slot: CipherInputSlot::InputSlice,
                reason: receipt_reason.clone(),
            },
            CipherCause::FamilyRefusal(CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InputSlice,
                reason: receipt_reason,
            }),
            None,
        ),
        (
            "pre_counter_overflow",
            CipherPreEffectCause::CounterOverflow {
                reason: overflow_reason,
            },
            CipherCause::FamilyRefusal(CipherRefusalDetail::CounterOverflow {
                reason: overflow_reason,
            }),
            None,
        ),
        (
            "pre_alignment_refusal",
            CipherPreEffectCause::AlignmentRefusal {
                reason: alignment_reason,
            },
            CipherCause::FamilyRefusal(CipherRefusalDetail::AlignmentRefusal {
                reason: alignment_reason,
            }),
            None,
        ),
        (
            "pre_unselected_identifier",
            CipherPreEffectCause::UnselectedIdentifier {
                identifier: CipherIdentifier::Aes256Ctr,
            },
            CipherCause::FamilyRefusal(CipherRefusalDetail::UnselectedIdentifier {
                identifier: CipherIdentifier::Aes256Ctr,
            }),
            None,
        ),
        (
            "pre_key_payload_mismatch",
            CipherPreEffectCause::KeyPayloadMismatch,
            CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch),
            None,
        ),
        (
            "pre_live_lease_conflict",
            CipherPreEffectCause::LiveLeaseConflict,
            CipherCause::FamilyRefusal(CipherRefusalDetail::LiveLeaseConflict),
            None,
        ),
    ];

    // Act
    let evaluated_value: Vec<_> = value_cases
        .into_iter()
        .map(|(case_name, narrow, expected, expected_sample)| {
            (case_name, narrow.into_cause(), expected, expected_sample)
        })
        .collect();
    let value_via_from = CipherCause::from(CipherValueRefusalCause::KeyPayloadMismatch);

    let evaluated_pre: Vec<_> = pre_cases
        .into_iter()
        .map(|(case_name, narrow, expected, expected_sample)| {
            (
                case_name,
                CipherCause::from(narrow),
                expected,
                expected_sample,
            )
        })
        .collect();
    let pre_via_into = CipherPreEffectCause::LiveLeaseConflict.into_cause();

    let settled_member = CipherSettledPostEffectCause::MemberSource {
        member_identifier: CipherIdentifier::Aes256Ctr,
        source: Box::new(settled_member_sample),
    }
    .into_cause();
    let settled_claimed =
        CipherCause::from(CipherSettledPostEffectCause::AlreadyClaimedSingleUseOutput);

    let ambiguous_member = CipherCause::from(CipherAmbiguousInFlightCause::MemberSource {
        member_identifier: CipherIdentifier::Aes256Ctr,
        source: Box::new(ambiguous_member_sample),
    });
    let ambiguous_lease = CipherAmbiguousInFlightCause::LiveLeaseConflict.into_cause();

    // Assert
    for (case_name, actual, expected, expected_sample) in evaluated_value {
        assert_eq!(actual, expected, "case {case_name}");
        assert!(
            actual.admits_disposition(CipherDisposition::ValueRefusal),
            "ValueRefusal admission for {case_name}"
        );
        assert_eq!(
            actual
                .downcast_member_source_ref::<SampleCipherMemberError>()
                .copied(),
            expected_sample,
            "downcast for {case_name}"
        );
    }
    assert_eq!(
        value_via_from,
        CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch)
    );

    for (case_name, actual, expected, expected_sample) in evaluated_pre {
        assert_eq!(actual, expected, "case {case_name}");
        assert!(
            actual.admits_disposition(CipherDisposition::PreEffectFailure),
            "PreEffectFailure admission for {case_name}"
        );
        assert_eq!(
            actual
                .downcast_member_source_ref::<SampleCipherMemberError>()
                .copied(),
            expected_sample,
            "downcast for {case_name}"
        );
    }
    assert_eq!(
        pre_via_into,
        CipherCause::FamilyRefusal(CipherRefusalDetail::LiveLeaseConflict)
    );

    assert_eq!(
        settled_member,
        CipherCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(settled_member_sample),
        }
    );
    assert_eq!(
        settled_member
            .downcast_member_source_ref::<SampleCipherMemberError>()
            .copied(),
        Some(settled_member_sample)
    );
    assert!(settled_member.admits_disposition(CipherDisposition::SettledPostEffectFailure));
    assert_eq!(
        settled_claimed,
        CipherCause::FamilyRefusal(CipherRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(settled_claimed.admits_disposition(CipherDisposition::SettledPostEffectFailure));

    assert_eq!(
        ambiguous_member,
        CipherCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(ambiguous_member_sample),
        }
    );
    assert_eq!(
        ambiguous_member
            .downcast_member_source_ref::<SampleCipherMemberError>()
            .copied(),
        Some(ambiguous_member_sample)
    );
    assert!(ambiguous_member.admits_disposition(CipherDisposition::AmbiguousInFlightFailure));
    assert_eq!(
        ambiguous_lease,
        CipherCause::FamilyRefusal(CipherRefusalDetail::LiveLeaseConflict)
    );
    assert!(ambiguous_lease.admits_disposition(CipherDisposition::AmbiguousInFlightFailure));
} // narrow_lifecycle_causes_convert_into_expected_cipher_causes_and_preserve_member_downcast
