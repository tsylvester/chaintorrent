//! Unit tests proving settlement outcome identifiers, [`SettledOutputSlot`], [`ObservedServiceSettlement`], and [`ObservedSettlementOutcome`] branches of [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    IdempotencyPrimitiveError, MAX_OBSERVED_FACT_BYTE_LENGTH, MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
    ObservedServiceSettlement, ObservedSettlementFactKind, ObservedSettlementOutcome,
    OutputSlotCustodyMode, SettledOutputSlot, SettlementOutcomeKind,
    SettlementOutcomeRecordVersion,
};
use super::mock::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    SettledOutputSlotConstructorParamsOverrides, build_fencing_token,
    build_observed_service_settlement, build_observed_service_settlement_constructor_params,
    build_observed_settlement_outcome, build_observed_settlement_outcome_constructor_params,
    build_settled_output_slot_constructor_params,
};

/// Covers: XA-03@v3, BRANCH-OUTCOME-KIND-SPELLING, BRANCH-OUTCOME-KIND-TAG, BRANCH-OUTCOME-KIND-FROM-TAG-VALID, BRANCH-OUTCOME-KIND-FROM-TAG-UNKNOWN
/// Contract: SettlementOutcomeKind maps its two closed variants to canonical spellings and tags 1..=2 and refuses unknown tags.
/// Arrange: OutputProducts and ObservedServiceSettlement plus out-of-range tags 0_u8, 3_u8, and u8::MAX.
/// Act: evaluate name(), tag(), valid from_tag(), and invalid from_tag().
/// Assert: spellings and tags are distinct and canonical, valid tags round-trip, and invalid tags return Err(UnknownSettlementOutcomeKindTag).
#[test]
fn settlement_outcome_kind_name_tag_and_from_tag_cover_all_branches() {
    // Arrange
    let variants = [
        SettlementOutcomeKind::OutputProducts,
        SettlementOutcomeKind::ObservedServiceSettlement,
    ];
    let invalid_tags = [0_u8, 3_u8, u8::MAX];

    // Act
    let spellings = variants.map(SettlementOutcomeKind::name);
    let tags = variants.map(SettlementOutcomeKind::tag);
    let decoded = tags.map(SettlementOutcomeKind::from_tag);
    let invalid_outcomes = invalid_tags.map(SettlementOutcomeKind::from_tag);

    // Assert
    assert_eq!(
        spellings,
        ["output_products", "observed_service_settlement"]
    );
    let unique_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(unique_spellings.len(), 2);
    assert_eq!(tags, [1_u8, 2_u8]);
    let unique_tags: BTreeSet<u8> = tags.into_iter().collect();
    assert_eq!(unique_tags.len(), 2);
    assert_eq!(
        decoded,
        [
            Ok(SettlementOutcomeKind::OutputProducts),
            Ok(SettlementOutcomeKind::ObservedServiceSettlement),
        ]
    );
    assert_eq!(
        invalid_outcomes,
        [
            Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeKindTag { tag: 0_u8 }),
            Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeKindTag { tag: 3_u8 }),
            Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeKindTag { tag: 255_u8 }),
        ]
    );
} // settlement_outcome_kind_name_tag_and_from_tag_cover_all_branches

/// Covers: XA-03@v3, BRANCH-CUSTODY-MODE-SPELLING, BRANCH-CUSTODY-MODE-TAG, BRANCH-CUSTODY-MODE-FROM-TAG-VALID, BRANCH-CUSTODY-MODE-FROM-TAG-UNKNOWN, BRANCH-CUSTODY-MODE-SINGLE-USE-TRUE, BRANCH-CUSTODY-MODE-SINGLE-USE-FALSE, BRANCH-CUSTODY-MODE-ENCRYPTED-TRUE, BRANCH-CUSTODY-MODE-ENCRYPTED-FALSE
/// Contract: OutputSlotCustodyMode maps its four variants to canonical spellings, tags 1..=4, single-use flags, and at-rest encryption flags, refusing unknown tags.
/// Arrange: all four closed OutputSlotCustodyMode variants and invalid tags 0_u8, 5_u8, and u8::MAX.
/// Act: evaluate name(), tag(), from_tag(), is_single_use(), and is_encrypted_at_rest().
/// Assert: spellings and tags are distinct, round-trips match, boolean classifiers match exact custody semantics, and unknown tags fail with UnknownOutputSlotCustodyModeTag.
#[test]
fn output_slot_custody_mode_name_tag_from_tag_and_classifiers_cover_all_branches() {
    // Arrange
    let variants = [
        OutputSlotCustodyMode::PublicMultiUse,
        OutputSlotCustodyMode::EncryptedMultiUse,
        OutputSlotCustodyMode::PublicSingleUseClaimOnce,
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
    ];
    let invalid_tags = [0_u8, 5_u8, u8::MAX];

    // Act
    let spellings = variants.map(OutputSlotCustodyMode::name);
    let tags = variants.map(OutputSlotCustodyMode::tag);
    let decoded = tags.map(OutputSlotCustodyMode::from_tag);
    let single_use_flags = variants.map(OutputSlotCustodyMode::is_single_use);
    let encrypted_flags = variants.map(OutputSlotCustodyMode::is_encrypted_at_rest);
    let invalid_outcomes = invalid_tags.map(OutputSlotCustodyMode::from_tag);

    // Assert
    assert_eq!(
        spellings,
        [
            "public_multi_use",
            "encrypted_multi_use",
            "public_single_use_claim_once",
            "encrypted_single_use_claim_once",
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
            Ok(OutputSlotCustodyMode::PublicMultiUse),
            Ok(OutputSlotCustodyMode::EncryptedMultiUse),
            Ok(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
            Ok(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
        ]
    );
    assert_eq!(single_use_flags, [false, false, true, true]);
    assert_eq!(encrypted_flags, [false, true, false, true]);
    assert_eq!(
        invalid_outcomes,
        [
            Err(IdempotencyPrimitiveError::UnknownOutputSlotCustodyModeTag { tag: 0_u8 }),
            Err(IdempotencyPrimitiveError::UnknownOutputSlotCustodyModeTag { tag: 5_u8 }),
            Err(IdempotencyPrimitiveError::UnknownOutputSlotCustodyModeTag { tag: 255_u8 }),
        ]
    );
} // output_slot_custody_mode_name_tag_from_tag_and_classifiers_cover_all_branches

/// Covers: XA-03@v3, BRANCH-OBSERVED-FACT-KIND-SPELLING, BRANCH-OBSERVED-FACT-KIND-TAG, BRANCH-OBSERVED-FACT-KIND-FROM-TAG-VALID, BRANCH-OBSERVED-FACT-KIND-FROM-TAG-UNKNOWN
/// Contract: ObservedSettlementFactKind maps its four closed variants to canonical spellings and tags 1..=4 and refuses unknown tags.
/// Arrange: all four ObservedSettlementFactKind variants and invalid tags 0_u8, 5_u8, and u8::MAX.
/// Act: evaluate name(), tag(), valid from_tag(), and invalid from_tag().
/// Assert: spellings and tags are distinct, valid tags round-trip, and invalid tags return Err(UnknownObservedSettlementFactKindTag).
#[test]
fn observed_settlement_fact_kind_name_tag_and_from_tag_cover_all_branches() {
    // Arrange
    let variants = [
        ObservedSettlementFactKind::NoEffectObserved,
        ObservedSettlementFactKind::CounterpartyStateOccupied,
        ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
        ObservedSettlementFactKind::RevertedOnServiceState,
    ];
    let invalid_tags = [0_u8, 5_u8, u8::MAX];

    // Act
    let spellings = variants.map(ObservedSettlementFactKind::name);
    let tags = variants.map(ObservedSettlementFactKind::tag);
    let decoded = tags.map(ObservedSettlementFactKind::from_tag);
    let invalid_outcomes = invalid_tags.map(ObservedSettlementFactKind::from_tag);

    // Assert
    assert_eq!(
        spellings,
        [
            "no_effect_observed",
            "counterparty_state_occupied",
            "deadline_elapsed_unfulfilled",
            "reverted_on_service_state",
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
            Ok(ObservedSettlementFactKind::NoEffectObserved),
            Ok(ObservedSettlementFactKind::CounterpartyStateOccupied),
            Ok(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
            Ok(ObservedSettlementFactKind::RevertedOnServiceState),
        ]
    );
    assert_eq!(
        invalid_outcomes,
        [
            Err(IdempotencyPrimitiveError::UnknownObservedSettlementFactKindTag { tag: 0_u8 }),
            Err(IdempotencyPrimitiveError::UnknownObservedSettlementFactKindTag { tag: 5_u8 }),
            Err(IdempotencyPrimitiveError::UnknownObservedSettlementFactKindTag { tag: 255_u8 }),
        ]
    );
} // observed_settlement_fact_kind_name_tag_and_from_tag_cover_all_branches

/// Covers: XA-03@v3, BRANCH-OUTPUT-SLOT-TRY-NEW-EMPTY, BRANCH-OUTPUT-SLOT-TRY-NEW-EXCEEDS-MAXIMUM
/// Contract: SettledOutputSlot::try_new refuses empty payloads and payloads exceeding MAX_OUTCOME_PAYLOAD_BYTE_LENGTH.
/// Arrange: one SettledOutputSlotConstructorParams with empty encoded_bytes and one with MAX_OUTCOME_PAYLOAD_BYTE_LENGTH + 1 bytes.
/// Act: invoke SettledOutputSlot::try_new on both parameter structs.
/// Assert: empty fails with EmptyOutcomePayload and oversized fails with OutcomePayloadExceedsMaximum.
#[test]
fn settled_output_slot_try_new_refuses_empty_and_oversized_payloads() {
    // Arrange
    let empty_params =
        build_settled_output_slot_constructor_params(SettledOutputSlotConstructorParamsOverrides {
            encoded_bytes: Some(Vec::new()),
            ..Default::default()
        });
    let oversized_params =
        build_settled_output_slot_constructor_params(SettledOutputSlotConstructorParamsOverrides {
            encoded_bytes: Some(vec![0xAB_u8; MAX_OUTCOME_PAYLOAD_BYTE_LENGTH + 1]),
            ..Default::default()
        });

    // Act
    let empty_outcome = SettledOutputSlot::try_new(empty_params);
    let oversized_outcome = SettledOutputSlot::try_new(oversized_params);

    // Assert
    assert_eq!(
        empty_outcome,
        Err(IdempotencyPrimitiveError::EmptyOutcomePayload)
    );
    assert_eq!(
        oversized_outcome,
        Err(IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
            actual_byte_length: 16_777_217,
            max_byte_length: 16_777_216,
        })
    );
} // settled_output_slot_try_new_refuses_empty_and_oversized_payloads

/// Covers: XA-03@v3, BRANCH-OUTPUT-SLOT-TRY-NEW-VALID, BRANCH-OUTPUT-SLOT-INSPECT-INDEX, BRANCH-OUTPUT-SLOT-INSPECT-CUSTODY-MODE, BRANCH-OUTPUT-SLOT-INSPECT-BYTES
/// Contract: SettledOutputSlot::try_new moves valid bounded payload bytes into SettledOutputSlot and exposes slot_index, custody_mode, and encoded_bytes.
/// Arrange: SettledOutputSlotConstructorParams at slot_index 3, EncryptedSingleUseClaimOnce, and ciphertext bytes b"ciphertext-slot-3".
/// Act: construct SettledOutputSlot via try_new and inspect all three accessors.
/// Assert: slot_index() equals 3_u16, custody_mode() equals EncryptedSingleUseClaimOnce, and encoded_bytes() equals b"ciphertext-slot-3".
#[test]
fn settled_output_slot_try_new_admits_bounded_payload_and_exposes_accessors() {
    // Arrange
    let params =
        build_settled_output_slot_constructor_params(SettledOutputSlotConstructorParamsOverrides {
            slot_index: Some(3_u16),
            custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
            encoded_bytes: Some(b"ciphertext-slot-3".to_vec()),
        });

    // Act
    let slot = SettledOutputSlot::try_new(params).expect("non-empty bounded payload is admitted");

    // Assert
    assert_eq!(slot.slot_index(), 3_u16);
    assert_eq!(
        slot.custody_mode(),
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
    );
    assert_eq!(slot.encoded_bytes(), b"ciphertext-slot-3");
} // settled_output_slot_try_new_admits_bounded_payload_and_exposes_accessors

/// Covers: XA-03@v3, BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-ZERO-TIMESTAMP, BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-EXCEEDS-MAXIMUM
/// Contract: ObservedServiceSettlement::try_new refuses zero observation timestamps and fact slices exceeding MAX_OBSERVED_FACT_BYTE_LENGTH.
/// Arrange: one ObservedServiceSettlementConstructorParams with observed_at_unix_millis 0 and one with MAX_OBSERVED_FACT_BYTE_LENGTH + 1 bytes.
/// Act: invoke ObservedServiceSettlement::try_new on both parameter structs.
/// Assert: zero timestamp fails with ZeroObservationTimestamp and oversized fact fails with ObservedFactExceedsMaximum.
#[test]
fn observed_service_settlement_try_new_refuses_zero_timestamp_and_oversized_fact() {
    // Arrange
    let zero_ts_params = build_observed_service_settlement_constructor_params(
        ObservedServiceSettlementConstructorParamsOverrides {
            observed_at_unix_millis: Some(0_u64),
            ..Default::default()
        },
    );
    let oversized_params = build_observed_service_settlement_constructor_params(
        ObservedServiceSettlementConstructorParamsOverrides {
            observed_fact_bytes: Some(vec![0xCD_u8; MAX_OBSERVED_FACT_BYTE_LENGTH + 1]),
            ..Default::default()
        },
    );

    // Act
    let zero_ts_outcome = ObservedServiceSettlement::try_new(zero_ts_params);
    let oversized_outcome = ObservedServiceSettlement::try_new(oversized_params);

    // Assert
    assert_eq!(
        zero_ts_outcome,
        Err(IdempotencyPrimitiveError::ZeroObservationTimestamp)
    );
    assert_eq!(
        oversized_outcome,
        Err(IdempotencyPrimitiveError::ObservedFactExceedsMaximum {
            actual_byte_length: 65_537,
            max_byte_length: 65_536,
        })
    );
} // observed_service_settlement_try_new_refuses_zero_timestamp_and_oversized_fact

/// Covers: XA-03@v3, BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-VALID, BRANCH-OBSERVED-SETTLEMENT-INSPECT-FACT-KIND, BRANCH-OBSERVED-SETTLEMENT-INSPECT-TIMESTAMP, BRANCH-OBSERVED-SETTLEMENT-INSPECT-BYTES
/// Contract: ObservedServiceSettlement::try_new admits empty and bounded non-secret fact bytes and exposes fact_kind, observed_at_unix_millis, and observed_fact_bytes.
/// Arrange: one empty-bytes observation and one CounterpartyStateOccupied observation at 9_500 ms with b"remote-slot-occupied".
/// Act: construct both ObservedServiceSettlement records via try_new and inspect all accessors.
/// Assert: both succeed and accessors return the exact admitted fact_kind, timestamp, and fact byte slices.
#[test]
fn observed_service_settlement_try_new_admits_empty_and_bounded_fact_and_exposes_accessors() {
    // Arrange
    let empty_fact_params = build_observed_service_settlement_constructor_params(
        ObservedServiceSettlementConstructorParamsOverrides {
            observed_fact_bytes: Some(Vec::new()),
            ..Default::default()
        },
    );
    let populated_params = build_observed_service_settlement_constructor_params(
        ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            observed_at_unix_millis: Some(9_500_u64),
            observed_fact_bytes: Some(b"remote-slot-occupied".to_vec()),
        },
    );

    // Act
    let empty_record = ObservedServiceSettlement::try_new(empty_fact_params)
        .expect("0-byte observed_fact_bytes is admitted");
    let populated_record = ObservedServiceSettlement::try_new(populated_params)
        .expect("bounded observed_fact_bytes is admitted");

    // Assert
    assert!(empty_record.observed_fact_bytes().is_empty());
    assert_eq!(
        populated_record.fact_kind(),
        ObservedSettlementFactKind::CounterpartyStateOccupied
    );
    assert_eq!(populated_record.observed_at_unix_millis(), 9_500_u64);
    assert_eq!(
        populated_record.observed_fact_bytes(),
        b"remote-slot-occupied"
    );
} // observed_service_settlement_try_new_admits_empty_and_bounded_fact_and_exposes_accessors

/// Covers: XA-03@v3, BRANCH-OUTCOME-VERSION-SPELLING, BRANCH-OUTCOME-VERSION-TAG, BRANCH-OUTCOME-VERSION-FROM-TAG-VALID, BRANCH-OUTCOME-VERSION-FROM-TAG-UNKNOWN
/// Contract: SettlementOutcomeRecordVersion maps retained V1 to canonical spelling "v1" and framing tag 1_u8, admits tag 1_u8 via from_tag, and refuses unrecognized tags fail-closed.
/// Arrange: closed variant SettlementOutcomeRecordVersion::V1 and unrecognized framing tags 0_u8, 2_u8, and u8::MAX.
/// Act: evaluate name(), tag(), valid from_tag(1_u8), and invalid from_tag() across the unrecognized tags.
/// Assert: V1 name equals "v1", tag equals 1_u8, from_tag(1_u8) returns Ok(V1), and unrecognized tags return Err(UnknownSettlementOutcomeRecordVersionTag).
#[test]
fn settlement_outcome_record_version_name_tag_and_from_tag_cover_all_branches() {
    // Arrange
    let variants = [SettlementOutcomeRecordVersion::V1];
    let invalid_tags = [0_u8, 2_u8, u8::MAX];

    // Act
    let spellings = variants.map(SettlementOutcomeRecordVersion::name);
    let tags = variants.map(SettlementOutcomeRecordVersion::tag);
    let decoded = tags.map(SettlementOutcomeRecordVersion::from_tag);
    let invalid_outcomes = invalid_tags.map(SettlementOutcomeRecordVersion::from_tag);

    // Assert
    assert_eq!(spellings, ["v1"]);
    assert_eq!(tags, [1_u8]);
    assert_eq!(decoded, [Ok(SettlementOutcomeRecordVersion::V1)]);
    assert_eq!(
        invalid_outcomes,
        [
            Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeRecordVersionTag { tag: 0_u8 }),
            Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeRecordVersionTag { tag: 2_u8 }),
            Err(
                IdempotencyPrimitiveError::UnknownSettlementOutcomeRecordVersionTag { tag: 255_u8 }
            ),
        ]
    );
} // settlement_outcome_record_version_name_tag_and_from_tag_cover_all_branches

/// Covers: XA-03@v3, BRANCH-OBSERVED-OUTCOME-TRY-NEW-ZERO-TIMESTAMP, BRANCH-OBSERVED-OUTCOME-TRY-NEW-PRECEDES-OBSERVATION
/// Contract: ObservedSettlementOutcome::try_new refuses zero settlement timestamps and settlement timestamps preceding the underlying service observation timestamp.
/// Arrange: table of two invalid ObservedSettlementOutcomeConstructorParams cases covering settled_at_unix_millis 0_u64 and settled_at_unix_millis 8_999_u64 preceding observed_at_unix_millis 9_000_u64.
/// Act: invoke ObservedSettlementOutcome::try_new on each invalid parameter case.
/// Assert: zero timestamp returns Err(ZeroSettlementTimestamp) and pre-observation timestamp returns Err(SettlementTimestampPrecedesObservation { observed_at_unix_millis: 9_000, settled_at_unix_millis: 8_999 }).
#[test]
fn observed_settlement_outcome_try_new_refuses_zero_and_pre_observation_timestamps() {
    // Arrange
    let cases = [
        (
            "BRANCH-OBSERVED-OUTCOME-TRY-NEW-ZERO-TIMESTAMP",
            build_observed_settlement_outcome_constructor_params(
                ObservedSettlementOutcomeConstructorParamsOverrides {
                    settled_at_unix_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::ZeroSettlementTimestamp,
        ),
        (
            "BRANCH-OBSERVED-OUTCOME-TRY-NEW-PRECEDES-OBSERVATION",
            build_observed_settlement_outcome_constructor_params(
                ObservedSettlementOutcomeConstructorParamsOverrides {
                    settled_at_unix_millis: Some(8_999_u64),
                    observation: Some(build_observed_service_settlement(
                        ObservedServiceSettlementConstructorParamsOverrides {
                            observed_at_unix_millis: Some(9_000_u64),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation {
                observed_at_unix_millis: 9_000_u64,
                settled_at_unix_millis: 8_999_u64,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = ObservedSettlementOutcome::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // observed_settlement_outcome_try_new_refuses_zero_and_pre_observation_timestamps

/// Covers: XA-03@v3, BRANCH-OBSERVED-OUTCOME-TRY-NEW-VALID
/// Contract: ObservedSettlementOutcome::try_new admits settlement timestamps at or after observation and exposes record_version, fencing_token, settled_at_unix_millis, and observation.
/// Arrange: default built ObservedSettlementOutcome alongside constructor params with FencingToken sequence 19_u64, equal 12_000_u64 observation and settlement timestamps, DeadlineElapsedUnfulfilled, and b"deadline-window-expired".
/// Act: construct ObservedSettlementOutcome via try_new and read record_version(), fencing_token(), settled_at_unix_millis(), and observation().
/// Assert: built default carries V1, and constructed outcome exposes V1, sequence 19_u64, settled_at_unix_millis 12_000_u64, and the admitted observation's fact_kind, timestamp, and fact bytes.
#[test]
fn observed_settlement_outcome_try_new_admits_causal_timestamps_and_exposes_accessors() {
    // Arrange
    let built_default = build_observed_settlement_outcome(Default::default());
    let params = build_observed_settlement_outcome_constructor_params(
        ObservedSettlementOutcomeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(19_u64),
                },
            )),
            settled_at_unix_millis: Some(12_000_u64),
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
                    observed_at_unix_millis: Some(12_000_u64),
                    observed_fact_bytes: Some(b"deadline-window-expired".to_vec()),
                },
            )),
        },
    );

    // Act
    let outcome = ObservedSettlementOutcome::try_new(params)
        .expect("settlement timestamp equal to observation timestamp is admitted");

    // Assert
    assert_eq!(
        built_default.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(outcome.record_version(), SettlementOutcomeRecordVersion::V1);
    assert_eq!(outcome.fencing_token().sequence(), 19_u64);
    assert_eq!(outcome.settled_at_unix_millis(), 12_000_u64);
    assert_eq!(
        outcome.observation().fact_kind(),
        ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
    );
    assert_eq!(outcome.observation().observed_at_unix_millis(), 12_000_u64);
    assert_eq!(
        outcome.observation().observed_fact_bytes(),
        b"deadline-window-expired"
    );
} // observed_settlement_outcome_try_new_admits_causal_timestamps_and_exposes_accessors
