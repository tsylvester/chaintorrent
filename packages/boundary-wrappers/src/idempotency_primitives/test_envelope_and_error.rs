//! Unit tests proving [`SettlementOutcomeEnvelope`] invariants and [`IdempotencyPrimitiveError`] `Display` and `Error::source` branches of [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use crate::secret_wrapper::{SecretMaterialKind, SecretWrapperError};

use super::interface::{
    IdempotencyPrimitiveError, IdempotencyScopeKind, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettlementOutcomeEnvelope, SettlementOutcomeKind,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use super::mock::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_fencing_token,
    build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope, build_settlement_outcome_envelope_constructor_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v3, BRANCH-ENVELOPE-TRY-NEW-ZERO-TIMESTAMP, BRANCH-ENVELOPE-TRY-NEW-EMPTY-SLOTS, BRANCH-ENVELOPE-TRY-NEW-SLOTS-EXCEED-MAXIMUM, BRANCH-ENVELOPE-TRY-NEW-NON-ASCENDING-SLOTS, BRANCH-ENVELOPE-TRY-NEW-PRECEDES-OBSERVATION
/// Contract: SettlementOutcomeEnvelope::try_new refuses zero timestamps, empty or oversized slot lists, duplicate/descending slot indices, and settlement timestamps preceding observation.
/// Arrange: six invalid SettlementOutcomeEnvelopeConstructorParams cases covering zero timestamp, empty slots, 17 slots, duplicate slots [2, 2], descending slots [4, 1], and settled_at < observed_at.
/// Act: invoke SettlementOutcomeEnvelope::try_new on each invalid case.
/// Assert: each case fails with its exact typed IdempotencyPrimitiveError variant.
#[test]
fn settlement_outcome_envelope_try_new_refuses_invalid_timestamps_and_slot_invariants() {
    // Arrange
    let seventeen_slots: Vec<_> = (0_u16..17_u16)
        .map(|slot_index| {
            build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
                slot_index: Some(slot_index),
                ..Default::default()
            })
        })
        .collect();
    let duplicate_slots = vec![
        build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
            slot_index: Some(2_u16),
            ..Default::default()
        }),
        build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
            slot_index: Some(2_u16),
            ..Default::default()
        }),
    ];
    let descending_slots = vec![
        build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
            slot_index: Some(4_u16),
            ..Default::default()
        }),
        build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
            slot_index: Some(1_u16),
            ..Default::default()
        }),
    ];
    let later_observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            observed_at_unix_millis: Some(8_000_u64),
            ..Default::default()
        });

    let cases = [
        (
            "BRANCH-ENVELOPE-TRY-NEW-ZERO-TIMESTAMP",
            build_settlement_outcome_envelope_constructor_params(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    settled_at_unix_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::ZeroSettlementTimestamp,
        ),
        (
            "BRANCH-ENVELOPE-TRY-NEW-EMPTY-SLOTS",
            build_settlement_outcome_envelope_constructor_params(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    payload: Some(SettlementOutcomePayload::OutputProducts { slots: Vec::new() }),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::EmptyOutputSlotList,
        ),
        (
            "BRANCH-ENVELOPE-TRY-NEW-SLOTS-EXCEED-MAXIMUM",
            build_settlement_outcome_envelope_constructor_params(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: seventeen_slots,
                    }),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::OutputSlotCountExceedsMaximum {
                actual_count: 17,
                max_count: 16,
            },
        ),
        (
            "BRANCH-ENVELOPE-TRY-NEW-NON-ASCENDING-SLOTS: duplicate",
            build_settlement_outcome_envelope_constructor_params(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: duplicate_slots,
                    }),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::NonAscendingOutputSlotOrder {
                previous_slot_index: 2_u16,
                offending_slot_index: 2_u16,
            },
        ),
        (
            "BRANCH-ENVELOPE-TRY-NEW-NON-ASCENDING-SLOTS: descending",
            build_settlement_outcome_envelope_constructor_params(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: descending_slots,
                    }),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::NonAscendingOutputSlotOrder {
                previous_slot_index: 4_u16,
                offending_slot_index: 1_u16,
            },
        ),
        (
            "BRANCH-ENVELOPE-TRY-NEW-PRECEDES-OBSERVATION",
            build_settlement_outcome_envelope_constructor_params(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    settled_at_unix_millis: Some(7_999_u64),
                    payload: Some(SettlementOutcomePayload::ObservedSettlement(
                        later_observation,
                    )),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation {
                observed_at_unix_millis: 8_000_u64,
                settled_at_unix_millis: 7_999_u64,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = SettlementOutcomeEnvelope::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // settlement_outcome_envelope_try_new_refuses_invalid_timestamps_and_slot_invariants

/// Covers: XA-03@v3, BRANCH-ENVELOPE-TRY-NEW-OUTPUT-PRODUCTS-VALID@v2, BRANCH-ENVELOPE-INSPECT-RECORD-VERSION, BRANCH-ENVELOPE-KIND-OUTPUT-PRODUCTS, BRANCH-ENVELOPE-INSPECT-FENCING-TOKEN, BRANCH-ENVELOPE-INSPECT-SETTLED-AT, BRANCH-ENVELOPE-INSPECT-PAYLOAD
/// Contract: SettlementOutcomeEnvelope::try_new admits explicit record_version and strictly ascending output slots and exposes record_version, outcome_kind, fencing_token, settled_at_unix_millis, and payload.
/// Arrange: SettlementOutcomeRecordVersion::V1, FencingToken at sequence 12_u64, settled_at_unix_millis 20_000_u64, and ascending output slots [0, 3], plus default builder envelope.
/// Act: construct SettlementOutcomeEnvelope via try_new and inspect all five accessors.
/// Assert: default builder and constructed envelope carry record_version V1 and outcome_kind OutputProducts, fencing_token equals token 12_u64, settled_at_unix_millis equals 20_000_u64, and payload matches the ascending slots.
#[test]
fn settlement_outcome_envelope_admits_output_products_and_exposes_accessors() {
    // Arrange
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(12_u64),
    });
    let slot_zero = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(0_u16),
        ..Default::default()
    });
    let slot_three = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(3_u16),
        ..Default::default()
    });
    let expected_payload = SettlementOutcomePayload::OutputProducts {
        slots: vec![slot_zero.clone(), slot_three.clone()],
    };
    let params = build_settlement_outcome_envelope_constructor_params(
        SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(token),
            settled_at_unix_millis: Some(20_000_u64),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![slot_zero, slot_three],
            }),
        },
    );
    let built_default = build_settlement_outcome_envelope(Default::default());

    // Act
    let envelope = SettlementOutcomeEnvelope::try_new(params)
        .expect("strictly ascending output slots under valid fencing token succeed");

    // Assert
    assert_eq!(
        built_default.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        built_default.outcome_kind(),
        SettlementOutcomeKind::OutputProducts
    );
    assert_eq!(
        envelope.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        envelope.outcome_kind(),
        SettlementOutcomeKind::OutputProducts
    );
    assert_eq!(envelope.fencing_token(), token);
    assert_eq!(envelope.settled_at_unix_millis(), 20_000_u64);
    assert_eq!(envelope.payload(), &expected_payload);
} // settlement_outcome_envelope_admits_output_products_and_exposes_accessors

/// Covers: XA-03@v3, BRANCH-ENVELOPE-TRY-NEW-OBSERVED-SETTLEMENT-VALID@v2, BRANCH-ENVELOPE-INSPECT-RECORD-VERSION, BRANCH-ENVELOPE-KIND-OBSERVED-SETTLEMENT
/// Contract: SettlementOutcomeEnvelope::try_new admits explicit record_version and ObservedSettlement when settled_at_unix_millis >= observed_at_unix_millis and classifies outcome_kind as ObservedServiceSettlement.
/// Arrange: SettlementOutcomeRecordVersion::V1, ObservedServiceSettlement at 15_000_u64, and envelope params at settled_at_unix_millis 15_000_u64.
/// Act: construct SettlementOutcomeEnvelope via try_new and inspect record_version(), outcome_kind(), and payload().
/// Assert: try_new succeeds, record_version() equals V1, outcome_kind() equals SettlementOutcomeKind::ObservedServiceSettlement, and payload() matches the admitted ObservedSettlement.
#[test]
fn settlement_outcome_envelope_admits_observed_settlement_and_classifies_kind() {
    // Arrange
    let observed =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            observed_at_unix_millis: Some(15_000_u64),
            ..Default::default()
        });
    let expected_payload = SettlementOutcomePayload::ObservedSettlement(observed.clone());
    let params = build_settlement_outcome_envelope_constructor_params(
        SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            settled_at_unix_millis: Some(15_000_u64),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
            ..Default::default()
        },
    );

    // Act
    let envelope = SettlementOutcomeEnvelope::try_new(params)
        .expect("equal observation and settlement timestamps are admitted");

    // Assert
    assert_eq!(
        envelope.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        envelope.outcome_kind(),
        SettlementOutcomeKind::ObservedServiceSettlement
    );
    assert_eq!(envelope.payload(), &expected_payload);
} // settlement_outcome_envelope_admits_observed_settlement_and_classifies_kind

/// Covers: XA-03@v3, BRANCH-ERROR-DISPLAY-SECRET-FREE@v2, BRANCH-ERROR-SOURCE-SECRET-WRAPPER, BRANCH-ERROR-SOURCE-LOCAL@v2
/// Contract: IdempotencyPrimitiveError formats secret-free Display text across all 35 variants, returns None from Error::source on all 34 local variants, and downcasts Error::source to SecretWrapperError on SecretWrapper.
/// Arrange: all 34 local IdempotencyPrimitiveError variants with expected diagnostic substrings plus one SecretWrapper(SecretWrapperError) variant.
/// Act: format Display text and query Error::source() across every variant, downcasting the wrapped SecretWrapperError by reference.
/// Assert: Send + Sync + 'static holds, every local variant renders its expected diagnostic token with source() == None, and SecretWrapper delegates Display and downcasts Error::source() to the exact inner SecretWrapperError.
#[test]
fn idempotency_primitive_error_display_and_source_cover_all_variants_secret_free() {
    // Arrange
    assert_send_sync_static::<IdempotencyPrimitiveError>();
    let token_one = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(1_u64),
    });
    let token_two = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let local_cases: [(IdempotencyPrimitiveError, &str); 34] = [
        (
            IdempotencyPrimitiveError::UnknownScopeKindTag { tag: 9 },
            "9",
        ),
        (IdempotencyPrimitiveError::ZeroCorrelationId, "correlation"),
        (IdempotencyPrimitiveError::ZeroStageIdentityDigest, "digest"),
        (IdempotencyPrimitiveError::ZeroIssueTimestamp, "timestamp"),
        (
            IdempotencyPrimitiveError::InvalidChildScopeKind {
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            "saga_run",
        ),
        (IdempotencyPrimitiveError::EmptyChildIdentityLabel, "label"),
        (
            IdempotencyPrimitiveError::ChildIdentityLabelExceedsMaximum {
                actual_byte_length: 300,
                max_byte_length: 256,
            },
            "300",
        ),
        (
            IdempotencyPrimitiveError::ChildTimestampPrecedesParent {
                parent_issued_at_unix_millis: 500,
                child_issued_at_unix_millis: 400,
            },
            "400",
        ),
        (IdempotencyPrimitiveError::ZeroFencingToken, "fencing"),
        (IdempotencyPrimitiveError::FencingTokenOverflow, "overflow"),
        (
            IdempotencyPrimitiveError::SupersededFencingToken {
                presented: token_one,
                current_grant: token_two,
            },
            "FencingToken(1)",
        ),
        (
            IdempotencyPrimitiveError::UnissuedFencingToken {
                presented: token_two,
                current_grant: token_one,
            },
            "FencingToken(2)",
        ),
        (
            IdempotencyPrimitiveError::ZeroInputFingerprintDigest,
            "fingerprint",
        ),
        (IdempotencyPrimitiveError::EmptyFingerprintDigestKey, "key"),
        (
            IdempotencyPrimitiveError::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length: 1025,
                max_byte_length: 1024,
            },
            "1025",
        ),
        (
            IdempotencyPrimitiveError::EmptyFingerprintCustomization,
            "customization",
        ),
        (
            IdempotencyPrimitiveError::FingerprintCustomizationExceedsMaximum {
                actual_byte_length: 257,
                max_byte_length: 256,
            },
            "257",
        ),
        (IdempotencyPrimitiveError::EmptyFingerprintInput, "input"),
        (
            IdempotencyPrimitiveError::FingerprintPublicInputExceedsMaximum {
                actual_byte_length: 1_048_577,
                max_byte_length: 1_048_576,
            },
            "1048577",
        ),
        (
            IdempotencyPrimitiveError::FingerprintSecretDigestCountExceedsMaximum {
                actual_count: 65,
                max_count: 64,
            },
            "65",
        ),
        (
            IdempotencyPrimitiveError::InputFingerprintMismatch,
            "mismatch",
        ),
        (
            IdempotencyPrimitiveError::UnknownSettlementOutcomeRecordVersionTag { tag: 6 },
            "record version framing tag 6",
        ),
        (
            IdempotencyPrimitiveError::UnknownSettlementOutcomeKindTag { tag: 7 },
            "7",
        ),
        (
            IdempotencyPrimitiveError::UnknownOutputSlotCustodyModeTag { tag: 8 },
            "8",
        ),
        (
            IdempotencyPrimitiveError::UnknownObservedSettlementFactKindTag { tag: 9 },
            "9",
        ),
        (IdempotencyPrimitiveError::EmptyOutcomePayload, "payload"),
        (
            IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                actual_byte_length: 16_777_217,
                max_byte_length: 16_777_216,
            },
            "16777217",
        ),
        (
            IdempotencyPrimitiveError::ZeroObservationTimestamp,
            "observation",
        ),
        (
            IdempotencyPrimitiveError::ObservedFactExceedsMaximum {
                actual_byte_length: 65_537,
                max_byte_length: 65_536,
            },
            "65537",
        ),
        (
            IdempotencyPrimitiveError::ZeroSettlementTimestamp,
            "settlement",
        ),
        (IdempotencyPrimitiveError::EmptyOutputSlotList, "slot"),
        (
            IdempotencyPrimitiveError::OutputSlotCountExceedsMaximum {
                actual_count: 17,
                max_count: 16,
            },
            "17",
        ),
        (
            IdempotencyPrimitiveError::NonAscendingOutputSlotOrder {
                previous_slot_index: 4,
                offending_slot_index: 2,
            },
            "4",
        ),
        (
            IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation {
                observed_at_unix_millis: 900,
                settled_at_unix_millis: 800,
            },
            "800",
        ),
    ];
    let inner_secret_error = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::PieceGroupKey,
    };
    let wrapped_secret_error = IdempotencyPrimitiveError::SecretWrapper(inner_secret_error);

    for (variant, expected_substring) in local_cases {
        // Act
        let message = variant.to_string();
        let source = variant.source();

        // Assert
        assert!(
            message
                .to_lowercase()
                .contains(&expected_substring.to_lowercase()),
            "expected '{message}' to contain '{expected_substring}'"
        );
        assert!(
            source.is_none(),
            "local variant {variant:?} must have no source"
        );
    }

    // Act
    let wrapped_message = wrapped_secret_error.to_string();
    let recovered_source = wrapped_secret_error
        .source()
        .and_then(|cause| cause.downcast_ref::<SecretWrapperError>());

    // Assert
    assert_eq!(wrapped_message, inner_secret_error.to_string());
    assert!(wrapped_message.contains("piece_group_key"));
    assert_eq!(recovered_source, Some(&inner_secret_error));
} // idempotency_primitive_error_display_and_source_cover_all_variants_secret_free

/// Covers: XA-03@v3, BRANCH-ENVELOPE-NARROW-OUTPUT-PRODUCTS
/// Contract: SettlementOutcomeEnvelope::into_narrowing returns SettlementOutcomeNarrowing::OutputProducts carrying the envelope unchanged when its payload is OutputProducts.
/// Arrange: OutputProducts SettlementOutcomeEnvelope built at FencingToken sequence 14_u64, settled_at_unix_millis 25_000_u64, and one EncryptedMultiUse slot at slot_index 2_u16 with bytes b"narrowed-slot-2".
/// Act: consume the envelope via SettlementOutcomeEnvelope::into_narrowing.
/// Assert: returns SettlementOutcomeNarrowing::OutputProducts preserving V1, fencing token sequence 14_u64, settled_at_unix_millis 25_000_u64, and the single slot's index, custody mode, and encoded bytes.
#[test]
fn settlement_outcome_envelope_into_narrowing_preserves_output_products_envelope() {
    // Arrange
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(14_u64),
                },
            )),
            settled_at_unix_millis: Some(25_000_u64),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(2_u16),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
                        encoded_bytes: Some(b"narrowed-slot-2".to_vec()),
                    },
                )],
            }),
        });

    // Act
    let narrowed = envelope.into_narrowing();

    // Assert
    match narrowed {
        SettlementOutcomeNarrowing::OutputProducts(returned_envelope) => {
            assert_eq!(
                returned_envelope.record_version(),
                SettlementOutcomeRecordVersion::V1
            );
            assert_eq!(returned_envelope.fencing_token().sequence(), 14_u64);
            assert_eq!(returned_envelope.settled_at_unix_millis(), 25_000_u64);
            match returned_envelope.payload() {
                SettlementOutcomePayload::OutputProducts { slots } => {
                    assert_eq!(slots.len(), 1);
                    assert_eq!(slots[0].slot_index(), 2_u16);
                    assert_eq!(
                        slots[0].custody_mode(),
                        OutputSlotCustodyMode::EncryptedMultiUse
                    );
                    assert_eq!(slots[0].encoded_bytes(), b"narrowed-slot-2");
                }
                SettlementOutcomePayload::ObservedSettlement(observation) => {
                    panic!("expected OutputProducts payload, got {observation:?}");
                }
            }
        }
        SettlementOutcomeNarrowing::ObservedSettlement(outcome) => {
            panic!("expected SettlementOutcomeNarrowing::OutputProducts, got {outcome:?}");
        }
    }
} // settlement_outcome_envelope_into_narrowing_preserves_output_products_envelope

/// Covers: XA-03@v3, BRANCH-ENVELOPE-NARROW-OBSERVED-SETTLEMENT
/// Contract: SettlementOutcomeEnvelope::into_narrowing moves record_version, fencing_token, settled_at_unix_millis, and observation into SettlementOutcomeNarrowing::ObservedSettlement(ObservedSettlementOutcome) when its payload is ObservedSettlement.
/// Arrange: ObservedSettlement SettlementOutcomeEnvelope built at FencingToken sequence 21_u64, settled_at_unix_millis 30_500_u64, RevertedOnServiceState, observed_at_unix_millis 30_000_u64, and b"revert-receipt-42".
/// Act: consume the envelope via SettlementOutcomeEnvelope::into_narrowing.
/// Assert: returns SettlementOutcomeNarrowing::ObservedSettlement exposing V1, fencing token sequence 21_u64, settled_at_unix_millis 30_500_u64, RevertedOnServiceState, observed_at_unix_millis 30_000_u64, and b"revert-receipt-42".
#[test]
fn settlement_outcome_envelope_into_narrowing_constructs_observed_settlement_outcome() {
    // Arrange
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(21_u64),
                },
            )),
            settled_at_unix_millis: Some(30_500_u64),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                        observed_at_unix_millis: Some(30_000_u64),
                        observed_fact_bytes: Some(b"revert-receipt-42".to_vec()),
                    },
                ),
            )),
        });

    // Act
    let narrowed = envelope.into_narrowing();

    // Assert
    match narrowed {
        SettlementOutcomeNarrowing::ObservedSettlement(outcome) => {
            assert_eq!(outcome.record_version(), SettlementOutcomeRecordVersion::V1);
            assert_eq!(outcome.fencing_token().sequence(), 21_u64);
            assert_eq!(outcome.settled_at_unix_millis(), 30_500_u64);
            assert_eq!(
                outcome.observation().fact_kind(),
                ObservedSettlementFactKind::RevertedOnServiceState
            );
            assert_eq!(outcome.observation().observed_at_unix_millis(), 30_000_u64);
            assert_eq!(
                outcome.observation().observed_fact_bytes(),
                b"revert-receipt-42"
            );
        }
        SettlementOutcomeNarrowing::OutputProducts(returned_envelope) => {
            panic!(
                "expected SettlementOutcomeNarrowing::ObservedSettlement, got {returned_envelope:?}"
            );
        }
    }
} // settlement_outcome_envelope_into_narrowing_constructs_observed_settlement_outcome
