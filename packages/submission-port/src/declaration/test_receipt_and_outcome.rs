//! Unit tests covering `SubmissionReceipt`, shared product `keyed_digest`, and additive-versioned data-only `SubmissionOutcomeRecord` (`LC-13`, `LC07`, `RO-01`, `RO-02`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, OutputSlotCustodyMode,
    SettledOutputSlotConstructorParamsOverrides, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_observed_settlement_outcome, build_settled_output_slot,
    build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ProductKeyedDigestParamsOverrides,
    build_product_keyed_digest_params,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};

use super::interface::{
    BASE_SUBMISSION_RECEIPT_ENCODED_BYTES, MAX_SPONSOR_UNITS,
    MAX_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES, MIN_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES,
    PQ_SUBMISSION_RECEIPT_ENCODED_BYTES, SubmissionDeclarationError, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionOutcomePayload, SubmissionOutcomeRecord,
    SubmissionReceipt, SubmissionReceiptFormDescriptor, SubmissionSettlementStatus,
};
use super::mock::{
    QuotaAllowanceConstructorParamsOverrides, ReceiptOutputSlotParamsOverrides,
    SponsorshipEnvelopeConstructorParamsOverrides,
    SubmissionDeduplicationKeyConstructorParamsOverrides, SubmissionFingerprintParamsOverrides,
    SubmissionOutcomeFromEnvelopeParamsOverrides,
    SubmissionOutcomeRecordConstructorParamsOverrides, SubmissionReceiptConstructorParamsOverrides,
    SubmissionReceiptReceiptParamsOverrides, SubmissionReceiptViewOverrides, build_quota_allowance,
    build_receipt_output_slot_params, build_sponsorship_envelope,
    build_submission_deduplication_key, build_submission_fingerprint_params,
    build_submission_outcome_from_envelope_params, build_submission_outcome_record,
    build_submission_outcome_record_constructor_params, build_submission_receipt,
    build_submission_receipt_constructor_params, build_submission_receipt_receipt_params,
    build_submission_receipt_view,
};

/// Covers: LC-13, RO-01, RO-02, X33, BRANCH-RECEIPT-VALIDATION-REFUSED, BRANCH-RECEIPT-ENCODE-AND-DECODE, BRANCH-RECEIPT-TO-SETTLED-OUTPUT-SLOT
/// Contract: SubmissionReceipt enforces finality/status agreement, non-zero tx_or_operation_id, positive timestamp, and SelfFunded zero-sponsor-unit rules; encodes to 219B (Base) / 307B (PQ); round-trips via decode_receipt; and wraps into PublicMultiUse SettledOutputSlot.
/// Arrange: valid Base and Chain_PQ SubmissionReceipt views plus direct builder cases for every refusal rule.
/// Act: invoke try_new, decode_receipt, and to_settled_output_slot across valid and invalid inputs.
/// Assert: every invalid view fails with its exact error; valid Base/PQ receipts (including zero sponsored units) encode to 219B/307B, round-trip identically, and produce a PublicMultiUse SettledOutputSlot at index 0.
#[test]
fn submission_receipt_validates_roundtrips_and_converts_to_output_slot() {
    // Arrange
    let base_view = build_submission_receipt_view(SubmissionReceiptViewOverrides::default());
    let pq_dedup =
        build_submission_deduplication_key(SubmissionDeduplicationKeyConstructorParamsOverrides {
            chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(512_001),
                },
            )),
            ..Default::default()
        });
    let pq_view = build_submission_receipt_view(SubmissionReceiptViewOverrides {
        deduplication_key: Some(pq_dedup),
        funding_mode: Some(SubmissionFundingMode::Sponsored),
        identifier: Some(SubmissionIdentifier::Relayer),
        sponsorship_units_consumed: Some(0),
        ..Default::default()
    });
    let invalid_cases = [
        (
            "wrong_finality",
            build_submission_receipt_constructor_params(
                SubmissionReceiptConstructorParamsOverrides {
                    form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
                    view: Some(build_submission_receipt_view(
                        SubmissionReceiptViewOverrides {
                            finality_mode: Some(SubmissionFinalityMode::Compensable),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::ReceiptFinalityMismatch {
                expected_mode: SubmissionFinalityMode::Terminal,
                actual_mode: SubmissionFinalityMode::Compensable,
            },
        ),
        (
            "wrong_status",
            build_submission_receipt_constructor_params(
                SubmissionReceiptConstructorParamsOverrides {
                    form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
                    view: Some(build_submission_receipt_view(
                        SubmissionReceiptViewOverrides {
                            settlement_status: Some(SubmissionSettlementStatus::ObservedRefusal),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::ReceiptStatusDisallowedForForm {
                form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
                status: SubmissionSettlementStatus::ObservedRefusal,
            },
        ),
        (
            "zero_tx_id",
            build_submission_receipt_constructor_params(
                SubmissionReceiptConstructorParamsOverrides {
                    form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
                    view: Some(build_submission_receipt_view(
                        SubmissionReceiptViewOverrides {
                            tx_or_operation_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::ZeroTxOrOperationId,
        ),
        (
            "zero_timestamp",
            build_submission_receipt_constructor_params(
                SubmissionReceiptConstructorParamsOverrides {
                    form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
                    view: Some(build_submission_receipt_view(
                        SubmissionReceiptViewOverrides {
                            settled_at_unix_millis: Some(0),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::ZeroSettlementTimestamp,
        ),
        (
            "self_funded_nonzero_units",
            build_submission_receipt_constructor_params(
                SubmissionReceiptConstructorParamsOverrides {
                    form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
                    view: Some(build_submission_receipt_view(
                        SubmissionReceiptViewOverrides {
                            sponsorship_units_consumed: Some(1),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::SelfFundedSponsorshipUnitsNonzero { actual_units: 1 },
        ),
        (
            "sponsored_over_max_units",
            build_submission_receipt_constructor_params(
                SubmissionReceiptConstructorParamsOverrides {
                    form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
                    view: Some(build_submission_receipt_view(
                        SubmissionReceiptViewOverrides {
                            funding_mode: Some(SubmissionFundingMode::Sponsored),
                            identifier: Some(SubmissionIdentifier::Relayer),
                            sponsorship_units_consumed: Some(MAX_SPONSOR_UNITS + 1),
                            ..Default::default()
                        },
                    )),
                },
            ),
            SubmissionDeclarationError::SponsorUnitsOutOfBounds {
                actual_units: MAX_SPONSOR_UNITS + 1,
                min_units: 0,
                max_units: MAX_SPONSOR_UNITS,
            },
        ),
    ];

    // Act
    let base_receipt = SubmissionReceipt::try_new(build_submission_receipt_constructor_params(
        SubmissionReceiptConstructorParamsOverrides {
            form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
            view: Some(base_view.clone()),
        },
    ))
    .expect("base receipt");
    let pq_receipt = SubmissionReceipt::try_new(build_submission_receipt_constructor_params(
        SubmissionReceiptConstructorParamsOverrides {
            form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
            view: Some(pq_view),
        },
    ))
    .expect("pq receipt");
    let decoded_base = base_receipt
        .decode_receipt(build_submission_receipt_receipt_params(
            SubmissionReceiptReceiptParamsOverrides {
                accepted_form: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
            },
        ))
        .expect("decode base");
    let slot = base_receipt
        .to_settled_output_slot(build_receipt_output_slot_params(
            ReceiptOutputSlotParamsOverrides {
                slot_index: Some(0),
            },
        ))
        .expect("to output slot");
    let wrong_form_decode = base_receipt.decode_receipt(build_submission_receipt_receipt_params(
        SubmissionReceiptReceiptParamsOverrides {
            accepted_form: Some(SubmissionReceiptFormDescriptor::ConfirmedSettlement),
        },
    ));
    let invalid_results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(name, params, expected)| (name, SubmissionReceipt::try_new(params), expected))
        .collect();

    // Assert
    assert_eq!(
        base_receipt.encoding.len(),
        BASE_SUBMISSION_RECEIPT_ENCODED_BYTES
    );
    assert_eq!(
        pq_receipt.encoding.len(),
        PQ_SUBMISSION_RECEIPT_ENCODED_BYTES
    );
    assert_eq!(decoded_base, base_view);
    assert_eq!(slot.slot_index(), 0);
    assert_eq!(slot.custody_mode(), OutputSlotCustodyMode::PublicMultiUse);
    assert_eq!(slot.encoded_bytes(), base_receipt.encoding.as_slice());
    assert_eq!(
        wrong_form_decode,
        Err(SubmissionDeclarationError::ReceiptFormMismatch {
            expected_form: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            actual_form: SubmissionReceiptFormDescriptor::OnChainCommit,
        })
    );
    for (name, actual, expected) in invalid_results {
        assert_eq!(actual, Err(expected), "case {name}");
    }
} // submission_receipt_validates_roundtrips_and_converts_to_output_slot

/// Covers: LC07, RO-01, X33, BRANCH-PRODUCT-KEYED-DIGEST-BOUND-REFUSED, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS
/// Contract: keyed_digest across SponsorshipEnvelope, QuotaAllowance, and SubmissionReceipt produces distinct domain-separated 64-byte digests for valid contexts and refuses oversized contexts or empty digest keys.
/// Arrange: valid SponsorshipEnvelope, QuotaAllowance, SubmissionReceipt, a SecretWrapper, a valid context, an oversized (32,769B) context, and an empty digest_key.
/// Act: invoke keyed_digest on all three products under valid, oversized, and empty-key parameters.
/// Assert: all three valid digests are non-zero and pairwise distinct, oversized context returns DigestContextExceedsMaximum, and empty digest_key propagates SecretWrapperError::EmptyDigestKey.
#[test]
fn owned_products_compute_domain_separated_keyed_digests_and_enforce_bounds() {
    // Arrange
    let env = build_sponsorship_envelope(SponsorshipEnvelopeConstructorParamsOverrides::default());
    let quota = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides::default());
    let receipt = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides::default());
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x5E_u8; 32]),
    });
    let valid_params = build_product_keyed_digest_params(
        &secret,
        b"submission-product-digest-key",
        b"submission-context",
        ProductKeyedDigestParamsOverrides,
    );
    let oversized_ctx = vec![0xAA_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];

    // Act
    let d_env = env.keyed_digest(valid_params).expect("env digest");
    let d_quota = quota.keyed_digest(valid_params).expect("quota digest");
    let d_receipt = receipt.keyed_digest(valid_params).expect("receipt digest");
    let oversized = env.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"submission-product-digest-key",
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let empty_key = receipt.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"",
        b"ok",
        ProductKeyedDigestParamsOverrides,
    ));

    // Assert
    assert_ne!(d_env.bytes, [0_u8; BYTES64_IDENTIFIER_BYTES]);
    assert_ne!(d_env, d_quota);
    assert_ne!(d_env, d_receipt);
    assert_ne!(d_quota, d_receipt);
    assert_eq!(
        oversized,
        Err(SubmissionDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key,
        Err(SubmissionDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
} // owned_products_compute_domain_separated_keyed_digests_and_enforce_bounds

/// Covers: LC-13, RO-01, RO-02, X33, BRANCH-OUTCOME-CONSISTENCY-REFUSED, BRANCH-OUTCOME-TRY-NEW-VALID, BRANCH-OUTCOME-FROM-ENVELOPE, BRANCH-OUTCOME-ENCODE-DECODE-AND-FINGERPRINT
/// Contract: SubmissionOutcomeRecord validates route/dedup/version consistency, narrows SettlementOutcomeEnvelope across OutputProducts and ObservedSettlement arms, round-trips canonically within 164..=65_788B, and derives keyed InputFingerprints.
/// Arrange: valid SettledReceipt and ObservedSettlement records, mismatched identifier/dedup inputs, and valid plus slot-count/slot-index/custody-invalid envelopes.
/// Act: invoke try_new, from_outcome_envelope, encode_canonical, decode_canonical, and input_fingerprint.
/// Assert: both arms round-trip identically within declared bounds and fingerprint cleanly; every consistency and envelope violation returns its exact typed error variant.
#[test]
fn submission_outcome_record_validates_narrows_roundtrips_and_fingerprints() {
    // Arrange
    let settled_record = build_submission_outcome_record(
        SubmissionOutcomeRecordConstructorParamsOverrides::default(),
    );
    let observed = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let dedup_key = settled_record.deduplication_key().clone();
    let observed_record =
        SubmissionOutcomeRecord::try_new(build_submission_outcome_record_constructor_params(
            SubmissionOutcomeRecordConstructorParamsOverrides {
                identifier: Some(SubmissionIdentifier::Paymaster),
                deduplication_key: Some(dedup_key.clone()),
                payload: Some(SubmissionOutcomePayload::ObservedSettlement(
                    observed.clone(),
                )),
                ..Default::default()
            },
        ))
        .expect("observed outcome record");
    let valid_envelope_params = build_submission_outcome_from_envelope_params(
        SubmissionOutcomeFromEnvelopeParamsOverrides::default(),
    );
    let provisional_envelope_params = build_submission_outcome_from_envelope_params(
        SubmissionOutcomeFromEnvelopeParamsOverrides {
            receipt_form: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
            ..Default::default()
        },
    );
    let observed_envelope: SettlementOutcomeEnvelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            settled_at_unix_millis: Some(observed.settled_at_unix_millis()),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                observed.observation().clone(),
            )),
            ..Default::default()
        });

    // Act
    let settled_bytes = settled_record.encode_canonical().expect("encode settled");
    let observed_bytes = observed_record.encode_canonical().expect("encode observed");
    let decoded_settled =
        SubmissionOutcomeRecord::decode_canonical(&settled_bytes).expect("decode settled");
    let decoded_observed =
        SubmissionOutcomeRecord::decode_canonical(&observed_bytes).expect("decode observed");
    let from_output_env =
        SubmissionOutcomeRecord::from_outcome_envelope(valid_envelope_params).expect("from output");
    let from_provisional_env =
        SubmissionOutcomeRecord::from_outcome_envelope(provisional_envelope_params)
            .expect("from provisional");
    let from_obs_env = SubmissionOutcomeRecord::from_outcome_envelope(
        build_submission_outcome_from_envelope_params(
            SubmissionOutcomeFromEnvelopeParamsOverrides {
                identifier: Some(SubmissionIdentifier::Paymaster),
                deduplication_key: Some(dedup_key.clone()),
                envelope: Some(observed_envelope),
                ..Default::default()
            },
        ),
    )
    .expect("from observed");
    let fp = settled_record
        .input_fingerprint(build_submission_fingerprint_params(
            SubmissionFingerprintParamsOverrides {
                digest_key: Some(b"outcome-fp-key"),
            },
        ))
        .expect("outcome fp");

    let mismatched_id = match settled_record.payload() {
        SubmissionOutcomePayload::SettledReceipt(r) => {
            SubmissionOutcomeRecord::try_new(build_submission_outcome_record_constructor_params(
                SubmissionOutcomeRecordConstructorParamsOverrides {
                    identifier: Some(SubmissionIdentifier::Relayer),
                    deduplication_key: Some(dedup_key.clone()),
                    payload: Some(SubmissionOutcomePayload::SettledReceipt(r.clone())),
                    ..Default::default()
                },
            ))
        }
        SubmissionOutcomePayload::ObservedSettlement(_) => panic!("expected receipt"),
    };
    let other_dedup =
        build_submission_deduplication_key(SubmissionDeduplicationKeyConstructorParamsOverrides {
            expires_at_unix_seconds: Some(9_999_999),
            ..Default::default()
        });
    let mismatched_dedup = match settled_record.payload() {
        SubmissionOutcomePayload::SettledReceipt(r) => {
            SubmissionOutcomeRecord::try_new(build_submission_outcome_record_constructor_params(
                SubmissionOutcomeRecordConstructorParamsOverrides {
                    identifier: Some(SubmissionIdentifier::SelfFunded),
                    deduplication_key: Some(other_dedup),
                    payload: Some(SubmissionOutcomePayload::SettledReceipt(r.clone())),
                    ..Default::default()
                },
            ))
        }
        SubmissionOutcomePayload::ObservedSettlement(_) => panic!("expected receipt"),
    };

    let two_slots_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![
                    build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        ..Default::default()
                    }),
                    build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(1),
                        ..Default::default()
                    }),
                ],
            }),
            ..Default::default()
        });
    let wrong_index_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(3),
                        ..Default::default()
                    },
                )],
            }),
            ..Default::default()
        });
    let wrong_custody_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
                        ..Default::default()
                    },
                )],
            }),
            ..Default::default()
        });

    // Assert
    assert_eq!(
        settled_record.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        settled_record.identifier(),
        SubmissionIdentifier::SelfFunded
    );
    assert!(
        (MIN_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES..=MAX_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES)
            .contains(&settled_bytes.len())
    );
    assert!(
        (MIN_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES..=MAX_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES)
            .contains(&observed_bytes.len())
    );
    assert_eq!(decoded_settled, settled_record);
    assert_eq!(decoded_observed, observed_record);
    assert_eq!(from_output_env, settled_record);
    assert_eq!(
        from_provisional_env.identifier(),
        SubmissionIdentifier::SelfFunded
    );
    assert_eq!(from_obs_env.identifier(), SubmissionIdentifier::Paymaster);
    assert_ne!(fp.keyed_digest().bytes, [0_u8; BYTES64_IDENTIFIER_BYTES]);
    assert_eq!(
        mismatched_id,
        Err(SubmissionDeclarationError::OutcomeIdentifierMismatch {
            expected_identifier: SubmissionIdentifier::Relayer,
            actual_identifier: SubmissionIdentifier::SelfFunded,
        })
    );
    assert_eq!(
        mismatched_dedup,
        Err(SubmissionDeclarationError::OutcomeDeduplicationKeyMismatch)
    );
    assert_eq!(
        SubmissionOutcomeRecord::from_outcome_envelope(
            build_submission_outcome_from_envelope_params(
                SubmissionOutcomeFromEnvelopeParamsOverrides {
                    deduplication_key: Some(dedup_key.clone()),
                    envelope: Some(two_slots_env),
                    ..Default::default()
                },
            ),
        ),
        Err(SubmissionDeclarationError::OutcomeEnvelopeSlotCountInvalid { actual_count: 2 })
    );
    assert_eq!(
        SubmissionOutcomeRecord::from_outcome_envelope(
            build_submission_outcome_from_envelope_params(
                SubmissionOutcomeFromEnvelopeParamsOverrides {
                    deduplication_key: Some(dedup_key.clone()),
                    envelope: Some(wrong_index_env),
                    ..Default::default()
                },
            ),
        ),
        Err(
            SubmissionDeclarationError::OutcomeEnvelopeSlotIndexInvalid {
                actual_slot_index: 3
            }
        )
    );
    assert_eq!(
        SubmissionOutcomeRecord::from_outcome_envelope(
            build_submission_outcome_from_envelope_params(
                SubmissionOutcomeFromEnvelopeParamsOverrides {
                    deduplication_key: Some(dedup_key),
                    envelope: Some(wrong_custody_env),
                    ..Default::default()
                },
            ),
        ),
        Err(
            SubmissionDeclarationError::OutcomeEnvelopeSlotCustodyInvalid {
                actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
            }
        )
    );
} // submission_outcome_record_validates_narrows_roundtrips_and_fingerprints
