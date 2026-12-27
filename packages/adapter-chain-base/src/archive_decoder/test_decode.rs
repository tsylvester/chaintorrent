//! Unit tests for pure archive envelope calldata/log decoding and `ML-DSA-87` rotation calldata decoding in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementReceiptParams, DeliveryStatementView,
    build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementIdFormDescriptor, EntitlementIdReceiptParams, EntitlementIdView,
    IntervalIndexReceiptParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopeProductFormDescriptor};

use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::mock::build_default_bn254_envelope;
use super::{
    BaseArchiveEnvelopeSourceKind, BaseArchiveEventKind, BaseArchiveRawEventLogOverrides,
    BaseArchiveRawTransactionFrameOverrides, DecodeArchiveEnvelopeCalldataParamsOverrides,
    DecodeArchiveEnvelopeLogParamsOverrides, EVM_LOG_TOPIC_BYTES, MAX_ARCHIVE_CALLDATA_BYTES,
    MAX_ARCHIVE_EVENT_DATA_BYTES, build_base_archive_raw_event_log,
    build_base_archive_raw_transaction_frame, build_decode_archive_envelope_calldata_params,
    build_decode_archive_envelope_log_params, build_valid_archive_envelope_calldata_bytes,
    decode_archive_envelope_from_calldata, decode_archive_envelope_from_log,
};

fn build_bn254_mint_statement_fixture() -> (
    DeliveryStatementProduct,
    [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    u64,
    [u8; EVM_PRINCIPAL_ID_BYTES],
    EnvelopeProduct,
) {
    let form = DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint;
    let stmt = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let DeliveryStatementView::ChainedSchnorrBn254AssetMint(v) = stmt
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: form,
        })
        .expect("valid test statement")
    else {
        panic!("expected ChainedSchnorrBn254AssetMint");
    };
    let EntitlementIdView::EvmUint256(ent) = v
        .common
        .target_entitlement
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: EntitlementIdFormDescriptor::EvmUint256,
        })
        .expect("valid EvmUint256")
    else {
        panic!("expected EvmUint256");
    };
    let PrincipalIdView::EvmBytes20(recip) = v
        .common
        .recipient_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect("valid EvmBytes20")
    else {
        panic!("expected EvmBytes20");
    };
    let interval = v
        .common
        .new_interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: v.common.new_interval.form_descriptor(),
        })
        .expect("valid IntervalIndex")
        .interval;
    (stmt, ent.bytes, interval, recip.bytes, v.new_envelope)
}

/// Covers: XA-01@v2, CD-04, CR-04@v3, BRANCH-DECODE-CALLDATA-CEILING-OR-ENVELOPE-FORM-REFUSED
/// Contract: decode_archive_envelope_from_calldata refuses invalid ceilings, oversized calldata, and non-Stage-1 Base / Q17g envelope forms ahead of ABI parsing.
/// Arrange: table of ceiling-too-small, ceiling-too-large, oversized calldata, Q17g pairwise form, and MLWE lattice form cases.
/// Act: invoke decode_archive_envelope_from_calldata for each case.
/// Assert: every case returns Err(BaseChainErrorDetail::ArchiveRecovery { reason: CalldataFrameCorrupted }).
#[test]
fn decode_calldata_refuses_invalid_ceiling_oversized_or_non_stage_one_form() {
    // Arrange
    let frame = build_base_archive_raw_transaction_frame(
        BaseArchiveRawTransactionFrameOverrides::default(),
    );
    let cases = [
        (
            "ceiling_below_selector",
            build_decode_archive_envelope_calldata_params(
                DecodeArchiveEnvelopeCalldataParamsOverrides {
                    max_calldata_bytes: Some(3),
                    ..Default::default()
                },
            ),
            frame.clone(),
        ),
        (
            "ceiling_above_max",
            build_decode_archive_envelope_calldata_params(
                DecodeArchiveEnvelopeCalldataParamsOverrides {
                    max_calldata_bytes: Some(MAX_ARCHIVE_CALLDATA_BYTES + 1),
                    ..Default::default()
                },
            ),
            frame.clone(),
        ),
        (
            "payload_exceeds_ceiling",
            build_decode_archive_envelope_calldata_params(
                DecodeArchiveEnvelopeCalldataParamsOverrides {
                    max_calldata_bytes: Some(16),
                    ..Default::default()
                },
            ),
            frame.clone(),
        ),
        (
            "q17g_pairwise_form_refused",
            build_decode_archive_envelope_calldata_params(
                DecodeArchiveEnvelopeCalldataParamsOverrides {
                    expected_envelope_form: Some(
                        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                    ),
                    ..Default::default()
                },
            ),
            frame.clone(),
        ),
        (
            "mlwe_lattice_form_refused",
            build_decode_archive_envelope_calldata_params(
                DecodeArchiveEnvelopeCalldataParamsOverrides {
                    expected_envelope_form: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                    ..Default::default()
                },
            ),
            frame,
        ),
    ];

    // Act & Assert
    for (_case_name, params, raw) in cases {
        let outcome = decode_archive_envelope_from_calldata(params, &raw);
        assert_eq!(
            outcome,
            Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            })),
        );
    }
} // decode_calldata_refuses_invalid_ceiling_oversized_or_non_stage_one_form

/// Covers: XA-01@v2, CD-04, BRANCH-DECODE-CALLDATA-CONTRACT-OR-SELECTOR-MISMATCH
/// Contract: decode_archive_envelope_from_calldata refuses wrong destination address, zero destination address, truncated selector, or wrong 4-byte selector.
/// Arrange: table of wrong address, zero address, 2-byte calldata, and wrong 4-byte selector frames.
/// Act: invoke decode_archive_envelope_from_calldata for each case.
/// Assert: every case returns Err(BaseChainErrorDetail::ArchiveRecovery { reason: CalldataFrameCorrupted }).
#[test]
fn decode_calldata_refuses_contract_or_selector_mismatch() {
    // Arrange
    let params = build_decode_archive_envelope_calldata_params(
        DecodeArchiveEnvelopeCalldataParamsOverrides::default(),
    );
    let cases = [
        (
            "wrong_contract_address",
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                to_address: Some([0x99_u8; EVM_PRINCIPAL_ID_BYTES]),
                ..Default::default()
            }),
        ),
        (
            "zero_contract_address",
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                to_address: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                ..Default::default()
            }),
        ),
        (
            "truncated_selector",
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                calldata_bytes: Some(vec![0x11, 0x07]),
                ..Default::default()
            }),
        ),
        (
            "wrong_selector",
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                calldata_bytes: Some(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00]),
                ..Default::default()
            }),
        ),
    ];

    // Act & Assert
    for (_case_name, raw) in cases {
        assert_eq!(
            decode_archive_envelope_from_calldata(params, &raw),
            Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            })),
        );
    }
} // decode_calldata_refuses_contract_or_selector_mismatch

/// Covers: XA-01@v2, CD-04, CR-04@v3, BRANCH-DECODE-CALLDATA-MALFORMED-ABI-OR-PRODUCT-RECEIPT
/// Contract: decode_archive_envelope_from_calldata refuses misaligned ABI payloads, all-zero identifiers, and mismatched statement cross-checks.
/// Arrange: misaligned ABI body after valid selector, zero deployment_id calldata, and calldata omitting an expected statement.
/// Act: invoke decode_archive_envelope_from_calldata on each malformed case.
/// Assert: every case returns Err(BaseChainErrorDetail::ArchiveRecovery { .. }) or Err(BaseChainErrorDetail::AbiDecode { .. }).
#[test]
fn decode_calldata_refuses_malformed_abi_zero_ids_and_missing_statement() {
    // Arrange
    let base_params = build_decode_archive_envelope_calldata_params(
        DecodeArchiveEnvelopeCalldataParamsOverrides::default(),
    );
    let misaligned =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            calldata_bytes: Some(vec![0x11, 0x07, 0xA7, 0x07, 0xAA, 0xBB]),
            ..Default::default()
        });
    let (_, _, _, _, mint_envelope) = build_bn254_mint_statement_fixture();
    let zero_dep_calldata = build_valid_archive_envelope_calldata_bytes(
        [0_u8; BYTES64_IDENTIFIER_BYTES],
        [0x22_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
        0_u64,
        [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
        DeliveryPurpose::Mint,
        &mint_envelope,
        None,
    );
    let zero_dep_frame =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            calldata_bytes: Some(zero_dep_calldata),
            ..Default::default()
        });
    let expect_stmt_params = build_decode_archive_envelope_calldata_params(
        DecodeArchiveEnvelopeCalldataParamsOverrides {
            expected_statement_form: Some(Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
            )),
            ..Default::default()
        },
    );
    let no_stmt_frame = build_base_archive_raw_transaction_frame(
        BaseArchiveRawTransactionFrameOverrides::default(),
    );

    // Act
    let misaligned_res = decode_archive_envelope_from_calldata(base_params, &misaligned);
    let zero_dep_res = decode_archive_envelope_from_calldata(base_params, &zero_dep_frame);
    let missing_stmt_res =
        decode_archive_envelope_from_calldata(expect_stmt_params, &no_stmt_frame);

    // Assert
    assert_eq!(
        misaligned_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })),
    );
    assert_eq!(
        zero_dep_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })),
    );
    assert_eq!(
        missing_stmt_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })),
    );
} // decode_calldata_refuses_malformed_abi_zero_ids_and_missing_statement

/// Covers: CD-04, CR-04@v3, BRANCH-DECODE-CALLDATA-SUCCESS
/// Contract: decode_archive_envelope_from_calldata decodes valid Stage-1 Base calldata into RecoveredArchiveEnvelope tagged TransactionCalldata.
/// Arrange: valid VerifyAndSettleDelivery calldata frame and matching DecodeArchiveEnvelopeCalldataParams.
/// Act: call decode_archive_envelope_from_calldata and inspect RecoveredArchiveEnvelope getters.
/// Assert: returns Ok with TransactionCalldata source_kind, Hard settlement_tier, BonehBoyenBn254AssetElGamal form, and statement None.
#[test]
fn decode_calldata_succeeds_for_valid_stage_one_envelope() {
    // Arrange
    let params = build_decode_archive_envelope_calldata_params(
        DecodeArchiveEnvelopeCalldataParamsOverrides::default(),
    );
    let frame = build_base_archive_raw_transaction_frame(
        BaseArchiveRawTransactionFrameOverrides::default(),
    );

    // Act
    let recovered =
        decode_archive_envelope_from_calldata(params, &frame).expect("valid calldata decodes");

    // Assert
    assert_eq!(
        recovered.source_kind(),
        BaseArchiveEnvelopeSourceKind::TransactionCalldata
    );
    assert_eq!(recovered.tx_hash(), &frame.tx_hash);
    assert_eq!(recovered.block_number(), frame.block_number);
    assert_eq!(recovered.settlement_tier(), SettlementTierIdentifier::Hard);
    assert_eq!(
        recovered.envelope_form(),
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
    );
    assert_eq!(recovered.delivery_purpose(), DeliveryPurpose::Mint);
    assert!(recovered.statement().is_none());
} // decode_calldata_succeeds_for_valid_stage_one_envelope

/// Covers: CD-04, CR-04@v3, BRANCH-DECODE-CALLDATA-SUCCESS
/// Contract: decode_archive_envelope_from_calldata validates a full Stage-1 Base DeliveryStatementProduct via decode_receipt and populates RecoveredArchiveEnvelope::statement().
/// Arrange: canonical BN254 mint DeliveryStatementProduct and matching VerifyAndSettleDelivery calldata with expected_statement_form Some(ChainedSchnorrBn254AssetMint).
/// Act: invoke decode_archive_envelope_from_calldata and inspect recovered.statement() and recovered.envelope().
/// Assert: returns Ok with recovered.statement() == Some(&expected_statement) and recovered.envelope() == &expected_envelope.
#[test]
fn decode_calldata_succeeds_with_expected_statement_form() {
    // Arrange
    let (expected_stmt, ent, interval, recip, env) = build_bn254_mint_statement_fixture();
    let calldata = build_valid_archive_envelope_calldata_bytes(
        [0x11_u8; BYTES64_IDENTIFIER_BYTES],
        ent,
        interval,
        recip,
        DeliveryPurpose::Mint,
        &env,
        Some(&expected_stmt),
    );
    let frame = build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
        calldata_bytes: Some(calldata),
        ..Default::default()
    });
    let params = build_decode_archive_envelope_calldata_params(
        DecodeArchiveEnvelopeCalldataParamsOverrides {
            expected_statement_form: Some(Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
            )),
            ..Default::default()
        },
    );

    // Act
    let recovered =
        decode_archive_envelope_from_calldata(params, &frame).expect("valid statement decodes");

    // Assert
    assert_eq!(recovered.statement(), Some(&expected_stmt));
    assert_eq!(recovered.envelope(), &env);
} // decode_calldata_succeeds_with_expected_statement_form

/// Covers: XA-01@v2, CD-04, CR-04@v3, BRANCH-DECODE-CALLDATA-MALFORMED-ABI-OR-PRODUCT-RECEIPT
/// Contract: decode_archive_envelope_from_calldata refuses calldata whose DeliveryStatementProduct disagrees on recipient_principal, entitlement_id, interval_index, EnvelopeProduct, or statement form.
/// Arrange: valid BN254 mint statement paired with calldata disagreeing on each cross-checked field in turn plus a mismatched expected_statement_form.
/// Act: invoke decode_archive_envelope_from_calldata on each mismatched case.
/// Assert: every case returns Err(BaseChainErrorDetail::ArchiveRecovery { reason: CalldataFrameCorrupted }).
#[test]
fn decode_calldata_refuses_mismatched_statement_fields() {
    // Arrange
    let (stmt, ent, interval, recip, env) = build_bn254_mint_statement_fixture();
    let alt_env = build_default_bn254_envelope();
    let mint_form = DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint;
    let cases = [
        ([0x99_u8; 32], interval, recip, &env, mint_form),
        (ent, interval + 1, recip, &env, mint_form),
        (ent, interval, [0x99_u8; 20], &env, mint_form),
        (ent, interval, recip, &alt_env, mint_form),
        (
            ent,
            interval,
            recip,
            &env,
            DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer,
        ),
    ];

    // Act & Assert
    for (case_ent, case_interval, case_recip, case_env, expected_form) in cases {
        let calldata = build_valid_archive_envelope_calldata_bytes(
            [0x11_u8; BYTES64_IDENTIFIER_BYTES],
            case_ent,
            case_interval,
            case_recip,
            DeliveryPurpose::Mint,
            case_env,
            Some(&stmt),
        );
        let frame =
            build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
                calldata_bytes: Some(calldata),
                ..Default::default()
            });
        let params = build_decode_archive_envelope_calldata_params(
            DecodeArchiveEnvelopeCalldataParamsOverrides {
                expected_statement_form: Some(Some(expected_form)),
                ..Default::default()
            },
        );
        assert_eq!(
            decode_archive_envelope_from_calldata(params, &frame),
            Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            })),
        );
    }
} // decode_calldata_refuses_mismatched_statement_fields

/// Covers: XA-01@v2, CD-04, BRANCH-DECODE-LOG-CEILING-OR-EMITTER-TOPIC-MISMATCH
/// Contract: decode_archive_envelope_from_log refuses invalid ceilings/forms with CalldataFrameCorrupted and emitter/topic mismatches with EnvelopeEventMissing.
/// Arrange: table of ceiling/form violations and emitter/topic mismatch logs.
/// Act: invoke decode_archive_envelope_from_log on each case.
/// Assert: ceiling/form cases return CalldataFrameCorrupted and emitter/topic mismatches return EnvelopeEventMissing.
#[test]
fn decode_log_refuses_ceiling_form_and_emitter_topic_mismatch() {
    // Arrange
    let valid_log = build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides::default());
    let default_params = build_decode_archive_envelope_log_params(
        DecodeArchiveEnvelopeLogParamsOverrides::default(),
    );
    let cases = [
        (
            "zero_ceiling",
            build_decode_archive_envelope_log_params(DecodeArchiveEnvelopeLogParamsOverrides {
                max_event_data_bytes: Some(0),
                ..Default::default()
            }),
            valid_log.clone(),
            BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        ),
        (
            "ceiling_above_max",
            build_decode_archive_envelope_log_params(DecodeArchiveEnvelopeLogParamsOverrides {
                max_event_data_bytes: Some(MAX_ARCHIVE_EVENT_DATA_BYTES + 1),
                ..Default::default()
            }),
            valid_log.clone(),
            BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        ),
        (
            "non_stage_one_form",
            build_decode_archive_envelope_log_params(DecodeArchiveEnvelopeLogParamsOverrides {
                expected_envelope_form: Some(
                    EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                ),
                ..Default::default()
            }),
            valid_log.clone(),
            BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        ),
        (
            "empty_topics",
            default_params,
            build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
                topics: Some(Vec::new()),
                ..Default::default()
            }),
            BaseArchiveRecoveryReason::EnvelopeEventMissing,
        ),
        (
            "wrong_emitter",
            default_params,
            build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
                emitter_address: Some([0x99_u8; EVM_PRINCIPAL_ID_BYTES]),
                ..Default::default()
            }),
            BaseArchiveRecoveryReason::EnvelopeEventMissing,
        ),
        (
            "wrong_topic_zero",
            default_params,
            build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
                topics: Some(vec![
                    BaseArchiveEventKind::DeploymentRegistered.topic_zero(),
                    [0_u8; EVM_LOG_TOPIC_BYTES],
                    [0x22_u8; EVM_LOG_TOPIC_BYTES],
                ]),
                ..Default::default()
            }),
            BaseArchiveRecoveryReason::EnvelopeEventMissing,
        ),
    ];

    // Act & Assert
    for (_case_name, params, raw_log, expected_reason) in cases {
        assert_eq!(
            decode_archive_envelope_from_log(params, &raw_log),
            Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: expected_reason,
            })),
        );
    }
} // decode_log_refuses_ceiling_form_and_emitter_topic_mismatch

/// Covers: XA-01@v2, CD-04, CR-04@v3, BRANCH-DECODE-LOG-MALFORMED-TOPICS-OR-ENVELOPE-RECEIPT, BRANCH-DECODE-LOG-SUCCESS
/// Contract: decode_archive_envelope_from_log refuses non-canonical indexed topics or corrupted data_bytes and succeeds for valid DeliveryEnvelopeRecorded logs.
/// Arrange: valid log, log with non-zero top-12 bytes in recipient topic, and log with truncated data_bytes.
/// Act: invoke decode_archive_envelope_from_log on all three logs.
/// Assert: malformed logs return CalldataFrameCorrupted; valid log returns Ok with EventLog source_kind and statement None.
#[test]
fn decode_log_validates_topics_and_succeeds_for_valid_event() {
    // Arrange
    let params = build_decode_archive_envelope_log_params(
        DecodeArchiveEnvelopeLogParamsOverrides::default(),
    );
    let valid_log = build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides::default());
    let bad_topic_log = build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
        topics: Some(vec![
            BaseArchiveEventKind::DeliveryEnvelopeRecorded.topic_zero(),
            [0xFF_u8; EVM_LOG_TOPIC_BYTES],
            [0x22_u8; EVM_LOG_TOPIC_BYTES],
        ]),
        ..Default::default()
    });
    let truncated_data_log = build_base_archive_raw_event_log(BaseArchiveRawEventLogOverrides {
        data_bytes: Some(vec![0xAA_u8; 10]),
        ..Default::default()
    });

    // Act
    let bad_topic_res = decode_archive_envelope_from_log(params, &bad_topic_log);
    let truncated_res = decode_archive_envelope_from_log(params, &truncated_data_log);
    let ok_res = decode_archive_envelope_from_log(params, &valid_log).expect("valid log decodes");

    // Assert
    assert_eq!(
        bad_topic_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })),
    );
    assert_eq!(
        truncated_res,
        Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })),
    );
    assert_eq!(
        ok_res.source_kind(),
        BaseArchiveEnvelopeSourceKind::EventLog
    );
    assert!(ok_res.statement().is_none());
} // decode_log_validates_topics_and_succeeds_for_valid_event
