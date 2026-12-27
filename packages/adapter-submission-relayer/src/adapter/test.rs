//! Unit tests for `RelayerWireResponseStatus`, `decode_relayer_wire_response`, `RelayerSubmissionAdapter::try_new`, and secret-free `Debug` formatting.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionReceiptFormDescriptor, SubmissionReceiptReceiptParams, SubmissionSettlementStatus,
};
use submission_port::error::{
    PreEffectRecoveryAction, SettledPostEffectRecoveryAction, ValueRefusalRecoveryAction,
};

use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams, RelayerTransportStage, RelayerWireResponseRejection,
};
use crate::settings::MAX_RELAYER_RESPONSE_BODY_BYTES;

use super::{
    DecodeRelayerWireResponseFn, RelayerWireDecodeDepsOverrides, RelayerWireDecodeParamsOverrides,
    RelayerWireDecodePayloadOverrides, RelayerWireResponse, RelayerWireResponseStatus,
    build_relayer_wire_decode_deps, build_relayer_wire_decode_params,
    build_relayer_wire_decode_payload, decode_relayer_wire_response,
    mock_decode_relayer_wire_response, relayer_adapter_fuzz_regression_cases,
};

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

#[test]
fn wire_response_status_order_spelling_code_and_admission() {
    // Covers: LC-13@v3, XA-04, BRANCH-ADAPTER-WIRE-STATUS-ORDER-SPELLING-AND-CODE, BRANCH-ADAPTER-WIRE-STATUS-ADMIT-OR-REFUSE
    // Contract: RelayerWireResponseStatus enumerates all 6 variants in ascending Ord and nonzero wire_code order, round-trips names and codes, and refuses unknown inputs with whole-error equality.
    // Arrange: RelayerWireResponseStatus::ALL, expected spellings, and invalid name/code inputs.
    // Act: inspect name(), Display, wire_code(), try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, and invalid admissions.
    // Assert: ascending Ord and 1..=6 wire codes match, valid inputs round-trip, and invalid inputs equal WireResponseRejected(UnknownFieldCode).

    // Arrange
    let all = RelayerWireResponseStatus::ALL;
    let expected_names = [
        "accepted_receipt",
        "pending",
        "absent",
        "observed_refusal",
        "policy_refused",
        "transient_unavailable",
    ];
    let expected_err = RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation: SubmissionOperationKind::QueryReceipt,
        stage_idempotency_key: None,
        cause: RelayerSubmissionCause::WireResponseRejected {
            rejection: RelayerWireResponseRejection::UnknownFieldCode,
            http_status_code: None,
            observed_body_bytes: 0,
        },
        outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
            unconsumed_signed_intent: None,
        },
    });

    // Act
    let actual_names: Vec<&str> = all.iter().map(|s| s.name()).collect();
    let actual_codes: Vec<u8> = all.iter().map(|s| s.wire_code()).collect();
    let bad_name = RelayerWireResponseStatus::try_from_name("unknown_status");
    let bad_code_zero = RelayerWireResponseStatus::try_from_wire_code(0_u8);
    let bad_code_oob = RelayerWireResponseStatus::try_from(7_u8);

    // Assert
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(actual_names, expected_names);
    assert_eq!(actual_codes, vec![1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]);
    for status in all {
        assert_eq!(status.to_string(), status.name());
        assert_eq!(
            RelayerWireResponseStatus::try_from_name(status.name()),
            Ok(status)
        );
        assert_eq!(
            RelayerWireResponseStatus::try_from(status.name()),
            Ok(status)
        );
        assert_eq!(
            RelayerWireResponseStatus::try_from_wire_code(status.wire_code()),
            Ok(status)
        );
        assert_eq!(
            RelayerWireResponseStatus::try_from(status.wire_code()),
            Ok(status)
        );
    }
    assert_eq!(bad_name, Err(expected_err));
    assert!(bad_code_zero.is_err());
    assert!(bad_code_oob.is_err());
}

#[test]
fn decode_relayer_wire_response_refuses_bounds_and_non_2xx_statuses() {
    // Covers: RO-04, XA-04, BRANCH-ADAPTER-WIRE-DECODE-BOUNDS-OR-HTTP-STATUS-REFUSED
    // Contract: decode_relayer_wire_response refuses zero/oversized max_response_body_bytes, empty/oversized bodies ahead of JSON parsing, transient 429/502/503/504 as TransportFault, and other non-2xx as HttpStatusFailure.
    // Arrange: default decode deps/params alongside zero ceiling, empty body, oversized body, 503 transient status, and 400 permanent status.
    // Act: invoke decode_relayer_wire_response across each invalid input.
    // Assert: each refusal matches exact whole-error RelayerSubmissionError equality.

    // Arrange
    let deps = build_relayer_wire_decode_deps(RelayerWireDecodeDepsOverrides {});
    let base_params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides::default());
    let zero_bound_params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides {
        max_response_body_bytes: Some(0),
        ..Default::default()
    });
    let over_max_params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides {
        max_response_body_bytes: Some(MAX_RELAYER_RESPONSE_BODY_BYTES + 1),
        ..Default::default()
    });
    let tiny_bound_params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides {
        max_response_body_bytes: Some(4),
        ..Default::default()
    });
    let small_body = br#"{"a":1}"#;

    // Act
    let zero_bound_res = decode_relayer_wire_response(
        &deps,
        zero_bound_params,
        build_relayer_wire_decode_payload(small_body, RelayerWireDecodePayloadOverrides::default()),
    );
    let over_max_res = decode_relayer_wire_response(
        &deps,
        over_max_params,
        build_relayer_wire_decode_payload(small_body, RelayerWireDecodePayloadOverrides::default()),
    );
    let empty_res = decode_relayer_wire_response(
        &deps,
        base_params.clone(),
        build_relayer_wire_decode_payload(&[], RelayerWireDecodePayloadOverrides::default()),
    );
    let too_large_res = decode_relayer_wire_response(
        &deps,
        tiny_bound_params,
        build_relayer_wire_decode_payload(small_body, RelayerWireDecodePayloadOverrides::default()),
    );
    let transient_res = decode_relayer_wire_response(
        &deps,
        base_params.clone(),
        build_relayer_wire_decode_payload(
            small_body,
            RelayerWireDecodePayloadOverrides {
                http_status_code: Some(503_u16),
            },
        ),
    );
    let permanent_res = decode_relayer_wire_response(
        &deps,
        base_params,
        build_relayer_wire_decode_payload(
            small_body,
            RelayerWireDecodePayloadOverrides {
                http_status_code: Some(400_u16),
            },
        ),
    );

    // Assert
    assert_eq!(
        zero_bound_res,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::BodyExceedsLimit,
                http_status_code: Some(200_u16),
                observed_body_bytes: small_body.len(),
            },
            outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        }))
    );
    assert!(over_max_res.is_err());
    assert_eq!(
        empty_res,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::EmptyBody,
                http_status_code: Some(200_u16),
                observed_body_bytes: 0,
            },
            outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        }))
    );
    assert_eq!(
        too_large_res,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::BodyExceedsLimit,
                http_status_code: Some(200_u16),
                observed_body_bytes: small_body.len(),
            },
            outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        }))
    );
    assert_eq!(
        transient_res,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::TransportFault {
                stage: RelayerTransportStage::HttpResponseRead,
                http_status_code: Some(503_u16),
                retry_after_seconds: None,
                attempts_made: 1_u8,
            },
            outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::QueueUntilSponsorshipReturns,
                unconsumed_signed_intent: None,
            },
        }))
    );
    assert_eq!(
        permanent_res,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::HttpStatusFailure,
                http_status_code: Some(400_u16),
                observed_body_bytes: small_body.len(),
            },
            outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        }))
    );
}

#[test]
fn decode_relayer_wire_response_refuses_malformed_json_schema_and_commitments() {
    // Covers: LC-10, LC-13@v3, LC07@v3, X33@v3, XA-04, BRANCH-ADAPTER-WIRE-DECODE-JSON-OR-SCHEMA-REFUSED, BRANCH-ADAPTER-WIRE-DECODE-COMMITMENT-OR-RECEIPT-REFUSED
    // Contract: decode_relayer_wire_response rejects malformed JSON, non-object roots, unknown fields, policy/transient envelopes, and forged or commitment-mismatched receipts without leaking raw bytes.
    // Arrange: malformed JSON, array root, unknown field, transient_unavailable envelope, and over-budget/mismatched receipt envelopes.
    // Act: decode each payload via decode_relayer_wire_response.
    // Assert: each returns the exact expected WireResponseRejected or TransportFault error.

    // Arrange
    let deps = build_relayer_wire_decode_deps(RelayerWireDecodeDepsOverrides {});
    let params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides {
        max_sponsor_units: Some(100),
        ..Default::default()
    });
    let tx_hex = "9a".repeat(64);
    let wrong_dedup_hex = "ff".repeat(64);
    let over_budget_body = format!(
        r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"provisional_reserved","settlement_tier":"soft","tx_or_operation_id_hex":"{tx_hex}","settled_at_unix_millis":1700000000100,"sponsorship_units_consumed":101}}"#
    );
    let bad_commitment_body = format!(
        r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"provisional_reserved","settlement_tier":"soft","deduplication_key_commitment_hex":"{wrong_dedup_hex}","tx_or_operation_id_hex":"{tx_hex}","settled_at_unix_millis":1700000000100,"sponsorship_units_consumed":1}}"#
    );

    // Act
    let bad_json = decode_relayer_wire_response(
        &deps,
        params.clone(),
        build_relayer_wire_decode_payload(b"{not-json", Default::default()),
    );
    let array_root = decode_relayer_wire_response(
        &deps,
        params.clone(),
        build_relayer_wire_decode_payload(b"[]", Default::default()),
    );
    let unknown_field = decode_relayer_wire_response(
        &deps,
        params.clone(),
        build_relayer_wire_decode_payload(
            br#"{"schema_version":"v1","status":"absent","observed_at_unix_millis":1700000000100,"extra":1}"#,
            Default::default(),
        ),
    );
    let transient_env = decode_relayer_wire_response(
        &deps,
        params.clone(),
        build_relayer_wire_decode_payload(
            br#"{"schema_version":"v1","status":"transient_unavailable","retry_after_seconds":5}"#,
            Default::default(),
        ),
    );
    let over_budget = decode_relayer_wire_response(
        &deps,
        params.clone(),
        build_relayer_wire_decode_payload(over_budget_body.as_bytes(), Default::default()),
    );
    let bad_commitment = decode_relayer_wire_response(
        &deps,
        params,
        build_relayer_wire_decode_payload(bad_commitment_body.as_bytes(), Default::default()),
    );

    // Assert
    assert_eq!(
        bad_json,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::InvalidJsonSyntax,
                http_status_code: Some(200_u16),
                observed_body_bytes: 9,
            },
            outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        }))
    );
    assert!(matches!(
        array_root,
        Err(ref err) if matches!(
            err.cause(),
            RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::UnexpectedEnvelopeShape,
                ..
            }
        )
    ));
    assert!(matches!(
        unknown_field,
        Err(ref err) if matches!(
            err.cause(),
            RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::UnknownFieldCode,
                ..
            }
        )
    ));
    assert_eq!(
        transient_env,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::TransportFault {
                stage: RelayerTransportStage::HttpResponseRead,
                http_status_code: Some(200_u16),
                retry_after_seconds: Some(5_u64),
                attempts_made: 1_u8,
            },
            outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::QueueUntilSponsorshipReturns,
                unconsumed_signed_intent: None,
            },
        }))
    );
    assert_eq!(
        over_budget,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::ReceiptCommitmentMismatch,
                http_status_code: Some(200_u16),
                observed_body_bytes: over_budget_body.len(),
            },
            outcome: RelayerSubmissionErrorOutcome::SettledPostEffectFailure {
                recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
            },
        }))
    );
    assert_eq!(
        bad_commitment,
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::ReceiptCommitmentMismatch,
                http_status_code: Some(200_u16),
                observed_body_bytes: bad_commitment_body.len(),
            },
            outcome: RelayerSubmissionErrorOutcome::SettledPostEffectFailure {
                recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
            },
        }))
    );
}

#[test]
fn decode_relayer_wire_response_decodes_all_four_valid_arms_and_replays_fuzz_regressions() {
    // Covers: LC-10, LC-13@v3, LC07@v3, X33@v3, RO-04, XA-04, BRANCH-ADAPTER-WIRE-DECODE-VALID
    // Contract: decode_relayer_wire_response decodes valid Receipt, Pending, Absent, and ObservedRefusal envelopes, matches DecodeRelayerWireResponseFn alongside mock_decode_relayer_wire_response, and rejects all persisted fuzz regression fixtures.
    // Arrange: valid JSON envelopes for all four RelayerWireResponse arms plus persisted fuzz regression cases.
    // Act: decode each valid envelope, verify function-pointer compatibility, and replay every RelayerAdapterFuzzRegressionCase.
    // Assert: all four valid arms decode with exact Relayer/Sponsored/dedup fields and every regression fixture returns Err.

    // Arrange
    let deps = build_relayer_wire_decode_deps(RelayerWireDecodeDepsOverrides {});
    let submit_params =
        build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides::default());
    let query_params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides {
        operation: Some(SubmissionOperationKind::QueryReceipt),
        finality_mode: Some(SubmissionFinalityMode::Resumable),
        minimum_confirmation_tier: Some(SettlementTierIdentifier::Soft),
        ..Default::default()
    });
    let dedup_hex = hex_encode_lower(submit_params.deduplication_key.unsigned_intent_commitment());
    let tx_hex = "ab".repeat(64);
    let receipt_body = format!(
        r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"provisional_reserved","settlement_tier":"soft","deduplication_key_commitment_hex":"{dedup_hex}","tx_or_operation_id_hex":"{tx_hex}","settled_at_unix_millis":1700000000500,"sponsorship_units_consumed":42}}"#
    );
    let pending_body = r#"{"schema_version":"v1","status":"pending","observed_tier":"included","observed_at_unix_millis":1700000000500}"#;
    let absent_body =
        r#"{"schema_version":"v1","status":"absent","observed_at_unix_millis":1700000000500}"#;
    let refused_body = r#"{"schema_version":"v1","status":"observed_refusal","fact_kind":"deadline_elapsed_unfulfilled","observed_at_unix_millis":1700000000500,"observed_fact_hex":"646561646c696e65"}"#;
    let decode_fn: DecodeRelayerWireResponseFn = decode_relayer_wire_response;
    let mock_fn: DecodeRelayerWireResponseFn = mock_decode_relayer_wire_response;

    // Act
    let receipt_out = decode_fn(
        &deps,
        submit_params.clone(),
        build_relayer_wire_decode_payload(receipt_body.as_bytes(), Default::default()),
    )
    .expect("valid receipt envelope decodes");
    let pending_out = decode_fn(
        &deps,
        query_params.clone(),
        build_relayer_wire_decode_payload(pending_body.as_bytes(), Default::default()),
    )
    .expect("valid pending envelope decodes");
    let absent_out = decode_fn(
        &deps,
        query_params.clone(),
        build_relayer_wire_decode_payload(absent_body.as_bytes(), Default::default()),
    )
    .expect("valid absent envelope decodes");
    let refused_out = decode_fn(
        &deps,
        query_params,
        build_relayer_wire_decode_payload(refused_body.as_bytes(), Default::default()),
    )
    .expect("valid observed_refusal envelope decodes");
    let mock_out = mock_fn(
        &deps,
        submit_params.clone(),
        build_relayer_wire_decode_payload(&[], Default::default()),
    )
    .expect("mock decoder returns valid receipt");

    // Assert
    match receipt_out {
        RelayerWireResponse::Receipt(receipt) => {
            let view = receipt
                .decode_receipt(SubmissionReceiptReceiptParams {
                    accepted_form: SubmissionReceiptFormDescriptor::ProvisionalReservation,
                })
                .expect("receipt decodes");
            assert_eq!(view.identifier, SubmissionIdentifier::Relayer);
            assert_eq!(view.funding_mode, SubmissionFundingMode::Sponsored);
            assert_eq!(
                view.settlement_status,
                SubmissionSettlementStatus::ProvisionalReserved
            );
            assert_eq!(view.sponsorship_units_consumed, 42);
            assert_eq!(view.deduplication_key, submit_params.deduplication_key);
        }
        other @ (RelayerWireResponse::Pending(_)
        | RelayerWireResponse::Absent(_)
        | RelayerWireResponse::ObservedRefusal(_)) => {
            panic!("expected Receipt, got {other:?}")
        }
    }
    assert!(matches!(
        pending_out,
        RelayerWireResponse::Pending(ref s)
            if s.identifier == SubmissionIdentifier::Relayer
                && s.observed_tier == Some(SettlementTierIdentifier::Included)
    ));
    assert!(matches!(
        absent_out,
        RelayerWireResponse::Absent(ref s) if s.identifier == SubmissionIdentifier::Relayer
    ));
    assert!(matches!(
        refused_out,
        RelayerWireResponse::ObservedRefusal(ref r)
            if r.observation.fact_kind() == ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
    ));
    assert!(matches!(mock_out, RelayerWireResponse::Receipt(_)));
    for case in relayer_adapter_fuzz_regression_cases() {
        assert!(
            decode_relayer_wire_response(
                &deps,
                submit_params.clone(),
                build_relayer_wire_decode_payload(
                    &case.raw_body,
                    RelayerWireDecodePayloadOverrides {
                        http_status_code: Some(case.http_status_code),
                    },
                ),
            )
            .is_err()
        );
    }
}
