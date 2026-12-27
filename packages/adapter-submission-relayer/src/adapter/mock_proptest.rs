//! Persisted fuzz regression fixtures, standalone function mock, and seeded `proptest` malformed wire-response generator for [`super`].

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionReceiptConstructorParamsOverrides, SubmissionReceiptFormDescriptor,
    SubmissionReceiptViewOverrides, SubmissionSettlementStatus, build_submission_receipt,
    build_submission_receipt_view,
};

use crate::settings::MAX_RELAYER_RESPONSE_BODY_BYTES;

use super::interface::{
    RelayerAdapterFuzzRegressionCase, RelayerWireBytesStrategy, RelayerWireDecodeDeps,
    RelayerWireDecodeParams, RelayerWireDecodePayload, RelayerWireDecodeReturn,
    RelayerWireResponse,
};

const DEFAULT_TX_ID_HEX: &str = "9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a";

/// Persisted reduced fuzz regression fixtures replayed by unit tests and `fuzz/fuzz_targets/adapter.rs`.
#[must_use]
pub fn relayer_adapter_fuzz_regression_cases() -> Vec<RelayerAdapterFuzzRegressionCase> {
    vec![
        RelayerAdapterFuzzRegressionCase {
            http_status_code: 200_u16,
            raw_body: Vec::new(),
        },
        RelayerAdapterFuzzRegressionCase {
            http_status_code: 503_u16,
            raw_body: br#"{"schema_version":"v1","status":"transient_unavailable"}"#.to_vec(),
        },
        RelayerAdapterFuzzRegressionCase {
            http_status_code: 400_u16,
            raw_body: br#"{"schema_version":"v1","status":"policy_refused"}"#.to_vec(),
        },
        RelayerAdapterFuzzRegressionCase {
            http_status_code: 200_u16,
            raw_body: vec![0xFF_u8, 0xFE_u8, 0x00_u8],
        },
        RelayerAdapterFuzzRegressionCase {
            http_status_code: 200_u16,
            raw_body: br#"{"schema_version":"v2","status":"absent","observed_at_unix_millis":1700000000000}"#.to_vec(),
        },
        RelayerAdapterFuzzRegressionCase {
            http_status_code: 200_u16,
            raw_body: br#"{"schema_version":"v1","status":"absent","observed_at_unix_millis":1700000000000,"extra_key":1}"#.to_vec(),
        },
        RelayerAdapterFuzzRegressionCase {
            http_status_code: 200_u16,
            raw_body: format!(
                r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"provisional_reserved","settlement_tier":"soft","tx_or_operation_id_hex":"{}","settled_at_unix_millis":1700000000000,"sponsorship_units_consumed":1}}"#,
                "0".repeat(128)
            )
            .into_bytes(),
        },
    ]
}

/// Standalone function mock matching [`super::DecodeRelayerWireResponseFn`].
pub fn mock_decode_relayer_wire_response(
    _deps: &RelayerWireDecodeDeps,
    params: RelayerWireDecodeParams,
    _payload: RelayerWireDecodePayload<'_>,
) -> RelayerWireDecodeReturn {
    let (form_descriptor, settlement_status) = match params.finality_mode {
        SubmissionFinalityMode::Compensable => (
            SubmissionReceiptFormDescriptor::ProvisionalReservation,
            SubmissionSettlementStatus::ProvisionalReserved,
        ),
        SubmissionFinalityMode::Resumable => (
            SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            SubmissionSettlementStatus::ConfirmedAtTier,
        ),
        SubmissionFinalityMode::Terminal => (
            SubmissionReceiptFormDescriptor::OnChainCommit,
            SubmissionSettlementStatus::BroadcastCommitted,
        ),
    };
    let view = build_submission_receipt_view(SubmissionReceiptViewOverrides {
        identifier: Some(SubmissionIdentifier::Relayer),
        funding_mode: Some(SubmissionFundingMode::Sponsored),
        finality_mode: Some(params.finality_mode),
        settlement_status: Some(settlement_status),
        settlement_tier: Some(params.minimum_confirmation_tier),
        deduplication_key: Some(params.deduplication_key),
        settled_at_unix_millis: Some(params.min_observed_at_unix_millis.max(1)),
        sponsorship_units_consumed: Some(params.max_sponsor_units.min(1)),
        ..SubmissionReceiptViewOverrides::default()
    });
    let receipt = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    });
    Ok(RelayerWireResponse::Receipt(receipt))
}

/// Multi-sample seeded `proptest` strategy generating malformed `(http_status_code, raw_body)` wire pairs (`RO-04`, `XA-04`, `LC-13@v3`, `LC07@v3`).
pub fn arb_malformed_relayer_wire_response_bytes() -> RelayerWireBytesStrategy {
    prop_oneof![
        Just((200_u16, Vec::new())),
        (1_usize..=256_usize).prop_map(|extra| {
            (
                200_u16,
                vec![b' '; MAX_RELAYER_RESPONSE_BODY_BYTES.saturating_add(extra)],
            )
        }),
        proptest::collection::vec(any::<u8>(), 1..=64).prop_map(|mut bytes| {
            bytes[0] = 0xFF_u8;
            (200_u16, bytes)
        }),
        prop_oneof![
            Just(400_u16),
            Just(401_u16),
            Just(403_u16),
            Just(404_u16),
            Just(429_u16),
            Just(500_u16),
            Just(502_u16),
            Just(503_u16),
            Just(504_u16),
        ]
        .prop_map(|status| (status, br#"{"schema_version":"v1","status":"absent"}"#.to_vec())),
        Just((
            200_u16,
            br#"{"schema_version":"v1","status":"absent","observed_at_unix_millis":1700000000000,"unexpected_field":true}"#.to_vec(),
        )),
        Just((
            200_u16,
            format!(
                r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"provisional_reserved","settlement_tier":"soft","tx_or_operation_id_hex":"{}","settled_at_unix_millis":1700000000000,"sponsorship_units_consumed":1}}"#,
                "0".repeat(128)
            )
            .into_bytes(),
        )),
        Just((
            200_u16,
            format!(
                r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"paymaster","funding_mode":"self_funded","settlement_status":"provisional_reserved","settlement_tier":"soft","tx_or_operation_id_hex":"{DEFAULT_TX_ID_HEX}","settled_at_unix_millis":1700000000000,"sponsorship_units_consumed":0}}"#
            )
            .into_bytes(),
        )),
        Just((
            200_u16,
            format!(
                r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"provisional_reserved","settlement_tier":"soft","deduplication_key_commitment_hex":"{}","tx_or_operation_id_hex":"{DEFAULT_TX_ID_HEX}","settled_at_unix_millis":1700000000000,"sponsorship_units_consumed":1}}"#,
                "ff".repeat(64)
            )
            .into_bytes(),
        )),
        Just((
            200_u16,
            format!(
                r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"confirmed_at_tier","settlement_tier":"included","tx_or_operation_id_hex":"{DEFAULT_TX_ID_HEX}","settled_at_unix_millis":1,"sponsorship_units_consumed":1}}"#
            )
            .into_bytes(),
        )),
    ]
    .boxed()
}
