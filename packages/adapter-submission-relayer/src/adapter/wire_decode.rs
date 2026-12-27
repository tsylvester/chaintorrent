//! Bounded untrusted relayer HTTP/JSON wire-response decoder [`decode_relayer_wire_response`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use serde_json::{Map, Value};
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionReceipt,
    SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor,
    SubmissionReceiptReceiptParams, SubmissionReceiptView, SubmissionSettlementStatus,
};
use submission_port::port::{
    SubmissionAbsentStatus, SubmissionObservedRefusal, SubmissionPendingStatus,
};

use crate::error::RelayerWireResponseRejection;
use crate::settings::MAX_RELAYER_RESPONSE_BODY_BYTES;

use super::interface::{
    RELAYER_WIRE_ENVELOPE_SCHEMA_VERSION_V1, RelayerWireDecodeDeps, RelayerWireDecodeParams,
    RelayerWireDecodePayload, RelayerWireDecodeReturn, RelayerWireResponse,
    RelayerWireResponseStatus,
};
use super::wire_status::{
    decode_lower_hex_64, decode_lower_hex_bytes, reject_unknown_keys, require_str, require_u64,
    transient_transport_fault, verify_optional_dedup_commitment, wire_commitment_refusal,
    wire_value_refusal,
};

fn decode_accepted_receipt(
    obj: &Map<String, Value>,
    params: RelayerWireDecodeParams,
    http_status_code: u16,
    body_len: usize,
) -> RelayerWireDecodeReturn {
    const ALLOWED: &[&str] = &[
        "schema_version",
        "status",
        "identifier",
        "funding_mode",
        "settlement_status",
        "settlement_tier",
        "tx_or_operation_id_hex",
        "settled_at_unix_millis",
        "sponsorship_units_consumed",
        "deduplication_key_commitment_hex",
    ];
    reject_unknown_keys(obj, ALLOWED, params.operation, http_status_code, body_len)?;
    verify_optional_dedup_commitment(obj, &params, http_status_code, body_len)?;

    let id_str = require_str(
        obj,
        "identifier",
        params.operation,
        http_status_code,
        body_len,
    )?;
    let funding_str = require_str(
        obj,
        "funding_mode",
        params.operation,
        http_status_code,
        body_len,
    )?;
    let status_str = require_str(
        obj,
        "settlement_status",
        params.operation,
        http_status_code,
        body_len,
    )?;
    let tier_str = require_str(
        obj,
        "settlement_tier",
        params.operation,
        http_status_code,
        body_len,
    )?;
    let tx_hex = require_str(
        obj,
        "tx_or_operation_id_hex",
        params.operation,
        http_status_code,
        body_len,
    )?;
    let settled_at_unix_millis = require_u64(
        obj,
        "settled_at_unix_millis",
        params.operation,
        http_status_code,
        body_len,
    )?;
    let sponsorship_units_consumed = require_u64(
        obj,
        "sponsorship_units_consumed",
        params.operation,
        http_status_code,
        body_len,
    )?;

    let identifier = SubmissionIdentifier::try_from_name(id_str)
        .map_err(|_| wire_commitment_refusal(params.operation, http_status_code, body_len))?;
    let funding_mode = SubmissionFundingMode::try_from_name(funding_str)
        .map_err(|_| wire_commitment_refusal(params.operation, http_status_code, body_len))?;
    let settlement_status = SubmissionSettlementStatus::try_from_name(status_str)
        .map_err(|_| wire_commitment_refusal(params.operation, http_status_code, body_len))?;
    let settlement_tier = SettlementTierIdentifier::try_from_name(tier_str)
        .map_err(|_| wire_commitment_refusal(params.operation, http_status_code, body_len))?;
    let tx_or_operation_id = decode_lower_hex_64(tx_hex)
        .ok_or_else(|| wire_commitment_refusal(params.operation, http_status_code, body_len))?;

    if identifier != SubmissionIdentifier::Relayer
        || funding_mode != SubmissionFundingMode::Sponsored
        || tx_or_operation_id == [0_u8; BYTES64_IDENTIFIER_BYTES]
        || sponsorship_units_consumed > params.max_sponsor_units
        || settled_at_unix_millis < params.min_observed_at_unix_millis
    {
        return Err(wire_commitment_refusal(
            params.operation,
            http_status_code,
            body_len,
        ));
    }

    let (form_descriptor, receipt_finality_mode) = match params.finality_mode {
        SubmissionFinalityMode::Compensable => (
            SubmissionReceiptFormDescriptor::ProvisionalReservation,
            SubmissionFinalityMode::Compensable,
        ),
        SubmissionFinalityMode::Resumable => match settlement_status {
            SubmissionSettlementStatus::ProvisionalReserved
            | SubmissionSettlementStatus::Compensated
            | SubmissionSettlementStatus::Finalized => (
                SubmissionReceiptFormDescriptor::ProvisionalReservation,
                SubmissionFinalityMode::Compensable,
            ),
            SubmissionSettlementStatus::ConfirmedAtTier => {
                if !settlement_tier.satisfies_minimum(params.minimum_confirmation_tier) {
                    return Err(wire_commitment_refusal(
                        params.operation,
                        http_status_code,
                        body_len,
                    ));
                }
                (
                    SubmissionReceiptFormDescriptor::ConfirmedSettlement,
                    SubmissionFinalityMode::Resumable,
                )
            }
            SubmissionSettlementStatus::BroadcastCommitted
            | SubmissionSettlementStatus::ObservedRefusal => {
                return Err(wire_commitment_refusal(
                    params.operation,
                    http_status_code,
                    body_len,
                ));
            }
        },
        SubmissionFinalityMode::Terminal => (
            SubmissionReceiptFormDescriptor::OnChainCommit,
            SubmissionFinalityMode::Terminal,
        ),
    };

    let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
        form_descriptor,
        view: SubmissionReceiptView {
            identifier,
            funding_mode,
            finality_mode: receipt_finality_mode,
            settlement_status,
            settlement_tier,
            deduplication_key: params.deduplication_key,
            tx_or_operation_id,
            settled_at_unix_millis,
            sponsorship_units_consumed,
        },
    })
    .map_err(|_| wire_commitment_refusal(params.operation, http_status_code, body_len))?;

    receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: form_descriptor,
        })
        .map_err(|_| wire_commitment_refusal(params.operation, http_status_code, body_len))?;

    Ok(RelayerWireResponse::Receipt(receipt))
}

fn decode_pending_or_absent(
    obj: &Map<String, Value>,
    is_pending: bool,
    params: RelayerWireDecodeParams,
    http_status_code: u16,
    body_len: usize,
) -> RelayerWireDecodeReturn {
    let allowed: &[&str] = if is_pending {
        &[
            "schema_version",
            "status",
            "observed_tier",
            "observed_at_unix_millis",
            "deduplication_key_commitment_hex",
        ]
    } else {
        &[
            "schema_version",
            "status",
            "observed_at_unix_millis",
            "deduplication_key_commitment_hex",
        ]
    };
    reject_unknown_keys(obj, allowed, params.operation, http_status_code, body_len)?;
    verify_optional_dedup_commitment(obj, &params, http_status_code, body_len)?;

    let observed_raw = require_u64(
        obj,
        "observed_at_unix_millis",
        params.operation,
        http_status_code,
        body_len,
    )?;
    if observed_raw < params.min_observed_at_unix_millis {
        return Err(wire_commitment_refusal(
            params.operation,
            http_status_code,
            body_len,
        ));
    }
    let observed_at_unix_millis = NonZeroU64::new(observed_raw)
        .ok_or_else(|| wire_commitment_refusal(params.operation, http_status_code, body_len))?;

    if is_pending {
        let observed_tier = match obj.get("observed_tier") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                Some(SettlementTierIdentifier::try_from_name(s).map_err(|_| {
                    wire_value_refusal(
                        params.operation,
                        RelayerWireResponseRejection::UnknownFieldCode,
                        http_status_code,
                        body_len,
                    )
                })?)
            }
            Some(_) => {
                return Err(wire_value_refusal(
                    params.operation,
                    RelayerWireResponseRejection::UnexpectedEnvelopeShape,
                    http_status_code,
                    body_len,
                ));
            }
        };
        Ok(RelayerWireResponse::Pending(SubmissionPendingStatus {
            identifier: SubmissionIdentifier::Relayer,
            deduplication_key: params.deduplication_key,
            observed_tier,
            observed_at_unix_millis,
        }))
    } else {
        Ok(RelayerWireResponse::Absent(SubmissionAbsentStatus {
            identifier: SubmissionIdentifier::Relayer,
            deduplication_key: params.deduplication_key,
            observed_at_unix_millis,
        }))
    }
}

fn decode_observed_refusal(
    obj: &Map<String, Value>,
    params: RelayerWireDecodeParams,
    http_status_code: u16,
    body_len: usize,
) -> RelayerWireDecodeReturn {
    const ALLOWED: &[&str] = &[
        "schema_version",
        "status",
        "fact_kind",
        "observed_at_unix_millis",
        "observed_fact_hex",
        "deduplication_key_commitment_hex",
    ];
    reject_unknown_keys(obj, ALLOWED, params.operation, http_status_code, body_len)?;
    verify_optional_dedup_commitment(obj, &params, http_status_code, body_len)?;

    let fact_kind_str = require_str(
        obj,
        "fact_kind",
        params.operation,
        http_status_code,
        body_len,
    )?;
    let observed_at_unix_millis = require_u64(
        obj,
        "observed_at_unix_millis",
        params.operation,
        http_status_code,
        body_len,
    )?;
    let fact_hex = require_str(
        obj,
        "observed_fact_hex",
        params.operation,
        http_status_code,
        body_len,
    )?;

    let fact_kind = match fact_kind_str {
        "no_effect_observed" => ObservedSettlementFactKind::NoEffectObserved,
        "counterparty_state_occupied" => ObservedSettlementFactKind::CounterpartyStateOccupied,
        "deadline_elapsed_unfulfilled" => ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
        "reverted_on_service_state" => ObservedSettlementFactKind::RevertedOnServiceState,
        _ => {
            return Err(wire_value_refusal(
                params.operation,
                RelayerWireResponseRejection::UnknownFieldCode,
                http_status_code,
                body_len,
            ));
        }
    };
    if observed_at_unix_millis < params.min_observed_at_unix_millis {
        return Err(wire_commitment_refusal(
            params.operation,
            http_status_code,
            body_len,
        ));
    }
    let observed_fact_bytes = decode_lower_hex_bytes(fact_hex).ok_or_else(|| {
        wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::UnexpectedEnvelopeShape,
            http_status_code,
            body_len,
        )
    })?;
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind,
            observed_at_unix_millis,
            observed_fact_bytes,
        })
        .map_err(|_| wire_commitment_refusal(params.operation, http_status_code, body_len))?;

    Ok(RelayerWireResponse::ObservedRefusal(
        SubmissionObservedRefusal {
            identifier: SubmissionIdentifier::Relayer,
            deduplication_key: params.deduplication_key,
            observation,
        },
    ))
}

/// Narrowing bounded untrusted relayer HTTP/JSON wire-response decoder (`RO-04`, `XA-04`, `LC-10`, `LC-13@v3`, `LC07@v3`, `X33@v3`).
///
/// # Examples
///
/// ```
/// // Covers: RO-04, XA-04, LC-13@v3, BRANCH-ADAPTER-WIRE-DECODE-VALID, BRANCH-ADAPTER-WIRE-DECODE-BOUNDS-OR-HTTP-STATUS-REFUSED
/// // Contract: decode_relayer_wire_response decodes a valid absent envelope and refuses an empty body before JSON parsing.
/// // Arrange: production RelayerWireDecodeDeps, QueryReceipt RelayerWireDecodeParams, a valid absent JSON body, and an empty body.
/// // Act: call decode_relayer_wire_response on both payloads.
/// // Assert: valid absent body decodes to RelayerWireResponse::Absent and empty body returns WireResponseRejected(EmptyBody).
/// use adapter_submission_relayer::adapter::{
///     RelayerWireDecodeDeps, RelayerWireDecodeParams, RelayerWireDecodePayload,
///     RelayerWireResponse, decode_relayer_wire_response,
/// };
/// use adapter_submission_relayer::error::{
///     RelayerSubmissionCause, RelayerWireResponseRejection,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
///     PrincipalIdView, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
///     IntentNonce, IntentNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
/// use submission_port::declaration::{
///     SubmissionDeduplicationKey, SubmissionDeduplicationKeyConstructorParams,
///     SubmissionFinalityMode, SubmissionOperationKind,
/// };
///
/// // Arrange
/// let deps = RelayerWireDecodeDeps {};
/// let dedup = SubmissionDeduplicationKey::try_new(SubmissionDeduplicationKeyConstructorParams {
///     chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///         namespace: Caip2ChainNamespace::Eip155,
///         chain_id: 8_453,
///     })?,
///     acting_identity: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x11_u8; 20] }),
///     })?,
///     target_contract: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x22_u8; 20] }),
///     })?,
///     action_kind: IntentActionKind::Grant,
///     intent_nonce: IntentNonce::try_new(IntentNonceConstructorParams {
///         replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///         counter: 1,
///     })?,
///     expires_at_unix_seconds: 1_900_000_000,
///     unsigned_intent_commitment: [0x33_u8; 64],
/// })?;
/// let params = RelayerWireDecodeParams {
///     operation: SubmissionOperationKind::QueryReceipt,
///     finality_mode: SubmissionFinalityMode::Resumable,
///     minimum_confirmation_tier: SettlementTierIdentifier::Soft,
///     deduplication_key: dedup,
///     max_response_body_bytes: 65_536,
///     max_sponsor_units: 1_000,
///     min_observed_at_unix_millis: 1_700_000_000_000,
/// };
/// let absent_json = br#"{"schema_version":"v1","status":"absent","observed_at_unix_millis":1700000000500}"#;
///
/// // Act
/// let ok_out = decode_relayer_wire_response(
///     &deps,
///     params.clone(),
///     RelayerWireDecodePayload { http_status_code: 200_u16, raw_body: absent_json },
/// )?;
/// let empty_err = decode_relayer_wire_response(
///     &deps,
///     params,
///     RelayerWireDecodePayload { http_status_code: 200_u16, raw_body: &[] },
/// );
///
/// // Assert
/// assert!(matches!(ok_out, RelayerWireResponse::Absent(_)));
/// assert!(matches!(
///     empty_err,
///     Err(ref err) if matches!(
///         err.cause(),
///         RelayerSubmissionCause::WireResponseRejected {
///             rejection: RelayerWireResponseRejection::EmptyBody,
///             ..
///         }
///     )
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn decode_relayer_wire_response(
    _deps: &RelayerWireDecodeDeps,
    params: RelayerWireDecodeParams,
    payload: RelayerWireDecodePayload<'_>,
) -> RelayerWireDecodeReturn {
    let body_len = payload.raw_body.len();
    let http_status_code = payload.http_status_code;

    if params.max_response_body_bytes == 0
        || params.max_response_body_bytes > MAX_RELAYER_RESPONSE_BODY_BYTES
    {
        return Err(wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::BodyExceedsLimit,
            http_status_code,
            body_len,
        ));
    }
    if body_len == 0 {
        return Err(wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::EmptyBody,
            http_status_code,
            0,
        ));
    }
    if body_len > params.max_response_body_bytes {
        return Err(wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::BodyExceedsLimit,
            http_status_code,
            body_len,
        ));
    }
    if matches!(http_status_code, 429_u16 | 502_u16 | 503_u16 | 504_u16) {
        return Err(transient_transport_fault(
            params.operation,
            http_status_code,
            None,
        ));
    }
    if !(200_u16..=299_u16).contains(&http_status_code) {
        return Err(wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::HttpStatusFailure,
            http_status_code,
            body_len,
        ));
    }

    let parsed: Value = serde_json::from_slice(payload.raw_body).map_err(|_| {
        wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::InvalidJsonSyntax,
            http_status_code,
            body_len,
        )
    })?;
    let Some(obj) = parsed.as_object() else {
        return Err(wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::UnexpectedEnvelopeShape,
            http_status_code,
            body_len,
        ));
    };

    let schema_version = require_str(
        obj,
        "schema_version",
        params.operation,
        http_status_code,
        body_len,
    )?;
    if schema_version != RELAYER_WIRE_ENVELOPE_SCHEMA_VERSION_V1 {
        return Err(wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::UnexpectedEnvelopeShape,
            http_status_code,
            body_len,
        ));
    }

    let status_str = require_str(obj, "status", params.operation, http_status_code, body_len)?;
    let status = RelayerWireResponseStatus::try_from_name(status_str).map_err(|_| {
        wire_value_refusal(
            params.operation,
            RelayerWireResponseRejection::UnknownFieldCode,
            http_status_code,
            body_len,
        )
    })?;

    match status {
        RelayerWireResponseStatus::AcceptedReceipt => {
            decode_accepted_receipt(obj, params, http_status_code, body_len)
        }
        RelayerWireResponseStatus::Pending => {
            decode_pending_or_absent(obj, true, params, http_status_code, body_len)
        }
        RelayerWireResponseStatus::Absent => {
            decode_pending_or_absent(obj, false, params, http_status_code, body_len)
        }
        RelayerWireResponseStatus::ObservedRefusal => {
            decode_observed_refusal(obj, params, http_status_code, body_len)
        }
        RelayerWireResponseStatus::PolicyRefused => {
            const ALLOWED: &[&str] = &["schema_version", "status", "reason_code"];
            reject_unknown_keys(obj, ALLOWED, params.operation, http_status_code, body_len)?;
            Err(wire_value_refusal(
                params.operation,
                RelayerWireResponseRejection::HttpStatusFailure,
                http_status_code,
                body_len,
            ))
        }
        RelayerWireResponseStatus::TransientUnavailable => {
            const ALLOWED: &[&str] = &["schema_version", "status", "retry_after_seconds"];
            reject_unknown_keys(obj, ALLOWED, params.operation, http_status_code, body_len)?;
            let retry_after_seconds = match obj.get("retry_after_seconds") {
                None | Some(Value::Null) => None,
                Some(v) => Some(v.as_u64().ok_or_else(|| {
                    wire_value_refusal(
                        params.operation,
                        RelayerWireResponseRejection::UnexpectedEnvelopeShape,
                        http_status_code,
                        body_len,
                    )
                })?),
            };
            Err(transient_transport_fault(
                params.operation,
                http_status_code,
                retry_after_seconds,
            ))
        }
    }
}
