//! Untrusted paymaster/bundler wire-response boundary decoder, canonical `evm_abi`/`field_frame` envelope helpers, and `PaymasterWireResponseKind` / `PaymasterWireResponse` methods for [`super`].

use std::fmt;

use boundary_wrappers::idempotency_primitives::ObservedServiceSettlement;
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use submission_port::declaration::{
    MAX_SPONSOR_UNITS, SubmissionDeduplicationKey, SubmissionOperationKind,
};

use crate::error::PaymasterWireFaultKind;
use crate::settings::MAX_WIRE_RESPONSE_BYTES;

use super::interface::{
    DecodePaymasterWireResponseDeps, PaymasterWireResponse, PaymasterWireResponseDecodeReturn,
    PaymasterWireResponseKind, PaymasterWireResponseParams,
};
use super::wire_decode_helpers::{
    decode_canonical_receipt_frame, decode_hex_64, decode_hex_bytes, decode_observed_settlement,
    kind_allowed_for_operation, parse_settlement_tier, wire_error,
};

impl PaymasterWireResponseKind {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::SubmitAccepted,
        Self::ReceiptConfirmed,
        Self::ReceiptPending,
        Self::ReceiptAbsent,
        Self::ObservedRefusal,
        Self::ProvisionalCompensated,
        Self::ProvisionalFinalized,
    ];

    /// Total canonical lowercase snake-case spelling for this closed wire-response classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SubmitAccepted => "submit_accepted",
            Self::ReceiptConfirmed => "receipt_confirmed",
            Self::ReceiptPending => "receipt_pending",
            Self::ReceiptAbsent => "receipt_absent",
            Self::ObservedRefusal => "observed_refusal",
            Self::ProvisionalCompensated => "provisional_compensated",
            Self::ProvisionalFinalized => "provisional_finalized",
        }
    }

    fn from_wire_name(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == raw)
    }
}

impl fmt::Display for PaymasterWireResponseKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl PaymasterWireResponse {
    /// Returns the validated response classification.
    #[must_use]
    pub const fn kind(&self) -> PaymasterWireResponseKind {
        self.kind
    }

    /// Returns the optional non-zero `64`-byte transaction or operation identifier.
    #[must_use]
    pub const fn tx_or_operation_id(&self) -> Option<&[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.tx_or_operation_id.as_ref()
    }

    /// Returns the optional observed settlement confirmation tier.
    #[must_use]
    pub const fn settlement_tier(&self) -> Option<SettlementTierIdentifier> {
        self.settlement_tier
    }

    /// Returns the optional consumed sponsorship units (`<= MAX_SPONSOR_UNITS`).
    #[must_use]
    pub const fn sponsorship_units_consumed(&self) -> Option<u64> {
        self.sponsorship_units_consumed
    }

    /// Returns the optional objective negative service settlement observation.
    #[must_use]
    pub const fn observed_settlement(&self) -> Option<&ObservedServiceSettlement> {
        self.observed_settlement.as_ref()
    }
}

/// Validates and decodes untrusted paymaster/bundler wire-response bytes ahead of receipt construction (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `CR-09@v4`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: RO-01@v3, LC-13@v3, CR-09@v4, XA-04, BRANCH-WIRE-DECODE-VALID, BRANCH-WIRE-DECODE-EMPTY-OR-OVER-LIMIT
/// // Contract: decode_paymaster_wire_response enforces pre-parse byte bounds and decodes canonical paymaster wire responses without leaking raw bytes.
/// // Arrange: DecodePaymasterWireResponseDeps, SubmitIntent Eip155 PaymasterWireResponseParams, an empty slice, and a valid JSON response envelope.
/// // Act: call decode_paymaster_wire_response on both inputs.
/// // Assert: empty input returns the exact PreEffectFailure WireTransport(MalformedWireFrame) error with response_bytes Some(0), and the valid envelope decodes to SubmitAccepted with expected tier and units.
/// use adapter_submission_paymaster::adapter::{
///     DecodePaymasterWireResponseDeps, PaymasterWireResponseKind, PaymasterWireResponseParams,
///     decode_paymaster_wire_response,
/// };
/// use adapter_submission_paymaster::error::{
///     PaymasterErrorOutcome, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
///     PaymasterWireFaultKind, TypedPaymasterSubmissionErrorParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use submission_port::declaration::SubmissionOperationKind;
/// use submission_port::error::PreEffectRecoveryAction;
///
/// // Arrange
/// let deps = DecodePaymasterWireResponseDeps {};
/// let params = PaymasterWireResponseParams {
///     operation: SubmissionOperationKind::SubmitIntent,
///     expected_chain_namespace: Caip2ChainNamespace::Eip155,
///     max_wire_response_bytes: 4_096,
/// };
/// let valid_json = br#"{"status":"submit_accepted","chain_namespace":"eip155","tx_or_operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","settlement_tier":"included","sponsorship_units_consumed":500}"#;
/// let expected_empty_err = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
///     operation: SubmissionOperationKind::SubmitIntent,
///     kind: PaymasterSubmissionErrorKind::WireTransport {
///         fault: PaymasterWireFaultKind::MalformedWireFrame,
///         http_status: None,
///         response_bytes: Some(0),
///     },
///     outcome: PaymasterErrorOutcome::PreEffectFailure {
///         recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
///         unconsumed_signed_intent: None,
///     },
/// });
///
/// // Act
/// let empty_result = decode_paymaster_wire_response(&deps, params, &[]);
/// let valid_result = decode_paymaster_wire_response(&deps, params, valid_json)?;
///
/// // Assert
/// assert_eq!(empty_result, Err(expected_empty_err));
/// assert_eq!(valid_result.kind(), PaymasterWireResponseKind::SubmitAccepted);
/// assert_eq!(valid_result.settlement_tier(), Some(SettlementTierIdentifier::Included));
/// assert_eq!(valid_result.sponsorship_units_consumed(), Some(500));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn decode_paymaster_wire_response(
    _deps: &DecodePaymasterWireResponseDeps,
    params: PaymasterWireResponseParams,
    raw_bytes: &[u8],
) -> PaymasterWireResponseDecodeReturn {
    let malformed = || {
        wire_error(
            params.operation,
            PaymasterWireFaultKind::MalformedWireFrame,
            None,
            Some(raw_bytes.len()),
        )
    };
    if raw_bytes.is_empty() {
        return Err(malformed());
    }
    if params.max_wire_response_bytes > MAX_WIRE_RESPONSE_BYTES
        || raw_bytes.len() > params.max_wire_response_bytes
    {
        return Err(wire_error(
            params.operation,
            PaymasterWireFaultKind::ResponseExceedsByteLimit,
            None,
            Some(raw_bytes.len()),
        ));
    }

    let parsed: serde_json::Value = serde_json::from_slice(raw_bytes).map_err(|_| malformed())?;
    let object = parsed.as_object().ok_or_else(malformed)?;

    if let Some(http_status_val) = object.get("http_status") {
        let code = http_status_val
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(malformed)?;
        if !(200..300).contains(&code) {
            return Err(wire_error(
                params.operation,
                PaymasterWireFaultKind::HttpStatusRejected,
                Some(code),
                Some(raw_bytes.len()),
            ));
        }
    }

    if let Some(ns_val) = object.get("chain_namespace") {
        let ns_str = ns_val.as_str().ok_or_else(malformed)?;
        if ns_str != params.expected_chain_namespace.name() {
            return Err(malformed());
        }
    }

    let status_str = object
        .get("status")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(malformed)?;
    let kind = PaymasterWireResponseKind::from_wire_name(status_str).ok_or_else(malformed)?;
    if !kind_allowed_for_operation(params.operation, kind) {
        return Err(malformed());
    }

    let (tx_or_operation_id, sponsorship_units_consumed) =
        if let Some(frame_hex_val) = object.get("canonical_frame_hex") {
            let frame_hex = frame_hex_val.as_str().ok_or_else(malformed)?;
            let frame_bytes = decode_hex_bytes(frame_hex).ok_or_else(malformed)?;
            let (tx_id, units) =
                decode_canonical_receipt_frame(params.expected_chain_namespace, &frame_bytes)
                    .ok_or_else(malformed)?;
            (Some(tx_id), Some(units))
        } else {
            let tx_id = match object.get("tx_or_operation_id") {
                Some(val) => {
                    let hex = val.as_str().ok_or_else(malformed)?;
                    Some(decode_hex_64(hex).ok_or_else(malformed)?)
                }
                None => None,
            };
            let units = match object.get("sponsorship_units_consumed") {
                Some(val) => {
                    let u = val.as_u64().ok_or_else(malformed)?;
                    if u > MAX_SPONSOR_UNITS {
                        return Err(malformed());
                    }
                    Some(u)
                }
                None => None,
            };
            (tx_id, units)
        };

    let settlement_tier = match object.get("settlement_tier") {
        Some(val) => {
            let s = val.as_str().ok_or_else(malformed)?;
            Some(parse_settlement_tier(s).ok_or_else(malformed)?)
        }
        None => None,
    };

    let observed_settlement = if kind == PaymasterWireResponseKind::ObservedRefusal {
        Some(decode_observed_settlement(object).ok_or_else(malformed)?)
    } else {
        None
    };

    match kind {
        PaymasterWireResponseKind::SubmitAccepted
        | PaymasterWireResponseKind::ReceiptConfirmed
        | PaymasterWireResponseKind::ProvisionalCompensated
        | PaymasterWireResponseKind::ProvisionalFinalized => {
            if tx_or_operation_id.is_none() {
                return Err(malformed());
            }
        }
        PaymasterWireResponseKind::ReceiptPending
        | PaymasterWireResponseKind::ReceiptAbsent
        | PaymasterWireResponseKind::ObservedRefusal => {}
    }

    Ok(PaymasterWireResponse {
        kind,
        tx_or_operation_id,
        settlement_tier,
        sponsorship_units_consumed,
        observed_settlement,
    })
}

/// Encodes a canonical outbound paymaster/bundler JSON-RPC request frame using `evm_abi` (`Base`) or `field_frame` (`Chain_PQ`).
pub(super) fn encode_paymaster_wire_request(
    operation: SubmissionOperationKind,
    dedup_key: &SubmissionDeduplicationKey,
    max_sponsor_units: u64,
) -> Option<Vec<u8>> {
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
        ],
        max_encoded_bytes: 256,
    })
    .ok()?;
    let frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![
            FieldValue::Bytes64(*dedup_key.unsigned_intent_commitment()),
            FieldValue::Uint64(dedup_key.intent_nonce().counter()),
            FieldValue::Uint64(max_sponsor_units),
        ],
    })
    .ok()?;
    let encoded = match dedup_key.chain_id().namespace() {
        Caip2ChainNamespace::Eip155 => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams)
                .encode_frame(
                    EncodeFrameParams { schema },
                    EncodeFramePayload { frame: &frame },
                )
                .ok()?
                .bytes
        }
        Caip2ChainNamespace::ChainPq => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams)
                .encode_frame(
                    EncodeFrameParams { schema },
                    EncodeFramePayload { frame: &frame },
                )
                .ok()?
                .bytes
        }
    };
    let mut hex = String::with_capacity(encoded.len().saturating_mul(2));
    for byte in encoded {
        let _ = fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
    }
    let body = serde_json::json!({
        "operation": operation.name(),
        "chain_namespace": dedup_key.chain_id().namespace().name(),
        "chain_id": dedup_key.chain_id().chain_id(),
        "canonical_frame_hex": hex,
    });
    serde_json::to_vec(&body).ok()
}
