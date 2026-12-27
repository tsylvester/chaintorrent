//! Internal wire-decoding helpers, hex/canonical-frame decoders, and closed-set parsers for [`super::wire_decode`].

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind,
};
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    DecodeFrameParams, DecodeFramePayload, FieldDescriptor, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams,
    FieldValue, ICanonicalWordCodec,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use submission_port::declaration::{MAX_SPONSOR_UNITS, SubmissionOperationKind};
use submission_port::error::PreEffectRecoveryAction;

use crate::error::{
    PaymasterErrorOutcome, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
    PaymasterWireFaultKind, TypedPaymasterSubmissionErrorParams,
};

use super::interface::PaymasterWireResponseKind;

pub(super) fn wire_error(
    operation: SubmissionOperationKind,
    fault: PaymasterWireFaultKind,
    http_status: Option<u16>,
    response_bytes: Option<usize>,
) -> PaymasterSubmissionError {
    PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
        operation,
        kind: PaymasterSubmissionErrorKind::WireTransport {
            fault,
            http_status,
            response_bytes,
        },
        outcome: PaymasterErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: None,
        },
    })
}

pub(super) fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let hi = hex_nibble(*bytes.get(idx)?)?;
        let lo = hex_nibble(*bytes.get(idx.checked_add(1)?)?)?;
        out.push((hi << 4) | lo);
        idx = idx.checked_add(2)?;
    }
    Some(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => match byte.checked_sub(b'a') {
            Some(offset) => offset.checked_add(10),
            None => None,
        },
        _ => None,
    }
}

pub(super) fn decode_hex_64(hex: &str) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let bytes = decode_hex_bytes(hex)?;
    if bytes.len() != BYTES64_IDENTIFIER_BYTES || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    out.copy_from_slice(&bytes);
    Some(out)
}

pub(super) fn decode_canonical_receipt_frame(
    namespace: Caip2ChainNamespace,
    frame_bytes: &[u8],
) -> Option<([u8; BYTES64_IDENTIFIER_BYTES], u64)> {
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![FieldDescriptor::Bytes64, FieldDescriptor::Uint64],
        max_encoded_bytes: 256,
    })
    .ok()?;
    let decoded = match namespace {
        Caip2ChainNamespace::Eip155 => EvmAbiCodec::new(EvmAbiCodecConstructorParams)
            .decode_frame(
                DecodeFrameParams { schema },
                DecodeFramePayload { bytes: frame_bytes },
            )
            .ok()?,
        Caip2ChainNamespace::ChainPq => FieldFrameCodec::new(FieldFrameCodecConstructorParams)
            .decode_frame(
                DecodeFrameParams { schema },
                DecodeFramePayload { bytes: frame_bytes },
            )
            .ok()?,
    };
    let fields = decoded.frame.fields();
    let tx_id = match fields.first()? {
        FieldValue::Bytes64(bytes) if !bytes.iter().all(|&b| b == 0) => *bytes,
        FieldValue::Bool(_)
        | FieldValue::Uint8(_)
        | FieldValue::Uint16(_)
        | FieldValue::Uint32(_)
        | FieldValue::Uint64(_)
        | FieldValue::Uint256(_)
        | FieldValue::Bytes20(_)
        | FieldValue::Bytes32(_)
        | FieldValue::Bytes64(_)
        | FieldValue::Bytes(_) => return None,
    };
    let units = match fields.get(1)? {
        FieldValue::Uint64(units) if *units <= MAX_SPONSOR_UNITS => *units,
        FieldValue::Bool(_)
        | FieldValue::Uint8(_)
        | FieldValue::Uint16(_)
        | FieldValue::Uint32(_)
        | FieldValue::Uint64(_)
        | FieldValue::Uint256(_)
        | FieldValue::Bytes20(_)
        | FieldValue::Bytes32(_)
        | FieldValue::Bytes64(_)
        | FieldValue::Bytes(_) => return None,
    };
    Some((tx_id, units))
}

pub(super) fn parse_settlement_tier(raw: &str) -> Option<SettlementTierIdentifier> {
    SettlementTierIdentifier::ALL
        .into_iter()
        .find(|tier| tier.name() == raw)
}

fn parse_observed_fact_kind(raw: &str) -> Option<ObservedSettlementFactKind> {
    match raw {
        "no_effect_observed" => Some(ObservedSettlementFactKind::NoEffectObserved),
        "counterparty_state_occupied" => {
            Some(ObservedSettlementFactKind::CounterpartyStateOccupied)
        }
        "deadline_elapsed_unfulfilled" => {
            Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled)
        }
        "reverted_on_service_state" => Some(ObservedSettlementFactKind::RevertedOnServiceState),
        _ => None,
    }
}

pub(super) const fn kind_allowed_for_operation(
    operation: SubmissionOperationKind,
    kind: PaymasterWireResponseKind,
) -> bool {
    match operation {
        SubmissionOperationKind::SubmitIntent => matches!(
            kind,
            PaymasterWireResponseKind::SubmitAccepted
                | PaymasterWireResponseKind::ReceiptConfirmed
                | PaymasterWireResponseKind::ObservedRefusal
        ),
        SubmissionOperationKind::QueryReceipt => matches!(
            kind,
            PaymasterWireResponseKind::ReceiptConfirmed
                | PaymasterWireResponseKind::ReceiptPending
                | PaymasterWireResponseKind::ReceiptAbsent
                | PaymasterWireResponseKind::ObservedRefusal
        ),
        SubmissionOperationKind::CompensateProvisional => {
            matches!(kind, PaymasterWireResponseKind::ProvisionalCompensated)
        }
        SubmissionOperationKind::FinalizeProvisional => {
            matches!(kind, PaymasterWireResponseKind::ProvisionalFinalized)
        }
    }
}

pub(super) fn decode_observed_settlement(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Option<ObservedServiceSettlement> {
    let fact_kind_str = object
        .get("observed_fact_kind")
        .and_then(serde_json::Value::as_str)?;
    let fact_kind = parse_observed_fact_kind(fact_kind_str)?;
    let observed_at_unix_millis = object
        .get("observed_at_unix_millis")
        .and_then(serde_json::Value::as_u64)?;
    let fact_hex = object
        .get("observed_fact_hex")
        .and_then(serde_json::Value::as_str)?;
    let fact_bytes = decode_hex_bytes(fact_hex)?;
    ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind,
        observed_at_unix_millis,
        observed_fact_bytes: fact_bytes,
    })
    .ok()
}
