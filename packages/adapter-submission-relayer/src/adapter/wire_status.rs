//! Closed `RelayerWireResponseStatus` boundary admissions and bounded JSON/hex helpers for [`super::wire_decode`].

use std::fmt;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use serde_json::{Map, Value};
use submission_port::declaration::SubmissionOperationKind;
use submission_port::error::{
    PreEffectRecoveryAction, SettledPostEffectRecoveryAction, ValueRefusalRecoveryAction,
};

use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams, RelayerTransportStage, RelayerWireResponseRejection,
};

use super::interface::{
    RelayerWireDecodeParams, RelayerWireResponseStatus, RelayerWireResponseStatusAdmissionReturn,
};

impl RelayerWireResponseStatus {
    /// Complete ordered array of all six closed [`RelayerWireResponseStatus`] variants in ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::AcceptedReceipt,
        Self::Pending,
        Self::Absent,
        Self::ObservedRefusal,
        Self::PolicyRefused,
        Self::TransientUnavailable,
    ];

    /// Returns the canonical lowercase snake-case spelling for this wire response status.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedReceipt => "accepted_receipt",
            Self::Pending => "pending",
            Self::Absent => "absent",
            Self::ObservedRefusal => "observed_refusal",
            Self::PolicyRefused => "policy_refused",
            Self::TransientUnavailable => "transient_unavailable",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AcceptedReceipt => 1_u8,
            Self::Pending => 2_u8,
            Self::Absent => 3_u8,
            Self::ObservedRefusal => 4_u8,
            Self::PolicyRefused => 5_u8,
            Self::TransientUnavailable => 6_u8,
        }
    }

    /// Admits a boundary lowercase snake-case status name, failing closed on any unrecognized text.
    pub fn try_from_name(name: &str) -> RelayerWireResponseStatusAdmissionReturn {
        for status in Self::ALL {
            if status.name() == name {
                return Ok(status);
            }
        }
        Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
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
        }))
    }

    /// Admits a boundary nonzero `u8` wire code, failing closed on `0_u8` or any out-of-range value.
    pub fn try_from_wire_code(wire_code: u8) -> RelayerWireResponseStatusAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::AcceptedReceipt),
            2_u8 => Ok(Self::Pending),
            3_u8 => Ok(Self::Absent),
            4_u8 => Ok(Self::ObservedRefusal),
            5_u8 => Ok(Self::PolicyRefused),
            6_u8 => Ok(Self::TransientUnavailable),
            _ => Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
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
            })),
        }
    }
}

impl fmt::Display for RelayerWireResponseStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl TryFrom<&str> for RelayerWireResponseStatus {
    type Error = RelayerSubmissionError;

    fn try_from(value: &str) -> RelayerWireResponseStatusAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerWireResponseStatus {
    type Error = RelayerSubmissionError;

    fn try_from(value: u8) -> RelayerWireResponseStatusAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

pub(super) fn wire_value_refusal(
    operation: SubmissionOperationKind,
    rejection: RelayerWireResponseRejection,
    http_status_code: u16,
    observed_body_bytes: usize,
) -> RelayerSubmissionError {
    RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation,
        stage_idempotency_key: None,
        cause: RelayerSubmissionCause::WireResponseRejected {
            rejection,
            http_status_code: Some(http_status_code),
            observed_body_bytes,
        },
        outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: None,
        },
    })
}

pub(super) fn wire_commitment_refusal(
    operation: SubmissionOperationKind,
    http_status_code: u16,
    observed_body_bytes: usize,
) -> RelayerSubmissionError {
    let outcome = match operation {
        SubmissionOperationKind::QueryReceipt => RelayerSubmissionErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: None,
        },
        SubmissionOperationKind::SubmitIntent
        | SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => {
            RelayerSubmissionErrorOutcome::SettledPostEffectFailure {
                recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
            }
        }
    };
    RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation,
        stage_idempotency_key: None,
        cause: RelayerSubmissionCause::WireResponseRejected {
            rejection: RelayerWireResponseRejection::ReceiptCommitmentMismatch,
            http_status_code: Some(http_status_code),
            observed_body_bytes,
        },
        outcome,
    })
}

pub(super) fn transient_transport_fault(
    operation: SubmissionOperationKind,
    http_status_code: u16,
    retry_after_seconds: Option<u64>,
) -> RelayerSubmissionError {
    RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation,
        stage_idempotency_key: None,
        cause: RelayerSubmissionCause::TransportFault {
            stage: RelayerTransportStage::HttpResponseRead,
            http_status_code: Some(http_status_code),
            retry_after_seconds,
            attempts_made: 1_u8,
        },
        outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::QueueUntilSponsorshipReturns,
            unconsumed_signed_intent: None,
        },
    })
}

pub(super) fn reject_unknown_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    operation: SubmissionOperationKind,
    http_status_code: u16,
    body_len: usize,
) -> Result<(), RelayerSubmissionError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(wire_value_refusal(
                operation,
                RelayerWireResponseRejection::UnknownFieldCode,
                http_status_code,
                body_len,
            ));
        }
    }
    Ok(())
}

pub(super) fn require_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    operation: SubmissionOperationKind,
    http_status_code: u16,
    body_len: usize,
) -> Result<&'a str, RelayerSubmissionError> {
    let Some(val) = obj.get(key) else {
        return Err(wire_value_refusal(
            operation,
            RelayerWireResponseRejection::MissingRequiredField,
            http_status_code,
            body_len,
        ));
    };
    val.as_str().ok_or_else(|| {
        wire_value_refusal(
            operation,
            RelayerWireResponseRejection::UnexpectedEnvelopeShape,
            http_status_code,
            body_len,
        )
    })
}

pub(super) fn require_u64(
    obj: &Map<String, Value>,
    key: &str,
    operation: SubmissionOperationKind,
    http_status_code: u16,
    body_len: usize,
) -> Result<u64, RelayerSubmissionError> {
    let Some(val) = obj.get(key) else {
        return Err(wire_value_refusal(
            operation,
            RelayerWireResponseRejection::MissingRequiredField,
            http_status_code,
            body_len,
        ));
    };
    val.as_u64().ok_or_else(|| {
        wire_value_refusal(
            operation,
            RelayerWireResponseRejection::UnexpectedEnvelopeShape,
            http_status_code,
            body_len,
        )
    })
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

pub(super) fn decode_lower_hex_bytes(hex_str: &str) -> Option<Vec<u8>> {
    let raw = hex_str.as_bytes();
    if raw.len().checked_rem(2) != Some(0) {
        return None;
    }
    let byte_len = raw.len().checked_div(2)?;
    let mut out = Vec::with_capacity(byte_len);
    let mut idx = 0_usize;
    while idx < raw.len() {
        let next_idx = idx.checked_add(1)?;
        let hi = decode_hex_nibble(*raw.get(idx)?)?;
        let lo = decode_hex_nibble(*raw.get(next_idx)?)?;
        let combined = hi.checked_mul(16)?.checked_add(lo)?;
        out.push(combined);
        idx = idx.checked_add(2)?;
    }
    Some(out)
}

pub(super) fn decode_lower_hex_64(hex_str: &str) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let bytes = decode_lower_hex_bytes(hex_str)?;
    if bytes.len() != BYTES64_IDENTIFIER_BYTES {
        return None;
    }
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    out.copy_from_slice(&bytes);
    Some(out)
}

pub(super) fn verify_optional_dedup_commitment(
    obj: &Map<String, Value>,
    params: &RelayerWireDecodeParams,
    http_status_code: u16,
    body_len: usize,
) -> Result<(), RelayerSubmissionError> {
    if let Some(val) = obj.get("deduplication_key_commitment_hex") {
        let Some(hex_str) = val.as_str() else {
            return Err(wire_commitment_refusal(
                params.operation,
                http_status_code,
                body_len,
            ));
        };
        let Some(decoded) = decode_lower_hex_64(hex_str) else {
            return Err(wire_commitment_refusal(
                params.operation,
                http_status_code,
                body_len,
            ));
        };
        if &decoded != params.deduplication_key.unsigned_intent_commitment() {
            return Err(wire_commitment_refusal(
                params.operation,
                http_status_code,
                body_len,
            ));
        }
    }
    Ok(())
}
