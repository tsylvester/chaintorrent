//! Canonical `193`-byte `V1` acknowledgement-receipt slot framing and replay verification for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind,
    InputFingerprint, InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationRecordDisposition,
    OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES, OperatorEscalationDeclarationError,
    OperatorEscalationEncodingVersion, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProduct, OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductReceiptParams, OperatorEscalationReceiptView,
    OperatorRecoveryAction,
};

use super::interface::{
    OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcileProtocolError,
    ReconciledReceiptViolationKind,
};
use super::interface_outcomes::{
    DecodedReplayReceipt, InternalByteReadReturn, InternalDecodedReplayReceiptReturn,
    InternalFixedBytesReadReturn, InternalReconcileError,
};

fn protocol_err(err: OperatorEscalationReconcileProtocolError) -> InternalReconcileError {
    Box::new(OperatorEscalationReconcileErrorReturn::Protocol(err))
}

pub(super) fn encode_receipt_slot_v1_bytes(
    emitted_receipt_form: OperatorEscalationReceiptFormDescriptor,
    view: &OperatorEscalationReceiptView,
) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES);
    encoded.push(OperatorEscalationEncodingVersion::V1.wire_code());
    encoded.push(emitted_receipt_form.wire_code());
    encoded.push(view.idempotency_key.scope_kind().tag());
    encoded.extend_from_slice(view.idempotency_key.correlation_id());
    encoded.extend_from_slice(view.idempotency_key.stage_identity_digest());
    encoded.extend_from_slice(&view.idempotency_key.issued_at_unix_millis().to_le_bytes());
    encoded.extend_from_slice(&view.fencing_token.sequence().to_le_bytes());
    encoded.extend_from_slice(view.alert_fingerprint.as_bytes());
    encoded.push(view.failed_capability.wire_code());
    encoded.push(view.degraded_dependency.wire_code());
    encoded.push(view.compatibility_status.wire_code());
    encoded.push(view.durable_job_state.wire_code());
    encoded.push(view.recovery_action.wire_code());
    encoded.push(view.record_disposition.wire_code());
    encoded.extend_from_slice(&view.recorded_at_unix_millis.to_le_bytes());
    encoded
}

fn read_byte_at(bytes: &[u8], offset: usize) -> InternalByteReadReturn {
    bytes.get(offset).copied().ok_or_else(|| {
        protocol_err(
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                    remaining_bytes: bytes.len().saturating_sub(offset),
                },
            ),
        )
    })
}

fn read_fixed_at<const N: usize>(bytes: &[u8], offset: usize) -> InternalFixedBytesReadReturn<N> {
    let end = offset.checked_add(N).ok_or_else(|| {
        protocol_err(
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                    remaining_bytes: 0,
                },
            ),
        )
    })?;
    let slice = bytes.get(offset..end).ok_or_else(|| {
        protocol_err(
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                    remaining_bytes: bytes.len().saturating_sub(offset),
                },
            ),
        )
    })?;
    let mut array = [0_u8; N];
    array.copy_from_slice(slice);
    Ok(array)
}

pub(super) fn decode_and_normalize_settled_receipt_slot(
    stage_key: StageIdempotencyKey,
    expected_fingerprint: InputFingerprint,
    expected_receipt_form: OperatorEscalationReceiptFormDescriptor,
    bytes: &[u8],
) -> InternalDecodedReplayReceiptReturn {
    if bytes.is_empty() {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                OperatorEscalationDeclarationError::EmptyProductEncoding,
            ),
        ));
    }
    if bytes.len() < OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                    remaining_bytes: bytes.len(),
                },
            ),
        ));
    }
    if bytes.len() > OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                OperatorEscalationDeclarationError::TrailingCanonicalBytes {
                    trailing_bytes: bytes
                        .len()
                        .saturating_sub(OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES),
                },
            ),
        ));
    }

    let version_wire = read_byte_at(bytes, 0)?;
    let version =
        OperatorEscalationEncodingVersion::try_from_wire_code(version_wire).map_err(|_| {
            protocol_err(
                OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                    OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                        wire_code: version_wire,
                    },
                ),
            )
        })?;
    match version {
        OperatorEscalationEncodingVersion::V1 => {}
    }

    let embedded_form =
        OperatorEscalationReceiptFormDescriptor::try_from_wire_code(read_byte_at(bytes, 1)?)
            .map_err(|err| {
                protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
            })?;
    let scope_kind = IdempotencyScopeKind::from_tag(read_byte_at(bytes, 2)?).map_err(|err| {
        protocol_err(OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err))
    })?;
    let correlation_id = read_fixed_at::<CORRELATION_ID_BYTE_LENGTH>(bytes, 3)?;
    let stage_identity_digest = read_fixed_at::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(bytes, 35)?;
    let issued_at_unix_millis = u64::from_le_bytes(read_fixed_at::<8>(bytes, 99)?);
    let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|err| {
        protocol_err(OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err))
    })?;
    let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: u64::from_le_bytes(read_fixed_at::<8>(bytes, 107)?),
    })
    .map_err(|err| {
        protocol_err(OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err))
    })?;
    let alert_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest {
            bytes: read_fixed_at::<KEYED_DIGEST_BYTE_LENGTH>(bytes, 115)?,
        },
    })
    .map_err(|err| {
        protocol_err(OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err))
    })?;
    let failed_capability = EscalatedCapabilityKind::try_from_wire_code(read_byte_at(bytes, 179)?)
        .map_err(|err| {
            protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
        })?;
    let degraded_dependency = DegradedDependencyKind::try_from_wire_code(read_byte_at(bytes, 180)?)
        .map_err(|err| {
            protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
        })?;
    let compatibility_status =
        EscalationCompatibilityStatus::try_from_wire_code(read_byte_at(bytes, 181)?).map_err(
            |err| protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err)),
        )?;
    let durable_job_state = EscalatedDurableJobState::try_from_wire_code(read_byte_at(bytes, 182)?)
        .map_err(|err| {
            protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
        })?;
    let recovery_action = OperatorRecoveryAction::try_from_wire_code(read_byte_at(bytes, 183)?)
        .map_err(|err| {
            protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
        })?;
    let record_disposition =
        EscalationRecordDisposition::try_from_wire_code(read_byte_at(bytes, 184)?).map_err(
            |err| protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err)),
        )?;
    let recorded_at_unix_millis = u64::from_le_bytes(read_fixed_at::<8>(bytes, 185)?);

    let raw_view = OperatorEscalationReceiptView {
        idempotency_key,
        fencing_token,
        alert_fingerprint,
        failed_capability,
        degraded_dependency,
        compatibility_status,
        durable_job_state,
        recovery_action,
        record_disposition,
        recorded_at_unix_millis,
    };
    let raw_product = OperatorEscalationReceiptProduct::try_new(
        OperatorEscalationReceiptProductConstructorParams {
            form_descriptor: embedded_form,
            view: raw_view,
        },
    )
    .map_err(|err| {
        protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
    })?;
    let decoded_view = raw_product
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_receipt_form,
        })
        .map_err(|err| {
            protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
        })?;

    if decoded_view.idempotency_key != stage_key {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::IdempotencyKeyMismatch,
            },
        ));
    }
    if decoded_view.alert_fingerprint != expected_fingerprint {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::AlertFingerprintMismatch,
            },
        ));
    }

    let normalized_view = OperatorEscalationReceiptView {
        record_disposition: EscalationRecordDisposition::DeduplicatedReplay,
        ..decoded_view
    };
    let sealed_product = OperatorEscalationReceiptProduct::try_new(
        OperatorEscalationReceiptProductConstructorParams {
            form_descriptor: expected_receipt_form,
            view: normalized_view,
        },
    )
    .map_err(|err| {
        protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
    })?;
    let verified_view = sealed_product
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_receipt_form,
        })
        .map_err(|err| {
            protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
        })?;
    Ok(DecodedReplayReceipt {
        acknowledgement_receipt: sealed_product,
        receipt_view: verified_view,
    })
}
