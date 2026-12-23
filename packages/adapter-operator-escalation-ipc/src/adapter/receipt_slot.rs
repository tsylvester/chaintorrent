//! Canonical `193`-byte `V1` settled receipt framing and replay decoding interoperable with [`operator_escalation_port::reconcile`] (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind,
    InputFingerprint, InputFingerprintConstructorParams, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeNarrowing, SettlementOutcomePayload,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, ObservedSettlementOutcomeRecord,
};
use idempotency_store_port::port::SettledStageReplay;
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationRecordDisposition,
    OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationDeclarationError, OperatorEscalationEncodingVersion,
    OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductReceiptParams, OperatorEscalationReceiptView,
    OperatorRecoveryAction,
};
use operator_escalation_port::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};

use crate::declaration::ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX;
use crate::error::{
    IpcEscalationCallPhase, IpcOperatorEscalationErrorCause, IpcSettledOutcomeFaultKind,
};

use super::interface::{InternalDecodedReceiptReturn, InternalEscalationReturn};
use super::telemetry::wrap_adapter_error;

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

fn read_byte_at(
    bytes: &[u8],
    offset: usize,
    phase: IpcEscalationCallPhase,
) -> Result<u8, IpcOperatorEscalationErrorCause> {
    bytes
        .get(offset)
        .copied()
        .ok_or_else(|| IpcOperatorEscalationErrorCause::ProductCodec {
            phase,
            source: Box::new(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                    remaining_bytes: bytes.len().saturating_sub(offset),
                },
            ),
        })
}

fn read_fixed_at<const N: usize>(
    bytes: &[u8],
    offset: usize,
    phase: IpcEscalationCallPhase,
) -> Result<[u8; N], IpcOperatorEscalationErrorCause> {
    let end =
        offset
            .checked_add(N)
            .ok_or_else(|| IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(
                    OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                        expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                        remaining_bytes: 0_usize,
                    },
                ),
            })?;
    let slice =
        bytes
            .get(offset..end)
            .ok_or_else(|| IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(
                    OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                        expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                        remaining_bytes: bytes.len().saturating_sub(offset),
                    },
                ),
            })?;
    let mut array = [0_u8; N];
    array.copy_from_slice(slice);
    Ok(array)
}

pub(super) fn decode_receipt_v1_bytes(
    bytes: &[u8],
    phase: IpcEscalationCallPhase,
) -> InternalDecodedReceiptReturn {
    if bytes.is_empty() {
        return Err(IpcOperatorEscalationErrorCause::ProductCodec {
            phase,
            source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
        });
    }
    if bytes.len() < OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES {
        return Err(IpcOperatorEscalationErrorCause::ProductCodec {
            phase,
            source: Box::new(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
                    remaining_bytes: bytes.len(),
                },
            ),
        });
    }
    if bytes.len() > OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES {
        return Err(IpcOperatorEscalationErrorCause::ProductCodec {
            phase,
            source: Box::new(OperatorEscalationDeclarationError::TrailingCanonicalBytes {
                trailing_bytes: bytes
                    .len()
                    .saturating_sub(OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES),
            }),
        });
    }

    let version_wire = read_byte_at(bytes, 0_usize, phase)?;
    let version =
        OperatorEscalationEncodingVersion::try_from_wire_code(version_wire).map_err(|_| {
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(
                    OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                        wire_code: version_wire,
                    },
                ),
            }
        })?;
    match version {
        OperatorEscalationEncodingVersion::V1 => {}
    }

    let embedded_form = OperatorEscalationReceiptFormDescriptor::try_from_wire_code(read_byte_at(
        bytes, 1_usize, phase,
    )?)
    .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
        phase,
        source: Box::new(err),
    })?;
    let scope_kind =
        IdempotencyScopeKind::from_tag(read_byte_at(bytes, 2_usize, phase)?).map_err(|err| {
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(OperatorEscalationDeclarationError::IdempotencyPrimitive(
                    err,
                )),
            }
        })?;
    let correlation_id = read_fixed_at::<CORRELATION_ID_BYTE_LENGTH>(bytes, 3_usize, phase)?;
    let stage_identity_digest =
        read_fixed_at::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(bytes, 35_usize, phase)?;
    let issued_at_unix_millis = u64::from_le_bytes(read_fixed_at::<8>(bytes, 99_usize, phase)?);
    let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
        phase,
        source: Box::new(OperatorEscalationDeclarationError::IdempotencyPrimitive(
            err,
        )),
    })?;
    let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: u64::from_le_bytes(read_fixed_at::<8>(bytes, 107_usize, phase)?),
    })
    .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
        phase,
        source: Box::new(OperatorEscalationDeclarationError::IdempotencyPrimitive(
            err,
        )),
    })?;
    let alert_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest {
            bytes: read_fixed_at::<KEYED_DIGEST_BYTE_LENGTH>(bytes, 115_usize, phase)?,
        },
    })
    .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
        phase,
        source: Box::new(OperatorEscalationDeclarationError::IdempotencyPrimitive(
            err,
        )),
    })?;
    let failed_capability =
        EscalatedCapabilityKind::try_from_wire_code(read_byte_at(bytes, 179_usize, phase)?)
            .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(err),
            })?;
    let degraded_dependency =
        DegradedDependencyKind::try_from_wire_code(read_byte_at(bytes, 180_usize, phase)?)
            .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(err),
            })?;
    let compatibility_status =
        EscalationCompatibilityStatus::try_from_wire_code(read_byte_at(bytes, 181_usize, phase)?)
            .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
            phase,
            source: Box::new(err),
        })?;
    let durable_job_state =
        EscalatedDurableJobState::try_from_wire_code(read_byte_at(bytes, 182_usize, phase)?)
            .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(err),
            })?;
    let recovery_action =
        OperatorRecoveryAction::try_from_wire_code(read_byte_at(bytes, 183_usize, phase)?)
            .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(err),
            })?;
    let record_disposition =
        EscalationRecordDisposition::try_from_wire_code(read_byte_at(bytes, 184_usize, phase)?)
            .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
                phase,
                source: Box::new(err),
            })?;
    let recorded_at_unix_millis = u64::from_le_bytes(read_fixed_at::<8>(bytes, 185_usize, phase)?);

    let view = OperatorEscalationReceiptView {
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
    let product = OperatorEscalationReceiptProduct::try_new(
        OperatorEscalationReceiptProductConstructorParams {
            form_descriptor: embedded_form,
            view,
        },
    )
    .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
        phase,
        source: Box::new(err),
    })?;
    let verified_view = product
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: embedded_form,
        })
        .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
            phase,
            source: Box::new(err),
        })?;
    Ok((product, verified_view))
}

pub(super) struct DecodeSettledReplayParams {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) expected_alert_form: OperatorEscalationAlertFormDescriptor,
    pub(super) expected_receipt_form: OperatorEscalationReceiptFormDescriptor,
    pub(super) is_resume_by_key: bool,
}

pub(super) fn decode_settled_stage_replay(
    params: DecodeSettledReplayParams,
    settled: SettledStageReplay,
) -> InternalEscalationReturn<OperatorEscalationReceiptProduct> {
    match ObservedSettlementOutcomeRecord::classify(settled.outcome_record) {
        ClassifiedOutcomeRecord::ObservedSettlement(observed_record) => {
            let envelope = observed_record.into_record().envelope().clone();
            match envelope.into_narrowing() {
                SettlementOutcomeNarrowing::ObservedSettlement(outcome) => Err(Box::new(
                    OperatorEscalationError::new(OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::ReplayedFailure {
                            disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                            outcome,
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: Some(params.idempotency_key),
                        escalated_capability: None,
                    }),
                )),
                SettlementOutcomeNarrowing::OutputProducts(_) => Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                        fault_kind: IpcSettledOutcomeFaultKind::MissingReceiptSlot,
                    },
                    params.idempotency_key,
                    None,
                    None,
                )),
            }
        }
        ClassifiedOutcomeRecord::OutputProducts(outcome_record) => {
            let slots = match outcome_record.envelope().payload() {
                SettlementOutcomePayload::OutputProducts { slots } => slots,
                SettlementOutcomePayload::ObservedSettlement(_) => {
                    return Err(wrap_adapter_error(
                        IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                            fault_kind: IpcSettledOutcomeFaultKind::MissingReceiptSlot,
                        },
                        params.idempotency_key,
                        None,
                        None,
                    ));
                }
            };
            let Some(slot0) = slots
                .iter()
                .find(|slot| slot.slot_index() == ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX)
            else {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                        fault_kind: IpcSettledOutcomeFaultKind::MissingReceiptSlot,
                    },
                    params.idempotency_key,
                    None,
                    None,
                ));
            };
            if slot0.custody_mode() != OutputSlotCustodyMode::PublicMultiUse {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                        fault_kind: IpcSettledOutcomeFaultKind::UnexpectedCustodyMode,
                    },
                    params.idempotency_key,
                    None,
                    None,
                ));
            }
            if slot0.encoded_bytes().is_empty() {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                        fault_kind: IpcSettledOutcomeFaultKind::EmptyReceiptPayload,
                    },
                    params.idempotency_key,
                    None,
                    None,
                ));
            }
            let (product, decoded_view) = decode_receipt_v1_bytes(
                slot0.encoded_bytes(),
                IpcEscalationCallPhase::ReplayVerification,
            )
            .map_err(|cause| wrap_adapter_error(cause, params.idempotency_key, None, None))?;

            if product.form_descriptor() != params.expected_receipt_form {
                if params.is_resume_by_key {
                    return Err(Box::new(OperatorEscalationError::new(
                        OperatorEscalationErrorParams {
                            failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
                                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                                received_form: params.expected_alert_form,
                                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                            },
                            degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                            recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                            idempotency_key: Some(params.idempotency_key),
                            escalated_capability: Some(decoded_view.failed_capability),
                        },
                    )));
                }
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ProductCodec {
                        phase: IpcEscalationCallPhase::ReplayVerification,
                        source: Box::new(
                            OperatorEscalationDeclarationError::AcknowledgementReceiptFormMismatch {
                                accepted_form: params.expected_receipt_form,
                                actual_form: product.form_descriptor(),
                            },
                        ),
                    },
                    params.idempotency_key,
                    Some(decoded_view.failed_capability),
                    Some(decoded_view.durable_job_state),
                ));
            }

            let replay_view = OperatorEscalationReceiptView {
                record_disposition: EscalationRecordDisposition::DeduplicatedReplay,
                ..decoded_view
            };
            OperatorEscalationReceiptProduct::try_new(
                OperatorEscalationReceiptProductConstructorParams {
                    form_descriptor: params.expected_receipt_form,
                    view: replay_view,
                },
            )
            .map_err(|err| {
                wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ProductCodec {
                        phase: IpcEscalationCallPhase::ReplayVerification,
                        source: Box::new(err),
                    },
                    params.idempotency_key,
                    Some(decoded_view.failed_capability),
                    Some(decoded_view.durable_job_state),
                )
            })
        }
    }
}
