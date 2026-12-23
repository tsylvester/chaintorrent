//! Additive-versioned (`REDB_STORED_RECORD_FORMAT_VERSION = 1_u8`) binary framing for `stage_leases_and_outcomes` and `saga_runs` rows in [`super`].

use at_rest_cipher_port::declaration::{
    AES_256_GCM_NONCE_BYTES, AT_REST_PLAINTEXT_FORM_WIRE_BYTES, AtRestCipherSuiteIdentifier,
    AtRestCiphertextConstructorParams, AtRestCiphertextFormDescriptor, AtRestCiphertextProduct,
    AtRestCiphertextReceiptParams, AtRestCiphertextView, AtRestContextFormDescriptor,
    AtRestPlaintextFormDescriptor, BYTES64_IDENTIFIER_BYTES,
};
use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, InputFingerprint,
    InputFingerprintConstructorParams, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    InFlightSagaLease, InFlightSagaLeaseConstructorParams, InFlightStageLease,
    InFlightStageLeaseConstructorParams, NamespacedStageKey, NamespacedStageKeyConstructorParams,
    SagaEscalationState, SagaRunLifecycleState, SagaRunProgressRecord,
    SagaRunProgressRecordConstructorParams, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressState,
};
use idempotency_store_port::port::{SettledOutputSlotClaimEntry, SettledOutputSlotStatus};

use crate::error::RedbStorageFailureKind;

use super::codec_protocol::{decode_optional_deduplication, encode_optional_deduplication};
use super::codec_views::{
    ByteCursor, decode_custody_slot_form, decode_fingerprint_record, decode_outcome_record_form,
    decode_output_slot_decl, decode_stage_key_from_cursor, encode_custody_slot_form,
    encode_fingerprint_record, encode_outcome_record_form, encode_output_slot_decl,
    encode_stage_key_bytes, push_len_prefixed,
};
use super::interface::{
    AdapterBytesReturn, AdapterStoredSagaReturn, AdapterStoredStageReturn,
    REDB_STORED_RECORD_FORMAT_VERSION, StoredCustodyPayload, StoredCustodySlot,
    StoredInFlightStageRow, StoredSagaRow, StoredSettledStageRow, StoredStageRow,
};

fn encode_stored_custody_slot(
    buf: &mut Vec<u8>,
    slot: &StoredCustodySlot,
) -> Result<(), RedbStorageFailureKind> {
    buf.extend_from_slice(&slot.slot_index.to_be_bytes());
    encode_custody_slot_form(buf, slot.slot_form)?;
    match &slot.payload {
        StoredCustodyPayload::AtRestEncrypted(ciphertext) => {
            buf.push(1_u8);
            let form = ciphertext.form_descriptor();
            let view = ciphertext
                .decode_receipt(AtRestCiphertextReceiptParams {
                    accepted_form: form,
                })
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            buf.push(form.suite().wire_code());
            buf.push(form.context_form().wire_code());
            let pt_wire = form
                .plaintext_form()
                .encode_wire_bytes()
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            buf.extend_from_slice(&pt_wire);
            buf.extend_from_slice(&view.ciphertext_custody_id);
            buf.extend_from_slice(&view.key_slot_id);
            buf.extend_from_slice(&view.aad_commitment_digest);
            buf.extend_from_slice(&view.nonce);
            push_len_prefixed(buf, &view.ciphertext_and_tag)
        }
        StoredCustodyPayload::CanonicalPublic(bytes) => {
            buf.push(2_u8);
            push_len_prefixed(buf, bytes)
        }
    }
}

fn decode_stored_custody_slot(
    cursor: &mut ByteCursor<'_>,
) -> Result<StoredCustodySlot, RedbStorageFailureKind> {
    let slot_index = cursor.take_u16()?;
    let slot_form = decode_custody_slot_form(cursor)?;
    let payload = match cursor.take_u8()? {
        1_u8 => {
            let suite = AtRestCipherSuiteIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let context_form = AtRestContextFormDescriptor::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let pt_wire = cursor.take_fixed::<AT_REST_PLAINTEXT_FORM_WIRE_BYTES>()?;
            let plaintext_form = AtRestPlaintextFormDescriptor::decode_wire_bytes(pt_wire)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let form_descriptor =
                AtRestCiphertextFormDescriptor::resolve(suite, context_form, plaintext_form)
                    .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let ciphertext_custody_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let key_slot_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let aad_commitment_digest = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let nonce = cursor.take_fixed::<AES_256_GCM_NONCE_BYTES>()?;
            let ciphertext_and_tag = cursor.take_vec()?;
            let ciphertext = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
                form_descriptor,
                view: AtRestCiphertextView {
                    form_descriptor,
                    ciphertext_custody_id,
                    key_slot_id,
                    aad_commitment_digest,
                    nonce,
                    ciphertext_and_tag,
                },
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            StoredCustodyPayload::AtRestEncrypted(ciphertext)
        }
        2_u8 => StoredCustodyPayload::CanonicalPublic(cursor.take_vec()?),
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    Ok(StoredCustodySlot {
        slot_index,
        slot_form,
        payload,
    })
}

fn encode_settlement_envelope(
    buf: &mut Vec<u8>,
    envelope: &SettlementOutcomeEnvelope,
) -> Result<(), RedbStorageFailureKind> {
    buf.push(envelope.record_version().tag());
    buf.extend_from_slice(&envelope.fencing_token().sequence().to_be_bytes());
    buf.extend_from_slice(&envelope.settled_at_unix_millis().to_be_bytes());
    match envelope.payload() {
        SettlementOutcomePayload::OutputProducts { slots } => {
            buf.push(1_u8);
            let count =
                u16::try_from(slots.len()).map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            buf.extend_from_slice(&count.to_be_bytes());
            for slot in slots {
                buf.extend_from_slice(&slot.slot_index().to_be_bytes());
                buf.push(slot.custody_mode().tag());
                push_len_prefixed(buf, slot.encoded_bytes())?;
            }
            Ok(())
        }
        SettlementOutcomePayload::ObservedSettlement(obs) => {
            buf.push(2_u8);
            buf.push(obs.fact_kind().tag());
            buf.extend_from_slice(&obs.observed_at_unix_millis().to_be_bytes());
            push_len_prefixed(buf, obs.observed_fact_bytes())
        }
    }
}

fn decode_settlement_envelope(
    cursor: &mut ByteCursor<'_>,
) -> Result<SettlementOutcomeEnvelope, RedbStorageFailureKind> {
    let record_version = SettlementOutcomeRecordVersion::from_tag(cursor.take_u8()?)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: cursor.take_u64()?,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let settled_at_unix_millis = cursor.take_u64()?;
    let payload = match cursor.take_u8()? {
        1_u8 => {
            let count = usize::from(cursor.take_u16()?);
            let mut slots = Vec::with_capacity(count);
            for _ in 0..count {
                let slot_index = cursor.take_u16()?;
                let custody_mode = OutputSlotCustodyMode::from_tag(cursor.take_u8()?)
                    .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
                let encoded_bytes = cursor.take_vec()?;
                slots.push(
                    SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                        slot_index,
                        custody_mode,
                        encoded_bytes,
                    })
                    .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
                );
            }
            SettlementOutcomePayload::OutputProducts { slots }
        }
        2_u8 => {
            let fact_kind = ObservedSettlementFactKind::from_tag(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let observed_at_unix_millis = cursor.take_u64()?;
            let observed_fact_bytes = cursor.take_vec()?;
            SettlementOutcomePayload::ObservedSettlement(
                ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                    fact_kind,
                    observed_at_unix_millis,
                    observed_fact_bytes,
                })
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
            )
        }
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version,
        fencing_token,
        settled_at_unix_millis,
        payload,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)
}

fn encode_slot_status(status: SettledOutputSlotStatus) -> u8 {
    match status {
        SettledOutputSlotStatus::MultiUseAvailable => 1_u8,
        SettledOutputSlotStatus::SingleUseUnclaimed => 2_u8,
        SettledOutputSlotStatus::SingleUseAlreadyClaimed => 3_u8,
    }
}

fn decode_slot_status(tag: u8) -> Result<SettledOutputSlotStatus, RedbStorageFailureKind> {
    match tag {
        1_u8 => Ok(SettledOutputSlotStatus::MultiUseAvailable),
        2_u8 => Ok(SettledOutputSlotStatus::SingleUseUnclaimed),
        3_u8 => Ok(SettledOutputSlotStatus::SingleUseAlreadyClaimed),
        _ => Err(RedbStorageFailureKind::RecordFraming),
    }
}

/// Encodes a [`StoredStageRow`] prefixed with [`REDB_STORED_RECORD_FORMAT_VERSION`].
pub(super) fn encode_stage_row(row: &StoredStageRow) -> AdapterBytesReturn {
    let mut out = Vec::new();
    out.push(REDB_STORED_RECORD_FORMAT_VERSION);
    match row {
        StoredStageRow::InFlight(in_flight) => {
            out.push(1_u8);
            out.extend_from_slice(
                &in_flight
                    .lease
                    .active_fencing_token()
                    .sequence()
                    .to_be_bytes(),
            );
            out.extend_from_slice(&in_flight.lease.lease_expires_at_unix_millis().to_be_bytes());
            encode_fingerprint_record(&mut out, &in_flight.input_fingerprint)?;
            encode_optional_deduplication(&mut out, in_flight.deduplication_identity.as_ref())?;
            encode_outcome_record_form(&mut out, &in_flight.expected_outcome_form)?;
            let count = u16::try_from(in_flight.custody_slots.len())
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            out.extend_from_slice(&count.to_be_bytes());
            for slot in &in_flight.custody_slots {
                encode_stored_custody_slot(&mut out, slot)?;
            }
        }
        StoredStageRow::Settled(settled) => {
            out.push(2_u8);
            out.extend_from_slice(
                &settled
                    .outcome_record
                    .input_fingerprint()
                    .keyed_digest()
                    .bytes,
            );
            encode_optional_deduplication(
                &mut out,
                settled.outcome_record.deduplication_identity(),
            )?;
            encode_settlement_envelope(&mut out, settled.outcome_record.envelope())?;
            let decl_count = u16::try_from(settled.outcome_record.output_slot_declarations().len())
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            out.extend_from_slice(&decl_count.to_be_bytes());
            for entry in &settled.output_slot_statuses {
                encode_output_slot_decl(&mut out, entry.declaration)?;
                out.push(encode_slot_status(entry.status));
            }
            out.extend_from_slice(&settled.retention_expires_at_unix_millis.to_be_bytes());
            let unclaimed_count = u16::try_from(settled.unclaimed_output_slots.len())
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            out.extend_from_slice(&unclaimed_count.to_be_bytes());
            for slot in &settled.unclaimed_output_slots {
                encode_stored_custody_slot(&mut out, slot)?;
            }
            out.extend_from_slice(&settled.encrypted_multi_use_slot_count.to_be_bytes());
        }
    }
    Ok(out)
}

/// Decodes a [`StoredStageRow`] enforcing [`REDB_STORED_RECORD_FORMAT_VERSION`] fail-closed.
pub(super) fn decode_stage_row(
    namespace: &IdempotencyNamespace,
    stage_key: StageIdempotencyKey,
    bytes: &[u8],
) -> AdapterStoredStageReturn {
    let mut cursor = ByteCursor::new(bytes);
    let version = cursor.take_u8()?;
    if version != REDB_STORED_RECORD_FORMAT_VERSION {
        return Err(RedbStorageFailureKind::RecordFraming);
    }
    let row = match cursor.take_u8()? {
        1_u8 => {
            let active_fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
                sequence: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let lease_expires_at_unix_millis = cursor.take_u64()?;
            let namespaced_key = NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
                namespace: namespace.clone(),
                stage_key,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let lease = InFlightStageLease::try_new(InFlightStageLeaseConstructorParams {
                stage_key: namespaced_key,
                active_fencing_token,
                lease_expires_at_unix_millis,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let input_fingerprint = decode_fingerprint_record(&mut cursor)?;
            let deduplication_identity = decode_optional_deduplication(&mut cursor)?;
            let expected_outcome_form = decode_outcome_record_form(&mut cursor)?;
            let slot_count = usize::from(cursor.take_u16()?);
            let mut custody_slots = Vec::with_capacity(slot_count);
            for _ in 0..slot_count {
                custody_slots.push(decode_stored_custody_slot(&mut cursor)?);
            }
            StoredStageRow::InFlight(Box::new(StoredInFlightStageRow {
                lease,
                input_fingerprint,
                deduplication_identity,
                expected_outcome_form,
                custody_slots,
            }))
        }
        2_u8 => {
            let input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
                digest: KeyedDigest {
                    bytes: cursor.take_fixed::<KEYED_DIGEST_BYTE_LENGTH>()?,
                },
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let deduplication_identity = decode_optional_deduplication(&mut cursor)?;
            let envelope = decode_settlement_envelope(&mut cursor)?;
            let decl_count = usize::from(cursor.take_u16()?);
            let mut output_slot_declarations = Vec::with_capacity(decl_count);
            let mut output_slot_statuses = Vec::with_capacity(decl_count);
            for _ in 0..decl_count {
                let declaration = decode_output_slot_decl(&mut cursor)?;
                let status = decode_slot_status(cursor.take_u8()?)?;
                output_slot_declarations.push(declaration);
                output_slot_statuses.push(SettledOutputSlotClaimEntry {
                    declaration,
                    status,
                });
            }
            let outcome_record =
                IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                    namespace: namespace.clone(),
                    stage_key,
                    input_fingerprint,
                    deduplication_identity,
                    envelope,
                    output_slot_declarations,
                })
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let retention_expires_at_unix_millis = cursor.take_u64()?;
            let unclaimed_count = usize::from(cursor.take_u16()?);
            let mut unclaimed_output_slots = Vec::with_capacity(unclaimed_count);
            for _ in 0..unclaimed_count {
                unclaimed_output_slots.push(decode_stored_custody_slot(&mut cursor)?);
            }
            let encrypted_multi_use_slot_count = cursor.take_u32()?;
            StoredStageRow::Settled(Box::new(StoredSettledStageRow {
                outcome_record,
                retention_expires_at_unix_millis,
                output_slot_statuses,
                unclaimed_output_slots,
                encrypted_multi_use_slot_count,
            }))
        }
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    cursor.finish()?;
    Ok(row)
}

fn encode_saga_progress(
    buf: &mut Vec<u8>,
    record: &SagaRunProgressRecord,
) -> Result<(), RedbStorageFailureKind> {
    buf.push(record.record_version().tag());
    buf.extend_from_slice(&record.fencing_token().sequence().to_be_bytes());
    buf.extend_from_slice(&record.updated_at_unix_millis().to_be_bytes());
    buf.push(record.lifecycle_state().wire_code());
    buf.push(record.escalation_state().wire_code());
    let count = u16::try_from(record.compensable_stages().len())
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    buf.extend_from_slice(&count.to_be_bytes());
    for entry in record.compensable_stages() {
        buf.extend_from_slice(&entry.topological_index().to_be_bytes());
        buf.extend_from_slice(&encode_stage_key_bytes(entry.stage_key()));
        match entry.compensation_key() {
            None => buf.push(0_u8),
            Some(k) => {
                buf.push(1_u8);
                buf.extend_from_slice(&encode_stage_key_bytes(k));
            }
        }
        match entry.finalizer_key() {
            None => buf.push(0_u8),
            Some(k) => {
                buf.push(1_u8);
                buf.extend_from_slice(&encode_stage_key_bytes(k));
            }
        }
        buf.push(entry.progress_state().wire_code());
    }
    Ok(())
}

fn decode_saga_progress(
    cursor: &mut ByteCursor<'_>,
    namespace: &IdempotencyNamespace,
    run_key: StageIdempotencyKey,
) -> Result<SagaRunProgressRecord, RedbStorageFailureKind> {
    let record_version = SettlementOutcomeRecordVersion::from_tag(cursor.take_u8()?)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: cursor.take_u64()?,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let updated_at_unix_millis = cursor.take_u64()?;
    let lifecycle_state = SagaRunLifecycleState::try_from_wire_code(cursor.take_u8()?)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let escalation_state = SagaEscalationState::try_from_wire_code(cursor.take_u8()?)
        .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
    let count = usize::from(cursor.take_u16()?);
    let mut compensable_stages = Vec::with_capacity(count);
    for _ in 0..count {
        let topological_index = cursor.take_u16()?;
        let stage_key = decode_stage_key_from_cursor(cursor)?;
        let compensation_key = match cursor.take_u8()? {
            0_u8 => None,
            1_u8 => Some(decode_stage_key_from_cursor(cursor)?),
            _ => return Err(RedbStorageFailureKind::RecordFraming),
        };
        let finalizer_key = match cursor.take_u8()? {
            0_u8 => None,
            1_u8 => Some(decode_stage_key_from_cursor(cursor)?),
            _ => return Err(RedbStorageFailureKind::RecordFraming),
        };
        let progress_state = SagaStageProgressState::try_from_wire_code(cursor.take_u8()?)
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
        compensable_stages.push(
            SagaStageProgressEntry::try_new(SagaStageProgressEntryConstructorParams {
                topological_index,
                stage_key,
                compensation_key,
                finalizer_key,
                progress_state,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?,
        );
    }
    SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
        record_version,
        namespace: namespace.clone(),
        run_key,
        fencing_token,
        updated_at_unix_millis,
        lifecycle_state,
        escalation_state,
        compensable_stages,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)
}

/// Encodes a [`StoredSagaRow`] prefixed with [`REDB_STORED_RECORD_FORMAT_VERSION`].
pub(super) fn encode_saga_row(row: &StoredSagaRow) -> AdapterBytesReturn {
    let mut out = Vec::new();
    out.push(REDB_STORED_RECORD_FORMAT_VERSION);
    match row {
        StoredSagaRow::InFlight(lease) => {
            out.push(1_u8);
            encode_saga_progress(&mut out, lease.progress_record())?;
            out.extend_from_slice(&lease.lease_expires_at_unix_millis().to_be_bytes());
        }
        StoredSagaRow::Terminal {
            progress_record,
            retention_expires_at_unix_millis,
        } => {
            out.push(2_u8);
            encode_saga_progress(&mut out, progress_record)?;
            out.extend_from_slice(&retention_expires_at_unix_millis.to_be_bytes());
        }
    }
    Ok(out)
}

/// Decodes a [`StoredSagaRow`] enforcing [`REDB_STORED_RECORD_FORMAT_VERSION`] fail-closed.
pub(super) fn decode_saga_row(
    namespace: &IdempotencyNamespace,
    run_key: StageIdempotencyKey,
    bytes: &[u8],
) -> AdapterStoredSagaReturn {
    let mut cursor = ByteCursor::new(bytes);
    let version = cursor.take_u8()?;
    if version != REDB_STORED_RECORD_FORMAT_VERSION {
        return Err(RedbStorageFailureKind::RecordFraming);
    }
    let row = match cursor.take_u8()? {
        1_u8 => {
            let progress_record = decode_saga_progress(&mut cursor, namespace, run_key)?;
            let active_fencing_token = progress_record.fencing_token();
            let lease_expires_at_unix_millis = cursor.take_u64()?;
            let lease = InFlightSagaLease::try_new(InFlightSagaLeaseConstructorParams {
                progress_record,
                active_fencing_token,
                lease_expires_at_unix_millis,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            StoredSagaRow::InFlight(Box::new(lease))
        }
        2_u8 => {
            let progress_record = decode_saga_progress(&mut cursor, namespace, run_key)?;
            let retention_expires_at_unix_millis = cursor.take_u64()?;
            StoredSagaRow::Terminal {
                progress_record: Box::new(progress_record),
                retention_expires_at_unix_millis,
            }
        }
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    cursor.finish()?;
    Ok(row)
}
