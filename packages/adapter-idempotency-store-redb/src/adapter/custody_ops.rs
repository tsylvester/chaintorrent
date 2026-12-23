//! Post-seal at-rest custody `Open`, lapsed reclamation re-seal, and `Erase` helpers for [`super`].

use at_rest_cipher_port::call::{AtRestCipherCallParams, call_at_rest_cipher};
use at_rest_cipher_port::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCipherPlanParams,
    AtRestCipherSuiteIdentifier, AtRestCustodySubject, AtRestEraseInputSlots, AtRestErasureReason,
    AtRestInputSlotForms, AtRestKeyBindingMode, AtRestOpenInputSlots, AtRestSealInputSlots,
    ReconstructCustodySubjectParams, StageCustodyPlaintextParams,
};
use at_rest_cipher_port::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestEraseInput, AtRestOpenInput, AtRestSealInput,
};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, SingleUseCustodySlot,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
};
use zeroize::Zeroize;

use crate::error::RedbStorageFailureKind;

use super::custody::{
    CustodyContextSpec, build_custody_aad_context, reconstruct_public_slot, slot_from_subject,
};
use super::inner_ports::{post_custody_storage_err, wrap_cipher_err};
use super::interface::{
    AdapterCustodySlotReturn, AdapterCustodySlotsReturn, RedbIdempotencyStoreAdapter,
    StoredCustodyPayload, StoredCustodySlot,
};

/// Opens a single stored custody slot via `call_at_rest_cipher` `Open` (or reconstructs public bytes).
pub(super) async fn open_stored_custody_slot(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    observed_wall_now: u64,
    operation_kind: IdempotencyStoreOperationKind,
    context_spec: CustodyContextSpec,
    stored: &StoredCustodySlot,
) -> AdapterCustodySlotReturn {
    let table_kind = Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    match &stored.payload {
        StoredCustodyPayload::AtRestEncrypted(ciphertext) => {
            let (purpose, aad_context) =
                build_custody_aad_context(adapter, context_spec, stored.slot_index).map_err(
                    |kind| {
                        post_custody_storage_err(
                            adapter,
                            operation_kind,
                            table_kind,
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                            kind,
                        )
                    },
                )?;
            let output = call_at_rest_cipher(
                &adapter.at_rest_cipher_deps,
                AtRestCipherCallParams {
                    identifier: AtRestCipherIdentifier::Aes256Gcm,
                    plan_params: AtRestCipherPlanParams {
                        operation: AtRestCipherOperation::Open,
                        purpose,
                        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                        device_role: None,
                    },
                    expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                        ciphertext_form: ciphertext.form_descriptor(),
                        context_form: aad_context.form_descriptor(),
                        pairwise_session_key_form: None,
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: call_key,
                    call_started_at_unix_millis: observed_wall_now,
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                        AtRestOpenInput {
                            ciphertext: ciphertext.clone(),
                            context: aad_context,
                            pairwise_session_key: None,
                        },
                    )),
                },
            )
            .await
            .map_err(|err| {
                wrap_cipher_err(adapter, operation_kind, table_kind, err, Vec::new(), true)
            })?;
            let AtRestCipherOutput::OpenedPlaintext(open_out) = output else {
                return Err(post_custody_storage_err(
                    adapter,
                    operation_kind,
                    table_kind,
                    IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    RedbStorageFailureKind::CustodyInvariant,
                ));
            };
            slot_from_subject(stored.slot_index, stored.slot_form, open_out.subject).map_err(
                |kind| {
                    post_custody_storage_err(
                        adapter,
                        operation_kind,
                        table_kind,
                        IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        kind,
                    )
                },
            )
        }
        StoredCustodyPayload::CanonicalPublic(_) => {
            reconstruct_public_slot(stored).map_err(|kind| {
                post_custody_storage_err(
                    adapter,
                    operation_kind,
                    table_kind,
                    IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    kind,
                )
            })
        }
    }
}

/// Reclaims lapsed in-flight custody slots: opens under `lapsed_spec`, stages and reconstructs the return instance, and re-seals the durable backup under `new_spec`.
pub(super) async fn reclaim_and_reseal_in_flight_slots(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    observed_wall_now: u64,
    lapsed_spec: CustodyContextSpec,
    new_spec: CustodyContextSpec,
    existing_slots: &[StoredCustodySlot],
) -> Result<(Vec<StoredCustodySlot>, Vec<SingleUseCustodySlot>), IdempotencyStoreError> {
    let op = IdempotencyStoreOperationKind::ResumeStageByKey;
    let table_kind = Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    let mut resealed = Vec::with_capacity(existing_slots.len());
    let mut returned = Vec::with_capacity(existing_slots.len());

    for stored in existing_slots {
        match &stored.payload {
            StoredCustodyPayload::AtRestEncrypted(old_ct) => {
                let (purpose, old_aad) =
                    build_custody_aad_context(adapter, lapsed_spec, stored.slot_index).map_err(
                        |kind| {
                            post_custody_storage_err(
                                adapter,
                                op,
                                table_kind,
                                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                                kind,
                            )
                        },
                    )?;
                let (new_purpose, new_aad) =
                    build_custody_aad_context(adapter, new_spec, stored.slot_index).map_err(
                        |kind| {
                            post_custody_storage_err(
                                adapter,
                                op,
                                table_kind,
                                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                                kind,
                            )
                        },
                    )?;
                let open_res = call_at_rest_cipher(
                    &adapter.at_rest_cipher_deps,
                    AtRestCipherCallParams {
                        identifier: AtRestCipherIdentifier::Aes256Gcm,
                        plan_params: AtRestCipherPlanParams {
                            operation: AtRestCipherOperation::Open,
                            purpose,
                            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                            key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                            device_role: None,
                        },
                        expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                            ciphertext_form: old_ct.form_descriptor(),
                            context_form: old_aad.form_descriptor(),
                            pairwise_session_key_form: None,
                        }),
                    },
                    AtRestCipherPayload {
                        idempotency_key: call_key,
                        call_started_at_unix_millis: observed_wall_now,
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                            AtRestOpenInput {
                                ciphertext: old_ct.clone(),
                                context: old_aad,
                                pairwise_session_key: None,
                            },
                        )),
                    },
                )
                .await
                .map_err(|err| wrap_cipher_err(adapter, op, table_kind, err, Vec::new(), true))?;
                let AtRestCipherOutput::OpenedPlaintext(open_out) = open_res else {
                    return Err(post_custody_storage_err(
                        adapter,
                        op,
                        table_kind,
                        IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        RedbStorageFailureKind::CustodyInvariant,
                    ));
                };
                let expected_plaintext_form = open_out.subject.form_descriptor();
                let new_context_form = new_aad.form_descriptor();
                let staged_plaintext = open_out
                    .subject
                    .stage_custody_plaintext(StageCustodyPlaintextParams {
                        expected_plaintext_form,
                        context_form: new_context_form,
                    })
                    .map_err(|_| {
                        post_custody_storage_err(
                            adapter,
                            op,
                            table_kind,
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                            RedbStorageFailureKind::CustodyInvariant,
                        )
                    })?;
                let return_subject = AtRestCustodySubject::reconstruct_from_decrypted(
                    ReconstructCustodySubjectParams {
                        plaintext_form: expected_plaintext_form,
                        context_form: new_context_form,
                        decrypted_plaintext: staged_plaintext,
                    },
                )
                .map_err(|_| {
                    post_custody_storage_err(
                        adapter,
                        op,
                        table_kind,
                        IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        RedbStorageFailureKind::CustodyInvariant,
                    )
                })?;
                let reseal_res = call_at_rest_cipher(
                    &adapter.at_rest_cipher_deps,
                    AtRestCipherCallParams {
                        identifier: AtRestCipherIdentifier::Aes256Gcm,
                        plan_params: AtRestCipherPlanParams {
                            operation: AtRestCipherOperation::Seal,
                            purpose: new_purpose,
                            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                            key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                            device_role: None,
                        },
                        expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                            plaintext_form: expected_plaintext_form,
                            context_form: new_context_form,
                            pairwise_session_key_form: None,
                        }),
                    },
                    AtRestCipherPayload {
                        idempotency_key: call_key,
                        call_started_at_unix_millis: observed_wall_now,
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                            AtRestSealInput {
                                subject: open_out.subject,
                                context: new_aad,
                                pairwise_session_key: None,
                            },
                        )),
                    },
                )
                .await
                .map_err(|err| wrap_cipher_err(adapter, op, table_kind, err, Vec::new(), true))?;
                let AtRestCipherOutput::SealedCiphertext(sealed_new) = reseal_res else {
                    return Err(post_custody_storage_err(
                        adapter,
                        op,
                        table_kind,
                        IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        RedbStorageFailureKind::CustodyInvariant,
                    ));
                };
                resealed.push(StoredCustodySlot {
                    slot_index: stored.slot_index,
                    slot_form: stored.slot_form,
                    payload: StoredCustodyPayload::AtRestEncrypted(sealed_new.ciphertext),
                });
                let return_slot =
                    slot_from_subject(stored.slot_index, stored.slot_form, return_subject)
                        .map_err(|kind| {
                            post_custody_storage_err(
                                adapter,
                                op,
                                table_kind,
                                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                                kind,
                            )
                        })?;
                returned.push(return_slot);
            }
            StoredCustodyPayload::CanonicalPublic(_) => {
                let slot = reconstruct_public_slot(stored).map_err(|kind| {
                    post_custody_storage_err(
                        adapter,
                        op,
                        table_kind,
                        IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        kind,
                    )
                })?;
                resealed.push(stored.clone());
                returned.push(slot);
            }
        }
    }
    Ok((resealed, returned))
}

/// Erases a stored custody slot via `call_at_rest_cipher` `Erase` (or zeroizes public bytes), returning `true` when an encrypted slot was erased.
pub(super) async fn erase_stored_custody_slot(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    observed_wall_now: u64,
    operation_kind: IdempotencyStoreOperationKind,
    context_spec: CustodyContextSpec,
    erasure_reason: AtRestErasureReason,
    mut stored: StoredCustodySlot,
) -> Result<bool, IdempotencyStoreError> {
    let table_kind = Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    match stored.payload {
        StoredCustodyPayload::AtRestEncrypted(ciphertext) => {
            let (purpose, aad_context) =
                build_custody_aad_context(adapter, context_spec, stored.slot_index).map_err(
                    |kind| {
                        post_custody_storage_err(
                            adapter,
                            operation_kind,
                            table_kind,
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                            kind,
                        )
                    },
                )?;
            let _ = call_at_rest_cipher(
                &adapter.at_rest_cipher_deps,
                AtRestCipherCallParams {
                    identifier: AtRestCipherIdentifier::Aes256Gcm,
                    plan_params: AtRestCipherPlanParams {
                        operation: AtRestCipherOperation::Erase,
                        purpose,
                        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                        device_role: None,
                    },
                    expected_input_slots: AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
                        ciphertext_form: ciphertext.form_descriptor(),
                        context_form: aad_context.form_descriptor(),
                        erasure_reason,
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: call_key,
                    call_started_at_unix_millis: observed_wall_now,
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
                        AtRestEraseInput {
                            ciphertext,
                            context: aad_context,
                            erasure_reason,
                        },
                    )),
                },
            )
            .await
            .map_err(|err| {
                wrap_cipher_err(adapter, operation_kind, table_kind, err, Vec::new(), true)
            })?;
            Ok(true)
        }
        StoredCustodyPayload::CanonicalPublic(ref mut bytes) => {
            bytes.zeroize();
            Ok(false)
        }
    }
}

/// Opens all stored custody slots for `NoEffectObserved` release.
pub(super) async fn open_all_stored_slots(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    observed_wall_now: u64,
    operation_kind: IdempotencyStoreOperationKind,
    context_spec: CustodyContextSpec,
    stored_slots: &[StoredCustodySlot],
) -> AdapterCustodySlotsReturn {
    let mut out = Vec::with_capacity(stored_slots.len());
    for stored in stored_slots {
        out.push(
            open_stored_custody_slot(
                adapter,
                call_key,
                observed_wall_now,
                operation_kind,
                context_spec,
                stored,
            )
            .await?,
        );
    }
    Ok(out)
}

/// Rolls back a pre-commit sealed batch into original [`SingleUseCustodySlot`]s via `Open` + `Erase(CompensationPurged)`.
pub(super) async fn rollback_sealed_batch_to_slots(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    observed_wall_now: u64,
    context_spec: CustodyContextSpec,
    stored_slots: Vec<StoredCustodySlot>,
) -> Result<Vec<SingleUseCustodySlot>, RedbStorageFailureKind> {
    let mut recovered = Vec::with_capacity(stored_slots.len());
    for mut stored in stored_slots {
        match &stored.payload {
            StoredCustodyPayload::AtRestEncrypted(ciphertext) => {
                let (purpose, aad_context) =
                    build_custody_aad_context(adapter, context_spec, stored.slot_index)?;
                let opened = call_at_rest_cipher(
                    &adapter.at_rest_cipher_deps,
                    AtRestCipherCallParams {
                        identifier: AtRestCipherIdentifier::Aes256Gcm,
                        plan_params: AtRestCipherPlanParams {
                            operation: AtRestCipherOperation::Open,
                            purpose,
                            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                            key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                            device_role: None,
                        },
                        expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                            ciphertext_form: ciphertext.form_descriptor(),
                            context_form: aad_context.form_descriptor(),
                            pairwise_session_key_form: None,
                        }),
                    },
                    AtRestCipherPayload {
                        idempotency_key: call_key,
                        call_started_at_unix_millis: observed_wall_now,
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                            AtRestOpenInput {
                                ciphertext: ciphertext.clone(),
                                context: aad_context.clone(),
                                pairwise_session_key: None,
                            },
                        )),
                    },
                )
                .await
                .map_err(|_| RedbStorageFailureKind::CustodyInvariant)?;
                let AtRestCipherOutput::OpenedPlaintext(open_out) = opened else {
                    return Err(RedbStorageFailureKind::CustodyInvariant);
                };
                let _ = call_at_rest_cipher(
                    &adapter.at_rest_cipher_deps,
                    AtRestCipherCallParams {
                        identifier: AtRestCipherIdentifier::Aes256Gcm,
                        plan_params: AtRestCipherPlanParams {
                            operation: AtRestCipherOperation::Erase,
                            purpose,
                            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                            key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                            device_role: None,
                        },
                        expected_input_slots: AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
                            ciphertext_form: ciphertext.form_descriptor(),
                            context_form: aad_context.form_descriptor(),
                            erasure_reason: AtRestErasureReason::CompensationPurged,
                        }),
                    },
                    AtRestCipherPayload {
                        idempotency_key: call_key,
                        call_started_at_unix_millis: observed_wall_now,
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
                            AtRestEraseInput {
                                ciphertext: ciphertext.clone(),
                                context: aad_context,
                                erasure_reason: AtRestErasureReason::CompensationPurged,
                            },
                        )),
                    },
                )
                .await;
                recovered.push(slot_from_subject(
                    stored.slot_index,
                    stored.slot_form,
                    open_out.subject,
                )?);
            }
            StoredCustodyPayload::CanonicalPublic(_) => {
                let slot = reconstruct_public_slot(&stored)?;
                if let StoredCustodyPayload::CanonicalPublic(ref mut bytes) = stored.payload {
                    bytes.zeroize();
                }
                recovered.push(slot);
            }
        }
    }
    Ok(recovered)
}
