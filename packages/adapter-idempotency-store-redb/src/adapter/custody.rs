//! At-rest single-use custody encryption (`Seal`), decryption (`Open`), reclamation re-sealing, erasure (`Erase`), pre-commit compensation rollback, and secret-free `KeyedDigest` helpers for [`super`].

use at_rest_cipher_port::call::{AtRestCipherCallParams, call_at_rest_cipher};
use at_rest_cipher_port::declaration::{
    AtRestAssociatedDataContext, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherPlanParams, AtRestCipherSuiteIdentifier, AtRestContextConstructorParams,
    AtRestContextFormDescriptor, AtRestContextView, AtRestCustodyPurpose, AtRestCustodySubject,
    AtRestInputSlotForms, AtRestKeyBindingMode, AtRestSealInputSlots, InFlightLeaseContextView,
    SettledOutcomeSlotContextView,
};
use at_rest_cipher_port::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestSealInput,
};
use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use idempotency_store_port::error::{
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
};
use idempotency_store_port::port::CustodyCommitConfirmation;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdReceiptParams, DeploymentIdView,
    PrincipalIdFormDescriptor, SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParams, ClaimVoucherProduct, ClaimVoucherReceiptParams,
    SignedIntentConstructorParams, SignedIntentProduct, SignedIntentReceiptParams,
};

use crate::declaration::RedbCustodyStoragePolicy;
use crate::error::RedbStorageFailureKind;

use super::codec_protocol::{decode_signed_intent_view, encode_signed_intent_view};
use super::codec_voucher::{decode_claim_voucher_view, encode_claim_voucher_view};
use super::custody_digest::compute_slot_keyed_digest;
use super::custody_ops::rollback_sealed_batch_to_slots;
use super::inner_ports::{post_custody_storage_err, pre_custody_storage_err, wrap_cipher_err};
use super::interface::{
    AdapterSealedBatchReturn, RedbIdempotencyStoreAdapter, SealedCustodyBatch,
    StoredCustodyPayload, StoredCustodySlot,
};

/// Closed associated-data context parameters selecting either `InFlightLease*` or `SettledOutcomeSingleUse*`.
#[derive(Clone, Copy)]
pub(super) enum CustodyContextSpec {
    InFlight {
        stage_key: StageIdempotencyKey,
        fencing_token: FencingToken,
        input_fingerprint: InputFingerprint,
    },
    SettledSingleUse {
        stage_key: StageIdempotencyKey,
        fencing_token: FencingToken,
        record_version: SettlementOutcomeRecordVersion,
    },
}

pub(super) fn build_custody_aad_context(
    adapter: &RedbIdempotencyStoreAdapter,
    spec: CustodyContextSpec,
    slot_index: u16,
) -> Result<(AtRestCustodyPurpose, AtRestAssociatedDataContext), RedbStorageFailureKind> {
    let is_evm = matches!(
        adapter.holder_principal.form_descriptor(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    match spec {
        CustodyContextSpec::InFlight {
            stage_key,
            fencing_token,
            input_fingerprint,
        } => {
            let form = if is_evm {
                AtRestContextFormDescriptor::InFlightLeaseEvm
            } else {
                AtRestContextFormDescriptor::InFlightLeasePq
            };
            let ctx = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
                form_descriptor: form,
                view: AtRestContextView::InFlightLease(InFlightLeaseContextView {
                    holder_principal: adapter.holder_principal.clone(),
                    idempotency_key: stage_key,
                    fencing_token,
                    input_fingerprint,
                    custody_slot_index: slot_index,
                }),
            })
            .map_err(|_| RedbStorageFailureKind::CustodyInvariant)?;
            Ok((AtRestCustodyPurpose::InFlightLease, ctx))
        }
        CustodyContextSpec::SettledSingleUse {
            stage_key,
            fencing_token,
            record_version,
        } => {
            let form = if is_evm {
                AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm
            } else {
                AtRestContextFormDescriptor::SettledOutcomeSingleUsePq
            };
            let ctx = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
                form_descriptor: form,
                view: AtRestContextView::SettledOutcomeSlot(SettledOutcomeSlotContextView {
                    holder_principal: adapter.holder_principal.clone(),
                    idempotency_key: stage_key,
                    fencing_token,
                    record_version,
                    custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                    slot_index,
                }),
            })
            .map_err(|_| RedbStorageFailureKind::CustodyInvariant)?;
            Ok((AtRestCustodyPurpose::SettledOutcomeSlot, ctx))
        }
    }
}

pub(super) fn slot_from_subject(
    slot_index: u16,
    slot_form: SingleUseCustodySlotForm,
    subject: AtRestCustodySubject,
) -> Result<SingleUseCustodySlot, RedbStorageFailureKind> {
    let value = match subject {
        AtRestCustodySubject::SingleUseBuffer(w) => SingleUseCustodyValue::RawWrapper(w),
        AtRestCustodySubject::IssuanceSecret(p) => SingleUseCustodyValue::IssuanceSecret(p),
        AtRestCustodySubject::SecretBuffer(_)
        | AtRestCustodySubject::EnvelopeSecretKey(_)
        | AtRestCustodySubject::AllocatedDeploymentId(_)
        | AtRestCustodySubject::SignedIntent(_)
        | AtRestCustodySubject::ClaimVoucher(_)
        | AtRestCustodySubject::DecryptedCredential(_)
        | AtRestCustodySubject::SingleUseDecryptedCredential(_)
        | AtRestCustodySubject::ReissueWitness(_)
        | AtRestCustodySubject::EncapsulatedKey(_)
        | AtRestCustodySubject::SingleUseEncapsulatedKey(_)
        | AtRestCustodySubject::PieceGroupKey(_)
        | AtRestCustodySubject::SingleUsePieceGroupKey(_)
        | AtRestCustodySubject::WrapCoins(_) => {
            return Err(RedbStorageFailureKind::CustodyInvariant);
        }
    };
    SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index,
        slot_form,
        value,
    })
    .map_err(|_| RedbStorageFailureKind::CustodyInvariant)
}

pub(super) fn reconstruct_public_slot(
    stored: &StoredCustodySlot,
) -> Result<SingleUseCustodySlot, RedbStorageFailureKind> {
    let StoredCustodyPayload::CanonicalPublic(bytes) = &stored.payload else {
        return Err(RedbStorageFailureKind::CustodyInvariant);
    };
    let value = match stored.slot_form {
        SingleUseCustodySlotForm::RawWrapper(su_form) => {
            let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: su_form,
                material: SingleUseMaterial::Public(bytes.clone()),
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            SingleUseCustodyValue::RawWrapper(wrapper)
        }
        SingleUseCustodySlotForm::DeploymentAllocation(df) => {
            let fixed: [u8; BYTES64_IDENTIFIER_BYTES] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let dep = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
                form_descriptor: df,
                view: DeploymentIdView { bytes: fixed },
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            SingleUseCustodyValue::DeploymentAllocation(dep)
        }
        SingleUseCustodySlotForm::SignedIntent(sif) => {
            let view = decode_signed_intent_view(bytes)?;
            let intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
                form_descriptor: sif,
                view,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            SingleUseCustodyValue::SignedIntent(intent)
        }
        SingleUseCustodySlotForm::ClaimVoucher(cvf) => {
            let view = decode_claim_voucher_view(bytes)?;
            let voucher = ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                form_descriptor: cvf,
                view,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            SingleUseCustodyValue::ClaimVoucher(voucher)
        }
        SingleUseCustodySlotForm::IssuanceSecret(_) => {
            return Err(RedbStorageFailureKind::CustodyInvariant);
        }
    };
    SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: stored.slot_index,
        slot_form: stored.slot_form,
        value,
    })
    .map_err(|_| RedbStorageFailureKind::RecordFraming)
}

/// Seals a batch of custody slots ahead of `redb` commit; rolls back any earlier sealed slots in encounter order on failure.
pub(super) async fn seal_custody_batch(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    observed_wall_now: u64,
    operation_kind: IdempotencyStoreOperationKind,
    context_spec: CustodyContextSpec,
    slots: Vec<SingleUseCustodySlot>,
) -> AdapterSealedBatchReturn {
    let stage_key = match context_spec {
        CustodyContextSpec::InFlight { stage_key, .. }
        | CustodyContextSpec::SettledSingleUse { stage_key, .. } => stage_key,
    };
    let table_kind = Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    let mut stored_slots: Vec<StoredCustodySlot> = Vec::with_capacity(slots.len());
    let mut confirmations: Vec<CustodyCommitConfirmation> = Vec::with_capacity(slots.len());
    let mut iter = slots.into_iter();

    while let Some(slot) = iter.next() {
        let slot_index = slot.slot_index();
        let slot_form = slot.slot_form();
        let policy = match adapter.declaration.admits_custody_slot_form(slot_form) {
            Ok(p) => p,
            Err(_) => {
                let rollback = rollback_sealed_batch_to_slots(
                    adapter,
                    call_key,
                    observed_wall_now,
                    context_spec,
                    stored_slots,
                )
                .await;
                return Err(match rollback {
                    Ok(mut unconsumed) => {
                        unconsumed.push(slot);
                        unconsumed.extend(iter);
                        pre_custody_storage_err(
                            adapter,
                            operation_kind,
                            table_kind,
                            IdempotencyStorePreCustodyDisposition::ValueRefusal,
                            RedbStorageFailureKind::CustodyInvariant,
                            unconsumed,
                        )
                    }
                    Err(_) => post_custody_storage_err(
                        adapter,
                        operation_kind,
                        table_kind,
                        IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        RedbStorageFailureKind::CustodyInvariant,
                    ),
                });
            }
        };
        let payload_digest = match compute_slot_keyed_digest(&slot, stage_key) {
            Ok(d) => d,
            Err(kind) => {
                let rollback = rollback_sealed_batch_to_slots(
                    adapter,
                    call_key,
                    observed_wall_now,
                    context_spec,
                    stored_slots,
                )
                .await;
                return Err(match rollback {
                    Ok(mut unconsumed) => {
                        unconsumed.push(slot);
                        unconsumed.extend(iter);
                        pre_custody_storage_err(
                            adapter,
                            operation_kind,
                            table_kind,
                            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                            kind,
                            unconsumed,
                        )
                    }
                    Err(_) => post_custody_storage_err(
                        adapter,
                        operation_kind,
                        table_kind,
                        IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        kind,
                    ),
                });
            }
        };

        match policy {
            RedbCustodyStoragePolicy::AtRestEncryptedViaAes256Gcm => {
                let (purpose, aad_context) =
                    match build_custody_aad_context(adapter, context_spec, slot_index) {
                        Ok(pair) => pair,
                        Err(kind) => {
                            let rollback = rollback_sealed_batch_to_slots(
                                adapter,
                                call_key,
                                observed_wall_now,
                                context_spec,
                                stored_slots,
                            )
                            .await;
                            return Err(match rollback {
                                Ok(mut unconsumed) => {
                                    unconsumed.push(slot);
                                    unconsumed.extend(iter);
                                    pre_custody_storage_err(
                                        adapter,
                                        operation_kind,
                                        table_kind,
                                        IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                                        kind,
                                        unconsumed,
                                    )
                                }
                                Err(_) => post_custody_storage_err(
                                    adapter,
                                    operation_kind,
                                    table_kind,
                                    IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                                    kind,
                                ),
                            });
                        }
                    };
                let subject = match slot.into_value() {
                    SingleUseCustodyValue::RawWrapper(w) => {
                        AtRestCustodySubject::SingleUseBuffer(w)
                    }
                    SingleUseCustodyValue::IssuanceSecret(p) => {
                        AtRestCustodySubject::IssuanceSecret(p)
                    }
                    SingleUseCustodyValue::DeploymentAllocation(_)
                    | SingleUseCustodyValue::SignedIntent(_)
                    | SingleUseCustodyValue::ClaimVoucher(_) => {
                        return Err(post_custody_storage_err(
                            adapter,
                            operation_kind,
                            table_kind,
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                            RedbStorageFailureKind::CustodyInvariant,
                        ));
                    }
                };
                let plaintext_form = subject.form_descriptor();
                let context_form = aad_context.form_descriptor();
                let call_params = AtRestCipherCallParams {
                    identifier: AtRestCipherIdentifier::Aes256Gcm,
                    plan_params: AtRestCipherPlanParams {
                        operation: AtRestCipherOperation::Seal,
                        purpose,
                        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
                        device_role: None,
                    },
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form,
                        context_form,
                        pairwise_session_key_form: None,
                    }),
                };
                let seal_res = call_at_rest_cipher(
                    &adapter.at_rest_cipher_deps,
                    call_params,
                    AtRestCipherPayload {
                        idempotency_key: call_key,
                        call_started_at_unix_millis: observed_wall_now,
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                            AtRestSealInput {
                                subject,
                                context: aad_context,
                                pairwise_session_key: None,
                            },
                        )),
                    },
                )
                .await;
                match seal_res {
                    Ok(AtRestCipherOutput::SealedCiphertext(sealed)) => {
                        let Some(commit_receipt) = sealed.single_use_commit_receipt else {
                            return Err(post_custody_storage_err(
                                adapter,
                                operation_kind,
                                table_kind,
                                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                                RedbStorageFailureKind::CustodyInvariant,
                            ));
                        };
                        stored_slots.push(StoredCustodySlot {
                            slot_index,
                            slot_form,
                            payload: StoredCustodyPayload::AtRestEncrypted(sealed.ciphertext),
                        });
                        confirmations.push(CustodyCommitConfirmation {
                            slot_index,
                            slot_form,
                            payload_digest,
                            commit_receipt,
                            encrypted_at_rest: true,
                        });
                    }
                    Ok(
                        AtRestCipherOutput::OpenedPlaintext(_)
                        | AtRestCipherOutput::ErasureConfirmed(_),
                    ) => {
                        return Err(post_custody_storage_err(
                            adapter,
                            operation_kind,
                            table_kind,
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                            RedbStorageFailureKind::CustodyInvariant,
                        ));
                    }
                    Err(cipher_err) => {
                        let split = cipher_err.split_unconsumed_input();
                        let current_recovered = split
                            .unconsumed_input
                            .and_then(|rec| rec.into_parts().subject)
                            .and_then(|subj| slot_from_subject(slot_index, slot_form, subj).ok());
                        let rollback = rollback_sealed_batch_to_slots(
                            adapter,
                            call_key,
                            observed_wall_now,
                            context_spec,
                            stored_slots,
                        )
                        .await;
                        match (rollback, current_recovered) {
                            (Ok(mut prior_slots), Some(curr)) => {
                                prior_slots.push(curr);
                                prior_slots.extend(iter);
                                return Err(wrap_cipher_err(
                                    adapter,
                                    operation_kind,
                                    table_kind,
                                    split.error,
                                    prior_slots,
                                    false,
                                ));
                            }
                            (Ok(_), None) | (Err(_), Some(_) | None) => {
                                return Err(wrap_cipher_err(
                                    adapter,
                                    operation_kind,
                                    table_kind,
                                    split.error,
                                    Vec::new(),
                                    true,
                                ));
                            }
                        }
                    }
                }
            }
            RedbCustodyStoragePolicy::CanonicalPublicBytes => {
                let commit_params = SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                };
                let committed = match slot.into_value() {
                    SingleUseCustodyValue::RawWrapper(wrapper) => {
                        let bytes_res = wrapper.expose_for_custody().map(<[u8]>::to_vec);
                        match bytes_res {
                            Ok(bytes) => wrapper
                                .commit(commit_params)
                                .map(|receipt| (bytes, receipt))
                                .map_err(|_| RedbStorageFailureKind::CustodyInvariant),
                            Err(_) => Err(RedbStorageFailureKind::CustodyInvariant),
                        }
                    }
                    SingleUseCustodyValue::DeploymentAllocation(dep) => {
                        let view_res = dep.decode_receipt(DeploymentIdReceiptParams {
                            accepted_form: dep.form_descriptor(),
                        });
                        match view_res {
                            Ok(view) => dep
                                .commit(commit_params)
                                .map(|outcome| (view.bytes.to_vec(), outcome.commit_receipt))
                                .map_err(|_| RedbStorageFailureKind::CustodyInvariant),
                            Err(_) => Err(RedbStorageFailureKind::CustodyInvariant),
                        }
                    }
                    SingleUseCustodyValue::SignedIntent(intent) => {
                        let encoded = intent
                            .decode_receipt(SignedIntentReceiptParams {
                                accepted_form: intent.form_descriptor(),
                            })
                            .map_err(|_| RedbStorageFailureKind::CustodyInvariant)
                            .and_then(|v| encode_signed_intent_view(&v));
                        match encoded {
                            Ok(bytes) => intent
                                .commit(commit_params)
                                .map(|receipt| (bytes, receipt))
                                .map_err(|_| RedbStorageFailureKind::CustodyInvariant),
                            Err(kind) => Err(kind),
                        }
                    }
                    SingleUseCustodyValue::ClaimVoucher(voucher) => {
                        let encoded = voucher
                            .decode_receipt(ClaimVoucherReceiptParams {
                                accepted_form: voucher.form_descriptor(),
                            })
                            .map_err(|_| RedbStorageFailureKind::CustodyInvariant)
                            .and_then(|v| encode_claim_voucher_view(&v));
                        match encoded {
                            Ok(bytes) => voucher
                                .commit(commit_params)
                                .map(|receipt| (bytes, receipt))
                                .map_err(|_| RedbStorageFailureKind::CustodyInvariant),
                            Err(kind) => Err(kind),
                        }
                    }
                    SingleUseCustodyValue::IssuanceSecret(_) => {
                        Err(RedbStorageFailureKind::CustodyInvariant)
                    }
                };
                match committed {
                    Ok((public_bytes, commit_receipt)) => {
                        stored_slots.push(StoredCustodySlot {
                            slot_index,
                            slot_form,
                            payload: StoredCustodyPayload::CanonicalPublic(public_bytes),
                        });
                        confirmations.push(CustodyCommitConfirmation {
                            slot_index,
                            slot_form,
                            payload_digest,
                            commit_receipt,
                            encrypted_at_rest: false,
                        });
                    }
                    Err(kind) => {
                        return Err(post_custody_storage_err(
                            adapter,
                            operation_kind,
                            table_kind,
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                            kind,
                        ));
                    }
                }
            }
        }
    }

    Ok(SealedCustodyBatch {
        stored_slots,
        confirmations,
    })
}
