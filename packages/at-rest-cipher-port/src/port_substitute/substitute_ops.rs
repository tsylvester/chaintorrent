//! `Open` and `Erase` operation handlers for [`super::substitute`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use subtle::ConstantTimeEq;

use crate::declaration::{
    AtRestCipherDeclarationError, AtRestCipherOperation, AtRestCiphertextFormDescriptor,
    AtRestCiphertextReceiptParams, AtRestContextReceiptParams, AtRestCustodySubject,
    AtRestErasureReceiptConstructorParams, AtRestErasureReceiptFormDescriptor,
    AtRestErasureReceiptProduct, AtRestErasureReceiptView, AtRestKeyBindingMode,
    AtRestPlaintextFormDescriptor, ReconstructCustodySubjectParams,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
};
use crate::port::{
    AtRestCipherCallReturn, AtRestCipherOutput, AtRestEraseInput, AtRestEraseOutput,
    AtRestOpenInput, AtRestOpenOutput,
};

use super::interface::{
    AtRestSubstituteCiphertextLifecycle, AtRestSubstituteKeySlotState, AtRestSubstituteMemberError,
};
use super::substitute_crypto::{
    ScrubbingBytes, compute_auth_tag, derive_aad_commitment, xor_kmac_keystream,
};
use super::substitute_slots::{OperationContext, SubstituteLedgerState, member_error};

pub(super) fn execute_open(
    ctx: &OperationContext<'_>,
    ledger: &mut SubstituteLedgerState,
    plaintext_form: AtRestPlaintextFormDescriptor,
    expected_ciphertext_form: AtRestCiphertextFormDescriptor,
    input: AtRestOpenInput,
) -> AtRestCipherCallReturn {
    let member_id = ctx.declaration.member_identifier();
    let context_form = expected_ciphertext_form.context_form();

    let _ctx_view = match input.context.decode_receipt(AtRestContextReceiptParams {
        accepted_form: context_form,
    }) {
        Ok(view) => view,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                input.into_recoverable_input(),
            ));
        }
    };
    let aad_transcript = match input.context.encode_aad_transcript() {
        Ok(transcript) => transcript,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                input.into_recoverable_input(),
            ));
        }
    };
    let ct_view = match input
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: expected_ciphertext_form,
        }) {
        Ok(view) => view,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                input.into_recoverable_input(),
            ));
        }
    };
    if let Err(err) = ctx
        .plan_params
        .key_binding_mode
        .validate_session_key(input.pairwise_session_key.as_ref())
    {
        return Err(member_error(
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::Declaration(err),
            input.into_recoverable_input(),
        ));
    }

    let expected_aad = match derive_aad_commitment(ctx.seed_key, &aad_transcript) {
        Ok(digest) => digest,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::PreEffectFailure,
                member_id,
                err,
                input.into_recoverable_input(),
            ));
        }
    };
    if !bool::from(expected_aad.ct_eq(&ct_view.aad_commitment_digest)) {
        return Err(member_error(
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::AssociatedDataMismatch {
                operation: AtRestCipherOperation::Open,
            },
            input.into_recoverable_input(),
        ));
    }

    let Some(record) = ledger.ciphertexts.get(&ct_view.ciphertext_custody_id) else {
        return Err(member_error(
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                operation: AtRestCipherOperation::Open,
            },
            input.into_recoverable_input(),
        ));
    };
    if !bool::from(record.aad_commitment_digest.ct_eq(&expected_aad)) {
        return Err(member_error(
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::AssociatedDataMismatch {
                operation: AtRestCipherOperation::Open,
            },
            input.into_recoverable_input(),
        ));
    }
    match record.lifecycle {
        AtRestSubstituteCiphertextLifecycle::ClaimedAndScrubbed => {
            return Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation: AtRestCipherOperation::Open,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::ValueRefusal,
                    detail: AtRestLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
                    recoverable_input: input.into_recoverable_input(),
                },
            }));
        }
        AtRestSubstituteCiphertextLifecycle::ErasedForLifecycle { erasure_reason } => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::CiphertextAlreadyErased { erasure_reason },
                input.into_recoverable_input(),
            ));
        }
        AtRestSubstituteCiphertextLifecycle::LiveMultiEntry
        | AtRestSubstituteCiphertextLifecycle::PendingSingleClaim => {}
    }

    if record.form_descriptor != ct_view.form_descriptor
        || !bool::from(record.key_slot_id.ct_eq(&ct_view.key_slot_id))
        || !bool::from(record.nonce.ct_eq(&ct_view.nonce))
    {
        return Err(member_error(
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                operation: AtRestCipherOperation::Open,
            },
            input.into_recoverable_input(),
        ));
    }

    let Some(slot_record) = ledger.key_slots.get(&ct_view.key_slot_id) else {
        return Err(member_error(
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                operation: AtRestCipherOperation::Open,
            },
            input.into_recoverable_input(),
        ));
    };
    let active_key = match (slot_record.state, ctx.plan_params.key_binding_mode) {
        (
            AtRestSubstituteKeySlotState::ZeroizedAndRetired { erasure_reason },
            AtRestKeyBindingMode::HolderManagedSlot | AtRestKeyBindingMode::PairwiseSessionDerived,
        ) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::CiphertextAlreadyErased { erasure_reason },
                input.into_recoverable_input(),
            ));
        }
        (
            AtRestSubstituteKeySlotState::KeyMaterialActive,
            AtRestKeyBindingMode::HolderManagedSlot,
        ) => match slot_record.key_material.as_ref() {
            Some(key) => key,
            None => {
                return Err(member_error(
                    AtRestCipherOperation::Open,
                    AtRestPreEffectDisposition::ValueRefusal,
                    member_id,
                    AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                        operation: AtRestCipherOperation::Open,
                    },
                    input.into_recoverable_input(),
                ));
            }
        },
        (
            AtRestSubstituteKeySlotState::PairwiseCallerBound,
            AtRestKeyBindingMode::PairwiseSessionDerived,
        ) => match input.pairwise_session_key.as_ref() {
            Some(key) => key,
            None => {
                return Err(member_error(
                    AtRestCipherOperation::Open,
                    AtRestPreEffectDisposition::ValueRefusal,
                    member_id,
                    AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                        operation: AtRestCipherOperation::Open,
                    },
                    input.into_recoverable_input(),
                ));
            }
        },
        (
            AtRestSubstituteKeySlotState::KeyMaterialActive,
            AtRestKeyBindingMode::PairwiseSessionDerived,
        )
        | (
            AtRestSubstituteKeySlotState::PairwiseCallerBound,
            AtRestKeyBindingMode::HolderManagedSlot,
        ) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                    operation: AtRestCipherOperation::Open,
                },
                input.into_recoverable_input(),
            ));
        }
    };

    let ct_payload = match ct_view.ciphertext_payload_bytes() {
        Ok(slice) => slice,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                input.into_recoverable_input(),
            ));
        }
    };
    let received_tag = match ct_view.authentication_tag_bytes() {
        Ok(tag) => tag,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                input.into_recoverable_input(),
            ));
        }
    };
    let expected_tag = match compute_auth_tag(
        active_key,
        &ct_view.nonce,
        &ct_view.key_slot_id,
        &ct_view.aad_commitment_digest,
        ct_view.form_descriptor,
        ct_payload,
    ) {
        Ok(tag) => tag,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::PreEffectFailure,
                member_id,
                err,
                input.into_recoverable_input(),
            ));
        }
    };
    if !bool::from(expected_tag.ct_eq(&received_tag)) {
        return Err(member_error(
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                operation: AtRestCipherOperation::Open,
            },
            input.into_recoverable_input(),
        ));
    }

    let mut decrypted = ScrubbingBytes::from_slice(ct_payload);
    if let Err(err) = xor_kmac_keystream(
        active_key,
        &ct_view.nonce,
        &ct_view.key_slot_id,
        &ct_view.aad_commitment_digest,
        decrypted.as_mut_slice(),
    ) {
        return Err(member_error(
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::PreEffectFailure,
            member_id,
            err,
            input.into_recoverable_input(),
        ));
    }
    let decrypted_secret = match decrypted.into_secret_wrapper(SecretFormDescriptor::WrappingKey {
        declared_byte_length: ct_payload.len(),
    }) {
        Ok(wrapper) => wrapper,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                err,
                input.into_recoverable_input(),
            ));
        }
    };

    let subject =
        match AtRestCustodySubject::reconstruct_from_decrypted(ReconstructCustodySubjectParams {
            plaintext_form,
            context_form,
            decrypted_plaintext: decrypted_secret,
        }) {
            Ok(subject) => subject,
            Err(err) => {
                return Err(member_error(
                    AtRestCipherOperation::Open,
                    AtRestPreEffectDisposition::ValueRefusal,
                    member_id,
                    AtRestSubstituteMemberError::Declaration(err),
                    input.into_recoverable_input(),
                ));
            }
        };

    if plaintext_form.is_single_use() {
        if let Some(entry) = ledger.ciphertexts.get_mut(&ct_view.ciphertext_custody_id) {
            entry.ciphertext_and_tag.fill(0_u8);
            entry.ciphertext_and_tag.clear();
            entry.lifecycle = AtRestSubstituteCiphertextLifecycle::ClaimedAndScrubbed;
        }
        if let Some(slot) = ledger.key_slots.get_mut(&ct_view.key_slot_id) {
            slot.key_material = None;
            slot.state = AtRestSubstituteKeySlotState::ZeroizedAndRetired {
                erasure_reason: crate::declaration::AtRestErasureReason::Claimed,
            };
        }
    }

    Ok(AtRestCipherOutput::OpenedPlaintext(AtRestOpenOutput {
        subject,
        completed_at_unix_millis: ctx.call_started_at_unix_millis,
    }))
}

pub(super) fn execute_erase(
    ctx: &OperationContext<'_>,
    ledger: &mut SubstituteLedgerState,
    erasure_receipt_form: AtRestErasureReceiptFormDescriptor,
    expected_ciphertext_form: AtRestCiphertextFormDescriptor,
    input: AtRestEraseInput,
) -> AtRestCipherCallReturn {
    let member_id = ctx.declaration.member_identifier();
    let context_form = erasure_receipt_form.context_form();

    let _ctx_view = match input.context.decode_receipt(AtRestContextReceiptParams {
        accepted_form: context_form,
    }) {
        Ok(view) => view,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                None,
            ));
        }
    };
    let aad_transcript = match input.context.encode_aad_transcript() {
        Ok(transcript) => transcript,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                None,
            ));
        }
    };
    let ct_view = match input
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: expected_ciphertext_form,
        }) {
        Ok(view) => view,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                None,
            ));
        }
    };
    if !input
        .erasure_reason
        .is_admitted_for_purpose(ctx.plan_params.purpose)
    {
        return Err(member_error(
            AtRestCipherOperation::Erase,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::Declaration(
                AtRestCipherDeclarationError::ErasureReasonIncompatibleWithPurpose {
                    erasure_reason: input.erasure_reason,
                    purpose: ctx.plan_params.purpose,
                },
            ),
            None,
        ));
    }

    let expected_aad = match derive_aad_commitment(ctx.seed_key, &aad_transcript) {
        Ok(digest) => digest,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::PreEffectFailure,
                member_id,
                err,
                None,
            ));
        }
    };
    if !bool::from(expected_aad.ct_eq(&ct_view.aad_commitment_digest)) {
        return Err(member_error(
            AtRestCipherOperation::Erase,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::AssociatedDataMismatch {
                operation: AtRestCipherOperation::Erase,
            },
            None,
        ));
    }

    let Some(record) = ledger.ciphertexts.get_mut(&ct_view.ciphertext_custody_id) else {
        return Err(member_error(
            AtRestCipherOperation::Erase,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                operation: AtRestCipherOperation::Erase,
            },
            None,
        ));
    };
    if !bool::from(record.aad_commitment_digest.ct_eq(&expected_aad)) {
        return Err(member_error(
            AtRestCipherOperation::Erase,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::AssociatedDataMismatch {
                operation: AtRestCipherOperation::Erase,
            },
            None,
        ));
    }
    if record.form_descriptor != ct_view.form_descriptor
        || !bool::from(record.key_slot_id.ct_eq(&ct_view.key_slot_id))
        || !bool::from(record.nonce.ct_eq(&ct_view.nonce))
    {
        return Err(member_error(
            AtRestCipherOperation::Erase,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
                operation: AtRestCipherOperation::Erase,
            },
            None,
        ));
    }

    let erasure_receipt =
        match AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
            form_descriptor: erasure_receipt_form,
            view: AtRestErasureReceiptView {
                form_descriptor: erasure_receipt_form,
                erased_ciphertext_custody_id: ct_view.ciphertext_custody_id,
                erased_key_slot_id: ct_view.key_slot_id,
                aad_commitment_digest: ct_view.aad_commitment_digest,
                erasure_reason: input.erasure_reason,
                key_material_zeroized: true,
            },
        }) {
            Ok(receipt) => receipt,
            Err(err) => {
                return Err(member_error(
                    AtRestCipherOperation::Erase,
                    AtRestPreEffectDisposition::ValueRefusal,
                    member_id,
                    AtRestSubstituteMemberError::Declaration(err),
                    None,
                ));
            }
        };

    record.ciphertext_and_tag.fill(0_u8);
    record.ciphertext_and_tag.clear();
    record.lifecycle = AtRestSubstituteCiphertextLifecycle::ErasedForLifecycle {
        erasure_reason: input.erasure_reason,
    };
    if let Some(slot) = ledger.key_slots.get_mut(&ct_view.key_slot_id) {
        slot.key_material = None;
        slot.state = AtRestSubstituteKeySlotState::ZeroizedAndRetired {
            erasure_reason: input.erasure_reason,
        };
    }

    Ok(AtRestCipherOutput::ErasureConfirmed(AtRestEraseOutput {
        erasure_receipt,
        completed_at_unix_millis: ctx.call_started_at_unix_millis,
    }))
}
