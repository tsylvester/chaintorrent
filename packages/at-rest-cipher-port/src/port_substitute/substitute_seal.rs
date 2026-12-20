//! `Seal` operation handler for [`super::substitute`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use tracing::warn;

use crate::declaration::{
    AES_256_GCM_TAG_BYTES, AtRestCipherDeclarationError, AtRestCipherOperation,
    AtRestCiphertextConstructorParams, AtRestCiphertextFormDescriptor, AtRestCiphertextProduct,
    AtRestCiphertextView, AtRestContextReceiptParams, AtRestKeyBindingMode,
    StageCustodyPlaintextParams,
};
use crate::error::AtRestPreEffectDisposition;
use crate::port::{AtRestCipherCallReturn, AtRestCipherOutput, AtRestSealInput, AtRestSealOutput};

use super::interface::{
    AtRestSubstituteCiphertextLifecycle, AtRestSubstituteKeySlotState, AtRestSubstituteMemberError,
};
use super::substitute_crypto::{
    compute_auth_tag, derive_aad_commitment, derive_ciphertext_custody_id, derive_key_slot_id,
    derive_nonce, derive_slot_key_material, xor_kmac_keystream,
};
use super::substitute_slots::{
    OperationContext, SubstituteLedgerState, TrackedCiphertextRecord, TrackedKeySlotRecord,
    member_error,
};

pub(super) fn execute_seal(
    ctx: &OperationContext<'_>,
    ledger: &mut SubstituteLedgerState,
    ciphertext_form: AtRestCiphertextFormDescriptor,
    input: AtRestSealInput,
) -> AtRestCipherCallReturn {
    let member_id = ctx.declaration.member_identifier();
    let context_form = ciphertext_form.context_form();
    let plaintext_form = ciphertext_form.plaintext_form();

    let _ctx_view = match input.context.decode_receipt(AtRestContextReceiptParams {
        accepted_form: context_form,
    }) {
        Ok(view) => view,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                Some(input.into_recoverable_input()),
            ));
        }
    };
    let aad_transcript = match input.context.encode_aad_transcript() {
        Ok(transcript) => transcript,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                Some(input.into_recoverable_input()),
            ));
        }
    };
    if let Err(err) = ctx
        .plan_params
        .key_binding_mode
        .validate_session_key(input.pairwise_session_key.as_ref())
    {
        return Err(member_error(
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::Declaration(err),
            Some(input.into_recoverable_input()),
        ));
    }
    let staged = match input
        .subject
        .stage_custody_plaintext(StageCustodyPlaintextParams {
            expected_plaintext_form: plaintext_form,
            context_form,
        }) {
        Ok(staged) => staged,
        Err(err) => {
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                Some(input.into_recoverable_input()),
            ));
        }
    };
    let actual_bytes = staged.expose_secret_bytes().len();
    let declared_max_bytes = ctx.declaration.max_plaintext_bytes();
    if actual_bytes > declared_max_bytes {
        drop(staged);
        return Err(member_error(
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::PlaintextExceedsMemberCeiling {
                actual_bytes,
                declared_max_bytes,
            },
            Some(input.into_recoverable_input()),
        ));
    }

    if ledger.ciphertexts.len() >= ctx.max_tracked_ciphertexts {
        drop(staged);
        warn!(
            governed_setting = "max_tracked_ciphertexts",
            max_tracked_ciphertexts = ctx.max_tracked_ciphertexts,
            "at-rest cipher substitute tracked ciphertext bound reached"
        );
        return Err(member_error(
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::PreEffectFailure,
            member_id,
            AtRestSubstituteMemberError::TrackedCapacityExhausted {
                max_tracked_ciphertexts: ctx.max_tracked_ciphertexts,
            },
            Some(input.into_recoverable_input()),
        ));
    }
    let Some(next_counter) = ledger.sealed_nonce_counter.checked_add(1) else {
        drop(staged);
        return Err(member_error(
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::PreEffectFailure,
            member_id,
            AtRestSubstituteMemberError::NonceSequenceOverflow,
            Some(input.into_recoverable_input()),
        ));
    };

    let aad_commitment_digest = match derive_aad_commitment(ctx.seed_key, &aad_transcript) {
        Ok(digest) => digest,
        Err(err) => {
            drop(staged);
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::PreEffectFailure,
                member_id,
                err,
                Some(input.into_recoverable_input()),
            ));
        }
    };
    let nonce = match derive_nonce(ctx.seed_key, next_counter, &aad_commitment_digest) {
        Ok(n) => n,
        Err(err) => {
            drop(staged);
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::PreEffectFailure,
                member_id,
                err,
                Some(input.into_recoverable_input()),
            ));
        }
    };
    let key_slot_id =
        match derive_key_slot_id(ctx.seed_key, next_counter, &aad_commitment_digest, &nonce) {
            Ok(id) => id,
            Err(err) => {
                drop(staged);
                return Err(member_error(
                    AtRestCipherOperation::Seal,
                    AtRestPreEffectDisposition::PreEffectFailure,
                    member_id,
                    err,
                    Some(input.into_recoverable_input()),
                ));
            }
        };
    let ciphertext_custody_id = match derive_ciphertext_custody_id(
        ctx.seed_key,
        next_counter,
        &key_slot_id,
        &aad_commitment_digest,
        &nonce,
    ) {
        Ok(id) => id,
        Err(err) => {
            drop(staged);
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::PreEffectFailure,
                member_id,
                err,
                Some(input.into_recoverable_input()),
            ));
        }
    };

    let owned_slot_key = match ctx.plan_params.key_binding_mode {
        AtRestKeyBindingMode::HolderManagedSlot => {
            match derive_slot_key_material(ctx.seed_key, next_counter, &key_slot_id) {
                Ok(key) => Some(key),
                Err(err) => {
                    drop(staged);
                    return Err(member_error(
                        AtRestCipherOperation::Seal,
                        AtRestPreEffectDisposition::PreEffectFailure,
                        member_id,
                        err,
                        Some(input.into_recoverable_input()),
                    ));
                }
            }
        }
        AtRestKeyBindingMode::PairwiseSessionDerived => None,
    };

    let active_key_ref = match ctx.plan_params.key_binding_mode {
        AtRestKeyBindingMode::HolderManagedSlot => owned_slot_key.as_ref(),
        AtRestKeyBindingMode::PairwiseSessionDerived => input.pairwise_session_key.as_ref(),
    };
    let Some(active_key) = active_key_ref else {
        drop(staged);
        return Err(member_error(
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::ValueRefusal,
            member_id,
            AtRestSubstituteMemberError::Declaration(
                AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm,
            ),
            Some(input.into_recoverable_input()),
        ));
    };

    let total_ct_len = match actual_bytes.checked_add(AES_256_GCM_TAG_BYTES) {
        Some(len) => len,
        None => {
            drop(staged);
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(
                    AtRestCipherDeclarationError::ArithmeticOverflow,
                ),
                Some(input.into_recoverable_input()),
            ));
        }
    };
    let mut encrypted = Vec::with_capacity(total_ct_len);
    encrypted.extend_from_slice(staged.expose_secret_bytes());
    drop(staged);

    if let Err(err) = xor_kmac_keystream(
        active_key,
        &nonce,
        &key_slot_id,
        &aad_commitment_digest,
        &mut encrypted,
    ) {
        encrypted.fill(0_u8);
        return Err(member_error(
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::PreEffectFailure,
            member_id,
            err,
            Some(input.into_recoverable_input()),
        ));
    }
    let tag = match compute_auth_tag(
        active_key,
        &nonce,
        &key_slot_id,
        &aad_commitment_digest,
        ciphertext_form,
        &encrypted,
    ) {
        Ok(tag) => tag,
        Err(err) => {
            encrypted.fill(0_u8);
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::PreEffectFailure,
                member_id,
                err,
                Some(input.into_recoverable_input()),
            ));
        }
    };
    encrypted.extend_from_slice(&tag);

    let ciphertext = match AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: ciphertext_form,
        view: AtRestCiphertextView {
            form_descriptor: ciphertext_form,
            ciphertext_custody_id,
            key_slot_id,
            aad_commitment_digest,
            nonce,
            ciphertext_and_tag: encrypted.clone(),
        },
    }) {
        Ok(ct) => ct,
        Err(err) => {
            encrypted.fill(0_u8);
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(err),
                Some(input.into_recoverable_input()),
            ));
        }
    };

    let AtRestSealInput {
        subject,
        context,
        pairwise_session_key,
    } = input;
    let single_use_commit_receipt = match subject.commit_after_seal(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    }) {
        Ok(receipt) => receipt,
        Err(commit_err) => {
            encrypted.fill(0_u8);
            let reason = commit_err.reason().clone();
            let recovered_input = AtRestSealInput {
                subject: commit_err.into_unconsumed(),
                context,
                pairwise_session_key,
            };
            return Err(member_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                member_id,
                AtRestSubstituteMemberError::Declaration(reason),
                Some(recovered_input.into_recoverable_input()),
            ));
        }
    };
    drop(pairwise_session_key);
    drop(context);

    let lifecycle = if plaintext_form.is_single_use() {
        AtRestSubstituteCiphertextLifecycle::PendingSingleClaim
    } else {
        AtRestSubstituteCiphertextLifecycle::LiveMultiEntry
    };
    let slot_record = match owned_slot_key {
        Some(key_material) => TrackedKeySlotRecord {
            state: AtRestSubstituteKeySlotState::KeyMaterialActive,
            key_material: Some(key_material),
        },
        None => TrackedKeySlotRecord {
            state: AtRestSubstituteKeySlotState::PairwiseCallerBound,
            key_material: None,
        },
    };
    let _ = ledger.ciphertexts.insert(
        ciphertext_custody_id,
        TrackedCiphertextRecord {
            lifecycle,
            form_descriptor: ciphertext_form,
            key_slot_id,
            aad_commitment_digest,
            nonce,
            ciphertext_and_tag: encrypted,
        },
    );
    let _ = ledger.key_slots.insert(key_slot_id, slot_record);
    ledger.sealed_nonce_counter = next_counter;

    Ok(AtRestCipherOutput::SealedCiphertext(AtRestSealOutput {
        ciphertext,
        single_use_commit_receipt,
        completed_at_unix_millis: ctx.call_started_at_unix_millis,
    }))
}
