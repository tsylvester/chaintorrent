//! Private `Seal` operation handler and shared execution context for [`super::cipher_adapter::Aes256GcmAtRestCipherAdapter`] (`CR-07`, `IW-05`).

use std::sync::Mutex;

use at_rest_cipher_port::declaration::{
    AES_256_GCM_NONCE_BYTES, AtRestCipherDeclarationError, AtRestCipherOperation,
    AtRestCipherPlanParams, AtRestCiphertextConstructorParams, AtRestCiphertextFormDescriptor,
    AtRestCiphertextProduct, AtRestCiphertextView, AtRestContextReceiptParams,
    AtRestKeyBindingMode, AtRestRecoverableInput, BYTES64_IDENTIFIER_BYTES,
    StageCustodyPlaintextParams,
};
use at_rest_cipher_port::error::{AtRestCipherError, AtRestPreEffectDisposition};
use at_rest_cipher_port::port::{
    AtRestCipherCallReturn, AtRestCipherOutput, AtRestSealInput, AtRestSealOutput,
};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use clock_port::call::CallClockDeps;
use entropy_port::call::EntropyCallDeps;
use zeroize::Zeroizing;

use crate::declaration::{Aes256GcmAtRestDeclaration, Aes256GcmAtRestDeclarationError};
use crate::error::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorNewParams,
    Aes256GcmAtRestFailure,
};

use super::crypto_and_ports::{
    check_monotonic_elapsed, compute_aad_commitment_digest, draw_entropy_array,
    draw_managed_key_secret, emit_capacity_exhausted_event, emit_deadline_exceeded_event,
    emit_error_outcome_event, emit_success_outcome_event, encrypt_aes_256_gcm_blocking,
    extract_aes_256_key_array, sample_monotonic_millis, timed_error_duration_millis,
};
use super::interface::{InternalTimedOutcome, MAX_AES_256_GCM_TRACKED_CUSTODY_RECORDS};
use super::ledger::{
    AdapterLedgerState, CustodyLifecycleState, ManagedKeySlotEntry, TrackedCustodyRecord,
    lock_ledger,
};

pub(super) struct AdapterExecContext<'a> {
    pub(super) declaration: &'a Aes256GcmAtRestDeclaration,
    pub(super) entropy_call_deps: &'a EntropyCallDeps,
    pub(super) clock_call_deps: &'a CallClockDeps,
    pub(super) ledger: &'a Mutex<AdapterLedgerState>,
    pub(super) plan_params: AtRestCipherPlanParams,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
}

fn wrap_adapter_error(
    operation: AtRestCipherOperation,
    disposition: AtRestPreEffectDisposition,
    cause: Aes256GcmAtRestErrorCause,
    recoverable_input: Option<AtRestRecoverableInput>,
) -> AtRestCipherError {
    Aes256GcmAtRestError::new(Aes256GcmAtRestErrorNewParams {
        operation,
        failure: Aes256GcmAtRestFailure::PreEffect {
            disposition,
            cause,
            recoverable_input,
        },
    })
    .into_family_error()
}

pub(super) fn fail_and_emit(
    ctx: &AdapterExecContext<'_>,
    operation: AtRestCipherOperation,
    disposition: AtRestPreEffectDisposition,
    cause: Aes256GcmAtRestErrorCause,
    recoverable_input: Option<AtRestRecoverableInput>,
    duration_millis: u64,
) -> AtRestCipherCallReturn {
    let err = wrap_adapter_error(operation, disposition, cause, recoverable_input);
    emit_error_outcome_event(ctx.declaration.member_identifier(), &err, duration_millis);
    Err(err)
}

fn check_seal_capacity(
    ledger: &AdapterLedgerState,
    key_binding_mode: AtRestKeyBindingMode,
    max_managed_key_slots: usize,
) -> Result<(), Aes256GcmAtRestErrorCause> {
    let active_slots = ledger.active_managed_key_slot_count();
    let tracked_records = ledger.custody_records.len();
    let slot_exhausted = match key_binding_mode {
        AtRestKeyBindingMode::HolderManagedSlot => active_slots >= max_managed_key_slots,
        AtRestKeyBindingMode::PairwiseSessionDerived => false,
    };
    let ledger_exhausted = tracked_records >= MAX_AES_256_GCM_TRACKED_CUSTODY_RECORDS;
    if slot_exhausted || ledger_exhausted {
        emit_capacity_exhausted_event(
            active_slots,
            max_managed_key_slots,
            tracked_records,
            MAX_AES_256_GCM_TRACKED_CUSTODY_RECORDS,
        );
        return Err(Aes256GcmAtRestErrorCause::ManagedKeySlotCapacityExhausted {
            active_slots,
            max_managed_key_slots,
        });
    }
    Ok(())
}

struct SealedTimedArtifacts {
    ciphertext: AtRestCiphertextProduct,
    ciphertext_custody_id: [u8; BYTES64_IDENTIFIER_BYTES],
    key_slot_id: [u8; BYTES64_IDENTIFIER_BYTES],
    nonce: [u8; AES_256_GCM_NONCE_BYTES],
    managed_key_secret: Option<SecretWrapper>,
    elapsed_millis: u64,
}

pub(super) async fn execute_seal(
    ctx: &AdapterExecContext<'_>,
    ciphertext_form: AtRestCiphertextFormDescriptor,
    input: AtRestSealInput,
) -> AtRestCipherCallReturn {
    let context_form = ciphertext_form.context_form();
    let plaintext_form = ciphertext_form.plaintext_form();
    let max_managed_key_slots = ctx.declaration.settings().max_managed_key_slots();
    let call_deadline = ctx.declaration.settings().call_deadline();
    let call_deadline_millis = ctx.declaration.settings().call_deadline_millis();

    let _ctx_view = match input.context.decode_receipt(AtRestContextReceiptParams {
        accepted_form: context_form,
    }) {
        Ok(view) => view,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                Some(input.into_recoverable_input()),
                0_u64,
            );
        }
    };
    let aad_transcript = match input.context.encode_aad_transcript() {
        Ok(transcript) => transcript,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                Some(input.into_recoverable_input()),
                0_u64,
            );
        }
    };
    let aad_commitment_digest = match compute_aad_commitment_digest(&aad_transcript) {
        Ok(digest) => digest,
        Err(cause) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                cause,
                Some(input.into_recoverable_input()),
                0_u64,
            );
        }
    };
    if let Err(err) = ctx
        .plan_params
        .key_binding_mode
        .validate_session_key(input.pairwise_session_key.as_ref())
    {
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::ValueRefusal,
            Aes256GcmAtRestErrorCause::PortDeclaration(err),
            Some(input.into_recoverable_input()),
            0_u64,
        );
    }
    let staged = match input
        .subject
        .stage_custody_plaintext(StageCustodyPlaintextParams {
            expected_plaintext_form: plaintext_form,
            context_form,
        }) {
        Ok(staged) => staged,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                Some(input.into_recoverable_input()),
                0_u64,
            );
        }
    };
    let staged_len = staged.expose_secret_bytes().len();
    let holder_max = ctx.declaration.member_declaration().max_plaintext_bytes();
    if staged_len > holder_max {
        drop(staged);
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::ValueRefusal,
            Aes256GcmAtRestErrorCause::AdapterDeclaration(
                Aes256GcmAtRestDeclarationError::PlaintextExceedsHolderMaxBytes {
                    required_max_bytes: staged_len,
                    holder_max_plaintext_bytes: holder_max,
                },
            ),
            Some(input.into_recoverable_input()),
            0_u64,
        );
    }
    let plaintext_copy = Zeroizing::new(staged.expose_secret_bytes().to_vec());
    drop(staged);

    let pre_capacity_check = {
        let guard = lock_ledger(ctx.ledger);
        check_seal_capacity(
            &guard,
            ctx.plan_params.key_binding_mode,
            max_managed_key_slots,
        )
    };
    if let Err(cause) = pre_capacity_check {
        drop(plaintext_copy);
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::PreEffectFailure,
            cause,
            Some(input.into_recoverable_input()),
            0_u64,
        );
    }

    let pairwise_key_copy = match ctx.plan_params.key_binding_mode {
        AtRestKeyBindingMode::HolderManagedSlot => None,
        AtRestKeyBindingMode::PairwiseSessionDerived => {
            let Some(key_ref) = input.pairwise_session_key.as_ref() else {
                drop(plaintext_copy);
                return fail_and_emit(
                    ctx,
                    AtRestCipherOperation::Seal,
                    AtRestPreEffectDisposition::ValueRefusal,
                    Aes256GcmAtRestErrorCause::PortDeclaration(
                        AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm,
                    ),
                    Some(input.into_recoverable_input()),
                    0_u64,
                );
            };
            match extract_aes_256_key_array(key_ref) {
                Ok(arr) => Some(arr),
                Err(cause) => {
                    drop(plaintext_copy);
                    return fail_and_emit(
                        ctx,
                        AtRestCipherOperation::Seal,
                        AtRestPreEffectDisposition::ValueRefusal,
                        cause,
                        Some(input.into_recoverable_input()),
                        0_u64,
                    );
                }
            }
        }
    };

    let timed_result: InternalTimedOutcome<SealedTimedArtifacts> =
        match tokio::time::timeout(call_deadline, async {
            let started_monotonic_millis =
                sample_monotonic_millis(ctx.clock_call_deps, ctx.idempotency_key).await?;
            let nonce = draw_entropy_array::<AES_256_GCM_NONCE_BYTES>(
                ctx.entropy_call_deps,
                ctx.idempotency_key,
            )
            .await?;
            let ciphertext_custody_id = draw_entropy_array::<BYTES64_IDENTIFIER_BYTES>(
                ctx.entropy_call_deps,
                ctx.idempotency_key,
            )
            .await?;
            let key_slot_id = draw_entropy_array::<BYTES64_IDENTIFIER_BYTES>(
                ctx.entropy_call_deps,
                ctx.idempotency_key,
            )
            .await?;

            let (managed_key_secret, active_key_bytes) = match ctx.plan_params.key_binding_mode {
                AtRestKeyBindingMode::HolderManagedSlot => {
                    let key_secret =
                        draw_managed_key_secret(ctx.entropy_call_deps, ctx.idempotency_key).await?;
                    let key_arr = extract_aes_256_key_array(&key_secret)?;
                    (Some(key_secret), key_arr)
                }
                AtRestKeyBindingMode::PairwiseSessionDerived => {
                    let Some(key_arr) = pairwise_key_copy else {
                        return Err(Aes256GcmAtRestErrorCause::PortDeclaration(
                            AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm,
                        ));
                    };
                    (None, key_arr)
                }
            };

            let ciphertext_and_tag = encrypt_aes_256_gcm_blocking(
                active_key_bytes,
                nonce,
                plaintext_copy,
                aad_transcript,
                context_form,
            )
            .await?;
            let ciphertext = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
                form_descriptor: ciphertext_form,
                view: AtRestCiphertextView {
                    form_descriptor: ciphertext_form,
                    ciphertext_custody_id,
                    key_slot_id,
                    aad_commitment_digest,
                    nonce,
                    ciphertext_and_tag,
                },
            })
            .map_err(Aes256GcmAtRestErrorCause::PortDeclaration)?;

            let completed_monotonic_millis =
                sample_monotonic_millis(ctx.clock_call_deps, ctx.idempotency_key).await?;
            let elapsed_millis = check_monotonic_elapsed(
                started_monotonic_millis,
                completed_monotonic_millis,
                call_deadline_millis,
            )?;

            Ok(SealedTimedArtifacts {
                ciphertext,
                ciphertext_custody_id,
                key_slot_id,
                nonce,
                managed_key_secret,
                elapsed_millis,
            })
        })
        .await
        {
            Ok(inner) => inner,
            Err(_) => {
                emit_deadline_exceeded_event(call_deadline_millis, call_deadline_millis);
                Err(Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
                    call_deadline_millis,
                    elapsed_millis: call_deadline_millis,
                })
            }
        };

    let artifacts = match timed_result {
        Ok(artifacts) => artifacts,
        Err(cause) => {
            let duration_millis = timed_error_duration_millis(&cause);
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::PreEffectFailure,
                cause,
                Some(input.into_recoverable_input()),
                duration_millis,
            );
        }
    };

    let mut guard = lock_ledger(ctx.ledger);
    if let Err(cause) = check_seal_capacity(
        &guard,
        ctx.plan_params.key_binding_mode,
        max_managed_key_slots,
    ) {
        drop(guard);
        drop(artifacts.managed_key_secret);
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Seal,
            AtRestPreEffectDisposition::PreEffectFailure,
            cause,
            Some(input.into_recoverable_input()),
            artifacts.elapsed_millis,
        );
    }

    let single_use_commit_receipt = match commit_sealed_subject(input) {
        Ok(receipt) => receipt,
        Err(err) => {
            drop(guard);
            drop(artifacts.managed_key_secret);
            emit_error_outcome_event(
                ctx.declaration.member_identifier(),
                &err,
                artifacts.elapsed_millis,
            );
            return Err(err);
        }
    };

    if let Some(key_material) = artifacts.managed_key_secret {
        let _ = guard.managed_key_slots.insert(
            artifacts.key_slot_id,
            ManagedKeySlotEntry::Active {
                context_form,
                key_material,
            },
        );
    }
    let lifecycle = if plaintext_form.is_single_use() {
        CustodyLifecycleState::PendingSingleClaim
    } else {
        CustodyLifecycleState::LiveMultiUse
    };
    let _ = guard.custody_records.insert(
        artifacts.ciphertext_custody_id,
        TrackedCustodyRecord {
            ciphertext_form,
            key_slot_id: artifacts.key_slot_id,
            aad_commitment_digest,
            nonce: artifacts.nonce,
            lifecycle,
        },
    );
    drop(guard);

    let completed_at_unix_millis = ctx
        .call_started_at_unix_millis
        .saturating_add(artifacts.elapsed_millis);
    emit_success_outcome_event(
        ctx.declaration.member_identifier(),
        AtRestCipherOperation::Seal,
        artifacts.elapsed_millis,
    );
    Ok(AtRestCipherOutput::SealedCiphertext(AtRestSealOutput {
        ciphertext: artifacts.ciphertext,
        single_use_commit_receipt,
        completed_at_unix_millis,
    }))
}

fn commit_sealed_subject(
    input: AtRestSealInput,
) -> Result<Option<boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt>, AtRestCipherError>
{
    let AtRestSealInput {
        subject,
        context,
        pairwise_session_key,
    } = input;
    match subject.commit_after_seal(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    }) {
        Ok(receipt) => {
            drop(pairwise_session_key);
            drop(context);
            Ok(receipt)
        }
        Err(commit_err) => {
            let reason = commit_err.reason().clone();
            let recovered = AtRestSealInput {
                subject: commit_err.into_unconsumed(),
                context,
                pairwise_session_key,
            };
            Err(wrap_adapter_error(
                AtRestCipherOperation::Seal,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(reason),
                Some(recovered.into_recoverable_input()),
            ))
        }
    }
}

#[cfg(test)]
pub(super) fn commit_sealed_subject_for_test(
    input: AtRestSealInput,
) -> Result<Option<boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt>, AtRestCipherError>
{
    commit_sealed_subject(input)
}
