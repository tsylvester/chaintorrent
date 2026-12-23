//! Private `Open` operation handler for [`super::cipher_adapter::Aes256GcmAtRestCipherAdapter`] (`CR-07`, `IW-05`).

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCipherOperation,
    AtRestCiphertextFormDescriptor, AtRestCiphertextReceiptParams, AtRestCiphertextView,
    AtRestContextFormDescriptor, AtRestContextReceiptParams, AtRestCustodySubject,
    AtRestErasureReason, AtRestKeyBindingMode, AtRestPlaintextFormDescriptor,
    BYTES64_IDENTIFIER_BYTES, ReconstructCustodySubjectParams,
};
use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
};
use at_rest_cipher_port::port::{
    AtRestCipherCallReturn, AtRestCipherOutput, AtRestOpenInput, AtRestOpenOutput,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use zeroize::Zeroizing;

use crate::error::Aes256GcmAtRestErrorCause;

use super::crypto_and_ports::{
    check_monotonic_elapsed, compute_aad_commitment_digest, decrypt_aes_256_gcm_blocking,
    emit_deadline_exceeded_event, emit_error_outcome_event, emit_success_outcome_event,
    extract_aes_256_key_array, sample_monotonic_millis, timed_error_duration_millis,
};
use super::interface::InternalTimedOutcome;
use super::ledger::{AdapterLedgerState, CustodyLifecycleState, ManagedKeySlotEntry, lock_ledger};
use super::operations::{AdapterExecContext, fail_and_emit};

enum OpenPreDecryptOutcome {
    Ready(Zeroizing<[u8; AT_REST_AES_256_KEY_BYTES]>),
    AlreadyClaimed,
    Refusal(Aes256GcmAtRestErrorCause),
}

fn lookup_open_key_and_state(
    ledger: &AdapterLedgerState,
    ct_view: &AtRestCiphertextView,
    expected_aad: &[u8; BYTES64_IDENTIFIER_BYTES],
    context_form: AtRestContextFormDescriptor,
    key_binding_mode: AtRestKeyBindingMode,
    pairwise_session_key: Option<&SecretWrapper>,
) -> OpenPreDecryptOutcome {
    if let Some(record) = ledger.custody_records.get(&ct_view.ciphertext_custody_id) {
        if record.ciphertext_form != ct_view.form_descriptor
            || record.key_slot_id != ct_view.key_slot_id
            || record.aad_commitment_digest != *expected_aad
            || record.nonce != ct_view.nonce
        {
            return OpenPreDecryptOutcome::Refusal(
                Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                    expected_context_form: record.ciphertext_form.context_form(),
                    actual_context_form: context_form,
                },
            );
        }
        match record.lifecycle {
            CustodyLifecycleState::ClaimedAndScrubbed => {
                return OpenPreDecryptOutcome::AlreadyClaimed;
            }
            CustodyLifecycleState::Erased { erasure_reason } => {
                tracing::debug!(
                    erasure_reason = erasure_reason.name(),
                    "custody record already erased; refusing Open"
                );
                return OpenPreDecryptOutcome::Refusal(
                    Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { context_form },
                );
            }
            CustodyLifecycleState::LiveMultiUse | CustodyLifecycleState::PendingSingleClaim => {}
        }
    } else if matches!(key_binding_mode, AtRestKeyBindingMode::HolderManagedSlot) {
        return OpenPreDecryptOutcome::Refusal(
            Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { context_form },
        );
    }

    match key_binding_mode {
        AtRestKeyBindingMode::HolderManagedSlot => {
            let Some(slot_entry) = ledger.managed_key_slots.get(&ct_view.key_slot_id) else {
                return OpenPreDecryptOutcome::Refusal(
                    Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { context_form },
                );
            };
            match slot_entry {
                ManagedKeySlotEntry::ZeroizedAndRetired {
                    context_form: slot_context_form,
                    erasure_reason,
                } => {
                    if *slot_context_form != context_form {
                        return OpenPreDecryptOutcome::Refusal(
                            Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                                expected_context_form: *slot_context_form,
                                actual_context_form: context_form,
                            },
                        );
                    }
                    tracing::debug!(
                        erasure_reason = erasure_reason.name(),
                        "managed key slot zeroized and retired; refusing Open"
                    );
                    OpenPreDecryptOutcome::Refusal(
                        Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { context_form },
                    )
                }
                ManagedKeySlotEntry::Active {
                    context_form: slot_context_form,
                    key_material,
                } => {
                    if *slot_context_form != context_form {
                        return OpenPreDecryptOutcome::Refusal(
                            Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                                expected_context_form: *slot_context_form,
                                actual_context_form: context_form,
                            },
                        );
                    }
                    match extract_aes_256_key_array(key_material) {
                        Ok(key_arr) => OpenPreDecryptOutcome::Ready(key_arr),
                        Err(cause) => OpenPreDecryptOutcome::Refusal(cause),
                    }
                }
            }
        }
        AtRestKeyBindingMode::PairwiseSessionDerived => {
            let Some(key_ref) = pairwise_session_key else {
                return OpenPreDecryptOutcome::Refusal(Aes256GcmAtRestErrorCause::PortDeclaration(
                    AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm,
                ));
            };
            match extract_aes_256_key_array(key_ref) {
                Ok(key_arr) => OpenPreDecryptOutcome::Ready(key_arr),
                Err(cause) => OpenPreDecryptOutcome::Refusal(cause),
            }
        }
    }
}

const fn open_timed_error_disposition(
    cause: &Aes256GcmAtRestErrorCause,
) -> AtRestPreEffectDisposition {
    match cause {
        Aes256GcmAtRestErrorCause::AeadAuthenticationFailed { .. } => {
            AtRestPreEffectDisposition::ValueRefusal
        }
        Aes256GcmAtRestErrorCause::Entropy(_)
        | Aes256GcmAtRestErrorCause::Clock(_)
        | Aes256GcmAtRestErrorCause::EntropyDeclaration(_)
        | Aes256GcmAtRestErrorCause::ClockDeclaration(_)
        | Aes256GcmAtRestErrorCause::AdapterDeclaration(_)
        | Aes256GcmAtRestErrorCause::PortDeclaration(_)
        | Aes256GcmAtRestErrorCause::SecretCustody(_)
        | Aes256GcmAtRestErrorCause::SingleUseCustody(_)
        | Aes256GcmAtRestErrorCause::AeadEncryptionRejected { .. }
        | Aes256GcmAtRestErrorCause::ManagedKeySlotCapacityExhausted { .. }
        | Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { .. }
        | Aes256GcmAtRestErrorCause::KeySlotBindingMismatch { .. }
        | Aes256GcmAtRestErrorCause::CiphertextPayloadSizeMismatch { .. }
        | Aes256GcmAtRestErrorCause::CallDeadlineExceeded { .. }
        | Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted
        | Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength { .. }
        | Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { .. }
        | Aes256GcmAtRestErrorCause::NonMonotonicClockSample { .. } => {
            AtRestPreEffectDisposition::PreEffectFailure
        }
    }
}

pub(super) async fn execute_open(
    ctx: &AdapterExecContext<'_>,
    plaintext_form: AtRestPlaintextFormDescriptor,
    expected_ciphertext_form: AtRestCiphertextFormDescriptor,
    input: AtRestOpenInput,
) -> AtRestCipherCallReturn {
    let context_form = expected_ciphertext_form.context_form();
    let call_deadline = ctx.declaration.settings().call_deadline();
    let call_deadline_millis = ctx.declaration.settings().call_deadline_millis();

    let _ctx_view = match input.context.decode_receipt(AtRestContextReceiptParams {
        accepted_form: context_form,
    }) {
        Ok(view) => view,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                input.into_recoverable_input(),
                0_u64,
            );
        }
    };
    let aad_transcript = match input.context.encode_aad_transcript() {
        Ok(transcript) => transcript,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                input.into_recoverable_input(),
                0_u64,
            );
        }
    };
    let ct_view = match input
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: expected_ciphertext_form,
        }) {
        Ok(view) => view,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                input.into_recoverable_input(),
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
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            Aes256GcmAtRestErrorCause::PortDeclaration(err),
            input.into_recoverable_input(),
            0_u64,
        );
    }
    let expected_aad = match compute_aad_commitment_digest(&aad_transcript) {
        Ok(digest) => digest,
        Err(cause) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                cause,
                input.into_recoverable_input(),
                0_u64,
            );
        }
    };
    if expected_aad != ct_view.aad_commitment_digest {
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                expected_context_form: context_form,
                actual_context_form: ct_view.form_descriptor.context_form(),
            },
            input.into_recoverable_input(),
            0_u64,
        );
    }

    let expected_payload_len = match ct_view.ciphertext_payload_bytes() {
        Ok(slice) => slice.len(),
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                input.into_recoverable_input(),
                0_u64,
            );
        }
    };
    let declared_bounds = match plaintext_form.declared_plaintext_byte_bounds() {
        Ok(bounds) => bounds,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                input.into_recoverable_input(),
                0_u64,
            );
        }
    };

    let pre_decrypt = {
        let guard = lock_ledger(ctx.ledger);
        lookup_open_key_and_state(
            &guard,
            &ct_view,
            &expected_aad,
            context_form,
            ctx.plan_params.key_binding_mode,
            input.pairwise_session_key.as_ref(),
        )
    };
    let key_bytes = match pre_decrypt {
        OpenPreDecryptOutcome::Ready(key_bytes) => key_bytes,
        OpenPreDecryptOutcome::AlreadyClaimed => {
            let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation: AtRestCipherOperation::Open,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::ValueRefusal,
                    detail: AtRestLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
                    recoverable_input: input.into_recoverable_input(),
                },
            });
            emit_error_outcome_event(ctx.declaration.member_identifier(), &err, 0_u64);
            return Err(err);
        }
        OpenPreDecryptOutcome::Refusal(cause) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                cause,
                input.into_recoverable_input(),
                0_u64,
            );
        }
    };

    let ciphertext_and_tag = ct_view.ciphertext_and_tag;
    let nonce = ct_view.nonce;
    let ciphertext_custody_id = ct_view.ciphertext_custody_id;
    let key_slot_id = ct_view.key_slot_id;

    let timed_open: InternalTimedOutcome<(Zeroizing<Vec<u8>>, u64)> =
        match tokio::time::timeout(call_deadline, async {
            let started_monotonic_millis =
                sample_monotonic_millis(ctx.clock_call_deps, ctx.idempotency_key).await?;
            let decrypted = decrypt_aes_256_gcm_blocking(
                key_bytes,
                nonce,
                ciphertext_and_tag,
                aad_transcript,
                context_form,
            )
            .await?;
            let completed_monotonic_millis =
                sample_monotonic_millis(ctx.clock_call_deps, ctx.idempotency_key).await?;
            let elapsed_millis = check_monotonic_elapsed(
                started_monotonic_millis,
                completed_monotonic_millis,
                call_deadline_millis,
            )?;
            Ok((decrypted, elapsed_millis))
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

    let (decrypted, elapsed_millis) = match timed_open {
        Ok(pair) => pair,
        Err(cause) => {
            let disposition = open_timed_error_disposition(&cause);
            let duration_millis = timed_error_duration_millis(&cause);
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                disposition,
                cause,
                input.into_recoverable_input(),
                duration_millis,
            );
        }
    };

    let effective_max = declared_bounds
        .max_bytes
        .min(ctx.declaration.member_declaration().max_plaintext_bytes());
    let decrypted_len = decrypted.len();
    if decrypted_len != expected_payload_len
        || decrypted_len < declared_bounds.min_bytes
        || decrypted_len > effective_max
    {
        drop(decrypted);
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Open,
            AtRestPreEffectDisposition::ValueRefusal,
            Aes256GcmAtRestErrorCause::CiphertextPayloadSizeMismatch {
                expected_plaintext_bytes: expected_payload_len,
                decrypted_plaintext_bytes: decrypted_len,
            },
            input.into_recoverable_input(),
            elapsed_millis,
        );
    }

    let decrypted_secret = match SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: decrypted_len,
        },
        secret_bytes: decrypted.to_vec(),
    }) {
        Ok(secret) => {
            drop(decrypted);
            secret
        }
        Err(err) => {
            drop(decrypted);
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::SecretCustody(err),
                input.into_recoverable_input(),
                elapsed_millis,
            );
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
                return fail_and_emit(
                    ctx,
                    AtRestCipherOperation::Open,
                    AtRestPreEffectDisposition::ValueRefusal,
                    Aes256GcmAtRestErrorCause::PortDeclaration(err),
                    input.into_recoverable_input(),
                    elapsed_millis,
                );
            }
        };

    if plaintext_form.is_single_use() {
        let mut guard = lock_ledger(ctx.ledger);
        let Some(record) = guard.custody_records.get_mut(&ciphertext_custody_id) else {
            drop(guard);
            drop(subject);
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Open,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { context_form },
                input.into_recoverable_input(),
                elapsed_millis,
            );
        };
        match record.lifecycle {
            CustodyLifecycleState::ClaimedAndScrubbed => {
                drop(guard);
                drop(subject);
                let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation: AtRestCipherOperation::Open,
                    failure: AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        detail: AtRestLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
                        recoverable_input: input.into_recoverable_input(),
                    },
                });
                emit_error_outcome_event(ctx.declaration.member_identifier(), &err, 0_u64);
                return Err(err);
            }
            CustodyLifecycleState::Erased { erasure_reason } => {
                let reason_name = erasure_reason.name();
                drop(guard);
                drop(subject);
                tracing::debug!(
                    erasure_reason = reason_name,
                    "custody record erased before single-use claim commit"
                );
                return fail_and_emit(
                    ctx,
                    AtRestCipherOperation::Open,
                    AtRestPreEffectDisposition::ValueRefusal,
                    Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { context_form },
                    input.into_recoverable_input(),
                    elapsed_millis,
                );
            }
            CustodyLifecycleState::PendingSingleClaim | CustodyLifecycleState::LiveMultiUse => {
                record.lifecycle = CustodyLifecycleState::ClaimedAndScrubbed;
                if let Some(slot_entry) = guard.managed_key_slots.get_mut(&key_slot_id) {
                    *slot_entry = ManagedKeySlotEntry::ZeroizedAndRetired {
                        context_form,
                        erasure_reason: AtRestErasureReason::Claimed,
                    };
                }
            }
        }
    }

    let completed_at_unix_millis = ctx
        .call_started_at_unix_millis
        .saturating_add(elapsed_millis);
    emit_success_outcome_event(
        ctx.declaration.member_identifier(),
        AtRestCipherOperation::Open,
        elapsed_millis,
    );
    Ok(AtRestCipherOutput::OpenedPlaintext(AtRestOpenOutput {
        subject,
        completed_at_unix_millis,
    }))
}
