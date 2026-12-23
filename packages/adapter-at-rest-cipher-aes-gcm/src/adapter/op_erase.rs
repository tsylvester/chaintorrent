//! Private `Erase` operation handler for [`super::cipher_adapter::Aes256GcmAtRestCipherAdapter`] (`CR-07`, `IW-05`).

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherOperation, AtRestCiphertextFormDescriptor,
    AtRestCiphertextReceiptParams, AtRestContextReceiptParams,
    AtRestErasureReceiptConstructorParams, AtRestErasureReceiptFormDescriptor,
    AtRestErasureReceiptProduct, AtRestErasureReceiptView,
};
use at_rest_cipher_port::error::AtRestPreEffectDisposition;
use at_rest_cipher_port::port::{
    AtRestCipherCallReturn, AtRestCipherOutput, AtRestEraseInput, AtRestEraseOutput,
};

use crate::error::Aes256GcmAtRestErrorCause;

use super::crypto_and_ports::{
    check_monotonic_elapsed, compute_aad_commitment_digest, emit_deadline_exceeded_event,
    emit_success_outcome_event, sample_monotonic_millis, timed_error_duration_millis,
};
use super::interface::InternalTimedOutcome;
use super::ledger::{CustodyLifecycleState, ManagedKeySlotEntry, lock_ledger};
use super::operations::{AdapterExecContext, fail_and_emit};

pub(super) async fn execute_erase(
    ctx: &AdapterExecContext<'_>,
    erasure_receipt_form: AtRestErasureReceiptFormDescriptor,
    expected_ciphertext_form: AtRestCiphertextFormDescriptor,
    input: AtRestEraseInput,
) -> AtRestCipherCallReturn {
    let context_form = erasure_receipt_form.context_form();
    let call_deadline = ctx.declaration.settings().call_deadline();
    let call_deadline_millis = ctx.declaration.settings().call_deadline_millis();

    let _ctx_view = match input.context.decode_receipt(AtRestContextReceiptParams {
        accepted_form: context_form,
    }) {
        Ok(view) => view,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                None,
                0_u64,
            );
        }
    };
    let aad_transcript = match input.context.encode_aad_transcript() {
        Ok(transcript) => transcript,
        Err(err) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                None,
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
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::ValueRefusal,
                Aes256GcmAtRestErrorCause::PortDeclaration(err),
                None,
                0_u64,
            );
        }
    };
    if !input
        .erasure_reason
        .is_admitted_for_purpose(ctx.plan_params.purpose)
    {
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Erase,
            AtRestPreEffectDisposition::ValueRefusal,
            Aes256GcmAtRestErrorCause::PortDeclaration(
                AtRestCipherDeclarationError::ErasureReasonIncompatibleWithPurpose {
                    erasure_reason: input.erasure_reason,
                    purpose: ctx.plan_params.purpose,
                },
            ),
            None,
            0_u64,
        );
    }
    let expected_aad = match compute_aad_commitment_digest(&aad_transcript) {
        Ok(digest) => digest,
        Err(cause) => {
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::ValueRefusal,
                cause,
                None,
                0_u64,
            );
        }
    };
    if expected_aad != ct_view.aad_commitment_digest {
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Erase,
            AtRestPreEffectDisposition::ValueRefusal,
            Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                expected_context_form: context_form,
                actual_context_form: ct_view.form_descriptor.context_form(),
            },
            None,
            0_u64,
        );
    }

    let pre_binding_check = {
        let guard = lock_ledger(ctx.ledger);
        match guard.custody_records.get(&ct_view.ciphertext_custody_id) {
            None => Err(Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { context_form }),
            Some(record) => {
                if record.ciphertext_form != ct_view.form_descriptor
                    || record.key_slot_id != ct_view.key_slot_id
                    || record.aad_commitment_digest != expected_aad
                    || record.nonce != ct_view.nonce
                {
                    Err(Aes256GcmAtRestErrorCause::KeySlotBindingMismatch {
                        expected_context_form: record.ciphertext_form.context_form(),
                        actual_context_form: context_form,
                    })
                } else {
                    Ok(())
                }
            }
        }
    };
    if let Err(cause) = pre_binding_check {
        return fail_and_emit(
            ctx,
            AtRestCipherOperation::Erase,
            AtRestPreEffectDisposition::ValueRefusal,
            cause,
            None,
            0_u64,
        );
    }

    let timed_elapsed: InternalTimedOutcome<u64> =
        match tokio::time::timeout(call_deadline, async {
            let started_monotonic_millis =
                sample_monotonic_millis(ctx.clock_call_deps, ctx.idempotency_key).await?;
            let completed_monotonic_millis =
                sample_monotonic_millis(ctx.clock_call_deps, ctx.idempotency_key).await?;
            check_monotonic_elapsed(
                started_monotonic_millis,
                completed_monotonic_millis,
                call_deadline_millis,
            )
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

    let elapsed_millis = match timed_elapsed {
        Ok(elapsed) => elapsed,
        Err(cause) => {
            let duration_millis = timed_error_duration_millis(&cause);
            return fail_and_emit(
                ctx,
                AtRestCipherOperation::Erase,
                AtRestPreEffectDisposition::PreEffectFailure,
                cause,
                None,
                duration_millis,
            );
        }
    };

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
                return fail_and_emit(
                    ctx,
                    AtRestCipherOperation::Erase,
                    AtRestPreEffectDisposition::ValueRefusal,
                    Aes256GcmAtRestErrorCause::PortDeclaration(err),
                    None,
                    elapsed_millis,
                );
            }
        };

    {
        let mut guard = lock_ledger(ctx.ledger);
        if let Some(slot_entry) = guard.managed_key_slots.get_mut(&ct_view.key_slot_id) {
            *slot_entry = ManagedKeySlotEntry::ZeroizedAndRetired {
                context_form,
                erasure_reason: input.erasure_reason,
            };
        }
        if let Some(record) = guard
            .custody_records
            .get_mut(&ct_view.ciphertext_custody_id)
        {
            record.lifecycle = CustodyLifecycleState::Erased {
                erasure_reason: input.erasure_reason,
            };
        }
    }

    let completed_at_unix_millis = ctx
        .call_started_at_unix_millis
        .saturating_add(elapsed_millis);
    emit_success_outcome_event(
        ctx.declaration.member_identifier(),
        AtRestCipherOperation::Erase,
        elapsed_millis,
    );
    Ok(AtRestCipherOutput::ErasureConfirmed(AtRestEraseOutput {
        erasure_receipt,
        completed_at_unix_millis,
    }))
}
