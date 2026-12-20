//! Port-contract suites `IdempotentEraseAndPostEraseRefusal` and `DirectPortGuardAndResumeRejection` for [`super::port_contract`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use subtle::ConstantTimeEq;

use crate::call::{AtRestCipherCallParams, call_at_rest_cipher};
use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestEraseInputSlots, AtRestErasureReason,
    AtRestErasureReceiptReceiptParams, AtRestInputSlotForms, AtRestOpenInputSlots,
    AtRestSealInputSlots, StageCustodyPlaintextParams,
};
use crate::error::{AtRestCipherDisposition, AtRestCipherRefusalDetail, AtRestReceiptSlot};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestCipherPortParams, AtRestEraseInput, AtRestOpenInput, AtRestSealInput, IAtRestCipherPort,
};

use super::interface::{
    AtRestPortContractCheck, AtRestPortContractDeps, AtRestPortContractError,
    AtRestPortContractParams, InternalPortContractUnitReturn,
};
use super::port_contract_helpers::{
    admitted_erasure_reasons_for_purpose, admitted_subject_for_context, build_context,
    checked_increment, deterministic_idempotency_key, deterministic_pairwise_key,
    deterministic_timestamp, plan_for_context, verify_completed_timestamp,
};

pub(super) async fn run_idempotent_erase_and_post_erase_refusal(
    deps: &AtRestPortContractDeps,
    params: &AtRestPortContractParams,
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalPortContractUnitReturn {
    let check = AtRestPortContractCheck::IdempotentEraseAndPostEraseRefusal;
    let suite = params.declaration.supported_suite();

    for &context_form in params.declaration.accepted_context_forms() {
        let reasons = admitted_erasure_reasons_for_purpose(context_form.purpose());
        for erasure_reason in reasons {
            let Some(subject) =
                admitted_subject_for_context(&params.declaration, context_form, 0x73)
            else {
                continue;
            };
            *step = step.saturating_add(1);
            let context = build_context(context_form);
            let key = deterministic_pairwise_key(context_form, seed, *step, 0x77);
            let pt_form = subject.form_descriptor();
            let seal_out = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_for_context(AtRestCipherOperation::Seal, suite, context_form),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: pt_form,
                        context_form,
                        pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                        AtRestSealInput {
                            subject,
                            context: context.clone(),
                            pairwise_session_key: key.clone(),
                        },
                    )),
                },
            )
            .await
            .map_err(|source| AtRestPortContractError::UnexpectedCallFailure {
                check,
                source: Box::new(source),
            })?;
            let AtRestCipherOutput::SealedCiphertext(sealed) = seal_out else {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Seal,
                });
            };
            let ct_form = sealed.ciphertext.form_descriptor();

            for _ in 0..2_u8 {
                *step = step.saturating_add(1);
                let erase_started = deterministic_timestamp(*step);
                let erase_out = call_at_rest_cipher(
                    &deps.call_deps,
                    AtRestCipherCallParams {
                        identifier: params.identifier,
                        plan_params: plan_for_context(
                            AtRestCipherOperation::Erase,
                            suite,
                            context_form,
                        ),
                        expected_input_slots: AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
                            ciphertext_form: ct_form,
                            context_form,
                            erasure_reason,
                        }),
                    },
                    AtRestCipherPayload {
                        idempotency_key: deterministic_idempotency_key(seed, *step),
                        call_started_at_unix_millis: erase_started,
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
                            AtRestEraseInput {
                                ciphertext: sealed.ciphertext.clone(),
                                context: context.clone(),
                                erasure_reason,
                            },
                        )),
                    },
                )
                .await
                .map_err(|source| {
                    AtRestPortContractError::UnexpectedCallFailure {
                        check,
                        source: Box::new(source),
                    }
                })?;
                let AtRestCipherOutput::ErasureConfirmed(erased) = erase_out else {
                    return Err(AtRestPortContractError::ViolationDetected {
                        check,
                        operation: AtRestCipherOperation::Erase,
                    });
                };
                verify_completed_timestamp(
                    check,
                    AtRestCipherOperation::Erase,
                    erase_started,
                    erased.completed_at_unix_millis,
                )?;
                let receipt_form = erased.erasure_receipt.form_descriptor();
                let view = erased
                    .erasure_receipt
                    .decode_receipt(AtRestErasureReceiptReceiptParams {
                        accepted_form: receipt_form,
                    })
                    .map_err(AtRestPortContractError::Declaration)?;
                if !view.key_material_zeroized || view.erasure_reason != erasure_reason {
                    return Err(AtRestPortContractError::ViolationDetected {
                        check,
                        operation: AtRestCipherOperation::Erase,
                    });
                }
            }

            *step = step.saturating_add(1);
            let post_erase_open = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_for_context(AtRestCipherOperation::Open, suite, context_form),
                    expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                        ciphertext_form: ct_form,
                        context_form,
                        pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                        AtRestOpenInput {
                            ciphertext: sealed.ciphertext,
                            context,
                            pairwise_session_key: key,
                        },
                    )),
                },
            )
            .await;
            match post_erase_open {
                Ok(_) => {
                    return Err(AtRestPortContractError::ViolationDetected {
                        check,
                        operation: AtRestCipherOperation::Open,
                    });
                }
                Err(err) => {
                    if err.disposition() != AtRestCipherDisposition::ValueRefusal {
                        return Err(AtRestPortContractError::ViolationDetected {
                            check,
                            operation: AtRestCipherOperation::Open,
                        });
                    }
                }
            }
            checked_increment(cases_verified, 1)?;
        }
    }

    // Sibling HolderKeyring isolation check when any HolderKeyring context is admitted
    if let Some(&keyring_ctx) = params
        .declaration
        .accepted_context_forms()
        .iter()
        .find(|cf| cf.purpose() == AtRestCustodyPurpose::HolderKeyring)
        && let Some(subj1) = admitted_subject_for_context(&params.declaration, keyring_ctx, 0x81)
        && let Some(subj2) = admitted_subject_for_context(&params.declaration, keyring_ctx, 0x82)
    {
        let shared_ctx = build_context(keyring_ctx);
        let mut sealed_pair = Vec::new();
        for subject in [subj1, subj2] {
            *step = step.saturating_add(1);
            let pt_form = subject.form_descriptor();
            let out = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_for_context(AtRestCipherOperation::Seal, suite, keyring_ctx),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: pt_form,
                        context_form: keyring_ctx,
                        pairwise_session_key_form: None,
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                        AtRestSealInput {
                            subject,
                            context: shared_ctx.clone(),
                            pairwise_session_key: None,
                        },
                    )),
                },
            )
            .await
            .map_err(|source| AtRestPortContractError::UnexpectedCallFailure {
                check,
                source: Box::new(source),
            })?;
            let AtRestCipherOutput::SealedCiphertext(sealed) = out else {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Seal,
                });
            };
            sealed_pair.push(sealed.ciphertext);
        }
        if let [ct1, ct2] = sealed_pair.as_slice() {
            *step = step.saturating_add(1);
            let _ = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_for_context(AtRestCipherOperation::Erase, suite, keyring_ctx),
                    expected_input_slots: AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
                        ciphertext_form: ct1.form_descriptor(),
                        context_form: keyring_ctx,
                        erasure_reason: AtRestErasureReason::UpgradeRetired,
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
                        AtRestEraseInput {
                            ciphertext: ct1.clone(),
                            context: shared_ctx.clone(),
                            erasure_reason: AtRestErasureReason::UpgradeRetired,
                        },
                    )),
                },
            )
            .await
            .map_err(|source| AtRestPortContractError::UnexpectedCallFailure {
                check,
                source: Box::new(source),
            })?;

            *step = step.saturating_add(1);
            let _ = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_for_context(AtRestCipherOperation::Open, suite, keyring_ctx),
                    expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                        ciphertext_form: ct2.form_descriptor(),
                        context_form: keyring_ctx,
                        pairwise_session_key_form: None,
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                        AtRestOpenInput {
                            ciphertext: ct2.clone(),
                            context: shared_ctx,
                            pairwise_session_key: None,
                        },
                    )),
                },
            )
            .await
            .map_err(|source| AtRestPortContractError::UnexpectedCallFailure {
                check,
                source: Box::new(source),
            })?;
            checked_increment(cases_verified, 1)?;
        }
    }
    Ok(())
}

pub(super) async fn run_direct_port_guard_and_resume_rejection(
    direct_port: &dyn IAtRestCipherPort,
    params: &AtRestPortContractParams,
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalPortContractUnitReturn {
    let check = AtRestPortContractCheck::DirectPortGuardAndResumeRejection;
    let suite = params.declaration.supported_suite();

    let chosen_ctx = params
        .declaration
        .accepted_context_forms()
        .iter()
        .copied()
        .find(|cf| {
            admitted_subject_for_context(&params.declaration, *cf, 0x91)
                .is_some_and(|s| s.form_descriptor().is_single_use())
        })
        .or_else(|| {
            params
                .declaration
                .accepted_context_forms()
                .iter()
                .copied()
                .next()
        });

    let Some(context_form) = chosen_ctx else {
        return Ok(());
    };
    let Some(subject_ts) = admitted_subject_for_context(&params.declaration, context_form, 0x91)
    else {
        return Ok(());
    };
    let pt_form = subject_ts.form_descriptor();
    let expected_ts_staged = subject_ts
        .stage_custody_plaintext(StageCustodyPlaintextParams {
            expected_plaintext_form: pt_form,
            context_form,
        })
        .map_err(AtRestPortContractError::Declaration)?;

    // 1. Direct port zero call_started_at_unix_millis -> ClockTimestamp ValueRefusal + recovery
    *step = step.saturating_add(1);
    let key = deterministic_pairwise_key(context_form, seed, *step, 0x99);
    let seal_port_params = AtRestCipherPortParams {
        plan_params: plan_for_context(AtRestCipherOperation::Seal, suite, context_form),
        expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
            plaintext_form: pt_form,
            context_form,
            pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
        }),
    };
    let zero_ts_res = direct_port
        .invoke(
            seal_port_params.clone(),
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: 0,
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                    AtRestSealInput {
                        subject: subject_ts,
                        context: build_context(context_form),
                        pairwise_session_key: key.clone(),
                    },
                )),
            },
        )
        .await;
    let zero_ts_err = match zero_ts_res {
        Ok(_) => {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Seal,
            });
        }
        Err(err) => err,
    };
    if zero_ts_err.disposition() != AtRestCipherDisposition::ValueRefusal
        || zero_ts_err.refusal_detail()
            != Some(&AtRestCipherRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::ClockTimestamp,
            })
    {
        return Err(AtRestPortContractError::ViolationDetected {
            check,
            operation: AtRestCipherOperation::Seal,
        });
    }
    let ts_parts = zero_ts_err
        .into_unconsumed_input()
        .ok_or(AtRestPortContractError::ViolationDetected {
            check,
            operation: AtRestCipherOperation::Seal,
        })?
        .into_parts();
    let ts_subject_ok = ts_parts
        .subject
        .and_then(|s| {
            s.stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: pt_form,
                context_form,
            })
            .ok()
        })
        .is_some_and(|staged| bool::from(staged.ct_eq(&expected_ts_staged)));
    if !ts_subject_ok {
        return Err(AtRestPortContractError::ViolationDetected {
            check,
            operation: AtRestCipherOperation::Seal,
        });
    }
    checked_increment(cases_verified, 1)?;

    // 2. Direct port slot mismatch -> ReceiptFormRefusal + recovery
    if let Some(subject_slot) =
        admitted_subject_for_context(&params.declaration, context_form, 0x92)
    {
        let expected_slot_staged = subject_slot
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: pt_form,
                context_form,
            })
            .map_err(AtRestPortContractError::Declaration)?;
        let alt_ctx_form = if context_form == AtRestContextFormDescriptor::HolderKeyringRootEvm {
            AtRestContextFormDescriptor::HolderKeyringRootPq
        } else {
            AtRestContextFormDescriptor::HolderKeyringRootEvm
        };
        *step = step.saturating_add(1);
        let slot_res = direct_port
            .invoke(
                seal_port_params.clone(),
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                        AtRestSealInput {
                            subject: subject_slot,
                            context: build_context(alt_ctx_form),
                            pairwise_session_key: key.clone(),
                        },
                    )),
                },
            )
            .await;
        let slot_err = match slot_res {
            Ok(_) => {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Seal,
                });
            }
            Err(err) => err,
        };
        if slot_err.disposition() != AtRestCipherDisposition::ValueRefusal
            || slot_err.refusal_detail()
                != Some(&AtRestCipherRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::AssociatedDataContext,
                })
        {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Seal,
            });
        }
        let slot_parts = slot_err
            .into_unconsumed_input()
            .ok_or(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Seal,
            })?
            .into_parts();
        let slot_subject_ok = slot_parts
            .subject
            .and_then(|s| {
                s.stage_custody_plaintext(StageCustodyPlaintextParams {
                    expected_plaintext_form: pt_form,
                    context_form,
                })
                .ok()
            })
            .is_some_and(|staged| bool::from(staged.ct_eq(&expected_slot_staged)));
        if !slot_subject_ok {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Seal,
            });
        }
        checked_increment(cases_verified, 1)?;
    }

    // 3. Direct port ResumeByKey -> ValueRefusal with zero recoverable inputs
    *step = step.saturating_add(1);
    let resume_res = direct_port
        .invoke(
            seal_port_params,
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_timestamp(*step),
                envelope: AtRestCipherInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
    match resume_res {
        Ok(_) => {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Seal,
            });
        }
        Err(err) => {
            if err.disposition() != AtRestCipherDisposition::ValueRefusal
                || err.into_unconsumed_input().is_some()
            {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Seal,
                });
            }
        }
    }
    checked_increment(cases_verified, 1)?;
    Ok(())
}
