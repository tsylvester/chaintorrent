//! Consumer-contract `MalformedInputValueRefusalRecovery` verification suite for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use subtle::ConstantTimeEq;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherOperation,
    AtRestCiphertextConstructorParams, AtRestCiphertextProduct, AtRestCiphertextReceiptParams,
    AtRestContextConstructorParams, AtRestContextConstructorParamsOverrides,
    AtRestContextFormDescriptor, AtRestContextReceiptParams, AtRestContextView,
    AtRestCorruptedContextOverrides, AtRestInputSlotForms, AtRestOpenInputSlots,
    AtRestPlaintextFormDescriptor, AtRestSealInputSlots, StageCustodyPlaintextParams,
    arb_malformed_at_rest_associated_data_context, build_at_rest_associated_data_context,
    build_corrupted_at_rest_associated_data_context,
};
use crate::error::{AtRestCipherDisposition, AtRestCipherRefusalDetail, AtRestReceiptSlot};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestOpenInput, AtRestSealInput,
};

use super::call_at_rest_cipher;
use super::contract_consumer_refusal::{SealRefusalCheckParams, verify_seal_refusal_and_recovery};
use super::contract_traits::{
    deterministic_call_timestamp, deterministic_idempotency_key,
    deterministic_pairwise_session_key, fallback_subject_for_declaration, increment_consumer_cases,
    plan_params_for_context,
};
use super::interface::{
    AtRestCipherCallParams, AtRestConsumerContractCheck, AtRestConsumerContractDeps,
    AtRestConsumerContractError, AtRestConsumerContractParams, InternalConsumerUnitReturn,
    MalformedContextSample,
};

fn verify_open_refusal_and_key_recovery(
    open_res: crate::port::AtRestCipherCallReturn,
    check: AtRestConsumerContractCheck,
    plaintext_form: AtRestPlaintextFormDescriptor,
    expected_key: Option<&SecretWrapper>,
) -> InternalConsumerUnitReturn {
    let err = match open_res {
        Ok(_) => {
            return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                check,
                operation: AtRestCipherOperation::Open,
            });
        }
        Err(err) => err,
    };
    if err.disposition() != AtRestCipherDisposition::ValueRefusal {
        return Err(AtRestConsumerContractError::WrongRefusalDisposition {
            check,
            actual_disposition: err.disposition(),
        });
    }
    let key_ok = match expected_key {
        Some(expected) => err
            .into_unconsumed_input()
            .and_then(|rec| rec.into_parts().pairwise_session_key)
            .as_ref()
            .is_some_and(|actual| bool::from(actual.ct_eq(expected))),
        None => err.into_unconsumed_input().is_none(),
    };
    if !key_ok {
        return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
            check,
            plaintext_form,
        });
    }
    Ok(())
}

fn generate_malformed_contexts(
    accepted_contexts: &[AtRestContextFormDescriptor],
    cases_per_form: u32,
    seed: [u8; 32],
) -> Vec<MalformedContextSample> {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let mut samples = Vec::new();
    for &context_form in accepted_contexts {
        let malformed_strategy = arb_malformed_at_rest_associated_data_context(context_form);
        for case_idx in 0..cases_per_form {
            if let Ok(tree) = malformed_strategy.new_tree(&mut runner) {
                let raw_bytes = tree.current().raw_encoding_bytes().to_vec();
                samples.push(MalformedContextSample {
                    context_form,
                    raw_bytes,
                    case_idx,
                });
            }
        }
    }
    samples
}

pub(super) async fn run_malformed_input_value_refusal_recovery(
    deps: &AtRestConsumerContractDeps,
    params: &AtRestConsumerContractParams,
    seed: [u8; 32],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalConsumerUnitReturn {
    let suite = params.declaration.supported_suite();
    let check = AtRestConsumerContractCheck::MalformedInputValueRefusalRecovery;
    let accepted_contexts: Vec<_> = params
        .declaration
        .accepted_context_forms()
        .iter()
        .copied()
        .collect();
    let malformed_samples =
        generate_malformed_contexts(&accepted_contexts, params.cases_per_form, seed);

    // 1. Seeded malformed associated-data context encodings with wrapper recovery
    for MalformedContextSample {
        context_form,
        raw_bytes,
        case_idx,
    } in malformed_samples
    {
        *step = step.saturating_add(1);
        let fill = u8::try_from(case_idx.rem_euclid(250).saturating_add(1)).unwrap_or(1);
        let Some(subject) =
            fallback_subject_for_declaration(&params.declaration, context_form, fill)
        else {
            continue;
        };
        let plaintext_form = subject.form_descriptor();
        let expected_staged = subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: plaintext_form,
                context_form,
            })
            .map_err(AtRestConsumerContractError::Declaration)?;
        let key = deterministic_pairwise_session_key(context_form, seed, *step);
        let rebuilt_corrupted =
            build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
                form_descriptor: Some(context_form),
                corrupted_encoding: Some(raw_bytes),
            });
        verify_seal_refusal_and_recovery(
            deps,
            SealRefusalCheckParams {
                identifier: params.identifier,
                check,
                plan_params: plan_params_for_context(
                    AtRestCipherOperation::Seal,
                    suite,
                    context_form,
                ),
                expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form,
                    context_form,
                    pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                }),
                payload: AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_call_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                        AtRestSealInput {
                            subject,
                            context: rebuilt_corrupted,
                            pairwise_session_key: key.clone(),
                        },
                    )),
                },
                plaintext_form,
                context_form,
                expected_staged: Some(&expected_staged),
                expected_session_key: key.as_ref(),
            },
        )
        .await?;
        increment_consumer_cases(cases_verified)?;
    }

    // 2. Tampered AEAD tag on Open -> ValueRefusal
    if let Some(&first_ctx) = accepted_contexts.first()
        && let Some(subject) =
            fallback_subject_for_declaration(&params.declaration, first_ctx, 0xA2)
    {
        *step = step.saturating_add(1);
        let pt_form = subject.form_descriptor();
        let key = deterministic_pairwise_session_key(first_ctx, seed, *step);
        let valid_ctx =
            build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
                form_descriptor: Some(first_ctx),
                view: None,
            });
        let seal_out = call_at_rest_cipher(
            &deps.call_deps,
            AtRestCipherCallParams {
                identifier: params.identifier,
                plan_params: plan_params_for_context(AtRestCipherOperation::Seal, suite, first_ctx),
                expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form: pt_form,
                    context_form: first_ctx,
                    pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                }),
            },
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_call_timestamp(*step),
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                    AtRestSealInput {
                        subject,
                        context: valid_ctx.clone(),
                        pairwise_session_key: key.clone(),
                    },
                )),
            },
        )
        .await
        .map_err(|err| AtRestConsumerContractError::AcceptedCaseFailed {
            check,
            source: Box::new(err),
        })?;
        let AtRestCipherOutput::SealedCiphertext(sealed) = seal_out else {
            return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                check,
                operation: AtRestCipherOperation::Seal,
            });
        };
        let ct_form = sealed.ciphertext.form_descriptor();
        let mut ct_view = sealed
            .ciphertext
            .decode_receipt(AtRestCiphertextReceiptParams {
                accepted_form: ct_form,
            })
            .map_err(AtRestConsumerContractError::Declaration)?;
        if let Some(last_byte) = ct_view.ciphertext_and_tag.last_mut() {
            *last_byte ^= 0xFF;
        }
        if ct_view.ciphertext_and_tag.iter().all(|b| *b == 0)
            && let Some(last_byte) = ct_view.ciphertext_and_tag.last_mut()
        {
            *last_byte = 1;
        }
        let tampered_ct = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
            form_descriptor: ct_form,
            view: ct_view,
        })
        .map_err(AtRestConsumerContractError::Declaration)?;

        let mut tampered_ctx_view = valid_ctx
            .decode_receipt(AtRestContextReceiptParams {
                accepted_form: first_ctx,
            })
            .map_err(AtRestConsumerContractError::Declaration)?;
        match &mut tampered_ctx_view {
            AtRestContextView::HolderKeyring(view) => {
                view.keyring_blob_version = if view.keyring_blob_version == 1 { 2 } else { 1 };
            }
            AtRestContextView::InFlightLease(view) => {
                view.custody_slot_index = if view.custody_slot_index == 0 { 1 } else { 0 };
            }
            AtRestContextView::SettledOutcomeSlot(view) => {
                view.slot_index = if view.slot_index == 0 { 1 } else { 0 };
            }
            AtRestContextView::PairwiseReaderSync(view) => {
                view.pairing_transcript_digest[0] ^= 0xFF;
                if view.pairing_transcript_digest.iter().all(|b| *b == 0) {
                    view.pairing_transcript_digest[0] = 1;
                }
            }
        }
        let tampered_ctx = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
            form_descriptor: first_ctx,
            view: tampered_ctx_view,
        })
        .map_err(AtRestConsumerContractError::Declaration)?;

        let open_tamper_cases = [(tampered_ct, valid_ctx), (sealed.ciphertext, tampered_ctx)];
        for (open_ct, open_ctx) in open_tamper_cases {
            *step = step.saturating_add(1);
            let open_res = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Open,
                        suite,
                        first_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                        ciphertext_form: ct_form,
                        context_form: first_ctx,
                        pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                    }),
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_call_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                        AtRestOpenInput {
                            ciphertext: open_ct,
                            context: open_ctx,
                            pairwise_session_key: key.clone(),
                        },
                    )),
                },
            )
            .await;
            verify_open_refusal_and_key_recovery(open_res, check, pt_form, key.as_ref())?;
            increment_consumer_cases(cases_verified)?;
        }
    }

    // 3. All-zero 32-byte pairwise session key -> ValueRefusal + recovery
    let pw_ctx = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
    if params.declaration.admits_context_form(pw_ctx)
        && let Some(subject) = fallback_subject_for_declaration(&params.declaration, pw_ctx, 0xB3)
    {
        *step = step.saturating_add(1);
        let pt_form = subject.form_descriptor();
        let expected_staged = subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: pt_form,
                context_form: pw_ctx,
            })
            .map_err(AtRestConsumerContractError::Declaration)?;
        let zero_key_form = SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        };
        let zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: zero_key_form,
            secret_bytes: vec![0_u8; AT_REST_AES_256_KEY_BYTES],
        })
        .map_err(|err| {
            AtRestConsumerContractError::Declaration(
                crate::declaration::AtRestCipherDeclarationError::SecretWrapper(err),
            )
        })?;
        verify_seal_refusal_and_recovery(
            deps,
            SealRefusalCheckParams {
                identifier: params.identifier,
                check,
                plan_params: plan_params_for_context(AtRestCipherOperation::Seal, suite, pw_ctx),
                expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form: pt_form,
                    context_form: pw_ctx,
                    pairwise_session_key_form: Some(zero_key_form),
                }),
                payload: AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_call_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                        AtRestSealInput {
                            subject,
                            context: build_at_rest_associated_data_context(
                                AtRestContextConstructorParamsOverrides {
                                    form_descriptor: Some(pw_ctx),
                                    view: None,
                                },
                            ),
                            pairwise_session_key: Some(zero_key.clone()),
                        },
                    )),
                },
                plaintext_form: pt_form,
                context_form: pw_ctx,
                expected_staged: Some(&expected_staged),
                expected_session_key: Some(&zero_key),
            },
        )
        .await?;
        increment_consumer_cases(cases_verified)?;
    }

    // 4. Zero call_started_at_unix_millis + mismatched Fresh receipt slot -> ValueRefusal + recovery
    if let Some(&first_ctx) = accepted_contexts.first()
        && let Some(subject) =
            fallback_subject_for_declaration(&params.declaration, first_ctx, 0xC4)
    {
        *step = step.saturating_add(1);
        let pt_form = subject.form_descriptor();
        let expected_staged = subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: pt_form,
                context_form: first_ctx,
            })
            .map_err(AtRestConsumerContractError::Declaration)?;
        let key = deterministic_pairwise_session_key(first_ctx, seed, *step);
        let zero_ts_res = call_at_rest_cipher(
            &deps.call_deps,
            AtRestCipherCallParams {
                identifier: params.identifier,
                plan_params: plan_params_for_context(AtRestCipherOperation::Seal, suite, first_ctx),
                expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form: pt_form,
                    context_form: first_ctx,
                    pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                }),
            },
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: 0,
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                    AtRestSealInput {
                        subject,
                        context: build_at_rest_associated_data_context(
                            AtRestContextConstructorParamsOverrides {
                                form_descriptor: Some(first_ctx),
                                view: None,
                            },
                        ),
                        pairwise_session_key: key.clone(),
                    },
                )),
            },
        )
        .await;
        match zero_ts_res {
            Ok(_) => {
                return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                    check,
                    operation: AtRestCipherOperation::Seal,
                });
            }
            Err(err) => {
                if err.disposition() != AtRestCipherDisposition::ValueRefusal {
                    return Err(AtRestConsumerContractError::WrongRefusalDisposition {
                        check,
                        actual_disposition: err.disposition(),
                    });
                }
                if err.refusal_detail()
                    != Some(&AtRestCipherRefusalDetail::ReceiptFormRefusal {
                        expected_slot: AtRestReceiptSlot::ClockTimestamp,
                    })
                {
                    return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                        check,
                        operation: AtRestCipherOperation::Seal,
                    });
                }
                let Some(recovered) = err.into_unconsumed_input() else {
                    return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
                        check,
                        plaintext_form: pt_form,
                    });
                };
                let parts = recovered.into_parts();
                let subject_ok = parts
                    .subject
                    .and_then(|s| {
                        s.stage_custody_plaintext(StageCustodyPlaintextParams {
                            expected_plaintext_form: pt_form,
                            context_form: first_ctx,
                        })
                        .ok()
                    })
                    .is_some_and(|staged| bool::from(staged.ct_eq(&expected_staged)));
                let key_ok = match key.as_ref() {
                    Some(expected_key) => parts
                        .pairwise_session_key
                        .as_ref()
                        .is_some_and(|actual| bool::from(actual.ct_eq(expected_key))),
                    None => parts.pairwise_session_key.is_none(),
                };
                if !subject_ok || !key_ok {
                    return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
                        check,
                        plaintext_form: pt_form,
                    });
                }
            }
        }
        increment_consumer_cases(cases_verified)?;

        *step = step.saturating_add(1);
        let mismatched_ctx = if first_ctx == AtRestContextFormDescriptor::HolderKeyringRootEvm {
            AtRestContextFormDescriptor::HolderKeyringRootPq
        } else {
            AtRestContextFormDescriptor::HolderKeyringRootEvm
        };
        if let Some(subject_for_mismatch) =
            fallback_subject_for_declaration(&params.declaration, first_ctx, 0xD5)
        {
            let staged_mismatch = subject_for_mismatch
                .stage_custody_plaintext(StageCustodyPlaintextParams {
                    expected_plaintext_form: pt_form,
                    context_form: first_ctx,
                })
                .map_err(AtRestConsumerContractError::Declaration)?;
            verify_seal_refusal_and_recovery(
                deps,
                SealRefusalCheckParams {
                    identifier: params.identifier,
                    check,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        first_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: pt_form,
                        context_form: first_ctx,
                        pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                    }),
                    payload: AtRestCipherPayload {
                        idempotency_key: deterministic_idempotency_key(seed, *step),
                        call_started_at_unix_millis: deterministic_call_timestamp(*step),
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                            AtRestSealInput {
                                subject: subject_for_mismatch,
                                context: build_at_rest_associated_data_context(
                                    AtRestContextConstructorParamsOverrides {
                                        form_descriptor: Some(mismatched_ctx),
                                        view: None,
                                    },
                                ),
                                pairwise_session_key: key.clone(),
                            },
                        )),
                    },
                    plaintext_form: pt_form,
                    context_form: first_ctx,
                    expected_staged: Some(&staged_mismatch),
                    expected_session_key: key.as_ref(),
                },
            )
            .await?;
            increment_consumer_cases(cases_verified)?;
        }
    }

    Ok(())
}
