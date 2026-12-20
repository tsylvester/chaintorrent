//! Consumer-contract `UnacceptedVariantRejection` verification suite for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestCiphertextConstructorParamsOverrides,
    AtRestCiphertextFormDescriptor, AtRestContextConstructorParamsOverrides,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestCustodySubject, AtRestEraseInputSlots,
    AtRestInputSlotForms, AtRestPlaintextTargetKind, AtRestSealInputSlots,
    build_at_rest_associated_data_context, build_at_rest_ciphertext_product,
};
use crate::error::AtRestCipherDisposition;
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestEraseInput,
    AtRestSealInput,
};

use super::call_at_rest_cipher;
use super::contract_consumer_refusal::{SealRefusalCheckParams, verify_seal_refusal_and_recovery};
use super::contract_traits::{
    candidate_subjects_for_context, deterministic_call_timestamp, deterministic_idempotency_key,
    deterministic_pairwise_session_key, disallowed_erasure_reason_for_purpose,
    fallback_subject_for_declaration, increment_consumer_cases, plan_params_for_context,
    single_use_subject_for_target,
};
use super::interface::{
    AtRestCipherCallParams, AtRestConsumerContractCheck, AtRestConsumerContractDeps,
    AtRestConsumerContractError, AtRestConsumerContractParams, InternalConsumerUnitReturn,
};

pub(super) async fn run_unaccepted_variant_rejection(
    deps: &AtRestConsumerContractDeps,
    params: &AtRestConsumerContractParams,
    seed: [u8; 32],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalConsumerUnitReturn {
    let suite = params.declaration.supported_suite();
    let check = AtRestConsumerContractCheck::UnacceptedVariantRejection;

    // 1. MemoryOnly secret refusal on first accepted context form
    if let Some(&first_context) = params.declaration.accepted_context_forms().iter().next() {
        *step = step.saturating_add(1);
        let mem_secret_form = SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        };
        let mem_subject = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(mem_secret_form),
                secret_bytes: Some(vec![0x3A; AT_REST_AES_256_KEY_BYTES]),
            },
        ));
        let mem_plaintext_form = mem_subject.form_descriptor();
        let session_key = deterministic_pairwise_session_key(first_context, seed, *step);
        verify_seal_refusal_and_recovery(
            deps,
            SealRefusalCheckParams {
                identifier: params.identifier,
                check,
                plan_params: plan_params_for_context(
                    AtRestCipherOperation::Seal,
                    suite,
                    first_context,
                ),
                expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form: mem_plaintext_form,
                    context_form: first_context,
                    pairwise_session_key_form: session_key
                        .as_ref()
                        .map(SecretWrapper::form_descriptor),
                }),
                payload: AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: deterministic_call_timestamp(*step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                        AtRestSealInput {
                            subject: mem_subject,
                            context: build_at_rest_associated_data_context(
                                AtRestContextConstructorParamsOverrides {
                                    form_descriptor: Some(first_context),
                                    view: None,
                                },
                            ),
                            pairwise_session_key: session_key.clone(),
                        },
                    )),
                },
                plaintext_form: mem_plaintext_form,
                context_form: first_context,
                expected_staged: None,
                expected_session_key: session_key.as_ref(),
            },
        )
        .await?;
        increment_consumer_cases(cases_verified)?;
    }

    // 2. Reader-forbidden Root secret (HolderSeed) refusal
    let reader_context = AtRestContextFormDescriptor::HolderKeyringReaderEvm;
    *step = step.saturating_add(1);
    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let root_subject = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(seed_form),
            secret_bytes: Some(vec![0x4B; AT_REST_AES_256_KEY_BYTES]),
        },
    ));
    let root_plaintext_form = root_subject.form_descriptor();
    verify_seal_refusal_and_recovery(
        deps,
        SealRefusalCheckParams {
            identifier: params.identifier,
            check,
            plan_params: plan_params_for_context(
                AtRestCipherOperation::Seal,
                suite,
                reader_context,
            ),
            expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                plaintext_form: root_plaintext_form,
                context_form: reader_context,
                pairwise_session_key_form: None,
            }),
            payload: AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_call_timestamp(*step),
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                    AtRestSealInput {
                        subject: root_subject,
                        context: build_at_rest_associated_data_context(
                            AtRestContextConstructorParamsOverrides {
                                form_descriptor: Some(reader_context),
                                view: None,
                            },
                        ),
                        pairwise_session_key: None,
                    },
                )),
            },
            plaintext_form: root_plaintext_form,
            context_form: reader_context,
            expected_staged: None,
            expected_session_key: None,
        },
    )
    .await?;
    increment_consumer_cases(cases_verified)?;

    // 3. PairwiseReaderSync non-RecipientEnvelopeSecret refusal
    let pairwise_context = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
    *step = step.saturating_add(1);
    let non_env_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let non_env_subject = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(non_env_form),
            secret_bytes: Some(vec![0x5C; AT_REST_AES_256_KEY_BYTES]),
        },
    ));
    let non_env_plaintext_form = non_env_subject.form_descriptor();
    let pw_key = deterministic_pairwise_session_key(pairwise_context, seed, *step);
    verify_seal_refusal_and_recovery(
        deps,
        SealRefusalCheckParams {
            identifier: params.identifier,
            check,
            plan_params: plan_params_for_context(
                AtRestCipherOperation::Seal,
                suite,
                pairwise_context,
            ),
            expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                plaintext_form: non_env_plaintext_form,
                context_form: pairwise_context,
                pairwise_session_key_form: pw_key.as_ref().map(SecretWrapper::form_descriptor),
            }),
            payload: AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_call_timestamp(*step),
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                    AtRestSealInput {
                        subject: non_env_subject,
                        context: build_at_rest_associated_data_context(
                            AtRestContextConstructorParamsOverrides {
                                form_descriptor: Some(pairwise_context),
                                view: None,
                            },
                        ),
                        pairwise_session_key: pw_key.clone(),
                    },
                )),
            },
            plaintext_form: non_env_plaintext_form,
            context_form: pairwise_context,
            expected_staged: None,
            expected_session_key: pw_key.as_ref(),
        },
    )
    .await?;
    increment_consumer_cases(cases_verified)?;

    // 4. Declaration-excluded context form refusal (when declaration is narrower than canonical)
    if let Some(excluded_ctx) = AtRestContextFormDescriptor::ALL
        .into_iter()
        .find(|cf| !params.declaration.admits_context_form(*cf))
    {
        *step = step.saturating_add(1);
        let subj = match excluded_ctx.purpose() {
            AtRestCustodyPurpose::InFlightLease => {
                single_use_subject_for_target(AtRestPlaintextTargetKind::SingleUseBuffer, 0x6D)
            }
            AtRestCustodyPurpose::SettledOutcomeSlot
                if matches!(
                    excluded_ctx,
                    AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm
                        | AtRestContextFormDescriptor::SettledOutcomeSingleUsePq
                ) =>
            {
                single_use_subject_for_target(AtRestPlaintextTargetKind::SingleUseBuffer, 0x6D)
            }
            AtRestCustodyPurpose::PairwiseReaderSync => Some(AtRestCustodySubject::SecretBuffer(
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0x6D; AT_REST_AES_256_KEY_BYTES]),
                }),
            )),
            AtRestCustodyPurpose::HolderKeyring | AtRestCustodyPurpose::SettledOutcomeSlot => {
                Some(AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                        }),
                        secret_bytes: Some(vec![0x6D; AT_REST_AES_256_KEY_BYTES]),
                    },
                )))
            }
        };
        if let Some(subject) = subj {
            let pt_form = subject.form_descriptor();
            let key = deterministic_pairwise_session_key(excluded_ctx, seed, *step);
            verify_seal_refusal_and_recovery(
                deps,
                SealRefusalCheckParams {
                    identifier: params.identifier,
                    check,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        excluded_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: pt_form,
                        context_form: excluded_ctx,
                        pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                    }),
                    payload: AtRestCipherPayload {
                        idempotency_key: deterministic_idempotency_key(seed, *step),
                        call_started_at_unix_millis: deterministic_call_timestamp(*step),
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                            AtRestSealInput {
                                subject,
                                context: build_at_rest_associated_data_context(
                                    AtRestContextConstructorParamsOverrides {
                                        form_descriptor: Some(excluded_ctx),
                                        view: None,
                                    },
                                ),
                                pairwise_session_key: key.clone(),
                            },
                        )),
                    },
                    plaintext_form: pt_form,
                    context_form: excluded_ctx,
                    expected_staged: None,
                    expected_session_key: key.as_ref(),
                },
            )
            .await?;
            increment_consumer_cases(cases_verified)?;
        }
    }

    // 4b. Declaration-excluded plaintext target kind refusal (when declaration is narrower than canonical)
    'excluded_target: for &ctx_form in params.declaration.accepted_context_forms() {
        for candidate in
            candidate_subjects_for_context(ctx_form, params.declaration.max_plaintext_bytes(), 0x73)
        {
            let pt_form = candidate.form_descriptor();
            if params
                .declaration
                .admits_plaintext_target_kind(pt_form.target_kind())
            {
                continue;
            }
            if pt_form.validate_for_context_form(ctx_form).is_err() {
                continue;
            }
            *step = step.saturating_add(1);
            let key = deterministic_pairwise_session_key(ctx_form, seed, *step);
            verify_seal_refusal_and_recovery(
                deps,
                SealRefusalCheckParams {
                    identifier: params.identifier,
                    check,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        ctx_form,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: pt_form,
                        context_form: ctx_form,
                        pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                    }),
                    payload: AtRestCipherPayload {
                        idempotency_key: deterministic_idempotency_key(seed, *step),
                        call_started_at_unix_millis: deterministic_call_timestamp(*step),
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                            AtRestSealInput {
                                subject: candidate,
                                context: build_at_rest_associated_data_context(
                                    AtRestContextConstructorParamsOverrides {
                                        form_descriptor: Some(ctx_form),
                                        view: None,
                                    },
                                ),
                                pairwise_session_key: key.clone(),
                            },
                        )),
                    },
                    plaintext_form: pt_form,
                    context_form: ctx_form,
                    expected_staged: None,
                    expected_session_key: key.as_ref(),
                },
            )
            .await?;
            increment_consumer_cases(cases_verified)?;
            break 'excluded_target;
        }
    }

    // 5. Purpose-incompatible AtRestErasureReason refusal
    if let Some(&ctx_form) = params.declaration.accepted_context_forms().iter().next() {
        *step = step.saturating_add(1);
        let bad_reason = disallowed_erasure_reason_for_purpose(ctx_form.purpose());
        if let Some(sample_subj) =
            fallback_subject_for_declaration(&params.declaration, ctx_form, 0x7E)
        {
            let pt_form = sample_subj.form_descriptor();
            if let Ok(ct_form) = AtRestCiphertextFormDescriptor::resolve(suite, ctx_form, pt_form) {
                let ct =
                    build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides {
                        form_descriptor: Some(ct_form),
                        view: None,
                    });
                let result = call_at_rest_cipher(
                    &deps.call_deps,
                    AtRestCipherCallParams {
                        identifier: params.identifier,
                        plan_params: plan_params_for_context(
                            AtRestCipherOperation::Erase,
                            suite,
                            ctx_form,
                        ),
                        expected_input_slots: AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
                            ciphertext_form: ct_form,
                            context_form: ctx_form,
                            erasure_reason: bad_reason,
                        }),
                    },
                    AtRestCipherPayload {
                        idempotency_key: deterministic_idempotency_key(seed, *step),
                        call_started_at_unix_millis: deterministic_call_timestamp(*step),
                        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
                            AtRestEraseInput {
                                ciphertext: ct,
                                context: build_at_rest_associated_data_context(
                                    AtRestContextConstructorParamsOverrides {
                                        form_descriptor: Some(ctx_form),
                                        view: None,
                                    },
                                ),
                                erasure_reason: bad_reason,
                            },
                        )),
                    },
                )
                .await;
                match result {
                    Ok(_) => {
                        return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                            check,
                            operation: AtRestCipherOperation::Erase,
                        });
                    }
                    Err(err) => {
                        if err.disposition() != AtRestCipherDisposition::ValueRefusal {
                            return Err(AtRestConsumerContractError::WrongRefusalDisposition {
                                check,
                                actual_disposition: err.disposition(),
                            });
                        }
                    }
                }
                increment_consumer_cases(cases_verified)?;
            }
        }
    }

    Ok(())
}
