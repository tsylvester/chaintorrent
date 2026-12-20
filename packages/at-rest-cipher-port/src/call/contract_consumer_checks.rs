//! Consumer-contract `DeclaredBoundaryEnforcement` verification suite for [`super`].

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherPlanParams, AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor,
    AtRestContextView, AtRestCorruptedContextOverrides, AtRestCustodySubject, AtRestInputSlotForms,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, AtRestSealInputSlots,
    HolderKeyringContextViewOverrides, MAX_AT_REST_PLAINTEXT_BYTES,
    MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES, MAX_SETTLED_OUTPUT_SLOTS,
    MIN_AT_REST_PLAINTEXT_BYTES, MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    SettledOutcomeSlotContextViewOverrides, build_at_rest_associated_data_context,
    build_corrupted_at_rest_associated_data_context, build_holder_keyring_context_view,
    build_settled_outcome_slot_context_view,
};
use crate::error::AtRestCipherDisposition;
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestSealInput,
};

use super::call_at_rest_cipher;
use super::contract_traits::{
    deterministic_call_timestamp, deterministic_idempotency_key,
    deterministic_pairwise_session_key, fallback_subject_for_declaration, increment_consumer_cases,
    plan_params_for_context,
};
use super::interface::{
    AtRestCipherCallParams, AtRestConsumerContractCheck, AtRestConsumerContractDeps,
    AtRestConsumerContractError, AtRestConsumerContractParams, InternalConsumerUnitReturn,
};

struct BoundaryRefusalCheckParams {
    identifier: AtRestCipherIdentifier,
    context_form: AtRestContextFormDescriptor,
    attempted_bytes: usize,
    plan_params: AtRestCipherPlanParams,
    expected_input_slots: AtRestInputSlotForms,
    payload: AtRestCipherPayload,
}

fn build_seal_payload(
    seed: [u8; 32],
    step: u64,
    call_started_at_unix_millis: u64,
    subject: AtRestCustodySubject,
    context: crate::declaration::AtRestAssociatedDataContext,
    pairwise_session_key: Option<SecretWrapper>,
) -> AtRestCipherPayload {
    AtRestCipherPayload {
        idempotency_key: deterministic_idempotency_key(seed, step),
        call_started_at_unix_millis,
        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(AtRestSealInput {
            subject,
            context,
            pairwise_session_key,
        })),
    }
}

fn default_context(
    context_form: AtRestContextFormDescriptor,
) -> crate::declaration::AtRestAssociatedDataContext {
    build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(context_form),
        view: None,
    })
}

async fn verify_boundary_refusal(
    deps: &AtRestConsumerContractDeps,
    params: BoundaryRefusalCheckParams,
) -> InternalConsumerUnitReturn {
    let result = call_at_rest_cipher(
        &deps.call_deps,
        AtRestCipherCallParams {
            identifier: params.identifier,
            plan_params: params.plan_params,
            expected_input_slots: params.expected_input_slots,
        },
        params.payload,
    )
    .await;
    match result {
        Ok(_) => Err(AtRestConsumerContractError::BoundaryViolationAdmitted {
            context_form: params.context_form,
            attempted_bytes: params.attempted_bytes,
        }),
        Err(err) => {
            if err.disposition() != AtRestCipherDisposition::ValueRefusal {
                return Err(AtRestConsumerContractError::WrongRefusalDisposition {
                    check: AtRestConsumerContractCheck::DeclaredBoundaryEnforcement,
                    actual_disposition: err.disposition(),
                });
            }
            Ok(())
        }
    }
}

pub(super) async fn run_declared_boundary_enforcement(
    deps: &AtRestConsumerContractDeps,
    params: &AtRestConsumerContractParams,
    seed: [u8; 32],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalConsumerUnitReturn {
    let suite = params.declaration.supported_suite();
    let check = AtRestConsumerContractCheck::DeclaredBoundaryEnforcement;

    // 1. Exact 1B and max_plaintext_bytes on HolderKeyringRootEvm (when admitted)
    let keyring_ctx = AtRestContextFormDescriptor::HolderKeyringRootEvm;
    if params.declaration.admits_context_form(keyring_ctx)
        && params
            .declaration
            .admits_plaintext_target_kind(AtRestPlaintextTargetKind::SecretBuffer)
    {
        for len in [
            MIN_AT_REST_PLAINTEXT_BYTES,
            params.declaration.max_plaintext_bytes(),
        ] {
            *step = step.saturating_add(1);
            let secret_form = SecretFormDescriptor::WrappingKey {
                declared_byte_length: len,
            };
            let subject = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(vec![0x33; len]),
                },
            ));
            let ctx =
                build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
                    form_descriptor: Some(keyring_ctx),
                    view: Some(AtRestContextView::HolderKeyring(
                        build_holder_keyring_context_view(HolderKeyringContextViewOverrides {
                            keyring_blob_version: Some(1),
                            ..Default::default()
                        }),
                    )),
                });
            let plaintext_form = subject.form_descriptor();
            let _ = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        keyring_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form,
                        context_form: keyring_ctx,
                        pairwise_session_key_form: None,
                    }),
                },
                build_seal_payload(seed, *step, MIN_ISSUED_AT_UNIX_MILLIS, subject, ctx, None),
            )
            .await
            .map_err(|err| AtRestConsumerContractError::AcceptedCaseFailed {
                check,
                source: Box::new(err),
            })?;
            increment_consumer_cases(cases_verified)?;
        }

        for bad_len in [
            0_usize,
            params.declaration.max_plaintext_bytes().saturating_add(1),
        ] {
            *step = step.saturating_add(1);
            let actual_len = if bad_len > 0 && bad_len <= MAX_AT_REST_PLAINTEXT_BYTES {
                bad_len
            } else {
                MIN_AT_REST_PLAINTEXT_BYTES
            };
            let dummy_subject = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: actual_len,
                    }),
                    secret_bytes: Some(vec![0x44; actual_len]),
                },
            ));
            verify_boundary_refusal(
                deps,
                BoundaryRefusalCheckParams {
                    identifier: params.identifier,
                    context_form: keyring_ctx,
                    attempted_bytes: bad_len,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        keyring_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                            secret_form: SecretFormDescriptor::WrappingKey {
                                declared_byte_length: bad_len,
                            },
                        },
                        context_form: keyring_ctx,
                        pairwise_session_key_form: None,
                    }),
                    payload: build_seal_payload(
                        seed,
                        *step,
                        deterministic_call_timestamp(*step),
                        dummy_subject,
                        default_context(keyring_ctx),
                        None,
                    ),
                },
            )
            .await?;
            increment_consumer_cases(cases_verified)?;
        }

        // Out-of-bounds keyring_blob_version == 0
        *step = step.saturating_add(1);
        let mut raw_keyring = default_context(keyring_ctx).raw_encoding_bytes().to_vec();
        if let Some(ver_start) = raw_keyring.len().checked_sub(4) {
            raw_keyring[ver_start..].fill(0_u8);
        }
        let zero_ver_ctx =
            build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
                form_descriptor: Some(keyring_ctx),
                corrupted_encoding: Some(raw_keyring),
            });
        if let Some(subj) = fallback_subject_for_declaration(&params.declaration, keyring_ctx, 0x55)
        {
            let pt_form = subj.form_descriptor();
            verify_boundary_refusal(
                deps,
                BoundaryRefusalCheckParams {
                    identifier: params.identifier,
                    context_form: keyring_ctx,
                    attempted_bytes: 0,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        keyring_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: pt_form,
                        context_form: keyring_ctx,
                        pairwise_session_key_form: None,
                    }),
                    payload: build_seal_payload(
                        seed,
                        *step,
                        deterministic_call_timestamp(*step),
                        subj,
                        zero_ver_ctx,
                        None,
                    ),
                },
            )
            .await?;
            increment_consumer_cases(cases_verified)?;
        }
    }

    // 2. Pairwise bounds (16B, min(262_128B, max_plaintext_bytes) admitted; out-of-bounds neighbors and 31B/33B session keys refused)
    let pw_ctx = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
    let effective_pw_max =
        MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES.min(params.declaration.max_plaintext_bytes());
    if params.declaration.admits_context_form(pw_ctx)
        && params
            .declaration
            .admits_plaintext_target_kind(AtRestPlaintextTargetKind::SecretBuffer)
        && effective_pw_max >= MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
    {
        for pw_len in [MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES, effective_pw_max] {
            *step = step.saturating_add(1);
            let subject = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                        declared_byte_length: pw_len,
                    }),
                    secret_bytes: Some(vec![0x66; pw_len]),
                },
            ));
            let key = deterministic_pairwise_session_key(pw_ctx, seed, *step);
            let _ = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        pw_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: subject.form_descriptor(),
                        context_form: pw_ctx,
                        pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                    }),
                },
                build_seal_payload(
                    seed,
                    *step,
                    deterministic_call_timestamp(*step),
                    subject,
                    default_context(pw_ctx),
                    key,
                ),
            )
            .await
            .map_err(|err| AtRestConsumerContractError::AcceptedCaseFailed {
                check,
                source: Box::new(err),
            })?;
            increment_consumer_cases(cases_verified)?;
        }

        for bad_pw_len in [
            MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES.saturating_sub(1),
            effective_pw_max.saturating_add(1),
        ] {
            *step = step.saturating_add(1);
            let subject = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                        declared_byte_length: bad_pw_len,
                    }),
                    secret_bytes: Some(vec![0x77; bad_pw_len]),
                },
            ));
            let key = deterministic_pairwise_session_key(pw_ctx, seed, *step);
            verify_boundary_refusal(
                deps,
                BoundaryRefusalCheckParams {
                    identifier: params.identifier,
                    context_form: pw_ctx,
                    attempted_bytes: bad_pw_len,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        pw_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: subject.form_descriptor(),
                        context_form: pw_ctx,
                        pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                    }),
                    payload: build_seal_payload(
                        seed,
                        *step,
                        deterministic_call_timestamp(*step),
                        subject,
                        default_context(pw_ctx),
                        key,
                    ),
                },
            )
            .await?;
            increment_consumer_cases(cases_verified)?;
        }

        for bad_key_len in [
            AT_REST_AES_256_KEY_BYTES.saturating_sub(1),
            AT_REST_AES_256_KEY_BYTES.saturating_add(1),
        ] {
            *step = step.saturating_add(1);
            let bad_key_form = SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: bad_key_len,
            };
            let bad_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(bad_key_form),
                secret_bytes: Some(vec![0x88; bad_key_len]),
            });
            let Some(subject) = fallback_subject_for_declaration(&params.declaration, pw_ctx, 0x89)
            else {
                continue;
            };
            verify_boundary_refusal(
                deps,
                BoundaryRefusalCheckParams {
                    identifier: params.identifier,
                    context_form: pw_ctx,
                    attempted_bytes: bad_key_len,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        pw_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: subject.form_descriptor(),
                        context_form: pw_ctx,
                        pairwise_session_key_form: Some(bad_key_form),
                    }),
                    payload: build_seal_payload(
                        seed,
                        *step,
                        deterministic_call_timestamp(*step),
                        subject,
                        default_context(pw_ctx),
                        Some(bad_key),
                    ),
                },
            )
            .await?;
            increment_consumer_cases(cases_verified)?;
        }
    }

    // 3. SettledOutcomeSlot slot_index bounds (0 and 15 admitted; 16 refused)
    let slot_ctx = AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm;
    if params.declaration.admits_context_form(slot_ctx)
        && let Some(sample_subj) =
            fallback_subject_for_declaration(&params.declaration, slot_ctx, 0x91)
    {
        let pt_form = sample_subj.form_descriptor();
        for slot_index in [0_u16, 15_u16] {
            *step = step.saturating_add(1);
            let Some(subject) =
                fallback_subject_for_declaration(&params.declaration, slot_ctx, 0x92)
            else {
                continue;
            };
            let ctx =
                build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
                    form_descriptor: Some(slot_ctx),
                    view: Some(AtRestContextView::SettledOutcomeSlot(
                        build_settled_outcome_slot_context_view(
                            SettledOutcomeSlotContextViewOverrides {
                                slot_index: Some(slot_index),
                                ..Default::default()
                            },
                        ),
                    )),
                });
            let _ = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: plan_params_for_context(
                        AtRestCipherOperation::Seal,
                        suite,
                        slot_ctx,
                    ),
                    expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                        plaintext_form: pt_form,
                        context_form: slot_ctx,
                        pairwise_session_key_form: None,
                    }),
                },
                build_seal_payload(
                    seed,
                    *step,
                    deterministic_call_timestamp(*step),
                    subject,
                    ctx,
                    None,
                ),
            )
            .await
            .map_err(|err| AtRestConsumerContractError::AcceptedCaseFailed {
                check,
                source: Box::new(err),
            })?;
            increment_consumer_cases(cases_verified)?;
        }

        *step = step.saturating_add(1);
        let mut raw_slot = default_context(slot_ctx).raw_encoding_bytes().to_vec();
        let bad_slot = u16::try_from(MAX_SETTLED_OUTPUT_SLOTS).unwrap_or(16);
        if let Some(slot_start) = raw_slot.len().checked_sub(2) {
            raw_slot[slot_start..].copy_from_slice(&bad_slot.to_be_bytes());
        }
        let bad_slot_ctx =
            build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
                form_descriptor: Some(slot_ctx),
                corrupted_encoding: Some(raw_slot),
            });
        verify_boundary_refusal(
            deps,
            BoundaryRefusalCheckParams {
                identifier: params.identifier,
                context_form: slot_ctx,
                attempted_bytes: MAX_SETTLED_OUTPUT_SLOTS,
                plan_params: plan_params_for_context(AtRestCipherOperation::Seal, suite, slot_ctx),
                expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form: pt_form,
                    context_form: slot_ctx,
                    pairwise_session_key_form: None,
                }),
                payload: build_seal_payload(
                    seed,
                    *step,
                    deterministic_call_timestamp(*step),
                    sample_subj,
                    bad_slot_ctx,
                    None,
                ),
            },
        )
        .await?;
        increment_consumer_cases(cases_verified)?;
    }

    // 4. call_started_at_unix_millis == 0 refused on ClockTimestamp
    if let Some(&first_ctx) = params.declaration.accepted_context_forms().iter().next()
        && let Some(subject) =
            fallback_subject_for_declaration(&params.declaration, first_ctx, 0x95)
    {
        *step = step.saturating_add(1);
        let pt_form = subject.form_descriptor();
        let key = deterministic_pairwise_session_key(first_ctx, seed, *step);
        verify_boundary_refusal(
            deps,
            BoundaryRefusalCheckParams {
                identifier: params.identifier,
                context_form: first_ctx,
                attempted_bytes: 0,
                plan_params: plan_params_for_context(AtRestCipherOperation::Seal, suite, first_ctx),
                expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form: pt_form,
                    context_form: first_ctx,
                    pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
                }),
                payload: build_seal_payload(
                    seed,
                    *step,
                    0,
                    subject,
                    default_context(first_ctx),
                    key,
                ),
            },
        )
        .await?;
        increment_consumer_cases(cases_verified)?;
    }

    Ok(())
}
