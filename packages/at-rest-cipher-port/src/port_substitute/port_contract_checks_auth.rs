//! Port-contract suites `FreshNonceDistinctness` and `AssociatedDataAndTagAuthentication` for [`super::port_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use subtle::ConstantTimeEq;

use crate::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    accept_at_rest_cipher_forms,
};
use crate::call::{AtRestCipherCallParams, call_at_rest_cipher};
use crate::declaration::{
    AES_256_GCM_NONCE_BYTES, AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext,
    AtRestCipherOperation, AtRestCiphertextConstructorParams, AtRestCiphertextProduct,
    AtRestCiphertextReceiptParams, AtRestComputedOutputForms, AtRestContextConstructorParams,
    AtRestContextFormDescriptor, AtRestContextReceiptParams, AtRestContextView,
    AtRestCorruptedContextOverrides, AtRestInputSlotForms, AtRestOpenInputSlots,
    AtRestSealInputSlots, BYTES64_IDENTIFIER_BYTES,
    build_corrupted_at_rest_associated_data_context,
};
use crate::error::AtRestCipherDisposition;
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestOpenInput, AtRestSealInput,
};

use super::interface::{
    AtRestPortContractCheck, AtRestPortContractDeps, AtRestPortContractError,
    AtRestPortContractParams, InternalPortContractContextReturn, InternalPortContractUnitReturn,
};
use super::port_contract_helpers::{
    admitted_subject_for_context, build_context, checked_increment, deterministic_idempotency_key,
    deterministic_pairwise_key, deterministic_timestamp, plan_for_context,
    verify_completed_timestamp,
};

pub(super) async fn run_fresh_nonce_distinctness(
    deps: &AtRestPortContractDeps,
    params: &AtRestPortContractParams,
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalPortContractUnitReturn {
    let check = AtRestPortContractCheck::FreshNonceDistinctness;
    let suite = params.declaration.supported_suite();
    let repeats = usize::try_from(params.cases_per_form).unwrap_or(1).max(2);
    let mut seen_nonces: BTreeSet<[u8; AES_256_GCM_NONCE_BYTES]> = BTreeSet::new();
    let mut seen_custody_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]> = BTreeSet::new();

    for &context_form in params.declaration.accepted_context_forms() {
        let context = build_context(context_form);
        for _ in 0..repeats {
            let Some(subject) =
                admitted_subject_for_context(&params.declaration, context_form, 0x3A)
            else {
                continue;
            };
            *step = step.saturating_add(1);
            let started_at = deterministic_timestamp(*step);
            let key = deterministic_pairwise_key(context_form, seed, *step, 0xA5);
            let plaintext_form = subject.form_descriptor();
            let seal_plan = plan_for_context(AtRestCipherOperation::Seal, suite, context_form);
            let seal_slots = AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                plaintext_form,
                context_form,
                pairwise_session_key_form: key.as_ref().map(SecretWrapper::form_descriptor),
            });
            let computed = accept_at_rest_cipher_forms(
                &AtRestCipherAcceptanceDeps,
                AtRestCipherAcceptanceParams {
                    declaration: params.declaration.clone(),
                    plan_params: seal_plan,
                },
                AtRestCipherAcceptancePayload {
                    input_slot_forms: seal_slots,
                },
            )
            .map_err(AtRestPortContractError::Composition)?;
            let AtRestComputedOutputForms::SealedCiphertext { ciphertext_form } = computed else {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Seal,
                });
            };

            let out = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: seal_plan,
                    expected_input_slots: seal_slots,
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(seed, *step),
                    call_started_at_unix_millis: started_at,
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                        AtRestSealInput {
                            subject,
                            context: context.clone(),
                            pairwise_session_key: key,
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
            verify_completed_timestamp(
                check,
                AtRestCipherOperation::Seal,
                started_at,
                sealed.completed_at_unix_millis,
            )?;
            let view = sealed
                .ciphertext
                .decode_receipt(AtRestCiphertextReceiptParams {
                    accepted_form: ciphertext_form,
                })
                .map_err(AtRestPortContractError::Declaration)?;
            if !seen_nonces.insert(view.nonce)
                || !seen_custody_ids.insert(view.ciphertext_custody_id)
            {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Seal,
                });
            }
            checked_increment(cases_verified, 1)?;
        }
    }
    Ok(())
}

fn mutate_valid_context(
    context_form: AtRestContextFormDescriptor,
    valid_ctx: &AtRestAssociatedDataContext,
) -> InternalPortContractContextReturn {
    let mut view = valid_ctx
        .decode_receipt(AtRestContextReceiptParams {
            accepted_form: context_form,
        })
        .map_err(AtRestPortContractError::Declaration)?;
    match &mut view {
        AtRestContextView::HolderKeyring(v) => {
            v.keyring_blob_version = if v.keyring_blob_version == 1 { 2 } else { 1 };
        }
        AtRestContextView::InFlightLease(v) => {
            v.custody_slot_index = if v.custody_slot_index == 0 { 1 } else { 0 };
        }
        AtRestContextView::SettledOutcomeSlot(v) => {
            v.slot_index = if v.slot_index == 0 { 1 } else { 0 };
        }
        AtRestContextView::PairwiseReaderSync(v) => {
            v.pairing_transcript_digest[0] ^= 0xFF;
            if v.pairing_transcript_digest.iter().all(|b| *b == 0) {
                v.pairing_transcript_digest[0] = 1;
            }
        }
    }
    AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: context_form,
        view,
    })
    .map_err(AtRestPortContractError::Declaration)
}

struct OpenRefusalCheckInput {
    context_form: AtRestContextFormDescriptor,
    ciphertext: AtRestCiphertextProduct,
    context: AtRestAssociatedDataContext,
    key: Option<SecretWrapper>,
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
}

async fn assert_open_value_refusal(
    deps: &AtRestPortContractDeps,
    params: &AtRestPortContractParams,
    input: OpenRefusalCheckInput,
    step: &mut u64,
) -> InternalPortContractUnitReturn {
    let OpenRefusalCheckInput {
        context_form,
        ciphertext,
        context,
        key,
        seed,
    } = input;
    let check = AtRestPortContractCheck::AssociatedDataAndTagAuthentication;
    *step = step.saturating_add(1);
    let ct_form = ciphertext.form_descriptor();
    let expected_key_clone = key.clone();
    let result = call_at_rest_cipher(
        &deps.call_deps,
        AtRestCipherCallParams {
            identifier: params.identifier,
            plan_params: plan_for_context(
                AtRestCipherOperation::Open,
                params.declaration.supported_suite(),
                context_form,
            ),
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
                    ciphertext,
                    context,
                    pairwise_session_key: key,
                },
            )),
        },
    )
    .await;
    let err = match result {
        Ok(_) => {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Open,
            });
        }
        Err(err) => err,
    };
    if err.disposition() != AtRestCipherDisposition::ValueRefusal {
        return Err(AtRestPortContractError::ViolationDetected {
            check,
            operation: AtRestCipherOperation::Open,
        });
    }
    if let Some(expected_key) = expected_key_clone {
        let recovered_ok = err
            .into_unconsumed_input()
            .and_then(|r| r.into_parts().pairwise_session_key)
            .as_ref()
            .is_some_and(|actual| bool::from(actual.ct_eq(&expected_key)));
        if !recovered_ok {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Open,
            });
        }
    }
    Ok(())
}

pub(super) async fn run_aad_and_tag_authentication(
    deps: &AtRestPortContractDeps,
    params: &AtRestPortContractParams,
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalPortContractUnitReturn {
    let check = AtRestPortContractCheck::AssociatedDataAndTagAuthentication;
    let suite = params.declaration.supported_suite();

    for &context_form in params.declaration.accepted_context_forms() {
        let Some(subject) = admitted_subject_for_context(&params.declaration, context_form, 0x4C)
        else {
            continue;
        };
        *step = step.saturating_add(1);
        let started_at = deterministic_timestamp(*step);
        let valid_ctx = build_context(context_form);
        let key = deterministic_pairwise_key(context_form, seed, *step, 0x55);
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
                call_started_at_unix_millis: started_at,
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
        verify_completed_timestamp(
            check,
            AtRestCipherOperation::Seal,
            started_at,
            sealed.completed_at_unix_millis,
        )?;
        let ct_form = sealed.ciphertext.form_descriptor();
        let base_view = sealed
            .ciphertext
            .decode_receipt(AtRestCiphertextReceiptParams {
                accepted_form: ct_form,
            })
            .map_err(AtRestPortContractError::Declaration)?;

        // 1. Tampered tag byte
        let mut tag_view = base_view.clone();
        if let Some(last) = tag_view.ciphertext_and_tag.last_mut() {
            *last ^= 0xFF;
        }
        if tag_view.ciphertext_and_tag.iter().all(|b| *b == 0)
            && let Some(last) = tag_view.ciphertext_and_tag.last_mut()
        {
            *last = 1;
        }
        let tampered_tag_ct = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
            form_descriptor: ct_form,
            view: tag_view,
        })
        .map_err(AtRestPortContractError::Declaration)?;
        assert_open_value_refusal(
            deps,
            params,
            OpenRefusalCheckInput {
                context_form,
                ciphertext: tampered_tag_ct,
                context: valid_ctx.clone(),
                key: key.clone(),
                seed,
            },
            step,
        )
        .await?;
        checked_increment(cases_verified, 1)?;

        // 2. Tampered nonce byte
        let mut nonce_view = base_view;
        nonce_view.nonce[0] ^= 0xFF;
        if nonce_view.nonce == [0_u8; AES_256_GCM_NONCE_BYTES] {
            nonce_view.nonce[0] = 1;
        }
        let tampered_nonce_ct =
            AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
                form_descriptor: ct_form,
                view: nonce_view,
            })
            .map_err(AtRestPortContractError::Declaration)?;
        assert_open_value_refusal(
            deps,
            params,
            OpenRefusalCheckInput {
                context_form,
                ciphertext: tampered_nonce_ct,
                context: valid_ctx.clone(),
                key: key.clone(),
                seed,
            },
            step,
        )
        .await?;
        checked_increment(cases_verified, 1)?;

        // 3. Altered valid AAD context
        let alt_ctx = mutate_valid_context(context_form, &valid_ctx)?;
        assert_open_value_refusal(
            deps,
            params,
            OpenRefusalCheckInput {
                context_form,
                ciphertext: sealed.ciphertext.clone(),
                context: alt_ctx,
                key: key.clone(),
                seed,
            },
            step,
        )
        .await?;
        checked_increment(cases_verified, 1)?;

        // 4. Corrupted raw AAD context via build_corrupted_at_rest_associated_data_context
        let corrupt_ctx =
            build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
                form_descriptor: Some(context_form),
                corrupted_encoding: Some(vec![0x01_u8, 0xFF_u8]),
            });
        assert_open_value_refusal(
            deps,
            params,
            OpenRefusalCheckInput {
                context_form,
                ciphertext: sealed.ciphertext.clone(),
                context: corrupt_ctx,
                key: key.clone(),
                seed,
            },
            step,
        )
        .await?;
        checked_increment(cases_verified, 1)?;

        // 5. Wrong pairwise session key on PairwiseReaderSync contexts
        if key.is_some() {
            let wrong_key = deterministic_pairwise_key(context_form, seed, *step, 0xAA);
            assert_open_value_refusal(
                deps,
                params,
                OpenRefusalCheckInput {
                    context_form,
                    ciphertext: sealed.ciphertext,
                    context: valid_ctx,
                    key: wrong_key,
                    seed,
                },
                step,
            )
            .await?;
            checked_increment(cases_verified, 1)?;
        }
    }
    Ok(())
}
