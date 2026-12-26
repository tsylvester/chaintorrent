//! Reusable four-slot producer-contract test runner [`run_at_rest_cipher_producer_contract`] for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use subtle::ConstantTimeEq;

use crate::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    accept_at_rest_cipher_forms,
};
use crate::declaration::{
    AtRestCipherOperation, AtRestCiphertextReceiptParams, AtRestComputedOutputForms,
    AtRestEraseInputSlots, AtRestErasureReceiptReceiptParams, AtRestInputSlotForms,
    AtRestOpenInputSlots, AtRestSealInputSlots, StageCustodyPlaintextParams,
    arb_admitted_custody_subject_for_context_form, arb_at_rest_associated_data_context_for_form,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestEraseInput, AtRestOpenInput, AtRestSealInput,
};

use super::call_at_rest_cipher;
use super::contract_traits::{
    admitted_erasure_reason_for_purpose, deterministic_call_timestamp,
    deterministic_idempotency_key, deterministic_pairwise_session_key,
    fallback_subject_for_declaration, increment_producer_cases, plan_params_for_context,
    subject_admitted_by_declaration,
};
use super::interface::{
    AcceptedContractSample, AtRestCipherCallParams, AtRestProducerContractCheck,
    AtRestProducerContractDeps, AtRestProducerContractError, AtRestProducerContractFuture,
    AtRestProducerContractParams, AtRestProducerContractPayload,
    AtRestProducerContractSuccessReturn,
};

/// Executes the reusable `at-rest-cipher-port` producer contract runner over injected [`AtRestProducerContractDeps`] (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS
/// // Contract: run_at_rest_cipher_producer_contract fails closed with ZeroCasesPerForm when cases_per_form == 0.
/// // Arrange: empty call bindings wrapped in AtRestProducerContractDeps and params with cases_per_form == 0.
/// // Act: invoke run_at_rest_cipher_producer_contract and poll the returned sendable future.
/// // Assert: returns Err(AtRestProducerContractError::ZeroCasesPerForm).
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use at_rest_cipher_port::call::{
///     AtRestProducerContractError, AtRestProducerContractParamsOverrides,
///     build_at_rest_cipher_call_deps, build_at_rest_producer_contract_deps,
///     build_at_rest_producer_contract_params, build_at_rest_producer_contract_payload,
///     run_at_rest_cipher_producer_contract,
/// };
///
/// // Arrange
/// let deps = build_at_rest_producer_contract_deps(
///     build_at_rest_cipher_call_deps(BTreeMap::new(), Default::default()),
///     Default::default(),
/// );
/// let params = build_at_rest_producer_contract_params(AtRestProducerContractParamsOverrides {
///     cases_per_form: Some(0),
///     ..Default::default()
/// });
/// let payload = build_at_rest_producer_contract_payload(Default::default());
///
/// // Act
/// let mut fut = run_at_rest_cipher_producer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(result) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     panic!("expected ready ZeroCasesPerForm refusal");
/// };
///
/// // Assert
/// assert_eq!(result, Err(AtRestProducerContractError::ZeroCasesPerForm));
/// ```
pub fn run_at_rest_cipher_producer_contract<'a>(
    deps: &'a AtRestProducerContractDeps,
    params: AtRestProducerContractParams,
    payload: AtRestProducerContractPayload,
) -> AtRestProducerContractFuture<'a> {
    Box::pin(async move {
        if params.cases_per_form == 0 {
            return Err(AtRestProducerContractError::ZeroCasesPerForm);
        }
        if params.declaration.member_identifier() != params.identifier {
            return Err(AtRestProducerContractError::IdentifierDisagreement {
                runner_identifier: params.identifier,
                declaration_identifier: params.declaration.member_identifier(),
            });
        }

        let mut samples = Vec::new();
        {
            let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &payload.seed);
            let mut runner = TestRunner::new_with_rng(Config::default(), rng);
            let accepted_contexts: Vec<_> = params
                .declaration
                .accepted_context_forms()
                .iter()
                .copied()
                .collect();
            for context_form in accepted_contexts {
                let ctx_strategy = arb_at_rest_associated_data_context_for_form(context_form);
                let subj_strategy = arb_admitted_custody_subject_for_context_form(context_form);
                for case_idx in 0..params.cases_per_form {
                    let context = match ctx_strategy.new_tree(&mut runner) {
                        Ok(tree) => tree.current(),
                        Err(_) => continue,
                    };
                    let generated_subject = match subj_strategy.new_tree(&mut runner) {
                        Ok(tree) => tree.current(),
                        Err(_) => continue,
                    };
                    let subject = if subject_admitted_by_declaration(
                        &params.declaration,
                        &generated_subject,
                        context_form,
                    ) {
                        generated_subject
                    } else {
                        let fill =
                            u8::try_from(case_idx.rem_euclid(250).saturating_add(1)).unwrap_or(1);
                        let Some(fallback) = fallback_subject_for_declaration(
                            &params.declaration,
                            context_form,
                            fill,
                        ) else {
                            continue;
                        };
                        fallback
                    };
                    samples.push(AcceptedContractSample {
                        context_form,
                        context,
                        subject,
                    });
                }
            }
        }

        let suite = params.declaration.supported_suite();
        let mut cases_verified = 0_usize;
        let mut step = 0_u64;

        for AcceptedContractSample {
            context_form,
            context,
            subject,
        } in samples
        {
            step = step.saturating_add(1);

            let plaintext_form = subject.form_descriptor();
            let original_staged = subject
                .stage_custody_plaintext(StageCustodyPlaintextParams {
                    expected_plaintext_form: plaintext_form,
                    context_form,
                })
                .map_err(AtRestProducerContractError::Declaration)?;

            let session_key = deterministic_pairwise_session_key(context_form, payload.seed, step);
            let session_key_form = session_key.as_ref().map(SecretWrapper::form_descriptor);

            // 1. Seal conformance
            let seal_plan =
                plan_params_for_context(AtRestCipherOperation::Seal, suite, context_form);
            let seal_slots = AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                plaintext_form,
                context_form,
                pairwise_session_key_form: session_key_form,
            });
            let computed_seal = accept_at_rest_cipher_forms(
                &AtRestCipherAcceptanceDeps,
                AtRestCipherAcceptanceParams {
                    declaration: params.declaration.clone(),
                    plan_params: seal_plan,
                },
                AtRestCipherAcceptancePayload {
                    input_slot_forms: seal_slots,
                },
            )
            .map_err(AtRestProducerContractError::Composition)?;
            let AtRestComputedOutputForms::SealedCiphertext { ciphertext_form } = computed_seal
            else {
                return Err(AtRestProducerContractError::UnexpectedOutputVariant {
                    check: AtRestProducerContractCheck::SealedCiphertextConformance,
                    expected_operation: AtRestCipherOperation::Seal,
                });
            };

            let seal_output = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: seal_plan,
                    expected_input_slots: seal_slots,
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(payload.seed, step),
                    call_started_at_unix_millis: deterministic_call_timestamp(step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                        AtRestSealInput {
                            subject,
                            context: context.clone(),
                            pairwise_session_key: session_key.clone(),
                        },
                    )),
                },
            )
            .await
            .map_err(|err| AtRestProducerContractError::FamilyCall {
                check: AtRestProducerContractCheck::SealedCiphertextConformance,
                source: Box::new(err),
            })?;

            let AtRestCipherOutput::SealedCiphertext(sealed) = seal_output else {
                return Err(AtRestProducerContractError::UnexpectedOutputVariant {
                    check: AtRestProducerContractCheck::SealedCiphertextConformance,
                    expected_operation: AtRestCipherOperation::Seal,
                });
            };
            let _ = sealed
                .ciphertext
                .decode_receipt(AtRestCiphertextReceiptParams {
                    accepted_form: ciphertext_form,
                })
                .map_err(AtRestProducerContractError::Declaration)?;

            let expected_single_use = plaintext_form.is_single_use();
            let actual_commit_mode = sealed
                .single_use_commit_receipt
                .as_ref()
                .map(|receipt| receipt.commit_mode);
            let commit_ok = if expected_single_use {
                actual_commit_mode == Some(SingleUseCommitMode::DurableStoreCustody)
            } else {
                actual_commit_mode.is_none()
            };
            if !commit_ok {
                return Err(
                    AtRestProducerContractError::SingleUseCommitReceiptMismatch {
                        expected_single_use,
                        actual_commit_mode,
                    },
                );
            }
            increment_producer_cases(&mut cases_verified)?;

            // 2. Open round-trip conformance
            step = step.saturating_add(1);
            let open_plan =
                plan_params_for_context(AtRestCipherOperation::Open, suite, context_form);
            let open_slots = AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                ciphertext_form,
                context_form,
                pairwise_session_key_form: session_key_form,
            });
            let _ = accept_at_rest_cipher_forms(
                &AtRestCipherAcceptanceDeps,
                AtRestCipherAcceptanceParams {
                    declaration: params.declaration.clone(),
                    plan_params: open_plan,
                },
                AtRestCipherAcceptancePayload {
                    input_slot_forms: open_slots,
                },
            )
            .map_err(AtRestProducerContractError::Composition)?;

            let open_output = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: open_plan,
                    expected_input_slots: open_slots,
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(payload.seed, step),
                    call_started_at_unix_millis: deterministic_call_timestamp(step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                        AtRestOpenInput {
                            ciphertext: sealed.ciphertext.clone(),
                            context: context.clone(),
                            pairwise_session_key: session_key,
                        },
                    )),
                },
            )
            .await
            .map_err(|err| AtRestProducerContractError::FamilyCall {
                check: AtRestProducerContractCheck::OpenedPlaintextRoundTrip,
                source: Box::new(err),
            })?;

            let AtRestCipherOutput::OpenedPlaintext(opened) = open_output else {
                return Err(AtRestProducerContractError::UnexpectedOutputVariant {
                    check: AtRestProducerContractCheck::OpenedPlaintextRoundTrip,
                    expected_operation: AtRestCipherOperation::Open,
                });
            };
            let opened_staged = opened
                .subject
                .stage_custody_plaintext(StageCustodyPlaintextParams {
                    expected_plaintext_form: plaintext_form,
                    context_form,
                })
                .map_err(AtRestProducerContractError::Declaration)?;
            if !bool::from(opened_staged.ct_eq(&original_staged)) {
                return Err(AtRestProducerContractError::RoundTripSubjectMismatch {
                    context_form,
                    plaintext_form,
                });
            }
            increment_producer_cases(&mut cases_verified)?;

            // 3. Erase receipt zeroization conformance
            step = step.saturating_add(1);
            let erasure_reason = admitted_erasure_reason_for_purpose(context_form.purpose());
            let erase_plan =
                plan_params_for_context(AtRestCipherOperation::Erase, suite, context_form);
            let erase_slots = AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
                ciphertext_form,
                context_form,
                erasure_reason,
            });
            let computed_erase = accept_at_rest_cipher_forms(
                &AtRestCipherAcceptanceDeps,
                AtRestCipherAcceptanceParams {
                    declaration: params.declaration.clone(),
                    plan_params: erase_plan,
                },
                AtRestCipherAcceptancePayload {
                    input_slot_forms: erase_slots,
                },
            )
            .map_err(AtRestProducerContractError::Composition)?;
            let AtRestComputedOutputForms::ErasureConfirmed {
                erasure_receipt_form,
            } = computed_erase
            else {
                return Err(AtRestProducerContractError::UnexpectedOutputVariant {
                    check: AtRestProducerContractCheck::ErasureReceiptZeroization,
                    expected_operation: AtRestCipherOperation::Erase,
                });
            };

            let erase_output = call_at_rest_cipher(
                &deps.call_deps,
                AtRestCipherCallParams {
                    identifier: params.identifier,
                    plan_params: erase_plan,
                    expected_input_slots: erase_slots,
                },
                AtRestCipherPayload {
                    idempotency_key: deterministic_idempotency_key(payload.seed, step),
                    call_started_at_unix_millis: deterministic_call_timestamp(step),
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
                        AtRestEraseInput {
                            ciphertext: sealed.ciphertext,
                            context,
                            erasure_reason,
                        },
                    )),
                },
            )
            .await
            .map_err(|err| AtRestProducerContractError::FamilyCall {
                check: AtRestProducerContractCheck::ErasureReceiptZeroization,
                source: Box::new(err),
            })?;

            let AtRestCipherOutput::ErasureConfirmed(erased) = erase_output else {
                return Err(AtRestProducerContractError::UnexpectedOutputVariant {
                    check: AtRestProducerContractCheck::ErasureReceiptZeroization,
                    expected_operation: AtRestCipherOperation::Erase,
                });
            };
            let view = erased
                .erasure_receipt
                .decode_receipt(AtRestErasureReceiptReceiptParams {
                    accepted_form: erasure_receipt_form,
                })
                .map_err(AtRestProducerContractError::Declaration)?;
            if !view.key_material_zeroized || view.erasure_reason != erasure_reason {
                return Err(AtRestProducerContractError::UnexpectedOutputVariant {
                    check: AtRestProducerContractCheck::ErasureReceiptZeroization,
                    expected_operation: AtRestCipherOperation::Erase,
                });
            }
            increment_producer_cases(&mut cases_verified)?;
        }

        Ok(AtRestProducerContractSuccessReturn { cases_verified })
    })
}
