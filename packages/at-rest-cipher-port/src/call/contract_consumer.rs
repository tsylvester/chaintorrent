//! Reusable four-slot consumer-contract test runner [`run_at_rest_cipher_consumer_contract`] covering regression replay and accepted forms/relations.

use boundary_wrappers::secret_wrapper::SecretWrapper;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use subtle::ConstantTimeEq;

use crate::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    accept_at_rest_cipher_forms,
};
use crate::declaration::{
    AtRestCipherOperation, AtRestComputedOutputForms, AtRestCorruptedContextOverrides,
    AtRestEraseInputSlots, AtRestInputSlotForms, AtRestOpenInputSlots, AtRestSealInputSlots,
    StageCustodyPlaintextParams, arb_admitted_custody_subject_for_context_form,
    arb_at_rest_associated_data_context_for_form, build_corrupted_at_rest_associated_data_context,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestEraseInput, AtRestOpenInput, AtRestSealInput,
};

use super::call_at_rest_cipher;
use super::contract_consumer_checks::run_declared_boundary_enforcement;
use super::contract_consumer_malformed::run_malformed_input_value_refusal_recovery;
use super::contract_consumer_refusal::{SealRefusalCheckParams, verify_seal_refusal_and_recovery};
use super::contract_consumer_unaccepted::run_unaccepted_variant_rejection;
use super::contract_traits::{
    admitted_erasure_reason_for_purpose, deterministic_call_timestamp,
    deterministic_idempotency_key, deterministic_pairwise_session_key,
    fallback_subject_for_declaration, increment_consumer_cases, plan_params_for_context,
    subject_admitted_by_declaration,
};
use super::interface::{
    AcceptedContractSample, AtRestCipherCallParams, AtRestConsumerContractCheck,
    AtRestConsumerContractDeps, AtRestConsumerContractError, AtRestConsumerContractFuture,
    AtRestConsumerContractParams, AtRestConsumerContractPayload,
    AtRestConsumerContractSuccessReturn, AtRestConsumerRegressionCase, InternalConsumerUnitReturn,
};

async fn replay_regression_case(
    deps: &AtRestConsumerContractDeps,
    params: &AtRestConsumerContractParams,
    seed: [u8; 32],
    regression: &AtRestConsumerRegressionCase,
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalConsumerUnitReturn {
    *step = step.saturating_add(1);
    let context_form = regression.context_form;
    let corrupted_context =
        build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
            form_descriptor: Some(context_form),
            corrupted_encoding: Some(regression.corrupted_context_bytes.clone()),
        });
    let Some(subject) = fallback_subject_for_declaration(&params.declaration, context_form, 0x71)
    else {
        return Ok(());
    };
    let session_key = deterministic_pairwise_session_key(context_form, seed, *step);
    let plaintext_form = subject.form_descriptor();
    let expected_staged = subject
        .stage_custody_plaintext(StageCustodyPlaintextParams {
            expected_plaintext_form: plaintext_form,
            context_form,
        })
        .map_err(AtRestConsumerContractError::Declaration)?;

    verify_seal_refusal_and_recovery(
        deps,
        SealRefusalCheckParams {
            identifier: params.identifier,
            check: AtRestConsumerContractCheck::MalformedInputValueRefusalRecovery,
            plan_params: plan_params_for_context(
                AtRestCipherOperation::Seal,
                params.declaration.supported_suite(),
                context_form,
            ),
            expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                plaintext_form,
                context_form,
                pairwise_session_key_form: session_key.as_ref().map(SecretWrapper::form_descriptor),
            }),
            payload: AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_call_timestamp(*step),
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                    AtRestSealInput {
                        subject,
                        context: corrupted_context,
                        pairwise_session_key: session_key.clone(),
                    },
                )),
            },
            plaintext_form,
            context_form,
            expected_staged: Some(&expected_staged),
            expected_session_key: session_key.as_ref(),
        },
    )
    .await?;
    increment_consumer_cases(cases_verified)
}

fn generate_accepted_samples(
    params: &AtRestConsumerContractParams,
    seed: [u8; 32],
) -> Vec<AcceptedContractSample> {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let mut samples = Vec::new();
    for &context_form in params.declaration.accepted_context_forms() {
        let ctx_strategy = arb_at_rest_associated_data_context_for_form(context_form);
        let subj_strategy = arb_admitted_custody_subject_for_context_form(context_form);
        for case_idx in 0..params.cases_per_form {
            let context = match ctx_strategy.new_tree(&mut runner) {
                Ok(tree) => tree.current(),
                Err(_) => continue,
            };
            let candidate = match subj_strategy.new_tree(&mut runner) {
                Ok(tree) => tree.current(),
                Err(_) => continue,
            };
            let subject =
                if subject_admitted_by_declaration(&params.declaration, &candidate, context_form) {
                    candidate
                } else {
                    let fill =
                        u8::try_from(case_idx.rem_euclid(250).saturating_add(1)).unwrap_or(1);
                    let Some(fallback) =
                        fallback_subject_for_declaration(&params.declaration, context_form, fill)
                    else {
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
    samples
}

async fn run_accepted_forms_and_relations(
    deps: &AtRestConsumerContractDeps,
    params: &AtRestConsumerContractParams,
    seed: [u8; 32],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalConsumerUnitReturn {
    let suite = params.declaration.supported_suite();
    let samples = generate_accepted_samples(params, seed);

    for AcceptedContractSample {
        context_form,
        context,
        subject,
    } in samples
    {
        *step = step.saturating_add(1);

        let plaintext_form = subject.form_descriptor();
        let original_staged = subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: plaintext_form,
                context_form,
            })
            .map_err(AtRestConsumerContractError::Declaration)?;
        let session_key = deterministic_pairwise_session_key(context_form, seed, *step);
        let session_key_form = session_key.as_ref().map(SecretWrapper::form_descriptor);
        let seal_plan = plan_params_for_context(AtRestCipherOperation::Seal, suite, context_form);
        let seal_slots = AtRestInputSlotForms::Seal(AtRestSealInputSlots {
            plaintext_form,
            context_form,
            pairwise_session_key_form: session_key_form,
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
        .map_err(AtRestConsumerContractError::Composition)?;
        let AtRestComputedOutputForms::SealedCiphertext { ciphertext_form } = computed else {
            return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
                operation: AtRestCipherOperation::Seal,
            });
        };

        let seal_out = call_at_rest_cipher(
            &deps.call_deps,
            AtRestCipherCallParams {
                identifier: params.identifier,
                plan_params: seal_plan,
                expected_input_slots: seal_slots,
            },
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_call_timestamp(*step),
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
        .map_err(|err| AtRestConsumerContractError::AcceptedCaseFailed {
            check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
            source: Box::new(err),
        })?;
        let AtRestCipherOutput::SealedCiphertext(sealed) = seal_out else {
            return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
                operation: AtRestCipherOperation::Seal,
            });
        };

        *step = step.saturating_add(1);
        let open_plan = plan_params_for_context(AtRestCipherOperation::Open, suite, context_form);
        let open_slots = AtRestInputSlotForms::Open(AtRestOpenInputSlots {
            ciphertext_form,
            context_form,
            pairwise_session_key_form: session_key_form,
        });
        let open_out = call_at_rest_cipher(
            &deps.call_deps,
            AtRestCipherCallParams {
                identifier: params.identifier,
                plan_params: open_plan,
                expected_input_slots: open_slots,
            },
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_call_timestamp(*step),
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
        .map_err(|err| AtRestConsumerContractError::AcceptedCaseFailed {
            check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
            source: Box::new(err),
        })?;
        let AtRestCipherOutput::OpenedPlaintext(opened) = open_out else {
            return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
                operation: AtRestCipherOperation::Open,
            });
        };
        let opened_staged = opened
            .subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: plaintext_form,
                context_form,
            })
            .map_err(AtRestConsumerContractError::Declaration)?;
        if !bool::from(opened_staged.ct_eq(&original_staged)) {
            return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
                operation: AtRestCipherOperation::Open,
            });
        }

        *step = step.saturating_add(1);
        let erasure_reason = admitted_erasure_reason_for_purpose(context_form.purpose());
        let erase_plan = plan_params_for_context(AtRestCipherOperation::Erase, suite, context_form);
        let erase_slots = AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
            ciphertext_form,
            context_form,
            erasure_reason,
        });
        let erase_out = call_at_rest_cipher(
            &deps.call_deps,
            AtRestCipherCallParams {
                identifier: params.identifier,
                plan_params: erase_plan,
                expected_input_slots: erase_slots,
            },
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_call_timestamp(*step),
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
        .map_err(|err| AtRestConsumerContractError::AcceptedCaseFailed {
            check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
            source: Box::new(err),
        })?;
        let AtRestCipherOutput::ErasureConfirmed(_) = erase_out else {
            return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
                operation: AtRestCipherOperation::Erase,
            });
        };
        increment_consumer_cases(cases_verified)?;
    }
    Ok(())
}

/// Executes the reusable `at-rest-cipher-port` consumer contract runner over injected [`AtRestConsumerContractDeps`] (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS
/// // Contract: run_at_rest_cipher_consumer_contract fails closed with ZeroCasesPerForm when cases_per_form == 0.
/// // Arrange: empty call bindings wrapped in AtRestConsumerContractDeps and params with cases_per_form == 0.
/// // Act: invoke run_at_rest_cipher_consumer_contract and poll the returned sendable future.
/// // Assert: returns Err(AtRestConsumerContractError::ZeroCasesPerForm).
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use at_rest_cipher_port::call::{
///     AtRestConsumerContractError, AtRestConsumerContractParamsOverrides,
///     build_at_rest_cipher_call_deps, build_at_rest_consumer_contract_deps,
///     build_at_rest_consumer_contract_params, build_at_rest_consumer_contract_payload,
///     run_at_rest_cipher_consumer_contract,
/// };
///
/// // Arrange
/// let deps = build_at_rest_consumer_contract_deps(
///     build_at_rest_cipher_call_deps(BTreeMap::new(), Default::default()),
///     Default::default(),
/// );
/// let params = build_at_rest_consumer_contract_params(AtRestConsumerContractParamsOverrides {
///     cases_per_form: Some(0),
///     ..Default::default()
/// });
/// let payload = build_at_rest_consumer_contract_payload(Default::default());
///
/// // Act
/// let mut fut = run_at_rest_cipher_consumer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(result) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     panic!("expected ready ZeroCasesPerForm refusal");
/// };
///
/// // Assert
/// assert_eq!(result, Err(AtRestConsumerContractError::ZeroCasesPerForm));
/// ```
pub fn run_at_rest_cipher_consumer_contract<'a>(
    deps: &'a AtRestConsumerContractDeps,
    params: AtRestConsumerContractParams,
    payload: AtRestConsumerContractPayload,
) -> AtRestConsumerContractFuture<'a> {
    Box::pin(async move {
        if params.cases_per_form == 0 {
            return Err(AtRestConsumerContractError::ZeroCasesPerForm);
        }
        if params.declaration.member_identifier() != params.identifier {
            return Err(AtRestConsumerContractError::IdentifierDisagreement {
                runner_identifier: params.identifier,
                declaration_identifier: params.declaration.member_identifier(),
            });
        }

        let mut cases_verified = 0_usize;
        let mut step = 0_u64;

        for regression in &payload.regressions {
            replay_regression_case(
                deps,
                &params,
                payload.seed,
                regression,
                &mut step,
                &mut cases_verified,
            )
            .await?;
        }

        run_accepted_forms_and_relations(
            deps,
            &params,
            payload.seed,
            &mut step,
            &mut cases_verified,
        )
        .await?;

        run_unaccepted_variant_rejection(
            deps,
            &params,
            payload.seed,
            &mut step,
            &mut cases_verified,
        )
        .await?;

        run_declared_boundary_enforcement(
            deps,
            &params,
            payload.seed,
            &mut step,
            &mut cases_verified,
        )
        .await?;

        run_malformed_input_value_refusal_recovery(
            deps,
            &params,
            payload.seed,
            &mut step,
            &mut cases_verified,
        )
        .await?;

        Ok(AtRestConsumerContractSuccessReturn { cases_verified })
    })
}
