//! Port-contract suites `SingleUseClaimOnceLifecycle` and `MultiUseKeyringAndPairwiseOpen` for [`super::port_contract`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use subtle::ConstantTimeEq;

use crate::call::{AtRestCipherCallParams, call_at_rest_cipher};
use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherOperation, AtRestInputSlotForms, AtRestOpenInputSlots,
    AtRestSealInputSlots, StageCustodyPlaintextParams,
};
use crate::error::{AtRestCipherDisposition, AtRestCipherRefusalDetail};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestOpenInput, AtRestSealInput,
};

use super::interface::{
    AtRestPortContractCheck, AtRestPortContractDeps, AtRestPortContractError,
    AtRestPortContractParams, InternalPortContractUnitReturn,
};
use super::port_contract_helpers::{
    admitted_subject_for_context, build_context, checked_increment, deterministic_idempotency_key,
    deterministic_pairwise_key, deterministic_timestamp, plan_for_context,
    verify_completed_timestamp,
};

pub(super) async fn run_single_use_claim_once_lifecycle(
    deps: &AtRestPortContractDeps,
    params: &AtRestPortContractParams,
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalPortContractUnitReturn {
    let check = AtRestPortContractCheck::SingleUseClaimOnceLifecycle;
    let suite = params.declaration.supported_suite();

    for &context_form in params.declaration.accepted_context_forms() {
        let Some(subject) = admitted_subject_for_context(&params.declaration, context_form, 0x51)
        else {
            continue;
        };
        let pt_form = subject.form_descriptor();
        if !pt_form.is_single_use() {
            continue;
        }
        let expected_staged = subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: pt_form,
                context_form,
            })
            .map_err(AtRestPortContractError::Declaration)?;

        *step = step.saturating_add(1);
        let started_at = deterministic_timestamp(*step);
        let context = build_context(context_form);
        let seal_out = call_at_rest_cipher(
            &deps.call_deps,
            AtRestCipherCallParams {
                identifier: params.identifier,
                plan_params: plan_for_context(AtRestCipherOperation::Seal, suite, context_form),
                expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
                    plaintext_form: pt_form,
                    context_form,
                    pairwise_session_key_form: None,
                }),
            },
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: started_at,
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(
                    AtRestSealInput {
                        subject,
                        context: context.clone(),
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
        if sealed
            .single_use_commit_receipt
            .as_ref()
            .map(|r| r.commit_mode)
            != Some(SingleUseCommitMode::DurableStoreCustody)
        {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Seal,
            });
        }

        let ct_form = sealed.ciphertext.form_descriptor();
        let open_params = AtRestCipherCallParams {
            identifier: params.identifier,
            plan_params: plan_for_context(AtRestCipherOperation::Open, suite, context_form),
            expected_input_slots: AtRestInputSlotForms::Open(AtRestOpenInputSlots {
                ciphertext_form: ct_form,
                context_form,
                pairwise_session_key_form: None,
            }),
        };

        *step = step.saturating_add(1);
        let open_started = deterministic_timestamp(*step);
        let first_open = call_at_rest_cipher(
            &deps.call_deps,
            open_params,
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: open_started,
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                    AtRestOpenInput {
                        ciphertext: sealed.ciphertext.clone(),
                        context: context.clone(),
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
        let AtRestCipherOutput::OpenedPlaintext(opened) = first_open else {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Open,
            });
        };
        verify_completed_timestamp(
            check,
            AtRestCipherOperation::Open,
            open_started,
            opened.completed_at_unix_millis,
        )?;
        let opened_staged = opened
            .subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: pt_form,
                context_form,
            })
            .map_err(AtRestPortContractError::Declaration)?;
        if !bool::from(opened_staged.ct_eq(&expected_staged)) {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Open,
            });
        }

        *step = step.saturating_add(1);
        let second_open = call_at_rest_cipher(
            &deps.call_deps,
            open_params,
            AtRestCipherPayload {
                idempotency_key: deterministic_idempotency_key(seed, *step),
                call_started_at_unix_millis: deterministic_timestamp(*step),
                envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                    AtRestOpenInput {
                        ciphertext: sealed.ciphertext,
                        context,
                        pairwise_session_key: None,
                    },
                )),
            },
        )
        .await;
        match second_open {
            Ok(_) => {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Open,
                });
            }
            Err(err) => {
                if err.disposition() != AtRestCipherDisposition::ValueRefusal
                    || err.refusal_detail()
                        != Some(&AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput)
                {
                    return Err(AtRestPortContractError::ViolationDetected {
                        check,
                        operation: AtRestCipherOperation::Open,
                    });
                }
            }
        }
        checked_increment(cases_verified, 1)?;
    }
    Ok(())
}

pub(super) async fn run_multi_use_keyring_and_pairwise_open(
    deps: &AtRestPortContractDeps,
    params: &AtRestPortContractParams,
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
    step: &mut u64,
    cases_verified: &mut usize,
) -> InternalPortContractUnitReturn {
    let check = AtRestPortContractCheck::MultiUseKeyringAndPairwiseOpen;
    let suite = params.declaration.supported_suite();

    for &context_form in params.declaration.accepted_context_forms() {
        let Some(subject) = admitted_subject_for_context(&params.declaration, context_form, 0x62)
        else {
            continue;
        };
        let pt_form = subject.form_descriptor();
        if pt_form.is_single_use() {
            continue;
        }
        let expected_staged = subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: pt_form,
                context_form,
            })
            .map_err(AtRestPortContractError::Declaration)?;

        *step = step.saturating_add(1);
        let started_at = deterministic_timestamp(*step);
        let context = build_context(context_form);
        let key = deterministic_pairwise_key(context_form, seed, *step, 0x33);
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
        verify_completed_timestamp(
            check,
            AtRestCipherOperation::Seal,
            started_at,
            sealed.completed_at_unix_millis,
        )?;
        if sealed.single_use_commit_receipt.is_some() {
            return Err(AtRestPortContractError::ViolationDetected {
                check,
                operation: AtRestCipherOperation::Seal,
            });
        }

        let ct_form = sealed.ciphertext.form_descriptor();
        for _ in 0..2_u8 {
            *step = step.saturating_add(1);
            let open_started = deterministic_timestamp(*step);
            let open_out = call_at_rest_cipher(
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
                    call_started_at_unix_millis: open_started,
                    envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Open(
                        AtRestOpenInput {
                            ciphertext: sealed.ciphertext.clone(),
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
            let AtRestCipherOutput::OpenedPlaintext(opened) = open_out else {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Open,
                });
            };
            verify_completed_timestamp(
                check,
                AtRestCipherOperation::Open,
                open_started,
                opened.completed_at_unix_millis,
            )?;
            let actual_staged = opened
                .subject
                .stage_custody_plaintext(StageCustodyPlaintextParams {
                    expected_plaintext_form: pt_form,
                    context_form,
                })
                .map_err(AtRestPortContractError::Declaration)?;
            if !bool::from(actual_staged.ct_eq(&expected_staged)) {
                return Err(AtRestPortContractError::ViolationDetected {
                    check,
                    operation: AtRestCipherOperation::Open,
                });
            }
            checked_increment(cases_verified, 1)?;
        }
    }
    Ok(())
}
