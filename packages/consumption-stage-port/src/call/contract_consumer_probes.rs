//! Operation-mismatch (`EC-03`) and `Q17g` pairwise-envelope (`CR-04`, `EC-06`) consumer-contract probes with constant-time single-use move recovery and secret-free diagnostic verification for [`super::run_consumption_stage_consumer_contract`].

use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    build_envelope_product, build_envelope_secret_key_product,
};

use crate::declaration::{
    AuthorizeAttemptInput, ConsumptionInputSlot, ConsumptionOperationKind, ConsumptionStageInput,
    ConsumptionStagePayload, ConsumptionStagePlanParams,
    ConsumptionStagePlanParamsConstructorParams, EvaluateIntervalZeroizationInput,
    UnwrapAndDecryptGroupInput,
};
use crate::error::ConsumptionStageDisposition;

use super::contract_consumer::ConsumerProbeContext;
use super::contract_forms::{
    diagnostic_text_leaks_any_secret, make_seeded_single_use_pair, mix_u64,
    verify_single_use_move_recovery,
};
use super::dispatch::call_consumption_stage;
use super::interface::ConsumptionStageCallParams;
use super::interface_contract::{ConsumptionStageContractCheck, ConsumptionStageContractError};

fn checked_inc(count: &mut usize) {
    *count = count.checked_add(1_usize).unwrap_or(usize::MAX);
}

fn plan_for_operation(
    base: &ConsumptionStagePlanParams,
    operation: ConsumptionOperationKind,
) -> Option<ConsumptionStagePlanParams> {
    ConsumptionStagePlanParams::try_new(ConsumptionStagePlanParamsConstructorParams {
        operation,
        pre_decapsulation_form: base.pre_decapsulation_form(),
        acquisition_form: base.acquisition_form(),
        authorization_form: base.authorization_form(),
        decrypt_form: base.decrypt_form(),
        quorum_policy: base.quorum_policy(),
        pending_settlement_backoff: base.pending_settlement_backoff(),
        zeroization_policy: base.zeroization_policy().clone(),
        max_batch_size: base.max_batch_size(),
    })
    .ok()
}

pub(super) async fn verify_operation_mismatch_and_pairwise_refused(
    ctx: &ConsumerProbeContext<'_>,
) -> Result<usize, ConsumptionStageContractError> {
    let call_deps = ctx.call_deps;
    let identifier = ctx.identifier;
    let baseline_plan = ctx.baseline_plan;
    let baseline_execution_context = ctx.baseline_execution_context;
    let baseline_attempt_context = ctx.baseline_attempt_context;
    let baseline_unwrap = ctx.baseline_unwrap;
    let seed = ctx.seed;
    let mut single_use_recoveries = 0_usize;

    // 1. Cross-operation mismatch probe (EC-03)
    if let Some(base) = baseline_unwrap {
        if let Some(auth_plan) = plan_for_operation(
            &base.plan_params,
            ConsumptionOperationKind::AuthorizeAttempt,
        ) {
            let pair = make_seeded_single_use_pair(
                base,
                &base.plan_params,
                mix_u64(seed ^ 0x0917_0001_u64),
            );
            let payload = ConsumptionStagePayload {
                execution_context: base.execution_context,
                input: ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
                    UnwrapAndDecryptGroupInput {
                        attempt_context: base.attempt_context.clone(),
                        hash_card: base.hash_card.clone(),
                        compatibility_statement: base.compatibility_statement.clone(),
                        release_compatibility_set: base.release_compatibility_set.clone(),
                        piece_geometry: base.piece_geometry.clone(),
                        group_index: base.group_index.clone(),
                        ciphertext_slice: base.ciphertext_slice.clone(),
                        sidecar_slice: base.sidecar_slice.clone(),
                        plaintext_root: base.plaintext_root.clone(),
                        plaintext_outboard: base.plaintext_outboard.clone(),
                        verification_secret: base.verification_secret.clone(),
                        ciphertext_locator: base.ciphertext_locator.clone(),
                        sidecar_locator: base.sidecar_locator.clone(),
                        parameter_set: base.parameter_set.clone(),
                        envelope: base.envelope.clone(),
                        envelope_secret_key: base.envelope_secret_key.clone(),
                        sidecar_entry: base.sidecar_entry.clone(),
                        single_use_decrypt_inputs: pair.probe,
                        piece_range_count: base.piece_range_count,
                    },
                )),
            };
            let res = call_consumption_stage(
                call_deps,
                ConsumptionStageCallParams {
                    identifier,
                    plan_params: auth_plan,
                },
                payload,
            )
            .await;
            let Err(err) = res else {
                return Err(
                    ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                        slot: ConsumptionInputSlot::AttemptContext,
                    },
                );
            };
            if err.disposition() != ConsumptionStageDisposition::ValueRefusal {
                return Err(
                    ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                        slot: ConsumptionInputSlot::AttemptContext,
                    },
                );
            }
            let debug_text = format!("{err:?}");
            let display_text = format!("{err}");
            if diagnostic_text_leaks_any_secret(&debug_text, &pair.secret_canaries)
                || diagnostic_text_leaks_any_secret(&display_text, &pair.secret_canaries)
            {
                return Err(
                    ConsumptionStageContractError::DiagnosticSecretLeakDetected {
                        check: ConsumptionStageContractCheck::ConsumerSingleUseMoveRecovery,
                    },
                );
            }
            let recovered = err.into_unconsumed_single_use_inputs();
            verify_single_use_move_recovery(
                ConsumptionInputSlot::AttemptContext,
                &pair.control,
                &recovered,
            )?;
            checked_inc(&mut single_use_recoveries);
        }

        // 2. Q17g pairwise EnvelopeProduct probes (CR-04, EC-06)
        let pairwise_envelopes = [
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
        ];
        for (idx, form_descriptor) in pairwise_envelopes.into_iter().enumerate() {
            let pair = make_seeded_single_use_pair(
                base,
                &base.plan_params,
                mix_u64(seed ^ 0x0917_0100_u64 ^ u64::try_from(idx).unwrap_or(0_u64)),
            );
            let pairwise_envelope =
                build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                });
            let payload = ConsumptionStagePayload {
                execution_context: base.execution_context,
                input: ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
                    UnwrapAndDecryptGroupInput {
                        attempt_context: base.attempt_context.clone(),
                        hash_card: base.hash_card.clone(),
                        compatibility_statement: base.compatibility_statement.clone(),
                        release_compatibility_set: base.release_compatibility_set.clone(),
                        piece_geometry: base.piece_geometry.clone(),
                        group_index: base.group_index.clone(),
                        ciphertext_slice: base.ciphertext_slice.clone(),
                        sidecar_slice: base.sidecar_slice.clone(),
                        plaintext_root: base.plaintext_root.clone(),
                        plaintext_outboard: base.plaintext_outboard.clone(),
                        verification_secret: base.verification_secret.clone(),
                        ciphertext_locator: base.ciphertext_locator.clone(),
                        sidecar_locator: base.sidecar_locator.clone(),
                        parameter_set: base.parameter_set.clone(),
                        envelope: pairwise_envelope,
                        envelope_secret_key: base.envelope_secret_key.clone(),
                        sidecar_entry: base.sidecar_entry.clone(),
                        single_use_decrypt_inputs: pair.probe,
                        piece_range_count: base.piece_range_count,
                    },
                )),
            };
            let res = call_consumption_stage(
                call_deps,
                ConsumptionStageCallParams {
                    identifier,
                    plan_params: base.plan_params.clone(),
                },
                payload,
            )
            .await;
            let Err(err) = res else {
                return Err(
                    ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                        slot: ConsumptionInputSlot::Envelope,
                    },
                );
            };
            if err.disposition() != ConsumptionStageDisposition::ValueRefusal {
                return Err(
                    ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                        slot: ConsumptionInputSlot::Envelope,
                    },
                );
            }
            let debug_text = format!("{err:?}");
            let display_text = format!("{err}");
            if diagnostic_text_leaks_any_secret(&debug_text, &pair.secret_canaries)
                || diagnostic_text_leaks_any_secret(&display_text, &pair.secret_canaries)
            {
                return Err(
                    ConsumptionStageContractError::DiagnosticSecretLeakDetected {
                        check: ConsumptionStageContractCheck::ConsumerSingleUseMoveRecovery,
                    },
                );
            }
            let recovered = err.into_unconsumed_single_use_inputs();
            verify_single_use_move_recovery(
                ConsumptionInputSlot::Envelope,
                &pair.control,
                &recovered,
            )?;
            checked_inc(&mut single_use_recoveries);
        }

        // 3. Q17g pairwise EnvelopeSecretKeyProduct probes (CR-04, EC-06)
        let pairwise_secret_keys = [
            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
        ];
        for (idx, form_descriptor) in pairwise_secret_keys.into_iter().enumerate() {
            let pair = make_seeded_single_use_pair(
                base,
                &base.plan_params,
                mix_u64(seed ^ 0x0917_0200_u64 ^ u64::try_from(idx).unwrap_or(0_u64)),
            );
            let pairwise_sk = build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                },
            );
            let payload = ConsumptionStagePayload {
                execution_context: base.execution_context,
                input: ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
                    UnwrapAndDecryptGroupInput {
                        attempt_context: base.attempt_context.clone(),
                        hash_card: base.hash_card.clone(),
                        compatibility_statement: base.compatibility_statement.clone(),
                        release_compatibility_set: base.release_compatibility_set.clone(),
                        piece_geometry: base.piece_geometry.clone(),
                        group_index: base.group_index.clone(),
                        ciphertext_slice: base.ciphertext_slice.clone(),
                        sidecar_slice: base.sidecar_slice.clone(),
                        plaintext_root: base.plaintext_root.clone(),
                        plaintext_outboard: base.plaintext_outboard.clone(),
                        verification_secret: base.verification_secret.clone(),
                        ciphertext_locator: base.ciphertext_locator.clone(),
                        sidecar_locator: base.sidecar_locator.clone(),
                        parameter_set: base.parameter_set.clone(),
                        envelope: base.envelope.clone(),
                        envelope_secret_key: pairwise_sk,
                        sidecar_entry: base.sidecar_entry.clone(),
                        single_use_decrypt_inputs: pair.probe,
                        piece_range_count: base.piece_range_count,
                    },
                )),
            };
            let res = call_consumption_stage(
                call_deps,
                ConsumptionStageCallParams {
                    identifier,
                    plan_params: base.plan_params.clone(),
                },
                payload,
            )
            .await;
            let Err(err) = res else {
                return Err(
                    ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                        slot: ConsumptionInputSlot::EnvelopeSecretKey,
                    },
                );
            };
            if err.disposition() != ConsumptionStageDisposition::ValueRefusal {
                return Err(
                    ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                        slot: ConsumptionInputSlot::EnvelopeSecretKey,
                    },
                );
            }
            let debug_text = format!("{err:?}");
            let display_text = format!("{err}");
            if diagnostic_text_leaks_any_secret(&debug_text, &pair.secret_canaries)
                || diagnostic_text_leaks_any_secret(&display_text, &pair.secret_canaries)
            {
                return Err(
                    ConsumptionStageContractError::DiagnosticSecretLeakDetected {
                        check: ConsumptionStageContractCheck::ConsumerSingleUseMoveRecovery,
                    },
                );
            }
            let recovered = err.into_unconsumed_single_use_inputs();
            verify_single_use_move_recovery(
                ConsumptionInputSlot::EnvelopeSecretKey,
                &pair.control,
                &recovered,
            )?;
            checked_inc(&mut single_use_recoveries);
        }
    } else {
        let mismatched_input = match baseline_plan.operation() {
            ConsumptionOperationKind::AuthorizeAttempt => {
                ConsumptionStageInput::EvaluateIntervalZeroization(Box::new(
                    EvaluateIntervalZeroizationInput {
                        attempt_context: baseline_attempt_context.clone(),
                        observed_transfer_out_tier: None,
                        device_status:
                            crate::declaration::DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
                        live_single_use_inputs: Vec::new(),
                    },
                ))
            }
            ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
            | ConsumptionOperationKind::EvaluateIntervalZeroization => {
                ConsumptionStageInput::AuthorizeAttempt(AuthorizeAttemptInput {
                    attempt_contexts: vec![baseline_attempt_context.clone()],
                    page_offset: 0_u32,
                    page_limit: 1_u16,
                })
            }
        };
        let payload = ConsumptionStagePayload {
            execution_context: baseline_execution_context,
            input: mismatched_input,
        };
        let res = call_consumption_stage(
            call_deps,
            ConsumptionStageCallParams {
                identifier,
                plan_params: baseline_plan.clone(),
            },
            payload,
        )
        .await;
        let Err(err) = res else {
            return Err(
                ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                    slot: ConsumptionInputSlot::AttemptContext,
                },
            );
        };
        if err.disposition() != ConsumptionStageDisposition::ValueRefusal {
            return Err(
                ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                    slot: ConsumptionInputSlot::AttemptContext,
                },
            );
        }
    }

    Ok(single_use_recoveries)
}
