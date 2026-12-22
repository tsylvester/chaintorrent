//! Declared bound admittance and just-outside-bound refusal probes (`checked_sub(1)` / `checked_add(1)`) for [`super::run_consumption_stage_consumer_contract`].

use std::collections::BTreeSet;

use crate::acceptance::{
    AuthorizeAttemptInputForms, ConsumptionStageInputForms, EvaluateIntervalZeroizationInputForms,
    admit_consumption_stage_composition,
};
use crate::declaration::{
    AttemptContext, AuthorizeAttemptInput, ConsumptionInputSlot, ConsumptionOperationKind,
    ConsumptionStageInput, ConsumptionStagePayload, ConsumptionStagePlanParams,
    ConsumptionStagePlanParamsConstructorParams, MAX_DECRYPT_PIECE_RANGE_COUNT,
    MIN_DECRYPT_PIECE_RANGE_COUNT, PendingSettlementBackoffBounds, PendingSettlementBackoffParams,
    QuorumViewPolicy, QuorumViewPolicyConstructorParams, UnwrapAndDecryptGroupInput,
};
use crate::error::ConsumptionStageDisposition;

use super::contract_consumer::ConsumerProbeContext;
use super::contract_forms::{
    diagnostic_text_leaks_any_secret, extract_baseline_unwrap_input_forms,
    make_seeded_single_use_pair, mix_u64, verify_single_use_move_recovery,
};
use super::dispatch::call_consumption_stage;
use super::interface::ConsumptionStageCallParams;
use super::interface_contract::{
    ConsumptionStageConsumerBaselineUnwrap, ConsumptionStageContractCheck,
    ConsumptionStageContractError,
};

fn checked_inc(count: &mut usize) {
    *count = count.checked_add(1_usize).unwrap_or(usize::MAX);
}

fn rebuild_plan_with_policies(
    base: &ConsumptionStagePlanParams,
    operation: ConsumptionOperationKind,
    quorum_policy: QuorumViewPolicy,
    pending_settlement_backoff: PendingSettlementBackoffBounds,
    max_batch_size: u16,
) -> Result<ConsumptionStagePlanParams, crate::declaration::ConsumptionDeclarationError> {
    ConsumptionStagePlanParams::try_new(ConsumptionStagePlanParamsConstructorParams {
        operation,
        pre_decapsulation_form: base.pre_decapsulation_form(),
        acquisition_form: base.acquisition_form(),
        authorization_form: base.authorization_form(),
        decrypt_form: base.decrypt_form(),
        quorum_policy,
        pending_settlement_backoff,
        zeroization_policy: base.zeroization_policy().clone(),
        max_batch_size,
    })
}

fn input_forms_for_operation(
    operation: ConsumptionOperationKind,
    attempt_context: &AttemptContext,
    baseline_unwrap: Option<&ConsumptionStageConsumerBaselineUnwrap>,
) -> ConsumptionStageInputForms {
    match operation {
        ConsumptionOperationKind::AuthorizeAttempt => {
            ConsumptionStageInputForms::AuthorizeAttempt(AuthorizeAttemptInputForms {
                attempt_context_forms: BTreeSet::from([attempt_context.form_summary()]),
            })
        }
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup => {
            if let Some(base) = baseline_unwrap {
                extract_baseline_unwrap_input_forms(base, BTreeSet::new())
            } else {
                ConsumptionStageInputForms::AuthorizeAttempt(AuthorizeAttemptInputForms {
                    attempt_context_forms: BTreeSet::from([attempt_context.form_summary()]),
                })
            }
        }
        ConsumptionOperationKind::EvaluateIntervalZeroization => {
            ConsumptionStageInputForms::EvaluateIntervalZeroization(
                EvaluateIntervalZeroizationInputForms {
                    attempt_context_form: attempt_context.form_summary(),
                    live_single_use_forms: BTreeSet::new(),
                },
            )
        }
    }
}

pub(super) struct BoundVerificationCounts {
    pub(super) bound_checks_verified: usize,
    pub(super) single_use_recoveries_verified: usize,
}

pub(super) async fn verify_declared_bounds(
    ctx: &ConsumerProbeContext<'_>,
) -> Result<BoundVerificationCounts, ConsumptionStageContractError> {
    let call_deps = ctx.call_deps;
    let declaration = ctx.declaration;
    let identifier = ctx.identifier;
    let baseline_plan = ctx.baseline_plan;
    let baseline_execution_context = ctx.baseline_execution_context;
    let baseline_attempt_context = ctx.baseline_attempt_context;
    let baseline_unwrap = ctx.baseline_unwrap;
    let seed = ctx.seed;
    let mut bound_checks = 0_usize;
    let mut single_use_recoveries = 0_usize;

    let probe_op = baseline_plan.operation();
    let probe_forms =
        input_forms_for_operation(probe_op, baseline_attempt_context, baseline_unwrap);
    let base_quorum = baseline_plan.quorum_policy();
    let base_backoff = baseline_plan.pending_settlement_backoff();

    // 1. min_quorum_configured_nodes (at bound + checked_sub(1))
    let min_nodes = declaration.min_quorum_configured_nodes();
    let min_agreements = declaration.min_quorum_required_agreements();
    let at_nodes_quorum = QuorumViewPolicy::try_new(QuorumViewPolicyConstructorParams {
        configured_node_count: min_nodes,
        required_agreement_count: min_agreements,
        tau_soft_seconds: base_quorum
            .tau_soft_seconds()
            .min(declaration.max_freshness_window_seconds()),
        tau_wallet_seconds: base_quorum
            .tau_wallet_seconds()
            .min(declaration.max_freshness_window_seconds()),
        require_chain_pq_proofs: base_quorum.require_chain_pq_proofs(),
    })
    .map_err(
        |_| ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
            check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
            slot: ConsumptionInputSlot::AttemptContext,
        },
    )?;
    let at_nodes_plan = rebuild_plan_with_policies(
        baseline_plan,
        probe_op,
        at_nodes_quorum,
        base_backoff,
        declaration.max_batch_size(),
    )
    .map_err(
        |_| ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
            check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
            slot: ConsumptionInputSlot::AttemptContext,
        },
    )?;
    if admit_consumption_stage_composition(declaration, &at_nodes_plan, &probe_forms).is_err() {
        return Err(
            ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
                check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: ConsumptionInputSlot::AttemptContext,
            },
        );
    }
    checked_inc(&mut bound_checks);

    if let Some(below_nodes) = min_nodes.checked_sub(1_u8) {
        let below_agreements = min_agreements.min(below_nodes);
        if let Ok(bad_quorum) = QuorumViewPolicy::try_new(QuorumViewPolicyConstructorParams {
            configured_node_count: below_nodes,
            required_agreement_count: below_agreements,
            tau_soft_seconds: at_nodes_quorum.tau_soft_seconds(),
            tau_wallet_seconds: at_nodes_quorum.tau_wallet_seconds(),
            require_chain_pq_proofs: at_nodes_quorum.require_chain_pq_proofs(),
        }) && let Ok(bad_plan) = rebuild_plan_with_policies(
            baseline_plan,
            probe_op,
            bad_quorum,
            base_backoff,
            declaration.max_batch_size(),
        ) && admit_consumption_stage_composition(declaration, &bad_plan, &probe_forms).is_ok()
        {
            return Err(
                ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                    check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: ConsumptionInputSlot::AttemptContext,
                },
            );
        }
        checked_inc(&mut bound_checks);
    }

    // 2. min_quorum_required_agreements (just below via checked_sub(1))
    if let Some(below_agreements) = min_agreements.checked_sub(1_u8) {
        if let Ok(bad_quorum) = QuorumViewPolicy::try_new(QuorumViewPolicyConstructorParams {
            configured_node_count: min_nodes,
            required_agreement_count: below_agreements,
            tau_soft_seconds: at_nodes_quorum.tau_soft_seconds(),
            tau_wallet_seconds: at_nodes_quorum.tau_wallet_seconds(),
            require_chain_pq_proofs: at_nodes_quorum.require_chain_pq_proofs(),
        }) && let Ok(bad_plan) = rebuild_plan_with_policies(
            baseline_plan,
            probe_op,
            bad_quorum,
            base_backoff,
            declaration.max_batch_size(),
        ) && admit_consumption_stage_composition(declaration, &bad_plan, &probe_forms).is_ok()
        {
            return Err(
                ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                    check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: ConsumptionInputSlot::AttemptContext,
                },
            );
        }
        checked_inc(&mut bound_checks);
    }

    // 3. max_freshness_window_seconds for τ_soft and τ_wallet (at bound + checked_add(1))
    let max_freshness = declaration.max_freshness_window_seconds();
    let at_fresh_quorum = QuorumViewPolicy::try_new(QuorumViewPolicyConstructorParams {
        configured_node_count: min_nodes,
        required_agreement_count: min_agreements,
        tau_soft_seconds: max_freshness,
        tau_wallet_seconds: max_freshness,
        require_chain_pq_proofs: base_quorum.require_chain_pq_proofs(),
    })
    .map_err(
        |_| ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
            check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
            slot: ConsumptionInputSlot::AttemptContext,
        },
    )?;
    let at_fresh_plan = rebuild_plan_with_policies(
        baseline_plan,
        probe_op,
        at_fresh_quorum,
        base_backoff,
        declaration.max_batch_size(),
    )
    .map_err(
        |_| ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
            check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
            slot: ConsumptionInputSlot::AttemptContext,
        },
    )?;
    if admit_consumption_stage_composition(declaration, &at_fresh_plan, &probe_forms).is_err() {
        return Err(
            ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
                check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: ConsumptionInputSlot::AttemptContext,
            },
        );
    }
    checked_inc(&mut bound_checks);

    if let Some(over_freshness) = max_freshness.checked_add(1_u32) {
        for (soft, wallet) in [
            (over_freshness, max_freshness),
            (max_freshness, over_freshness),
        ] {
            if let Ok(bad_quorum) = QuorumViewPolicy::try_new(QuorumViewPolicyConstructorParams {
                configured_node_count: min_nodes,
                required_agreement_count: min_agreements,
                tau_soft_seconds: soft,
                tau_wallet_seconds: wallet,
                require_chain_pq_proofs: base_quorum.require_chain_pq_proofs(),
            }) && let Ok(bad_plan) = rebuild_plan_with_policies(
                baseline_plan,
                probe_op,
                bad_quorum,
                base_backoff,
                declaration.max_batch_size(),
            ) && admit_consumption_stage_composition(declaration, &bad_plan, &probe_forms)
                .is_ok()
            {
                return Err(
                    ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                        check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                        slot: ConsumptionInputSlot::AttemptContext,
                    },
                );
            }
            checked_inc(&mut bound_checks);
        }
    }

    // 4. max_pending_settlement_attempts (at bound + checked_add(1))
    let max_attempts = declaration.max_pending_settlement_attempts();
    let at_attempts_backoff =
        PendingSettlementBackoffBounds::try_new(PendingSettlementBackoffParams {
            max_attempts,
            initial_delay_millis: base_backoff.initial_delay_millis(),
            max_delay_millis: base_backoff.max_delay_millis(),
            total_deadline_millis: base_backoff.total_deadline_millis(),
            jitter_basis_points: base_backoff.jitter_basis_points(),
        })
        .map_err(
            |_| ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
                check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: ConsumptionInputSlot::AttemptContext,
            },
        )?;
    let at_attempts_plan = rebuild_plan_with_policies(
        baseline_plan,
        probe_op,
        at_fresh_quorum,
        at_attempts_backoff,
        declaration.max_batch_size(),
    )
    .map_err(
        |_| ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
            check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
            slot: ConsumptionInputSlot::AttemptContext,
        },
    )?;
    if admit_consumption_stage_composition(declaration, &at_attempts_plan, &probe_forms).is_err() {
        return Err(
            ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
                check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: ConsumptionInputSlot::AttemptContext,
            },
        );
    }
    checked_inc(&mut bound_checks);

    if let Some(over_attempts) = max_attempts.checked_add(1_u16) {
        if let Ok(bad_backoff) =
            PendingSettlementBackoffBounds::try_new(PendingSettlementBackoffParams {
                max_attempts: over_attempts,
                initial_delay_millis: base_backoff.initial_delay_millis(),
                max_delay_millis: base_backoff.max_delay_millis(),
                total_deadline_millis: base_backoff.total_deadline_millis(),
                jitter_basis_points: base_backoff.jitter_basis_points(),
            })
            && let Ok(bad_plan) = rebuild_plan_with_policies(
                baseline_plan,
                probe_op,
                at_fresh_quorum,
                bad_backoff,
                declaration.max_batch_size(),
            )
            && admit_consumption_stage_composition(declaration, &bad_plan, &probe_forms).is_ok()
        {
            return Err(
                ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                    check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: ConsumptionInputSlot::AttemptContext,
                },
            );
        }
        checked_inc(&mut bound_checks);
    }

    // 5. max_batch_size (at bound + checked_add(1) + live call_consumption_stage probes)
    let max_batch = declaration.max_batch_size();
    if let Some(over_batch) = max_batch.checked_add(1_u16) {
        if let Ok(bad_plan) = rebuild_plan_with_policies(
            baseline_plan,
            probe_op,
            at_fresh_quorum,
            at_attempts_backoff,
            over_batch,
        ) && admit_consumption_stage_composition(declaration, &bad_plan, &probe_forms).is_ok()
        {
            return Err(
                ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                    check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: ConsumptionInputSlot::AttemptContext,
                },
            );
        }
        checked_inc(&mut bound_checks);
    }

    if declaration
        .accepted_operations()
        .contains(&ConsumptionOperationKind::AuthorizeAttempt)
        && let Ok(auth_plan) = rebuild_plan_with_policies(
            baseline_plan,
            ConsumptionOperationKind::AuthorizeAttempt,
            at_fresh_quorum,
            at_attempts_backoff,
            baseline_plan.max_batch_size(),
        )
    {
        let mut batch_probes = vec![
            (Vec::new(), 1_u16),
            (vec![baseline_attempt_context.clone()], 0_u16),
        ];
        if let Some(over_page_limit) = auth_plan.max_batch_size().checked_add(1_u16) {
            batch_probes.push((vec![baseline_attempt_context.clone()], over_page_limit));
        }
        for (contexts, page_limit) in batch_probes {
            let payload = ConsumptionStagePayload {
                execution_context: baseline_execution_context,
                input: ConsumptionStageInput::AuthorizeAttempt(AuthorizeAttemptInput {
                    attempt_contexts: contexts,
                    page_offset: 0_u32,
                    page_limit,
                }),
            };
            let res = call_consumption_stage(
                call_deps,
                ConsumptionStageCallParams {
                    identifier,
                    plan_params: auth_plan.clone(),
                },
                payload,
            )
            .await;
            let Err(err) = res else {
                return Err(
                    ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                        check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                        slot: ConsumptionInputSlot::AttemptContext,
                    },
                );
            };
            if err.disposition() != ConsumptionStageDisposition::ValueRefusal {
                return Err(
                    ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                        check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                        slot: ConsumptionInputSlot::AttemptContext,
                    },
                );
            }
            checked_inc(&mut bound_checks);
        }
    }

    // 6. piece_range_count bounds (0 and MAX_DECRYPT_PIECE_RANGE_COUNT + 1) via call_consumption_stage
    if let Some(base) = baseline_unwrap {
        for (idx, bad_range_count) in [
            MIN_DECRYPT_PIECE_RANGE_COUNT.checked_sub(1_u32),
            MAX_DECRYPT_PIECE_RANGE_COUNT.checked_add(1_u32),
        ]
        .into_iter()
        .flatten()
        .enumerate()
        {
            let pair_seed = mix_u64(seed ^ u64::try_from(idx).unwrap_or(0_u64) ^ 0xB00D_u64);
            let pair = make_seeded_single_use_pair(base, &base.plan_params, pair_seed);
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
                        piece_range_count: bad_range_count,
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
                    ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                        check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                        slot: ConsumptionInputSlot::PieceGeometry,
                    },
                );
            };
            if err.disposition() != ConsumptionStageDisposition::ValueRefusal {
                return Err(
                    ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                        check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                        slot: ConsumptionInputSlot::PieceGeometry,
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
                ConsumptionInputSlot::PieceGeometry,
                &pair.control,
                &recovered,
            )?;
            checked_inc(&mut bound_checks);
            checked_inc(&mut single_use_recoveries);
        }
    }

    Ok(BoundVerificationCounts {
        bound_checks_verified: bound_checks,
        single_use_recoveries_verified: single_use_recoveries,
    })
}
