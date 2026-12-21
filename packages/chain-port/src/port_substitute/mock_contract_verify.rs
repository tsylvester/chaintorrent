//! Per-slot scenario verification helpers for [`super::run_chain_port_contract`] across all sixteen [`super::ChainPortScenarioSlot`] variants (`XA-06`, `EC-08`).

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{ChainMemberDeclaration, ChainOperation};
use crate::error::{ChainDisposition, ChainRefusalKind, ServiceDeclarationFailureKind};
use crate::ledger_views::{
    AttemptContextConstructorParams, AuthorizationDecision, AuthorizationDenialReason,
    AuthorizationEvaluationOutcome,
};
use crate::port::{
    CurrentSettlementReferenceParams, CurrentSettlementReferencePayload,
    EvaluateAuthorizationParams, EvaluateAuthorizationPayload, IChainPort,
    InspectReferenceTierParams, InspectReferenceTierPayload, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};

use super::interface::ChainPortScenarioSlot;
use super::interface_contract::{
    ChainPortContractFailure, ChainPortContractPayload, InternalContractStepReturn,
};
use super::mock_contract::plan_for_operation;

async fn verify_pre_fold_slot(
    slot: ChainPortScenarioSlot,
    port: &dyn IChainPort,
    payload: &ChainPortContractPayload,
    expected_kind: ServiceDeclarationFailureKind,
) -> InternalContractStepReturn {
    match port
        .read_service_declaration(
            payload.pre_fold_params.clone(),
            payload.pre_fold_payload.clone(),
        )
        .await
    {
        Err(refusal) if refusal.failure_kind() == expected_kind => Ok(()),
        Ok(_) | Err(_) => {
            Err(ChainPortContractFailure::PreFoldDeclarationUnexpectedOutcome { slot: Some(slot) })
        }
    }
}

pub(super) async fn verify_scenario_slot(
    slot: ChainPortScenarioSlot,
    port: &dyn IChainPort,
    active_port: &dyn IChainPort,
    decl: &ChainMemberDeclaration,
    payload: &ChainPortContractPayload,
) -> InternalContractStepReturn {
    let obs = payload.observation_context;
    match slot {
        ChainPortScenarioSlot::PreFoldUnreachable => {
            verify_pre_fold_slot(
                slot,
                port,
                payload,
                ServiceDeclarationFailureKind::EndpointUnreachable,
            )
            .await
        }
        ChainPortScenarioSlot::PreFoldTlsRejected => {
            verify_pre_fold_slot(
                slot,
                port,
                payload,
                ServiceDeclarationFailureKind::TlsProfileRejected,
            )
            .await
        }
        ChainPortScenarioSlot::PreFoldChainIdMismatch => {
            verify_pre_fold_slot(
                slot,
                port,
                payload,
                ServiceDeclarationFailureKind::ChainIdMismatch,
            )
            .await
        }
        ChainPortScenarioSlot::PreFoldContractBindingInvalid => {
            verify_pre_fold_slot(
                slot,
                port,
                payload,
                ServiceDeclarationFailureKind::ContractBindingInvalid,
            )
            .await
        }
        ChainPortScenarioSlot::PreFoldCapabilityPolicy => {
            verify_pre_fold_slot(
                slot,
                port,
                payload,
                ServiceDeclarationFailureKind::CapabilityPolicyViolation,
            )
            .await
        }
        ChainPortScenarioSlot::PreFoldQuorumReadiness => {
            verify_pre_fold_slot(
                slot,
                port,
                payload,
                ServiceDeclarationFailureKind::QuorumReadinessInsufficient,
            )
            .await
        }
        ChainPortScenarioSlot::PostAdmissionTransportFault => {
            let plan = plan_for_operation(
                decl,
                ChainOperation::CurrentSettlementReference,
                SettlementTierIdentifier::Soft,
                false,
            );
            match port
                .current_settlement_reference(
                    CurrentSettlementReferenceParams {
                        plan_params: plan,
                        target_tier: SettlementTierIdentifier::Soft,
                    },
                    CurrentSettlementReferencePayload {
                        observation_context: obs,
                    },
                )
                .await
            {
                Err(err) if err.disposition() == ChainDisposition::PreEffectFailure => Ok(()),
                Ok(_) | Err(_) => Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::CurrentSettlementReference,
                }),
            }
        }
        ChainPortScenarioSlot::NarrowedHolderScope => {
            let plan = plan_for_operation(
                decl,
                ChainOperation::EvaluateAuthorization,
                SettlementTierIdentifier::Soft,
                false,
            );
            let bad_attempt =
                crate::ledger_views::AttemptContext::try_new(AttemptContextConstructorParams {
                    asset_root: *payload.attempt_context.asset_root(),
                    deployment_id: payload.attempt_context.deployment_id().clone(),
                    entitlement_contract: payload.narrowed_scope_rejected_contract.clone(),
                    entitlement_id: payload.attempt_context.entitlement_id().clone(),
                    holder_principal: payload.attempt_context.holder_principal().clone(),
                    bound_handshake_key: payload.attempt_context.bound_handshake_key().clone(),
                    credential_interval: payload.attempt_context.credential_interval().clone(),
                    settlement_reference: payload.active_reference,
                })
                .map_err(|_| {
                    ChainPortContractFailure::ScenarioExpectationViolated {
                        slot,
                        operation: ChainOperation::EvaluateAuthorization,
                    }
                })?;
            match port
                .evaluate_authorization(
                    EvaluateAuthorizationParams { plan_params: plan },
                    EvaluateAuthorizationPayload {
                        observation_context: obs,
                        reference: payload.active_reference,
                        attempt_context: bad_attempt,
                    },
                )
                .await
            {
                Err(err)
                    if err.disposition() == ChainDisposition::ValueRefusal
                        && err.refusal_kind() == Some(ChainRefusalKind::AccessScopeViolation) =>
                {
                    Ok(())
                }
                Ok(_) | Err(_) => Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::EvaluateAuthorization,
                }),
            }
        }
        ChainPortScenarioSlot::IncludedTierPending => {
            let plan = plan_for_operation(
                decl,
                ChainOperation::EvaluateAuthorization,
                SettlementTierIdentifier::Included,
                false,
            );
            match port
                .evaluate_authorization(
                    EvaluateAuthorizationParams { plan_params: plan },
                    EvaluateAuthorizationPayload {
                        observation_context: obs,
                        reference: payload.included_tier_reference,
                        attempt_context: payload.included_tier_attempt.clone(),
                    },
                )
                .await
            {
                Ok(out)
                    if out.evaluation.decision() == AuthorizationDecision::PendingSettlement =>
                {
                    Ok(())
                }
                Ok(_) | Err(_) => Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::EvaluateAuthorization,
                }),
            }
        }
        ChainPortScenarioSlot::SoftTierTransferStop => {
            let plan = plan_for_operation(
                decl,
                ChainOperation::EvaluateAuthorization,
                SettlementTierIdentifier::Soft,
                false,
            );
            match port
                .evaluate_authorization(
                    EvaluateAuthorizationParams { plan_params: plan },
                    EvaluateAuthorizationPayload {
                        observation_context: obs,
                        reference: payload.soft_tier_transfer_reference,
                        attempt_context: payload.soft_tier_transfer_attempt.clone(),
                    },
                )
                .await
            {
                Ok(out)
                    if !payload
                        .soft_tier_transfer_reference
                        .has_reached_hard_destruction_tier()
                        && matches!(
                            out.evaluation.outcome(),
                            AuthorizationEvaluationOutcome::Denied {
                                reason: AuthorizationDenialReason::PrincipalNotCurrentHolder
                                    | AuthorizationDenialReason::StaleOrMismatchedInterval,
                                ..
                            }
                        ) =>
                {
                    Ok(())
                }
                Ok(_) | Err(_) => Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::EvaluateAuthorization,
                }),
            }
        }
        ChainPortScenarioSlot::HardTierTransferDestroy => {
            let auth_plan = plan_for_operation(
                decl,
                ChainOperation::EvaluateAuthorization,
                SettlementTierIdentifier::Soft,
                false,
            );
            let insp_plan = plan_for_operation(
                decl,
                ChainOperation::InspectReferenceTier,
                SettlementTierIdentifier::Soft,
                false,
            );
            let auth_ok = port
                .evaluate_authorization(
                    EvaluateAuthorizationParams {
                        plan_params: auth_plan,
                    },
                    EvaluateAuthorizationPayload {
                        observation_context: obs,
                        reference: payload.hard_tier_transfer_reference,
                        attempt_context: payload.hard_tier_transfer_attempt.clone(),
                    },
                )
                .await
                .is_ok_and(|out| {
                    payload
                        .hard_tier_transfer_reference
                        .has_reached_hard_destruction_tier()
                        && out.evaluation.decision() == AuthorizationDecision::Denied
                });
            let insp_ok = port
                .inspect_reference_tier(
                    InspectReferenceTierParams {
                        plan_params: insp_plan,
                    },
                    InspectReferenceTierPayload {
                        observation_context: obs,
                        checkpoint: payload.hard_tier_transfer_reference,
                        observed_now_unix_seconds: payload.observed_now_unix_seconds,
                    },
                )
                .await
                .is_ok_and(|out| {
                    out.inspection.hard_destruction_reference().is_some_and(
                        crate::ledger_views::SettlementReference::has_reached_hard_destruction_tier,
                    )
                });
            if auth_ok && insp_ok {
                Ok(())
            } else {
                Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::EvaluateAuthorization,
                })
            }
        }
        ChainPortScenarioSlot::SettledTierMonotonic => {
            let plan = plan_for_operation(
                decl,
                ChainOperation::CurrentSettlementReference,
                SettlementTierIdentifier::Soft,
                false,
            );
            let settled_out = port
                .current_settlement_reference(
                    CurrentSettlementReferenceParams {
                        plan_params: plan,
                        target_tier: SettlementTierIdentifier::Settled,
                    },
                    CurrentSettlementReferencePayload {
                        observation_context: obs,
                    },
                )
                .await
                .map_err(|_| ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::CurrentSettlementReference,
                })?;
            if settled_out
                .reference
                .satisfies_minimum_tier(SettlementTierIdentifier::Settled)
                && settled_out.reference.block_height()
                    <= payload
                        .settled_tier_reference
                        .block_height()
                        .saturating_add(1_000_000)
            {
                Ok(())
            } else {
                Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::CurrentSettlementReference,
                })
            }
        }
        ChainPortScenarioSlot::PreHardReorgSupersession => {
            let plan = plan_for_operation(
                decl,
                ChainOperation::InspectReferenceTier,
                SettlementTierIdentifier::Soft,
                false,
            );
            match port
                .inspect_reference_tier(
                    InspectReferenceTierParams { plan_params: plan },
                    InspectReferenceTierPayload {
                        observation_context: obs,
                        checkpoint: payload.pre_hard_reorg_checkpoint,
                        observed_now_unix_seconds: payload.observed_now_unix_seconds,
                    },
                )
                .await
            {
                Ok(out) if out.replacement_reference.is_some() => Ok(()),
                Err(err) if err.refusal_kind() == Some(ChainRefusalKind::QuorumVerification) => {
                    Ok(())
                }
                Ok(_) | Err(_) => Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::InspectReferenceTier,
                }),
            }
        }
        ChainPortScenarioSlot::RevokedDeviceDenial => {
            let plan = plan_for_operation(
                decl,
                ChainOperation::EvaluateAuthorization,
                SettlementTierIdentifier::Soft,
                false,
            );
            match port
                .evaluate_authorization(
                    EvaluateAuthorizationParams { plan_params: plan },
                    EvaluateAuthorizationPayload {
                        observation_context: obs,
                        reference: *payload.revoked_device_attempt.settlement_reference(),
                        attempt_context: payload.revoked_device_attempt.clone(),
                    },
                )
                .await
            {
                Ok(out)
                    if matches!(
                        out.evaluation.outcome(),
                        AuthorizationEvaluationOutcome::Denied {
                            reason: AuthorizationDenialReason::HandshakeKeyNotAdmitted,
                            ..
                        }
                    ) =>
                {
                    Ok(())
                }
                Ok(_) | Err(_) => Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::EvaluateAuthorization,
                }),
            }
        }
        ChainPortScenarioSlot::StaleBeyondTauSoftNode => {
            let plan = plan_for_operation(
                decl,
                ChainOperation::InspectReferenceTier,
                SettlementTierIdentifier::Soft,
                false,
            );
            match port
                .inspect_reference_tier(
                    InspectReferenceTierParams { plan_params: plan },
                    InspectReferenceTierPayload {
                        observation_context: obs,
                        checkpoint: payload.stale_checkpoint,
                        observed_now_unix_seconds: payload.stale_observed_now_unix_seconds,
                    },
                )
                .await
            {
                Ok(out) if !out.inspection.is_within_tau_soft() => Ok(()),
                Ok(_) | Err(_) => Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::InspectReferenceTier,
                }),
            }
        }
        ChainPortScenarioSlot::DivergentOrInvalidProofNode => {
            let auth_plan = plan_for_operation(
                decl,
                ChainOperation::EvaluateAuthorization,
                SettlementTierIdentifier::Soft,
                false,
            );
            let canonical_eval = active_port
                .evaluate_authorization(
                    EvaluateAuthorizationParams {
                        plan_params: auth_plan.clone(),
                    },
                    EvaluateAuthorizationPayload {
                        observation_context: obs,
                        reference: payload.divergent_reference,
                        attempt_context: payload.divergent_attempt.clone(),
                    },
                )
                .await
                .map_err(|_| ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::EvaluateAuthorization,
                })?;
            let divergent_eval = port
                .evaluate_authorization(
                    EvaluateAuthorizationParams {
                        plan_params: auth_plan,
                    },
                    EvaluateAuthorizationPayload {
                        observation_context: obs,
                        reference: payload.divergent_reference,
                        attempt_context: payload.divergent_attempt.clone(),
                    },
                )
                .await
                .map_err(|_| ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::EvaluateAuthorization,
                })?;
            if canonical_eval == divergent_eval {
                return Err(ChainPortContractFailure::ScenarioExpectationViolated {
                    slot,
                    operation: ChainOperation::EvaluateAuthorization,
                });
            }
            if decl.identifier().requires_ct_jmt_and_receipt_proofs() {
                let proof_plan = plan_for_operation(
                    decl,
                    ChainOperation::VerifyStateAndEventProofs,
                    SettlementTierIdentifier::Soft,
                    false,
                );
                let proof_res = port
                    .verify_state_and_event_proofs(
                        VerifyStateAndEventProofsParams {
                            plan_params: proof_plan,
                        },
                        VerifyStateAndEventProofsPayload {
                            observation_context: obs,
                            reference: payload.divergent_reference,
                            state_slot_queries: payload.divergent_proof_state_slot_queries.clone(),
                            event_log_queries: payload.divergent_proof_event_log_queries.clone(),
                            supplied_proof_bundle: None,
                        },
                    )
                    .await;
                if proof_res.is_ok() {
                    return Err(ChainPortContractFailure::ScenarioExpectationViolated {
                        slot,
                        operation: ChainOperation::VerifyStateAndEventProofs,
                    });
                }
            }
            Ok(())
        }
    }
}
