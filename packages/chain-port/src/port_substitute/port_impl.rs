//! Shared post-admission gate helpers and `IChainPort` delegation on [`ChainPortSubstitute`] across all thirteen `ChainOperation` methods.

use std::future::ready;

use crate::declaration::{ChainInputSlot, ChainOperation, ChainStagePlanParams};
use crate::error::{
    ChainAccessScopeTarget, ChainError, ChainPreEffectDisposition, ChainQuorumRefusal,
    ChainReceiptSlot, ChainValidErrorParams, ChainValidFailureEnvelope,
    ChainVerifiedScopeRejection, ChainVerifiedScopeRejectionConstructorParams,
    ValidChainQuorumRefusalParams,
};
use crate::ledger_views::{ChainIdentifier, ChainReadObservationContext};
use crate::port::{
    CurrentSettlementReferenceFuture, CurrentSettlementReferenceParams,
    CurrentSettlementReferencePayload, EstimateFeeAndResourcesFuture,
    EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    EvaluateAuthorizationBatchFuture, EvaluateAuthorizationBatchParams,
    EvaluateAuthorizationBatchPayload, EvaluateAuthorizationFuture, EvaluateAuthorizationParams,
    EvaluateAuthorizationPayload, IChainPort, InspectReferenceTierFuture,
    InspectReferenceTierParams, InspectReferenceTierPayload, ReadAccountAndEnvelopeKeysFuture,
    ReadAccountAndEnvelopeKeysParams, ReadAccountAndEnvelopeKeysPayload,
    ReadAssetSupplyAndParameterSetsFuture, ReadAssetSupplyAndParameterSetsParams,
    ReadAssetSupplyAndParameterSetsPayload, ReadDeploymentAndLocatorsFuture,
    ReadDeploymentAndLocatorsParams, ReadDeploymentAndLocatorsPayload,
    ReadEntitlementTransitionsAndLocksFuture, ReadEntitlementTransitionsAndLocksParams,
    ReadEntitlementTransitionsAndLocksPayload, ReadGrantRequestsBatchFuture,
    ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload, ReadServiceDeclarationFuture,
    ReadServiceDeclarationParams, ReadServiceDeclarationPayload, RecoverArchiveEnvelopeFuture,
    RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload, VerifyStateAndEventProofsFuture,
    VerifyStateAndEventProofsParams, VerifyStateAndEventProofsPayload,
};

use super::controls::lock_state;
use super::interface::{ChainSubstituteMemberError, InternalPortResult};
use super::interface_state::{
    ChainPortSubstitute, ChainPortSubstituteMutableState, ChainSubstituteActivePosture,
};
use super::port_impl_auth_and_catalog::{
    exec_evaluate_authorization, exec_evaluate_authorization_batch,
    exec_read_asset_supply_and_parameter_sets, exec_read_deployment_and_locators,
};
use super::port_impl_extended::{
    align_quorum_refusal_operation, exec_read_account_and_envelope_keys,
    exec_read_entitlement_transitions_and_locks, exec_read_grant_requests_batch,
};
use super::port_impl_pre_fold::{
    exec_current_settlement_reference, exec_inspect_reference_tier, exec_read_service_declaration,
};
use super::port_impl_proofs_archive_estimate::{
    exec_estimate_fee_and_resources, exec_recover_archive_envelope,
    exec_verify_state_and_event_proofs,
};

pub(super) fn member_error_chain(
    disposition: ChainPreEffectDisposition,
    chain: ChainIdentifier,
    operation: ChainOperation,
    source: ChainSubstituteMemberError,
    observation_context: ChainReadObservationContext,
) -> Box<ChainError> {
    Box::new(ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::PreEffectMember {
            disposition,
            member: chain,
            operation,
            source: Box::new(source),
            recovered_input: None,
        },
        observation_context: Some(observation_context),
    }))
}

pub(super) fn receipt_form_chain_err(
    chain: ChainIdentifier,
    operation: ChainOperation,
    slot: ChainInputSlot,
    observation_context: ChainReadObservationContext,
) -> Box<ChainError> {
    Box::new(ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::ReceiptForm {
            member: Some(chain),
            operation,
            slot: ChainReceiptSlot::Input(slot),
            declaration_error: None,
            recovered_input: None,
        },
        observation_context: Some(observation_context),
    }))
}

pub(super) fn scope_violation_chain_err(
    guard: &ChainPortSubstituteMutableState,
    operation: ChainOperation,
    target: ChainAccessScopeTarget,
    fallback_slot: ChainInputSlot,
    observation_context: ChainReadObservationContext,
) -> Box<ChainError> {
    let chain = guard.member_declaration.identifier();
    match ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
        active_scope: guard.member_declaration.access_scope().clone(),
        target,
    }) {
        Ok(rejection) => Box::new(ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ScopeViolation {
                operation,
                rejection,
                recovered_input: None,
            },
            observation_context: Some(observation_context),
        })),
        Err(_) => receipt_form_chain_err(chain, operation, fallback_slot, observation_context),
    }
}

pub(super) fn check_post_admission_gates(
    guard: &ChainPortSubstituteMutableState,
    operation: ChainOperation,
    plan_params: &ChainStagePlanParams,
    fallback_slot: ChainInputSlot,
    observation_context: ChainReadObservationContext,
) -> InternalPortResult<()> {
    let chain = guard.member_declaration.identifier();
    match &guard.active_posture {
        ChainSubstituteActivePosture::TransportUnavailable
        | ChainSubstituteActivePosture::PreFoldFault { .. } => {
            return Err(member_error_chain(
                ChainPreEffectDisposition::PreEffectFailure,
                chain,
                operation,
                ChainSubstituteMemberError::RpcEndpointUnavailable { chain, operation },
                observation_context,
            ));
        }
        ChainSubstituteActivePosture::QuorumFault {
            disposition,
            refusal,
        } => {
            let aligned = align_quorum_refusal_operation(refusal, operation);
            let quorum =
                ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams { refusal: aligned });
            return Err(Box::new(ChainError::from_valid(ChainValidErrorParams {
                envelope: ChainValidFailureEnvelope::QuorumRefusal {
                    disposition: *disposition,
                    quorum,
                    recovered_input: None,
                },
                observation_context: Some(observation_context),
            })));
        }
        ChainSubstituteActivePosture::HealthyCanonical
        | ChainSubstituteActivePosture::LaggingBehindHead { .. }
        | ChainSubstituteActivePosture::StalledHeadReference { .. }
        | ChainSubstituteActivePosture::DivergentOverlay(_) => {}
    }

    if plan_params.operation() != operation || plan_params.expected_chain() != chain {
        return Err(receipt_form_chain_err(
            chain,
            operation,
            fallback_slot,
            observation_context,
        ));
    }
    let scope = guard.member_declaration.access_scope();
    if !scope.admits_operation(operation) {
        return Err(scope_violation_chain_err(
            guard,
            operation,
            ChainAccessScopeTarget::DisallowedOperation(operation),
            fallback_slot,
            observation_context,
        ));
    }
    if operation == ChainOperation::RecoverArchiveEnvelope && !scope.permits_archive_history_reads()
    {
        return Err(scope_violation_chain_err(
            guard,
            operation,
            ChainAccessScopeTarget::ArchiveHistoryDisabled,
            fallback_slot,
            observation_context,
        ));
    }
    let required = plan_params.required_access_scope();
    if !scope.contains_subscope(required) {
        let target = if let Some(&disallowed_op) = required
            .allowed_operations()
            .iter()
            .find(|&&op| !scope.admits_operation(op))
        {
            ChainAccessScopeTarget::DisallowedOperation(disallowed_op)
        } else if required.permits_archive_history_reads() && !scope.permits_archive_history_reads()
        {
            ChainAccessScopeTarget::ArchiveHistoryDisabled
        } else if let crate::declaration::ChainNamespaceTargetScope::AllowlistedNamespaces(ns_set) =
            required.namespace_scope()
            && let Some(ns) = ns_set.iter().find(|ns| !scope.admits_namespace(ns))
        {
            ChainAccessScopeTarget::DisallowedNamespace(ns.clone())
        } else if let crate::declaration::ChainContractTargetScope::AllowlistedPrincipals(c_set) =
            required.contract_scope()
            && let Some(c) = c_set.iter().find(|c| {
                let caps = guard.member_declaration.service_capabilities();
                !scope.admits_contract(
                    c,
                    caps.registry_contract(),
                    caps.adapter_registry_contract(),
                )
            })
        {
            let caps = guard.member_declaration.service_capabilities();
            ChainAccessScopeTarget::DisallowedContract {
                contract: c.clone(),
                registry_contract: caps.registry_contract().clone(),
                adapter_registry_contract: caps.adapter_registry_contract().clone(),
            }
        } else {
            ChainAccessScopeTarget::DisallowedOperation(operation)
        };
        return Err(scope_violation_chain_err(
            guard,
            operation,
            target,
            fallback_slot,
            observation_context,
        ));
    }
    Ok(())
}

fn run_sync_post_admission<P, L, O>(
    sub: &ChainPortSubstitute,
    params: P,
    payload: L,
    exec: impl FnOnce(&ChainPortSubstituteMutableState, P, L) -> InternalPortResult<O>,
) -> InternalPortResult<O> {
    let guard = lock_state(sub);
    exec(&guard, params, payload)
}

impl IChainPort for ChainPortSubstitute {
    fn read_service_declaration<'a>(
        &'a self,
        params: ReadServiceDeclarationParams,
        payload: ReadServiceDeclarationPayload,
    ) -> ReadServiceDeclarationFuture<'a> {
        let outcome = exec_read_service_declaration(self, params, payload).map_err(|b| *b);
        Box::pin(ready(outcome))
    }

    fn current_settlement_reference<'a>(
        &'a self,
        params: CurrentSettlementReferenceParams,
        payload: CurrentSettlementReferencePayload,
    ) -> CurrentSettlementReferenceFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_current_settlement_reference)
                .map_err(|b| *b),
        ))
    }

    fn inspect_reference_tier<'a>(
        &'a self,
        params: InspectReferenceTierParams,
        payload: InspectReferenceTierPayload,
    ) -> InspectReferenceTierFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_inspect_reference_tier)
                .map_err(|b| *b),
        ))
    }

    fn evaluate_authorization<'a>(
        &'a self,
        params: EvaluateAuthorizationParams,
        payload: EvaluateAuthorizationPayload,
    ) -> EvaluateAuthorizationFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_evaluate_authorization)
                .map_err(|b| *b),
        ))
    }

    fn evaluate_authorization_batch<'a>(
        &'a self,
        params: EvaluateAuthorizationBatchParams,
        payload: EvaluateAuthorizationBatchPayload,
    ) -> EvaluateAuthorizationBatchFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_evaluate_authorization_batch)
                .map_err(|b| *b),
        ))
    }

    fn read_deployment_and_locators<'a>(
        &'a self,
        params: ReadDeploymentAndLocatorsParams,
        payload: ReadDeploymentAndLocatorsPayload,
    ) -> ReadDeploymentAndLocatorsFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_read_deployment_and_locators)
                .map_err(|b| *b),
        ))
    }

    fn read_asset_supply_and_parameter_sets<'a>(
        &'a self,
        params: ReadAssetSupplyAndParameterSetsParams,
        payload: ReadAssetSupplyAndParameterSetsPayload,
    ) -> ReadAssetSupplyAndParameterSetsFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(
                self,
                params,
                payload,
                exec_read_asset_supply_and_parameter_sets,
            )
            .map_err(|b| *b),
        ))
    }

    fn read_entitlement_transitions_and_locks<'a>(
        &'a self,
        params: ReadEntitlementTransitionsAndLocksParams,
        payload: ReadEntitlementTransitionsAndLocksPayload,
    ) -> ReadEntitlementTransitionsAndLocksFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(
                self,
                params,
                payload,
                exec_read_entitlement_transitions_and_locks,
            )
            .map_err(|b| *b),
        ))
    }

    fn read_grant_requests_batch<'a>(
        &'a self,
        params: ReadGrantRequestsBatchParams,
        payload: ReadGrantRequestsBatchPayload,
    ) -> ReadGrantRequestsBatchFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_read_grant_requests_batch)
                .map_err(|b| *b),
        ))
    }

    fn read_account_and_envelope_keys<'a>(
        &'a self,
        params: ReadAccountAndEnvelopeKeysParams,
        payload: ReadAccountAndEnvelopeKeysPayload,
    ) -> ReadAccountAndEnvelopeKeysFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_read_account_and_envelope_keys)
                .map_err(|b| *b),
        ))
    }

    fn verify_state_and_event_proofs<'a>(
        &'a self,
        params: VerifyStateAndEventProofsParams,
        payload: VerifyStateAndEventProofsPayload,
    ) -> VerifyStateAndEventProofsFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_verify_state_and_event_proofs)
                .map_err(|b| *b),
        ))
    }

    fn recover_archive_envelope<'a>(
        &'a self,
        params: RecoverArchiveEnvelopeParams,
        payload: RecoverArchiveEnvelopePayload,
    ) -> RecoverArchiveEnvelopeFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_recover_archive_envelope)
                .map_err(|b| *b),
        ))
    }

    fn estimate_fee_and_resources<'a>(
        &'a self,
        params: EstimateFeeAndResourcesParams,
        payload: EstimateFeeAndResourcesPayload<'a>,
    ) -> EstimateFeeAndResourcesFuture<'a> {
        Box::pin(ready(
            run_sync_post_admission(self, params, payload, exec_estimate_fee_and_resources)
                .map_err(|b| *b),
        ))
    }
}
