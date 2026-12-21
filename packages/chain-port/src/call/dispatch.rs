//! Async family-call dispatch orchestrating direct `tracing` instrumentation, endpoint lookup, pre-fold/resume gates, pre-decode `accept_chain`, per-operation receipt validation, and intact adapter `ChainError` surfacing for [`super::call_chain`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use tracing::Instrument;

use crate::acceptance::{
    ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload, ChainCompositionRefusal,
    ChainSingleUseInspection, accept_chain,
};
use crate::declaration::{
    ChainCrossSlotRelation, ChainInputForms, ChainInputSlot, ChainOperation, ChainOutputForms,
    ChainOutputSlot,
};
use crate::error::{
    ChainAccessScopeTarget, ChainError, ChainReceiptSlot, ChainValidErrorParams,
    ChainValidFailureEnvelope,
};
use crate::port::AssetLedgerQueryTarget;

use super::checks_common::{
    CallErrorContext, inspect_borrowed_single_use, receipt_refusal,
    scope_violation_or_receipt_refusal, verify_operation_correlation_and_received_forms,
};
use super::checks_core::{
    exec_current_settlement_reference, exec_evaluate_authorization,
    exec_evaluate_authorization_batch, exec_inspect_reference_tier,
    exec_read_asset_supply_and_parameter_sets, exec_read_deployment_and_locators,
};
use super::checks_extended::{
    AccountKeysInput, GrantRequestsInput, TransitionsInput, exec_read_account_and_envelope_keys,
    exec_read_entitlement_transitions_and_locks, exec_read_grant_requests_batch,
};
use super::checks_proofs_archive_estimate::{
    ArchiveInput, EstimateInput, ProofsInput, exec_estimate_fee_and_resources,
    exec_recover_archive_envelope, exec_verify_state_and_event_proofs,
};
use super::interface::{
    ChainCallDeps, ChainCallFuture, ChainCallInput, ChainCallOutput, ChainCallParams,
    ChainCallPayload, ChainInvocationEnvelope, ChainRegisteredEndpoint, InternalCheckResult,
};
use super::telemetry::{TelemetryTimer, build_chain_call_span, emit_chain_call_outcome_event};

async fn dispatch_operation<'a>(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    params: ChainCallParams,
    output_forms: ChainOutputForms,
    input: ChainCallInput<'a>,
) -> InternalCheckResult<ChainCallOutput> {
    let primary_slot = ChainReceiptSlot::Input(input.primary_input_slot());
    match (input, output_forms) {
        (
            ChainCallInput::CurrentSettlementReference { target_tier },
            ChainOutputForms::CurrentSettlementReference(out_forms),
        ) => {
            exec_current_settlement_reference(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                target_tier,
            )
            .await
        }
        (
            ChainCallInput::InspectReferenceTier {
                checkpoint,
                observed_now_unix_seconds,
            },
            ChainOutputForms::InspectReferenceTier(out_forms),
        ) => {
            exec_inspect_reference_tier(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                checkpoint,
                observed_now_unix_seconds,
            )
            .await
        }
        (
            ChainCallInput::EvaluateAuthorization {
                reference,
                attempt_context,
            },
            ChainOutputForms::EvaluateAuthorization(out_forms),
        ) => {
            exec_evaluate_authorization(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                reference,
                attempt_context,
            )
            .await
        }
        (
            ChainCallInput::EvaluateAuthorizationBatch { batch_request },
            ChainOutputForms::EvaluateAuthorizationBatch(out_forms),
        ) => {
            exec_evaluate_authorization_batch(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                batch_request,
            )
            .await
        }
        (
            ChainCallInput::ReadDeploymentAndLocators {
                reference,
                deployment_id,
            },
            ChainOutputForms::ReadDeploymentAndLocators(out_forms),
        ) => {
            exec_read_deployment_and_locators(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                reference,
                deployment_id,
            )
            .await
        }
        (
            ChainCallInput::ReadAssetSupplyAndParameterSets { reference, query },
            ChainOutputForms::ReadAssetSupplyAndParameterSets(out_forms),
        ) => {
            let ChainInputForms::ReadAssetSupplyAndParameterSets(in_forms) = params.input_forms
            else {
                return Err(receipt_refusal(ctx, primary_slot));
            };
            exec_read_asset_supply_and_parameter_sets(
                ctx,
                endpoint,
                params.plan_params,
                in_forms,
                out_forms,
                reference,
                query,
            )
            .await
        }
        (
            ChainCallInput::ReadEntitlementTransitionsAndLocks {
                reference,
                entitlement_contract,
                entitlement_id,
                target_interval,
            },
            ChainOutputForms::ReadEntitlementTransitionsAndLocks(out_forms),
        ) => {
            exec_read_entitlement_transitions_and_locks(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                TransitionsInput {
                    reference,
                    entitlement_contract,
                    entitlement_id,
                    target_interval,
                },
            )
            .await
        }
        (
            ChainCallInput::ReadGrantRequestsBatch {
                include_closed_requests,
                reference,
                asset_root,
                requester_filter,
                page_offset,
                max_page_items,
            },
            ChainOutputForms::ReadGrantRequestsBatch(out_forms),
        ) => {
            let ChainInputForms::ReadGrantRequestsBatch(in_forms) = params.input_forms else {
                return Err(receipt_refusal(ctx, primary_slot));
            };
            exec_read_grant_requests_batch(
                ctx,
                endpoint,
                params.plan_params,
                in_forms,
                out_forms,
                GrantRequestsInput {
                    include_closed_requests,
                    reference,
                    asset_root,
                    requester_filter,
                    page_offset,
                    max_page_items,
                },
            )
            .await
        }
        (
            ChainCallInput::ReadAccountAndEnvelopeKeys {
                suite_filter,
                reference,
                account_principal,
            },
            ChainOutputForms::ReadAccountAndEnvelopeKeys(out_forms),
        ) => {
            exec_read_account_and_envelope_keys(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                AccountKeysInput {
                    suite_filter,
                    reference,
                    account_principal,
                },
            )
            .await
        }
        (
            ChainCallInput::VerifyStateAndEventProofs {
                reference,
                state_slot_queries,
                event_log_queries,
                supplied_proof_bundle,
            },
            ChainOutputForms::VerifyStateAndEventProofs(out_forms),
        ) => {
            exec_verify_state_and_event_proofs(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                ProofsInput {
                    reference,
                    state_slot_queries,
                    event_log_queries,
                    supplied_proof_bundle,
                },
            )
            .await
        }
        (
            ChainCallInput::RecoverArchiveEnvelope {
                minimum_reference,
                lookup_key,
            },
            ChainOutputForms::RecoverArchiveEnvelope(out_forms),
        ) => {
            exec_recover_archive_envelope(
                ctx,
                endpoint,
                params.plan_params,
                out_forms,
                ArchiveInput {
                    minimum_reference,
                    lookup_key,
                },
            )
            .await
        }
        (
            ChainCallInput::EstimateFeeAndResources {
                input_form,
                is_priced_settlement,
                reference,
                target,
            },
            ChainOutputForms::EstimateFeeAndResources(out_forms),
        ) => {
            let ChainInputForms::EstimateFeeAndResources(in_forms) = params.input_forms else {
                return Err(receipt_refusal(ctx, primary_slot));
            };
            exec_estimate_fee_and_resources(
                ctx,
                endpoint,
                params.plan_params,
                in_forms,
                out_forms,
                EstimateInput {
                    input_form,
                    is_priced_settlement,
                    reference,
                    target,
                },
            )
            .await
        }
        (
            ChainCallInput::CurrentSettlementReference { .. }
            | ChainCallInput::InspectReferenceTier { .. }
            | ChainCallInput::EvaluateAuthorization { .. }
            | ChainCallInput::EvaluateAuthorizationBatch { .. }
            | ChainCallInput::ReadDeploymentAndLocators { .. }
            | ChainCallInput::ReadAssetSupplyAndParameterSets { .. }
            | ChainCallInput::ReadEntitlementTransitionsAndLocks { .. }
            | ChainCallInput::ReadGrantRequestsBatch { .. }
            | ChainCallInput::ReadAccountAndEnvelopeKeys { .. }
            | ChainCallInput::VerifyStateAndEventProofs { .. }
            | ChainCallInput::RecoverArchiveEnvelope { .. }
            | ChainCallInput::EstimateFeeAndResources { .. },
            ChainOutputForms::ReadServiceDeclaration(_)
            | ChainOutputForms::CurrentSettlementReference(_)
            | ChainOutputForms::InspectReferenceTier(_)
            | ChainOutputForms::EvaluateAuthorization(_)
            | ChainOutputForms::EvaluateAuthorizationBatch(_)
            | ChainOutputForms::ReadDeploymentAndLocators(_)
            | ChainOutputForms::ReadAssetSupplyAndParameterSets(_)
            | ChainOutputForms::ReadEntitlementTransitionsAndLocks(_)
            | ChainOutputForms::ReadGrantRequestsBatch(_)
            | ChainOutputForms::ReadAccountAndEnvelopeKeys(_)
            | ChainOutputForms::VerifyStateAndEventProofs(_)
            | ChainOutputForms::RecoverArchiveEnvelope(_)
            | ChainOutputForms::EstimateFeeAndResources(_),
        ) => Err(receipt_refusal(ctx, primary_slot)),
    }
}

fn run_pre_decode_acceptance(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    params: &ChainCallParams,
    input: &ChainCallInput<'_>,
    single_use_inspection: ChainSingleUseInspection,
) -> InternalCheckResult<ChainOutputForms> {
    let execution_scope = ctx
        .observation_context
        .stage_idempotency_key()
        .map_or(IdempotencyScopeKind::StageExecution, |key| key.scope_kind());
    let outcome = accept_chain(
        &ChainAcceptanceDeps,
        ChainAcceptanceParams {
            declaration: endpoint.declaration().clone(),
            plan_params: params.plan_params.clone(),
        },
        ChainAcceptancePayload {
            input_forms: params.input_forms,
            execution_scope,
            output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_inspection,
        },
    );
    match outcome {
        Ok(output_forms) => Ok(output_forms),
        Err(refusal) => Err(map_acceptance_refusal(ctx, endpoint, input, refusal)),
    }
}

fn map_acceptance_refusal(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    input: &ChainCallInput<'_>,
    refusal: ChainCompositionRefusal,
) -> Box<ChainError> {
    let primary_slot = ChainReceiptSlot::Input(input.primary_input_slot());
    let expected_output_slot = endpoint
        .declaration()
        .operation_declaration(ctx.operation)
        .output_slots
        .first()
        .copied()
        .unwrap_or(ChainOutputSlot::CurrentReference);

    match refusal {
        ChainCompositionRefusal::ArchiveReadPermissionDenied { .. } => {
            scope_violation_or_receipt_refusal(
                ctx,
                endpoint,
                ChainAccessScopeTarget::ArchiveHistoryDisabled,
                ChainReceiptSlot::CrossSlot(
                    ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
                ),
            )
        }
        ChainCompositionRefusal::HolderScopeWideningRefused { operation, .. } => {
            if !endpoint
                .declaration()
                .access_scope()
                .admits_operation(operation)
            {
                scope_violation_or_receipt_refusal(
                    ctx,
                    endpoint,
                    ChainAccessScopeTarget::DisallowedOperation(operation),
                    ChainReceiptSlot::CrossSlot(
                        ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
                    ),
                )
            } else {
                receipt_refusal(
                    ctx,
                    ChainReceiptSlot::CrossSlot(
                        ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
                    ),
                )
            }
        }
        ChainCompositionRefusal::AliasNamespaceScopeDenied { .. } => {
            if let ChainCallInput::ReadAssetSupplyAndParameterSets {
                query: AssetLedgerQueryTarget::AliasKey { namespace, .. },
                ..
            } = input
                && !endpoint
                    .declaration()
                    .access_scope()
                    .admits_namespace(namespace)
            {
                scope_violation_or_receipt_refusal(
                    ctx,
                    endpoint,
                    ChainAccessScopeTarget::DisallowedNamespace(namespace.clone()),
                    ChainReceiptSlot::CrossSlot(
                        ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
                    ),
                )
            } else {
                receipt_refusal(
                    ctx,
                    ChainReceiptSlot::CrossSlot(
                        ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
                    ),
                )
            }
        }
        ChainCompositionRefusal::SelectedChainDisagreement { .. }
        | ChainCompositionRefusal::InputChainDisagreement { .. }
        | ChainCompositionRefusal::ChainFormsMemberDisagreement { .. }
        | ChainCompositionRefusal::ChainFormsDeclaration { .. }
        | ChainCompositionRefusal::ChainFormsAlignmentRefused { .. }
        | ChainCompositionRefusal::WordLayoutConflict { .. }
        | ChainCompositionRefusal::PrincipalWidthConflict { .. }
        | ChainCompositionRefusal::EntitlementWidthConflict { .. } => receipt_refusal(
            ctx,
            ChainReceiptSlot::CrossSlot(
                ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ),
        ),
        ChainCompositionRefusal::PricedDeploymentRequiresSoftOrHigherTier { .. } => {
            receipt_refusal(
                ctx,
                ChainReceiptSlot::CrossSlot(
                    ChainCrossSlotRelation::PricedDeploymentRequiresSoftOrHigherTier,
                ),
            )
        }
        ChainCompositionRefusal::InadmissibleHashCardPolicy { .. } => receipt_refusal(
            ctx,
            ChainReceiptSlot::CrossSlot(
                ChainCrossSlotRelation::BaseRestrictsToPublicOrProjectDogfoodPolicy,
            ),
        ),
        ChainCompositionRefusal::InadmissibleProofTransportOperation { .. } => receipt_refusal(
            ctx,
            ChainReceiptSlot::CrossSlot(
                ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs,
            ),
        ),
        ChainCompositionRefusal::InadmissibleArchiveEnvelopeSourceOrForm { .. } => receipt_refusal(
            ctx,
            ChainReceiptSlot::CrossSlot(
                ChainCrossSlotRelation::RecoveredEnvelopeRestrictsToRecipientDeliveryRole,
            ),
        ),
        ChainCompositionRefusal::InadmissibleReadOnlyOutputCustody { .. } => {
            receipt_refusal(ctx, ChainReceiptSlot::Output(expected_output_slot))
        }
        ChainCompositionRefusal::UnknownIdentifierName { .. }
        | ChainCompositionRefusal::UnknownWireCode { .. }
        | ChainCompositionRefusal::OperationSlotDisagreement { .. }
        | ChainCompositionRefusal::DisallowedSagaRunExecutionScope { .. }
        | ChainCompositionRefusal::TlsTransportProfileDisagreement { .. }
        | ChainCompositionRefusal::InsufficientSettlementTier { .. }
        | ChainCompositionRefusal::UnsupportedServiceContentTermsForm { .. }
        | ChainCompositionRefusal::UnsupportedServicePaymentAssetForm { .. }
        | ChainCompositionRefusal::UnsupportedServiceVerifierForm { .. }
        | ChainCompositionRefusal::UnsupportedDeliveryStatementVersion { .. }
        | ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability { .. }
        | ChainCompositionRefusal::InadmissibleCommitmentScheme { .. }
        | ChainCompositionRefusal::InadmissibleMerkleCommitmentForm { .. }
        | ChainCompositionRefusal::InadmissibleSwarmLocatorForm { .. }
        | ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm { .. }
        | ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm { .. }
        | ChainCompositionRefusal::IncompatibleDeliveryStatementCollaborators { .. }
        | ChainCompositionRefusal::PlanExpectationViolated { .. }
        | ChainCompositionRefusal::UnexpectedSingleUseWrapper { .. }
        | ChainCompositionRefusal::SecretMaterialOnPublicChainSlot { .. }
        | ChainCompositionRefusal::InadmissibleSingleUsePublicForm { .. } => {
            receipt_refusal(ctx, primary_slot)
        }
    }
}

async fn run_call_chain_inner<'a>(
    deps: &'a ChainCallDeps,
    params: ChainCallParams,
    payload: ChainCallPayload<'a>,
) -> InternalCheckResult<ChainCallOutput> {
    let plan_op = params.plan_params.operation();
    let Some(endpoint) = deps.lookup_endpoint(params.identifier, params.endpoint_ordinal) else {
        return Err(Box::new(ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::UnselectedMember {
                member: None,
                operation: plan_op,
                identifier: params.identifier,
                recovered_input: None,
            },
            observation_context: Some(payload.observation_context),
        })));
    };

    if plan_op == ChainOperation::ReadServiceDeclaration
        || params.input_forms.operation() == ChainOperation::ReadServiceDeclaration
    {
        return Err(Box::new(ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ReceiptForm {
                member: Some(params.identifier),
                operation: ChainOperation::ReadServiceDeclaration,
                slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
                declaration_error: None,
                recovered_input: None,
            },
            observation_context: Some(payload.observation_context),
        })));
    }

    let ctx = CallErrorContext {
        member: params.identifier,
        operation: plan_op,
        observation_context: payload.observation_context,
    };

    let input = match payload.envelope {
        ChainInvocationEnvelope::Fresh(boxed_input) => *boxed_input,
        ChainInvocationEnvelope::ResumeByKey => {
            let expected_input_slot = endpoint
                .declaration()
                .operation_declaration(plan_op)
                .input_slots
                .first()
                .copied()
                .unwrap_or(ChainInputSlot::TargetSettlementTier);
            return Err(receipt_refusal(
                ctx,
                ChainReceiptSlot::Input(expected_input_slot),
            ));
        }
    };

    verify_operation_correlation_and_received_forms(ctx, &params, &input)?;
    let single_use_inspection = inspect_borrowed_single_use(ctx, &input)?;
    let output_forms =
        run_pre_decode_acceptance(ctx, endpoint, &params, &input, single_use_inspection)?;
    dispatch_operation(ctx, endpoint, params, output_forms, input).await
}

pub(super) fn dispatch_call_chain<'a>(
    deps: &'a ChainCallDeps,
    params: ChainCallParams,
    payload: ChainCallPayload<'a>,
) -> ChainCallFuture<'a> {
    let span = build_chain_call_span(&params, &payload);
    let timer = TelemetryTimer::start();
    Box::pin(
        async move {
            let outcome = run_call_chain_inner(deps, params, payload)
                .await
                .map_err(|boxed| *boxed);
            emit_chain_call_outcome_event(timer.elapsed_micros(), &outcome);
            outcome
        }
        .instrument(span),
    )
}
