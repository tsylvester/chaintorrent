//! Common pre-dispatch gates, received wrapper descriptor checks, non-consuming borrowed single-use inspection, and shared reference/scope/pagination validators for [`super::call_chain`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::{PrincipalId, SettlementTierIdentifier};

use crate::acceptance::ChainSingleUseInspection;
use crate::declaration::{
    ChainInputForms, ChainInputSlot, ChainOperation, ChainStagePlanParams,
    ResourceEstimationInputForm,
};
use crate::error::{
    ChainAccessScopeTarget, ChainError, ChainReceiptSlot, ChainValidErrorParams,
    ChainValidFailureEnvelope, ChainVerifiedScopeRejection,
    ChainVerifiedScopeRejectionConstructorParams,
};
use crate::ledger_views::{
    AttemptContext, ChainIdentifier, ChainReadObservationContext, SettlementReference,
};
use crate::port::{AssetLedgerQueryTarget, ResourceEstimationTarget};

use super::interface::{
    ChainCallInput, ChainCallParams, ChainRegisteredEndpoint, InternalCheckResult,
};

#[derive(Clone, Copy, Debug)]
pub(super) struct CallErrorContext {
    pub(super) member: ChainIdentifier,
    pub(super) operation: ChainOperation,
    pub(super) observation_context: ChainReadObservationContext,
}

pub(super) fn receipt_refusal(ctx: CallErrorContext, slot: ChainReceiptSlot) -> Box<ChainError> {
    Box::new(ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::ReceiptForm {
            member: Some(ctx.member),
            operation: ctx.operation,
            slot,
            declaration_error: None,
            recovered_input: None,
        },
        observation_context: Some(ctx.observation_context),
    }))
}

pub(super) fn scope_violation_or_receipt_refusal(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    target: ChainAccessScopeTarget,
    fallback_slot: ChainReceiptSlot,
) -> Box<ChainError> {
    let active_scope = endpoint.declaration().access_scope().clone();
    match ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
        active_scope,
        target,
    }) {
        Ok(rejection) => Box::new(ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ScopeViolation {
                operation: ctx.operation,
                rejection,
                recovered_input: None,
            },
            observation_context: Some(ctx.observation_context),
        })),
        Err(_) => receipt_refusal(ctx, fallback_slot),
    }
}

pub(super) fn ensure_contract_admitted(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    contract: &PrincipalId,
    fallback_slot: ChainReceiptSlot,
) -> InternalCheckResult<()> {
    let caps = endpoint.declaration().service_capabilities();
    let registry_contract = caps.registry_contract();
    let adapter_registry_contract = caps.adapter_registry_contract();
    if !endpoint.declaration().access_scope().admits_contract(
        contract,
        registry_contract,
        adapter_registry_contract,
    ) {
        return Err(scope_violation_or_receipt_refusal(
            ctx,
            endpoint,
            ChainAccessScopeTarget::DisallowedContract {
                contract: contract.clone(),
                registry_contract: registry_contract.clone(),
                adapter_registry_contract: adapter_registry_contract.clone(),
            },
            fallback_slot,
        ));
    }
    Ok(())
}

pub(super) fn validate_settlement_reference_for_stage(
    reference: &SettlementReference,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: &ChainStagePlanParams,
) -> bool {
    let expected_chain = endpoint.chain_identifier();
    let expected_chain_id = endpoint
        .declaration()
        .service_capabilities()
        .caip2_chain_id()
        .chain_id();
    reference.chain_identifier() == expected_chain
        && reference.chain_id_number() == expected_chain_id
        && reference.satisfies_minimum_tier(plan_params.minimum_settlement_tier())
        && SettlementTierIdentifier::validate_for_deployment_pricing(
            reference.settlement_tier(),
            plan_params.is_priced_deployment(),
        )
        .is_ok()
}

pub(super) fn ensure_stage_reference(
    ctx: CallErrorContext,
    reference: &SettlementReference,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: &ChainStagePlanParams,
    slot: ChainReceiptSlot,
) -> InternalCheckResult<()> {
    if !validate_settlement_reference_for_stage(reference, endpoint, plan_params) {
        return Err(receipt_refusal(ctx, slot));
    }
    Ok(())
}

pub(super) fn verify_checked_pagination(
    page_offset: u32,
    page_items: usize,
    total_items: u32,
    next_page_offset: Option<u32>,
    max_page_items: u16,
) -> bool {
    if page_items > usize::from(max_page_items) {
        return false;
    }
    let Ok(len_u32) = u32::try_from(page_items) else {
        return false;
    };
    let Some(end_offset) = page_offset.checked_add(len_u32) else {
        return false;
    };
    if end_offset > total_items {
        return false;
    }
    match next_page_offset {
        None => end_offset == total_items || page_items == 0,
        Some(next) => next == end_offset && end_offset < total_items && next > page_offset,
    }
}

pub(super) fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0_u8)
}

fn attempt_context_matches_forms(
    ctx: &AttemptContext,
    asset_root_scheme: protocol_products::merkle_commitment::CommitmentSchemeId,
    deployment_id_form: protocol_products::deployment_identity::DeploymentIdFormDescriptor,
    principal_form: protocol_products::deployment_identity::PrincipalIdFormDescriptor,
    entitlement_form: protocol_products::deployment_identity::EntitlementIdFormDescriptor,
    handshake_key_form: protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor,
    interval_form: protocol_products::deployment_identity::IntervalIndexFormDescriptor,
) -> bool {
    ctx.asset_root().scheme_id() == asset_root_scheme
        && ctx.deployment_id().form_descriptor() == deployment_id_form
        && ctx.entitlement_contract().form_descriptor() == principal_form
        && ctx.holder_principal().form_descriptor() == principal_form
        && ctx.entitlement_id().form_descriptor() == entitlement_form
        && ctx.bound_handshake_key().form_descriptor() == handshake_key_form
        && ctx.credential_interval().form_descriptor() == interval_form
}

fn received_wrappers_match_input_forms(
    input: &ChainCallInput<'_>,
    input_forms: ChainInputForms,
) -> bool {
    match (input, input_forms) {
        (
            ChainCallInput::CurrentSettlementReference { target_tier },
            ChainInputForms::CurrentSettlementReference(forms),
        ) => *target_tier == forms.target_settlement_tier,
        (ChainCallInput::InspectReferenceTier { .. }, ChainInputForms::InspectReferenceTier(_)) => {
            true
        }
        (
            ChainCallInput::EvaluateAuthorization {
                attempt_context, ..
            },
            ChainInputForms::EvaluateAuthorization(forms),
        ) => attempt_context_matches_forms(
            attempt_context,
            forms.asset_root_scheme,
            forms.deployment_id_form,
            forms.principal_form,
            forms.entitlement_form,
            forms.handshake_key_form,
            forms.interval_form,
        ),
        (
            ChainCallInput::EvaluateAuthorizationBatch { batch_request },
            ChainInputForms::EvaluateAuthorizationBatch(forms),
        ) => batch_request.contexts().iter().all(|ctx| {
            attempt_context_matches_forms(
                ctx,
                forms.asset_root_scheme,
                forms.deployment_id_form,
                forms.principal_form,
                forms.entitlement_form,
                forms.handshake_key_form,
                forms.interval_form,
            )
        }),
        (
            ChainCallInput::ReadDeploymentAndLocators { deployment_id, .. },
            ChainInputForms::ReadDeploymentAndLocators(forms),
        ) => deployment_id.form_descriptor() == forms.deployment_id_form,
        (
            ChainCallInput::ReadAssetSupplyAndParameterSets { query, .. },
            ChainInputForms::ReadAssetSupplyAndParameterSets(forms),
        ) => match query {
            AssetLedgerQueryTarget::AssetRoot {
                asset_root,
                root_product,
            } => {
                !forms.uses_alias_lookup
                    && forms.asset_root_form.scheme_id() == Some(asset_root.scheme_id())
                    && root_product
                        .as_ref()
                        .is_none_or(|p| p.form() == forms.asset_root_form)
            }
            AssetLedgerQueryTarget::AliasKey { .. } => forms.uses_alias_lookup,
        },
        (
            ChainCallInput::ReadEntitlementTransitionsAndLocks {
                entitlement_contract,
                entitlement_id,
                target_interval,
                ..
            },
            ChainInputForms::ReadEntitlementTransitionsAndLocks(forms),
        ) => {
            entitlement_contract.form_descriptor() == forms.principal_form
                && entitlement_id.form_descriptor() == forms.entitlement_form
                && target_interval
                    .as_ref()
                    .is_none_or(|iv| iv.form_descriptor() == forms.interval_form)
        }
        (
            ChainCallInput::ReadGrantRequestsBatch {
                asset_root,
                requester_filter,
                ..
            },
            ChainInputForms::ReadGrantRequestsBatch(forms),
        ) => {
            forms.asset_root_form.scheme_id() == Some(asset_root.scheme_id())
                && requester_filter
                    .as_ref()
                    .is_none_or(|req| req.form_descriptor() == forms.requester_principal_form)
        }
        (
            ChainCallInput::ReadAccountAndEnvelopeKeys {
                account_principal, ..
            },
            ChainInputForms::ReadAccountAndEnvelopeKeys(forms),
        ) => account_principal.form_descriptor() == forms.account_principal_form,
        (
            ChainCallInput::VerifyStateAndEventProofs {
                state_slot_queries,
                event_log_queries,
                ..
            },
            ChainInputForms::VerifyStateAndEventProofs(forms),
        ) => {
            state_slot_queries
                .iter()
                .all(|q| q.account_principal.form_descriptor() == forms.target_principal_form)
                && event_log_queries
                    .iter()
                    .all(|q| q.emitting_contract.form_descriptor() == forms.target_principal_form)
        }
        (
            ChainCallInput::RecoverArchiveEnvelope { lookup_key, .. },
            ChainInputForms::RecoverArchiveEnvelope(forms),
        ) => {
            lookup_key.entitlement_contract().form_descriptor() == forms.principal_form
                && lookup_key.entitlement_id().form_descriptor() == forms.entitlement_form
                && lookup_key.interval_index().form_descriptor() == forms.interval_form
        }
        (
            ChainCallInput::EstimateFeeAndResources {
                input_form, target, ..
            },
            ChainInputForms::EstimateFeeAndResources(forms),
        ) => {
            if *input_form != forms.target_form {
                return false;
            }
            match (target, forms.target_form) {
                (
                    ResourceEstimationTarget::UnsignedIntentCall {
                        action_kind,
                        acting_principal,
                        target_contract,
                        ..
                    },
                    ResourceEstimationInputForm::UnsignedIntentTranscript(_),
                ) => {
                    *action_kind == forms.action_kind
                        && acting_principal.form_descriptor() == forms.acting_principal_form
                        && target_contract.form_descriptor() == forms.acting_principal_form
                }
                (
                    ResourceEstimationTarget::DeliveryStatementBundle { action_kind, .. },
                    ResourceEstimationInputForm::StatementTranscript(_),
                ) => *action_kind == forms.action_kind,
                (
                    ResourceEstimationTarget::SignedIntentBorrow { signed_intent },
                    ResourceEstimationInputForm::BorrowedSignedIntent(expected_form),
                ) => signed_intent.form_descriptor() == expected_form,
                (
                    ResourceEstimationTarget::ClaimVoucherBorrow { claim_voucher },
                    ResourceEstimationInputForm::BorrowedClaimVoucher(expected_form),
                ) => claim_voucher.form_descriptor() == expected_form,
                (
                    ResourceEstimationTarget::UnsignedIntentCall { .. }
                    | ResourceEstimationTarget::DeliveryStatementBundle { .. }
                    | ResourceEstimationTarget::SignedIntentBorrow { .. }
                    | ResourceEstimationTarget::ClaimVoucherBorrow { .. },
                    ResourceEstimationInputForm::UnsignedIntentTranscript(_)
                    | ResourceEstimationInputForm::StatementTranscript(_)
                    | ResourceEstimationInputForm::BorrowedSignedIntent(_)
                    | ResourceEstimationInputForm::BorrowedClaimVoucher(_),
                ) => false,
            }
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
            ChainInputForms::ReadServiceDeclaration(_)
            | ChainInputForms::CurrentSettlementReference(_)
            | ChainInputForms::InspectReferenceTier(_)
            | ChainInputForms::EvaluateAuthorization(_)
            | ChainInputForms::EvaluateAuthorizationBatch(_)
            | ChainInputForms::ReadDeploymentAndLocators(_)
            | ChainInputForms::ReadAssetSupplyAndParameterSets(_)
            | ChainInputForms::ReadEntitlementTransitionsAndLocks(_)
            | ChainInputForms::ReadGrantRequestsBatch(_)
            | ChainInputForms::ReadAccountAndEnvelopeKeys(_)
            | ChainInputForms::VerifyStateAndEventProofs(_)
            | ChainInputForms::RecoverArchiveEnvelope(_)
            | ChainInputForms::EstimateFeeAndResources(_),
        ) => false,
    }
}

pub(super) fn verify_operation_correlation_and_received_forms(
    ctx: CallErrorContext,
    params: &ChainCallParams,
    input: &ChainCallInput<'_>,
) -> InternalCheckResult<()> {
    let slot = ChainReceiptSlot::Input(input.primary_input_slot());
    let plan_op = params.plan_params.operation();
    if input.operation() != plan_op || params.input_forms.operation() != plan_op {
        return Err(receipt_refusal(ctx, slot));
    }
    if ctx
        .observation_context
        .settlement_reference()
        .chain_identifier()
        != params.identifier
    {
        return Err(receipt_refusal(ctx, slot));
    }
    match (
        ctx.observation_context.stage_idempotency_key(),
        params.plan_params.observation_correlation_scope(),
    ) {
        (None, Some(_)) => return Err(receipt_refusal(ctx, slot)),
        (Some(stage_key), Some(expected_scope)) => {
            if stage_key.scope_kind() != IdempotencyScopeKind::SagaRun
                && stage_key.scope_kind() != expected_scope.into_scope_kind()
            {
                return Err(receipt_refusal(ctx, slot));
            }
        }
        (None, None) | (Some(_), None) => {}
    }
    if !received_wrappers_match_input_forms(input, params.input_forms) {
        return Err(receipt_refusal(ctx, slot));
    }
    Ok(())
}

fn wrap_borrowed_public_single_use(
    ctx: CallErrorContext,
    custody_bytes: Option<&[u8]>,
    material_kind: PublicSingleUseMaterialKind,
) -> InternalCheckResult<ChainSingleUseInspection> {
    let slot = ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget);
    let Some(bytes) = custody_bytes else {
        return Err(receipt_refusal(ctx, slot));
    };
    if bytes.len() < MIN_SINGLE_USE_BYTE_LENGTH {
        return Err(receipt_refusal(ctx, slot));
    }
    Ok(ChainSingleUseInspection::BorrowedReceiptWrapper(
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length: bytes.len(),
        },
    ))
}

pub(super) fn inspect_borrowed_single_use(
    ctx: CallErrorContext,
    input: &ChainCallInput<'_>,
) -> InternalCheckResult<ChainSingleUseInspection> {
    match input {
        ChainCallInput::EstimateFeeAndResources {
            target: ResourceEstimationTarget::SignedIntentBorrow { signed_intent },
            ..
        } => wrap_borrowed_public_single_use(
            ctx,
            signed_intent.expose_for_custody().ok(),
            PublicSingleUseMaterialKind::SignedIntent,
        ),
        ChainCallInput::EstimateFeeAndResources {
            target: ResourceEstimationTarget::ClaimVoucherBorrow { claim_voucher },
            ..
        } => wrap_borrowed_public_single_use(
            ctx,
            claim_voucher.expose_for_custody().ok(),
            PublicSingleUseMaterialKind::ClaimVoucher,
        ),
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
        | ChainCallInput::EstimateFeeAndResources {
            target:
                ResourceEstimationTarget::UnsignedIntentCall { .. }
                | ResourceEstimationTarget::DeliveryStatementBundle { .. },
            ..
        } => Ok(ChainSingleUseInspection::FoldDeclarationOnly),
    }
}
