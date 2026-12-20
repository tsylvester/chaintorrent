//! Reusable `test-support` builders for pre-fold service-declaration, settlement-reference, tier-inspection, and zero-gas authorization port structs in [`super`].

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetProduct, build_release_compatibility_set_product,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, build_tls_profile_descriptor,
};

use crate::declaration::{
    ChainAccessScope, ChainAccessScopeOverrides, ChainMemberDeclaration,
    ChainMemberDeclarationOverrides, ChainOperation, ChainStagePlanParams,
    ChainStagePlanParamsOverrides, build_chain_access_scope, build_chain_member_declaration,
    build_chain_stage_plan_params,
};
use crate::ledger_views::{
    AttemptContext, AttemptContextOverrides, AuthorizationBatchPageView,
    AuthorizationBatchPageViewOverrides, AuthorizationEvaluationBatchRequest,
    AuthorizationEvaluationBatchRequestOverrides, AuthorizationItemEvaluation,
    AuthorizationItemEvaluationOverrides, ChainIdentifier, ChainReadObservationContext,
    ChainReadObservationContextOverrides, ReferenceTierInspectionView,
    ReferenceTierInspectionViewOverrides, SettlementReference, SettlementReferenceOverrides,
    build_attempt_context, build_authorization_batch_page_view,
    build_authorization_evaluation_batch_request, build_authorization_item_evaluation,
    build_chain_read_observation_context, build_reference_tier_inspection_view,
    build_settlement_reference,
};

use super::interface_core_ops::{
    CurrentSettlementReferenceOutput, CurrentSettlementReferenceParams,
    CurrentSettlementReferencePayload, EvaluateAuthorizationBatchOutput,
    EvaluateAuthorizationBatchParams, EvaluateAuthorizationBatchPayload,
    EvaluateAuthorizationOutput, EvaluateAuthorizationParams, EvaluateAuthorizationPayload,
    InspectReferenceTierOutput, InspectReferenceTierParams, InspectReferenceTierPayload,
    ReadServiceDeclarationOutput, ReadServiceDeclarationParams, ReadServiceDeclarationPayload,
};

pub(super) const DEFAULT_BASE_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_OBSERVED_NOW_UNIX_SECONDS: u64 = 1_700_000_060;

pub(super) fn default_plan_params_for_operation(operation: ChainOperation) -> ChainStagePlanParams {
    build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(operation),
        ..ChainStagePlanParamsOverrides::default()
    })
}

/// Optional field overrides for [`build_read_service_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadServiceDeclarationParamsOverrides {
    /// Optional replacement `expected_chain`.
    pub expected_chain: Option<ChainIdentifier>,
    /// Optional replacement `required_access_scope`.
    pub required_access_scope: Option<ChainAccessScope>,
    /// Optional replacement `release_compatibility_form`.
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement `expected_tls_profile_form`.
    pub expected_tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement `target_minimum_tier`.
    pub target_minimum_tier: Option<SettlementTierIdentifier>,
}

/// Builds a valid [`ReadServiceDeclarationParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_service_declaration_params(
    overrides: ReadServiceDeclarationParamsOverrides,
) -> ReadServiceDeclarationParams {
    let expected_chain = overrides.expected_chain.unwrap_or(ChainIdentifier::Base);
    let default_release_form = match expected_chain {
        ChainIdentifier::Base => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainIdentifier::ChainPq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    ReadServiceDeclarationParams {
        expected_chain,
        required_access_scope: overrides.required_access_scope.unwrap_or_else(|| {
            build_chain_access_scope(ChainAccessScopeOverrides {
                chain_identifier: Some(expected_chain),
                ..ChainAccessScopeOverrides::default()
            })
        }),
        release_compatibility_form: overrides
            .release_compatibility_form
            .unwrap_or(default_release_form),
        expected_tls_profile_form: overrides
            .expected_tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        target_minimum_tier: overrides
            .target_minimum_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_read_service_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadServiceDeclarationPayloadOverrides {
    /// Optional replacement `expected_caip2_chain_id`.
    pub expected_caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement `release_compatibility_set`.
    pub release_compatibility_set: Option<Option<ReleaseCompatibilitySetProduct>>,
    /// Optional replacement `active_tls_profile`.
    pub active_tls_profile: Option<Option<TlsProfileDescriptor>>,
    /// Optional replacement `observed_now_unix_seconds`.
    pub observed_now_unix_seconds: Option<u64>,
}

/// Builds a valid [`ReadServiceDeclarationPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_service_declaration_payload(
    overrides: ReadServiceDeclarationPayloadOverrides,
) -> ReadServiceDeclarationPayload {
    ReadServiceDeclarationPayload {
        expected_caip2_chain_id: overrides.expected_caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(DEFAULT_BASE_CHAIN_ID),
            })
        }),
        release_compatibility_set: overrides.release_compatibility_set.unwrap_or_else(|| {
            Some(build_release_compatibility_set_product(
                ReleaseCompatibilitySetConstructorParamsOverrides::default(),
            ))
        }),
        active_tls_profile: overrides.active_tls_profile.unwrap_or_else(|| {
            Some(build_tls_profile_descriptor(
                TlsProfileDescriptorConstructorParamsOverrides::default(),
            ))
        }),
        observed_now_unix_seconds: overrides
            .observed_now_unix_seconds
            .unwrap_or(DEFAULT_OBSERVED_NOW_UNIX_SECONDS),
    }
}

/// Optional field overrides for [`build_read_service_declaration_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadServiceDeclarationOutputOverrides {
    /// Optional replacement `member_declaration`.
    pub member_declaration: Option<ChainMemberDeclaration>,
    /// Optional replacement `observed_head_reference`.
    pub observed_head_reference: Option<SettlementReference>,
}

/// Builds a valid [`ReadServiceDeclarationOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_service_declaration_output(
    overrides: ReadServiceDeclarationOutputOverrides,
) -> ReadServiceDeclarationOutput {
    ReadServiceDeclarationOutput {
        member_declaration: overrides.member_declaration.unwrap_or_else(|| {
            build_chain_member_declaration(ChainMemberDeclarationOverrides::default())
        }),
        observed_head_reference: overrides
            .observed_head_reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
    }
}

/// Optional field overrides for [`build_current_settlement_reference_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CurrentSettlementReferenceParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement `target_tier`.
    pub target_tier: Option<SettlementTierIdentifier>,
}

/// Builds a valid [`CurrentSettlementReferenceParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_current_settlement_reference_params(
    overrides: CurrentSettlementReferenceParamsOverrides,
) -> CurrentSettlementReferenceParams {
    CurrentSettlementReferenceParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::CurrentSettlementReference)
        }),
        target_tier: overrides
            .target_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_current_settlement_reference_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CurrentSettlementReferencePayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
}

/// Builds a valid [`CurrentSettlementReferencePayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_current_settlement_reference_payload(
    overrides: CurrentSettlementReferencePayloadOverrides,
) -> CurrentSettlementReferencePayload {
    CurrentSettlementReferencePayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_current_settlement_reference_output`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CurrentSettlementReferenceOutputOverrides {
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
}

/// Builds a valid [`CurrentSettlementReferenceOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_current_settlement_reference_output(
    overrides: CurrentSettlementReferenceOutputOverrides,
) -> CurrentSettlementReferenceOutput {
    CurrentSettlementReferenceOutput {
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
    }
}

/// Optional field overrides for [`build_inspect_reference_tier_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectReferenceTierParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds a valid [`InspectReferenceTierParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_inspect_reference_tier_params(
    overrides: InspectReferenceTierParamsOverrides,
) -> InspectReferenceTierParams {
    InspectReferenceTierParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::InspectReferenceTier)
        }),
    }
}

/// Optional field overrides for [`build_inspect_reference_tier_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectReferenceTierPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `checkpoint`.
    pub checkpoint: Option<SettlementReference>,
    /// Optional replacement `observed_now_unix_seconds`.
    pub observed_now_unix_seconds: Option<u64>,
}

/// Builds a valid [`InspectReferenceTierPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_inspect_reference_tier_payload(
    overrides: InspectReferenceTierPayloadOverrides,
) -> InspectReferenceTierPayload {
    InspectReferenceTierPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        checkpoint: overrides
            .checkpoint
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        observed_now_unix_seconds: overrides
            .observed_now_unix_seconds
            .unwrap_or(DEFAULT_OBSERVED_NOW_UNIX_SECONDS),
    }
}

/// Optional field overrides for [`build_inspect_reference_tier_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectReferenceTierOutputOverrides {
    /// Optional replacement `inspection`.
    pub inspection: Option<ReferenceTierInspectionView>,
    /// Optional replacement `replacement_reference`.
    pub replacement_reference: Option<Option<SettlementReference>>,
}

/// Builds a valid [`InspectReferenceTierOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_inspect_reference_tier_output(
    overrides: InspectReferenceTierOutputOverrides,
) -> InspectReferenceTierOutput {
    InspectReferenceTierOutput {
        inspection: overrides.inspection.unwrap_or_else(|| {
            build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides::default())
        }),
        replacement_reference: overrides.replacement_reference.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateAuthorizationParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds a valid [`EvaluateAuthorizationParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_evaluate_authorization_params(
    overrides: EvaluateAuthorizationParamsOverrides,
) -> EvaluateAuthorizationParams {
    EvaluateAuthorizationParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::EvaluateAuthorization)
        }),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateAuthorizationPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
}

/// Builds a valid [`EvaluateAuthorizationPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_evaluate_authorization_payload(
    overrides: EvaluateAuthorizationPayloadOverrides,
) -> EvaluateAuthorizationPayload {
    EvaluateAuthorizationPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        attempt_context: overrides
            .attempt_context
            .unwrap_or_else(|| build_attempt_context(AttemptContextOverrides::default())),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateAuthorizationOutputOverrides {
    /// Optional replacement `evaluation`.
    pub evaluation: Option<AuthorizationItemEvaluation>,
}

/// Builds a valid [`EvaluateAuthorizationOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_evaluate_authorization_output(
    overrides: EvaluateAuthorizationOutputOverrides,
) -> EvaluateAuthorizationOutput {
    EvaluateAuthorizationOutput {
        evaluation: overrides.evaluation.unwrap_or_else(|| {
            build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_batch_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateAuthorizationBatchParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds a valid [`EvaluateAuthorizationBatchParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_evaluate_authorization_batch_params(
    overrides: EvaluateAuthorizationBatchParamsOverrides,
) -> EvaluateAuthorizationBatchParams {
    EvaluateAuthorizationBatchParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::EvaluateAuthorizationBatch)
        }),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_batch_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateAuthorizationBatchPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `batch_request`.
    pub batch_request: Option<AuthorizationEvaluationBatchRequest>,
}

/// Builds a valid [`EvaluateAuthorizationBatchPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_evaluate_authorization_batch_payload(
    overrides: EvaluateAuthorizationBatchPayloadOverrides,
) -> EvaluateAuthorizationBatchPayload {
    EvaluateAuthorizationBatchPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        batch_request: overrides.batch_request.unwrap_or_else(|| {
            build_authorization_evaluation_batch_request(
                AuthorizationEvaluationBatchRequestOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_batch_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateAuthorizationBatchOutputOverrides {
    /// Optional replacement `page`.
    pub page: Option<AuthorizationBatchPageView>,
}

/// Builds a valid [`EvaluateAuthorizationBatchOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_evaluate_authorization_batch_output(
    overrides: EvaluateAuthorizationBatchOutputOverrides,
) -> EvaluateAuthorizationBatchOutput {
    EvaluateAuthorizationBatchOutput {
        page: overrides.page.unwrap_or_else(|| {
            build_authorization_batch_page_view(AuthorizationBatchPageViewOverrides::default())
        }),
    }
}
