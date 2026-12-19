//! Reusable `test-support` builders for [`VerifiedBaseOperationScope`], [`VerifiedChainPqOperationScope`], and [`ChainStagePlanParams`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{ChainPqCaip2ChainId, Eip155Caip2ChainId};

use crate::ledger_views::ChainIdentifier;

use super::interface::{
    BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, ChainOperation,
    NonArchiveChainOperation,
};
use super::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainPqChainAccessScope, VerifiedBaseContractAllowlist,
    VerifiedChainPqContractAllowlist,
};
use super::interface_stage_plan::{
    ChainStagePlanParams, ChainStagePlanParamsConstructorParams, ValidatedBaseOperationScopeParams,
    ValidatedBaseStagePricingAndHashCard, ValidatedChainPqOperationScopeParams,
    ValidatedChainStagePlanBinding, ValidatedChainStagePlanParams, ValidatedOperationIncludedScope,
    VerifiedBaseOperationScope, VerifiedBaseOperationScopeConstructorParams,
    VerifiedChainPqOperationScope, VerifiedChainPqOperationScopeConstructorParams,
};
use super::mock::{
    BaseChainAccessScopeOverrides, ChainAccessScopeOverrides, ChainPqChainAccessScopeOverrides,
    build_base_chain_access_scope, build_chain_access_scope, build_chain_pq_chain_access_scope,
    default_chain_pq_caip2, default_eip155_caip2,
};

/// Optional field overrides for [`build_verified_base_operation_scope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseOperationScopeConstructorParamsOverrides {
    pub operation: Option<ChainOperation>,
    pub required_access_scope: Option<BaseChainAccessScope>,
}

/// Builds valid [`VerifiedBaseOperationScopeConstructorParams`].
#[must_use]
pub fn build_verified_base_operation_scope_constructor_params(
    overrides: VerifiedBaseOperationScopeConstructorParamsOverrides,
) -> VerifiedBaseOperationScopeConstructorParams {
    VerifiedBaseOperationScopeConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::EvaluateAuthorization),
        required_access_scope: overrides.required_access_scope.unwrap_or_else(|| {
            build_base_chain_access_scope(BaseChainAccessScopeOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_validated_base_operation_scope_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedBaseOperationScopeParamsOverrides {
    pub caip2_chain_id: Option<Eip155Caip2ChainId>,
    pub allowlisted_contracts: Option<Option<VerifiedBaseContractAllowlist>>,
    pub operation_and_scope: Option<ValidatedOperationIncludedScope>,
}

/// Builds valid [`ValidatedBaseOperationScopeParams`].
#[must_use]
pub fn build_validated_base_operation_scope_params(
    overrides: ValidatedBaseOperationScopeParamsOverrides,
) -> ValidatedBaseOperationScopeParams {
    ValidatedBaseOperationScopeParams {
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(default_eip155_caip2),
        allowlisted_contracts: overrides.allowlisted_contracts.unwrap_or(None),
        operation_and_scope: overrides.operation_and_scope.unwrap_or(
            ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
                target_operation: NonArchiveChainOperation::EvaluateAuthorization,
                additional_operations: BTreeSet::new(),
            },
        ),
    }
}

/// Optional field overrides for [`build_verified_base_operation_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedBaseOperationScopeOverrides {
    pub operation: Option<ChainOperation>,
    pub required_access_scope: Option<BaseChainAccessScope>,
}

/// Builds a validated [`VerifiedBaseOperationScope`].
#[must_use]
pub fn build_verified_base_operation_scope(
    overrides: VerifiedBaseOperationScopeOverrides,
) -> VerifiedBaseOperationScope {
    VerifiedBaseOperationScope::try_new(build_verified_base_operation_scope_constructor_params(
        VerifiedBaseOperationScopeConstructorParamsOverrides {
            operation: overrides.operation,
            required_access_scope: overrides.required_access_scope,
        },
    ))
    .expect("built VerifiedBaseOperationScopeConstructorParams admit operation")
}

/// Optional field overrides for [`build_verified_chain_pq_operation_scope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqOperationScopeConstructorParamsOverrides {
    pub operation: Option<ChainOperation>,
    pub required_access_scope: Option<ChainPqChainAccessScope>,
}

/// Builds valid [`VerifiedChainPqOperationScopeConstructorParams`].
#[must_use]
pub fn build_verified_chain_pq_operation_scope_constructor_params(
    overrides: VerifiedChainPqOperationScopeConstructorParamsOverrides,
) -> VerifiedChainPqOperationScopeConstructorParams {
    VerifiedChainPqOperationScopeConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::VerifyStateAndEventProofs),
        required_access_scope: overrides.required_access_scope.unwrap_or_else(|| {
            build_chain_pq_chain_access_scope(ChainPqChainAccessScopeOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_validated_chain_pq_operation_scope_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainPqOperationScopeParamsOverrides {
    pub caip2_chain_id: Option<ChainPqCaip2ChainId>,
    pub allowlisted_contracts: Option<Option<VerifiedChainPqContractAllowlist>>,
    pub operation_and_scope: Option<ValidatedOperationIncludedScope>,
}

/// Builds valid [`ValidatedChainPqOperationScopeParams`].
#[must_use]
pub fn build_validated_chain_pq_operation_scope_params(
    overrides: ValidatedChainPqOperationScopeParamsOverrides,
) -> ValidatedChainPqOperationScopeParams {
    ValidatedChainPqOperationScopeParams {
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(default_chain_pq_caip2),
        allowlisted_contracts: overrides.allowlisted_contracts.unwrap_or(None),
        operation_and_scope: overrides.operation_and_scope.unwrap_or(
            ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
                target_operation: NonArchiveChainOperation::VerifyStateAndEventProofs,
                additional_operations: BTreeSet::new(),
            },
        ),
    }
}

/// Optional field overrides for [`build_verified_chain_pq_operation_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedChainPqOperationScopeOverrides {
    pub operation: Option<ChainOperation>,
    pub required_access_scope: Option<ChainPqChainAccessScope>,
}

/// Builds a validated [`VerifiedChainPqOperationScope`].
#[must_use]
pub fn build_verified_chain_pq_operation_scope(
    overrides: VerifiedChainPqOperationScopeOverrides,
) -> VerifiedChainPqOperationScope {
    VerifiedChainPqOperationScope::try_new(
        build_verified_chain_pq_operation_scope_constructor_params(
            VerifiedChainPqOperationScopeConstructorParamsOverrides {
                operation: overrides.operation,
                required_access_scope: overrides.required_access_scope,
            },
        ),
    )
    .expect("built VerifiedChainPqOperationScopeConstructorParams admit operation")
}

/// Optional field overrides for [`build_validated_chain_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainStagePlanParamsOverrides {
    pub chain_binding: Option<ValidatedChainStagePlanBinding>,
    pub expected_content_terms_form: Option<Option<ContentTermsFormDescriptor>>,
    pub expected_payment_asset_form: Option<Option<PaymentAssetIdFormDescriptor>>,
    pub observation_correlation_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
}

/// Builds valid [`ValidatedChainStagePlanParams`].
#[must_use]
pub fn build_validated_chain_stage_plan_params(
    overrides: ValidatedChainStagePlanParamsOverrides,
) -> ValidatedChainStagePlanParams {
    ValidatedChainStagePlanParams {
        chain_binding: overrides.chain_binding.unwrap_or_else(|| {
            ValidatedChainStagePlanBinding::Base {
                operation_scope: build_verified_base_operation_scope(
                    VerifiedBaseOperationScopeOverrides::default(),
                ),
                pricing_and_hash_card: ValidatedBaseStagePricingAndHashCard::Unpriced {
                    minimum_tier: SettlementTierIdentifier::Soft,
                    expected_hash_card_form: Some(BaseUnpricedHashCardForm::PublicRightsHolder),
                },
                expected_verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                expected_archive_envelope_form: Some(
                    BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe,
                ),
            }
        }),
        expected_content_terms_form: overrides
            .expected_content_terms_form
            .unwrap_or(Some(ContentTermsFormDescriptor::RightsHolder)),
        expected_payment_asset_form: overrides
            .expected_payment_asset_form
            .unwrap_or(Some(PaymentAssetIdFormDescriptor::Caip19Native)),
        observation_correlation_scope: overrides
            .observation_correlation_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::StageExecution)),
    }
}

/// Optional field overrides for [`build_chain_stage_plan_params_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainStagePlanParamsConstructorParamsOverrides {
    pub operation: Option<ChainOperation>,
    pub expected_chain: Option<ChainIdentifier>,
    pub expected_chain_forms: Option<ChainFormsIdentifier>,
    pub required_access_scope: Option<ChainAccessScope>,
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    pub is_priced_deployment: Option<bool>,
    pub observation_correlation_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    pub expected_hash_card_form: Option<Option<DeploymentHashCardFormDescriptor>>,
    pub expected_content_terms_form: Option<Option<ContentTermsFormDescriptor>>,
    pub expected_verifier_form: Option<Option<VerifierForm>>,
    pub expected_payment_asset_form: Option<Option<PaymentAssetIdFormDescriptor>>,
    pub expected_archive_envelope_form: Option<Option<EnvelopeProductFormDescriptor>>,
}

/// Builds chain-aligned valid [`ChainStagePlanParamsConstructorParams`].
#[must_use]
pub fn build_chain_stage_plan_params_constructor_params(
    overrides: ChainStagePlanParamsConstructorParamsOverrides,
) -> ChainStagePlanParamsConstructorParams {
    let expected_chain = overrides.expected_chain.unwrap_or(ChainIdentifier::Base);
    let operation = overrides
        .operation
        .unwrap_or(ChainOperation::EvaluateAuthorization);
    let required_access_scope = overrides.required_access_scope.unwrap_or_else(|| {
        build_chain_access_scope(ChainAccessScopeOverrides {
            chain_identifier: Some(expected_chain),
            ..ChainAccessScopeOverrides::default()
        })
    });
    let is_priced_deployment = overrides.is_priced_deployment.unwrap_or(false);
    let default_hash_card = if is_priced_deployment && expected_chain == ChainIdentifier::Base {
        Some(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage)
    } else {
        Some(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder)
    };
    ChainStagePlanParamsConstructorParams {
        operation,
        expected_chain,
        expected_chain_forms: overrides
            .expected_chain_forms
            .unwrap_or_else(|| expected_chain.chain_forms_identifier()),
        required_access_scope,
        release_compatibility_form: overrides
            .release_compatibility_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStage),
        minimum_settlement_tier: overrides
            .minimum_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        is_priced_deployment,
        observation_correlation_scope: overrides
            .observation_correlation_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        expected_hash_card_form: overrides
            .expected_hash_card_form
            .unwrap_or(default_hash_card),
        expected_content_terms_form: overrides
            .expected_content_terms_form
            .unwrap_or(Some(ContentTermsFormDescriptor::RightsHolder)),
        expected_verifier_form: overrides
            .expected_verifier_form
            .unwrap_or(Some(VerifierForm::Lnp22VeCat5RegimeB)),
        expected_payment_asset_form: overrides
            .expected_payment_asset_form
            .unwrap_or(Some(PaymentAssetIdFormDescriptor::Caip19Native)),
        expected_archive_envelope_form: overrides
            .expected_archive_envelope_form
            .unwrap_or(Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe)),
    }
}

/// Optional field overrides for [`build_chain_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainStagePlanParamsOverrides {
    pub operation: Option<ChainOperation>,
    pub expected_chain: Option<ChainIdentifier>,
    pub expected_chain_forms: Option<ChainFormsIdentifier>,
    pub required_access_scope: Option<ChainAccessScope>,
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    pub is_priced_deployment: Option<bool>,
    pub observation_correlation_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    pub expected_hash_card_form: Option<Option<DeploymentHashCardFormDescriptor>>,
    pub expected_content_terms_form: Option<Option<ContentTermsFormDescriptor>>,
    pub expected_verifier_form: Option<Option<VerifierForm>>,
    pub expected_payment_asset_form: Option<Option<PaymentAssetIdFormDescriptor>>,
    pub expected_archive_envelope_form: Option<Option<EnvelopeProductFormDescriptor>>,
}

/// Builds a validated [`ChainStagePlanParams`].
#[must_use]
pub fn build_chain_stage_plan_params(
    overrides: ChainStagePlanParamsOverrides,
) -> ChainStagePlanParams {
    ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
        ChainStagePlanParamsConstructorParamsOverrides {
            operation: overrides.operation,
            expected_chain: overrides.expected_chain,
            expected_chain_forms: overrides.expected_chain_forms,
            required_access_scope: overrides.required_access_scope,
            release_compatibility_form: overrides.release_compatibility_form,
            minimum_settlement_tier: overrides.minimum_settlement_tier,
            is_priced_deployment: overrides.is_priced_deployment,
            observation_correlation_scope: overrides.observation_correlation_scope,
            expected_hash_card_form: overrides.expected_hash_card_form,
            expected_content_terms_form: overrides.expected_content_terms_form,
            expected_verifier_form: overrides.expected_verifier_form,
            expected_payment_asset_form: overrides.expected_payment_asset_form,
            expected_archive_envelope_form: overrides.expected_archive_envelope_form,
        },
    ))
    .expect("built ChainStagePlanParamsConstructorParams satisfy stage-plan invariants")
}
