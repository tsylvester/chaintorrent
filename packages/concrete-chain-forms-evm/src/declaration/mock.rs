//! Reusable `test-support` `Option`-override builders and standalone function mock for [`super`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use chain_forms_port::declaration::{
    ChainFormsIdentifier, ContentTermsFormExpectation, HashCardFormExpectation,
    PaymentAssetFormExpectation,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::settings::{
    EvmChainFormsSettings, EvmChainFormsSettingsOverrides, build_evm_chain_forms_settings,
};

use super::interface::{
    EVM_CHAIN_FORMS_MEMBER_DECLARATION, EvmChainFormsDeclaration,
    EvmChainFormsDeclarationConstructorParams, EvmChainFormsDeclarationDeps,
    EvmChainFormsDeclarationParams, EvmChainFormsDeclarationPayload,
    EvmChainFormsDeclarationReturn, EvmDeliveryTranscriptResolveParams, EvmIntentSignerCheckParams,
    EvmPopTranscriptResolveParams, EvmStagePlanCheck, EvmStagePlanParams,
    ResolveEvmChainFormsDeclarationFn,
};

/// Optional field overrides for [`build_evm_chain_forms_declaration_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclarationConstructorParamsOverrides {
    /// Optional replacement admitted Stage-1 `Base` EVM zero-setting configuration value.
    pub settings: Option<EvmChainFormsSettings>,
}

/// Builds valid [`EvmChainFormsDeclarationConstructorParams`] defaulting `settings` via [`build_evm_chain_forms_settings`].
#[must_use]
pub fn build_evm_chain_forms_declaration_constructor_params(
    overrides: EvmChainFormsDeclarationConstructorParamsOverrides,
) -> EvmChainFormsDeclarationConstructorParams {
    EvmChainFormsDeclarationConstructorParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_evm_chain_forms_settings(EvmChainFormsSettingsOverrides {})),
    }
}

/// Optional field overrides for [`build_evm_chain_forms_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclarationOverrides {
    /// Optional replacement admitted Stage-1 `Base` EVM zero-setting configuration value.
    pub settings: Option<EvmChainFormsSettings>,
}

/// Builds a valid admitted [`EvmChainFormsDeclaration`] bound to [`EVM_CHAIN_FORMS_MEMBER_DECLARATION`].
#[must_use]
pub fn build_evm_chain_forms_declaration(
    overrides: EvmChainFormsDeclarationOverrides,
) -> EvmChainFormsDeclaration {
    EvmChainFormsDeclaration {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_evm_chain_forms_settings(EvmChainFormsSettingsOverrides {})),
        port_declaration: EVM_CHAIN_FORMS_MEMBER_DECLARATION,
    }
}

/// Optional field overrides for [`build_evm_delivery_transcript_resolve_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmDeliveryTranscriptResolveParamsOverrides {
    /// Optional replacement delivery statement form descriptor.
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement verifiable-delivery settlement purpose.
    pub purpose: Option<DeliveryPurpose>,
}

/// Builds valid [`EvmDeliveryTranscriptResolveParams`] defaulting to `AlternativeDConjunctiveRegimeBMint` and `DeliveryPurpose::Mint`.
#[must_use]
pub fn build_evm_delivery_transcript_resolve_params(
    overrides: EvmDeliveryTranscriptResolveParamsOverrides,
) -> EvmDeliveryTranscriptResolveParams {
    EvmDeliveryTranscriptResolveParams {
        statement_form: overrides
            .statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint),
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
    }
}

/// Optional field overrides for [`build_evm_pop_transcript_resolve_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmPopTranscriptResolveParamsOverrides {
    /// Optional replacement recipient PoP statement form descriptor.
    pub pop_form: Option<PopStatementFormDescriptor>,
}

/// Builds valid [`EvmPopTranscriptResolveParams`] defaulting to [`PopStatementFormDescriptor::MlweCat5T1ShortKeyPop`].
#[must_use]
pub fn build_evm_pop_transcript_resolve_params(
    overrides: EvmPopTranscriptResolveParamsOverrides,
) -> EvmPopTranscriptResolveParams {
    EvmPopTranscriptResolveParams {
        pop_form: overrides
            .pop_form
            .unwrap_or(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
    }
}

/// Optional field overrides for [`build_evm_intent_signer_check_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmIntentSignerCheckParamsOverrides {
    /// Optional replacement candidate intent signature scheme identifier.
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement on-chain intent action kind.
    pub action_kind: Option<IntentActionKind>,
}

/// Builds valid [`EvmIntentSignerCheckParams`] defaulting to `SignatureSchemeId::MlDsa87` and `IntentActionKind::Lock`.
#[must_use]
pub fn build_evm_intent_signer_check_params(
    overrides: EvmIntentSignerCheckParamsOverrides,
) -> EvmIntentSignerCheckParams {
    EvmIntentSignerCheckParams {
        scheme_id: overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Lock),
    }
}

/// Optional field overrides for [`build_evm_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmStagePlanParamsOverrides {
    /// Optional replacement release compatibility-set form descriptor.
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement settlement finality tier floor.
    pub expected_settlement_tier_floor: Option<SettlementTierIdentifier>,
    /// Optional replacement hash-card form expectation.
    pub expected_hash_card_form: Option<HashCardFormExpectation>,
    /// Optional replacement content-terms form expectation.
    pub expected_content_terms_form: Option<ContentTermsFormExpectation>,
    /// Optional replacement payment-asset form expectation.
    pub expected_payment_asset_form: Option<PaymentAssetFormExpectation>,
}

/// Builds valid [`EvmStagePlanParams`] defaulting to `DualStage`, `Soft`, and unconstrained optional expectations.
#[must_use]
pub fn build_evm_stage_plan_params(overrides: EvmStagePlanParamsOverrides) -> EvmStagePlanParams {
    EvmStagePlanParams {
        release_compatibility_form: overrides
            .release_compatibility_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStage),
        expected_settlement_tier_floor: overrides
            .expected_settlement_tier_floor
            .unwrap_or(SettlementTierIdentifier::Soft),
        expected_hash_card_form: overrides
            .expected_hash_card_form
            .unwrap_or(HashCardFormExpectation::Unconstrained),
        expected_content_terms_form: overrides
            .expected_content_terms_form
            .unwrap_or(ContentTermsFormExpectation::Unconstrained),
        expected_payment_asset_form: overrides
            .expected_payment_asset_form
            .unwrap_or(PaymentAssetFormExpectation::Unconstrained),
    }
}

/// Fieldless overrides struct for [`build_evm_chain_forms_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclarationDepsOverrides {}

/// Builds a valid fieldless [`EvmChainFormsDeclarationDeps`] value.
#[must_use]
pub const fn build_evm_chain_forms_declaration_deps(
    overrides: EvmChainFormsDeclarationDepsOverrides,
) -> EvmChainFormsDeclarationDeps {
    let EvmChainFormsDeclarationDepsOverrides {} = overrides;
    EvmChainFormsDeclarationDeps {}
}

/// Optional field overrides for [`build_evm_chain_forms_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclarationParamsOverrides {
    /// Optional replacement routed chain-forms member identifier (defaults to [`ChainFormsIdentifier::Evm`]).
    pub expected_member: Option<ChainFormsIdentifier>,
    /// Optional replacement pre-fold check mode (defaults to [`EvmStagePlanCheck::GraphDiscoveryOnly`]).
    pub stage_plan_check: Option<EvmStagePlanCheck>,
}

/// Builds valid [`EvmChainFormsDeclarationParams`] defaulting to `ChainFormsIdentifier::Evm` and `EvmStagePlanCheck::GraphDiscoveryOnly`.
#[must_use]
pub fn build_evm_chain_forms_declaration_params(
    overrides: EvmChainFormsDeclarationParamsOverrides,
) -> EvmChainFormsDeclarationParams {
    EvmChainFormsDeclarationParams {
        expected_member: overrides
            .expected_member
            .unwrap_or(ChainFormsIdentifier::Evm),
        stage_plan_check: overrides
            .stage_plan_check
            .unwrap_or(EvmStagePlanCheck::GraphDiscoveryOnly),
    }
}

/// Optional field overrides for [`build_evm_chain_forms_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclarationPayloadOverrides {
    /// Optional replacement admitted Stage-1 `Base` EVM zero-setting configuration value.
    pub settings: Option<EvmChainFormsSettings>,
}

/// Builds valid [`EvmChainFormsDeclarationPayload`] defaulting `settings` via [`build_evm_chain_forms_settings`].
#[must_use]
pub fn build_evm_chain_forms_declaration_payload(
    overrides: EvmChainFormsDeclarationPayloadOverrides,
) -> EvmChainFormsDeclarationPayload {
    EvmChainFormsDeclarationPayload {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_evm_chain_forms_settings(EvmChainFormsSettingsOverrides {})),
    }
}

/// Standalone function mock implementing [`ResolveEvmChainFormsDeclarationFn`] with identical signature and zero extra parameters, returning built valid defaults.
pub fn mock_resolve_evm_chain_forms_declaration(
    deps: &EvmChainFormsDeclarationDeps,
    params: EvmChainFormsDeclarationParams,
    payload: EvmChainFormsDeclarationPayload,
) -> EvmChainFormsDeclarationReturn {
    let EvmChainFormsDeclarationDeps {} = *deps;
    let _ = params;
    Ok(build_evm_chain_forms_declaration(
        EvmChainFormsDeclarationOverrides {
            settings: Some(payload.settings),
        },
    ))
}

const _: ResolveEvmChainFormsDeclarationFn = mock_resolve_evm_chain_forms_declaration;
