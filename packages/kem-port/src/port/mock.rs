//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for identity bindings, seed-lineage types, stage parameters, inputs, and payloads in [`super`].

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParamsOverrides,
    build_capsule_product,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialProductConstructorParamsOverrides,
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParamsOverrides,
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    SingleUseCredentialProduct, SingleUseCredentialProductConstructorParamsOverrides,
    build_credential_product, build_issuance_secret_product, build_parameter_set_product,
    build_single_use_credential_product,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, build_deployment_id, build_entitlement_id,
};
use protocol_products::piece_geometry::{
    GroupIndex, GroupIndexConstructorParamsOverrides, build_group_index,
};

use crate::declaration::{
    KemOperation, KemStagePlanParams, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};

use super::interface::{
    KemAssetIdentityBinding, KemDecapsulateInput, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCoinSource, KemEncapsulateInput, KemEncapsulateParams, KemEncapsulatePayload,
    KemEntitlementIdentityBinding, KemIdentityBinding, KemIssueInput, KemIssueParams,
    KemIssuePayload, KemPublisherCapsuleSeed, KemPublisherSetupSeed, KemReissueInput,
    KemReissueParams, KemReissuePayload, KemSetupInput, KemSetupParams, KemSetupPayload,
    KemSetupSeedSource,
};

const DEFAULT_PUBLISHER_DERIVATION_SEED_BYTES: usize = 64;

fn default_publisher_derivation_seed() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: DEFAULT_PUBLISHER_DERIVATION_SEED_BYTES,
        }),
        secret_bytes: None,
    })
}

/// Optional field overrides for [`build_kem_asset_identity_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemAssetIdentityBindingOverrides {
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
}

/// Builds a valid [`KemAssetIdentityBinding`].
#[must_use]
pub fn build_kem_asset_identity_binding(
    overrides: KemAssetIdentityBindingOverrides,
) -> KemAssetIdentityBinding {
    KemAssetIdentityBinding {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_kem_entitlement_identity_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemEntitlementIdentityBindingOverrides {
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`EntitlementId`].
    pub entitlement_id: Option<EntitlementId>,
}

/// Builds a valid [`KemEntitlementIdentityBinding`].
#[must_use]
pub fn build_kem_entitlement_identity_binding(
    overrides: KemEntitlementIdentityBindingOverrides,
) -> KemEntitlementIdentityBinding {
    KemEntitlementIdentityBinding {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_kem_publisher_setup_seed`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemPublisherSetupSeedOverrides {
    /// Optional replacement `PublisherDerivationSeed` [`SecretWrapper`].
    pub asset_derivation_seed: Option<SecretWrapper>,
}

/// Builds a valid [`KemPublisherSetupSeed`] defaulting `asset_derivation_seed` to a `64`-byte `SecretFormDescriptor::PublisherDerivationSeed`.
#[must_use]
pub fn build_kem_publisher_setup_seed(
    overrides: KemPublisherSetupSeedOverrides,
) -> KemPublisherSetupSeed {
    KemPublisherSetupSeed {
        asset_derivation_seed: overrides
            .asset_derivation_seed
            .unwrap_or_else(default_publisher_derivation_seed),
    }
}

/// Optional field overrides for [`build_kem_publisher_capsule_seed`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemPublisherCapsuleSeedOverrides {
    /// Optional replacement `PublisherDerivationSeed` [`SecretWrapper`].
    pub asset_derivation_seed: Option<SecretWrapper>,
    /// Optional replacement zero-based [`GroupIndex`].
    pub piece_group_index: Option<GroupIndex>,
}

/// Builds a valid [`KemPublisherCapsuleSeed`] defaulting `asset_derivation_seed` to a `64`-byte `SecretFormDescriptor::PublisherDerivationSeed` and `piece_group_index` to `0`.
#[must_use]
pub fn build_kem_publisher_capsule_seed(
    overrides: KemPublisherCapsuleSeedOverrides,
) -> KemPublisherCapsuleSeed {
    KemPublisherCapsuleSeed {
        asset_derivation_seed: overrides
            .asset_derivation_seed
            .unwrap_or_else(default_publisher_derivation_seed),
        piece_group_index: overrides
            .piece_group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_kem_setup_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemSetupParamsOverrides {
    /// Optional replacement [`KemStagePlanParams`].
    pub plan_params: Option<KemStagePlanParams>,
}

/// Builds valid [`KemSetupParams`] defaulting to `(KemOperation::Setup, IdentityScope::Asset, None)`.
#[must_use]
pub fn build_kem_setup_params(overrides: KemSetupParamsOverrides) -> KemSetupParams {
    KemSetupParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Setup),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })
        }),
    }
}

/// Optional field overrides for [`build_kem_issue_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemIssueParamsOverrides {
    /// Optional replacement [`KemStagePlanParams`].
    pub plan_params: Option<KemStagePlanParams>,
}

/// Builds valid [`KemIssueParams`] defaulting to `(KemOperation::Issue, IdentityScope::Asset, Some(DeliveryPurpose::Mint))`.
#[must_use]
pub fn build_kem_issue_params(overrides: KemIssueParamsOverrides) -> KemIssueParams {
    KemIssueParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Issue),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
            })
        }),
    }
}

/// Optional field overrides for [`build_kem_reissue_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemReissueParamsOverrides {
    /// Optional replacement [`KemStagePlanParams`].
    pub plan_params: Option<KemStagePlanParams>,
}

/// Builds valid [`KemReissueParams`] defaulting to `(KemOperation::Reissue, IdentityScope::Asset, Some(DeliveryPurpose::Resale))`.
#[must_use]
pub fn build_kem_reissue_params(overrides: KemReissueParamsOverrides) -> KemReissueParams {
    KemReissueParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Reissue),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(Some(DeliveryPurpose::Resale)),
            })
        }),
    }
}

/// Optional field overrides for [`build_kem_encapsulate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemEncapsulateParamsOverrides {
    /// Optional replacement [`KemStagePlanParams`].
    pub plan_params: Option<KemStagePlanParams>,
}

/// Builds valid [`KemEncapsulateParams`] defaulting to `(KemOperation::Encapsulate, IdentityScope::Asset, None)`.
#[must_use]
pub fn build_kem_encapsulate_params(
    overrides: KemEncapsulateParamsOverrides,
) -> KemEncapsulateParams {
    KemEncapsulateParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Encapsulate),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })
        }),
    }
}

/// Optional field overrides for [`build_kem_decapsulate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemDecapsulateParamsOverrides {
    /// Optional replacement [`KemStagePlanParams`].
    pub plan_params: Option<KemStagePlanParams>,
}

/// Builds valid [`KemDecapsulateParams`] defaulting to `(KemOperation::Decapsulate, IdentityScope::Asset, None)`.
#[must_use]
pub fn build_kem_decapsulate_params(
    overrides: KemDecapsulateParamsOverrides,
) -> KemDecapsulateParams {
    KemDecapsulateParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Decapsulate),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })
        }),
    }
}

pub(super) fn default_c12_mp_cat5_parameter_set() -> ParameterSetProduct {
    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

pub(super) fn default_c12_mp_cat5_issuance_secret() -> IssuanceSecretProduct {
    build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
        form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

pub(super) fn default_c12_mp_cat5_credential() -> CredentialProduct {
    build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

fn default_c12_mp_cat5_single_use_credential() -> SingleUseCredentialProduct {
    build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

pub(super) fn default_c12_mp_cat5_capsule() -> CapsuleProduct {
    build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

fn default_asset_identity_binding() -> KemIdentityBinding {
    KemIdentityBinding::AssetDeployment(build_kem_asset_identity_binding(
        KemAssetIdentityBindingOverrides::default(),
    ))
}

/// Optional field overrides for [`build_kem_setup_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemSetupInputOverrides {
    /// Optional replacement [`KemSetupSeedSource`].
    pub seed_source: Option<KemSetupSeedSource>,
}

/// Builds a valid [`KemSetupInput`] defaulting `seed_source` to [`KemSetupSeedSource::FreshEntropy`].
#[must_use]
pub fn build_kem_setup_input(overrides: KemSetupInputOverrides) -> KemSetupInput {
    KemSetupInput {
        seed_source: overrides
            .seed_source
            .unwrap_or(KemSetupSeedSource::FreshEntropy),
    }
}

/// Optional field overrides for [`build_kem_setup_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemSetupPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`KemSetupInput`].
    pub input: Option<KemSetupInput>,
}

/// Builds a valid [`KemSetupPayload`].
#[must_use]
pub fn build_kem_setup_payload(overrides: KemSetupPayloadOverrides) -> KemSetupPayload {
    KemSetupPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides
            .input
            .unwrap_or_else(|| build_kem_setup_input(KemSetupInputOverrides::default())),
    }
}

/// Optional field overrides for [`build_kem_issue_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemIssueInputOverrides {
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only [`IssuanceSecretProduct`].
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement [`KemIdentityBinding`].
    pub identity_binding: Option<KemIdentityBinding>,
}

/// Builds a valid asset-scoped `C12MpCat5Asset` [`KemIssueInput`].
#[must_use]
pub fn build_kem_issue_input(overrides: KemIssueInputOverrides) -> KemIssueInput {
    KemIssueInput {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_c12_mp_cat5_parameter_set),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(default_c12_mp_cat5_issuance_secret),
        identity_binding: overrides
            .identity_binding
            .unwrap_or_else(default_asset_identity_binding),
    }
}

/// Optional field overrides for [`build_kem_issue_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemIssuePayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`KemIssueInput`].
    pub input: Option<KemIssueInput>,
}

/// Builds a valid asset-scoped `C12MpCat5Asset` [`KemIssuePayload`].
#[must_use]
pub fn build_kem_issue_payload(overrides: KemIssuePayloadOverrides) -> KemIssuePayload {
    KemIssuePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides
            .input
            .unwrap_or_else(|| build_kem_issue_input(KemIssueInputOverrides::default())),
    }
}

/// Optional field overrides for [`build_kem_reissue_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemReissueInputOverrides {
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only [`SingleUseCredentialProduct`].
    pub source_credential: Option<SingleUseCredentialProduct>,
    /// Optional replacement [`KemIdentityBinding`].
    pub identity_binding: Option<KemIdentityBinding>,
}

/// Builds a valid asset-scoped `C12MpCat5Asset` [`KemReissueInput`].
#[must_use]
pub fn build_kem_reissue_input(overrides: KemReissueInputOverrides) -> KemReissueInput {
    KemReissueInput {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_c12_mp_cat5_parameter_set),
        source_credential: overrides
            .source_credential
            .unwrap_or_else(default_c12_mp_cat5_single_use_credential),
        identity_binding: overrides
            .identity_binding
            .unwrap_or_else(default_asset_identity_binding),
    }
}

/// Optional field overrides for [`build_kem_reissue_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemReissuePayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`KemReissueInput`].
    pub input: Option<KemReissueInput>,
}

/// Builds a valid asset-scoped `C12MpCat5Asset` [`KemReissuePayload`].
#[must_use]
pub fn build_kem_reissue_payload(overrides: KemReissuePayloadOverrides) -> KemReissuePayload {
    KemReissuePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides
            .input
            .unwrap_or_else(|| build_kem_reissue_input(KemReissueInputOverrides::default())),
    }
}

/// Optional field overrides for [`build_kem_encapsulate_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemEncapsulateInputOverrides {
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`KemEncapsulateCoinSource`].
    pub coin_source: Option<KemEncapsulateCoinSource>,
}

/// Builds a valid asset-scoped `C12MpCat5Asset` [`KemEncapsulateInput`].
#[must_use]
pub fn build_kem_encapsulate_input(overrides: KemEncapsulateInputOverrides) -> KemEncapsulateInput {
    KemEncapsulateInput {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_c12_mp_cat5_parameter_set),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        coin_source: overrides
            .coin_source
            .unwrap_or(KemEncapsulateCoinSource::FreshEntropy),
    }
}

/// Optional field overrides for [`build_kem_encapsulate_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemEncapsulatePayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`KemEncapsulateInput`].
    pub input: Option<KemEncapsulateInput>,
}

/// Builds a valid asset-scoped `C12MpCat5Asset` [`KemEncapsulatePayload`].
#[must_use]
pub fn build_kem_encapsulate_payload(
    overrides: KemEncapsulatePayloadOverrides,
) -> KemEncapsulatePayload {
    KemEncapsulatePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_kem_encapsulate_input(KemEncapsulateInputOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_kem_decapsulate_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemDecapsulateInputOverrides {
    /// Optional replacement [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement [`CredentialProduct`].
    pub credential: Option<CredentialProduct>,
    /// Optional replacement [`CapsuleProduct`].
    pub capsule: Option<CapsuleProduct>,
    /// Optional replacement [`KemIdentityBinding`].
    pub identity_binding: Option<KemIdentityBinding>,
}

/// Builds a valid asset-scoped `C12MpCat5Asset` [`KemDecapsulateInput`].
#[must_use]
pub fn build_kem_decapsulate_input(overrides: KemDecapsulateInputOverrides) -> KemDecapsulateInput {
    KemDecapsulateInput {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_c12_mp_cat5_parameter_set),
        credential: overrides
            .credential
            .unwrap_or_else(default_c12_mp_cat5_credential),
        capsule: overrides
            .capsule
            .unwrap_or_else(default_c12_mp_cat5_capsule),
        identity_binding: overrides
            .identity_binding
            .unwrap_or_else(default_asset_identity_binding),
    }
}

/// Optional field overrides for [`build_kem_decapsulate_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemDecapsulatePayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`KemDecapsulateInput`].
    pub input: Option<KemDecapsulateInput>,
}

/// Builds a valid asset-scoped `C12MpCat5Asset` [`KemDecapsulatePayload`].
#[must_use]
pub fn build_kem_decapsulate_payload(
    overrides: KemDecapsulatePayloadOverrides,
) -> KemDecapsulatePayload {
    KemDecapsulatePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_kem_decapsulate_input(KemDecapsulateInputOverrides::default())
        }),
    }
}
