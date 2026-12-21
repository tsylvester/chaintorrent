//! Reusable `test-support` `Option`-override builders for params, payload, and nested sub-record structs in [`super`].

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_entitlement_id,
    build_interval_index, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderOverrides, CustodyDerivationBranch, CustodyRecordKind,
    CustodyStagePlanParams, CustodyStagePlanParamsOverrides, DeviceRole, IssuanceCustodyOrigin,
    build_custody_blob_header, build_custody_stage_plan_params,
};

use super::interface::{
    CustodiedIssuanceSecretMaterial, CustodyFamilyInput, CustodyInputFormProjectionParams,
    CustodyInvocationEnvelope, CustodyOutputFormProjectionParams, CustodyPortParams,
    CustodyPortPayload, HeldEnvelopeUpgradeTarget, ProvisionedRecipientEnvelopeKey,
    RecoveredEntitlementEnvelope,
};

pub use super::mock_requests::{
    FinalizeVerifiedUpgradeRequestOverrides, PersistEntitlementEnvelopeRequestOverrides,
    ProvisionDeviceAndEnvelopeSecretsRequestOverrides, ProvisionRootAuthorityRequestOverrides,
    PurgeRevokedDeviceCustodyRequestOverrides, ReadCustodiedMaterialRequestOverrides,
    RecoverRootFromHolderSeedRequestOverrides, StoreErasedRzIssuanceSecretRequestOverrides,
    VerifyAndStageInPlaceUpgradeRequestOverrides, build_finalize_verified_upgrade_request,
    build_persist_entitlement_envelope_request,
    build_provision_device_and_envelope_secrets_request, build_provision_root_authority_request,
    build_purge_revoked_device_custody_request, build_read_custodied_material_request,
    build_recover_root_from_holder_seed_request, build_store_erased_rz_issuance_secret_request,
    build_verify_and_stage_in_place_upgrade_request,
};
pub use super::mock_responses::{
    PersistEntitlementEnvelopeResponseOverrides,
    ProvisionDeviceAndEnvelopeSecretsResponseOverrides, ProvisionRootAuthorityResponseOverrides,
    StoreErasedRzIssuanceSecretResponseOverrides, VerifyAndStageInPlaceUpgradeResponseOverrides,
    build_persist_entitlement_envelope_response,
    build_provision_device_and_envelope_secrets_response, build_provision_root_authority_response,
    build_store_erased_rz_issuance_secret_response,
    build_verify_and_stage_in_place_upgrade_response,
};
pub use super::mock_responses_lifecycle::{
    FinalizeVerifiedUpgradeResponseOverrides, PurgeRevokedDeviceCustodyResponseOverrides,
    ReadCustodiedMaterialResponseOverrides, RecoverRootFromHolderSeedResponseOverrides,
    build_finalize_verified_upgrade_response, build_purge_revoked_device_custody_response,
    build_read_custodied_material_response, build_recover_root_from_holder_seed_response,
};

/// Optional field overrides for [`build_custody_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyPortParamsOverrides {
    /// Optional replacement [`CustodyStagePlanParams`].
    pub plan_params: Option<CustodyStagePlanParams>,
}

/// Builds a valid [`CustodyPortParams`] defaulting to `Root` `ProvisionRootAuthority` `V1`.
#[must_use]
pub fn build_custody_port_params(overrides: CustodyPortParamsOverrides) -> CustodyPortParams {
    CustodyPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_custody_port_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyPortPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`CustodyInvocationEnvelope`].
    pub envelope: Option<CustodyInvocationEnvelope>,
}

/// Builds a valid [`CustodyPortPayload`] defaulting to a `Fresh` `ProvisionRootAuthority` request.
#[must_use]
pub fn build_custody_port_payload(overrides: CustodyPortPayloadOverrides) -> CustodyPortPayload {
    CustodyPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            CustodyInvocationEnvelope::Fresh(Box::new(CustodyFamilyInput::ProvisionRootAuthority(
                Box::new(build_provision_root_authority_request(
                    ProvisionRootAuthorityRequestOverrides::default(),
                )),
            )))
        }),
    }
}

/// Optional field overrides for [`build_custody_input_form_projection_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyInputFormProjectionParamsOverrides {
    /// Optional replacement [`CustodyStagePlanParams`].
    pub plan_params: Option<CustodyStagePlanParams>,
}

/// Builds a valid [`CustodyInputFormProjectionParams`].
#[must_use]
pub fn build_custody_input_form_projection_params(
    overrides: CustodyInputFormProjectionParamsOverrides,
) -> CustodyInputFormProjectionParams {
    CustodyInputFormProjectionParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_custody_output_form_projection_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyOutputFormProjectionParamsOverrides {
    /// Optional replacement [`CustodyStagePlanParams`].
    pub plan_params: Option<CustodyStagePlanParams>,
}

/// Builds a valid [`CustodyOutputFormProjectionParams`].
#[must_use]
pub fn build_custody_output_form_projection_params(
    overrides: CustodyOutputFormProjectionParamsOverrides,
) -> CustodyOutputFormProjectionParams {
    CustodyOutputFormProjectionParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_provisioned_recipient_envelope_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvisionedRecipientEnvelopeKeyOverrides {
    /// Optional replacement [`CustodyBlobHeader`].
    pub blob_header: Option<CustodyBlobHeader>,
    /// Optional replacement [`EnvelopePublicKeyProduct`].
    pub public_key: Option<EnvelopePublicKeyProduct>,
}

/// Builds a valid [`ProvisionedRecipientEnvelopeKey`] defaulting to `Root` `RecipientEnvelopeSecret` and `ModuleLweCat5Recipient`.
#[must_use]
pub fn build_provisioned_recipient_envelope_key(
    overrides: ProvisionedRecipientEnvelopeKeyOverrides,
) -> ProvisionedRecipientEnvelopeKey {
    ProvisionedRecipientEnvelopeKey {
        blob_header: overrides.blob_header.unwrap_or_else(|| {
            build_custody_blob_header(CustodyBlobHeaderOverrides {
                device_role: Some(DeviceRole::Root),
                record_kind: Some(CustodyRecordKind::RecipientEnvelopeSecret),
                derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
                ..Default::default()
            })
        }),
        public_key: overrides.public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_held_envelope_upgrade_target`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldEnvelopeUpgradeTargetOverrides {
    /// Optional replacement [`EntitlementId`].
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement [`IntervalIndex`].
    pub interval_index: Option<IntervalIndex>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`EnvelopeProduct`].
    pub envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`HeldEnvelopeUpgradeTarget`] defaulting to `C12MpCat5Asset` with an aligned `EnvelopeProduct`.
#[must_use]
pub fn build_held_envelope_upgrade_target(
    overrides: HeldEnvelopeUpgradeTargetOverrides,
) -> HeldEnvelopeUpgradeTarget {
    let credential_form = overrides
        .credential_form
        .unwrap_or(CredentialForm::C12MpCat5Asset);
    let envelope = overrides.envelope.unwrap_or_else(|| {
        build_envelope_product(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeProductFormDescriptor::from_credential_form(
                credential_form,
            )),
            view: None,
        })
    });
    HeldEnvelopeUpgradeTarget {
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
        credential_form,
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        envelope,
    }
}

/// Optional field overrides for [`build_recovered_entitlement_envelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveredEntitlementEnvelopeOverrides {
    /// Optional replacement [`EntitlementId`].
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement [`IntervalIndex`].
    pub interval_index: Option<IntervalIndex>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`EnvelopeProduct`].
    pub envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`RecoveredEntitlementEnvelope`] defaulting to `C12MpCat5AssetMlwe`.
#[must_use]
pub fn build_recovered_entitlement_envelope(
    overrides: RecoveredEntitlementEnvelopeOverrides,
) -> RecoveredEntitlementEnvelope {
    RecoveredEntitlementEnvelope {
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_custodied_issuance_secret_material`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodiedIssuanceSecretMaterialOverrides {
    /// Optional replacement [`CustodyBlobHeader`].
    pub blob_header: Option<CustodyBlobHeader>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`IssuanceCustodyOrigin`].
    pub issuance_origin: Option<IssuanceCustodyOrigin>,
    /// Optional replacement move-only [`IssuanceSecretProduct`].
    pub erased_rz_issuance_secret: Option<IssuanceSecretProduct>,
}

/// Builds a valid [`CustodiedIssuanceSecretMaterial`] defaulting to `Root` `C12MpCat5Asset` `PublisherSeedDerived`.
#[must_use]
pub fn build_custodied_issuance_secret_material(
    overrides: CustodiedIssuanceSecretMaterialOverrides,
) -> CustodiedIssuanceSecretMaterial {
    let credential_form = overrides
        .credential_form
        .unwrap_or(CredentialForm::C12MpCat5Asset);
    let erased_rz_issuance_secret = overrides.erased_rz_issuance_secret.unwrap_or_else(|| {
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::from_credential_form(
                credential_form,
            )),
            view: None,
        })
    });
    CustodiedIssuanceSecretMaterial {
        blob_header: overrides.blob_header.unwrap_or_else(|| {
            build_custody_blob_header(CustodyBlobHeaderOverrides {
                device_role: Some(DeviceRole::Root),
                record_kind: Some(CustodyRecordKind::ErasedRzIssuanceSecret),
                derivation_branch: Some(CustodyDerivationBranch::PublisherIssuance),
                ..Default::default()
            })
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        credential_form,
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        issuance_origin: overrides
            .issuance_origin
            .unwrap_or(IssuanceCustodyOrigin::PublisherSeedDerived),
        erased_rz_issuance_secret,
    }
}
