//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for committed secret-free boundary output types in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, DeploymentId,
    DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier, build_compatibility_suite_id,
    build_deployment_id, build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParamsOverrides,
    build_envelope_product, build_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_did_document_anchor, build_handshake_key_commitment, build_pq_key_commitment,
};

use super::interface::{
    BoundIdentityOutput, DeviceRegistryMutationOutput, IdentityDevicePermission,
    IdentityDeviceRole, IdentityLocalPurgeTarget, IdentityStageOperationKind,
    IdentityStageOutputFormBundle, MIN_CUSTODY_ADAPTER_VERSION, PairedReaderEnvelopeSyncOutput,
    PairedReaderEnvelopeSyncOutputConstructorParams, PurgedRevokedDeviceOutput,
    PurgedRevokedDeviceOutputConstructorParams, RecoveredIdentityOutput,
    RegisteredEnvelopeKeysOutput, RevokedDeviceOutput, RotatedAuthorityOutput,
    RotatedAuthorityOutputConstructorParams, RotatedPqKeyCommitmentOutput, UpgradedCustodyOutput,
    UpgradedCustodyOutputConstructorParams,
};
use super::mock_forms::{
    IdentityStageOutputFormBundleConstructorParamsOverrides,
    build_identity_stage_output_form_bundle,
};
use super::mock_runtime::default_distinct_successor_principal;

fn default_output_bundle(operation: IdentityStageOperationKind) -> IdentityStageOutputFormBundle {
    build_identity_stage_output_form_bundle(
        IdentityStageOutputFormBundleConstructorParamsOverrides {
            operation_kind: Some(operation),
            ..IdentityStageOutputFormBundleConstructorParamsOverrides::default()
        },
    )
}

/// Optional field overrides for [`build_bound_identity_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoundIdentityOutputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds a valid [`BoundIdentityOutput`].
pub fn build_bound_identity_output(overrides: BoundIdentityOutputOverrides) -> BoundIdentityOutput {
    BoundIdentityOutput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        handshake_key_commitment: overrides.handshake_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides::default())
        }),
        output_form_bundle: overrides
            .output_form_bundle
            .unwrap_or_else(|| default_output_bundle(IdentityStageOperationKind::BindIdentity)),
    }
}

/// Optional field overrides for [`build_registered_envelope_keys_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegisteredEnvelopeKeysOutputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds a valid [`RegisteredEnvelopeKeysOutput`].
pub fn build_registered_envelope_keys_output(
    overrides: RegisteredEnvelopeKeysOutputOverrides,
) -> RegisteredEnvelopeKeysOutput {
    RegisteredEnvelopeKeysOutput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        envelope_public_key: overrides.envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides::default(),
            )
        }),
        output_form_bundle: overrides.output_form_bundle.unwrap_or_else(|| {
            default_output_bundle(IdentityStageOperationKind::RegisterEnvelopeKeys)
        }),
    }
}

/// Optional field overrides for [`build_rotated_pq_key_commitment_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RotatedPqKeyCommitmentOutputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement rotation-guarded [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds a valid [`RotatedPqKeyCommitmentOutput`].
pub fn build_rotated_pq_key_commitment_output(
    overrides: RotatedPqKeyCommitmentOutputOverrides,
) -> RotatedPqKeyCommitmentOutput {
    RotatedPqKeyCommitmentOutput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                view: None,
            })
        }),
        output_form_bundle: overrides.output_form_bundle.unwrap_or_else(|| {
            default_output_bundle(IdentityStageOperationKind::RotatePqKeyCommitment)
        }),
    }
}

/// Optional field overrides for [`build_paired_reader_envelope_sync_output_constructor_params`] and [`build_paired_reader_envelope_sync_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairedReaderEnvelopeSyncOutputConstructorParamsOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement pairwise [`EnvelopeProduct`].
    pub pairwise_envelope: Option<EnvelopeProduct>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds valid [`PairedReaderEnvelopeSyncOutputConstructorParams`].
pub fn build_paired_reader_envelope_sync_output_constructor_params(
    overrides: PairedReaderEnvelopeSyncOutputConstructorParamsOverrides,
) -> PairedReaderEnvelopeSyncOutputConstructorParams {
    PairedReaderEnvelopeSyncOutputConstructorParams {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        pairwise_envelope: overrides.pairwise_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            })
        }),
        output_form_bundle: overrides.output_form_bundle.unwrap_or_else(|| {
            default_output_bundle(IdentityStageOperationKind::CoordinateQ17gPairing)
        }),
    }
}

/// Builds a valid real [`PairedReaderEnvelopeSyncOutput`] via [`PairedReaderEnvelopeSyncOutput::try_new`].
pub fn build_paired_reader_envelope_sync_output(
    overrides: PairedReaderEnvelopeSyncOutputConstructorParamsOverrides,
) -> PairedReaderEnvelopeSyncOutput {
    PairedReaderEnvelopeSyncOutput::try_new(
        build_paired_reader_envelope_sync_output_constructor_params(overrides),
    )
    .expect("built PairedReaderEnvelopeSyncOutputConstructorParams carry pairwise sync form")
}

/// Optional field overrides for [`build_device_registry_mutation_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceRegistryMutationOutputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement device [`HandshakeKeyCommitment`].
    pub device_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement target [`IdentityDeviceRole`].
    pub target_device_role: Option<IdentityDeviceRole>,
    /// Optional replacement active permissions set.
    pub active_permissions: Option<BTreeSet<IdentityDevicePermission>>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds a valid [`DeviceRegistryMutationOutput`].
pub fn build_device_registry_mutation_output(
    overrides: DeviceRegistryMutationOutputOverrides,
) -> DeviceRegistryMutationOutput {
    DeviceRegistryMutationOutput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        device_key_commitment: overrides.device_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        target_device_role: overrides
            .target_device_role
            .unwrap_or(IdentityDeviceRole::Reader),
        active_permissions: overrides.active_permissions.unwrap_or_else(|| {
            BTreeSet::from([
                IdentityDevicePermission::OperationalIntent,
                IdentityDevicePermission::GrantAndDelivery,
            ])
        }),
        output_form_bundle: overrides
            .output_form_bundle
            .unwrap_or_else(|| default_output_bundle(IdentityStageOperationKind::AdmitDevice)),
    }
}

/// Optional field overrides for [`build_revoked_device_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevokedDeviceOutputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement device [`HandshakeKeyCommitment`].
    pub device_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub revocation_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds a valid [`RevokedDeviceOutput`].
pub fn build_revoked_device_output(overrides: RevokedDeviceOutputOverrides) -> RevokedDeviceOutput {
    RevokedDeviceOutput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        device_key_commitment: overrides.device_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        revocation_tier: overrides
            .revocation_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        output_form_bundle: overrides
            .output_form_bundle
            .unwrap_or_else(|| default_output_bundle(IdentityStageOperationKind::RevokeDevice)),
    }
}

/// Optional field overrides for [`build_purged_revoked_device_output_constructor_params`] and [`build_purged_revoked_device_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PurgedRevokedDeviceOutputConstructorParamsOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement device [`HandshakeKeyCommitment`].
    pub device_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement purged-targets set.
    pub purged_targets: Option<BTreeSet<IdentityLocalPurgeTarget>>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds valid [`PurgedRevokedDeviceOutputConstructorParams`].
pub fn build_purged_revoked_device_output_constructor_params(
    overrides: PurgedRevokedDeviceOutputConstructorParamsOverrides,
) -> PurgedRevokedDeviceOutputConstructorParams {
    PurgedRevokedDeviceOutputConstructorParams {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        device_key_commitment: overrides.device_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        purged_targets: overrides.purged_targets.unwrap_or_else(|| {
            BTreeSet::from([
                IdentityLocalPurgeTarget::PersistedEnvelopes,
                IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                IdentityLocalPurgeTarget::MemoryOnlyTransientMaterial,
            ])
        }),
        output_form_bundle: overrides.output_form_bundle.unwrap_or_else(|| {
            default_output_bundle(IdentityStageOperationKind::PurgeRevokedDeviceLocalState)
        }),
    }
}

/// Builds a valid real [`PurgedRevokedDeviceOutput`] via [`PurgedRevokedDeviceOutput::try_new`].
pub fn build_purged_revoked_device_output(
    overrides: PurgedRevokedDeviceOutputConstructorParamsOverrides,
) -> PurgedRevokedDeviceOutput {
    PurgedRevokedDeviceOutput::try_new(build_purged_revoked_device_output_constructor_params(
        overrides,
    ))
    .expect("built PurgedRevokedDeviceOutputConstructorParams include all mandatory purge targets")
}

/// Optional field overrides for [`build_upgraded_custody_output_constructor_params`] and [`build_upgraded_custody_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpgradedCustodyOutputConstructorParamsOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement retired previous adapter version.
    pub retired_previous_adapter_version: Option<u32>,
    /// Optional replacement active adapter version.
    pub active_adapter_version: Option<u32>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds valid [`UpgradedCustodyOutputConstructorParams`].
pub fn build_upgraded_custody_output_constructor_params(
    overrides: UpgradedCustodyOutputConstructorParamsOverrides,
) -> UpgradedCustodyOutputConstructorParams {
    let retired = overrides
        .retired_previous_adapter_version
        .unwrap_or(MIN_CUSTODY_ADAPTER_VERSION);
    let active = overrides
        .active_adapter_version
        .unwrap_or_else(|| retired.saturating_add(1));
    UpgradedCustodyOutputConstructorParams {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        retired_previous_adapter_version: retired,
        active_adapter_version: active,
        output_form_bundle: overrides.output_form_bundle.unwrap_or_else(|| {
            default_output_bundle(IdentityStageOperationKind::UpgradeCustodyInPlace)
        }),
    }
}

/// Builds a valid real [`UpgradedCustodyOutput`] via [`UpgradedCustodyOutput::try_new`].
pub fn build_upgraded_custody_output(
    overrides: UpgradedCustodyOutputConstructorParamsOverrides,
) -> UpgradedCustodyOutput {
    UpgradedCustodyOutput::try_new(build_upgraded_custody_output_constructor_params(overrides))
        .expect("built UpgradedCustodyOutputConstructorParams advance custody adapter version")
}

/// Optional field overrides for [`build_recovered_identity_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveredIdentityOutputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds a valid [`RecoveredIdentityOutput`].
pub fn build_recovered_identity_output(
    overrides: RecoveredIdentityOutputOverrides,
) -> RecoveredIdentityOutput {
    RecoveredIdentityOutput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        envelope_public_key: overrides.envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides::default(),
            )
        }),
        output_form_bundle: overrides
            .output_form_bundle
            .unwrap_or_else(|| default_output_bundle(IdentityStageOperationKind::RecoverIdentity)),
    }
}

/// Optional field overrides for [`build_rotated_authority_output_constructor_params`] and [`build_rotated_authority_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RotatedAuthorityOutputConstructorParamsOverrides {
    /// Optional replacement previous authority [`PrincipalId`].
    pub previous_authority: Option<PrincipalId>,
    /// Optional replacement successor authority [`PrincipalId`].
    pub successor_authority: Option<PrincipalId>,
    /// Optional replacement successor [`PqKeyCommitment`].
    pub successor_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement preserved [`ParameterSetDigest`].
    pub preserved_parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement preserved [`CompatibilitySuiteId`].
    pub preserved_suite: Option<CompatibilitySuiteId>,
    /// Optional replacement preserved [`DeploymentId`].
    pub preserved_deployment: Option<DeploymentId>,
    /// Optional replacement [`IdentityStageOutputFormBundle`].
    pub output_form_bundle: Option<IdentityStageOutputFormBundle>,
}

/// Builds valid [`RotatedAuthorityOutputConstructorParams`] with distinct previous and successor principals.
pub fn build_rotated_authority_output_constructor_params(
    overrides: RotatedAuthorityOutputConstructorParamsOverrides,
) -> RotatedAuthorityOutputConstructorParams {
    RotatedAuthorityOutputConstructorParams {
        previous_authority: overrides.previous_authority.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        successor_authority: overrides
            .successor_authority
            .unwrap_or_else(default_distinct_successor_principal),
        successor_pq_key_commitment: overrides.successor_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                view: None,
            })
        }),
        preserved_parameter_set: overrides.preserved_parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        preserved_suite: overrides.preserved_suite.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        preserved_deployment: overrides.preserved_deployment.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        output_form_bundle: overrides
            .output_form_bundle
            .unwrap_or_else(|| default_output_bundle(IdentityStageOperationKind::RotateAuthority)),
    }
}

/// Builds a valid real [`RotatedAuthorityOutput`] via [`RotatedAuthorityOutput::try_new`].
pub fn build_rotated_authority_output(
    overrides: RotatedAuthorityOutputConstructorParamsOverrides,
) -> RotatedAuthorityOutput {
    RotatedAuthorityOutput::try_new(build_rotated_authority_output_constructor_params(overrides))
        .expect("built RotatedAuthorityOutputConstructorParams carry distinct authority principals")
}
