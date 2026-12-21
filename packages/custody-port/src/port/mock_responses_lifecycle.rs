//! Reusable `test-support` `Option`-override builders for finalize, recovery, purge, and read `*Response` structs in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderOverrides, CustodyBlobVersion, CustodyDerivationBranch,
    CustodyRecordKind, CustodyRecoveryMode, DeviceRole, RecipientEnvelopeAlgebra,
    build_custody_blob_header,
};

use super::interface::{
    CustodiedMaterialView, FinalizeVerifiedUpgradeResponse, ProvisionedRecipientEnvelopeKey,
    PurgeRevokedDeviceCustodyResponse, ReadCustodiedMaterialResponse,
    RecoverRootFromHolderSeedResponse,
};
use super::mock_responses::{
    DEFAULT_SECRET_BYTES, default_recipient_key_map, role_record_header, versioned_role_header,
};

/// Optional field overrides for [`build_finalize_verified_upgrade_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinalizeVerifiedUpgradeResponseOverrides {
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `source_blob_version`.
    pub source_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `active_blob_version`.
    pub active_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `principal_id`.
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement `active_blob_headers`.
    pub active_blob_headers: Option<BTreeSet<CustodyBlobHeader>>,
    /// Optional replacement `retired_blob_count`.
    pub retired_blob_count: Option<u32>,
    /// Optional replacement `retired_wrapping_key_generation`.
    pub retired_wrapping_key_generation: Option<u64>,
}

/// Builds a valid [`FinalizeVerifiedUpgradeResponse`] aligned with `device_role` and `principal_id`.
#[must_use]
pub fn build_finalize_verified_upgrade_response(
    overrides: FinalizeVerifiedUpgradeResponseOverrides,
) -> FinalizeVerifiedUpgradeResponse {
    let device_role = overrides.device_role.unwrap_or(DeviceRole::Root);
    let source_blob_version = overrides
        .source_blob_version
        .unwrap_or(CustodyBlobVersion::V1);
    let active_blob_version = overrides
        .active_blob_version
        .unwrap_or(CustodyBlobVersion::V1);
    let principal_id = overrides
        .principal_id
        .unwrap_or_else(|| build_principal_id(PrincipalIdConstructorParamsOverrides::default()));
    let principal_id_form = principal_id.form_descriptor();
    FinalizeVerifiedUpgradeResponse {
        device_role,
        source_blob_version,
        active_blob_version,
        principal_id,
        active_blob_headers: overrides.active_blob_headers.unwrap_or_else(|| {
            BTreeSet::from([versioned_role_header(
                active_blob_version,
                device_role,
                principal_id_form,
                2,
            )])
        }),
        retired_blob_count: overrides.retired_blob_count.unwrap_or(1),
        retired_wrapping_key_generation: overrides.retired_wrapping_key_generation.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_recover_root_from_holder_seed_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverRootFromHolderSeedResponseOverrides {
    /// Optional replacement `recovery_mode`.
    pub recovery_mode: Option<CustodyRecoveryMode>,
    /// Optional replacement `recovered_principal`.
    pub recovered_principal: Option<PrincipalId>,
    /// Optional replacement `signing_scheme`.
    pub signing_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `handshake_commitment`.
    pub handshake_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `pq_anchor_commitment`.
    pub pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `recovered_envelope_keys`.
    pub recovered_envelope_keys:
        Option<BTreeMap<RecipientEnvelopeAlgebra, ProvisionedRecipientEnvelopeKey>>,
    /// Optional replacement `holder_seed_header`.
    pub holder_seed_header: Option<CustodyBlobHeader>,
    /// Optional replacement `identity_signing_header`.
    pub identity_signing_header: Option<CustodyBlobHeader>,
    /// Optional replacement `pq_anchor_header`.
    pub pq_anchor_header: Option<CustodyBlobHeader>,
    /// Optional replacement `Option<CustodyBlobHeader>` for `publisher_seed_header`.
    pub publisher_seed_header: Option<Option<CustodyBlobHeader>>,
    /// Optional replacement `restored_entitlement_headers`.
    pub restored_entitlement_headers: Option<BTreeSet<CustodyBlobHeader>>,
}

/// Builds a valid [`RecoverRootFromHolderSeedResponse`] aligned with `recovery_mode` and `recovered_principal`.
#[must_use]
pub fn build_recover_root_from_holder_seed_response(
    overrides: RecoverRootFromHolderSeedResponseOverrides,
) -> RecoverRootFromHolderSeedResponse {
    let recovery_mode = overrides
        .recovery_mode
        .unwrap_or(CustodyRecoveryMode::PreserveBindings);
    let recovered_principal = overrides
        .recovered_principal
        .unwrap_or_else(|| build_principal_id(PrincipalIdConstructorParamsOverrides::default()));
    let principal_id_form = recovered_principal.form_descriptor();
    let default_anchor_form = match recovery_mode {
        CustodyRecoveryMode::PreserveBindings => {
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
        }
        CustodyRecoveryMode::ExplicitRotation => {
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
        }
    };
    RecoverRootFromHolderSeedResponse {
        recovery_mode,
        recovered_principal,
        signing_scheme: overrides
            .signing_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        handshake_commitment: overrides.handshake_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        pq_anchor_commitment: overrides.pq_anchor_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(default_anchor_form),
                view: None,
            })
        }),
        recovered_envelope_keys: overrides
            .recovered_envelope_keys
            .unwrap_or_else(|| default_recipient_key_map(DeviceRole::Root, principal_id_form)),
        holder_seed_header: overrides.holder_seed_header.unwrap_or_else(|| {
            role_record_header(
                DeviceRole::Root,
                CustodyRecordKind::HolderSeed,
                CustodyDerivationBranch::ControlAuthority,
                principal_id_form,
            )
        }),
        identity_signing_header: overrides.identity_signing_header.unwrap_or_else(|| {
            role_record_header(
                DeviceRole::Root,
                CustodyRecordKind::RootIdentitySigningKey,
                CustodyDerivationBranch::ControlAuthority,
                principal_id_form,
            )
        }),
        pq_anchor_header: overrides.pq_anchor_header.unwrap_or_else(|| {
            role_record_header(
                DeviceRole::Root,
                CustodyRecordKind::RootPqAnchorKey,
                CustodyDerivationBranch::ControlAuthority,
                principal_id_form,
            )
        }),
        publisher_seed_header: overrides.publisher_seed_header.unwrap_or(None),
        restored_entitlement_headers: overrides.restored_entitlement_headers.unwrap_or_else(|| {
            BTreeSet::from([role_record_header(
                DeviceRole::Root,
                CustodyRecordKind::EntitlementEnvelopeRecord,
                CustodyDerivationBranch::DirectWrap,
                principal_id_form,
            )])
        }),
    }
}

/// Optional field overrides for [`build_purge_revoked_device_custody_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PurgeRevokedDeviceCustodyResponseOverrides {
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `blob_version`.
    pub blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `principal_id`.
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement `purged_blob_headers`.
    pub purged_blob_headers: Option<BTreeSet<CustodyBlobHeader>>,
    /// Optional replacement `purged_record_count`.
    pub purged_record_count: Option<u32>,
    /// Optional replacement `wrapping_key_retired`.
    pub wrapping_key_retired: Option<bool>,
}

/// Builds a valid [`PurgeRevokedDeviceCustodyResponse`] aligned with `device_role` and `principal_id`.
#[must_use]
pub fn build_purge_revoked_device_custody_response(
    overrides: PurgeRevokedDeviceCustodyResponseOverrides,
) -> PurgeRevokedDeviceCustodyResponse {
    let device_role = overrides.device_role.unwrap_or(DeviceRole::Root);
    let blob_version = overrides.blob_version.unwrap_or(CustodyBlobVersion::V1);
    let principal_id = overrides
        .principal_id
        .unwrap_or_else(|| build_principal_id(PrincipalIdConstructorParamsOverrides::default()));
    let principal_id_form = principal_id.form_descriptor();
    PurgeRevokedDeviceCustodyResponse {
        device_role,
        blob_version,
        principal_id,
        purged_blob_headers: overrides.purged_blob_headers.unwrap_or_else(|| {
            BTreeSet::from([build_custody_blob_header(CustodyBlobHeaderOverrides {
                blob_version: Some(blob_version),
                device_role: Some(device_role),
                record_kind: Some(CustodyRecordKind::DeviceMlDsa87SignerKey),
                derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
                principal_id_form: Some(principal_id_form),
                ..Default::default()
            })])
        }),
        purged_record_count: overrides.purged_record_count.unwrap_or(1),
        wrapping_key_retired: overrides.wrapping_key_retired.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_read_custodied_material_response`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReadCustodiedMaterialResponseOverrides {
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement move-only `material`.
    pub material: Option<CustodiedMaterialView>,
}

/// Builds a valid [`ReadCustodiedMaterialResponse`] aligned with `device_role`.
#[must_use]
pub fn build_read_custodied_material_response(
    overrides: ReadCustodiedMaterialResponseOverrides,
) -> ReadCustodiedMaterialResponse {
    let device_role = overrides.device_role.unwrap_or(DeviceRole::Root);
    let material = overrides.material.unwrap_or_else(|| match device_role {
        DeviceRole::Root => CustodiedMaterialView::HolderSeed {
            blob_header: role_record_header(
                DeviceRole::Root,
                CustodyRecordKind::HolderSeed,
                CustodyDerivationBranch::ControlAuthority,
                PrincipalIdFormDescriptor::EvmBytes20,
            ),
            holder_seed: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                    declared_byte_length: DEFAULT_SECRET_BYTES,
                }),
                secret_bytes: None,
            }),
        },
        DeviceRole::Reader => CustodiedMaterialView::DeviceMlDsa87SignerKey {
            blob_header: role_record_header(
                DeviceRole::Reader,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                PrincipalIdFormDescriptor::EvmBytes20,
            ),
            device_signing_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length: DEFAULT_SECRET_BYTES,
                }),
                secret_bytes: None,
            }),
            device_signer_commitment: build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            ),
        },
    });
    ReadCustodiedMaterialResponse {
        device_role,
        material,
    }
}
