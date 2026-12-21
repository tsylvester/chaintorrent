//! Reusable `test-support` `Option`-override builders for provisioning, storage, and upgrade-staging `*Response` structs in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_deployment_id,
    build_entitlement_id, build_interval_index, build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, SignatureSchemeId, build_handshake_key_commitment,
    build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderOverrides, CustodyBlobVersion, CustodyDerivationBranch,
    CustodyRecordKind, DeviceRole, IssuanceCustodyOrigin, RecipientEnvelopeAlgebra,
    build_custody_blob_header,
};

use super::interface::{
    PersistEntitlementEnvelopeResponse, ProvisionDeviceAndEnvelopeSecretsResponse,
    ProvisionRootAuthorityResponse, ProvisionedRecipientEnvelopeKey,
    StoreErasedRzIssuanceSecretResponse, VerifyAndStageInPlaceUpgradeResponse,
};

pub(super) const DEFAULT_SECRET_BYTES: usize = 32;

pub(super) fn role_record_header(
    device_role: DeviceRole,
    record_kind: CustodyRecordKind,
    derivation_branch: CustodyDerivationBranch,
    principal_id_form: PrincipalIdFormDescriptor,
) -> CustodyBlobHeader {
    build_custody_blob_header(CustodyBlobHeaderOverrides {
        device_role: Some(device_role),
        record_kind: Some(record_kind),
        derivation_branch: Some(derivation_branch),
        principal_id_form: Some(principal_id_form),
        ..Default::default()
    })
}

pub(super) fn versioned_role_header(
    blob_version: CustodyBlobVersion,
    device_role: DeviceRole,
    principal_id_form: PrincipalIdFormDescriptor,
    wrapping_key_generation: u64,
) -> CustodyBlobHeader {
    build_custody_blob_header(CustodyBlobHeaderOverrides {
        blob_version: Some(blob_version),
        device_role: Some(device_role),
        principal_id_form: Some(principal_id_form),
        wrapping_key_generation: Some(wrapping_key_generation),
        ..Default::default()
    })
}

pub(super) fn default_recipient_key_map(
    device_role: DeviceRole,
    principal_id_form: PrincipalIdFormDescriptor,
) -> BTreeMap<RecipientEnvelopeAlgebra, ProvisionedRecipientEnvelopeKey> {
    BTreeMap::from([(
        RecipientEnvelopeAlgebra::ModuleLweCat5,
        ProvisionedRecipientEnvelopeKey {
            blob_header: role_record_header(
                device_role,
                CustodyRecordKind::RecipientEnvelopeSecret,
                CustodyDerivationBranch::EnvelopeSecrets,
                principal_id_form,
            ),
            public_key: build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                    view: None,
                },
            ),
        },
    )])
}

/// Optional field overrides for [`build_provision_root_authority_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvisionRootAuthorityResponseOverrides {
    /// Optional replacement `principal_id`.
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement `signing_scheme`.
    pub signing_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `handshake_commitment`.
    pub handshake_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `pq_anchor_commitment`.
    pub pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `holder_seed_header`.
    pub holder_seed_header: Option<CustodyBlobHeader>,
    /// Optional replacement `identity_signing_header`.
    pub identity_signing_header: Option<CustodyBlobHeader>,
    /// Optional replacement `pq_anchor_header`.
    pub pq_anchor_header: Option<CustodyBlobHeader>,
    /// Optional replacement `Option<CustodyBlobHeader>` for `publisher_seed_header`.
    pub publisher_seed_header: Option<Option<CustodyBlobHeader>>,
}

/// Builds a valid [`ProvisionRootAuthorityResponse`] aligned with `principal_id`.
#[must_use]
pub fn build_provision_root_authority_response(
    overrides: ProvisionRootAuthorityResponseOverrides,
) -> ProvisionRootAuthorityResponse {
    let principal_id = overrides
        .principal_id
        .unwrap_or_else(|| build_principal_id(PrincipalIdConstructorParamsOverrides::default()));
    let principal_id_form = principal_id.form_descriptor();
    ProvisionRootAuthorityResponse {
        principal_id,
        signing_scheme: overrides
            .signing_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        handshake_commitment: overrides.handshake_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        pq_anchor_commitment: overrides.pq_anchor_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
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
    }
}

/// Optional field overrides for [`build_provision_device_and_envelope_secrets_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvisionDeviceAndEnvelopeSecretsResponseOverrides {
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `principal_id`.
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement `device_signer_header`.
    pub device_signer_header: Option<CustodyBlobHeader>,
    /// Optional replacement `device_signer_commitment`.
    pub device_signer_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `recipient_envelope_keys`.
    pub recipient_envelope_keys:
        Option<BTreeMap<RecipientEnvelopeAlgebra, ProvisionedRecipientEnvelopeKey>>,
}

/// Builds a valid [`ProvisionDeviceAndEnvelopeSecretsResponse`] aligned with `device_role` and `principal_id`.
#[must_use]
pub fn build_provision_device_and_envelope_secrets_response(
    overrides: ProvisionDeviceAndEnvelopeSecretsResponseOverrides,
) -> ProvisionDeviceAndEnvelopeSecretsResponse {
    let device_role = overrides.device_role.unwrap_or(DeviceRole::Root);
    let principal_id = overrides
        .principal_id
        .unwrap_or_else(|| build_principal_id(PrincipalIdConstructorParamsOverrides::default()));
    let principal_id_form = principal_id.form_descriptor();
    ProvisionDeviceAndEnvelopeSecretsResponse {
        device_role,
        principal_id,
        device_signer_header: overrides.device_signer_header.unwrap_or_else(|| {
            role_record_header(
                device_role,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                principal_id_form,
            )
        }),
        device_signer_commitment: overrides.device_signer_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        recipient_envelope_keys: overrides
            .recipient_envelope_keys
            .unwrap_or_else(|| default_recipient_key_map(device_role, principal_id_form)),
    }
}

/// Optional field overrides for [`build_store_erased_rz_issuance_secret_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreErasedRzIssuanceSecretResponseOverrides {
    /// Optional replacement `blob_header`.
    pub blob_header: Option<CustodyBlobHeader>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `issuance_origin`.
    pub issuance_origin: Option<IssuanceCustodyOrigin>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid [`StoreErasedRzIssuanceSecretResponse`] aligned with `credential_form`.
#[must_use]
pub fn build_store_erased_rz_issuance_secret_response(
    overrides: StoreErasedRzIssuanceSecretResponseOverrides,
) -> StoreErasedRzIssuanceSecretResponse {
    let credential_form = overrides
        .credential_form
        .unwrap_or(CredentialForm::C12MpCat5Asset);
    let issuance_form = IssuanceSecretFormDescriptor::from_credential_form(credential_form);
    let default_receipt_form = issuance_form
        .identity_scope()
        .to_single_use_form_descriptor(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: DEFAULT_SECRET_BYTES,
        });
    StoreErasedRzIssuanceSecretResponse {
        blob_header: overrides.blob_header.unwrap_or_else(|| {
            role_record_header(
                DeviceRole::Root,
                CustodyRecordKind::ErasedRzIssuanceSecret,
                CustodyDerivationBranch::PublisherIssuance,
                PrincipalIdFormDescriptor::EvmBytes20,
            )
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
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(default_receipt_form),
                commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
            })
        }),
    }
}

/// Optional field overrides for [`build_persist_entitlement_envelope_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistEntitlementEnvelopeResponseOverrides {
    /// Optional replacement `blob_header`.
    pub blob_header: Option<CustodyBlobHeader>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `interval_index`.
    pub interval_index: Option<IntervalIndex>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
}

/// Builds a valid [`PersistEntitlementEnvelopeResponse`] defaulting to `Root` `C12MpCat5Asset`.
#[must_use]
pub fn build_persist_entitlement_envelope_response(
    overrides: PersistEntitlementEnvelopeResponseOverrides,
) -> PersistEntitlementEnvelopeResponse {
    PersistEntitlementEnvelopeResponse {
        blob_header: overrides.blob_header.unwrap_or_else(|| {
            role_record_header(
                DeviceRole::Root,
                CustodyRecordKind::EntitlementEnvelopeRecord,
                CustodyDerivationBranch::DirectWrap,
                PrincipalIdFormDescriptor::EvmBytes20,
            )
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
    }
}

/// Optional field overrides for [`build_verify_and_stage_in_place_upgrade_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyAndStageInPlaceUpgradeResponseOverrides {
    /// Optional replacement `source_blob_version`.
    pub source_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `target_blob_version`.
    pub target_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `verified_principal`.
    pub verified_principal: Option<PrincipalId>,
    /// Optional replacement `verified_handshake_commitment`.
    pub verified_handshake_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `Option<PqKeyCommitment>` for `verified_pq_anchor_commitment`.
    pub verified_pq_anchor_commitment: Option<Option<PqKeyCommitment>>,
    /// Optional replacement `verified_envelope_public_keys`.
    pub verified_envelope_public_keys:
        Option<BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct>>,
    /// Optional replacement `verified_held_suites`.
    pub verified_held_suites: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement `staged_blob_headers`.
    pub staged_blob_headers: Option<BTreeSet<CustodyBlobHeader>>,
    /// Optional replacement `verified_held_envelope_count`.
    pub verified_held_envelope_count: Option<u32>,
}

/// Builds a valid [`VerifyAndStageInPlaceUpgradeResponse`] aligned with `device_role` and `verified_principal`.
#[must_use]
pub fn build_verify_and_stage_in_place_upgrade_response(
    overrides: VerifyAndStageInPlaceUpgradeResponseOverrides,
) -> VerifyAndStageInPlaceUpgradeResponse {
    let device_role = overrides.device_role.unwrap_or(DeviceRole::Root);
    let source_blob_version = overrides
        .source_blob_version
        .unwrap_or(CustodyBlobVersion::V1);
    let target_blob_version = overrides
        .target_blob_version
        .unwrap_or(CustodyBlobVersion::V1);
    let verified_principal = overrides
        .verified_principal
        .unwrap_or_else(|| build_principal_id(PrincipalIdConstructorParamsOverrides::default()));
    let principal_id_form = verified_principal.form_descriptor();
    let default_anchor = match device_role {
        DeviceRole::Root => Some(build_pq_key_commitment(
            PqKeyCommitmentConstructorParamsOverrides::default(),
        )),
        DeviceRole::Reader => None,
    };
    VerifyAndStageInPlaceUpgradeResponse {
        source_blob_version,
        target_blob_version,
        device_role,
        verified_principal,
        verified_handshake_commitment: overrides.verified_handshake_commitment.unwrap_or_else(
            || {
                build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                )
            },
        ),
        verified_pq_anchor_commitment: overrides
            .verified_pq_anchor_commitment
            .unwrap_or(default_anchor),
        verified_envelope_public_keys: overrides.verified_envelope_public_keys.unwrap_or_else(
            || {
                BTreeMap::from([(
                    RecipientEnvelopeAlgebra::ModuleLweCat5,
                    build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                            ),
                            view: None,
                        },
                    ),
                )])
            },
        ),
        verified_held_suites: overrides
            .verified_held_suites
            .unwrap_or_else(|| BTreeSet::from([CredentialForm::C12MpCat5Asset])),
        staged_blob_headers: overrides.staged_blob_headers.unwrap_or_else(|| {
            BTreeSet::from([versioned_role_header(
                target_blob_version,
                device_role,
                principal_id_form,
                2,
            )])
        }),
        verified_held_envelope_count: overrides.verified_held_envelope_count.unwrap_or(1),
    }
}
