//! Reusable `test-support` `Option`-override builders for all nine boundary `*Request` structs in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_deployment_id,
    build_entitlement_id, build_interval_index, build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderOverrides, CustodyBlobVersion, CustodyDerivationBranch,
    CustodyRecordKind, CustodyRecoveryMode, DeviceRole, IssuanceCustodyOrigin,
    RecipientEnvelopeAlgebra, UpgradeVerificationFormDescriptor, UpgradeVerificationFormOverrides,
    build_custody_blob_header, build_upgrade_verification_form_descriptor,
};

use super::interface::{
    CustodyReadQuery, FinalizeVerifiedUpgradeRequest, HeldEnvelopeUpgradeTarget,
    MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS, PersistEntitlementEnvelopeRequest,
    ProvisionDeviceAndEnvelopeSecretsRequest, ProvisionRootAuthorityRequest,
    PurgeRevokedDeviceCustodyRequest, ReadCustodiedMaterialRequest,
    RecoverRootFromHolderSeedRequest, RecoveredEntitlementEnvelope,
    StoreErasedRzIssuanceSecretRequest, VerifyAndStageInPlaceUpgradeRequest,
};
use super::mock::{
    HeldEnvelopeUpgradeTargetOverrides, RecoveredEntitlementEnvelopeOverrides,
    build_held_envelope_upgrade_target, build_recovered_entitlement_envelope,
};

const DEFAULT_HOLDER_SEED_BYTES: usize = 32;

fn build_default_holder_seed() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: DEFAULT_HOLDER_SEED_BYTES,
        }),
        secret_bytes: None,
    })
}

/// Optional field overrides for [`build_provision_root_authority_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvisionRootAuthorityRequestOverrides {
    /// Optional replacement `holder_seed`.
    pub holder_seed: Option<SecretWrapper>,
    /// Optional replacement `Option<SecretWrapper>` for `identity_signing_secret`.
    pub identity_signing_secret: Option<Option<SecretWrapper>>,
    /// Optional replacement `Option<SecretWrapper>` for `pq_anchor_secret`.
    pub pq_anchor_secret: Option<Option<SecretWrapper>>,
    /// Optional replacement `Option<SecretWrapper>` for `publisher_derivation_seed`.
    pub publisher_derivation_seed: Option<Option<SecretWrapper>>,
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `signing_scheme`.
    pub signing_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `handshake_commitment_form`.
    pub handshake_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement `pq_anchor_commitment_form`.
    pub pq_anchor_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`ProvisionRootAuthorityRequest`] defaulting to `HolderSeed`, `EvmBytes20`, `MlDsa87`, and `InitialMlDsa87Anchor`.
#[must_use]
pub fn build_provision_root_authority_request(
    overrides: ProvisionRootAuthorityRequestOverrides,
) -> ProvisionRootAuthorityRequest {
    ProvisionRootAuthorityRequest {
        holder_seed: overrides
            .holder_seed
            .unwrap_or_else(build_default_holder_seed),
        identity_signing_secret: overrides.identity_signing_secret.unwrap_or(None),
        pq_anchor_secret: overrides.pq_anchor_secret.unwrap_or(None),
        publisher_derivation_seed: overrides.publisher_derivation_seed.unwrap_or(None),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        signing_scheme: overrides
            .signing_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        handshake_commitment_form: overrides
            .handshake_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        pq_anchor_commitment_form: overrides
            .pq_anchor_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
    }
}

/// Optional field overrides for [`build_provision_device_and_envelope_secrets_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvisionDeviceAndEnvelopeSecretsRequestOverrides {
    /// Optional replacement `principal_id`.
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement `handshake_commitment_form`.
    pub handshake_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement `Option<SecretWrapper>` for `device_signing_secret`.
    pub device_signing_secret: Option<Option<SecretWrapper>>,
    /// Optional replacement `primary_envelope_secret`.
    pub primary_envelope_secret: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement `additional_envelope_secrets`.
    pub additional_envelope_secrets:
        Option<[Option<EnvelopeSecretKeyProduct>; MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS]>,
}

/// Builds a valid [`ProvisionDeviceAndEnvelopeSecretsRequest`] defaulting to `ModuleLweCat5Recipient`.
#[must_use]
pub fn build_provision_device_and_envelope_secrets_request(
    overrides: ProvisionDeviceAndEnvelopeSecretsRequestOverrides,
) -> ProvisionDeviceAndEnvelopeSecretsRequest {
    ProvisionDeviceAndEnvelopeSecretsRequest {
        principal_id: overrides.principal_id.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        handshake_commitment_form: overrides
            .handshake_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        device_signing_secret: overrides.device_signing_secret.unwrap_or(None),
        primary_envelope_secret: overrides.primary_envelope_secret.unwrap_or_else(|| {
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        additional_envelope_secrets: overrides
            .additional_envelope_secrets
            .unwrap_or([None, None, None, None]),
    }
}

/// Optional field overrides for [`build_store_erased_rz_issuance_secret_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StoreErasedRzIssuanceSecretRequestOverrides {
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `expected_parameter_set_digest`.
    pub expected_parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `issuance_origin`.
    pub issuance_origin: Option<IssuanceCustodyOrigin>,
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement move-only `erased_rz_issuance_secret`.
    pub erased_rz_issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement `Option<SingleUseWrapper>` for `accompanying_single_use`.
    pub accompanying_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`StoreErasedRzIssuanceSecretRequest`] aligned with `credential_form`.
#[must_use]
pub fn build_store_erased_rz_issuance_secret_request(
    overrides: StoreErasedRzIssuanceSecretRequestOverrides,
) -> StoreErasedRzIssuanceSecretRequest {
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
    StoreErasedRzIssuanceSecretRequest {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        credential_form,
        expected_parameter_set_digest: overrides.expected_parameter_set_digest.unwrap_or_else(
            || build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default()),
        ),
        issuance_origin: overrides
            .issuance_origin
            .unwrap_or(IssuanceCustodyOrigin::PublisherSeedDerived),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        erased_rz_issuance_secret,
        accompanying_single_use: overrides.accompanying_single_use.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_persist_entitlement_envelope_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PersistEntitlementEnvelopeRequestOverrides {
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `interval_index`.
    pub interval_index: Option<IntervalIndex>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `envelope`.
    pub envelope: Option<EnvelopeProduct>,
    /// Optional replacement `Option<SingleUseWrapper>` for `presence_confirmation_nonce`.
    pub presence_confirmation_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`PersistEntitlementEnvelopeRequest`] defaulting to `C12MpCat5AssetMlwe`.
#[must_use]
pub fn build_persist_entitlement_envelope_request(
    overrides: PersistEntitlementEnvelopeRequestOverrides,
) -> PersistEntitlementEnvelopeRequest {
    PersistEntitlementEnvelopeRequest {
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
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
        presence_confirmation_nonce: overrides.presence_confirmation_nonce.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_verify_and_stage_in_place_upgrade_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct VerifyAndStageInPlaceUpgradeRequestOverrides {
    /// Optional replacement `upgrade_form`.
    pub upgrade_form: Option<UpgradeVerificationFormDescriptor>,
    /// Optional replacement `expected_principal`.
    pub expected_principal: Option<PrincipalId>,
    /// Optional replacement `expected_handshake_commitment`.
    pub expected_handshake_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `Option<PqKeyCommitment>` for `expected_pq_anchor_commitment`.
    pub expected_pq_anchor_commitment: Option<Option<PqKeyCommitment>>,
    /// Optional replacement `expected_envelope_public_keys`.
    pub expected_envelope_public_keys:
        Option<BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct>>,
    /// Optional replacement `retained_blob_headers`.
    pub retained_blob_headers: Option<BTreeSet<CustodyBlobHeader>>,
    /// Optional replacement `held_envelopes_to_verify`.
    pub held_envelopes_to_verify: Option<Vec<HeldEnvelopeUpgradeTarget>>,
    /// Optional replacement `Option<SingleUseWrapper>` for `presence_confirmation_nonce`.
    pub presence_confirmation_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`VerifyAndStageInPlaceUpgradeRequest`] aligned with `upgrade_form`.
#[must_use]
pub fn build_verify_and_stage_in_place_upgrade_request(
    overrides: VerifyAndStageInPlaceUpgradeRequestOverrides,
) -> VerifyAndStageInPlaceUpgradeRequest {
    let upgrade_form = overrides.upgrade_form.unwrap_or_else(|| {
        build_upgrade_verification_form_descriptor(UpgradeVerificationFormOverrides::default())
    });
    let expected_principal = overrides.expected_principal.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(upgrade_form.principal_id_form()),
            view: None,
        })
    });
    let expected_handshake_commitment =
        overrides.expected_handshake_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(upgrade_form.handshake_commitment_form()),
                view: None,
            })
        });
    let expected_pq_anchor_commitment =
        overrides.expected_pq_anchor_commitment.unwrap_or_else(|| {
            upgrade_form.pq_anchor_commitment_form().map(|anchor_form| {
                build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(anchor_form),
                    view: None,
                })
            })
        });
    let expected_envelope_public_keys =
        overrides.expected_envelope_public_keys.unwrap_or_else(|| {
            upgrade_form
                .registered_or_synced_envelope_algebras()
                .iter()
                .copied()
                .map(|algebra| {
                    let pk = build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(algebra.public_key_form()),
                            view: None,
                        },
                    );
                    (algebra, pk)
                })
                .collect()
        });
    let retained_blob_headers = overrides.retained_blob_headers.unwrap_or_else(|| {
        BTreeSet::from([build_custody_blob_header(CustodyBlobHeaderOverrides {
            blob_version: Some(upgrade_form.source_blob_version()),
            device_role: Some(upgrade_form.device_role()),
            principal_id_form: Some(upgrade_form.principal_id_form()),
            ..Default::default()
        })])
    });
    let held_envelopes_to_verify = overrides.held_envelopes_to_verify.unwrap_or_else(|| {
        upgrade_form
            .held_envelope_suites()
            .iter()
            .copied()
            .map(|suite| {
                build_held_envelope_upgrade_target(HeldEnvelopeUpgradeTargetOverrides {
                    credential_form: Some(suite),
                    ..Default::default()
                })
            })
            .collect()
    });
    VerifyAndStageInPlaceUpgradeRequest {
        upgrade_form,
        expected_principal,
        expected_handshake_commitment,
        expected_pq_anchor_commitment,
        expected_envelope_public_keys,
        retained_blob_headers,
        held_envelopes_to_verify,
        presence_confirmation_nonce: overrides.presence_confirmation_nonce.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_finalize_verified_upgrade_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FinalizeVerifiedUpgradeRequestOverrides {
    /// Optional replacement `source_blob_version`.
    pub source_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `target_blob_version`.
    pub target_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `principal_id`.
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement `staged_blob_headers`.
    pub staged_blob_headers: Option<BTreeSet<CustodyBlobHeader>>,
    /// Optional replacement `superseded_blob_headers`.
    pub superseded_blob_headers: Option<BTreeSet<CustodyBlobHeader>>,
    /// Optional replacement `Option<SingleUseWrapper>` for `presence_confirmation_nonce`.
    pub presence_confirmation_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`FinalizeVerifiedUpgradeRequest`] defaulting to `Root` `V1 -> V1`.
#[must_use]
pub fn build_finalize_verified_upgrade_request(
    overrides: FinalizeVerifiedUpgradeRequestOverrides,
) -> FinalizeVerifiedUpgradeRequest {
    let source_blob_version = overrides
        .source_blob_version
        .unwrap_or(CustodyBlobVersion::V1);
    let target_blob_version = overrides
        .target_blob_version
        .unwrap_or(CustodyBlobVersion::V1);
    let principal_id = overrides
        .principal_id
        .unwrap_or_else(|| build_principal_id(PrincipalIdConstructorParamsOverrides::default()));
    let principal_id_form = principal_id.form_descriptor();
    FinalizeVerifiedUpgradeRequest {
        source_blob_version,
        target_blob_version,
        principal_id,
        staged_blob_headers: overrides.staged_blob_headers.unwrap_or_else(|| {
            BTreeSet::from([build_custody_blob_header(CustodyBlobHeaderOverrides {
                blob_version: Some(target_blob_version),
                principal_id_form: Some(principal_id_form),
                wrapping_key_generation: Some(2),
                ..Default::default()
            })])
        }),
        superseded_blob_headers: overrides.superseded_blob_headers.unwrap_or_else(|| {
            BTreeSet::from([build_custody_blob_header(CustodyBlobHeaderOverrides {
                blob_version: Some(source_blob_version),
                principal_id_form: Some(principal_id_form),
                wrapping_key_generation: Some(1),
                ..Default::default()
            })])
        }),
        presence_confirmation_nonce: overrides.presence_confirmation_nonce.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_recover_root_from_holder_seed_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverRootFromHolderSeedRequestOverrides {
    /// Optional replacement `recovery_mode`.
    pub recovery_mode: Option<CustodyRecoveryMode>,
    /// Optional replacement `holder_seed`.
    pub holder_seed: Option<SecretWrapper>,
    /// Optional replacement `Option<SecretWrapper>` for `publisher_derivation_seed`.
    pub publisher_derivation_seed: Option<Option<SecretWrapper>>,
    /// Optional replacement `expected_principal`.
    pub expected_principal: Option<PrincipalId>,
    /// Optional replacement `signing_scheme`.
    pub signing_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `expected_handshake_commitment`.
    pub expected_handshake_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `expected_pq_anchor_commitment`.
    pub expected_pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `target_envelope_algebras`.
    pub target_envelope_algebras: Option<BTreeSet<RecipientEnvelopeAlgebra>>,
    /// Optional replacement `chain_recovered_envelopes`.
    pub chain_recovered_envelopes: Option<Vec<RecoveredEntitlementEnvelope>>,
}

/// Builds a valid [`RecoverRootFromHolderSeedRequest`] aligned with `recovery_mode`.
#[must_use]
pub fn build_recover_root_from_holder_seed_request(
    overrides: RecoverRootFromHolderSeedRequestOverrides,
) -> RecoverRootFromHolderSeedRequest {
    let recovery_mode = overrides
        .recovery_mode
        .unwrap_or(CustodyRecoveryMode::PreserveBindings);
    let default_anchor_form = match recovery_mode {
        CustodyRecoveryMode::PreserveBindings => {
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
        }
        CustodyRecoveryMode::ExplicitRotation => {
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
        }
    };
    RecoverRootFromHolderSeedRequest {
        recovery_mode,
        holder_seed: overrides
            .holder_seed
            .unwrap_or_else(build_default_holder_seed),
        publisher_derivation_seed: overrides.publisher_derivation_seed.unwrap_or(None),
        expected_principal: overrides.expected_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signing_scheme: overrides
            .signing_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        expected_handshake_commitment: overrides.expected_handshake_commitment.unwrap_or_else(
            || {
                build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                )
            },
        ),
        expected_pq_anchor_commitment: overrides.expected_pq_anchor_commitment.unwrap_or_else(
            || {
                build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(default_anchor_form),
                    view: None,
                })
            },
        ),
        target_envelope_algebras: overrides
            .target_envelope_algebras
            .unwrap_or_else(|| BTreeSet::from([RecipientEnvelopeAlgebra::ModuleLweCat5])),
        chain_recovered_envelopes: overrides.chain_recovered_envelopes.unwrap_or_else(|| {
            vec![build_recovered_entitlement_envelope(
                RecoveredEntitlementEnvelopeOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_purge_revoked_device_custody_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PurgeRevokedDeviceCustodyRequestOverrides {
    /// Optional replacement `principal_id`.
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement `target_blob_headers`.
    pub target_blob_headers: Option<BTreeSet<CustodyBlobHeader>>,
    /// Optional replacement `Option<EntitlementId>` for `entitlement_scope_filter`.
    pub entitlement_scope_filter: Option<Option<EntitlementId>>,
    /// Optional replacement `Option<SingleUseWrapper>` for `presence_confirmation_nonce`.
    pub presence_confirmation_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`PurgeRevokedDeviceCustodyRequest`] defaulting to `Root` `DeviceMlDsa87SignerKey`.
#[must_use]
pub fn build_purge_revoked_device_custody_request(
    overrides: PurgeRevokedDeviceCustodyRequestOverrides,
) -> PurgeRevokedDeviceCustodyRequest {
    let principal_id = overrides
        .principal_id
        .unwrap_or_else(|| build_principal_id(PrincipalIdConstructorParamsOverrides::default()));
    let principal_id_form = principal_id.form_descriptor();
    PurgeRevokedDeviceCustodyRequest {
        principal_id,
        target_blob_headers: overrides.target_blob_headers.unwrap_or_else(|| {
            BTreeSet::from([build_custody_blob_header(CustodyBlobHeaderOverrides {
                device_role: Some(DeviceRole::Root),
                record_kind: Some(CustodyRecordKind::DeviceMlDsa87SignerKey),
                derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
                principal_id_form: Some(principal_id_form),
                ..Default::default()
            })])
        }),
        entitlement_scope_filter: overrides.entitlement_scope_filter.unwrap_or(None),
        presence_confirmation_nonce: overrides.presence_confirmation_nonce.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_read_custodied_material_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadCustodiedMaterialRequestOverrides {
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `Option<CustodyBlobHeader>` for `expected_blob_header`.
    pub expected_blob_header: Option<Option<CustodyBlobHeader>>,
    /// Optional replacement `query`.
    pub query: Option<CustodyReadQuery>,
}

/// Builds a valid [`ReadCustodiedMaterialRequest`] defaulting to `EvmBytes20` and `CustodyReadQuery::HolderSeed`.
#[must_use]
pub fn build_read_custodied_material_request(
    overrides: ReadCustodiedMaterialRequestOverrides,
) -> ReadCustodiedMaterialRequest {
    ReadCustodiedMaterialRequest {
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        expected_blob_header: overrides.expected_blob_header.unwrap_or(None),
        query: overrides.query.unwrap_or(CustodyReadQuery::HolderSeed),
    }
}
