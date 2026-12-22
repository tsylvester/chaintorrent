//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for operation plan parameters and [`IdentityStagePlanParameters`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    AdmitDevicePlanParams, BindIdentityPlanParams, CoordinateQ17gPairingPlanParams,
    IdentityCustodyCapability, IdentityDevicePermission, IdentityDeviceRole,
    IdentityLocalPurgeTarget, IdentityRecoveryMode, IdentitySigningOrigin,
    IdentityStageOperationPlanParams, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParams, IdentitySubmissionMode,
    MIN_CUSTODY_ADAPTER_VERSION, PurgeRevokedDevicePlanParams, Q17gPairingChannelMode,
    RecoverIdentityPlanParams, RegisterEnvelopeKeysPlanParams, RescopeDevicePlanParams,
    RevokeDevicePlanParams, RotateAuthorityPlanParams, RotatePqKeyCommitmentPlanParams,
    UpgradeCustodyInPlacePlanParams,
};

const DEFAULT_REVOCATION_VIEW_AGE_CEILING_SECONDS: u32 = 300;
const DEFAULT_UPGRADE_TARGET_ADAPTER_VERSION: u32 = MIN_CUSTODY_ADAPTER_VERSION + 1;

/// Optional field overrides for [`build_bind_identity_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BindIdentityPlanParamsOverrides {
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub handshake_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement [`DidDocumentAnchorFormDescriptor`].
    pub did_anchor_form: Option<DidDocumentAnchorFormDescriptor>,
    /// Optional replacement [`IdentitySubmissionMode`].
    pub submission_mode: Option<IdentitySubmissionMode>,
}

/// Builds a valid [`BindIdentityPlanParams`].
pub fn build_bind_identity_plan_params(
    overrides: BindIdentityPlanParamsOverrides,
) -> BindIdentityPlanParams {
    BindIdentityPlanParams {
        handshake_form: overrides
            .handshake_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        did_anchor_form: overrides
            .did_anchor_form
            .unwrap_or(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        submission_mode: overrides
            .submission_mode
            .unwrap_or(IdentitySubmissionMode::PaymasterSponsored),
    }
}

/// Optional field overrides for [`build_register_envelope_keys_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegisterEnvelopeKeysPlanParamsOverrides {
    /// Optional replacement recipient [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`IdentitySubmissionMode`].
    pub submission_mode: Option<IdentitySubmissionMode>,
}

/// Builds a valid [`RegisterEnvelopeKeysPlanParams`].
pub fn build_register_envelope_keys_plan_params(
    overrides: RegisterEnvelopeKeysPlanParamsOverrides,
) -> RegisterEnvelopeKeysPlanParams {
    RegisterEnvelopeKeysPlanParams {
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        submission_mode: overrides
            .submission_mode
            .unwrap_or(IdentitySubmissionMode::PaymasterSponsored),
    }
}

/// Optional field overrides for [`build_rotate_pq_key_commitment_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RotatePqKeyCommitmentPlanParamsOverrides {
    /// Optional replacement [`IdentitySubmissionMode`].
    pub submission_mode: Option<IdentitySubmissionMode>,
}

/// Builds a valid [`RotatePqKeyCommitmentPlanParams`].
pub fn build_rotate_pq_key_commitment_plan_params(
    overrides: RotatePqKeyCommitmentPlanParamsOverrides,
) -> RotatePqKeyCommitmentPlanParams {
    RotatePqKeyCommitmentPlanParams {
        submission_mode: overrides
            .submission_mode
            .unwrap_or(IdentitySubmissionMode::RelayerSubmitted),
    }
}

/// Optional field overrides for [`build_coordinate_q17g_pairing_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CoordinateQ17gPairingPlanParamsOverrides {
    /// Optional replacement [`Q17gPairingChannelMode`].
    pub channel_mode: Option<Q17gPairingChannelMode>,
    /// Optional replacement pairwise [`EnvelopeAlgebraIdentifier`].
    pub pairwise_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement recipient [`EnvelopeAlgebraIdentifier`].
    pub recipient_envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement target [`IdentityDeviceRole`].
    pub target_device_role: Option<IdentityDeviceRole>,
}

/// Builds a valid [`CoordinateQ17gPairingPlanParams`].
pub fn build_coordinate_q17g_pairing_plan_params(
    overrides: CoordinateQ17gPairingPlanParamsOverrides,
) -> CoordinateQ17gPairingPlanParams {
    CoordinateQ17gPairingPlanParams {
        channel_mode: overrides
            .channel_mode
            .unwrap_or(Q17gPairingChannelMode::QrCommitment512),
        pairwise_algebra: overrides
            .pairwise_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
        recipient_envelope_algebra: overrides
            .recipient_envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        target_device_role: overrides
            .target_device_role
            .unwrap_or(IdentityDeviceRole::Reader),
    }
}

/// Optional field overrides for [`build_admit_device_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitDevicePlanParamsOverrides {
    /// Optional replacement target [`IdentityDeviceRole`].
    pub target_device_role: Option<IdentityDeviceRole>,
    /// Optional replacement [`SignatureSchemeId`].
    pub target_device_scheme: Option<SignatureSchemeId>,
    /// Optional replacement granted permissions set.
    pub granted_permissions: Option<BTreeSet<IdentityDevicePermission>>,
    /// Optional replacement [`IdentitySubmissionMode`].
    pub submission_mode: Option<IdentitySubmissionMode>,
}

/// Builds a valid [`AdmitDevicePlanParams`].
pub fn build_admit_device_plan_params(
    overrides: AdmitDevicePlanParamsOverrides,
) -> AdmitDevicePlanParams {
    AdmitDevicePlanParams {
        target_device_role: overrides
            .target_device_role
            .unwrap_or(IdentityDeviceRole::Reader),
        target_device_scheme: overrides
            .target_device_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        granted_permissions: overrides.granted_permissions.unwrap_or_else(|| {
            BTreeSet::from([
                IdentityDevicePermission::OperationalIntent,
                IdentityDevicePermission::GrantAndDelivery,
            ])
        }),
        submission_mode: overrides
            .submission_mode
            .unwrap_or(IdentitySubmissionMode::PaymasterSponsored),
    }
}

/// Optional field overrides for [`build_rescope_device_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RescopeDevicePlanParamsOverrides {
    /// Optional replacement target [`IdentityDeviceRole`].
    pub target_device_role: Option<IdentityDeviceRole>,
    /// Optional replacement [`SignatureSchemeId`].
    pub target_device_scheme: Option<SignatureSchemeId>,
    /// Optional replacement updated permissions set.
    pub updated_permissions: Option<BTreeSet<IdentityDevicePermission>>,
    /// Optional replacement [`IdentitySubmissionMode`].
    pub submission_mode: Option<IdentitySubmissionMode>,
}

/// Builds a valid [`RescopeDevicePlanParams`].
pub fn build_rescope_device_plan_params(
    overrides: RescopeDevicePlanParamsOverrides,
) -> RescopeDevicePlanParams {
    RescopeDevicePlanParams {
        target_device_role: overrides
            .target_device_role
            .unwrap_or(IdentityDeviceRole::Reader),
        target_device_scheme: overrides
            .target_device_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        updated_permissions: overrides.updated_permissions.unwrap_or_else(|| {
            BTreeSet::from([IdentityDevicePermission::ReadAuthorizationAssertion])
        }),
        submission_mode: overrides
            .submission_mode
            .unwrap_or(IdentitySubmissionMode::SelfFunded),
    }
}

/// Optional field overrides for [`build_revoke_device_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RevokeDevicePlanParamsOverrides {
    /// Optional replacement target [`IdentityDeviceRole`].
    pub target_device_role: Option<IdentityDeviceRole>,
    /// Optional replacement [`SignatureSchemeId`].
    pub target_device_scheme: Option<SignatureSchemeId>,
    /// Optional replacement [`IdentitySubmissionMode`].
    pub submission_mode: Option<IdentitySubmissionMode>,
}

/// Builds a valid [`RevokeDevicePlanParams`].
pub fn build_revoke_device_plan_params(
    overrides: RevokeDevicePlanParamsOverrides,
) -> RevokeDevicePlanParams {
    RevokeDevicePlanParams {
        target_device_role: overrides
            .target_device_role
            .unwrap_or(IdentityDeviceRole::Reader),
        target_device_scheme: overrides
            .target_device_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        submission_mode: overrides
            .submission_mode
            .unwrap_or(IdentitySubmissionMode::PaymasterSponsored),
    }
}

/// Optional field overrides for [`build_purge_revoked_device_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PurgeRevokedDevicePlanParamsOverrides {
    /// Optional replacement minimum [`SettlementTierIdentifier`].
    pub minimum_revocation_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement maximum revocation state-view age in seconds.
    pub max_view_age_seconds: Option<u32>,
    /// Optional replacement purge-targets set.
    pub purge_targets: Option<BTreeSet<IdentityLocalPurgeTarget>>,
}

/// Builds a valid [`PurgeRevokedDevicePlanParams`].
pub fn build_purge_revoked_device_plan_params(
    overrides: PurgeRevokedDevicePlanParamsOverrides,
) -> PurgeRevokedDevicePlanParams {
    PurgeRevokedDevicePlanParams {
        minimum_revocation_tier: overrides
            .minimum_revocation_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        max_view_age_seconds: overrides
            .max_view_age_seconds
            .unwrap_or(DEFAULT_REVOCATION_VIEW_AGE_CEILING_SECONDS),
        purge_targets: overrides.purge_targets.unwrap_or_else(|| {
            BTreeSet::from([
                IdentityLocalPurgeTarget::PersistedEnvelopes,
                IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                IdentityLocalPurgeTarget::MemoryOnlyTransientMaterial,
            ])
        }),
    }
}

/// Optional field overrides for [`build_upgrade_custody_in_place_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpgradeCustodyInPlacePlanParamsOverrides {
    /// Optional replacement target custody adapter version.
    pub target_adapter_version: Option<u32>,
    /// Optional replacement recipient [`EnvelopeAlgebraIdentifier`].
    pub recipient_envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement protected secret material kinds set.
    pub protected_secret_kinds: Option<BTreeSet<SecretMaterialKind>>,
}

/// Builds a valid [`UpgradeCustodyInPlacePlanParams`].
pub fn build_upgrade_custody_in_place_plan_params(
    overrides: UpgradeCustodyInPlacePlanParamsOverrides,
) -> UpgradeCustodyInPlacePlanParams {
    UpgradeCustodyInPlacePlanParams {
        target_adapter_version: overrides
            .target_adapter_version
            .unwrap_or(DEFAULT_UPGRADE_TARGET_ADAPTER_VERSION),
        recipient_envelope_algebra: overrides
            .recipient_envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        protected_secret_kinds: overrides.protected_secret_kinds.unwrap_or_else(|| {
            BTreeSet::from([
                SecretMaterialKind::IdentitySigningKey,
                SecretMaterialKind::RecipientEnvelopeSecret,
            ])
        }),
    }
}

/// Optional field overrides for [`build_recover_identity_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecoverIdentityPlanParamsOverrides {
    /// Optional replacement [`IdentityRecoveryMode`].
    pub recovery_mode: Option<IdentityRecoveryMode>,
    /// Optional replacement recipient [`EnvelopeAlgebraIdentifier`].
    pub recipient_envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
}

/// Builds a valid [`RecoverIdentityPlanParams`].
pub fn build_recover_identity_plan_params(
    overrides: RecoverIdentityPlanParamsOverrides,
) -> RecoverIdentityPlanParams {
    RecoverIdentityPlanParams {
        recovery_mode: overrides
            .recovery_mode
            .unwrap_or(IdentityRecoveryMode::PreservePrincipalFromRootSeed),
        recipient_envelope_algebra: overrides
            .recipient_envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat5),
    }
}

/// Optional field overrides for [`build_rotate_authority_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RotateAuthorityPlanParamsOverrides {
    /// Optional replacement [`DeploymentAuthorityPosture`].
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub successor_pq_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement [`IdentitySubmissionMode`].
    pub submission_mode: Option<IdentitySubmissionMode>,
}

/// Builds a valid [`RotateAuthorityPlanParams`].
pub fn build_rotate_authority_plan_params(
    overrides: RotateAuthorityPlanParamsOverrides,
) -> RotateAuthorityPlanParams {
    RotateAuthorityPlanParams {
        authority_posture: overrides
            .authority_posture
            .unwrap_or(DeploymentAuthorityPosture::ExplicitPublisher),
        successor_pq_form: overrides
            .successor_pq_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        submission_mode: overrides
            .submission_mode
            .unwrap_or(IdentitySubmissionMode::PaymasterSponsored),
    }
}

/// Optional field overrides for [`build_identity_stage_plan_parameters_constructor_params`] and [`build_identity_stage_plan_parameters`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStagePlanParametersConstructorParamsOverrides {
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement [`IdentitySigningOrigin`].
    pub signing_origin: Option<IdentitySigningOrigin>,
    /// Optional replacement acting [`IdentityDeviceRole`].
    pub acting_device_role: Option<IdentityDeviceRole>,
    /// Optional replacement required custody capabilities set.
    pub required_custody_capabilities: Option<BTreeSet<IdentityCustodyCapability>>,
    /// Optional replacement crash-repetition admission flag.
    pub admit_crash_repetition: Option<bool>,
    /// Optional replacement [`IdentityStageOperationPlanParams`].
    pub operation_params: Option<IdentityStageOperationPlanParams>,
}

/// Builds a valid [`IdentityStagePlanParametersConstructorParams`] aligned on `Evm` / `eip155:8453` by default.
pub fn build_identity_stage_plan_parameters_constructor_params(
    overrides: IdentityStagePlanParametersConstructorParamsOverrides,
) -> IdentityStagePlanParametersConstructorParams {
    let chain_forms = overrides
        .chain_forms
        .unwrap_or(SuiteChainFormsIdentifier::Evm);
    let caip2_chain_id = overrides.caip2_chain_id.unwrap_or_else(|| {
        let namespace = match chain_forms {
            SuiteChainFormsIdentifier::Evm => Caip2ChainNamespace::Eip155,
            SuiteChainFormsIdentifier::ChainPq => Caip2ChainNamespace::ChainPq,
        };
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(namespace),
            chain_id: None,
        })
    });
    IdentityStagePlanParametersConstructorParams {
        chain_forms,
        caip2_chain_id,
        signing_origin: overrides
            .signing_origin
            .unwrap_or(IdentitySigningOrigin::LocalCustodyKey),
        acting_device_role: overrides
            .acting_device_role
            .unwrap_or(IdentityDeviceRole::Root),
        required_custody_capabilities: overrides.required_custody_capabilities.unwrap_or_else(
            || {
                BTreeSet::from([
                    IdentityCustodyCapability::Signing,
                    IdentityCustodyCapability::EnvelopeKey,
                ])
            },
        ),
        admit_crash_repetition: overrides.admit_crash_repetition.unwrap_or(false),
        operation_params: overrides.operation_params.unwrap_or_else(|| {
            IdentityStageOperationPlanParams::BindIdentity(build_bind_identity_plan_params(
                BindIdentityPlanParamsOverrides::default(),
            ))
        }),
    }
}

/// Builds a valid real [`IdentityStagePlanParameters`] via [`IdentityStagePlanParameters::try_new`].
pub fn build_identity_stage_plan_parameters(
    overrides: IdentityStagePlanParametersConstructorParamsOverrides,
) -> IdentityStagePlanParameters {
    IdentityStagePlanParameters::try_new(build_identity_stage_plan_parameters_constructor_params(
        overrides,
    ))
    .expect("built IdentityStagePlanParametersConstructorParams satisfy plan-parameter invariants")
}
