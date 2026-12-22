//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for input form structs and [`IdentityStageOutputFormBundle`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, DeploymentIdFormDescriptor,
    ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    BindIdentityInputForms, CoordinateQ17gPairingInputForms, DeviceMutationInputForms,
    IdentityStageFieldInheritance, IdentityStageOperationKind, IdentityStageOutputFormBundle,
    IdentityStageOutputFormBundleConstructorParams, IdentityStageOutputFormDescriptor,
    PurgeRevokedDeviceInputForms, RecoverIdentityInputForms, RegisterEnvelopeKeysInputForms,
    RotateAuthorityInputForms, RotatePqKeyCommitmentInputForms, UpgradeCustodyInPlaceInputForms,
};
use super::mock::{IdentityStageFieldInheritanceOverrides, build_identity_stage_field_inheritance};

const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;
const DEFAULT_CUSTODY_SECRET_BYTES: usize = 32;

/// Optional field overrides for [`build_bind_identity_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BindIdentityInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub handshake_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub pq_key_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement [`DidDocumentAnchorFormDescriptor`].
    pub did_anchor_form: Option<DidDocumentAnchorFormDescriptor>,
}

/// Builds a valid [`BindIdentityInputForms`].
pub fn build_bind_identity_input_forms(
    overrides: BindIdentityInputFormsOverrides,
) -> BindIdentityInputForms {
    BindIdentityInputForms {
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712),
        handshake_form: overrides
            .handshake_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        pq_key_commitment_form: overrides
            .pq_key_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        did_anchor_form: overrides
            .did_anchor_form
            .unwrap_or(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
    }
}

/// Optional field overrides for [`build_register_envelope_keys_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegisterEnvelopeKeysInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement [`CompatibilityStatementFormDescriptor`].
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
}

/// Builds a valid [`RegisterEnvelopeKeysInputForms`].
pub fn build_register_envelope_keys_input_forms(
    overrides: RegisterEnvelopeKeysInputFormsOverrides,
) -> RegisterEnvelopeKeysInputForms {
    RegisterEnvelopeKeysInputForms {
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712),
        envelope_public_key_form: overrides
            .envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
    }
}

/// Optional field overrides for [`build_rotate_pq_key_commitment_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RotatePqKeyCommitmentInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement existing [`PqKeyCommitmentFormDescriptor`].
    pub current_pq_key_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement successor [`PqKeyCommitmentFormDescriptor`].
    pub next_pq_key_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`RotatePqKeyCommitmentInputForms`].
pub fn build_rotate_pq_key_commitment_input_forms(
    overrides: RotatePqKeyCommitmentInputFormsOverrides,
) -> RotatePqKeyCommitmentInputForms {
    RotatePqKeyCommitmentInputForms {
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712),
        current_pq_key_commitment_form: overrides
            .current_pq_key_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        next_pq_key_commitment_form: overrides
            .next_pq_key_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
    }
}

/// Optional field overrides for [`build_coordinate_q17g_pairing_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CoordinateQ17gPairingInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement pairwise [`EnvelopePublicKeyFormDescriptor`].
    pub pairwise_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement pairwise [`PopStatementFormDescriptor`].
    pub pairwise_pop_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement recipient [`EnvelopeSecretKeyFormDescriptor`].
    pub recipient_envelope_secret_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement pairwise [`WrapCoinsFormDescriptor`].
    pub pairwise_wrap_coins_form: Option<WrapCoinsFormDescriptor>,
    /// Optional replacement presence-confirmation [`SingleUseFormDescriptor`].
    pub presence_confirmation_form: Option<SingleUseFormDescriptor>,
}

/// Builds a valid [`CoordinateQ17gPairingInputForms`].
pub fn build_coordinate_q17g_pairing_input_forms(
    overrides: CoordinateQ17gPairingInputFormsOverrides,
) -> CoordinateQ17gPairingInputForms {
    CoordinateQ17gPairingInputForms {
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        pairwise_public_key_form: overrides
            .pairwise_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
        pairwise_pop_form: overrides
            .pairwise_pop_form
            .unwrap_or(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
        recipient_envelope_secret_form: overrides
            .recipient_envelope_secret_form
            .unwrap_or(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
        pairwise_wrap_coins_form: overrides
            .pairwise_wrap_coins_form
            .unwrap_or(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        presence_confirmation_form: overrides.presence_confirmation_form.unwrap_or(
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTES,
            },
        ),
    }
}

/// Optional field overrides for [`build_device_mutation_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeviceMutationInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement device [`HandshakeKeyCommitmentFormDescriptor`].
    pub device_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`DeviceMutationInputForms`].
pub fn build_device_mutation_input_forms(
    overrides: DeviceMutationInputFormsOverrides,
) -> DeviceMutationInputForms {
    DeviceMutationInputForms {
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712),
        device_key_commitment_form: overrides
            .device_key_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
    }
}

/// Optional field overrides for [`build_purge_revoked_device_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PurgeRevokedDeviceInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement revoked device [`HandshakeKeyCommitmentFormDescriptor`].
    pub device_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub revocation_tier: Option<SettlementTierIdentifier>,
}

/// Builds a valid [`PurgeRevokedDeviceInputForms`].
pub fn build_purge_revoked_device_input_forms(
    overrides: PurgeRevokedDeviceInputFormsOverrides,
) -> PurgeRevokedDeviceInputForms {
    PurgeRevokedDeviceInputForms {
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        device_key_commitment_form: overrides
            .device_key_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        revocation_tier: overrides
            .revocation_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
    }
}

/// Optional field overrides for [`build_upgrade_custody_in_place_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpgradeCustodyInPlaceInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement custody [`SecretFormDescriptor`].
    pub custody_secret_form: Option<SecretFormDescriptor>,
}

/// Builds a valid [`UpgradeCustodyInPlaceInputForms`].
pub fn build_upgrade_custody_in_place_input_forms(
    overrides: UpgradeCustodyInPlaceInputFormsOverrides,
) -> UpgradeCustodyInPlaceInputForms {
    UpgradeCustodyInPlaceInputForms {
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        custody_secret_form: overrides.custody_secret_form.unwrap_or(
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: DEFAULT_CUSTODY_SECRET_BYTES,
            },
        ),
    }
}

/// Optional field overrides for [`build_recover_identity_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecoverIdentityInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub pq_key_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement recipient [`EnvelopePublicKeyFormDescriptor`].
    pub recipient_envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
}

/// Builds a valid [`RecoverIdentityInputForms`].
pub fn build_recover_identity_input_forms(
    overrides: RecoverIdentityInputFormsOverrides,
) -> RecoverIdentityInputForms {
    RecoverIdentityInputForms {
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        pq_key_commitment_form: overrides
            .pq_key_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        recipient_envelope_public_key_form: overrides
            .recipient_envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
    }
}

/// Optional field overrides for [`build_rotate_authority_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RotateAuthorityInputFormsOverrides {
    /// Optional replacement current authority [`PrincipalIdFormDescriptor`].
    pub current_authority_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement successor authority [`PrincipalIdFormDescriptor`].
    pub successor_authority_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement successor [`PqKeyCommitmentFormDescriptor`].
    pub successor_pq_key_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement [`ParameterSetDigestFormDescriptor`].
    pub preserved_parameter_set_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement [`CompatibilitySuiteIdFormDescriptor`].
    pub preserved_suite_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement [`DeploymentIdFormDescriptor`].
    pub preserved_deployment_form: Option<DeploymentIdFormDescriptor>,
}

/// Builds a valid [`RotateAuthorityInputForms`].
pub fn build_rotate_authority_input_forms(
    overrides: RotateAuthorityInputFormsOverrides,
) -> RotateAuthorityInputForms {
    RotateAuthorityInputForms {
        current_authority_form: overrides
            .current_authority_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        successor_authority_form: overrides
            .successor_authority_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712),
        successor_pq_key_commitment_form: overrides
            .successor_pq_key_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        preserved_parameter_set_form: overrides
            .preserved_parameter_set_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        preserved_suite_form: overrides
            .preserved_suite_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        preserved_deployment_form: overrides
            .preserved_deployment_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
    }
}

/// Optional field overrides for [`build_identity_stage_output_form_bundle_constructor_params`] and [`build_identity_stage_output_form_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageOutputFormBundleConstructorParamsOverrides {
    /// Optional replacement [`IdentityStageOperationKind`].
    pub operation_kind: Option<IdentityStageOperationKind>,
    /// Optional replacement [`IdentityStageOutputFormDescriptor`].
    pub output_form: Option<IdentityStageOutputFormDescriptor>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement inherited-fields provenance set.
    pub inherited_fields: Option<BTreeSet<IdentityStageFieldInheritance>>,
}

/// Builds a valid [`IdentityStageOutputFormBundleConstructorParams`], aligning `operation_kind` and `output_form` when only one is overridden.
pub fn build_identity_stage_output_form_bundle_constructor_params(
    overrides: IdentityStageOutputFormBundleConstructorParamsOverrides,
) -> IdentityStageOutputFormBundleConstructorParams {
    let (operation_kind, output_form) = match (overrides.operation_kind, overrides.output_form) {
        (Some(op), Some(form)) => (op, form),
        (Some(op), None) => (
            op,
            IdentityStageOutputFormDescriptor::from_operation_kind(op),
        ),
        (None, Some(form)) => (form.operation_kind(), form),
        (None, None) => (
            IdentityStageOperationKind::BindIdentity,
            IdentityStageOutputFormDescriptor::BoundIdentity,
        ),
    };
    IdentityStageOutputFormBundleConstructorParams {
        operation_kind,
        output_form,
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        inherited_fields: overrides.inherited_fields.unwrap_or_else(|| {
            BTreeSet::from([build_identity_stage_field_inheritance(
                IdentityStageFieldInheritanceOverrides::default(),
            )])
        }),
    }
}

/// Builds a valid real [`IdentityStageOutputFormBundle`] via [`IdentityStageOutputFormBundle::try_new`].
pub fn build_identity_stage_output_form_bundle(
    overrides: IdentityStageOutputFormBundleConstructorParamsOverrides,
) -> IdentityStageOutputFormBundle {
    IdentityStageOutputFormBundle::try_new(
        build_identity_stage_output_form_bundle_constructor_params(overrides),
    )
    .expect("built IdentityStageOutputFormBundleConstructorParams satisfy output-bundle invariants")
}
