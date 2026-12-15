//! Reusable `test-support` builders for [`super`] stage plan-parameter and input-form structs, re-exporting output-form, slot-declaration, and member-declaration builders.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    MIN_KEY_GENERATION_SEED_BYTES, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    PairwiseGenerateKeysInputForms, PairwiseGenerateKeysPlanParams, PairwiseHpkeKemId,
    PairwiseUnwrapInputForms, PairwiseUnwrapPlanParams, PairwiseVerifyPopInputForms,
    PairwiseVerifyPopPlanParams, PairwiseWrapInputForms, PairwiseWrapPlanParams,
    RecipientGenerateKeysInputForms, RecipientGenerateKeysPlanParams, RecipientUnwrapInputForms,
    RecipientUnwrapPlanParams, RecipientVerifyPopInputForms, RecipientVerifyPopPlanParams,
    RecipientWrapInputForms, RecipientWrapPlanParams,
};

/// Optional field overrides for [`build_recipient_generate_keys_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientGenerateKeysPlanParamsOverrides {
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub signer_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`RecipientGenerateKeysPlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_generate_keys_plan_params(
    overrides: RecipientGenerateKeysPlanParamsOverrides,
) -> RecipientGenerateKeysPlanParams {
    RecipientGenerateKeysPlanParams {
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::Evm),
        signer_commitment_form: overrides
            .signer_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
    }
}

/// Optional field overrides for [`build_pairwise_generate_keys_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseGenerateKeysPlanParamsOverrides {
    /// Optional replacement [`PairwiseHpkeKemId`].
    pub hpke_kem_id: Option<PairwiseHpkeKemId>,
}

/// Builds a valid [`PairwiseGenerateKeysPlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_generate_keys_plan_params(
    overrides: PairwiseGenerateKeysPlanParamsOverrides,
) -> PairwiseGenerateKeysPlanParams {
    PairwiseGenerateKeysPlanParams {
        hpke_kem_id: overrides
            .hpke_kem_id
            .unwrap_or(PairwiseHpkeKemId::PureMlKem1024),
    }
}

/// Optional field overrides for [`build_recipient_verify_pop_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientVerifyPopPlanParamsOverrides {
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub signer_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`RecipientVerifyPopPlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_verify_pop_plan_params(
    overrides: RecipientVerifyPopPlanParamsOverrides,
) -> RecipientVerifyPopPlanParams {
    RecipientVerifyPopPlanParams {
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::Evm),
        signer_commitment_form: overrides
            .signer_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
    }
}

/// Optional field overrides for [`build_pairwise_verify_pop_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseVerifyPopPlanParamsOverrides {
    /// Optional replacement [`PairwiseHpkeKemId`].
    pub hpke_kem_id: Option<PairwiseHpkeKemId>,
}

/// Builds a valid [`PairwiseVerifyPopPlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_verify_pop_plan_params(
    overrides: PairwiseVerifyPopPlanParamsOverrides,
) -> PairwiseVerifyPopPlanParams {
    PairwiseVerifyPopPlanParams {
        hpke_kem_id: overrides
            .hpke_kem_id
            .unwrap_or(PairwiseHpkeKemId::PureMlKem1024),
    }
}

/// Optional field overrides for [`build_recipient_wrap_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientWrapPlanParamsOverrides {
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`SingleUseCommitMode`].
    pub commit_mode: Option<SingleUseCommitMode>,
}

/// Builds a valid [`RecipientWrapPlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_wrap_plan_params(
    overrides: RecipientWrapPlanParamsOverrides,
) -> RecipientWrapPlanParams {
    RecipientWrapPlanParams {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        commit_mode: overrides
            .commit_mode
            .unwrap_or(SingleUseCommitMode::OutputEmission),
    }
}

/// Optional field overrides for [`build_pairwise_wrap_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseWrapPlanParamsOverrides {
    /// Optional replacement [`PairwiseHpkeKemId`].
    pub hpke_kem_id: Option<PairwiseHpkeKemId>,
    /// Optional replacement [`SingleUseCommitMode`].
    pub commit_mode: Option<SingleUseCommitMode>,
}

/// Builds a valid [`PairwiseWrapPlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_wrap_plan_params(
    overrides: PairwiseWrapPlanParamsOverrides,
) -> PairwiseWrapPlanParams {
    PairwiseWrapPlanParams {
        hpke_kem_id: overrides
            .hpke_kem_id
            .unwrap_or(PairwiseHpkeKemId::PureMlKem1024),
        commit_mode: overrides
            .commit_mode
            .unwrap_or(SingleUseCommitMode::OutputEmission),
    }
}

/// Optional field overrides for [`build_recipient_unwrap_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientUnwrapPlanParamsOverrides {
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
}

/// Builds a valid [`RecipientUnwrapPlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_unwrap_plan_params(
    overrides: RecipientUnwrapPlanParamsOverrides,
) -> RecipientUnwrapPlanParams {
    RecipientUnwrapPlanParams {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
    }
}

/// Optional field overrides for [`build_pairwise_unwrap_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseUnwrapPlanParamsOverrides {
    /// Optional replacement [`PairwiseHpkeKemId`].
    pub hpke_kem_id: Option<PairwiseHpkeKemId>,
}

/// Builds a valid [`PairwiseUnwrapPlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_unwrap_plan_params(
    overrides: PairwiseUnwrapPlanParamsOverrides,
) -> PairwiseUnwrapPlanParams {
    PairwiseUnwrapPlanParams {
        hpke_kem_id: overrides
            .hpke_kem_id
            .unwrap_or(PairwiseHpkeKemId::PureMlKem1024),
    }
}

/// Optional field overrides for [`build_recipient_generate_keys_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientGenerateKeysInputFormsOverrides {
    /// Optional replacement [`SecretFormDescriptor`] for `key_generation_seed_form`.
    pub key_generation_seed_form: Option<SecretFormDescriptor>,
    /// Optional replacement [`CompatibilitySuiteIdFormDescriptor`].
    pub compatibility_suite_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub recipient_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub signer_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`RecipientGenerateKeysInputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_generate_keys_input_forms(
    overrides: RecipientGenerateKeysInputFormsOverrides,
) -> RecipientGenerateKeysInputForms {
    RecipientGenerateKeysInputForms {
        key_generation_seed_form: overrides.key_generation_seed_form.unwrap_or(
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
            },
        ),
        compatibility_suite_form: overrides
            .compatibility_suite_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        recipient_principal_form: overrides
            .recipient_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        signer_key_commitment_form: overrides
            .signer_key_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
    }
}

/// Optional field overrides for [`build_pairwise_generate_keys_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseGenerateKeysInputFormsOverrides {
    /// Optional replacement [`SecretFormDescriptor`] for `key_generation_seed_form`.
    pub key_generation_seed_form: Option<SecretFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub reader_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`PairwiseGenerateKeysInputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_generate_keys_input_forms(
    overrides: PairwiseGenerateKeysInputFormsOverrides,
) -> PairwiseGenerateKeysInputForms {
    PairwiseGenerateKeysInputForms {
        key_generation_seed_form: overrides.key_generation_seed_form.unwrap_or(
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
            },
        ),
        reader_pq_anchor_form: overrides
            .reader_pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
    }
}

/// Optional field overrides for [`build_recipient_verify_pop_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientVerifyPopInputFormsOverrides {
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub recipient_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement [`CompatibilitySuiteIdFormDescriptor`].
    pub compatibility_suite_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub recipient_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub signer_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`RecipientVerifyPopInputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_verify_pop_input_forms(
    overrides: RecipientVerifyPopInputFormsOverrides,
) -> RecipientVerifyPopInputForms {
    RecipientVerifyPopInputForms {
        recipient_public_key_form: overrides
            .recipient_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        compatibility_suite_form: overrides
            .compatibility_suite_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        recipient_principal_form: overrides
            .recipient_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        signer_key_commitment_form: overrides
            .signer_key_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
    }
}

/// Optional field overrides for [`build_pairwise_verify_pop_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseVerifyPopInputFormsOverrides {
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub recipient_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement [`PqKeyCommitmentFormDescriptor`].
    pub reader_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
}

/// Builds a valid [`PairwiseVerifyPopInputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_verify_pop_input_forms(
    overrides: PairwiseVerifyPopInputFormsOverrides,
) -> PairwiseVerifyPopInputForms {
    PairwiseVerifyPopInputForms {
        recipient_public_key_form: overrides
            .recipient_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
        reader_pq_anchor_form: overrides
            .reader_pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
    }
}

/// Optional field overrides for [`build_recipient_wrap_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientWrapInputFormsOverrides {
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub recipient_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`ParameterSetDigestFormDescriptor`].
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement [`CredentialProductFormDescriptor`].
    pub credential_payload_form: Option<CredentialProductFormDescriptor>,
    /// Optional replacement [`WrapCoinsFormDescriptor`].
    pub wrap_coins_form: Option<WrapCoinsFormDescriptor>,
}

/// Builds a valid [`RecipientWrapInputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_wrap_input_forms(
    overrides: RecipientWrapInputFormsOverrides,
) -> RecipientWrapInputForms {
    RecipientWrapInputForms {
        recipient_public_key_form: overrides
            .recipient_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        credential_payload_form: overrides
            .credential_payload_form
            .unwrap_or(CredentialProductFormDescriptor::C12MpCat5Asset),
        wrap_coins_form: overrides
            .wrap_coins_form
            .unwrap_or(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
    }
}

/// Optional field overrides for [`build_pairwise_wrap_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseWrapInputFormsOverrides {
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub recipient_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement root [`PqKeyCommitmentFormDescriptor`].
    pub root_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement reader [`PqKeyCommitmentFormDescriptor`].
    pub reader_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement [`SecretFormDescriptor`] for `pairwise_secrets_form`.
    pub pairwise_secrets_form: Option<SecretFormDescriptor>,
    /// Optional replacement [`WrapCoinsFormDescriptor`].
    pub wrap_coins_form: Option<WrapCoinsFormDescriptor>,
}

/// Builds a valid [`PairwiseWrapInputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_wrap_input_forms(
    overrides: PairwiseWrapInputFormsOverrides,
) -> PairwiseWrapInputForms {
    PairwiseWrapInputForms {
        recipient_public_key_form: overrides
            .recipient_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
        root_pq_anchor_form: overrides
            .root_pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        reader_pq_anchor_form: overrides
            .reader_pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        pairwise_secrets_form: overrides.pairwise_secrets_form.unwrap_or(
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
            },
        ),
        wrap_coins_form: overrides
            .wrap_coins_form
            .unwrap_or(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
    }
}

/// Optional field overrides for [`build_recipient_unwrap_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientUnwrapInputFormsOverrides {
    /// Optional replacement [`EnvelopeSecretKeyFormDescriptor`].
    pub recipient_secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub recipient_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`ParameterSetDigestFormDescriptor`].
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement [`EnvelopeProductFormDescriptor`].
    pub wrapped_envelope_form: Option<EnvelopeProductFormDescriptor>,
}

/// Builds a valid [`RecipientUnwrapInputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_unwrap_input_forms(
    overrides: RecipientUnwrapInputFormsOverrides,
) -> RecipientUnwrapInputForms {
    RecipientUnwrapInputForms {
        recipient_secret_key_form: overrides
            .recipient_secret_key_form
            .unwrap_or(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
        recipient_public_key_form: overrides
            .recipient_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        wrapped_envelope_form: overrides
            .wrapped_envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
    }
}

/// Optional field overrides for [`build_pairwise_unwrap_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseUnwrapInputFormsOverrides {
    /// Optional replacement [`EnvelopeSecretKeyFormDescriptor`].
    pub recipient_secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub recipient_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement root [`PqKeyCommitmentFormDescriptor`].
    pub root_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement reader [`PqKeyCommitmentFormDescriptor`].
    pub reader_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement [`EnvelopeProductFormDescriptor`].
    pub wrapped_envelope_form: Option<EnvelopeProductFormDescriptor>,
}

/// Builds a valid [`PairwiseUnwrapInputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_unwrap_input_forms(
    overrides: PairwiseUnwrapInputFormsOverrides,
) -> PairwiseUnwrapInputForms {
    PairwiseUnwrapInputForms {
        recipient_secret_key_form: overrides
            .recipient_secret_key_form
            .unwrap_or(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
        recipient_public_key_form: overrides
            .recipient_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
        root_pq_anchor_form: overrides
            .root_pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        reader_pq_anchor_form: overrides
            .reader_pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        wrapped_envelope_form: overrides
            .wrapped_envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
    }
}

pub use super::mock_declarations::{
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperationSlotDeclarationOverrides,
    EnvelopeOutputSlotInheritanceOverrides, build_envelope_member_declaration,
    build_envelope_member_declaration_constructor_params,
    build_envelope_operation_slot_declaration, build_envelope_output_slot_inheritance,
};
pub use super::mock_output_forms::{
    PairwiseGenerateKeysOutputFormsOverrides, PairwiseUnwrapOutputFormsOverrides,
    PairwiseVerifyPopOutputFormsOverrides, PairwiseWrapOutputFormsOverrides,
    RecipientGenerateKeysOutputFormsOverrides, RecipientUnwrapOutputFormsOverrides,
    RecipientVerifyPopOutputFormsOverrides, RecipientWrapOutputFormsOverrides,
    build_pairwise_generate_keys_output_forms, build_pairwise_unwrap_output_forms,
    build_pairwise_verify_pop_output_forms, build_pairwise_wrap_output_forms,
    build_recipient_generate_keys_output_forms, build_recipient_unwrap_output_forms,
    build_recipient_verify_pop_output_forms, build_recipient_wrap_output_forms,
};
