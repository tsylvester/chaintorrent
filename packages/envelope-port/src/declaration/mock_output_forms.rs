//! Reusable `test-support` builders for [`super`] stage output-form structs.

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::CredentialProductFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    PairwiseGenerateKeysOutputForms, PairwiseHpkeKemId, PairwiseSyncedSecretsFormDescriptor,
    PairwiseUnwrapOutputForms, PairwiseVerifyPopOutputForms, PairwiseWrapOutputForms,
    RecipientGenerateKeysOutputForms, RecipientUnwrapOutputForms, RecipientVerifyPopOutputForms,
    RecipientWrapOutputForms, VerifiedPopFormDescriptor,
};

/// Optional field overrides for [`build_recipient_generate_keys_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientGenerateKeysOutputFormsOverrides {
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`EnvelopeSecretKeyFormDescriptor`].
    pub secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
}

/// Builds a valid [`RecipientGenerateKeysOutputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_generate_keys_output_forms(
    overrides: RecipientGenerateKeysOutputFormsOverrides,
) -> RecipientGenerateKeysOutputForms {
    RecipientGenerateKeysOutputForms {
        public_key_form: overrides
            .public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        secret_key_form: overrides
            .secret_key_form
            .unwrap_or(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
    }
}

/// Optional field overrides for [`build_pairwise_generate_keys_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseGenerateKeysOutputFormsOverrides {
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`EnvelopeSecretKeyFormDescriptor`].
    pub secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
}

/// Builds a valid [`PairwiseGenerateKeysOutputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_generate_keys_output_forms(
    overrides: PairwiseGenerateKeysOutputFormsOverrides,
) -> PairwiseGenerateKeysOutputForms {
    PairwiseGenerateKeysOutputForms {
        public_key_form: overrides
            .public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
        secret_key_form: overrides
            .secret_key_form
            .unwrap_or(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
    }
}

/// Optional field overrides for [`build_recipient_verify_pop_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientVerifyPopOutputFormsOverrides {
    /// Optional replacement [`VerifiedPopFormDescriptor`].
    pub verified_pop_form: Option<VerifiedPopFormDescriptor>,
}

/// Builds a valid [`RecipientVerifyPopOutputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_verify_pop_output_forms(
    overrides: RecipientVerifyPopOutputFormsOverrides,
) -> RecipientVerifyPopOutputForms {
    RecipientVerifyPopOutputForms {
        verified_pop_form: overrides.verified_pop_form.unwrap_or(
            VerifiedPopFormDescriptor::RecipientRegistration {
                algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
        ),
    }
}

/// Optional field overrides for [`build_pairwise_verify_pop_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseVerifyPopOutputFormsOverrides {
    /// Optional replacement [`VerifiedPopFormDescriptor`].
    pub verified_pop_form: Option<VerifiedPopFormDescriptor>,
}

/// Builds a valid [`PairwiseVerifyPopOutputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_verify_pop_output_forms(
    overrides: PairwiseVerifyPopOutputFormsOverrides,
) -> PairwiseVerifyPopOutputForms {
    PairwiseVerifyPopOutputForms {
        verified_pop_form: overrides.verified_pop_form.unwrap_or(
            VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
    }
}

/// Optional field overrides for [`build_recipient_wrap_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientWrapOutputFormsOverrides {
    /// Optional replacement [`EnvelopeProductFormDescriptor`].
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement [`SingleUseScope`].
    pub wrap_coins_commit_scope: Option<SingleUseScope>,
}

/// Builds a valid [`RecipientWrapOutputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_wrap_output_forms(
    overrides: RecipientWrapOutputFormsOverrides,
) -> RecipientWrapOutputForms {
    RecipientWrapOutputForms {
        envelope_form: overrides
            .envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
        wrap_coins_commit_scope: overrides
            .wrap_coins_commit_scope
            .unwrap_or(SingleUseScope::AssetScope),
    }
}

/// Optional field overrides for [`build_pairwise_wrap_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseWrapOutputFormsOverrides {
    /// Optional replacement [`EnvelopeProductFormDescriptor`].
    pub envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement [`SingleUseScope`].
    pub wrap_coins_commit_scope: Option<SingleUseScope>,
}

/// Builds a valid [`PairwiseWrapOutputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_wrap_output_forms(
    overrides: PairwiseWrapOutputFormsOverrides,
) -> PairwiseWrapOutputForms {
    PairwiseWrapOutputForms {
        envelope_form: overrides
            .envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
        wrap_coins_commit_scope: overrides
            .wrap_coins_commit_scope
            .unwrap_or(SingleUseScope::Unscoped),
    }
}

/// Optional field overrides for [`build_recipient_unwrap_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientUnwrapOutputFormsOverrides {
    /// Optional replacement [`CredentialProductFormDescriptor`].
    pub credential_form: Option<CredentialProductFormDescriptor>,
}

/// Builds a valid [`RecipientUnwrapOutputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_recipient_unwrap_output_forms(
    overrides: RecipientUnwrapOutputFormsOverrides,
) -> RecipientUnwrapOutputForms {
    RecipientUnwrapOutputForms {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialProductFormDescriptor::C12MpCat5Asset),
    }
}

/// Optional field overrides for [`build_pairwise_unwrap_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseUnwrapOutputFormsOverrides {
    /// Optional replacement [`PairwiseSyncedSecretsFormDescriptor`].
    pub synced_secrets_form: Option<PairwiseSyncedSecretsFormDescriptor>,
}

/// Builds a valid [`PairwiseUnwrapOutputForms`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_pairwise_unwrap_output_forms(
    overrides: PairwiseUnwrapOutputFormsOverrides,
) -> PairwiseUnwrapOutputForms {
    PairwiseUnwrapOutputForms {
        synced_secrets_form: overrides
            .synced_secrets_form
            .unwrap_or(PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle),
    }
}
