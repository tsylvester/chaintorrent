//! Reusable `test-support` builders for [`super`] per-role `Output` structs.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialProductConstructorParamsOverrides,
    CredentialProductFormDescriptor, build_credential_product,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_compatibility_suite_id,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProduct, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParamsOverrides,
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MIN_MLWE_WRAP_COINS_BYTES, PopStatementFormDescriptor,
    PopStatementProduct, PopStatementProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product,
    build_pop_statement_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment, PqKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};

use crate::declaration::{
    PairwiseHpkeKemId, PairwiseSyncedSecretsFormDescriptor, VerifiedPopFormDescriptor,
};

use super::interface::{
    PairwiseGenerateKeysOutput, PairwiseUnwrapOutput, PairwiseVerifyPopOutput, PairwiseWrapOutput,
    RecipientGenerateKeysOutput, RecipientUnwrapOutput, RecipientVerifyPopOutput,
    RecipientWrapOutput,
};
use super::mock::{
    DEFAULT_READER_PQ_COMMITMENT_BYTE, default_initial_pq_anchor, default_pairwise_secrets_bundle,
};

/// Optional field overrides for [`build_recipient_generate_keys_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientGenerateKeysOutputOverrides {
    /// Optional replacement [`EnvelopePublicKeyProduct`].
    pub generated_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`EnvelopeSecretKeyProduct`].
    pub generated_secret_key: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement [`PopStatementProduct`].
    pub registration_pop: Option<PopStatementProduct>,
}

/// Builds a valid [`RecipientGenerateKeysOutput`] with `ModuleLweCat5Recipient` and `MlweCat5T1ShortKeyPop` defaults.
#[must_use]
pub fn build_recipient_generate_keys_output(
    overrides: RecipientGenerateKeysOutputOverrides,
) -> RecipientGenerateKeysOutput {
    RecipientGenerateKeysOutput {
        generated_public_key: overrides.generated_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        generated_secret_key: overrides.generated_secret_key.unwrap_or_else(|| {
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        registration_pop: overrides.registration_pop.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_pairwise_generate_keys_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairwiseGenerateKeysOutputOverrides {
    /// Optional replacement pairwise ephemeral [`EnvelopePublicKeyProduct`].
    pub generated_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement pairwise ephemeral [`EnvelopeSecretKeyProduct`].
    pub generated_secret_key: Option<EnvelopeSecretKeyProduct>,
}

/// Builds a valid [`PairwiseGenerateKeysOutput`] with `MlKem1024PairwiseEphemeral` defaults.
#[must_use]
pub fn build_pairwise_generate_keys_output(
    overrides: PairwiseGenerateKeysOutputOverrides,
) -> PairwiseGenerateKeysOutput {
    PairwiseGenerateKeysOutput {
        generated_public_key: overrides.generated_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
        generated_secret_key: overrides.generated_secret_key.unwrap_or_else(|| {
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_recipient_verify_pop_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientVerifyPopOutputOverrides {
    /// Optional replacement [`VerifiedPopFormDescriptor`].
    pub verified_pop_form: Option<VerifiedPopFormDescriptor>,
    /// Optional replacement [`EnvelopePublicKeyProduct`].
    pub recipient_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`CompatibilitySuiteId`].
    pub compatibility_suite: Option<CompatibilitySuiteId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
}

/// Builds a valid [`RecipientVerifyPopOutput`] with `ModuleLweCat5` `RecipientRegistration` defaults.
#[must_use]
pub fn build_recipient_verify_pop_output(
    overrides: RecipientVerifyPopOutputOverrides,
) -> RecipientVerifyPopOutput {
    RecipientVerifyPopOutput {
        verified_pop_form: overrides.verified_pop_form.unwrap_or(
            VerifiedPopFormDescriptor::RecipientRegistration {
                algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
        ),
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        compatibility_suite: overrides.compatibility_suite.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        recipient_principal: overrides.recipient_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_pairwise_verify_pop_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseVerifyPopOutputOverrides {
    /// Optional replacement [`VerifiedPopFormDescriptor`].
    pub verified_pop_form: Option<VerifiedPopFormDescriptor>,
    /// Optional replacement pairwise ephemeral [`EnvelopePublicKeyProduct`].
    pub recipient_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_anchor: Option<PqKeyCommitment>,
}

/// Builds a valid [`PairwiseVerifyPopOutput`] with `PureMlKem1024` `PairwiseDeviceBinding` defaults.
#[must_use]
pub fn build_pairwise_verify_pop_output(
    overrides: PairwiseVerifyPopOutputOverrides,
) -> PairwiseVerifyPopOutput {
    PairwiseVerifyPopOutput {
        verified_pop_form: overrides.verified_pop_form.unwrap_or(
            VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
        reader_pq_anchor: overrides
            .reader_pq_anchor
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
    }
}

/// Optional field overrides for [`build_recipient_wrap_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientWrapOutputOverrides {
    /// Optional replacement [`EnvelopeProduct`].
    pub wrapped_envelope: Option<EnvelopeProduct>,
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub wrap_coins_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid [`RecipientWrapOutput`] with `C12MpCat5AssetMlwe` and `AssetScoped` `OutputEmission` commit-receipt defaults.
#[must_use]
pub fn build_recipient_wrap_output(overrides: RecipientWrapOutputOverrides) -> RecipientWrapOutput {
    RecipientWrapOutput {
        wrapped_envelope: overrides.wrapped_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
        wrap_coins_commit_receipt: overrides.wrap_coins_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: MIN_MLWE_WRAP_COINS_BYTES,
                    },
                }),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional field overrides for [`build_pairwise_wrap_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseWrapOutputOverrides {
    /// Optional replacement pairwise secret-sync [`EnvelopeProduct`].
    pub wrapped_envelope: Option<EnvelopeProduct>,
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub wrap_coins_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid [`PairwiseWrapOutput`] with `MlKem1024PairwiseSecretSync` and `Unscoped` `OutputEmission` commit-receipt defaults.
#[must_use]
pub fn build_pairwise_wrap_output(overrides: PairwiseWrapOutputOverrides) -> PairwiseWrapOutput {
    PairwiseWrapOutput {
        wrapped_envelope: overrides.wrapped_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            })
        }),
        wrap_coins_commit_receipt: overrides.wrap_coins_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                        declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
                    },
                }),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional field overrides for [`build_recipient_unwrap_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientUnwrapOutputOverrides {
    /// Optional replacement [`CredentialProduct`].
    pub decrypted_credential: Option<CredentialProduct>,
}

/// Builds a valid [`RecipientUnwrapOutput`] with `C12MpCat5Asset` `MemoryOnly` credential defaults.
#[must_use]
pub fn build_recipient_unwrap_output(
    overrides: RecipientUnwrapOutputOverrides,
) -> RecipientUnwrapOutput {
    RecipientUnwrapOutput {
        decrypted_credential: overrides.decrypted_credential.unwrap_or_else(|| {
            build_credential_product(CredentialProductConstructorParamsOverrides {
                form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_pairwise_unwrap_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairwiseUnwrapOutputOverrides {
    /// Optional replacement [`PairwiseSyncedSecretsFormDescriptor`].
    pub synced_secrets_form: Option<PairwiseSyncedSecretsFormDescriptor>,
    /// Optional replacement `RecipientEnvelopeSecret` bundle [`SecretWrapper`].
    pub synced_envelope_secrets: Option<SecretWrapper>,
}

/// Builds a valid [`PairwiseUnwrapOutput`] with `RecipientEnvelopeSecretBundle` and `MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES` `RecipientEnvelopeSecret` defaults.
#[must_use]
pub fn build_pairwise_unwrap_output(
    overrides: PairwiseUnwrapOutputOverrides,
) -> PairwiseUnwrapOutput {
    PairwiseUnwrapOutput {
        synced_secrets_form: overrides
            .synced_secrets_form
            .unwrap_or(PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle),
        synced_envelope_secrets: overrides
            .synced_envelope_secrets
            .unwrap_or_else(default_pairwise_secrets_bundle),
    }
}
