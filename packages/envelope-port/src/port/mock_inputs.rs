//! Reusable `test-support` builders for [`super`] per-role `Input` structs.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialProductConstructorParamsOverrides,
    CredentialProductFormDescriptor, build_credential_product,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, build_compatibility_suite_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProduct, PopStatementProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_product, build_envelope_public_key_product, build_envelope_secret_key_product,
    build_pop_statement_product, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    build_handshake_key_commitment,
};

use crate::declaration::MIN_KEY_GENERATION_SEED_BYTES;

use super::interface::{
    PairwiseGenerateKeysInput, PairwiseUnwrapInput, PairwiseVerifyPopInput, PairwiseWrapInput,
    RecipientGenerateKeysInput, RecipientUnwrapInput, RecipientVerifyPopInput, RecipientWrapInput,
};
use super::mock::{
    DEFAULT_READER_PQ_COMMITMENT_BYTE, DEFAULT_ROOT_PQ_COMMITMENT_BYTE, default_initial_pq_anchor,
    default_pairwise_secrets_bundle,
};

fn default_key_generation_seed() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
        }),
        secret_bytes: None,
    })
}

/// Optional field overrides for [`build_recipient_generate_keys_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientGenerateKeysInputOverrides {
    /// Optional replacement key-generation seed [`SecretWrapper`].
    pub key_generation_seed: Option<SecretWrapper>,
    /// Optional replacement [`CompatibilitySuiteId`].
    pub compatibility_suite: Option<CompatibilitySuiteId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
}

/// Builds a valid [`RecipientGenerateKeysInput`] with `MIN_KEY_GENERATION_SEED_BYTES` `DerivedKeyMaterial` defaults and field overrides.
#[must_use]
pub fn build_recipient_generate_keys_input(
    overrides: RecipientGenerateKeysInputOverrides,
) -> RecipientGenerateKeysInput {
    RecipientGenerateKeysInput {
        key_generation_seed: overrides
            .key_generation_seed
            .unwrap_or_else(default_key_generation_seed),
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

/// Optional field overrides for [`build_pairwise_generate_keys_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairwiseGenerateKeysInputOverrides {
    /// Optional replacement key-generation seed [`SecretWrapper`].
    pub key_generation_seed: Option<SecretWrapper>,
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_anchor: Option<PqKeyCommitment>,
}

/// Builds a valid [`PairwiseGenerateKeysInput`] with `MIN_KEY_GENERATION_SEED_BYTES` `DerivedKeyMaterial` and `InitialMlDsa87Anchor` defaults.
#[must_use]
pub fn build_pairwise_generate_keys_input(
    overrides: PairwiseGenerateKeysInputOverrides,
) -> PairwiseGenerateKeysInput {
    PairwiseGenerateKeysInput {
        key_generation_seed: overrides
            .key_generation_seed
            .unwrap_or_else(default_key_generation_seed),
        reader_pq_anchor: overrides
            .reader_pq_anchor
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
    }
}

/// Optional field overrides for [`build_recipient_verify_pop_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientVerifyPopInputOverrides {
    /// Optional replacement [`EnvelopePublicKeyProduct`].
    pub recipient_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`PopStatementProduct`].
    pub pop_statement: Option<PopStatementProduct>,
    /// Optional replacement [`CompatibilitySuiteId`].
    pub compatibility_suite: Option<CompatibilitySuiteId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
}

/// Builds a valid [`RecipientVerifyPopInput`] with `ModuleLweCat5Recipient` and `MlweCat5T1ShortKeyPop` defaults.
#[must_use]
pub fn build_recipient_verify_pop_input(
    overrides: RecipientVerifyPopInputOverrides,
) -> RecipientVerifyPopInput {
    RecipientVerifyPopInput {
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        pop_statement: overrides.pop_statement.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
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

/// Optional field overrides for [`build_pairwise_verify_pop_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseVerifyPopInputOverrides {
    /// Optional replacement pairwise ephemeral [`EnvelopePublicKeyProduct`].
    pub recipient_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement pairwise device-binding [`PopStatementProduct`].
    pub pop_statement: Option<PopStatementProduct>,
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_anchor: Option<PqKeyCommitment>,
}

/// Builds a valid [`PairwiseVerifyPopInput`] with `MlKem1024PairwiseEphemeral`, `MlKem1024PairwiseDeviceBinding`, and `InitialMlDsa87Anchor` defaults.
#[must_use]
pub fn build_pairwise_verify_pop_input(
    overrides: PairwiseVerifyPopInputOverrides,
) -> PairwiseVerifyPopInput {
    PairwiseVerifyPopInput {
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
        pop_statement: overrides.pop_statement.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
                view: None,
            })
        }),
        reader_pq_anchor: overrides
            .reader_pq_anchor
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
    }
}

/// Optional field overrides for [`build_recipient_wrap_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecipientWrapInputOverrides {
    /// Optional replacement [`EnvelopePublicKeyProduct`].
    pub recipient_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`CredentialProduct`].
    pub credential_payload: Option<CredentialProduct>,
    /// Optional replacement move-only [`WrapCoinsProduct`].
    pub wrap_coins: Option<WrapCoinsProduct>,
}

/// Builds a valid move-only [`RecipientWrapInput`] with `ModuleLweCat5Recipient`, `C12MpCat5Asset`, and `C12MpCat5AssetMlwe` defaults.
#[must_use]
pub fn build_recipient_wrap_input(overrides: RecipientWrapInputOverrides) -> RecipientWrapInput {
    RecipientWrapInput {
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        credential_payload: overrides.credential_payload.unwrap_or_else(|| {
            build_credential_product(CredentialProductConstructorParamsOverrides {
                form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_pairwise_wrap_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PairwiseWrapInputOverrides {
    /// Optional replacement pairwise ephemeral [`EnvelopePublicKeyProduct`].
    pub recipient_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement initial root [`PqKeyCommitment`].
    pub root_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement `RecipientEnvelopeSecret` bundle [`SecretWrapper`].
    pub pairwise_secrets_payload: Option<SecretWrapper>,
    /// Optional replacement move-only hedged [`WrapCoinsProduct`].
    pub wrap_coins: Option<WrapCoinsProduct>,
}

/// Builds a valid move-only [`PairwiseWrapInput`] with distinct `InitialMlDsa87Anchor` commitments and `MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES` `RecipientEnvelopeSecret` defaults.
#[must_use]
pub fn build_pairwise_wrap_input(overrides: PairwiseWrapInputOverrides) -> PairwiseWrapInput {
    PairwiseWrapInput {
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
        root_pq_anchor: overrides
            .root_pq_anchor
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_ROOT_PQ_COMMITMENT_BYTE)),
        reader_pq_anchor: overrides
            .reader_pq_anchor
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        pairwise_secrets_payload: overrides
            .pairwise_secrets_payload
            .unwrap_or_else(default_pairwise_secrets_bundle),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_recipient_unwrap_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientUnwrapInputOverrides {
    /// Optional replacement [`EnvelopeSecretKeyProduct`].
    pub recipient_secret_key: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement [`EnvelopePublicKeyProduct`].
    pub recipient_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`EnvelopeProduct`].
    pub wrapped_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`RecipientUnwrapInput`] with `ModuleLweCat5Recipient` and `C12MpCat5AssetMlwe` defaults.
#[must_use]
pub fn build_recipient_unwrap_input(
    overrides: RecipientUnwrapInputOverrides,
) -> RecipientUnwrapInput {
    RecipientUnwrapInput {
        recipient_secret_key: overrides.recipient_secret_key.unwrap_or_else(|| {
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        wrapped_envelope: overrides.wrapped_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_pairwise_unwrap_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairwiseUnwrapInputOverrides {
    /// Optional replacement pairwise ephemeral [`EnvelopeSecretKeyProduct`].
    pub recipient_secret_key: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement pairwise ephemeral [`EnvelopePublicKeyProduct`].
    pub recipient_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement initial root [`PqKeyCommitment`].
    pub root_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement pairwise secret-sync [`EnvelopeProduct`].
    pub wrapped_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`PairwiseUnwrapInput`] with `MlKem1024PairwiseEphemeral`, distinct `InitialMlDsa87Anchor` commitments, and `MlKem1024PairwiseSecretSync` defaults.
#[must_use]
pub fn build_pairwise_unwrap_input(overrides: PairwiseUnwrapInputOverrides) -> PairwiseUnwrapInput {
    PairwiseUnwrapInput {
        recipient_secret_key: overrides.recipient_secret_key.unwrap_or_else(|| {
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
        root_pq_anchor: overrides
            .root_pq_anchor
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_ROOT_PQ_COMMITMENT_BYTE)),
        reader_pq_anchor: overrides
            .reader_pq_anchor
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        wrapped_envelope: overrides.wrapped_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            })
        }),
    }
}
