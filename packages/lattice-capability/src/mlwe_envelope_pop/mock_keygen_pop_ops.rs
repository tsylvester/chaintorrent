//! Reusable `test-support` `Overrides` structs and `build_*` builders for [`super::interface_keygen_pop_ops`]
//! method `Params`, `Payload`, and `SuccessReturn` types.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::envelope_and_pop_forms::MLWE_MATRIX_SEED_B_BYTES;

use crate::abdlop_commitment::{
    FiatShamirStage, QromChainingDigest, QromChainingDigestOverrides, build_qrom_chaining_digest,
};

use super::interface::{
    MlweEnvelopeParameterSet, MlwePopRegistrationContext, MlweRecipientPublicKey,
    MlweRecipientPublicMatrix, MlweRecipientSecretKey, MlweT1PopProof,
};
use super::interface_keygen_pop_ops::{
    DecodeRecipientPublicKeyParams, DecodeRecipientPublicKeyPayload,
    DecodeRecipientPublicKeySuccessReturn, DecodeRecipientSecretKeyParams,
    DecodeRecipientSecretKeyPayload, DecodeRecipientSecretKeySuccessReturn,
    ExpandRecipientMatrixParams, ExpandRecipientMatrixPayload, ExpandRecipientMatrixSuccessReturn,
    GenerateRecipientKeypairParams, GenerateRecipientKeypairPayload,
    GenerateRecipientKeypairSuccessReturn, ProveShortKeyPopParams, ProveShortKeyPopPayload,
    ProveShortKeyPopSuccessReturn, VerifyShortKeyPopParams, VerifyShortKeyPopPayload,
    VerifyShortKeyPopSuccessReturn,
};
use super::mock::{
    DEFAULT_MLWE_TEST_SEED, MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlweRecipientPublicKeyConstructorParamsOverrides, MlweRecipientPublicMatrixOverrides,
    MlweRecipientSecretKeyConstructorParamsOverrides, MlweT1PopProofConstructorParamsOverrides,
    build_mlwe_envelope_parameter_set, build_mlwe_recipient_public_key,
    build_mlwe_recipient_public_matrix, build_mlwe_recipient_secret_key, build_mlwe_t1_pop_proof,
};

/// Optional field overrides for [`build_expand_recipient_matrix_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandRecipientMatrixParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`ExpandRecipientMatrixParams`].
pub fn build_expand_recipient_matrix_params(
    overrides: ExpandRecipientMatrixParamsOverrides,
) -> ExpandRecipientMatrixParams {
    ExpandRecipientMatrixParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_expand_recipient_matrix_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExpandRecipientMatrixPayloadOverrides {
    /// Optional replacement non-zero `matrix_seed_b`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
}

/// Builds valid [`ExpandRecipientMatrixPayload`].
pub fn build_expand_recipient_matrix_payload(
    overrides: ExpandRecipientMatrixPayloadOverrides,
) -> ExpandRecipientMatrixPayload {
    ExpandRecipientMatrixPayload {
        matrix_seed_b: overrides.matrix_seed_b.unwrap_or(DEFAULT_MLWE_TEST_SEED),
    }
}

/// Optional field overrides for [`build_expand_recipient_matrix_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandRecipientMatrixSuccessReturnOverrides {
    /// Optional replacement [`MlweRecipientPublicMatrix`].
    pub matrix: Option<MlweRecipientPublicMatrix>,
}

/// Builds valid [`ExpandRecipientMatrixSuccessReturn`].
pub fn build_expand_recipient_matrix_success_return(
    overrides: ExpandRecipientMatrixSuccessReturnOverrides,
) -> ExpandRecipientMatrixSuccessReturn {
    ExpandRecipientMatrixSuccessReturn {
        matrix: overrides.matrix.unwrap_or_else(|| {
            build_mlwe_recipient_public_matrix(MlweRecipientPublicMatrixOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_generate_recipient_keypair_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenerateRecipientKeypairParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`GenerateRecipientKeypairParams`].
pub fn build_generate_recipient_keypair_params(
    overrides: GenerateRecipientKeypairParamsOverrides,
) -> GenerateRecipientKeypairParams {
    GenerateRecipientKeypairParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_generate_recipient_keypair_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GenerateRecipientKeypairPayloadOverrides;

/// Builds valid [`GenerateRecipientKeypairPayload`], handing borrowed `keygen_seed` and `transcript_context` in field order ahead of `overrides`.
pub fn build_generate_recipient_keypair_payload<'a>(
    keygen_seed: &'a SecretWrapper,
    transcript_context: &'a [u8],
    _overrides: GenerateRecipientKeypairPayloadOverrides,
) -> GenerateRecipientKeypairPayload<'a> {
    GenerateRecipientKeypairPayload {
        keygen_seed,
        transcript_context,
    }
}

/// Optional field overrides for [`build_generate_recipient_keypair_success_return`].
#[derive(Clone, Default)]
pub struct GenerateRecipientKeypairSuccessReturnOverrides {
    /// Optional replacement [`MlweRecipientPublicKey`].
    pub public_key: Option<MlweRecipientPublicKey>,
    /// Optional replacement [`MlweRecipientSecretKey`].
    pub secret_key: Option<MlweRecipientSecretKey>,
    /// Optional replacement [`MlweRecipientPublicMatrix`].
    pub public_matrix: Option<MlweRecipientPublicMatrix>,
}

/// Builds valid [`GenerateRecipientKeypairSuccessReturn`].
pub fn build_generate_recipient_keypair_success_return(
    overrides: GenerateRecipientKeypairSuccessReturnOverrides,
) -> GenerateRecipientKeypairSuccessReturn {
    GenerateRecipientKeypairSuccessReturn {
        public_key: overrides.public_key.unwrap_or_else(|| {
            build_mlwe_recipient_public_key(
                MlweRecipientPublicKeyConstructorParamsOverrides::default(),
            )
        }),
        secret_key: overrides.secret_key.unwrap_or_else(|| {
            build_mlwe_recipient_secret_key(
                MlweRecipientSecretKeyConstructorParamsOverrides::default(),
            )
        }),
        public_matrix: overrides.public_matrix.unwrap_or_else(|| {
            build_mlwe_recipient_public_matrix(MlweRecipientPublicMatrixOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_decode_recipient_public_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeRecipientPublicKeyParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`DecodeRecipientPublicKeyParams`].
pub fn build_decode_recipient_public_key_params(
    overrides: DecodeRecipientPublicKeyParamsOverrides,
) -> DecodeRecipientPublicKeyParams {
    DecodeRecipientPublicKeyParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_decode_recipient_public_key_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeRecipientPublicKeyPayloadOverrides {
    /// Optional replacement `matrix_seed_b`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
}

/// Builds valid [`DecodeRecipientPublicKeyPayload`], handing borrowed `public_vector_t_b` ahead of `overrides`.
pub fn build_decode_recipient_public_key_payload<'a>(
    public_vector_t_b: &'a [u8],
    overrides: DecodeRecipientPublicKeyPayloadOverrides,
) -> DecodeRecipientPublicKeyPayload<'a> {
    DecodeRecipientPublicKeyPayload {
        matrix_seed_b: overrides.matrix_seed_b.unwrap_or(DEFAULT_MLWE_TEST_SEED),
        public_vector_t_b,
    }
}

/// Optional field overrides for [`build_decode_recipient_public_key_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeRecipientPublicKeySuccessReturnOverrides {
    /// Optional replacement [`MlweRecipientPublicKey`].
    pub public_key: Option<MlweRecipientPublicKey>,
}

/// Builds valid [`DecodeRecipientPublicKeySuccessReturn`].
pub fn build_decode_recipient_public_key_success_return(
    overrides: DecodeRecipientPublicKeySuccessReturnOverrides,
) -> DecodeRecipientPublicKeySuccessReturn {
    DecodeRecipientPublicKeySuccessReturn {
        public_key: overrides.public_key.unwrap_or_else(|| {
            build_mlwe_recipient_public_key(
                MlweRecipientPublicKeyConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_decode_recipient_secret_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeRecipientSecretKeyParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`DecodeRecipientSecretKeyParams`].
pub fn build_decode_recipient_secret_key_params(
    overrides: DecodeRecipientSecretKeyParamsOverrides,
) -> DecodeRecipientSecretKeyParams {
    DecodeRecipientSecretKeyParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_decode_recipient_secret_key_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeRecipientSecretKeyPayloadOverrides;

/// Builds valid [`DecodeRecipientSecretKeyPayload`], handing borrowed `short_secret_s_b` ahead of `overrides`.
pub fn build_decode_recipient_secret_key_payload<'a>(
    short_secret_s_b: &'a SecretWrapper,
    _overrides: DecodeRecipientSecretKeyPayloadOverrides,
) -> DecodeRecipientSecretKeyPayload<'a> {
    DecodeRecipientSecretKeyPayload { short_secret_s_b }
}

/// Optional field overrides for [`build_decode_recipient_secret_key_success_return`].
#[derive(Clone, Default)]
pub struct DecodeRecipientSecretKeySuccessReturnOverrides {
    /// Optional replacement [`MlweRecipientSecretKey`].
    pub secret_key: Option<MlweRecipientSecretKey>,
}

/// Builds valid [`DecodeRecipientSecretKeySuccessReturn`].
pub fn build_decode_recipient_secret_key_success_return(
    overrides: DecodeRecipientSecretKeySuccessReturnOverrides,
) -> DecodeRecipientSecretKeySuccessReturn {
    DecodeRecipientSecretKeySuccessReturn {
        secret_key: overrides.secret_key.unwrap_or_else(|| {
            build_mlwe_recipient_secret_key(
                MlweRecipientSecretKeyConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_prove_short_key_pop_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProveShortKeyPopParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`ProveShortKeyPopParams`].
pub fn build_prove_short_key_pop_params(
    overrides: ProveShortKeyPopParamsOverrides,
) -> ProveShortKeyPopParams {
    ProveShortKeyPopParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_prove_short_key_pop_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveShortKeyPopPayloadOverrides;

/// Builds valid [`ProveShortKeyPopPayload`], handing borrowed references in field order ahead of `overrides`.
pub fn build_prove_short_key_pop_payload<'a>(
    registration_context: &'a MlwePopRegistrationContext,
    public_key: &'a MlweRecipientPublicKey,
    secret_key: &'a MlweRecipientSecretKey,
    proving_seed: &'a SecretWrapper,
    transcript_context: &'a [u8],
    _overrides: ProveShortKeyPopPayloadOverrides,
) -> ProveShortKeyPopPayload<'a> {
    ProveShortKeyPopPayload {
        registration_context,
        public_key,
        secret_key,
        proving_seed,
        transcript_context,
    }
}

/// Optional field overrides for [`build_prove_short_key_pop_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProveShortKeyPopSuccessReturnOverrides {
    /// Optional replacement [`MlweT1PopProof`].
    pub pop_proof: Option<MlweT1PopProof>,
    /// Optional replacement `final_chaining_digest`.
    pub final_chaining_digest: Option<QromChainingDigest>,
}

/// Builds valid [`ProveShortKeyPopSuccessReturn`].
pub fn build_prove_short_key_pop_success_return(
    overrides: ProveShortKeyPopSuccessReturnOverrides,
) -> ProveShortKeyPopSuccessReturn {
    ProveShortKeyPopSuccessReturn {
        pop_proof: overrides.pop_proof.unwrap_or_else(|| {
            build_mlwe_t1_pop_proof(MlweT1PopProofConstructorParamsOverrides::default())
        }),
        final_chaining_digest: overrides.final_chaining_digest.unwrap_or_else(|| {
            build_qrom_chaining_digest(QromChainingDigestOverrides {
                stage: Some(FiatShamirStage::ChallengeStage),
                bytes: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_verify_short_key_pop_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyShortKeyPopParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`VerifyShortKeyPopParams`].
pub fn build_verify_short_key_pop_params(
    overrides: VerifyShortKeyPopParamsOverrides,
) -> VerifyShortKeyPopParams {
    VerifyShortKeyPopParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_verify_short_key_pop_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyShortKeyPopPayloadOverrides;

/// Builds valid [`VerifyShortKeyPopPayload`], handing borrowed references in field order ahead of `overrides`.
pub fn build_verify_short_key_pop_payload<'a>(
    registration_context: &'a MlwePopRegistrationContext,
    public_key: &'a MlweRecipientPublicKey,
    t1_pop_proof_bytes: &'a [u8],
    _overrides: VerifyShortKeyPopPayloadOverrides,
) -> VerifyShortKeyPopPayload<'a> {
    VerifyShortKeyPopPayload {
        registration_context,
        public_key,
        t1_pop_proof_bytes,
    }
}

/// Optional field overrides for [`build_verify_short_key_pop_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyShortKeyPopSuccessReturnOverrides {
    /// Optional replacement `final_chaining_digest`.
    pub final_chaining_digest: Option<QromChainingDigest>,
}

/// Builds valid [`VerifyShortKeyPopSuccessReturn`].
pub fn build_verify_short_key_pop_success_return(
    overrides: VerifyShortKeyPopSuccessReturnOverrides,
) -> VerifyShortKeyPopSuccessReturn {
    VerifyShortKeyPopSuccessReturn {
        final_chaining_digest: overrides.final_chaining_digest.unwrap_or_else(|| {
            build_qrom_chaining_digest(QromChainingDigestOverrides {
                stage: Some(FiatShamirStage::ChallengeStage),
                bytes: None,
            })
        }),
    }
}
