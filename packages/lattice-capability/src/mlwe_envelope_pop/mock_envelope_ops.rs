//! Reusable `test-support` `Overrides` structs and `build_*` builders for [`super::interface_envelope_ops`]
//! method `Params`, `Payload`, and `SuccessReturn` types, re-exporting stream-masking and unmasking builders.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::IdentityScope;
use protocol_products::envelope_and_pop_forms::MLWE_MATRIX_SEED_B_BYTES;

use crate::ntt_ring::SignedPolynomial;

use super::interface::{
    MlweEnvelopeParameterSet, MlweSampledWrapCoins, MlweStreamMatrix, MlweUnmaskedCredential,
    POP_BINDING_DIGEST_BYTES,
};
use super::interface_envelope_ops::{
    EncodeSingleUseWrapCoinsParams, EncodeSingleUseWrapCoinsPayload,
    EncodeSingleUseWrapCoinsSuccessReturn, ExpandStreamMatrixParams, ExpandStreamMatrixPayload,
    ExpandStreamMatrixSuccessReturn, InspectSingleUseWrapCoinsParams,
    InspectSingleUseWrapCoinsPayload, InspectSingleUseWrapCoinsSuccessReturn,
    PackCredentialERestParams, PackCredentialERestPayload, PackCredentialERestSuccessReturn,
    PackWrapCoinsParams, PackWrapCoinsPayload, PackWrapCoinsSuccessReturn, SampleWrapCoinsParams,
    SampleWrapCoinsPayload, SampleWrapCoinsSuccessReturn, UnpackCredentialERestParams,
    UnpackCredentialERestPayload, UnpackCredentialERestSuccessReturn, UnpackWrapCoinsParams,
    UnpackWrapCoinsPayload, UnpackWrapCoinsSuccessReturn,
};
use super::mock::{
    DEFAULT_MLWE_PARAMETER_SET_DIGEST, DEFAULT_MLWE_TEST_SEED,
    MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlweSampledWrapCoinsConstructorParamsOverrides, MlweStreamMatrixOverrides,
    MlweUnmaskedCredentialConstructorParamsOverrides, build_mlwe_envelope_parameter_set,
    build_mlwe_sampled_wrap_coins, build_mlwe_stream_matrix, build_mlwe_unmasked_credential,
};
pub use super::mock_stream_mask_ops::{
    DecodeEnvelopeCiphertextParamsOverrides, DecodeEnvelopeCiphertextPayloadOverrides,
    DecodeEnvelopeCiphertextSuccessReturnOverrides, MaskCredentialSingleUseParamsOverrides,
    MaskCredentialSingleUsePayloadOverrides, MaskCredentialSingleUseSuccessReturnOverrides,
    MaskCredentialStreamParamsOverrides, MaskCredentialStreamPayloadOverrides,
    MaskCredentialStreamSuccessReturnOverrides, UnmaskCredentialStreamParamsOverrides,
    UnmaskCredentialStreamPayloadOverrides, UnmaskCredentialStreamSuccessReturnOverrides,
    build_decode_envelope_ciphertext_params, build_decode_envelope_ciphertext_payload,
    build_decode_envelope_ciphertext_success_return, build_mask_credential_single_use_params,
    build_mask_credential_single_use_payload, build_mask_credential_single_use_success_return,
    build_mask_credential_stream_params, build_mask_credential_stream_payload,
    build_mask_credential_stream_success_return, build_unmask_credential_stream_params,
    build_unmask_credential_stream_payload, build_unmask_credential_stream_success_return,
};

/// Optional field overrides for [`build_expand_stream_matrix_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandStreamMatrixParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`ExpandStreamMatrixParams`].
pub fn build_expand_stream_matrix_params(
    overrides: ExpandStreamMatrixParamsOverrides,
) -> ExpandStreamMatrixParams {
    ExpandStreamMatrixParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_expand_stream_matrix_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExpandStreamMatrixPayloadOverrides {
    /// Optional replacement non-zero `parameter_set_digest`.
    pub parameter_set_digest: Option<[u8; POP_BINDING_DIGEST_BYTES]>,
    /// Optional replacement non-zero `matrix_seed_b`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
}

/// Builds valid [`ExpandStreamMatrixPayload`].
pub fn build_expand_stream_matrix_payload(
    overrides: ExpandStreamMatrixPayloadOverrides,
) -> ExpandStreamMatrixPayload {
    ExpandStreamMatrixPayload {
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or(DEFAULT_MLWE_PARAMETER_SET_DIGEST),
        matrix_seed_b: overrides.matrix_seed_b.unwrap_or(DEFAULT_MLWE_TEST_SEED),
    }
}

/// Optional field overrides for [`build_expand_stream_matrix_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandStreamMatrixSuccessReturnOverrides {
    /// Optional replacement [`MlweStreamMatrix`].
    pub stream_matrix: Option<MlweStreamMatrix>,
}

/// Builds valid [`ExpandStreamMatrixSuccessReturn`].
pub fn build_expand_stream_matrix_success_return(
    overrides: ExpandStreamMatrixSuccessReturnOverrides,
) -> ExpandStreamMatrixSuccessReturn {
    ExpandStreamMatrixSuccessReturn {
        stream_matrix: overrides
            .stream_matrix
            .unwrap_or_else(|| build_mlwe_stream_matrix(MlweStreamMatrixOverrides::default())),
    }
}

/// Optional field overrides for [`build_sample_wrap_coins_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleWrapCoinsParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`SampleWrapCoinsParams`].
pub fn build_sample_wrap_coins_params(
    overrides: SampleWrapCoinsParamsOverrides,
) -> SampleWrapCoinsParams {
    SampleWrapCoinsParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_sample_wrap_coins_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleWrapCoinsPayloadOverrides;

/// Builds valid [`SampleWrapCoinsPayload`], handing borrowed `wrap_seed` and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_wrap_coins_payload<'a>(
    wrap_seed: &'a SecretWrapper,
    transcript_context: &'a [u8],
    _overrides: SampleWrapCoinsPayloadOverrides,
) -> SampleWrapCoinsPayload<'a> {
    SampleWrapCoinsPayload {
        wrap_seed,
        transcript_context,
    }
}

/// Optional field overrides for [`build_sample_wrap_coins_success_return`].
#[derive(Clone, Default)]
pub struct SampleWrapCoinsSuccessReturnOverrides {
    /// Optional replacement [`MlweSampledWrapCoins`].
    pub wrap_coins: Option<MlweSampledWrapCoins>,
}

/// Builds valid [`SampleWrapCoinsSuccessReturn`].
pub fn build_sample_wrap_coins_success_return(
    overrides: SampleWrapCoinsSuccessReturnOverrides,
) -> SampleWrapCoinsSuccessReturn {
    SampleWrapCoinsSuccessReturn {
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_mlwe_sampled_wrap_coins(MlweSampledWrapCoinsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_pack_wrap_coins_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackWrapCoinsParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`PackWrapCoinsParams`].
pub fn build_pack_wrap_coins_params(
    overrides: PackWrapCoinsParamsOverrides,
) -> PackWrapCoinsParams {
    PackWrapCoinsParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_pack_wrap_coins_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackWrapCoinsPayloadOverrides;

/// Builds valid [`PackWrapCoinsPayload`], handing borrowed `wrap_coins` ahead of `overrides`.
pub fn build_pack_wrap_coins_payload<'a>(
    wrap_coins: &'a MlweSampledWrapCoins,
    _overrides: PackWrapCoinsPayloadOverrides,
) -> PackWrapCoinsPayload<'a> {
    PackWrapCoinsPayload { wrap_coins }
}

/// Optional field overrides for [`build_pack_wrap_coins_success_return`].
#[derive(Clone, Default)]
pub struct PackWrapCoinsSuccessReturnOverrides {
    /// Optional replacement `lattice_wrap_coins`.
    pub lattice_wrap_coins: Option<SecretWrapper>,
}

/// Builds valid [`PackWrapCoinsSuccessReturn`].
pub fn build_pack_wrap_coins_success_return(
    overrides: PackWrapCoinsSuccessReturnOverrides,
) -> PackWrapCoinsSuccessReturn {
    let lattice_wrap_coins = overrides.lattice_wrap_coins.unwrap_or_else(|| {
        let params = build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        );
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: params.wrap_coins_packed_bytes(),
            }),
            secret_bytes: None,
        })
    });
    PackWrapCoinsSuccessReturn { lattice_wrap_coins }
}

/// Optional field overrides for [`build_unpack_wrap_coins_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackWrapCoinsParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`UnpackWrapCoinsParams`].
pub fn build_unpack_wrap_coins_params(
    overrides: UnpackWrapCoinsParamsOverrides,
) -> UnpackWrapCoinsParams {
    UnpackWrapCoinsParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_unpack_wrap_coins_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackWrapCoinsPayloadOverrides;

/// Builds valid [`UnpackWrapCoinsPayload`], handing borrowed `lattice_wrap_coins` ahead of `overrides`.
pub fn build_unpack_wrap_coins_payload<'a>(
    lattice_wrap_coins: &'a SecretWrapper,
    _overrides: UnpackWrapCoinsPayloadOverrides,
) -> UnpackWrapCoinsPayload<'a> {
    UnpackWrapCoinsPayload { lattice_wrap_coins }
}

/// Optional field overrides for [`build_unpack_wrap_coins_success_return`].
#[derive(Clone, Default)]
pub struct UnpackWrapCoinsSuccessReturnOverrides {
    /// Optional replacement [`MlweSampledWrapCoins`].
    pub wrap_coins: Option<MlweSampledWrapCoins>,
}

/// Builds valid [`UnpackWrapCoinsSuccessReturn`].
pub fn build_unpack_wrap_coins_success_return(
    overrides: UnpackWrapCoinsSuccessReturnOverrides,
) -> UnpackWrapCoinsSuccessReturn {
    UnpackWrapCoinsSuccessReturn {
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_mlwe_sampled_wrap_coins(MlweSampledWrapCoinsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_encode_single_use_wrap_coins_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeSingleUseWrapCoinsParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement [`IdentityScope`] (`Asset` by default).
    pub identity_scope: Option<IdentityScope>,
}

/// Builds valid [`EncodeSingleUseWrapCoinsParams`].
pub fn build_encode_single_use_wrap_coins_params(
    overrides: EncodeSingleUseWrapCoinsParamsOverrides,
) -> EncodeSingleUseWrapCoinsParams {
    EncodeSingleUseWrapCoinsParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
        identity_scope: overrides.identity_scope.unwrap_or(IdentityScope::Asset),
    }
}

/// Optional overrides for [`build_encode_single_use_wrap_coins_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeSingleUseWrapCoinsPayloadOverrides;

/// Builds valid [`EncodeSingleUseWrapCoinsPayload`], handing borrowed `wrap_coins` ahead of `overrides`.
pub fn build_encode_single_use_wrap_coins_payload<'a>(
    wrap_coins: &'a MlweSampledWrapCoins,
    _overrides: EncodeSingleUseWrapCoinsPayloadOverrides,
) -> EncodeSingleUseWrapCoinsPayload<'a> {
    EncodeSingleUseWrapCoinsPayload { wrap_coins }
}

/// Optional overrides for [`build_encode_single_use_wrap_coins_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeSingleUseWrapCoinsSuccessReturnOverrides;

/// Builds valid [`EncodeSingleUseWrapCoinsSuccessReturn`], handing move-only `single_use_wrap_coins` ahead of `overrides`.
pub fn build_encode_single_use_wrap_coins_success_return(
    single_use_wrap_coins: SingleUseWrapper,
    _overrides: EncodeSingleUseWrapCoinsSuccessReturnOverrides,
) -> EncodeSingleUseWrapCoinsSuccessReturn {
    EncodeSingleUseWrapCoinsSuccessReturn {
        single_use_wrap_coins,
    }
}

/// Optional field overrides for [`build_inspect_single_use_wrap_coins_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectSingleUseWrapCoinsParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement [`IdentityScope`] (`Asset` by default).
    pub identity_scope: Option<IdentityScope>,
}

/// Builds valid [`InspectSingleUseWrapCoinsParams`].
pub fn build_inspect_single_use_wrap_coins_params(
    overrides: InspectSingleUseWrapCoinsParamsOverrides,
) -> InspectSingleUseWrapCoinsParams {
    InspectSingleUseWrapCoinsParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
        identity_scope: overrides.identity_scope.unwrap_or(IdentityScope::Asset),
    }
}

/// Optional overrides for [`build_inspect_single_use_wrap_coins_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InspectSingleUseWrapCoinsPayloadOverrides;

/// Builds valid [`InspectSingleUseWrapCoinsPayload`], handing borrowed `single_use_wrap_coins` ahead of `overrides`.
pub fn build_inspect_single_use_wrap_coins_payload<'a>(
    single_use_wrap_coins: &'a SingleUseWrapper,
    _overrides: InspectSingleUseWrapCoinsPayloadOverrides,
) -> InspectSingleUseWrapCoinsPayload<'a> {
    InspectSingleUseWrapCoinsPayload {
        single_use_wrap_coins,
    }
}

/// Optional field overrides for [`build_inspect_single_use_wrap_coins_success_return`].
#[derive(Clone, Default)]
pub struct InspectSingleUseWrapCoinsSuccessReturnOverrides {
    /// Optional replacement [`MlweSampledWrapCoins`].
    pub wrap_coins: Option<MlweSampledWrapCoins>,
}

/// Builds valid [`InspectSingleUseWrapCoinsSuccessReturn`].
pub fn build_inspect_single_use_wrap_coins_success_return(
    overrides: InspectSingleUseWrapCoinsSuccessReturnOverrides,
) -> InspectSingleUseWrapCoinsSuccessReturn {
    InspectSingleUseWrapCoinsSuccessReturn {
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_mlwe_sampled_wrap_coins(MlweSampledWrapCoinsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_pack_credential_e_rest_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackCredentialERestParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`PackCredentialERestParams`].
pub fn build_pack_credential_e_rest_params(
    overrides: PackCredentialERestParamsOverrides,
) -> PackCredentialERestParams {
    PackCredentialERestParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_pack_credential_e_rest_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackCredentialERestPayloadOverrides;

/// Builds valid [`PackCredentialERestPayload`], handing borrowed `e_rest_polynomials` ahead of `overrides`.
pub fn build_pack_credential_e_rest_payload<'a>(
    e_rest_polynomials: &'a [SignedPolynomial],
    _overrides: PackCredentialERestPayloadOverrides,
) -> PackCredentialERestPayload<'a> {
    PackCredentialERestPayload { e_rest_polynomials }
}

/// Optional field overrides for [`build_pack_credential_e_rest_success_return`].
#[derive(Clone, Default)]
pub struct PackCredentialERestSuccessReturnOverrides {
    /// Optional replacement `credential_e_rest`.
    pub credential_e_rest: Option<SecretWrapper>,
}

/// Builds valid [`PackCredentialERestSuccessReturn`].
pub fn build_pack_credential_e_rest_success_return(
    overrides: PackCredentialERestSuccessReturnOverrides,
) -> PackCredentialERestSuccessReturn {
    let credential_e_rest = overrides.credential_e_rest.unwrap_or_else(|| {
        let params = build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        );
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: params.e_rest_packed_bytes(),
            }),
            secret_bytes: None,
        })
    });
    PackCredentialERestSuccessReturn { credential_e_rest }
}

/// Optional field overrides for [`build_unpack_credential_e_rest_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackCredentialERestParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`UnpackCredentialERestParams`].
pub fn build_unpack_credential_e_rest_params(
    overrides: UnpackCredentialERestParamsOverrides,
) -> UnpackCredentialERestParams {
    UnpackCredentialERestParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_unpack_credential_e_rest_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnpackCredentialERestPayloadOverrides;

/// Builds valid [`UnpackCredentialERestPayload`], handing borrowed `credential_e_rest` ahead of `overrides`.
pub fn build_unpack_credential_e_rest_payload<'a>(
    credential_e_rest: &'a SecretWrapper,
    _overrides: UnpackCredentialERestPayloadOverrides,
) -> UnpackCredentialERestPayload<'a> {
    UnpackCredentialERestPayload { credential_e_rest }
}

/// Optional field overrides for [`build_unpack_credential_e_rest_success_return`].
#[derive(Clone, Default)]
pub struct UnpackCredentialERestSuccessReturnOverrides {
    /// Optional replacement [`MlweUnmaskedCredential`].
    pub credential: Option<MlweUnmaskedCredential>,
}

/// Builds valid [`UnpackCredentialERestSuccessReturn`].
pub fn build_unpack_credential_e_rest_success_return(
    overrides: UnpackCredentialERestSuccessReturnOverrides,
) -> UnpackCredentialERestSuccessReturn {
    UnpackCredentialERestSuccessReturn {
        credential: overrides.credential.unwrap_or_else(|| {
            build_mlwe_unmasked_credential(
                MlweUnmaskedCredentialConstructorParamsOverrides::default(),
            )
        }),
    }
}
