//! Reusable `test-support` `Overrides` structs and `build_*` builders for stream masking, single-use masking,
//! ciphertext decoding, and stream unmasking `Params`, `Payload`, and `SuccessReturn` types.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides, SingleUseWrapper,
    build_single_use_commit_receipt,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::ntt_ring::SignedPolynomial;

use super::interface::{
    MlweEnvelopeCiphertext, MlweEnvelopeParameterSet, MlweRecipientPublicKey,
    MlweRecipientPublicMatrix, MlweRecipientSecretKey, MlweSampledWrapCoins, MlweStreamMatrix,
    MlweUnmaskedCredential, POP_BINDING_DIGEST_BYTES,
};
use super::interface_envelope_ops::{
    DecodeEnvelopeCiphertextParams, DecodeEnvelopeCiphertextPayload,
    DecodeEnvelopeCiphertextSuccessReturn, MaskCredentialSingleUseParams,
    MaskCredentialSingleUsePayload, MaskCredentialSingleUseSuccessReturn,
    MaskCredentialStreamParams, MaskCredentialStreamPayload, MaskCredentialStreamSuccessReturn,
    UnmaskCredentialStreamParams, UnmaskCredentialStreamPayload,
    UnmaskCredentialStreamSuccessReturn,
};
use super::mock::{
    DEFAULT_MLWE_PARAMETER_SET_DIGEST, MlweEnvelopeCiphertextConstructorParamsOverrides,
    MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlweUnmaskedCredentialConstructorParamsOverrides, build_mlwe_envelope_ciphertext,
    build_mlwe_envelope_parameter_set, build_mlwe_unmasked_credential,
};

/// Optional field overrides for [`build_mask_credential_stream_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaskCredentialStreamParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`MaskCredentialStreamParams`].
pub fn build_mask_credential_stream_params(
    overrides: MaskCredentialStreamParamsOverrides,
) -> MaskCredentialStreamParams {
    MaskCredentialStreamParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_mask_credential_stream_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MaskCredentialStreamPayloadOverrides;

/// Builds valid [`MaskCredentialStreamPayload`], handing borrowed references in field order ahead of `overrides`.
pub fn build_mask_credential_stream_payload<'a>(
    public_key: &'a MlweRecipientPublicKey,
    public_matrix: &'a MlweRecipientPublicMatrix,
    stream_matrix: &'a MlweStreamMatrix,
    wrap_coins: &'a MlweSampledWrapCoins,
    e_rest_polynomials: &'a [SignedPolynomial],
    _overrides: MaskCredentialStreamPayloadOverrides,
) -> MaskCredentialStreamPayload<'a> {
    MaskCredentialStreamPayload {
        public_key,
        public_matrix,
        stream_matrix,
        wrap_coins,
        e_rest_polynomials,
    }
}

/// Optional field overrides for [`build_mask_credential_stream_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaskCredentialStreamSuccessReturnOverrides {
    /// Optional replacement [`MlweEnvelopeCiphertext`].
    pub ciphertext: Option<MlweEnvelopeCiphertext>,
}

/// Builds valid [`MaskCredentialStreamSuccessReturn`].
pub fn build_mask_credential_stream_success_return(
    overrides: MaskCredentialStreamSuccessReturnOverrides,
) -> MaskCredentialStreamSuccessReturn {
    MaskCredentialStreamSuccessReturn {
        ciphertext: overrides.ciphertext.unwrap_or_else(|| {
            build_mlwe_envelope_ciphertext(
                MlweEnvelopeCiphertextConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_mask_credential_single_use_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaskCredentialSingleUseParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement [`EnvelopeAlgebraIdentifier`] (`ModuleLweCat3` by default).
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement [`CredentialForm`] (`C12MpCat3Asset` by default).
    pub credential_form: Option<CredentialForm>,
}

/// Builds valid [`MaskCredentialSingleUseParams`].
pub fn build_mask_credential_single_use_params(
    overrides: MaskCredentialSingleUseParamsOverrides,
) -> MaskCredentialSingleUseParams {
    MaskCredentialSingleUseParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat3),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat3Asset),
    }
}

/// Optional field overrides for [`build_mask_credential_single_use_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MaskCredentialSingleUsePayloadOverrides {
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<[u8; POP_BINDING_DIGEST_BYTES]>,
}

/// Builds valid [`MaskCredentialSingleUsePayload`], handing borrowed and move-only fields in field order ahead of `overrides`.
pub fn build_mask_credential_single_use_payload<'a>(
    public_key: &'a MlweRecipientPublicKey,
    credential_e_rest: &'a SecretWrapper,
    wrap_seed: SingleUseWrapper,
    transcript_context: &'a [u8],
    overrides: MaskCredentialSingleUsePayloadOverrides,
) -> MaskCredentialSingleUsePayload<'a> {
    MaskCredentialSingleUsePayload {
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or(DEFAULT_MLWE_PARAMETER_SET_DIGEST),
        public_key,
        credential_e_rest,
        wrap_seed,
        transcript_context,
    }
}

/// Optional field overrides for [`build_mask_credential_single_use_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaskCredentialSingleUseSuccessReturnOverrides {
    /// Optional replacement [`MlweEnvelopeCiphertext`].
    pub ciphertext: Option<MlweEnvelopeCiphertext>,
    /// Optional replacement `seed_commit_receipt`.
    pub seed_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds valid [`MaskCredentialSingleUseSuccessReturn`], handing move-only `single_use_wrap_coins` ahead of `overrides`.
pub fn build_mask_credential_single_use_success_return(
    single_use_wrap_coins: SingleUseWrapper,
    overrides: MaskCredentialSingleUseSuccessReturnOverrides,
) -> MaskCredentialSingleUseSuccessReturn {
    MaskCredentialSingleUseSuccessReturn {
        ciphertext: overrides.ciphertext.unwrap_or_else(|| {
            build_mlwe_envelope_ciphertext(
                MlweEnvelopeCiphertextConstructorParamsOverrides::default(),
            )
        }),
        single_use_wrap_coins,
        seed_commit_receipt: overrides.seed_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: None,
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional field overrides for [`build_decode_envelope_ciphertext_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeEnvelopeCiphertextParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`DecodeEnvelopeCiphertextParams`].
pub fn build_decode_envelope_ciphertext_params(
    overrides: DecodeEnvelopeCiphertextParamsOverrides,
) -> DecodeEnvelopeCiphertextParams {
    DecodeEnvelopeCiphertextParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_decode_envelope_ciphertext_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeEnvelopeCiphertextPayloadOverrides;

/// Builds valid [`DecodeEnvelopeCiphertextPayload`], handing borrowed slices in field order ahead of `overrides`.
pub fn build_decode_envelope_ciphertext_payload<'a>(
    kem_ciphertext_ct_kem: &'a [u8],
    payload_stream_ct_pay: &'a [u8],
    _overrides: DecodeEnvelopeCiphertextPayloadOverrides,
) -> DecodeEnvelopeCiphertextPayload<'a> {
    DecodeEnvelopeCiphertextPayload {
        kem_ciphertext_ct_kem,
        payload_stream_ct_pay,
    }
}

/// Optional field overrides for [`build_decode_envelope_ciphertext_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeEnvelopeCiphertextSuccessReturnOverrides {
    /// Optional replacement [`MlweEnvelopeCiphertext`].
    pub ciphertext: Option<MlweEnvelopeCiphertext>,
}

/// Builds valid [`DecodeEnvelopeCiphertextSuccessReturn`].
pub fn build_decode_envelope_ciphertext_success_return(
    overrides: DecodeEnvelopeCiphertextSuccessReturnOverrides,
) -> DecodeEnvelopeCiphertextSuccessReturn {
    DecodeEnvelopeCiphertextSuccessReturn {
        ciphertext: overrides.ciphertext.unwrap_or_else(|| {
            build_mlwe_envelope_ciphertext(
                MlweEnvelopeCiphertextConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_unmask_credential_stream_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnmaskCredentialStreamParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
}

/// Builds valid [`UnmaskCredentialStreamParams`].
pub fn build_unmask_credential_stream_params(
    overrides: UnmaskCredentialStreamParamsOverrides,
) -> UnmaskCredentialStreamParams {
    UnmaskCredentialStreamParams {
        parameters: overrides.parameters.unwrap_or_else(|| {
            build_mlwe_envelope_parameter_set(
                MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_unmask_credential_stream_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnmaskCredentialStreamPayloadOverrides;

/// Builds valid [`UnmaskCredentialStreamPayload`], handing borrowed references in field order ahead of `overrides`.
pub fn build_unmask_credential_stream_payload<'a>(
    secret_key: &'a MlweRecipientSecretKey,
    stream_matrix: &'a MlweStreamMatrix,
    ciphertext: &'a MlweEnvelopeCiphertext,
    _overrides: UnmaskCredentialStreamPayloadOverrides,
) -> UnmaskCredentialStreamPayload<'a> {
    UnmaskCredentialStreamPayload {
        secret_key,
        stream_matrix,
        ciphertext,
    }
}

/// Optional field overrides for [`build_unmask_credential_stream_success_return`].
#[derive(Clone, Default)]
pub struct UnmaskCredentialStreamSuccessReturnOverrides {
    /// Optional replacement [`MlweUnmaskedCredential`].
    pub credential: Option<MlweUnmaskedCredential>,
}

/// Builds valid [`UnmaskCredentialStreamSuccessReturn`].
pub fn build_unmask_credential_stream_success_return(
    overrides: UnmaskCredentialStreamSuccessReturnOverrides,
) -> UnmaskCredentialStreamSuccessReturn {
    UnmaskCredentialStreamSuccessReturn {
        credential: overrides.credential.unwrap_or_else(|| {
            build_mlwe_unmasked_credential(
                MlweUnmaskedCredentialConstructorParamsOverrides::default(),
            )
        }),
    }
}
