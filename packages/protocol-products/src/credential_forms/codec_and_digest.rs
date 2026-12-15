//! Shared `1`-byte versioned `EvmAbiCodec` framing, `EIP-2537` coordinate-padding verification, `ParameterSetDigest` helpers, and `KMAC256` keyed-digest transcript helpers for [`super`].

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretWrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldValue,
    ICanonicalWordCodec,
};
use zeroize::Zeroize;

use crate::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};

use super::interface::{
    CREDENTIAL_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION, CredentialForm, CredentialFormsEncodingVersion,
    EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES, ENCODING_VERSION_TAG_BYTES, IdentityScope,
    InternalBytes64Return, InternalBytesReturn, InternalDigestReturn, InternalFixedBytesReturn,
    InternalFrameReturn, InternalPublicChunkDimensionsReturn,
    InternalPublicTranscriptDimensionsReturn, InternalSecretTranscriptDimensionsReturn,
    InternalUnitReturn, MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, PublicDigestChunkDimensions,
    PublicDigestTranscriptDimensions, SecretDigestTranscriptDimensions,
};
use super::interface_products::{
    CredentialKeyedDigestReturn, CredentialPublicKeyedDigestParams,
    CredentialSecretKeyedDigestParams,
};
use super::interface_witness_and_error::CredentialFormsError;

pub(super) const PRODUCT_TAG_PARAMETER_SET: u8 = 1;
pub(super) const PRODUCT_TAG_ISSUANCE_SECRET: u8 = 2;
pub(super) const PRODUCT_TAG_CREDENTIAL: u8 = 3;
pub(super) const PRODUCT_TAG_SINGLE_USE_CREDENTIAL: u8 = 4;
pub(super) const PRODUCT_TAG_REISSUE_WITNESS: u8 = 5;

pub(super) fn encode_versioned_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(CredentialFormsError::CanonicalCodec)?;
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    let mut encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(CredentialFormsError::CanonicalCodec)?;
    let Some(total_len) = ENCODING_VERSION_TAG_BYTES.checked_add(encoded.bytes.len()) else {
        let encoding_bytes = encoded.bytes.len();
        encoded.bytes.zeroize();
        return Err(CredentialFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 0,
            encoding_bytes,
        });
    };
    let mut versioned = Vec::with_capacity(total_len);
    versioned.push(CredentialFormsEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&encoded.bytes);
    encoded.bytes.zeroize();
    Ok(versioned)
}

pub(super) fn decode_versioned_evm_frame(
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> InternalFrameReturn {
    let Some((&leading_byte, abi_bytes)) = bytes.split_first() else {
        return Err(CredentialFormsError::EmptyProductEncoding);
    };
    let version =
        CredentialFormsEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
            CredentialFormsError::UnsupportedEncodingVersion {
                wire_code: leading_byte,
            }
        })?;
    match version {
        CredentialFormsEncodingVersion::V1 => {
            let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
            codec
                .decode_frame(
                    DecodeFrameParams { schema },
                    DecodeFramePayload { bytes: abi_bytes },
                )
                .map(|decoded| decoded.frame)
                .map_err(CredentialFormsError::CanonicalCodec)
        }
    }
}

pub(super) fn extract_digest_bytes(digest: &ParameterSetDigest) -> InternalBytes64Return {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(CredentialFormsError::DeploymentIdentity)
}

pub(super) fn decode_digest_product(
    bytes: [u8; crate::deployment_identity::BYTES64_IDENTIFIER_BYTES],
) -> InternalDigestReturn {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(CredentialFormsError::DeploymentIdentity)
}

pub(super) fn is_non_empty_all_zero(slice: &[u8]) -> bool {
    !slice.is_empty() && slice.iter().all(|&byte| byte == 0)
}

pub(super) fn validate_eip2537_coordinate_padding(point_bytes: &[u8]) -> InternalUnitReturn {
    if point_bytes.is_empty() || !point_bytes.len().is_multiple_of(EIP2537_FP_WORD_BYTES) {
        return Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding);
    }
    for word in point_bytes.as_chunks::<EIP2537_FP_WORD_BYTES>().0 {
        if word[..EIP2537_FP_ZERO_PAD_BYTES]
            .iter()
            .any(|&byte| byte != 0)
        {
            return Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding);
        }
    }
    Ok(())
}

pub(super) fn validate_two_tag_wire_header(
    raw_credential_form: u8,
    raw_identity_scope: u8,
    expected_credential_form: CredentialForm,
    expected_identity_scope: IdentityScope,
) -> InternalUnitReturn {
    let actual_form = CredentialForm::try_from_wire_code(raw_credential_form)?;
    if actual_form != expected_credential_form {
        return Err(CredentialFormsError::CredentialFormMismatch {
            expected_form: expected_credential_form,
            actual_form,
        });
    }
    let actual_scope = IdentityScope::try_from_wire_code(raw_identity_scope)?;
    if actual_scope != expected_identity_scope {
        return Err(CredentialFormsError::IdentityScopeMismatch {
            expected_scope: expected_identity_scope,
            actual_scope,
        });
    }
    Ok(())
}

pub(super) fn checked_secret_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalSecretTranscriptDimensionsReturn {
    let overflow = || CredentialFormsError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let _encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let transcript_capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .ok_or_else(overflow)?;
    Ok(SecretDigestTranscriptDimensions {
        context_len_u32,
        transcript_capacity,
    })
}

pub(super) fn checked_public_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalPublicTranscriptDimensionsReturn {
    let overflow = || CredentialFormsError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let outer_transcript_capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
        .ok_or_else(overflow)?;
    Ok(PublicDigestTranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        outer_transcript_capacity,
    })
}

pub(super) fn checked_public_chunk_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
    chunk_index: usize,
    chunk_bytes: usize,
) -> InternalPublicChunkDimensionsReturn {
    let overflow = || CredentialFormsError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let chunk_index_u32 = u32::try_from(chunk_index).map_err(|_| overflow())?;
    let chunk_capacity = PRODUCT_DIGEST_LENGTH_PREFIX_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
        .and_then(|n| n.checked_add(chunk_bytes))
        .ok_or_else(overflow)?;
    Ok(PublicDigestChunkDimensions {
        chunk_index_u32,
        chunk_capacity,
    })
}

fn build_secret_digest_transcript(
    product_kind_tag: u8,
    form_wire_code: u8,
    context: &[u8],
    encoding_bytes: usize,
) -> InternalBytesReturn {
    if context.len() > MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES {
        return Err(CredentialFormsError::DigestContextExceedsMaximum {
            actual_bytes: context.len(),
            max_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_secret_transcript_dimensions(context.len(), encoding_bytes)?;
    let mut transcript = Vec::with_capacity(dims.transcript_capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(context);
    Ok(transcript)
}

pub(super) fn compute_public_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: CredentialPublicKeyedDigestParams<'_>,
) -> CredentialKeyedDigestReturn {
    if params.context.len() > MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES {
        return Err(CredentialFormsError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_public_transcript_dimensions(params.context.len(), encoding.len())?;
    let mut prev_digest = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (chunk_index, chunk) in encoding
        .chunks(MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES)
        .enumerate()
    {
        let chunk_dims = checked_public_chunk_dimensions(
            params.context.len(),
            encoding.len(),
            chunk_index,
            chunk.len(),
        )?;
        let mut chunk_ctx = Vec::with_capacity(chunk_dims.chunk_capacity);
        chunk_ctx.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&chunk_dims.chunk_index_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&prev_digest);
        chunk_ctx.extend_from_slice(chunk);
        let chunk_digest = params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: CREDENTIAL_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                context: &chunk_ctx,
            })
            .map_err(CredentialFormsError::SecretWrapper)?;
        prev_digest = chunk_digest.bytes;
    }
    let mut transcript = Vec::with_capacity(dims.outer_transcript_capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(&prev_digest);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CredentialFormsError::SecretWrapper)
}

pub(super) fn compute_secret_wrapper_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SecretWrapper,
    params: CredentialSecretKeyedDigestParams<'_>,
) -> CredentialKeyedDigestReturn {
    let transcript = build_secret_digest_transcript(
        product_kind_tag,
        form_wire_code,
        params.context,
        wrapper.form_descriptor().declared_byte_length(),
    )?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CredentialFormsError::SecretWrapper)
}

pub(super) fn compute_single_use_wrapper_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SingleUseWrapper,
    params: CredentialSecretKeyedDigestParams<'_>,
) -> CredentialKeyedDigestReturn {
    let transcript = build_secret_digest_transcript(
        product_kind_tag,
        form_wire_code,
        params.context,
        wrapper.form_descriptor().declared_byte_length(),
    )?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CredentialFormsError::SingleUseWrapper)
}

pub(super) fn copy_fixed_array<const N: usize>(
    slice: &[u8],
    expected_index: usize,
) -> InternalFixedBytesReturn<N> {
    <[u8; N]>::try_from(slice).map_err(|_| {
        CredentialFormsError::CanonicalCodec(CanonicalCodecError::FieldLengthOutOfBounds {
            index: expected_index,
            min_bytes: N,
            max_bytes: N,
            actual_bytes: slice.len(),
        })
    })
}
