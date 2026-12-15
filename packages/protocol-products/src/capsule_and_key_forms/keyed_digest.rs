//! Domain-separated `NIST SP 800-185` `KMAC256` product keyed-digest helpers across public, secret-wrapped, and move-only single-use boundary products.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretWrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    CAPSULE_AND_KEY_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    CAPSULE_AND_KEY_FORMS_KEYED_DIGEST_CUSTOMIZATION, InternalBytesReturn,
    InternalPublicChunkDimensionsReturn, InternalPublicTranscriptDimensionsReturn,
    InternalSecretTranscriptDimensionsReturn, MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
    PRODUCT_DIGEST_HEADER_BYTES, PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, PublicDigestChunkDimensions,
    PublicDigestTranscriptDimensions, SecretDigestTranscriptDimensions,
};
use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_products::{
    CapsuleKeyedDigestReturn, CapsulePublicKeyedDigestParams, CapsuleSecretKeyedDigestParams,
};

pub(super) const PRODUCT_TAG_CAPSULE: u8 = 1;
pub(super) const PRODUCT_TAG_ENCAPSULATED_KEY: u8 = 2;
pub(super) const PRODUCT_TAG_SINGLE_USE_ENCAPSULATED_KEY: u8 = 3;
pub(super) const PRODUCT_TAG_PIECE_GROUP_KEY: u8 = 4;
pub(super) const PRODUCT_TAG_SINGLE_USE_PIECE_GROUP_KEY: u8 = 5;
pub(super) const PRODUCT_TAG_WRAPPED_PIECE_GROUP_KEY: u8 = 6;
pub(super) const PRODUCT_TAG_SIDECAR_ENTRY: u8 = 7;

pub(super) fn checked_secret_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalSecretTranscriptDimensionsReturn {
    let overflow = || CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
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
    let overflow = || CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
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
    let overflow = || CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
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
    if context.len() > MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES {
        return Err(CapsuleAndKeyFormsError::DigestContextExceedsMaximum {
            actual_bytes: context.len(),
            max_bytes: MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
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
    params: CapsulePublicKeyedDigestParams<'_>,
) -> CapsuleKeyedDigestReturn {
    if params.context.len() > MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES {
        return Err(CapsuleAndKeyFormsError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_public_transcript_dimensions(params.context.len(), encoding.len())?;
    let mut prev_digest = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (chunk_index, chunk) in encoding
        .chunks(MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES)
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
                customization: CAPSULE_AND_KEY_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                context: &chunk_ctx,
            })
            .map_err(CapsuleAndKeyFormsError::SecretWrapper)?;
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
            customization: CAPSULE_AND_KEY_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CapsuleAndKeyFormsError::SecretWrapper)
}

pub(super) fn compute_secret_wrapper_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SecretWrapper,
    params: CapsuleSecretKeyedDigestParams<'_>,
) -> CapsuleKeyedDigestReturn {
    let transcript = build_secret_digest_transcript(
        product_kind_tag,
        form_wire_code,
        params.context,
        wrapper.form_descriptor().declared_byte_length(),
    )?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CAPSULE_AND_KEY_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CapsuleAndKeyFormsError::SecretWrapper)
}

pub(super) fn compute_single_use_wrapper_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SingleUseWrapper,
    params: CapsuleSecretKeyedDigestParams<'_>,
) -> CapsuleKeyedDigestReturn {
    let transcript = build_secret_digest_transcript(
        product_kind_tag,
        form_wire_code,
        params.context,
        wrapper.form_descriptor().declared_byte_length(),
    )?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CAPSULE_AND_KEY_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CapsuleAndKeyFormsError::SingleUseWrapper)
}
