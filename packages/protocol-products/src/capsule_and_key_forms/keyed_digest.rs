//! Domain-separated `NIST SP 800-185` `KMAC256` product keyed-digest helpers across public, secret-wrapped, and move-only single-use boundary products.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretWrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use canonical_codec::field_frame::CanonicalCodecError;

use super::interface::{
    CAPSULE_AND_KEY_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    CAPSULE_AND_KEY_FORMS_KEYED_DIGEST_CUSTOMIZATION, InternalBytesReturn,
    MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES, MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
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

fn build_digest_transcript_prefix(
    product_kind_tag: u8,
    form_wire_code: u8,
    context: &[u8],
) -> InternalBytesReturn {
    if context.len() > MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES {
        return Err(CapsuleAndKeyFormsError::DigestContextExceedsMaximum {
            actual_bytes: context.len(),
            max_bytes: MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
        });
    }
    let context_len_u32 = u32::try_from(context.len()).map_err(|_| {
        CapsuleAndKeyFormsError::DigestContextExceedsMaximum {
            actual_bytes: context.len(),
            max_bytes: MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES,
        }
    })?;
    let mut transcript = Vec::with_capacity(6_usize.saturating_add(context.len()));
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    transcript.extend_from_slice(context);
    Ok(transcript)
}

pub(super) fn compute_public_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: CapsulePublicKeyedDigestParams<'_>,
) -> CapsuleKeyedDigestReturn {
    let mut transcript =
        build_digest_transcript_prefix(product_kind_tag, form_wire_code, params.context)?;
    let encoding_len_u32 = u32::try_from(encoding.len()).map_err(|_| {
        CapsuleAndKeyFormsError::CanonicalCodec(CanonicalCodecError::EncodedFrameExceedsLimit {
            max_encoded_bytes: MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES,
            actual_bytes: encoding.len(),
        })
    })?;
    let mut prev_digest = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (chunk_index, chunk) in encoding
        .chunks(MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES)
        .enumerate()
    {
        let chunk_idx_u32 = u32::try_from(chunk_index).map_err(|_| {
            CapsuleAndKeyFormsError::CanonicalCodec(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES,
                actual_bytes: encoding.len(),
            })
        })?;
        let mut chunk_ctx = Vec::with_capacity(
            8_usize
                .saturating_add(KEYED_DIGEST_BYTE_LENGTH)
                .saturating_add(chunk.len()),
        );
        chunk_ctx.extend_from_slice(&encoding_len_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&chunk_idx_u32.to_le_bytes());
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
    transcript.extend_from_slice(&encoding_len_u32.to_le_bytes());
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
    let transcript =
        build_digest_transcript_prefix(product_kind_tag, form_wire_code, params.context)?;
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
    let transcript =
        build_digest_transcript_prefix(product_kind_tag, form_wire_code, params.context)?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CAPSULE_AND_KEY_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CapsuleAndKeyFormsError::SingleUseWrapper)
}
