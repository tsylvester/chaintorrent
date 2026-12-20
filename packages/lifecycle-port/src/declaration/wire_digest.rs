//! Checked transcript sizing and domain-separated `KMAC256` keyed-digest / [`InputFingerprint`] helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;

use super::interface::{
    LIFECYCLE_DIGEST_HEADER_BYTES, LIFECYCLE_DIGEST_LENGTH_PREFIX_BYTES,
    LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_products::{
    LifecycleProductInputFingerprintReturn, LifecycleProductKeyedDigestParams,
    LifecycleProductKeyedDigestReturn,
};

pub(super) const COMMAND_PRODUCT_KIND_TAG: u8 = 1_u8;
pub(super) const AUTHORIZATION_PRODUCT_KIND_TAG: u8 = 2_u8;
pub(super) const OUTCOME_PRODUCT_KIND_TAG: u8 = 3_u8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type CheckedTranscriptDimensionsReturn =
    Result<CheckedTranscriptDimensions, LifecycleDeclarationError>;

pub(super) fn checked_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> CheckedTranscriptDimensionsReturn {
    let overflow = LifecycleDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow.clone())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow.clone())?;
    let capacity = LIFECYCLE_DIGEST_HEADER_BYTES
        .checked_add(LIFECYCLE_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|acc| acc.checked_add(context_bytes))
        .and_then(|acc| acc.checked_add(LIFECYCLE_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|acc| acc.checked_add(encoding_bytes))
        .ok_or(overflow)?;
    Ok(CheckedTranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        capacity,
    })
}

pub(super) fn compute_product_keyed_digest(
    product_kind_tag: u8,
    discriminant_wire_code: u8,
    encoded_bytes: &[u8],
    params: LifecycleProductKeyedDigestParams<'_>,
) -> LifecycleProductKeyedDigestReturn {
    if params.context.len() > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES {
        return Err(LifecycleDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_transcript_dimensions(params.context.len(), encoded_bytes.len())?;
    let mut transcript = Vec::with_capacity(dims.capacity);
    transcript.push(product_kind_tag);
    transcript.push(discriminant_wire_code);
    transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoded_bytes);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(LifecycleDeclarationError::SecretWrapper)
}

pub(super) fn compute_product_input_fingerprint(
    product_kind_tag: u8,
    discriminant_wire_code: u8,
    encoded_bytes: &[u8],
    params: LifecycleProductKeyedDigestParams<'_>,
) -> LifecycleProductInputFingerprintReturn {
    let digest = compute_product_keyed_digest(
        product_kind_tag,
        discriminant_wire_code,
        encoded_bytes,
        params,
    )?;
    InputFingerprint::try_new(InputFingerprintConstructorParams { digest })
        .map_err(LifecycleDeclarationError::IdempotencyPrimitive)
}
