//! Shared secret-safe `InputFingerprint` computation for all three boundary product wrappers in [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;

use super::interface::{
    MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES, PACKAGE_HOST_FINGERPRINT_CUSTOMIZATION,
    PACKAGE_HOST_SECRET_DIGEST_CUSTOMIZATION, PRODUCT_FINGERPRINT_HEADER_BYTES,
    PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES, PackageHostDeclarationError, ProductFingerprintParams,
    ProductFingerprintReturn,
};

pub(super) fn compute_product_fingerprint(
    product_kind_tag: u8,
    form_wire_code: u8,
    descriptor_param_bytes: &[u8],
    canonical_bytes: &[u8],
    params: ProductFingerprintParams<'_>,
) -> ProductFingerprintReturn {
    if params.context.len() > MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES {
        return Err(
            PackageHostDeclarationError::FingerprintContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES,
            },
        );
    }
    let Ok(context_len_u32) = u32::try_from(params.context.len()) else {
        return Err(PackageHostDeclarationError::FingerprintTranscriptOverflow);
    };
    let Ok(encoding_len_u32) = u32::try_from(canonical_bytes.len()) else {
        return Err(PackageHostDeclarationError::FingerprintTranscriptOverflow);
    };
    let capacity = PRODUCT_FINGERPRINT_HEADER_BYTES
        .checked_add(descriptor_param_bytes.len())
        .and_then(|v| v.checked_add(PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES))
        .and_then(|v| v.checked_add(params.context.len()))
        .and_then(|v| v.checked_add(PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES))
        .and_then(|v| v.checked_add(canonical_bytes.len()))
        .ok_or(PackageHostDeclarationError::FingerprintTranscriptOverflow)?;

    let mut transcript = Vec::with_capacity(capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(descriptor_param_bytes);
    transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(canonical_bytes);

    let secret_digest_opt = match params.secret {
        Some(secret) => Some(
            secret
                .keyed_digest(KeyedDigestParams {
                    digest_key: params.digest_key,
                    customization: PACKAGE_HOST_SECRET_DIGEST_CUSTOMIZATION,
                    context: params.context,
                })
                .map_err(PackageHostDeclarationError::SecretWrapper)?,
        ),
        None => None,
    };
    let secret_digests = secret_digest_opt.as_slice();

    InputFingerprint::from_components(CompositeInputFingerprintParams {
        digest_key: params.digest_key,
        customization: PACKAGE_HOST_FINGERPRINT_CUSTOMIZATION,
        public_input_bytes: &transcript,
        secret_digests,
    })
    .map_err(PackageHostDeclarationError::IdempotencyPrimitive)
}
