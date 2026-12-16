//! [`super::AtRestCiphertextProduct`], [`super::AtRestCiphertextView`], [`super::AtRestErasureReceiptProduct`], and chunk-folded `KMAC256` `keyed_digest` implementations.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, MAX_DIGEST_CONTEXT_BYTE_LENGTH,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ProductKeyedDigestParams,
};
use protocol_products::envelope_and_pop_forms::{AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES};

use super::interface::{
    AT_REST_CIPHERTEXT_FIXED_HEADER_BYTES, AT_REST_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    AT_REST_ERASURE_RECEIPT_ENCODED_BYTES, AT_REST_KEYED_DIGEST_CUSTOMIZATION,
    AtRestAuthenticationTagReturn, AtRestCipherDeclarationError, AtRestCipherEncodingVersion,
    AtRestCiphertextConstructorParams, AtRestCiphertextDecodeReceiptReturn,
    AtRestCiphertextFormDescriptor, AtRestCiphertextProduct, AtRestCiphertextReceiptParams,
    AtRestCiphertextSliceReturn, AtRestCiphertextTryNewReturn, AtRestCiphertextView,
    AtRestErasureReason, AtRestErasureReceiptConstructorParams,
    AtRestErasureReceiptDecodeReceiptReturn, AtRestErasureReceiptFormDescriptor,
    AtRestErasureReceiptProduct, AtRestErasureReceiptReceiptParams,
    AtRestErasureReceiptTryNewReturn, AtRestErasureReceiptView, AtRestKeyedDigestReturn,
    CIPHERTEXT_FORM_WIRE_BYTES, CheckedDigestDimensions, ERASURE_RECEIPT_FORM_WIRE_BYTES,
    InternalDigestDimensionsReturn, KEYED_DIGEST_CHUNK_BYTES, MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
};
use super::products_context::ByteCursor;

const PRODUCT_TAG_CIPHERTEXT: u8 = 2_u8;
const PRODUCT_TAG_ERASURE_RECEIPT: u8 = 3_u8;

fn check_digest_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalDigestDimensionsReturn {
    let overflow = || AtRestCipherDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    Ok(CheckedDigestDimensions {
        context_len_u32,
        encoding_len_u32,
    })
}

pub(super) fn compute_product_keyed_digest(
    product_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> AtRestKeyedDigestReturn {
    let context_bytes = params.context.len();
    let encoding_bytes = encoding.len();
    if context_bytes > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(AtRestCipherDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: context_bytes,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = check_digest_dimensions(context_bytes, encoding_bytes)?;
    let overflow = || AtRestCipherDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };

    let inline_capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding_bytes))
        .ok_or_else(overflow)?;

    if encoding_bytes <= KEYED_DIGEST_CHUNK_BYTES
        && inline_capacity <= MAX_DIGEST_CONTEXT_BYTE_LENGTH
    {
        let mut transcript = Vec::with_capacity(inline_capacity);
        transcript.push(product_tag);
        transcript.push(form_wire_code);
        transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
        transcript.extend_from_slice(params.context);
        transcript.push(0_u8);
        transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
        transcript.extend_from_slice(encoding);
        return params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: AT_REST_KEYED_DIGEST_CUSTOMIZATION,
                context: &transcript,
            })
            .map_err(AtRestCipherDeclarationError::SecretWrapper);
    }

    let mut folded = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (chunk_idx, chunk) in encoding.chunks(KEYED_DIGEST_CHUNK_BYTES).enumerate() {
        let chunk_idx_u32 = u32::try_from(chunk_idx).map_err(|_| overflow())?;
        let chunk_cap = PRODUCT_DIGEST_LENGTH_PREFIX_BYTES
            .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
            .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
            .and_then(|n| n.checked_add(chunk.len()))
            .ok_or_else(overflow)?;
        let mut chunk_ctx = Vec::with_capacity(chunk_cap);
        chunk_ctx.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&chunk_idx_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&folded);
        chunk_ctx.extend_from_slice(chunk);
        let chunk_digest = params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: AT_REST_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                context: &chunk_ctx,
            })
            .map_err(AtRestCipherDeclarationError::SecretWrapper)?;
        folded = chunk_digest.bytes;
    }

    let outer_cap = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
        .ok_or_else(overflow)?;
    let mut outer = Vec::with_capacity(outer_cap);
    outer.push(product_tag);
    outer.push(form_wire_code);
    outer.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    outer.extend_from_slice(params.context);
    outer.push(1_u8);
    outer.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
    outer.extend_from_slice(&folded);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: AT_REST_KEYED_DIGEST_CUSTOMIZATION,
            context: &outer,
        })
        .map_err(AtRestCipherDeclarationError::SecretWrapper)
}

impl AtRestCiphertextView {
    /// Borrows the raw ciphertext slice ahead of the trailing `16`-byte authentication tag via checked `checked_sub`.
    pub fn ciphertext_payload_bytes(&self) -> AtRestCiphertextSliceReturn<'_> {
        let actual_bytes = self.ciphertext_and_tag.len();
        if actual_bytes < MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES {
            return Err(
                AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds {
                    min_bytes: MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
                    max_bytes: MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
                    actual_bytes,
                },
            );
        }
        let split_at = actual_bytes
            .checked_sub(AES_256_GCM_TAG_BYTES)
            .ok_or(AtRestCipherDeclarationError::ArithmeticOverflow)?;
        self.ciphertext_and_tag.get(..split_at).ok_or(
            AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds {
                min_bytes: MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
                max_bytes: actual_bytes,
                actual_bytes,
            },
        )
    }

    /// Extracts the trailing `16`-byte `AES-256-GCM` authentication tag via checked `checked_sub`.
    pub fn authentication_tag_bytes(&self) -> AtRestAuthenticationTagReturn {
        let actual_bytes = self.ciphertext_and_tag.len();
        if actual_bytes < MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES {
            return Err(
                AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds {
                    min_bytes: MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
                    max_bytes: MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
                    actual_bytes,
                },
            );
        }
        let split_at = actual_bytes
            .checked_sub(AES_256_GCM_TAG_BYTES)
            .ok_or(AtRestCipherDeclarationError::ArithmeticOverflow)?;
        let tag_slice = self.ciphertext_and_tag.get(split_at..).ok_or(
            AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds {
                min_bytes: MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
                max_bytes: actual_bytes,
                actual_bytes,
            },
        )?;
        let mut tag = [0_u8; AES_256_GCM_TAG_BYTES];
        tag.copy_from_slice(tag_slice);
        Ok(tag)
    }
}

impl AtRestCiphertextProduct {
    /// Validates descriptor, non-zero identifiers/nonce/payload, and AEAD byte bounds and frames a `V1` ciphertext product.
    pub fn try_new(params: AtRestCiphertextConstructorParams) -> AtRestCiphertextTryNewReturn {
        let validated_form = params.form_descriptor.validate()?;
        if params.view.form_descriptor != validated_form {
            return Err(AtRestCipherDeclarationError::CiphertextFormMismatch {
                expected_form: validated_form,
                actual_form: params.view.form_descriptor,
            });
        }
        if params.view.ciphertext_custody_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(AtRestCipherDeclarationError::ZeroCiphertextCustodyId);
        }
        if params.view.key_slot_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(AtRestCipherDeclarationError::ZeroWrappingKeySlotId);
        }
        if params.view.aad_commitment_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(AtRestCipherDeclarationError::ZeroAadCommitmentDigest);
        }
        if params.view.nonce == [0_u8; AES_256_GCM_NONCE_BYTES] {
            return Err(AtRestCipherDeclarationError::ZeroNonceBytes);
        }
        let bounds = validated_form.ciphertext_and_tag_byte_bounds()?;
        let actual_bytes = params.view.ciphertext_and_tag.len();
        if actual_bytes < bounds.min_bytes || actual_bytes > bounds.max_bytes {
            return Err(
                AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds {
                    min_bytes: bounds.min_bytes,
                    max_bytes: bounds.max_bytes,
                    actual_bytes,
                },
            );
        }
        if params.view.ciphertext_and_tag.iter().all(|b| *b == 0_u8) {
            return Err(AtRestCipherDeclarationError::ZeroCiphertextAndTagBytes);
        }
        let form_wire = validated_form.encode_wire_bytes()?;
        let payload_len_u32 = u32::try_from(actual_bytes)
            .map_err(|_| AtRestCipherDeclarationError::ArithmeticOverflow)?;
        let total_len = AT_REST_CIPHERTEXT_FIXED_HEADER_BYTES
            .checked_add(actual_bytes)
            .ok_or(AtRestCipherDeclarationError::ArithmeticOverflow)?;
        let mut encoding = Vec::with_capacity(total_len);
        encoding.push(AtRestCipherEncodingVersion::V1.wire_code());
        encoding.extend_from_slice(&form_wire);
        encoding.extend_from_slice(&params.view.ciphertext_custody_id);
        encoding.extend_from_slice(&params.view.key_slot_id);
        encoding.extend_from_slice(&params.view.aad_commitment_digest);
        encoding.extend_from_slice(&params.view.nonce);
        encoding.extend_from_slice(&payload_len_u32.to_be_bytes());
        encoding.extend_from_slice(&params.view.ciphertext_and_tag);
        Ok(Self {
            form_descriptor: validated_form,
            encoding,
        })
    }

    /// Reads the closed [`AtRestCiphertextFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> AtRestCiphertextFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`AtRestCiphertextView`].
    pub fn decode_receipt(
        &self,
        params: AtRestCiphertextReceiptParams,
    ) -> AtRestCiphertextDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(AtRestCipherDeclarationError::CiphertextFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let _ = params.accepted_form.validate()?;
        if self.encoding.is_empty() {
            return Err(AtRestCipherDeclarationError::EmptyProductEncoding);
        }
        let mut cursor = ByteCursor::new(&self.encoding);
        let ver_byte = cursor.read_u8()?;
        let version = AtRestCipherEncodingVersion::try_from_wire_code(ver_byte).map_err(|_| {
            AtRestCipherDeclarationError::UnsupportedEncodingVersion {
                wire_code: ver_byte,
            }
        })?;
        match version {
            AtRestCipherEncodingVersion::V1 => {
                let wire_form = AtRestCiphertextFormDescriptor::decode_wire_bytes(
                    cursor.read_fixed::<CIPHERTEXT_FORM_WIRE_BYTES>()?,
                )?;
                if wire_form != params.accepted_form {
                    return Err(AtRestCipherDeclarationError::CiphertextFormMismatch {
                        expected_form: params.accepted_form,
                        actual_form: wire_form,
                    });
                }
                let ciphertext_custody_id = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                let key_slot_id = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                let aad_commitment_digest = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                let nonce = cursor.read_fixed::<AES_256_GCM_NONCE_BYTES>()?;
                let payload_len = usize::try_from(cursor.read_u32_be()?)
                    .map_err(|_| AtRestCipherDeclarationError::ArithmeticOverflow)?;
                let bounds = params.accepted_form.ciphertext_and_tag_byte_bounds()?;
                if payload_len < bounds.min_bytes || payload_len > bounds.max_bytes {
                    return Err(
                        AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds {
                            min_bytes: bounds.min_bytes,
                            max_bytes: bounds.max_bytes,
                            actual_bytes: payload_len,
                        },
                    );
                }
                let ciphertext_and_tag = cursor.read_slice(payload_len)?.to_vec();
                cursor.finish_empty()?;
                let view = AtRestCiphertextView {
                    form_descriptor: params.accepted_form,
                    ciphertext_custody_id,
                    key_slot_id,
                    aad_commitment_digest,
                    nonce,
                    ciphertext_and_tag,
                };
                let _ = Self::try_new(AtRestCiphertextConstructorParams {
                    form_descriptor: params.accepted_form,
                    view: view.clone(),
                })?;
                Ok(view)
            }
        }
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint (chunk-folding >`32_768`-byte encodings).
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> AtRestKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_CIPHERTEXT,
            self.form_descriptor.form_kind().wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl AtRestErasureReceiptProduct {
    /// Validates descriptor, non-zero identifiers, purpose-admitted erasure reason, and `key_material_zeroized == true` into a `198`-byte `V1` frame.
    pub fn try_new(
        params: AtRestErasureReceiptConstructorParams,
    ) -> AtRestErasureReceiptTryNewReturn {
        let validated_form = params.form_descriptor.validate()?;
        if params.view.form_descriptor != validated_form {
            return Err(AtRestCipherDeclarationError::ErasureReceiptFormMismatch {
                expected_form: validated_form,
                actual_form: params.view.form_descriptor,
            });
        }
        if params.view.erased_ciphertext_custody_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(AtRestCipherDeclarationError::ZeroCiphertextCustodyId);
        }
        if params.view.erased_key_slot_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(AtRestCipherDeclarationError::ZeroWrappingKeySlotId);
        }
        if params.view.aad_commitment_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(AtRestCipherDeclarationError::ZeroAadCommitmentDigest);
        }
        if !params
            .view
            .erasure_reason
            .is_admitted_for_purpose(validated_form.purpose())
        {
            return Err(
                AtRestCipherDeclarationError::ErasureReasonIncompatibleWithPurpose {
                    erasure_reason: params.view.erasure_reason,
                    purpose: validated_form.purpose(),
                },
            );
        }
        if !params.view.key_material_zeroized {
            return Err(AtRestCipherDeclarationError::IncompleteKeyMaterialZeroization);
        }
        let form_wire = validated_form.encode_wire_bytes()?;
        let mut encoding = Vec::with_capacity(AT_REST_ERASURE_RECEIPT_ENCODED_BYTES);
        encoding.push(AtRestCipherEncodingVersion::V1.wire_code());
        encoding.extend_from_slice(&form_wire);
        encoding.extend_from_slice(&params.view.erased_ciphertext_custody_id);
        encoding.extend_from_slice(&params.view.erased_key_slot_id);
        encoding.extend_from_slice(&params.view.aad_commitment_digest);
        encoding.push(params.view.erasure_reason.wire_code());
        encoding.push(1_u8);
        Ok(Self {
            form_descriptor: validated_form,
            encoding,
        })
    }

    /// Reads the closed [`AtRestErasureReceiptFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> AtRestErasureReceiptFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`AtRestErasureReceiptView`].
    pub fn decode_receipt(
        &self,
        params: AtRestErasureReceiptReceiptParams,
    ) -> AtRestErasureReceiptDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(AtRestCipherDeclarationError::ErasureReceiptFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let _ = params.accepted_form.validate()?;
        if self.encoding.is_empty() {
            return Err(AtRestCipherDeclarationError::EmptyProductEncoding);
        }
        let mut cursor = ByteCursor::new(&self.encoding);
        let ver_byte = cursor.read_u8()?;
        let version = AtRestCipherEncodingVersion::try_from_wire_code(ver_byte).map_err(|_| {
            AtRestCipherDeclarationError::UnsupportedEncodingVersion {
                wire_code: ver_byte,
            }
        })?;
        match version {
            AtRestCipherEncodingVersion::V1 => {
                if self.encoding.len() < AT_REST_ERASURE_RECEIPT_ENCODED_BYTES {
                    return Err(AtRestCipherDeclarationError::TruncatedEncoding {
                        expected_min_bytes: AT_REST_ERASURE_RECEIPT_ENCODED_BYTES,
                        actual_bytes: self.encoding.len(),
                    });
                }
                if self.encoding.len() > AT_REST_ERASURE_RECEIPT_ENCODED_BYTES {
                    return Err(AtRestCipherDeclarationError::TrailingEncodingBytes {
                        expected_bytes: AT_REST_ERASURE_RECEIPT_ENCODED_BYTES,
                        actual_bytes: self.encoding.len(),
                    });
                }
                let wire_form = AtRestErasureReceiptFormDescriptor::decode_wire_bytes(
                    cursor.read_fixed::<ERASURE_RECEIPT_FORM_WIRE_BYTES>()?,
                )?;
                if wire_form != params.accepted_form {
                    return Err(AtRestCipherDeclarationError::ErasureReceiptFormMismatch {
                        expected_form: params.accepted_form,
                        actual_form: wire_form,
                    });
                }
                let erased_ciphertext_custody_id =
                    cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                let erased_key_slot_id = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                let aad_commitment_digest = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                let erasure_reason = AtRestErasureReason::try_from_wire_code(cursor.read_u8()?)?;
                let zeroized_flag = cursor.read_u8()?;
                cursor.finish_empty()?;
                if zeroized_flag != 1_u8 {
                    return Err(AtRestCipherDeclarationError::IncompleteKeyMaterialZeroization);
                }
                let view = AtRestErasureReceiptView {
                    form_descriptor: params.accepted_form,
                    erased_ciphertext_custody_id,
                    erased_key_slot_id,
                    aad_commitment_digest,
                    erasure_reason,
                    key_material_zeroized: true,
                };
                let _ = Self::try_new(AtRestErasureReceiptConstructorParams {
                    form_descriptor: params.accepted_form,
                    view,
                })?;
                Ok(view)
            }
        }
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secret or private encoding bytes.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> AtRestKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_ERASURE_RECEIPT,
            self.form_descriptor.form_kind().wire_code(),
            &self.encoding,
            params,
        )
    }
}
