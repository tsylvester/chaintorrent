//! Shared `1`-byte versioned `EvmAbiCodec` framing, `EIP-2537` padding, `FIPS 203` §7.2 `ek` modulus, `P-384` `SEC1`, constant-time byte helpers, and `KMAC256` chunked keyed-digest helpers for [`super`].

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

use crate::credential_forms::{
    CredentialSecretKeyedDigestParams, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, ENCODING_VERSION_TAG_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    PRODUCT_DIGEST_HEADER_BYTES, PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView, ProductKeyedDigestParams,
};
use crate::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, InitialPqKeyCommitmentView, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView, SignatureSchemeId,
};

use super::interface::{
    ENVELOPE_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION, ENVELOPE_FORMS_KEYED_DIGEST_CUSTOMIZATION,
    EnvelopeAlgebraIdentifier, EnvelopeFormsEncodingVersion, ExtractedInitialPqAnchor,
    FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES, FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES,
    FIPS203_ML_KEM_FIELD_MODULUS_Q, InternalBytes64Return, InternalBytesReturn,
    InternalDigestReturn, InternalExtractedPqAnchorReturn, InternalFixedBytesReturn,
    InternalFrameReturn, InternalPqCommitmentReturn, InternalPublicChunkDimensionsReturn,
    InternalPublicTranscriptDimensionsReturn, InternalSecretTranscriptDimensionsReturn,
    InternalSuiteIdReturn, InternalUnitReturn, PublicDigestChunkDimensions,
    PublicDigestTranscriptDimensions, SEC1_UNCOMPRESSED_POINT_TAG,
    SecretDigestTranscriptDimensions,
};
use super::interface_error::EnvelopeFormsError;
use super::interface_keys_and_pop::EnvelopeKeyedDigestReturn;

pub(super) const PRODUCT_TAG_PUBLIC_KEY: u8 = 1;
pub(super) const PRODUCT_TAG_SECRET_KEY: u8 = 2;
pub(super) const PRODUCT_TAG_POP_STATEMENT: u8 = 3;
pub(super) const PRODUCT_TAG_ENVELOPE: u8 = 4;
pub(super) const PRODUCT_TAG_WRAP_COINS: u8 = 5;

pub(super) fn encode_versioned_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(EnvelopeFormsError::CanonicalCodec)?;
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    let mut encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(EnvelopeFormsError::CanonicalCodec)?;
    let Some(total_len) = ENCODING_VERSION_TAG_BYTES.checked_add(encoded.bytes.len()) else {
        let encoding_bytes = encoded.bytes.len();
        encoded.bytes.zeroize();
        return Err(EnvelopeFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 0,
            encoding_bytes,
        });
    };
    let mut versioned = Vec::with_capacity(total_len);
    versioned.push(EnvelopeFormsEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&encoded.bytes);
    encoded.bytes.zeroize();
    Ok(versioned)
}

pub(super) fn decode_versioned_evm_frame(
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> InternalFrameReturn {
    let Some((&leading_byte, abi_bytes)) = bytes.split_first() else {
        return Err(EnvelopeFormsError::EmptyProductEncoding);
    };
    let version = EnvelopeFormsEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
        EnvelopeFormsError::UnsupportedEncodingVersion {
            wire_code: leading_byte,
        }
    })?;
    match version {
        EnvelopeFormsEncodingVersion::V1 => {
            let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
            codec
                .decode_frame(
                    DecodeFrameParams { schema },
                    DecodeFramePayload { bytes: abi_bytes },
                )
                .map(|decoded| decoded.frame)
                .map_err(EnvelopeFormsError::CanonicalCodec)
        }
    }
}

pub(super) fn extract_suite_id_bytes(suite_id: &CompatibilitySuiteId) -> InternalBytes64Return {
    suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(EnvelopeFormsError::DeploymentIdentity)
}

pub(super) fn decode_suite_id_product(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalSuiteIdReturn {
    CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes },
    })
    .map_err(EnvelopeFormsError::DeploymentIdentity)
}

pub(super) fn extract_param_digest_bytes(digest: &ParameterSetDigest) -> InternalBytes64Return {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(EnvelopeFormsError::DeploymentIdentity)
}

pub(super) fn decode_param_digest_product(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalDigestReturn {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(EnvelopeFormsError::DeploymentIdentity)
}

pub(super) fn extract_initial_pq_anchor(
    anchor: &PqKeyCommitment,
) -> InternalExtractedPqAnchorReturn {
    let actual_form = anchor.form_descriptor();
    if actual_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
        return Err(EnvelopeFormsError::NonInitialPqAnchorForm { actual_form });
    }
    let decoded = anchor
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .map_err(EnvelopeFormsError::KeyCommitment)?;
    match decoded {
        PqKeyCommitmentView::InitialAnchor(initial) => Ok(ExtractedInitialPqAnchor {
            scheme_code: initial.scheme_id.wire_code(),
            commitment: initial.commitment,
        }),
        PqKeyCommitmentView::RotationGuarded(_) => {
            Err(EnvelopeFormsError::NonInitialPqAnchorForm {
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            })
        }
    }
}

pub(super) fn decode_initial_pq_anchor(
    raw_scheme_code: u16,
    commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalPqCommitmentReturn {
    let scheme_id = SignatureSchemeId::try_from_wire_code(raw_scheme_code)
        .map_err(EnvelopeFormsError::KeyCommitment)?;
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id,
            commitment,
        }),
    })
    .map_err(EnvelopeFormsError::KeyCommitment)
}

pub(super) fn is_non_empty_all_zero(slice: &[u8]) -> bool {
    !slice.is_empty() && slice.iter().all(|&byte| byte == 0)
}

pub(super) fn ct_is_non_empty_all_zero(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return false;
    }
    let mut acc = 0_u8;
    for byte in slice {
        acc |= *byte;
    }
    acc == 0_u8
}

pub(super) fn ct_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= *a ^ *b;
    }
    diff == 0_u8
}

pub(super) fn validate_eip2537_coordinate_padding(point_bytes: &[u8]) -> InternalUnitReturn {
    if point_bytes.is_empty() || !point_bytes.len().is_multiple_of(EIP2537_FP_WORD_BYTES) {
        return Err(EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding);
    }
    for word in point_bytes.as_chunks::<EIP2537_FP_WORD_BYTES>().0 {
        if word[..EIP2537_FP_ZERO_PAD_BYTES]
            .iter()
            .any(|&byte| byte != 0)
        {
            return Err(EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding);
        }
    }
    Ok(())
}

pub(super) fn validate_fips203_ml_kem_1024_ek(ek: &[u8]) -> InternalUnitReturn {
    if is_non_empty_all_zero(ek) {
        return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
    }
    if ek.len() != FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES {
        return Err(EnvelopeFormsError::InvalidFips203EncapsulationKeyLength {
            expected_bytes: FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
            actual_bytes: ek.len(),
        });
    }
    let poly_prefix = &ek[..FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES];
    let rho_seed = &ek[FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES..];
    if is_non_empty_all_zero(poly_prefix) || is_non_empty_all_zero(rho_seed) {
        return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
    }
    for (triple_idx, triple) in poly_prefix.as_chunks::<3>().0.iter().enumerate() {
        let even_index = triple_idx.checked_mul(2).ok_or(
            EnvelopeFormsError::InvalidFips203EncapsulationKeyLength {
                expected_bytes: FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
                actual_bytes: ek.len(),
            },
        )?;
        let c0 = u16::from(triple[0]) | ((u16::from(triple[1]) & 0x000F_u16) << 8);
        if c0 >= FIPS203_ML_KEM_FIELD_MODULUS_Q {
            return Err(
                EnvelopeFormsError::NonCanonicalFips203EncapsulationKeyCoefficient {
                    coefficient_index: even_index,
                    coefficient_value: c0,
                },
            );
        }
        let odd_index = even_index.checked_add(1).ok_or(
            EnvelopeFormsError::InvalidFips203EncapsulationKeyLength {
                expected_bytes: FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
                actual_bytes: ek.len(),
            },
        )?;
        let c1 = (u16::from(triple[1]) >> 4) | (u16::from(triple[2]) << 4);
        if c1 >= FIPS203_ML_KEM_FIELD_MODULUS_Q {
            return Err(
                EnvelopeFormsError::NonCanonicalFips203EncapsulationKeyCoefficient {
                    coefficient_index: odd_index,
                    coefficient_value: c1,
                },
            );
        }
    }
    Ok(())
}

pub(super) fn validate_p384_uncompressed_sec1(
    sec1: &[u8],
    zero_error: EnvelopeFormsError,
) -> InternalUnitReturn {
    if is_non_empty_all_zero(sec1) {
        return Err(zero_error);
    }
    if sec1.len() != ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES
        || sec1[0] != SEC1_UNCOMPRESSED_POINT_TAG
        || is_non_empty_all_zero(&sec1[1..49])
        || is_non_empty_all_zero(&sec1[49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES])
    {
        return Err(EnvelopeFormsError::InvalidP384UncompressedPublicKey {
            actual_bytes: sec1.len(),
        });
    }
    Ok(())
}

pub(super) fn validate_wire_algebra_tag(
    raw_algebra: u8,
    expected_algebra: EnvelopeAlgebraIdentifier,
) -> InternalUnitReturn {
    let actual_algebra = EnvelopeAlgebraIdentifier::try_from_wire_code(raw_algebra)?;
    if actual_algebra != expected_algebra {
        return Err(EnvelopeFormsError::EnvelopeAlgebraMismatch {
            expected_algebra,
            actual_algebra,
        });
    }
    Ok(())
}

pub(super) fn copy_fixed_array<const N: usize>(
    slice: &[u8],
    expected_index: usize,
) -> InternalFixedBytesReturn<N> {
    <[u8; N]>::try_from(slice).map_err(|_| {
        EnvelopeFormsError::CanonicalCodec(CanonicalCodecError::FieldLengthOutOfBounds {
            index: expected_index,
            min_bytes: N,
            max_bytes: N,
            actual_bytes: slice.len(),
        })
    })
}

pub(super) fn checked_secret_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalSecretTranscriptDimensionsReturn {
    let overflow = || EnvelopeFormsError::DigestTranscriptLengthOverflow {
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
    let overflow = || EnvelopeFormsError::DigestTranscriptLengthOverflow {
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
    let overflow = || EnvelopeFormsError::DigestTranscriptLengthOverflow {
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
    if context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(EnvelopeFormsError::DigestContextExceedsMaximum {
            actual_bytes: context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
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
    params: ProductKeyedDigestParams<'_>,
) -> EnvelopeKeyedDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(EnvelopeFormsError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_public_transcript_dimensions(params.context.len(), encoding.len())?;
    let mut prev_digest = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (chunk_index, chunk) in encoding
        .chunks(MAX_PRODUCT_DIGEST_CONTEXT_BYTES)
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
                customization: ENVELOPE_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                context: &chunk_ctx,
            })
            .map_err(EnvelopeFormsError::SecretWrapper)?;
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
            customization: ENVELOPE_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(EnvelopeFormsError::SecretWrapper)
}

pub(super) fn compute_secret_wrapper_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SecretWrapper,
    params: CredentialSecretKeyedDigestParams<'_>,
) -> EnvelopeKeyedDigestReturn {
    let transcript = build_secret_digest_transcript(
        product_kind_tag,
        form_wire_code,
        params.context,
        wrapper.form_descriptor().declared_byte_length(),
    )?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: ENVELOPE_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(EnvelopeFormsError::SecretWrapper)
}

pub(super) fn compute_single_use_wrapper_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SingleUseWrapper,
    params: CredentialSecretKeyedDigestParams<'_>,
) -> EnvelopeKeyedDigestReturn {
    let transcript = build_secret_digest_transcript(
        product_kind_tag,
        form_wire_code,
        params.context,
        wrapper.form_descriptor().declared_byte_length(),
    )?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: ENVELOPE_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(EnvelopeFormsError::SingleUseWrapper)
}
