//! Private `SignatureEncodingVersion::V1` big-endian fixed-header length-prefixed framing, checked cursor readers, `S40` component-commitment invariants, and domain-separated `NIST SP 800-185` `KMAC256` single-block and chunked digest helpers.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretWrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    PRODUCT_DIGEST_HEADER_BYTES, PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ProductKeyedDigestParams,
};
use protocol_products::intent_and_voucher_forms::{
    IntentNonce, IntentNonceConstructorParams, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    DecodedBytesField, DecodedComponentsField, DecodedFixed64Field, DecodedReplayBinding,
    DecodedU8Field, DecodedU16Field, DecodedU32Field, DecodedU64Field, InternalBytesReturn,
    InternalDecodedBytesReturn, InternalDecodedComponentsReturn, InternalDecodedFixed64Return,
    InternalDecodedReplayReturn, InternalDecodedU8Return, InternalDecodedU16Return,
    InternalDecodedU32Return, InternalDecodedU64Return, InternalU32Return, InternalUnitReturn,
    InternalUsizeReturn, MESSAGE_DIGEST_CHUNK_BYTES,
    SIGNATURE_DECLARATION_CHUNK_DIGEST_CUSTOMIZATION,
    SIGNATURE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, SignatureEncodingVersion,
    SignatureKeyUsageIsolation, SignatureReplayBinding, SignatureReplayBindingKind,
};
use super::interface_error::SignatureDeclarationError;
use super::interface_products::{
    CompositeComponentKeyCommitments, SignatureProductKeyedDigestReturn,
};

pub(super) const PRODUCT_TAG_SIGNING_KEY: u8 = 1;
pub(super) const PRODUCT_TAG_SINGLE_USE_SIGNING_KEY: u8 = 2;
pub(super) const PRODUCT_TAG_VERIFYING_KEY: u8 = 3;
pub(super) const PRODUCT_TAG_MESSAGE_TRANSCRIPT: u8 = 4;
pub(super) const PRODUCT_TAG_DIGITAL_SIGNATURE: u8 = 5;
pub(super) const PRODUCT_TAG_VERIFICATION_RECEIPT: u8 = 6;

const COMPONENT_PRESENCE_ABSENT: u8 = 0;
const COMPONENT_PRESENCE_PRESENT: u8 = 1;
const PRESENT_COMPONENT_COMMITMENTS_BYTES: usize = 129;

pub(super) fn checked_frame_add(lhs: usize, rhs: usize) -> InternalUsizeReturn {
    lhs.checked_add(rhs)
        .ok_or(SignatureDeclarationError::ProductFrameLengthOverflow)
}

pub(super) fn checked_frame_u32(len: usize) -> InternalU32Return {
    u32::try_from(len).map_err(|_| SignatureDeclarationError::ProductFrameLengthOverflow)
}

pub(super) fn is_all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&byte| byte == 0_u8)
}

pub(super) fn validate_component_commitments(
    scheme_id: SignatureSchemeId,
    usage_isolation: SignatureKeyUsageIsolation,
    outer_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    components: Option<CompositeComponentKeyCommitments>,
) -> InternalUnitReturn {
    if outer_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(SignatureDeclarationError::ZeroPublicKeyCommitment);
    }
    match (usage_isolation, components) {
        (SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse, None) => {
            Err(SignatureDeclarationError::MissingCompositeComponentCommitments { scheme_id })
        }
        (SignatureKeyUsageIsolation::SingleSchemeIsolated, Some(_)) => {
            Err(SignatureDeclarationError::UnexpectedCompositeComponentCommitments { scheme_id })
        }
        (SignatureKeyUsageIsolation::SingleSchemeIsolated, None) => Ok(()),
        (SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse, Some(pair)) => {
            if pair.mldsa_component_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES]
                || pair.p384_component_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES]
            {
                return Err(
                    SignatureDeclarationError::ZeroCompositeComponentCommitment { scheme_id },
                );
            }
            if pair.mldsa_component_commitment == pair.p384_component_commitment
                || pair.mldsa_component_commitment == outer_commitment
                || pair.p384_component_commitment == outer_commitment
            {
                return Err(
                    SignatureDeclarationError::DuplicateCompositeComponentCommitment { scheme_id },
                );
            }
            Ok(())
        }
    }
}

pub(super) fn read_version_v1(bytes: &[u8]) -> InternalUsizeReturn {
    let Some(&first) = bytes.first() else {
        return Err(SignatureDeclarationError::EmptyProductEncoding);
    };
    if SignatureEncodingVersion::try_from_wire_code(first).is_err() {
        return Err(SignatureDeclarationError::UnsupportedEncodingVersion { wire_code: first });
    }
    Ok(ENCODING_VERSION_TAG_BYTES)
}

pub(super) fn read_u8(bytes: &[u8], cursor: usize) -> InternalDecodedU8Return {
    let next_cursor = checked_frame_add(cursor, 1)?;
    let Some(&value) = bytes.get(cursor) else {
        return Err(SignatureDeclarationError::TruncatedProductFrame {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    Ok(DecodedU8Field { value, next_cursor })
}

pub(super) fn read_u16_be(bytes: &[u8], cursor: usize) -> InternalDecodedU16Return {
    let next_cursor = checked_frame_add(cursor, 2)?;
    let Some(slice) = bytes.get(cursor..next_cursor) else {
        return Err(SignatureDeclarationError::TruncatedProductFrame {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    let mut raw = [0_u8; 2];
    raw.copy_from_slice(slice);
    Ok(DecodedU16Field {
        value: u16::from_be_bytes(raw),
        next_cursor,
    })
}

pub(super) fn read_u32_be(bytes: &[u8], cursor: usize) -> InternalDecodedU32Return {
    let next_cursor = checked_frame_add(cursor, 4)?;
    let Some(slice) = bytes.get(cursor..next_cursor) else {
        return Err(SignatureDeclarationError::TruncatedProductFrame {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    let mut raw = [0_u8; 4];
    raw.copy_from_slice(slice);
    Ok(DecodedU32Field {
        value: u32::from_be_bytes(raw),
        next_cursor,
    })
}

pub(super) fn read_u64_be(bytes: &[u8], cursor: usize) -> InternalDecodedU64Return {
    let next_cursor = checked_frame_add(cursor, 8)?;
    let Some(slice) = bytes.get(cursor..next_cursor) else {
        return Err(SignatureDeclarationError::TruncatedProductFrame {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    let mut raw = [0_u8; 8];
    raw.copy_from_slice(slice);
    Ok(DecodedU64Field {
        value: u64::from_be_bytes(raw),
        next_cursor,
    })
}

pub(super) fn read_fixed_64(bytes: &[u8], cursor: usize) -> InternalDecodedFixed64Return {
    let next_cursor = checked_frame_add(cursor, BYTES64_IDENTIFIER_BYTES)?;
    let Some(slice) = bytes.get(cursor..next_cursor) else {
        return Err(SignatureDeclarationError::TruncatedProductFrame {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    let mut fixed = [0_u8; BYTES64_IDENTIFIER_BYTES];
    fixed.copy_from_slice(slice);
    Ok(DecodedFixed64Field {
        bytes: fixed,
        next_cursor,
    })
}

pub(super) fn read_length_prefixed_slice(
    bytes: &[u8],
    cursor: usize,
) -> InternalDecodedBytesReturn<'_> {
    let len_field = read_u32_be(bytes, cursor)?;
    let len_usize = usize::try_from(len_field.value)
        .map_err(|_| SignatureDeclarationError::ProductFrameLengthOverflow)?;
    let next_cursor = checked_frame_add(len_field.next_cursor, len_usize)?;
    let Some(slice) = bytes.get(len_field.next_cursor..next_cursor) else {
        return Err(SignatureDeclarationError::TruncatedProductFrame {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    Ok(DecodedBytesField { slice, next_cursor })
}

pub(super) fn ensure_no_trailing_bytes(bytes: &[u8], cursor: usize) -> InternalUnitReturn {
    if cursor != bytes.len() {
        return Err(SignatureDeclarationError::TrailingUnconsumedBytes {
            expected_bytes: cursor,
            actual_bytes: bytes.len(),
        });
    }
    Ok(())
}

pub(super) fn components_encoded_len(
    components: Option<CompositeComponentKeyCommitments>,
) -> usize {
    match components {
        None => 1,
        Some(_) => PRESENT_COMPONENT_COMMITMENTS_BYTES,
    }
}

pub(super) fn push_components(
    out: &mut Vec<u8>,
    components: Option<CompositeComponentKeyCommitments>,
) {
    match components {
        None => out.push(COMPONENT_PRESENCE_ABSENT),
        Some(pair) => {
            out.push(COMPONENT_PRESENCE_PRESENT);
            out.extend_from_slice(&pair.mldsa_component_commitment);
            out.extend_from_slice(&pair.p384_component_commitment);
        }
    }
}

pub(super) fn read_components(bytes: &[u8], cursor: usize) -> InternalDecodedComponentsReturn {
    let presence = read_u8(bytes, cursor)?;
    match presence.value {
        COMPONENT_PRESENCE_ABSENT => Ok(DecodedComponentsField {
            components: None,
            next_cursor: presence.next_cursor,
        }),
        COMPONENT_PRESENCE_PRESENT => {
            let mldsa = read_fixed_64(bytes, presence.next_cursor)?;
            let p384 = read_fixed_64(bytes, mldsa.next_cursor)?;
            Ok(DecodedComponentsField {
                components: Some(CompositeComponentKeyCommitments {
                    mldsa_component_commitment: mldsa.bytes,
                    p384_component_commitment: p384.bytes,
                }),
                next_cursor: p384.next_cursor,
            })
        }
        _ => Err(SignatureDeclarationError::NonCanonicalProductEncoding),
    }
}

pub(super) fn replay_binding_encoded_len(binding: SignatureReplayBinding) -> usize {
    match binding {
        SignatureReplayBinding::LayerScopedNoCounter => 1,
        SignatureReplayBinding::ExplicitRotationCounter(_) => 9,
        SignatureReplayBinding::ExplicitIntentCounter(_)
        | SignatureReplayBinding::ExplicitVoucherIdentifier(_) => 10,
    }
}

pub(super) fn push_replay_binding(out: &mut Vec<u8>, binding: SignatureReplayBinding) {
    out.push(binding.kind().wire_code());
    match binding {
        SignatureReplayBinding::LayerScopedNoCounter => {}
        SignatureReplayBinding::ExplicitIntentCounter(nonce) => {
            out.push(nonce.replay_mode().wire_code());
            out.extend_from_slice(&nonce.counter().to_be_bytes());
        }
        SignatureReplayBinding::ExplicitVoucherIdentifier(nonce) => {
            out.push(nonce.replay_mode().wire_code());
            out.extend_from_slice(&nonce.nonce().to_be_bytes());
        }
        SignatureReplayBinding::ExplicitRotationCounter(counter) => {
            out.extend_from_slice(&counter.to_be_bytes());
        }
    }
}

pub(super) fn read_replay_binding(bytes: &[u8], cursor: usize) -> InternalDecodedReplayReturn {
    let kind_field = read_u8(bytes, cursor)?;
    let kind = SignatureReplayBindingKind::try_from_wire_code(kind_field.value)?;
    match kind {
        SignatureReplayBindingKind::LayerScopedNoCounter => Ok(DecodedReplayBinding {
            binding: SignatureReplayBinding::LayerScopedNoCounter,
            next_cursor: kind_field.next_cursor,
        }),
        SignatureReplayBindingKind::ExplicitIntentCounter => {
            let mode_field = read_u8(bytes, kind_field.next_cursor)?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(mode_field.value)
                .map_err(SignatureDeclarationError::KeyCommitment)?;
            let counter_field = read_u64_be(bytes, mode_field.next_cursor)?;
            let nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode,
                counter: counter_field.value,
            })
            .map_err(SignatureDeclarationError::IntentAndVoucherForms)?;
            Ok(DecodedReplayBinding {
                binding: SignatureReplayBinding::ExplicitIntentCounter(nonce),
                next_cursor: counter_field.next_cursor,
            })
        }
        SignatureReplayBindingKind::ExplicitVoucherIdentifier => {
            let mode_field = read_u8(bytes, kind_field.next_cursor)?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(mode_field.value)
                .map_err(SignatureDeclarationError::KeyCommitment)?;
            let nonce_field = read_u64_be(bytes, mode_field.next_cursor)?;
            let nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                replay_mode,
                nonce: nonce_field.value,
            })
            .map_err(SignatureDeclarationError::IntentAndVoucherForms)?;
            Ok(DecodedReplayBinding {
                binding: SignatureReplayBinding::ExplicitVoucherIdentifier(nonce),
                next_cursor: nonce_field.next_cursor,
            })
        }
        SignatureReplayBindingKind::ExplicitRotationCounter => {
            let counter_field = read_u64_be(bytes, kind_field.next_cursor)?;
            Ok(DecodedReplayBinding {
                binding: SignatureReplayBinding::ExplicitRotationCounter(counter_field.value),
                next_cursor: counter_field.next_cursor,
            })
        }
    }
}

pub(super) fn frame_signing_digest_context(
    product_tag: u8,
    form_wire_code: u8,
    context: &[u8],
) -> InternalBytesReturn {
    if context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(SignatureDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let context_len_u32 = u32::try_from(context.len()).map_err(|_| {
        SignatureDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: context.len(),
            encoding_bytes: 0,
        }
    })?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context.len()))
        .ok_or(SignatureDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: context.len(),
            encoding_bytes: 0,
        })?;
    let mut framed = Vec::with_capacity(capacity);
    framed.push(product_tag);
    framed.push(form_wire_code);
    framed.extend_from_slice(&context_len_u32.to_le_bytes());
    framed.extend_from_slice(context);
    Ok(framed)
}

pub(super) fn compute_single_block_product_digest(
    product_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> SignatureProductKeyedDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(SignatureDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let overflow = || SignatureDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes: params.context.len(),
        encoding_bytes: encoding.len(),
    };
    let context_len_u32 = u32::try_from(params.context.len()).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding.len()).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(params.context.len()))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding.len()))
        .ok_or_else(overflow)?;
    let mut transcript = Vec::with_capacity(capacity);
    transcript.push(product_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoding);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: SIGNATURE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(SignatureDeclarationError::SecretWrapper)
}

pub(super) fn compute_chunked_message_digest(
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> SignatureProductKeyedDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(SignatureDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let overflow = || SignatureDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes: params.context.len(),
        encoding_bytes: encoding.len(),
    };
    let context_len_u32 = u32::try_from(params.context.len()).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding.len()).map_err(|_| overflow())?;
    let mut chain_acc = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    let mut chunk_count: u32 = 0;

    for chunk in encoding.chunks(MESSAGE_DIGEST_CHUNK_BYTES) {
        let chunk_len_u32 = u32::try_from(chunk.len()).map_err(|_| overflow())?;
        let chunk_capacity = PRODUCT_DIGEST_HEADER_BYTES
            .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
            .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
            .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
            .and_then(|n| n.checked_add(chunk.len()))
            .ok_or_else(overflow)?;
        let mut chunk_transcript = Vec::with_capacity(chunk_capacity);
        chunk_transcript.push(PRODUCT_TAG_MESSAGE_TRANSCRIPT);
        chunk_transcript.push(form_wire_code);
        chunk_transcript.extend_from_slice(&chunk_count.to_le_bytes());
        chunk_transcript.extend_from_slice(&chain_acc);
        chunk_transcript.extend_from_slice(&chunk_len_u32.to_le_bytes());
        chunk_transcript.extend_from_slice(chunk);
        chain_acc = fold_message_chunk(params.secret, params.digest_key, &chunk_transcript)?.bytes;
        chunk_count = chunk_count.checked_add(1).ok_or_else(overflow)?;
    }

    let final_capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(params.context.len()))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
        .ok_or_else(overflow)?;
    let mut final_transcript = Vec::with_capacity(final_capacity);
    final_transcript.push(PRODUCT_TAG_MESSAGE_TRANSCRIPT);
    final_transcript.push(form_wire_code);
    final_transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    final_transcript.extend_from_slice(params.context);
    final_transcript.extend_from_slice(&encoding_len_u32.to_le_bytes());
    final_transcript.extend_from_slice(&chunk_count.to_le_bytes());
    final_transcript.extend_from_slice(&chain_acc);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: SIGNATURE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
            context: &final_transcript,
        })
        .map_err(SignatureDeclarationError::SecretWrapper)
}

fn fold_message_chunk(
    secret: &SecretWrapper,
    digest_key: &[u8],
    chunk_transcript: &[u8],
) -> SignatureProductKeyedDigestReturn {
    secret
        .keyed_digest(KeyedDigestParams {
            digest_key,
            customization: SIGNATURE_DECLARATION_CHUNK_DIGEST_CUSTOMIZATION,
            context: chunk_transcript,
        })
        .map_err(SignatureDeclarationError::SecretWrapper)
}
