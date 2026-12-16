//! Domain-separated `NIST SP 800-185` `KMAC256` chunk-folded keyed-digest computation and `CipherDeclarationError` `Display` and `std::error::Error` implementations (`CR-01`).

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    CIPHER_DECLARATION_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    CIPHER_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, CIPHER_DIGEST_HEADER_BYTES,
    CIPHER_DIGEST_LENGTH_PREFIX_BYTES, CipherDeclarationError, CipherKeyedDigestReturn,
    CipherPublicKeyedDigestParams, CipherSingleUseKeyedDigestParams,
    MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES,
};
use super::interface_products::{
    InternalPublicChunkDimensionsReturn, InternalPublicTranscriptDimensionsReturn,
    InternalSingleUseTranscriptDimensionsReturn, PublicDigestChunkDimensions,
    PublicDigestTranscriptDimensions, SingleUseDigestTranscriptDimensions,
};

/// Domain-separation product tag for [`super::CipherIvProduct`] keyed digests (`1_u8`).
pub(super) const PRODUCT_TAG_CIPHER_IV: u8 = 1;

/// Domain-separation product tag for [`super::CipherSliceProduct`] keyed digests (`2_u8`).
pub(super) const PRODUCT_TAG_CIPHER_SLICE: u8 = 2;

/// Domain-separation product tag for [`super::SingleUseCipherIvProduct`] keyed digests (`3_u8`).
pub(super) const PRODUCT_TAG_SINGLE_USE_CIPHER_IV: u8 = 3;

fn checked_public_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalPublicTranscriptDimensionsReturn {
    let overflow = || CipherDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let outer_transcript_capacity = CIPHER_DIGEST_HEADER_BYTES
        .checked_add(CIPHER_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(CIPHER_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
        .ok_or_else(overflow)?;
    Ok(PublicDigestTranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        outer_transcript_capacity,
    })
}

fn checked_public_chunk_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
    chunk_index: usize,
    chunk_bytes: usize,
) -> InternalPublicChunkDimensionsReturn {
    let overflow = || CipherDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let chunk_index_u32 = u32::try_from(chunk_index).map_err(|_| overflow())?;
    let chunk_capacity = CIPHER_DIGEST_LENGTH_PREFIX_BYTES
        .checked_add(CIPHER_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
        .and_then(|n| n.checked_add(chunk_bytes))
        .ok_or_else(overflow)?;
    Ok(PublicDigestChunkDimensions {
        chunk_index_u32,
        chunk_capacity,
    })
}

fn checked_single_use_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalSingleUseTranscriptDimensionsReturn {
    let overflow = || CipherDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let _encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let transcript_capacity = CIPHER_DIGEST_HEADER_BYTES
        .checked_add(CIPHER_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .ok_or_else(overflow)?;
    Ok(SingleUseDigestTranscriptDimensions {
        context_len_u32,
        transcript_capacity,
    })
}

/// Folds `encoding` in `32_768`-byte chunks and computes a domain-separated `64`-byte `KMAC256` digest via `params.secret`.
pub(super) fn compute_cipher_public_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: CipherPublicKeyedDigestParams<'_>,
) -> CipherKeyedDigestReturn {
    if params.context.len() > MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES {
        return Err(CipherDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_public_transcript_dimensions(params.context.len(), encoding.len())?;
    let mut prev_digest = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (chunk_index, chunk) in encoding
        .chunks(MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES)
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
                customization: CIPHER_DECLARATION_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                context: &chunk_ctx,
            })
            .map_err(CipherDeclarationError::SecretWrapper)?;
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
            customization: CIPHER_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CipherDeclarationError::SecretWrapper)
}

/// Computes a borrow-only domain-separated `64`-byte `KMAC256` digest over `wrapper` without consuming it.
pub(super) fn compute_cipher_single_use_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SingleUseWrapper,
    params: CipherSingleUseKeyedDigestParams<'_>,
) -> CipherKeyedDigestReturn {
    if params.context.len() > MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES {
        return Err(CipherDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_single_use_transcript_dimensions(
        params.context.len(),
        wrapper.form_descriptor().declared_byte_length(),
    )?;
    let mut transcript = Vec::with_capacity(dims.transcript_capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CIPHER_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CipherDeclarationError::SingleUseWrapper)
}

impl Display for CipherDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper error: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
            Self::PieceGeometry(err) => write!(f, "piece geometry error: {err}"),
            Self::CapsuleAndKeyForms(err) => write!(f, "capsule and key forms error: {err}"),
            Self::CompatibilitySuite(err) => write!(f, "compatibility suite error: {err}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code: {wire_code:#04x}", domain.name())
            }
            Self::EmptyProductEncoding => f.write_str("cipher product encoding is empty (0 bytes)"),
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported cipher product encoding version: {wire_code:#04x}"
                )
            }
            Self::TruncatedProductEncoding {
                min_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated cipher product encoding ({actual_bytes}B < minimum {min_bytes}B)"
            ),
            Self::ProductEncodingExceedsMaximum {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "cipher product encoding exceeds ceiling ({actual_bytes}B > maximum {max_bytes}B)"
            ),
            Self::InvalidProductEncodingLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid cipher product encoding length (expected {expected_bytes}B, got {actual_bytes}B)"
            ),
            Self::NonCanonicalBooleanFlag { wire_byte } => {
                write!(f, "non-canonical boolean wire flag: {wire_byte:#04x}")
            }
            Self::IvFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "cipher iv form mismatch (expected {}, got {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IvSlotFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "cipher iv slot form mismatch (expected {}, got {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::KeySlotFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "cipher key slot form mismatch (expected {}, got {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SliceFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "cipher slice form mismatch (expected {}, got {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SlicePayloadKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "cipher slice payload kind mismatch (expected {}, got {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "counter layout mismatch (expected {}, got {})",
                expected_layout.name(),
                actual_layout.name()
            ),
            Self::IvCustodyModeMismatch {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "iv custody mode mismatch (expected {}, got {})",
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::OperationDisallowsIvCustodyMode {
                operation,
                custody_mode,
            } => write!(
                f,
                "cipher operation {} disallows iv custody mode {}",
                operation.name(),
                custody_mode.name()
            ),
            Self::KeyCustodyModeMismatch {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "key custody mode mismatch (expected {}, got {})",
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::EmptySlicePayload => {
                f.write_str("cipher slice payload cannot be empty (0 bytes)")
            }
            Self::SliceLengthExceedsMaximum {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "cipher slice payload length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::GroupIndexOutOfRange {
                group_index,
                group_count,
            } => write!(
                f,
                "piece-group index {group_index} out of range for group_count {group_count}"
            ),
            Self::GroupOffsetNotBlockAligned {
                block_bytes,
                group_byte_offset,
            } => write!(
                f,
                "group byte offset {group_byte_offset} is not {block_bytes}-byte block aligned"
            ),
            Self::NonTerminalSliceNotBlockAligned {
                block_bytes,
                slice_byte_length,
            } => write!(
                f,
                "non-terminal slice byte length {slice_byte_length} is not {block_bytes}-byte block aligned"
            ),
            Self::GroupCounterOffsetMismatch {
                group_index,
                group_byte_offset,
                starting_block_index,
            } => write!(
                f,
                "group {group_index} byte offset {group_byte_offset} disagrees with starting block index {starting_block_index}"
            ),
            Self::SliceExceedsGroupBounds {
                group_index,
                group_byte_length,
                group_byte_offset,
                slice_byte_length,
            } => write!(
                f,
                "slice ({group_byte_offset} + {slice_byte_length}) exceeds group {group_index} byte length {group_byte_length}"
            ),
            Self::ArithmeticOverflow => {
                f.write_str("checked integer arithmetic or width conversion overflowed")
            }
            Self::CounterBlockOverflow {
                counter_layout,
                starting_block_index,
                block_count,
            } => write!(
                f,
                "counter block overflow under {} from block {starting_block_index} across {block_count} blocks",
                counter_layout.name()
            ),
            Self::ExtentExceedsMaxAddressableBytes {
                counter_layout,
                max_addressable_bytes,
                actual_end_byte,
            } => write!(
                f,
                "slice end byte {actual_end_byte} exceeds {} ceiling {max_addressable_bytes}",
                counter_layout.name()
            ),
            Self::BlockOffsetOutOfRange {
                block_offset,
                block_count,
            } => write!(
                f,
                "block offset {block_offset} out of range for window of {block_count} blocks"
            ),
            Self::SliceWindowMismatch {
                expected_starting_block_index,
                actual_starting_block_index,
                expected_byte_length,
                actual_byte_length,
                expected_is_final,
                actual_is_final,
            } => write!(
                f,
                "slice disagrees with counter window (block {actual_starting_block_index} vs {expected_starting_block_index}, len {actual_byte_length} vs {expected_byte_length}, final {actual_is_final} vs {expected_is_final})"
            ),
            Self::InvalidMemberDeclaration { reason } => {
                write!(f, "invalid cipher member declaration: {}", reason.name())
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "digest context length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "digest transcript sizing overflowed (context={context_bytes}B, encoding={encoding_bytes}B)"
            ),
        }
    }
}

impl Error for CipherDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::PieceGeometry(err) => Some(err),
            Self::CapsuleAndKeyForms(err) => Some(err),
            Self::CompatibilitySuite(err) => Some(err),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::TruncatedProductEncoding { .. }
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::InvalidProductEncodingLength { .. }
            | Self::NonCanonicalBooleanFlag { .. }
            | Self::IvFormMismatch { .. }
            | Self::IvSlotFormMismatch { .. }
            | Self::KeySlotFormMismatch { .. }
            | Self::SliceFormMismatch { .. }
            | Self::SlicePayloadKindMismatch { .. }
            | Self::CounterLayoutMismatch { .. }
            | Self::IvCustodyModeMismatch { .. }
            | Self::OperationDisallowsIvCustodyMode { .. }
            | Self::KeyCustodyModeMismatch { .. }
            | Self::EmptySlicePayload
            | Self::SliceLengthExceedsMaximum { .. }
            | Self::GroupIndexOutOfRange { .. }
            | Self::GroupOffsetNotBlockAligned { .. }
            | Self::NonTerminalSliceNotBlockAligned { .. }
            | Self::GroupCounterOffsetMismatch { .. }
            | Self::SliceExceedsGroupBounds { .. }
            | Self::ArithmeticOverflow
            | Self::CounterBlockOverflow { .. }
            | Self::ExtentExceedsMaxAddressableBytes { .. }
            | Self::BlockOffsetOutOfRange { .. }
            | Self::SliceWindowMismatch { .. }
            | Self::InvalidMemberDeclaration { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. } => None,
        }
    }
}
