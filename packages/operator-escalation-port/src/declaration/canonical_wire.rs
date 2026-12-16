//! Checked little-endian canonical `V1` wire encoder/decoder and `NIST SP 800-185` `KMAC256` product transcript helper for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestParams};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};

#[cfg(test)]
use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, OPERATOR_ESCALATION_KEYED_DIGEST_CUSTOMIZATION,
    PRODUCT_DIGEST_HEADER_BYTES, PRODUCT_DIGEST_LENGTH_PREFIX_BYTES,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
#[cfg(not(test))]
use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    OPERATOR_ESCALATION_KEYED_DIGEST_CUSTOMIZATION, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use super::interface_error::{
    CheckedTranscriptDimensions, InternalBoolReturn, InternalFencingTokenReturn,
    InternalFingerprintReturn, InternalFixedBytesReturn, InternalSliceReturn,
    InternalStageKeyReturn, InternalStrReturn, InternalTranscriptDimensionsReturn,
    InternalU8Return, InternalU16Return, InternalU32Return, InternalU64Return, InternalUnitReturn,
    InternalUsizeReturn, OperatorEscalationDeclarationError,
};
use super::interface_products::OperatorEscalationKeyedDigestReturn;

pub(super) fn checked_frame_append(
    current_bytes: usize,
    added_bytes: usize,
    max_bytes: usize,
) -> InternalUsizeReturn {
    let next_bytes = current_bytes
        .checked_add(added_bytes)
        .ok_or(OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)?;
    let _ = u32::try_from(next_bytes)
        .map_err(|_| OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)?;
    if next_bytes > max_bytes {
        return Err(
            OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: next_bytes,
                max_bytes,
            },
        );
    }
    Ok(next_bytes)
}

#[cfg(test)]
pub(super) fn checked_alert_frame_append(
    current_bytes: usize,
    added_bytes: usize,
) -> InternalUsizeReturn {
    checked_frame_append(
        current_bytes,
        added_bytes,
        MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    )
}

pub(super) fn checked_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalTranscriptDimensionsReturn {
    let overflow = || OperatorEscalationDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding_bytes))
        .ok_or_else(overflow)?;
    Ok(CheckedTranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        capacity,
    })
}

pub(super) fn compute_operator_escalation_keyed_digest(
    product_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> OperatorEscalationKeyedDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(
            OperatorEscalationDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            },
        );
    }
    let dims = checked_transcript_dimensions(params.context.len(), encoding.len())?;
    let mut transcript = Vec::with_capacity(dims.capacity);
    transcript.push(product_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoding);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: OPERATOR_ESCALATION_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(OperatorEscalationDeclarationError::SecretWrapper)
}

pub(super) struct CanonicalFrameWriter {
    bytes: Vec<u8>,
    max_bytes: usize,
}

impl CanonicalFrameWriter {
    pub(super) fn new_with_ceiling(initial_capacity: usize, max_bytes: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(initial_capacity.min(max_bytes)),
            max_bytes,
        }
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub(super) fn push_byte(&mut self, value: u8) -> InternalUnitReturn {
        self.push_slice(&[value])
    }

    pub(super) fn push_slice(&mut self, slice: &[u8]) -> InternalUnitReturn {
        let _ = checked_frame_append(self.bytes.len(), slice.len(), self.max_bytes)?;
        self.bytes.extend_from_slice(slice);
        Ok(())
    }

    pub(super) fn push_u16_le(&mut self, value: u16) -> InternalUnitReturn {
        self.push_slice(&value.to_le_bytes())
    }

    pub(super) fn push_u32_le(&mut self, value: u32) -> InternalUnitReturn {
        self.push_slice(&value.to_le_bytes())
    }

    pub(super) fn push_u64_le(&mut self, value: u64) -> InternalUnitReturn {
        self.push_slice(&value.to_le_bytes())
    }

    pub(super) fn push_usize_as_u64_le(&mut self, value: usize) -> InternalUnitReturn {
        let u64_val = u64::try_from(value)
            .map_err(|_| OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)?;
        self.push_u64_le(u64_val)
    }

    pub(super) fn push_length_prefixed_str(&mut self, text: &str) -> InternalUnitReturn {
        let len_u32 = u32::try_from(text.len())
            .map_err(|_| OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)?;
        self.push_u32_le(len_u32)?;
        self.push_slice(text.as_bytes())
    }
}

pub(super) struct CanonicalFrameReader<'a> {
    remaining: &'a [u8],
}

impl<'a> CanonicalFrameReader<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    pub(super) fn read_slice(&mut self, expected_len: usize) -> InternalSliceReturn<'a> {
        if self.remaining.len() < expected_len {
            return Err(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: expected_len,
                    remaining_bytes: self.remaining.len(),
                },
            );
        }
        let (head, tail) = self.remaining.split_at(expected_len);
        self.remaining = tail;
        Ok(head)
    }

    pub(super) fn read_byte(&mut self) -> InternalU8Return {
        let slice = self.read_slice(1)?;
        slice.first().copied().ok_or(
            OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                expected_min_bytes: 1,
                remaining_bytes: 0,
            },
        )
    }

    pub(super) fn read_fixed<const N: usize>(&mut self) -> InternalFixedBytesReturn<N> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub(super) fn read_u16_le(&mut self) -> InternalU16Return {
        Ok(u16::from_le_bytes(self.read_fixed::<2>()?))
    }

    pub(super) fn read_u32_le(&mut self) -> InternalU32Return {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    pub(super) fn read_u64_le(&mut self) -> InternalU64Return {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    pub(super) fn read_u64_as_usize(&mut self) -> InternalUsizeReturn {
        let val = self.read_u64_le()?;
        usize::try_from(val)
            .map_err(|_| OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)
    }

    pub(super) fn read_option_flag(&mut self) -> InternalBoolReturn {
        match self.read_byte()? {
            0_u8 => Ok(false),
            1_u8 => Ok(true),
            tag_value => {
                Err(OperatorEscalationDeclarationError::MalformedCanonicalOptionTag { tag_value })
            }
        }
    }

    pub(super) fn read_length_prefixed_str(&mut self) -> InternalStrReturn<'a> {
        let len_u32 = self.read_u32_le()?;
        let byte_len = usize::try_from(len_u32)
            .map_err(|_| OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow)?;
        let raw = self.read_slice(byte_len)?;
        std::str::from_utf8(raw).map_err(|_| {
            OperatorEscalationDeclarationError::MalformedCanonicalUtf8 {
                byte_length: raw.len(),
            }
        })
    }

    pub(super) const fn ensure_eof(&self) -> InternalUnitReturn {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(OperatorEscalationDeclarationError::TrailingCanonicalBytes {
                trailing_bytes: self.remaining.len(),
            })
        }
    }
}

pub(super) fn write_stage_key(
    writer: &mut CanonicalFrameWriter,
    key: &StageIdempotencyKey,
) -> InternalUnitReturn {
    writer.push_byte(key.scope_kind().tag())?;
    writer.push_slice(key.correlation_id())?;
    writer.push_slice(key.stage_identity_digest())?;
    writer.push_u64_le(key.issued_at_unix_millis())
}

pub(super) fn read_stage_key(reader: &mut CanonicalFrameReader<'_>) -> InternalStageKeyReturn {
    let scope_kind = IdempotencyScopeKind::from_tag(reader.read_byte()?)
        .map_err(OperatorEscalationDeclarationError::IdempotencyPrimitive)?;
    let correlation_id = reader.read_fixed::<CORRELATION_ID_BYTE_LENGTH>()?;
    let stage_identity_digest = reader.read_fixed::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>()?;
    let issued_at_unix_millis = reader.read_u64_le()?;
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(OperatorEscalationDeclarationError::IdempotencyPrimitive)
}

pub(super) fn write_fencing_token(
    writer: &mut CanonicalFrameWriter,
    token: FencingToken,
) -> InternalUnitReturn {
    writer.push_u64_le(token.sequence())
}

pub(super) fn read_fencing_token(
    reader: &mut CanonicalFrameReader<'_>,
) -> InternalFencingTokenReturn {
    let sequence = reader.read_u64_le()?;
    FencingToken::try_new(FencingTokenConstructorParams { sequence })
        .map_err(OperatorEscalationDeclarationError::IdempotencyPrimitive)
}

pub(super) fn write_input_fingerprint(
    writer: &mut CanonicalFrameWriter,
    fingerprint: &InputFingerprint,
) -> InternalUnitReturn {
    writer.push_slice(fingerprint.as_bytes())
}

pub(super) fn read_input_fingerprint(
    reader: &mut CanonicalFrameReader<'_>,
) -> InternalFingerprintReturn {
    let bytes = reader.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
    InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest { bytes },
    })
    .map_err(OperatorEscalationDeclarationError::IdempotencyPrimitive)
}
