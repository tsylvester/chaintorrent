//! Owned [`super::IpcFrameEnvelopeProduct`] form encoder, pre-parse bounded raw decoder, receipt decoder, `InputFingerprint` delegator, and form-descriptor-only `Debug`.

use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, CompositeInputFingerprintParams, IdempotencyScopeKind,
    InputFingerprint, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};

use super::interface::{
    IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES, IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES,
    IPC_FRAME_FINGERPRINT_CUSTOMIZATION, IpcCallerAuthorityTier, IpcDeclarationDomain,
    IpcDeclarationError, IpcEncodingVersion, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeDecodeReceiptReturn, IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct,
    IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeTryNewReturn, IpcFrameEnvelopeView,
    IpcFrameFingerprintParams, IpcInputFingerprintReturn, IpcOperationIdentifier,
    MAX_IPC_PAYLOAD_BODY_BYTES, PreParseFrameSizeCheckParams, RawIpcFrameEnvelopeDecodeParams,
};
use super::wire_helpers::{
    parse_bool_flag, read_byte_at, read_fixed_array, read_slice_at, read_u32_le_at, read_u64_le_at,
};

impl IpcFrameEnvelopeProduct {
    /// Validates form, authority tier, correlation ID, idempotency-key policy/binding, and pre-parse size bounds before encoding canonical `V1` bytes.
    pub fn try_new(params: IpcFrameEnvelopeConstructorParams) -> IpcFrameEnvelopeTryNewReturn {
        let validated_form = params.form_descriptor.validate()?;
        if params.view.direction != validated_form.direction() {
            return Err(IpcDeclarationError::FrameDirectionMismatch {
                expected: validated_form.direction(),
                actual: params.view.direction,
            });
        }
        let required_tier = params.view.operation.required_authority_tier();
        if !validated_form
            .authority_tier()
            .satisfies_required_tier(required_tier)
        {
            return Err(IpcDeclarationError::OperationExceedsAuthorityTier {
                operation: params.view.operation,
                required_tier,
                actual_tier: validated_form.authority_tier(),
            });
        }
        if params.view.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(IpcDeclarationError::ZeroCorrelationId);
        }
        if params.view.operation.is_mutating() != validated_form.requires_idempotency_key() {
            return Err(IpcDeclarationError::IdempotencyKeyPolicyMismatch {
                operation: params.view.operation,
                form_requires_key: validated_form.requires_idempotency_key(),
            });
        }
        match (
            validated_form.requires_idempotency_key(),
            &params.view.idempotency_key,
        ) {
            (true, None) => {
                return Err(
                    IpcDeclarationError::MissingIdempotencyKeyForMutatingOperation {
                        operation: params.view.operation,
                    },
                );
            }
            (false, Some(_)) => {
                return Err(
                    IpcDeclarationError::UnexpectedIdempotencyKeyForReadOnlyOperation {
                        operation: params.view.operation,
                    },
                );
            }
            (true, Some(key)) => {
                if key.correlation_id() != &params.view.correlation_id {
                    return Err(IpcDeclarationError::IdempotencyKeyCorrelationMismatch);
                }
            }
            (false, None) => {}
        }
        if params.view.payload_body.len() > MAX_IPC_PAYLOAD_BODY_BYTES {
            return Err(IpcDeclarationError::PayloadBodyExceedsCeiling {
                actual_bytes: params.view.payload_body.len(),
                max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
            });
        }

        let header_width = if params.view.idempotency_key.is_some() {
            IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES
        } else {
            IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES
        };
        let total_len = header_width
            .checked_add(params.view.payload_body.len())
            .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
        let total_u32 =
            u32::try_from(total_len).map_err(|_| IpcDeclarationError::ArithmeticOverflow)?;
        let _ = validated_form.frame_bound().check_pre_parse_frame_size(
            PreParseFrameSizeCheckParams {
                direction: validated_form.direction(),
                declared_frame_bytes: total_u32,
            },
        )?;
        let payload_len_u32 = u32::try_from(params.view.payload_body.len())
            .map_err(|_| IpcDeclarationError::ArithmeticOverflow)?;

        let mut encoding = Vec::with_capacity(total_len);
        encoding.push(IpcEncodingVersion::V1.wire_code());
        encoding.push(params.view.direction.wire_code());
        encoding.push(validated_form.authority_tier().wire_code());
        encoding.push(params.view.operation.wire_code());
        encoding.extend_from_slice(&params.view.correlation_id);
        if let Some(key) = params.view.idempotency_key {
            encoding.push(1_u8);
            encoding.push(key.scope_kind().tag());
            encoding.extend_from_slice(key.correlation_id());
            encoding.extend_from_slice(key.stage_identity_digest());
            encoding.extend_from_slice(&key.issued_at_unix_millis().to_le_bytes());
        } else {
            encoding.push(0_u8);
        }
        encoding.extend_from_slice(&payload_len_u32.to_le_bytes());
        encoding.extend_from_slice(&params.view.payload_body);

        Ok(Self {
            form_descriptor: validated_form,
            encoding,
        })
    }

    /// Returns the closed [`IpcFrameEnvelopeFormDescriptor`] without exposing private encoding bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> IpcFrameEnvelopeFormDescriptor {
        self.form_descriptor
    }

    /// Returns the exact byte length of the sealed `V1` canonical frame encoding.
    #[must_use]
    pub const fn encoded_byte_length(&self) -> usize {
        self.encoding.len()
    }

    /// Receipt-decoder conformance check verifying `self.form_descriptor == params.accepted_form` strictly before decoding bytes.
    pub fn decode_receipt(
        &self,
        params: IpcFrameEnvelopeReceiptParams,
    ) -> IpcFrameEnvelopeDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IpcDeclarationError::ReceiptFormMismatch {
                domain: IpcDeclarationDomain::FrameEnvelopeForm,
            });
        }
        Self::decode_raw_bytes(RawIpcFrameEnvelopeDecodeParams {
            accepted_form: params.accepted_form,
            raw_bytes: &self.encoding,
        })
    }

    /// Untrusted wire-intake decoder enforcing the pre-parse frame size bound strictly before inspecting version tags or payload bytes (`XA-01`).
    pub fn decode_raw_bytes(
        params: RawIpcFrameEnvelopeDecodeParams<'_>,
    ) -> IpcFrameEnvelopeDecodeReceiptReturn {
        let validated_form = params.accepted_form.validate()?;
        if params.raw_bytes.is_empty() {
            return Err(IpcDeclarationError::EmptyEncodedBytes);
        }
        let total_u32 = u32::try_from(params.raw_bytes.len())
            .map_err(|_| IpcDeclarationError::ArithmeticOverflow)?;
        let _ = validated_form.frame_bound().check_pre_parse_frame_size(
            PreParseFrameSizeCheckParams {
                direction: validated_form.direction(),
                declared_frame_bytes: total_u32,
            },
        )?;

        let version_tag = read_byte_at(params.raw_bytes, 0)?;
        let version = IpcEncodingVersion::try_from_wire_code(version_tag)
            .map_err(|_| IpcDeclarationError::UnsupportedEncodingVersion { version_tag })?;
        match version {
            IpcEncodingVersion::V1 => {}
        }
        if params.raw_bytes.len() < IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES {
            return Err(IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES,
                actual_bytes: params.raw_bytes.len(),
            });
        }

        let direction = IpcFrameDirection::try_from_wire_code(read_byte_at(params.raw_bytes, 1)?)?;
        if direction != validated_form.direction() {
            return Err(IpcDeclarationError::FrameDirectionMismatch {
                expected: validated_form.direction(),
                actual: direction,
            });
        }
        let encoded_tier =
            IpcCallerAuthorityTier::try_from_wire_code(read_byte_at(params.raw_bytes, 2)?)?;
        if encoded_tier != validated_form.authority_tier() {
            return Err(IpcDeclarationError::ReceiptFormMismatch {
                domain: IpcDeclarationDomain::FrameEnvelopeForm,
            });
        }
        let operation =
            IpcOperationIdentifier::try_from_wire_code(read_byte_at(params.raw_bytes, 3)?)?;
        let required_tier = operation.required_authority_tier();
        if !validated_form
            .authority_tier()
            .satisfies_required_tier(required_tier)
        {
            return Err(IpcDeclarationError::OperationExceedsAuthorityTier {
                operation,
                required_tier,
                actual_tier: validated_form.authority_tier(),
            });
        }

        let decoded_corr = read_fixed_array::<CORRELATION_ID_BYTE_LENGTH>(params.raw_bytes, 4)?;
        let correlation_id = decoded_corr.bytes;
        if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(IpcDeclarationError::ZeroCorrelationId);
        }
        if operation.is_mutating() != validated_form.requires_idempotency_key() {
            return Err(IpcDeclarationError::IdempotencyKeyPolicyMismatch {
                operation,
                form_requires_key: validated_form.requires_idempotency_key(),
            });
        }

        let has_key = parse_bool_flag(read_byte_at(params.raw_bytes, decoded_corr.next_offset)?)?;
        let after_flag = decoded_corr
            .next_offset
            .checked_add(1)
            .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
        if has_key != validated_form.requires_idempotency_key() {
            if validated_form.requires_idempotency_key() {
                return Err(
                    IpcDeclarationError::MissingIdempotencyKeyForMutatingOperation { operation },
                );
            }
            return Err(
                IpcDeclarationError::UnexpectedIdempotencyKeyForReadOnlyOperation { operation },
            );
        }

        let (idempotency_key, payload_len_offset, header_width) = if has_key {
            if params.raw_bytes.len() < IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES {
                return Err(IpcDeclarationError::TruncatedEncoding {
                    expected_min_bytes: IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES,
                    actual_bytes: params.raw_bytes.len(),
                });
            }
            let scope_tag = read_byte_at(params.raw_bytes, after_flag)?;
            let scope_kind = IdempotencyScopeKind::from_tag(scope_tag)
                .map_err(IpcDeclarationError::IdempotencyPrimitive)?;
            let after_scope = after_flag
                .checked_add(1)
                .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
            let decoded_key_corr =
                read_fixed_array::<CORRELATION_ID_BYTE_LENGTH>(params.raw_bytes, after_scope)?;
            let decoded_stage_digest = read_fixed_array::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(
                params.raw_bytes,
                decoded_key_corr.next_offset,
            )?;
            let decoded_issued =
                read_u64_le_at(params.raw_bytes, decoded_stage_digest.next_offset)?;
            let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                scope_kind,
                correlation_id: decoded_key_corr.bytes,
                stage_identity_digest: decoded_stage_digest.bytes,
                issued_at_unix_millis: decoded_issued.value,
            })
            .map_err(IpcDeclarationError::IdempotencyPrimitive)?;
            if key.correlation_id() != &correlation_id {
                return Err(IpcDeclarationError::IdempotencyKeyCorrelationMismatch);
            }
            (
                Some(key),
                decoded_issued.next_offset,
                IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES,
            )
        } else {
            (None, after_flag, IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES)
        };

        let decoded_payload_len = read_u32_le_at(params.raw_bytes, payload_len_offset)?;
        let payload_len = usize::try_from(decoded_payload_len.value)
            .map_err(|_| IpcDeclarationError::ArithmeticOverflow)?;
        if payload_len > MAX_IPC_PAYLOAD_BODY_BYTES {
            return Err(IpcDeclarationError::PayloadBodyExceedsCeiling {
                actual_bytes: payload_len,
                max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
            });
        }
        let expected_total = header_width
            .checked_add(payload_len)
            .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
        if params.raw_bytes.len() < expected_total {
            return Err(IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: expected_total,
                actual_bytes: params.raw_bytes.len(),
            });
        }
        if params.raw_bytes.len() > expected_total {
            return Err(IpcDeclarationError::TrailingBytes {
                expected_bytes: expected_total,
                actual_bytes: params.raw_bytes.len(),
            });
        }
        let decoded_body = read_slice_at(
            params.raw_bytes,
            decoded_payload_len.next_offset,
            payload_len,
        )?;
        Ok(IpcFrameEnvelopeView {
            direction,
            operation,
            correlation_id,
            idempotency_key,
            payload_body: decoded_body.slice.to_vec(),
        })
    }

    /// Delegates directly to [`InputFingerprint::from_components`] under `IPC_FRAME_FINGERPRINT_CUSTOMIZATION` with zero intermediate copy.
    pub fn input_fingerprint(
        &self,
        params: IpcFrameFingerprintParams<'_>,
    ) -> IpcInputFingerprintReturn {
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: IPC_FRAME_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &self.encoding,
            secret_digests: params.secret_digests,
        })
        .map_err(IpcDeclarationError::IdempotencyPrimitive)
    }
}

impl Debug for IpcFrameEnvelopeProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcFrameEnvelopeProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}
