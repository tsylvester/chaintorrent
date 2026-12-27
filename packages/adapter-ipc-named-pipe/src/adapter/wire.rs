//! Untrusted named-pipe wire frame validation, canonical [`canonical_codec::field_frame`] encoding, and pre-parse bounded decoding (`XA-01@v2`, `XA-09@v2`).

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use ipc_port::declaration::{
    IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES, IPC_FRAME_LENGTH_PREFIX_BYTES,
    IpcCallerAuthorityTier, IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcOperationIdentifier, MAX_IPC_PAYLOAD_BODY_BYTES, PreParseFrameSizeCheckParams,
};
use ipc_port::error::IpcUnconsumedInputs;

use crate::error::{NamedPipeIpcError, NamedPipeIpcErrorCause, NamedPipeIpcErrorConstructorParams};

use super::interface::{
    DecodeNamedPipeWireFrameDeps, DecodeNamedPipeWireFrameParams, EncodeNamedPipeWireFrameDeps,
    EncodeNamedPipeWireFrameParams, NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX, NamedPipeWireFrame,
    NamedPipeWireFrameConstructorParams, NamedPipeWireFrameDecodeReturn,
    NamedPipeWireFrameEncodeReturn, NamedPipeWireFrameReturn,
};

const WIRE_HEADER_BYTES: usize = 4 + IPC_FRAME_LENGTH_PREFIX_BYTES;

fn frame_boundary_error(
    direction: IpcFrameDirection,
    detail: IpcDeclarationError,
) -> NamedPipeIpcError {
    NamedPipeIpcError::new(NamedPipeIpcErrorConstructorParams {
        cause: NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation { direction, detail },
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    })
}

fn map_codec_error(
    direction: IpcFrameDirection,
    err: CanonicalCodecError,
    actual_bytes: usize,
) -> NamedPipeIpcError {
    let detail = match err {
        CanonicalCodecError::EncodedFrameExceedsLimit {
            max_encoded_bytes,
            actual_bytes: actual,
        } => {
            let actual_u32 = u32::try_from(actual).unwrap_or(u32::MAX);
            let max_u32 = u32::try_from(max_encoded_bytes).unwrap_or(u32::MAX);
            IpcDeclarationError::FrameSizeExceedsPreParseBound {
                direction,
                actual_bytes: actual_u32,
                max_bound_bytes: max_u32,
            }
        }
        CanonicalCodecError::TrailingBytes { trailing_bytes } => {
            let expected = actual_bytes.saturating_sub(trailing_bytes);
            IpcDeclarationError::TrailingBytes {
                expected_bytes: expected,
                actual_bytes,
            }
        }
        CanonicalCodecError::TruncatedHeader { needed_bytes, .. }
        | CanonicalCodecError::TruncatedField { needed_bytes, .. } => {
            IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: needed_bytes,
                actual_bytes,
            }
        }
        CanonicalCodecError::UnknownFieldKindName { .. }
        | CanonicalCodecError::SchemaFieldCountOutOfBounds { .. }
        | CanonicalCodecError::SchemaByteLimitOutOfBounds { .. }
        | CanonicalCodecError::SchemaDescriptorBounds { .. }
        | CanonicalCodecError::FrameFieldCountOutOfBounds { .. }
        | CanonicalCodecError::FrameFieldBytesExceedMax { .. }
        | CanonicalCodecError::FieldCountMismatch { .. }
        | CanonicalCodecError::FieldKindMismatch { .. }
        | CanonicalCodecError::FieldLengthOutOfBounds { .. }
        | CanonicalCodecError::UnknownFieldTag { .. }
        | CanonicalCodecError::NonCanonicalEncoding { .. } => {
            IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: WIRE_HEADER_BYTES,
                actual_bytes,
            }
        }
    };
    frame_boundary_error(direction, detail)
}

fn build_wire_frame_schema(
    direction: IpcFrameDirection,
    max_encoded_bytes: usize,
) -> Result<FieldFrameSchema, NamedPipeIpcError> {
    let descriptors = vec![
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes32,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 0,
            max_bytes: IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES,
        }),
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 0,
            max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
        }),
    ];
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(|err| map_codec_error(direction, err, max_encoded_bytes))
}

fn bound_ceiling_for_direction(
    direction: IpcFrameDirection,
    frame_bound: IpcFrameBoundFormDescriptor,
) -> usize {
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes,
        max_outbound_frame_bytes,
        ..
    } = frame_bound;
    let bound_u32 = match direction {
        IpcFrameDirection::Inbound => max_inbound_frame_bytes,
        IpcFrameDirection::Outbound => max_outbound_frame_bytes,
    };
    usize::try_from(bound_u32).unwrap_or(usize::MAX)
}

impl NamedPipeWireFrame {
    /// Validates and constructs a [`NamedPipeWireFrame`] fail-closed (`XA-01@v2`, `XA-09@v2`).
    pub fn try_new(params: NamedPipeWireFrameConstructorParams) -> NamedPipeWireFrameReturn {
        let direction = params.direction;
        if params.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(frame_boundary_error(
                direction,
                IpcDeclarationError::ZeroCorrelationId,
            ));
        }
        if params.payload_body.len() > MAX_IPC_PAYLOAD_BODY_BYTES {
            return Err(frame_boundary_error(
                direction,
                IpcDeclarationError::PayloadBodyExceedsCeiling {
                    actual_bytes: params.payload_body.len(),
                    max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
                },
            ));
        }
        let required_tier = params.operation.required_authority_tier();
        if !params.authority_tier.satisfies_required_tier(required_tier) {
            return Err(frame_boundary_error(
                direction,
                IpcDeclarationError::OperationExceedsAuthorityTier {
                    operation: params.operation,
                    required_tier,
                    actual_tier: params.authority_tier,
                },
            ));
        }
        if params.operation.is_mutating() {
            match &params.idempotency_key_bytes {
                None => {
                    return Err(frame_boundary_error(
                        direction,
                        IpcDeclarationError::MissingIdempotencyKeyForMutatingOperation {
                            operation: params.operation,
                        },
                    ));
                }
                Some(bytes) if bytes.len() < IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES => {
                    return Err(frame_boundary_error(
                        direction,
                        IpcDeclarationError::TruncatedEncoding {
                            expected_min_bytes: IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES,
                            actual_bytes: bytes.len(),
                        },
                    ));
                }
                Some(bytes) if bytes.len() > IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES => {
                    return Err(frame_boundary_error(
                        direction,
                        IpcDeclarationError::TrailingBytes {
                            expected_bytes: IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES,
                            actual_bytes: bytes.len(),
                        },
                    ));
                }
                Some(_) => {}
            }
        } else if params.idempotency_key_bytes.is_some() {
            let detail = if params.authority_tier == IpcCallerAuthorityTier::AnyLocalCaller {
                IpcDeclarationError::IdempotencyKeyNotPermittedForAnyLocalCaller
            } else {
                IpcDeclarationError::UnexpectedIdempotencyKeyForReadOnlyOperation {
                    operation: params.operation,
                }
            };
            return Err(frame_boundary_error(direction, detail));
        }

        Ok(Self {
            direction,
            authority_tier: params.authority_tier,
            operation: params.operation,
            correlation_id: params.correlation_id,
            idempotency_key_bytes: params.idempotency_key_bytes,
            payload_body: params.payload_body,
        })
    }

    /// Returns the validated frame direction (`Inbound` or `Outbound`).
    #[must_use]
    pub const fn direction(&self) -> IpcFrameDirection {
        self.direction
    }

    /// Returns the validated caller authority tier.
    #[must_use]
    pub const fn authority_tier(&self) -> IpcCallerAuthorityTier {
        self.authority_tier
    }

    /// Returns the validated local IPC operation identifier.
    #[must_use]
    pub const fn operation(&self) -> IpcOperationIdentifier {
        self.operation
    }

    /// Borrows the validated non-zero `32`-byte correlation identifier.
    #[must_use]
    pub const fn correlation_id(&self) -> &[u8; CORRELATION_ID_BYTE_LENGTH] {
        &self.correlation_id
    }

    /// Borrows the optional `105`-byte canonical `StageIdempotencyKey` block.
    #[must_use]
    pub fn idempotency_key_bytes(&self) -> Option<&[u8]> {
        self.idempotency_key_bytes.as_deref()
    }

    /// Borrows the validated opaque payload body slice.
    #[must_use]
    pub fn payload_body(&self) -> &[u8] {
        &self.payload_body
    }
}

/// Encodes a validated [`NamedPipeWireFrame`] through [`canonical_codec::field_frame::FieldFrameCodec`] and prepends `CTNP` magic plus big-endian `u32` body length (`XA-01@v2`).
pub fn encode_named_pipe_wire_frame(
    deps: &EncodeNamedPipeWireFrameDeps,
    params: EncodeNamedPipeWireFrameParams,
    payload: &NamedPipeWireFrame,
) -> NamedPipeWireFrameEncodeReturn {
    let EncodeNamedPipeWireFrameDeps {} = deps;
    let direction = payload.direction();
    params
        .frame_bound
        .validate()
        .map_err(|detail| frame_boundary_error(direction, detail))?;

    let ceiling_bytes = bound_ceiling_for_direction(direction, params.frame_bound);
    let schema = build_wire_frame_schema(direction, ceiling_bytes)?;
    let key_bytes = payload
        .idempotency_key_bytes()
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![
            FieldValue::Uint8(direction.wire_code()),
            FieldValue::Uint8(payload.authority_tier().wire_code()),
            FieldValue::Uint8(payload.operation().wire_code()),
            FieldValue::Bytes32(*payload.correlation_id()),
            FieldValue::Bytes(key_bytes),
            FieldValue::Bytes(payload.payload_body().to_vec()),
        ],
    })
    .map_err(|err| map_codec_error(direction, err, payload.payload_body().len()))?;

    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
    let encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(|err| map_codec_error(direction, err, payload.payload_body().len()))?;

    let body_len_u32 = u32::try_from(encoded.bytes.len())
        .map_err(|_| frame_boundary_error(direction, IpcDeclarationError::ArithmeticOverflow))?;
    params
        .frame_bound
        .check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
            direction,
            declared_frame_bytes: body_len_u32,
        })
        .map_err(|detail| frame_boundary_error(direction, detail))?;

    let total_len = WIRE_HEADER_BYTES
        .checked_add(encoded.bytes.len())
        .ok_or_else(|| frame_boundary_error(direction, IpcDeclarationError::ArithmeticOverflow))?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX);
    out.extend_from_slice(&body_len_u32.to_be_bytes());
    out.extend_from_slice(&encoded.bytes);
    Ok(out)
}

/// Decodes an untrusted named-pipe wire frame slice, enforcing header magic, exact big-endian `u32` length framing, and pre-parse frame bounds strictly ahead of `FieldFrameCodec::decode_frame` (`XA-01@v2`, `XA-09@v2`).
pub fn decode_untrusted_named_pipe_wire_frame(
    deps: &DecodeNamedPipeWireFrameDeps,
    params: DecodeNamedPipeWireFrameParams,
    payload: &[u8],
) -> NamedPipeWireFrameDecodeReturn {
    let DecodeNamedPipeWireFrameDeps {} = deps;
    let direction = params.direction;
    params
        .frame_bound
        .validate()
        .map_err(|detail| frame_boundary_error(direction, detail))?;

    if payload.is_empty() {
        return Err(frame_boundary_error(
            direction,
            IpcDeclarationError::EmptyEncodedBytes,
        ));
    }
    if payload.len() < WIRE_HEADER_BYTES {
        return Err(frame_boundary_error(
            direction,
            IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: WIRE_HEADER_BYTES,
                actual_bytes: payload.len(),
            },
        ));
    }
    let Some(magic) = payload.get(..4) else {
        return Err(frame_boundary_error(
            direction,
            IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: WIRE_HEADER_BYTES,
                actual_bytes: payload.len(),
            },
        ));
    };
    if magic != NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX {
        return Err(frame_boundary_error(
            direction,
            IpcDeclarationError::UnsupportedEncodingVersion {
                version_tag: magic[0],
            },
        ));
    }
    let len_bytes: [u8; 4] = payload
        .get(4..8)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| {
            frame_boundary_error(
                direction,
                IpcDeclarationError::TruncatedEncoding {
                    expected_min_bytes: WIRE_HEADER_BYTES,
                    actual_bytes: payload.len(),
                },
            )
        })?;
    let declared_len_u32 = u32::from_be_bytes(len_bytes);
    params
        .frame_bound
        .check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
            direction,
            declared_frame_bytes: declared_len_u32,
        })
        .map_err(|detail| frame_boundary_error(direction, detail))?;

    let declared_len = usize::try_from(declared_len_u32)
        .map_err(|_| frame_boundary_error(direction, IpcDeclarationError::ArithmeticOverflow))?;
    let expected_total = WIRE_HEADER_BYTES
        .checked_add(declared_len)
        .ok_or_else(|| frame_boundary_error(direction, IpcDeclarationError::ArithmeticOverflow))?;
    if payload.len() < expected_total {
        return Err(frame_boundary_error(
            direction,
            IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: expected_total,
                actual_bytes: payload.len(),
            },
        ));
    }
    if payload.len() > expected_total {
        return Err(frame_boundary_error(
            direction,
            IpcDeclarationError::TrailingBytes {
                expected_bytes: expected_total,
                actual_bytes: payload.len(),
            },
        ));
    }
    let body = payload
        .get(WIRE_HEADER_BYTES..expected_total)
        .ok_or_else(|| {
            frame_boundary_error(
                direction,
                IpcDeclarationError::TruncatedEncoding {
                    expected_min_bytes: expected_total,
                    actual_bytes: payload.len(),
                },
            )
        })?;

    let ceiling_bytes = bound_ceiling_for_direction(direction, params.frame_bound);
    let schema = build_wire_frame_schema(direction, ceiling_bytes)?;
    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
    let decoded = codec
        .decode_frame(
            DecodeFrameParams { schema },
            DecodeFramePayload { bytes: body },
        )
        .map_err(|err| map_codec_error(direction, err, body.len()))?;

    let fields = decoded.frame.fields();
    let [
        FieldValue::Uint8(dir_code),
        FieldValue::Uint8(tier_code),
        FieldValue::Uint8(op_code),
        FieldValue::Bytes32(correlation_id),
        FieldValue::Bytes(key_bytes),
        FieldValue::Bytes(payload_body),
    ] = fields
    else {
        return Err(frame_boundary_error(
            direction,
            IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: expected_total,
                actual_bytes: payload.len(),
            },
        ));
    };

    let decoded_direction = IpcFrameDirection::try_from_wire_code(*dir_code)
        .map_err(|detail| frame_boundary_error(direction, detail))?;
    if decoded_direction != direction {
        return Err(frame_boundary_error(
            direction,
            IpcDeclarationError::FrameDirectionMismatch {
                expected: direction,
                actual: decoded_direction,
            },
        ));
    }
    let authority_tier = IpcCallerAuthorityTier::try_from_wire_code(*tier_code)
        .map_err(|detail| frame_boundary_error(direction, detail))?;
    let operation = IpcOperationIdentifier::try_from_wire_code(*op_code)
        .map_err(|detail| frame_boundary_error(direction, detail))?;
    let idempotency_key_bytes = if key_bytes.is_empty() {
        None
    } else {
        Some(key_bytes.clone())
    };

    NamedPipeWireFrame::try_new(NamedPipeWireFrameConstructorParams {
        direction: decoded_direction,
        authority_tier,
        operation,
        correlation_id: *correlation_id,
        idempotency_key_bytes,
        payload_body: payload_body.clone(),
    })
}
