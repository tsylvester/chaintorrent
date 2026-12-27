//! Pure pre-parse-bounded canonical `FieldFrameCodec` wire-frame encoder and decoder for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use ipc_port::declaration::{
    IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES, IPC_FRAME_LENGTH_PREFIX_BYTES, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeView, IpcOperationIdentifier,
    MAX_IPC_PAYLOAD_BODY_BYTES, PreParseFrameSizeCheckParams,
};
use ipc_port::error::IpcUnconsumedInputs;

use crate::error::{
    UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
};

use super::interface::{
    DecodeUnixSocketWireFrameDeps, DecodeUnixSocketWireFrameParams,
    DecodeUnixSocketWireFrameReturn, EncodeUnixSocketWireFrameDeps,
    EncodeUnixSocketWireFrameParams, EncodeUnixSocketWireFramePayload,
    EncodeUnixSocketWireFrameReturn, UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
    UNIX_SOCKET_WIRE_FRAME_FIELD_COUNT,
};

const IDEMPOTENCY_KEY_SCOPE_OFFSET: usize = 0;
const IDEMPOTENCY_KEY_CORR_OFFSET: usize = 1;
const IDEMPOTENCY_KEY_DIGEST_OFFSET: usize = 33;
const IDEMPOTENCY_KEY_TIMESTAMP_OFFSET: usize = 97;

fn boundary_error(err: IpcDeclarationError) -> UnixSocketIpcError {
    UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
        cause: UnixSocketIpcErrorCause::BoundaryDeclaration(err),
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    })
}

fn map_frame_size_error(err: IpcDeclarationError) -> UnixSocketIpcError {
    if let IpcDeclarationError::FrameSizeExceedsPreParseBound {
        direction,
        actual_bytes,
        max_bound_bytes,
    } = err
    {
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
                direction,
                declared_frame_bytes: actual_bytes,
                max_bound_bytes,
            },
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    } else {
        boundary_error(err)
    }
}

fn map_codec_error(err: CanonicalCodecError) -> UnixSocketIpcError {
    let decl = match err {
        CanonicalCodecError::TruncatedHeader {
            needed_bytes,
            actual_bytes,
        } => IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: needed_bytes,
            actual_bytes,
        },
        CanonicalCodecError::TruncatedField {
            needed_bytes,
            remaining_bytes,
            ..
        } => IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: needed_bytes,
            actual_bytes: remaining_bytes,
        },
        CanonicalCodecError::TrailingBytes { trailing_bytes } => {
            IpcDeclarationError::TrailingBytes {
                expected_bytes: 0,
                actual_bytes: trailing_bytes,
            }
        }
        CanonicalCodecError::EncodedFrameExceedsLimit {
            max_encoded_bytes,
            actual_bytes,
        } => IpcDeclarationError::FrameSizeExceedsPreParseBound {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: u32::try_from(actual_bytes).unwrap_or(u32::MAX),
            max_bound_bytes: u32::try_from(max_encoded_bytes).unwrap_or(u32::MAX),
        },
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
            IpcDeclarationError::EmptyEncodedBytes
        }
    };
    boundary_error(decl)
}

fn build_wire_frame_schema(
    max_encoded_bytes: usize,
) -> Result<FieldFrameSchema, UnixSocketIpcError> {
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
    if descriptors.len() != UNIX_SOCKET_WIRE_FRAME_FIELD_COUNT {
        return Err(boundary_error(IpcDeclarationError::ArithmeticOverflow));
    }
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(map_codec_error)
}

fn encode_optional_idempotency_key(key: Option<StageIdempotencyKey>) -> Vec<u8> {
    let Some(key) = key else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES);
    out.push(key.scope_kind().tag());
    out.extend_from_slice(key.correlation_id());
    out.extend_from_slice(key.stage_identity_digest());
    out.extend_from_slice(&key.issued_at_unix_millis().to_le_bytes());
    out
}

fn decode_optional_idempotency_key(
    bytes: &[u8],
) -> Result<Option<StageIdempotencyKey>, UnixSocketIpcError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() < IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES {
        return Err(boundary_error(IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES,
            actual_bytes: bytes.len(),
        }));
    }
    if bytes.len() > IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES {
        return Err(boundary_error(IpcDeclarationError::TrailingBytes {
            expected_bytes: IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES,
            actual_bytes: bytes.len(),
        }));
    }
    let Some(&scope_tag) = bytes.get(IDEMPOTENCY_KEY_SCOPE_OFFSET) else {
        return Err(boundary_error(IpcDeclarationError::EmptyEncodedBytes));
    };
    let scope_kind = IdempotencyScopeKind::from_tag(scope_tag).map_err(|err| {
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::IdempotencyPrimitive(err),
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    })?;
    let Some(corr_slice) = bytes.get(IDEMPOTENCY_KEY_CORR_OFFSET..IDEMPOTENCY_KEY_DIGEST_OFFSET)
    else {
        return Err(boundary_error(IpcDeclarationError::EmptyEncodedBytes));
    };
    let correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH] = corr_slice
        .try_into()
        .map_err(|_| boundary_error(IpcDeclarationError::EmptyEncodedBytes))?;
    let Some(digest_slice) =
        bytes.get(IDEMPOTENCY_KEY_DIGEST_OFFSET..IDEMPOTENCY_KEY_TIMESTAMP_OFFSET)
    else {
        return Err(boundary_error(IpcDeclarationError::EmptyEncodedBytes));
    };
    let stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] = digest_slice
        .try_into()
        .map_err(|_| boundary_error(IpcDeclarationError::EmptyEncodedBytes))?;
    let Some(ts_slice) = bytes.get(IDEMPOTENCY_KEY_TIMESTAMP_OFFSET..) else {
        return Err(boundary_error(IpcDeclarationError::EmptyEncodedBytes));
    };
    let ts_bytes: [u8; 8] = ts_slice
        .try_into()
        .map_err(|_| boundary_error(IpcDeclarationError::EmptyEncodedBytes))?;
    let issued_at_unix_millis = u64::from_le_bytes(ts_bytes);
    let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|err| {
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::IdempotencyPrimitive(err),
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    })?;
    Ok(Some(key))
}

fn validate_view_invariants(view: &IpcFrameEnvelopeView) -> Result<(), UnixSocketIpcError> {
    if view.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        return Err(boundary_error(IpcDeclarationError::ZeroCorrelationId));
    }
    if view.payload_body.len() > MAX_IPC_PAYLOAD_BODY_BYTES {
        return Err(boundary_error(
            IpcDeclarationError::PayloadBodyExceedsCeiling {
                actual_bytes: view.payload_body.len(),
                max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
            },
        ));
    }
    if view.operation.is_mutating() {
        let Some(key) = view.idempotency_key else {
            return Err(boundary_error(
                IpcDeclarationError::MissingIdempotencyKeyForMutatingOperation {
                    operation: view.operation,
                },
            ));
        };
        if key.correlation_id() != &view.correlation_id {
            return Err(boundary_error(
                IpcDeclarationError::IdempotencyKeyCorrelationMismatch,
            ));
        }
    } else if view.idempotency_key.is_some() {
        return Err(boundary_error(
            IpcDeclarationError::UnexpectedIdempotencyKeyForReadOnlyOperation {
                operation: view.operation,
            },
        ));
    }
    Ok(())
}

fn direction_bound_bytes(
    frame_bound: IpcFrameBoundFormDescriptor,
    direction: IpcFrameDirection,
) -> u32 {
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes,
        max_outbound_frame_bytes,
        ..
    } = frame_bound;
    match direction {
        IpcFrameDirection::Inbound => max_inbound_frame_bytes,
        IpcFrameDirection::Outbound => max_outbound_frame_bytes,
    }
}

/// Encodes an [`IpcFrameEnvelopeView`] into a length-prefixed canonical `FieldFrameCodec` wire buffer bounded by `params.frame_bound`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-WIRE-ENCODE-VALID, BRANCH-WIRE-DECODE-VALID
/// // Contract: encode_unix_socket_wire_frame and decode_unix_socket_wire_frame round-trip a canonical inbound frame with exact 4-byte length prefix.
/// // Arrange: default inbound frame bound and a PackageResolve IpcFrameEnvelopeView.
/// // Act: encode via encode_unix_socket_wire_frame and decode via decode_unix_socket_wire_frame.
/// // Assert: decoded view equals the original view verbatim.
/// use adapter_ipc_unix_socket::adapter::{
///     DecodeUnixSocketWireFrameDeps, DecodeUnixSocketWireFrameParams,
///     EncodeUnixSocketWireFrameDeps, EncodeUnixSocketWireFrameParams,
///     EncodeUnixSocketWireFramePayload, decode_unix_socket_wire_frame,
///     encode_unix_socket_wire_frame,
/// };
/// use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
/// use ipc_port::declaration::{
///     IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeView,
///     IpcOperationIdentifier, MIN_PRE_PARSE_FRAME_BYTES,
/// };
///
/// // Arrange
/// let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///     max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_inbound_queue_depth: 8,
/// };
/// let view = IpcFrameEnvelopeView {
///     direction: IpcFrameDirection::Inbound,
///     operation: IpcOperationIdentifier::PackageResolve,
///     correlation_id: [0x2A_u8; CORRELATION_ID_BYTE_LENGTH],
///     idempotency_key: None,
///     payload_body: b"resolve".to_vec(),
/// };
///
/// // Act
/// let wire = encode_unix_socket_wire_frame(
///     &EncodeUnixSocketWireFrameDeps {},
///     EncodeUnixSocketWireFrameParams { frame_bound },
///     EncodeUnixSocketWireFramePayload { view: view.clone() },
/// )?;
/// let decoded = decode_unix_socket_wire_frame(
///     &DecodeUnixSocketWireFrameDeps {},
///     DecodeUnixSocketWireFrameParams {
///         direction: IpcFrameDirection::Inbound,
///         frame_bound,
///     },
///     &wire,
/// )?;
///
/// // Assert
/// assert_eq!(decoded, view);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn encode_unix_socket_wire_frame(
    _deps: &EncodeUnixSocketWireFrameDeps,
    params: EncodeUnixSocketWireFrameParams,
    payload: EncodeUnixSocketWireFramePayload,
) -> EncodeUnixSocketWireFrameReturn {
    params.frame_bound.validate().map_err(boundary_error)?;
    validate_view_invariants(&payload.view)?;

    let max_bound_u32 = direction_bound_bytes(params.frame_bound, payload.view.direction);
    let max_schema_bytes = usize::try_from(ipc_port::declaration::MAX_PRE_PARSE_FRAME_BYTES)
        .map_err(|_| boundary_error(IpcDeclarationError::ArithmeticOverflow))?
        .max(usize::try_from(max_bound_u32).unwrap_or(0));
    let schema = build_wire_frame_schema(max_schema_bytes)?;
    let frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![
            FieldValue::Uint8(UNIX_SOCKET_WIRE_ENCODING_VERSION_V1),
            FieldValue::Uint8(payload.view.direction.wire_code()),
            FieldValue::Uint8(payload.view.operation.wire_code()),
            FieldValue::Bytes32(payload.view.correlation_id),
            FieldValue::Bytes(encode_optional_idempotency_key(
                payload.view.idempotency_key,
            )),
            FieldValue::Bytes(payload.view.payload_body),
        ],
    })
    .map_err(map_codec_error)?;

    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
    let encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(map_codec_error)?;

    let frame_len_u32 = u32::try_from(encoded.bytes.len())
        .map_err(|_| boundary_error(IpcDeclarationError::ArithmeticOverflow))?;
    params
        .frame_bound
        .check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
            direction: payload.view.direction,
            declared_frame_bytes: frame_len_u32,
        })
        .map_err(map_frame_size_error)?;

    let total_len = encoded
        .bytes
        .len()
        .checked_add(IPC_FRAME_LENGTH_PREFIX_BYTES)
        .ok_or_else(|| boundary_error(IpcDeclarationError::ArithmeticOverflow))?;
    let mut wire = Vec::with_capacity(total_len);
    wire.extend_from_slice(&frame_len_u32.to_be_bytes());
    wire.extend_from_slice(&encoded.bytes);
    Ok(wire)
}

/// Decodes an untrusted length-prefixed canonical `FieldFrameCodec` wire buffer after enforcing pre-parse size bounds.
pub fn decode_unix_socket_wire_frame(
    _deps: &DecodeUnixSocketWireFrameDeps,
    params: DecodeUnixSocketWireFrameParams,
    payload: &[u8],
) -> DecodeUnixSocketWireFrameReturn {
    params.frame_bound.validate().map_err(boundary_error)?;

    if payload.len() < IPC_FRAME_LENGTH_PREFIX_BYTES {
        return Err(boundary_error(IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: IPC_FRAME_LENGTH_PREFIX_BYTES,
            actual_bytes: payload.len(),
        }));
    }
    let Some(prefix_slice) = payload.get(..IPC_FRAME_LENGTH_PREFIX_BYTES) else {
        return Err(boundary_error(IpcDeclarationError::EmptyEncodedBytes));
    };
    let prefix_bytes: [u8; IPC_FRAME_LENGTH_PREFIX_BYTES] = prefix_slice
        .try_into()
        .map_err(|_| boundary_error(IpcDeclarationError::EmptyEncodedBytes))?;
    let declared_len_u32 = u32::from_be_bytes(prefix_bytes);
    if declared_len_u32 == 0 {
        return Err(boundary_error(IpcDeclarationError::EmptyFrame));
    }

    params
        .frame_bound
        .check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
            direction: params.direction,
            declared_frame_bytes: declared_len_u32,
        })
        .map_err(map_frame_size_error)?;

    let declared_len = usize::try_from(declared_len_u32)
        .map_err(|_| boundary_error(IpcDeclarationError::ArithmeticOverflow))?;
    let actual_body_len = payload
        .len()
        .checked_sub(IPC_FRAME_LENGTH_PREFIX_BYTES)
        .ok_or_else(|| boundary_error(IpcDeclarationError::ArithmeticOverflow))?;
    let expected_total = declared_len
        .checked_add(IPC_FRAME_LENGTH_PREFIX_BYTES)
        .ok_or_else(|| boundary_error(IpcDeclarationError::ArithmeticOverflow))?;
    if actual_body_len < declared_len {
        return Err(boundary_error(IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: expected_total,
            actual_bytes: payload.len(),
        }));
    }
    if actual_body_len > declared_len {
        return Err(boundary_error(IpcDeclarationError::TrailingBytes {
            expected_bytes: expected_total,
            actual_bytes: payload.len(),
        }));
    }

    let Some(body_slice) = payload.get(IPC_FRAME_LENGTH_PREFIX_BYTES..) else {
        return Err(boundary_error(IpcDeclarationError::EmptyEncodedBytes));
    };
    let max_bound_usize =
        usize::try_from(direction_bound_bytes(params.frame_bound, params.direction))
            .map_err(|_| boundary_error(IpcDeclarationError::ArithmeticOverflow))?;
    let schema = build_wire_frame_schema(max_bound_usize)?;
    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
    let decoded = codec
        .decode_frame(
            DecodeFrameParams { schema },
            DecodeFramePayload { bytes: body_slice },
        )
        .map_err(map_codec_error)?;

    let fields = decoded.frame.fields();
    let [
        FieldValue::Uint8(version_tag),
        FieldValue::Uint8(direction_code),
        FieldValue::Uint8(operation_code),
        FieldValue::Bytes32(correlation_id),
        FieldValue::Bytes(idempotency_key_bytes),
        FieldValue::Bytes(payload_body),
    ] = fields
    else {
        return Err(boundary_error(IpcDeclarationError::EmptyEncodedBytes));
    };

    if *version_tag != UNIX_SOCKET_WIRE_ENCODING_VERSION_V1 {
        return Err(boundary_error(
            IpcDeclarationError::UnsupportedEncodingVersion {
                version_tag: *version_tag,
            },
        ));
    }
    let direction =
        IpcFrameDirection::try_from_wire_code(*direction_code).map_err(boundary_error)?;
    if direction != params.direction {
        return Err(boundary_error(
            IpcDeclarationError::FrameDirectionMismatch {
                expected: params.direction,
                actual: direction,
            },
        ));
    }
    let operation =
        IpcOperationIdentifier::try_from_wire_code(*operation_code).map_err(boundary_error)?;
    let idempotency_key = decode_optional_idempotency_key(idempotency_key_bytes)?;
    let view = IpcFrameEnvelopeView {
        direction,
        operation,
        correlation_id: *correlation_id,
        idempotency_key,
        payload_body: payload_body.clone(),
    };
    validate_view_invariants(&view)?;
    Ok(view)
}
