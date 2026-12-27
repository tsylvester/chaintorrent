//! Shrinking `proptest` malformed-wire-frame byte generators and persisted minimal regression fixtures for [`super`].

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use canonical_codec::field_frame::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameCodec, FieldFrameCodecConstructorParams, FieldFrameConstructorParams,
    FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use ipc_port::declaration::{
    IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES, IpcFrameDirection, IpcOperationIdentifier,
    MAX_IPC_PAYLOAD_BODY_BYTES, MAX_PRE_PARSE_FRAME_BYTES,
};
use proptest::prelude::*;

use super::interface::UNIX_SOCKET_WIRE_ENCODING_VERSION_V1;

/// Persisted minimal malformed-wire-frame regression case replayed ahead of seeded property generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSocketWireFrameRegressionCase {
    /// Stable descriptive name of the regression fixture.
    pub name: &'static str,
    /// Raw untrusted wire bytes submitted to `decode_unix_socket_wire_frame`.
    pub wire_bytes: Vec<u8>,
}

fn encode_raw_field_frame_with_prefix(
    version: u8,
    direction_code: u8,
    operation_code: u8,
    correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    idempotency_key_bytes: Vec<u8>,
    payload_body: Vec<u8>,
) -> Vec<u8> {
    let Ok(schema) = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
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
        ],
        max_encoded_bytes: usize::try_from(MAX_PRE_PARSE_FRAME_BYTES).unwrap_or(1_048_576),
    }) else {
        return Vec::new();
    };
    let Ok(frame) = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![
            FieldValue::Uint8(version),
            FieldValue::Uint8(direction_code),
            FieldValue::Uint8(operation_code),
            FieldValue::Bytes32(correlation_id),
            FieldValue::Bytes(idempotency_key_bytes),
            FieldValue::Bytes(payload_body),
        ],
    }) else {
        return Vec::new();
    };
    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
    let Ok(encoded) = codec.encode_frame(
        EncodeFrameParams { schema },
        EncodeFramePayload { frame: &frame },
    ) else {
        return Vec::new();
    };
    let len_u32 = u32::try_from(encoded.bytes.len()).unwrap_or(u32::MAX);
    let mut wire = Vec::with_capacity(encoded.bytes.len().saturating_add(4));
    wire.extend_from_slice(&len_u32.to_be_bytes());
    wire.extend_from_slice(&encoded.bytes);
    wire
}

/// Returns persisted minimal malformed-wire-frame fixtures covering every wire refusal class.
#[must_use]
pub fn unix_socket_wire_frame_regression_cases() -> Vec<UnixSocketWireFrameRegressionCase> {
    let valid_corr = [0x41_u8; CORRELATION_ID_BYTE_LENGTH];
    let valid_inbound = encode_raw_field_frame_with_prefix(
        UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
        IpcFrameDirection::Inbound.wire_code(),
        IpcOperationIdentifier::PackageResolve.wire_code(),
        valid_corr,
        Vec::new(),
        b"ok".to_vec(),
    );
    let mut with_trailing = valid_inbound.clone();
    with_trailing.push(0xEE_u8);
    let mut truncated_body = valid_inbound;
    truncated_body.pop();

    vec![
        UnixSocketWireFrameRegressionCase {
            name: "empty_slice",
            wire_bytes: Vec::new(),
        },
        UnixSocketWireFrameRegressionCase {
            name: "truncated_prefix_3_bytes",
            wire_bytes: vec![0x00, 0x00, 0x01],
        },
        UnixSocketWireFrameRegressionCase {
            name: "zero_length_prefix",
            wire_bytes: vec![0x00, 0x00, 0x00, 0x00],
        },
        UnixSocketWireFrameRegressionCase {
            name: "oversized_length_prefix",
            wire_bytes: (MAX_PRE_PARSE_FRAME_BYTES.saturating_add(1))
                .to_be_bytes()
                .to_vec(),
        },
        UnixSocketWireFrameRegressionCase {
            name: "truncated_body",
            wire_bytes: truncated_body,
        },
        UnixSocketWireFrameRegressionCase {
            name: "trailing_byte",
            wire_bytes: with_trailing,
        },
        UnixSocketWireFrameRegressionCase {
            name: "unsupported_version_v2",
            wire_bytes: encode_raw_field_frame_with_prefix(
                2_u8,
                IpcFrameDirection::Inbound.wire_code(),
                IpcOperationIdentifier::PackageResolve.wire_code(),
                valid_corr,
                Vec::new(),
                b"ok".to_vec(),
            ),
        },
        UnixSocketWireFrameRegressionCase {
            name: "invalid_direction_code_0",
            wire_bytes: encode_raw_field_frame_with_prefix(
                UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
                0_u8,
                IpcOperationIdentifier::PackageResolve.wire_code(),
                valid_corr,
                Vec::new(),
                b"ok".to_vec(),
            ),
        },
        UnixSocketWireFrameRegressionCase {
            name: "invalid_operation_code_255",
            wire_bytes: encode_raw_field_frame_with_prefix(
                UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
                IpcFrameDirection::Inbound.wire_code(),
                255_u8,
                valid_corr,
                Vec::new(),
                b"ok".to_vec(),
            ),
        },
        UnixSocketWireFrameRegressionCase {
            name: "zero_correlation_id",
            wire_bytes: encode_raw_field_frame_with_prefix(
                UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
                IpcFrameDirection::Inbound.wire_code(),
                IpcOperationIdentifier::PackageResolve.wire_code(),
                [0_u8; CORRELATION_ID_BYTE_LENGTH],
                Vec::new(),
                b"ok".to_vec(),
            ),
        },
        UnixSocketWireFrameRegressionCase {
            name: "malformed_idempotency_key_short_bytes",
            wire_bytes: encode_raw_field_frame_with_prefix(
                UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
                IpcFrameDirection::Inbound.wire_code(),
                IpcOperationIdentifier::JobRepair.wire_code(),
                valid_corr,
                vec![0x01_u8; 10],
                b"ok".to_vec(),
            ),
        },
        UnixSocketWireFrameRegressionCase {
            name: "malformed_idempotency_key_bad_scope_tag",
            wire_bytes: encode_raw_field_frame_with_prefix(
                UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
                IpcFrameDirection::Inbound.wire_code(),
                IpcOperationIdentifier::JobRepair.wire_code(),
                valid_corr,
                vec![0x00_u8; IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES],
                b"ok".to_vec(),
            ),
        },
    ]
}

/// Shrinking strategy emitting malformed wire-frame byte slices guaranteed to fail `decode_unix_socket_wire_frame` under `IpcFrameDirection::Inbound`.
pub fn arb_malformed_unix_socket_wire_frame_bytes() -> BoxedStrategy<Vec<u8>> {
    let truncated_prefix = prop::collection::vec(any::<u8>(), 0..=3);
    let zero_prefix = prop::collection::vec(any::<u8>(), 0..=8).prop_map(|mut tail| {
        let mut out = vec![0_u8, 0_u8, 0_u8, 0_u8];
        out.append(&mut tail);
        out
    });
    let oversized_prefix = ((MAX_PRE_PARSE_FRAME_BYTES.saturating_add(1))..=u32::MAX)
        .prop_map(|declared| declared.to_be_bytes().to_vec());
    let truncated_body = (5_u32..=64_u32).prop_map(|declared| {
        let mut out = declared.to_be_bytes().to_vec();
        out.extend_from_slice(&[0xAA_u8; 2]);
        out
    });
    let bad_version = (2_u8..=u8::MAX).prop_map(|ver| {
        encode_raw_field_frame_with_prefix(
            ver,
            IpcFrameDirection::Inbound.wire_code(),
            IpcOperationIdentifier::PackageResolve.wire_code(),
            [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
            Vec::new(),
            b"v".to_vec(),
        )
    });
    let bad_direction = prop_oneof![Just(0_u8), 3_u8..=u8::MAX].prop_map(|dir| {
        encode_raw_field_frame_with_prefix(
            UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
            dir,
            IpcOperationIdentifier::PackageResolve.wire_code(),
            [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
            Vec::new(),
            b"d".to_vec(),
        )
    });
    let bad_operation = prop_oneof![Just(0_u8), 35_u8..=u8::MAX].prop_map(|op| {
        encode_raw_field_frame_with_prefix(
            UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
            IpcFrameDirection::Inbound.wire_code(),
            op,
            [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
            Vec::new(),
            b"o".to_vec(),
        )
    });
    let bad_idempotency = (1_usize..IPC_FRAME_ENVELOPE_IDEMPOTENCY_KEY_BYTES).prop_map(|len| {
        encode_raw_field_frame_with_prefix(
            UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
            IpcFrameDirection::Inbound.wire_code(),
            IpcOperationIdentifier::JobRepair.wire_code(),
            [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
            vec![0x02_u8; len],
            b"k".to_vec(),
        )
    });
    let trailing_bytes = (1_usize..=8_usize).prop_map(|extra| {
        let mut frame = encode_raw_field_frame_with_prefix(
            UNIX_SOCKET_WIRE_ENCODING_VERSION_V1,
            IpcFrameDirection::Inbound.wire_code(),
            IpcOperationIdentifier::PackageResolve.wire_code(),
            [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
            Vec::new(),
            b"t".to_vec(),
        );
        frame.resize(frame.len().saturating_add(extra), 0xFF_u8);
        frame
    });

    prop_oneof![
        truncated_prefix,
        zero_prefix,
        oversized_prefix,
        truncated_body,
        bad_version,
        bad_direction,
        bad_operation,
        bad_idempotency,
        trailing_bytes,
    ]
    .boxed()
}
