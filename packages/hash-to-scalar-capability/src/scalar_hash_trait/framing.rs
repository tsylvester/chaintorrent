//! Standalone four-slot injective domain-envelope encoder `encode_domain_tagged_payload`.

use canonical_codec::field_frame::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameCodec, FieldFrameCodecConstructorParams, FieldFrameConstructorParams,
    FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
    MAX_FIELD_FRAME_BYTES,
};

use super::interface::{
    DOMAIN_PAYLOAD_MODE_RAW_BYTES, DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME, EncodeDomainTaggedPayload,
    EncodeDomainTaggedPayloadDeps, EncodeDomainTaggedPayloadParams,
    EncodeDomainTaggedPayloadReturn, EncodeDomainTaggedPayloadSuccessReturn,
    MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarHashDomainTag,
    ScalarHashError,
};

/// Deterministically serializes an outer three-slot domain-envelope `FieldFrame`
/// `[FieldValue::Uint8(mode_tag), FieldValue::Bytes(domain_tag), FieldValue::Bytes(inner_bytes)]` through
/// `FieldFrameCodec`, partitioning raw byte slices (`0x00`) from structured frames (`0x01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-ENCODE-RAW-BYTES-SUCCESS
/// // Contract: encode_domain_tagged_payload frames bounded raw byte slices under DOMAIN_PAYLOAD_MODE_RAW_BYTES (0x00).
/// // Arrange: validated domain tag "ct/v1" and raw payload [0xAA, 0xBB].
/// // Act: call encode_domain_tagged_payload with RawBytesDomainPayload.
/// // Assert: returns the exact 21-byte self-tagged FieldFrameCodec outer domain envelope.
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     DOMAIN_PAYLOAD_MODE_RAW_BYTES, EncodeDomainTaggedPayload, EncodeDomainTaggedPayloadDeps,
///     EncodeDomainTaggedPayloadParams, RawBytesDomainPayload, ScalarHashDomainTag,
///     ScalarHashDomainTagConstructorParams, ScalarHashError, encode_domain_tagged_payload,
/// };
///
/// // Arrange
/// let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
///     tag: String::from("ct/v1"),
/// })?;
///
/// // Act
/// let encoded = encode_domain_tagged_payload(
///     &EncodeDomainTaggedPayloadDeps,
///     EncodeDomainTaggedPayloadParams { domain_tag },
///     EncodeDomainTaggedPayload::RawBytes(RawBytesDomainPayload { bytes: &[0xAA, 0xBB] }),
/// )?;
///
/// // Assert
/// assert_eq!(
///     encoded.framed_bytes,
///     vec![
///         0x00, 0x03, 0x02, DOMAIN_PAYLOAD_MODE_RAW_BYTES,
///         0x0A, 0x00, 0x00, 0x00, 0x05, b'c', b't', b'/', b'v', b'1',
///         0x0A, 0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB,
///     ]
/// );
/// # Ok::<(), ScalarHashError>(())
/// ```
pub fn encode_domain_tagged_payload(
    _deps: &EncodeDomainTaggedPayloadDeps,
    params: EncodeDomainTaggedPayloadParams,
    payload: EncodeDomainTaggedPayload<'_>,
) -> EncodeDomainTaggedPayloadReturn {
    match payload {
        EncodeDomainTaggedPayload::RawBytes(raw) => {
            let actual_bytes = raw.bytes.len();
            if actual_bytes > MAX_SCALAR_HASH_PAYLOAD_BYTES {
                return Err(ScalarHashError::PayloadBytesExceedMax {
                    max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
                    actual_bytes,
                });
            }
            encode_outer_domain_envelope(
                DOMAIN_PAYLOAD_MODE_RAW_BYTES,
                params.domain_tag,
                raw.bytes.to_vec(),
            )
        }
        EncodeDomainTaggedPayload::StructuredFrame(structured) => {
            let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
            let inner_encoded = codec.encode_frame(
                EncodeFrameParams {
                    schema: structured.schema.clone(),
                },
                EncodeFramePayload {
                    frame: structured.frame,
                },
            )?;
            let actual_bytes = inner_encoded.bytes.len();
            if actual_bytes > MAX_SCALAR_HASH_PAYLOAD_BYTES {
                return Err(ScalarHashError::PayloadBytesExceedMax {
                    max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
                    actual_bytes,
                });
            }
            encode_outer_domain_envelope(
                DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME,
                params.domain_tag,
                inner_encoded.bytes,
            )
        }
    }
}

fn encode_outer_domain_envelope(
    mode_tag: u8,
    domain_tag: ScalarHashDomainTag,
    inner_bytes: Vec<u8>,
) -> EncodeDomainTaggedPayloadReturn {
    let outer_schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: MAX_SCALAR_HASH_DOMAIN_TAG_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
            }),
        ],
        max_encoded_bytes: MAX_FIELD_FRAME_BYTES,
    })?;
    let outer_frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![
            FieldValue::Uint8(mode_tag),
            FieldValue::Bytes(domain_tag.as_bytes().to_vec()),
            FieldValue::Bytes(inner_bytes),
        ],
    })?;
    let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
    let outer_encoded = codec.encode_frame(
        EncodeFrameParams {
            schema: outer_schema,
        },
        EncodeFramePayload {
            frame: &outer_frame,
        },
    )?;
    Ok(EncodeDomainTaggedPayloadSuccessReturn {
        framed_bytes: outer_encoded.bytes,
    })
}
