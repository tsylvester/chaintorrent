//! Canonical `FieldFrameCodec` / `EvmAbiCodec` product-frame schemas, framing helpers, and secret-free
//! [`MerkleCommitmentError`] `Display` and `std::error::Error` implementations.

use std::error::Error;
use std::fmt::{Display, Formatter};

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    DecodeFrameReturn, EncodeFrameParams, EncodeFramePayload, EncodeFrameReturn, FieldDescriptor,
    FieldFrame, FieldFrameCodec, FieldFrameCodecConstructorParams, FieldFrameConstructorParams,
    FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldFrameSchemaTryNewReturn, FieldValue,
    ICanonicalWordCodec, MAX_FIELD_FRAME_BYTES,
};
use zeroize::Zeroize;

use super::interface::{
    MAX_CHALLENGE_LEAF_BYTES, MAX_CHALLENGE_PATH_BYTES,
    MAX_CUSTODY_CHALLENGE_AUDIT_PACKET_ENCODED_BYTES, MAX_CUSTODY_CHALLENGE_REQUEST_ENCODED_BYTES,
    MAX_MERKLE_OUTBOARD_ENCODED_BYTES, MAX_MERKLE_ROOT_ENCODED_BYTES,
    MAX_MERKLE_SLICE_ENCODED_BYTES, MAX_OUTBOARD_PAYLOAD_BYTES, MAX_SLICE_BOUNDARY_WITNESS_BYTES,
    MAX_SLICE_PROOF_BYTES, MAX_VERIFICATION_SECRET_ENCODED_BYTES, MAX_VERIFIED_SLICE_BYTES,
    MerkleCodecKind, MerkleCommitmentEncodingVersion, MerkleCommitmentError,
};

fn build_product_schema(
    descriptors: Vec<FieldDescriptor>,
    outer_max_encoded_bytes: usize,
) -> Result<FieldFrameSchema, MerkleCommitmentError> {
    let max_encoded_bytes = outer_max_encoded_bytes.checked_sub(1_usize).ok_or(
        MerkleCommitmentError::CanonicalCodec(CanonicalCodecError::SchemaByteLimitOutOfBounds {
            min_bytes: 1,
            max_bytes: MAX_FIELD_FRAME_BYTES,
            actual_bytes: 0,
        }),
    )?;
    let outcome: FieldFrameSchemaTryNewReturn =
        FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
            descriptors,
            max_encoded_bytes,
        });
    outcome.map_err(MerkleCommitmentError::CanonicalCodec)
}

pub(super) fn root_frame_schema() -> Result<FieldFrameSchema, MerkleCommitmentError> {
    build_product_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
        ],
        MAX_MERKLE_ROOT_ENCODED_BYTES,
    )
}

pub(super) fn secret_frame_schema() -> Result<FieldFrameSchema, MerkleCommitmentError> {
    build_product_schema(
        vec![FieldDescriptor::Uint8, FieldDescriptor::Bytes32],
        MAX_VERIFICATION_SECRET_ENCODED_BYTES,
    )
}

pub(super) fn outboard_frame_schema() -> Result<FieldFrameSchema, MerkleCommitmentError> {
    build_product_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            }),
        ],
        MAX_MERKLE_OUTBOARD_ENCODED_BYTES,
    )
}

pub(super) fn slice_v1_frame_schema() -> Result<FieldFrameSchema, MerkleCommitmentError> {
    build_product_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SLICE_PROOF_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
            }),
        ],
        MAX_MERKLE_SLICE_ENCODED_BYTES,
    )
}

pub(super) fn slice_v2_frame_schema() -> Result<FieldFrameSchema, MerkleCommitmentError> {
    build_product_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SLICE_PROOF_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SLICE_BOUNDARY_WITNESS_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SLICE_BOUNDARY_WITNESS_BYTES,
            }),
        ],
        MAX_MERKLE_SLICE_ENCODED_BYTES,
    )
}

pub(super) fn challenge_request_frame_schema() -> Result<FieldFrameSchema, MerkleCommitmentError> {
    build_product_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint32,
        ],
        MAX_CUSTODY_CHALLENGE_REQUEST_ENCODED_BYTES,
    )
}

pub(super) fn challenge_audit_frame_schema() -> Result<FieldFrameSchema, MerkleCommitmentError> {
    build_product_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_CHALLENGE_LEAF_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_CHALLENGE_PATH_BYTES,
            }),
        ],
        MAX_CUSTODY_CHALLENGE_AUDIT_PACKET_ENCODED_BYTES,
    )
}

pub(super) fn encode_versioned_canonical_frame(
    version: MerkleCommitmentEncodingVersion,
    codec_kind: MerkleCodecKind,
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Result<Vec<u8>, MerkleCommitmentError> {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(MerkleCommitmentError::CanonicalCodec)?;
    let params = EncodeFrameParams { schema };
    let payload = EncodeFramePayload { frame: &frame };
    let encoded: EncodeFrameReturn = match codec_kind {
        MerkleCodecKind::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams).encode_frame(params, payload)
        }
        MerkleCodecKind::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams).encode_frame(params, payload)
        }
    };
    let mut inner = encoded
        .map(|ok| ok.bytes)
        .map_err(MerkleCommitmentError::CanonicalCodec)?;
    let cap = 1_usize.checked_add(inner.len()).unwrap_or(inner.len());
    let mut versioned = Vec::with_capacity(cap);
    versioned.push(version.wire_tag());
    versioned.extend_from_slice(&inner);
    inner.zeroize();
    Ok(versioned)
}

pub(super) fn encode_canonical_frame(
    codec_kind: MerkleCodecKind,
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Result<Vec<u8>, MerkleCommitmentError> {
    encode_versioned_canonical_frame(
        MerkleCommitmentEncodingVersion::V1,
        codec_kind,
        schema,
        fields,
    )
}

pub(super) fn decode_frame_body(
    codec_kind: MerkleCodecKind,
    schema: FieldFrameSchema,
    inner_bytes: &[u8],
) -> Result<FieldFrame, MerkleCommitmentError> {
    let params = DecodeFrameParams { schema };
    let payload = DecodeFramePayload { bytes: inner_bytes };
    let decoded: DecodeFrameReturn = match codec_kind {
        MerkleCodecKind::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams).decode_frame(params, payload)
        }
        MerkleCodecKind::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams).decode_frame(params, payload)
        }
    };
    decoded
        .map(|ok| ok.frame)
        .map_err(MerkleCommitmentError::CanonicalCodec)
}

pub(super) fn decode_canonical_frame(
    codec_kind: MerkleCodecKind,
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> Result<FieldFrame, MerkleCommitmentError> {
    let Some((&wire_tag, inner_bytes)) = bytes.split_first() else {
        return Err(MerkleCommitmentError::EmptyCanonicalEncoding);
    };
    let version = MerkleCommitmentEncodingVersion::try_from_wire_tag(wire_tag)?;
    if version != MerkleCommitmentEncodingVersion::V1 {
        return Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: wire_tag,
        });
    }
    decode_frame_body(codec_kind, schema, inner_bytes)
}

pub(super) fn decode_versioned_canonical_frame(
    codec_kind: MerkleCodecKind,
    bytes: &[u8],
    schema_for_version: impl FnOnce(
        MerkleCommitmentEncodingVersion,
    ) -> Result<FieldFrameSchema, MerkleCommitmentError>,
) -> Result<
    (
        MerkleCommitmentEncodingVersion,
        FieldFrameSchema,
        FieldFrame,
    ),
    MerkleCommitmentError,
> {
    let Some((&wire_tag, inner_bytes)) = bytes.split_first() else {
        return Err(MerkleCommitmentError::EmptyCanonicalEncoding);
    };
    let version = MerkleCommitmentEncodingVersion::try_from_wire_tag(wire_tag)?;
    let schema = schema_for_version(version)?;
    let frame = decode_frame_body(codec_kind, schema.clone(), inner_bytes)?;
    Ok((version, schema, frame))
}

impl Display for MerkleCommitmentError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::EndianBoundary(err) => write!(f, "merkle u64le endian boundary error: {err}"),
            Self::CanonicalCodec(err) => write!(f, "canonical codec error: {err}"),
            Self::EmptyCanonicalEncoding => {
                write!(
                    f,
                    "empty 0-byte canonical encoding lacks leading version tag"
                )
            }
            Self::UnsupportedEncodingVersion {
                unsupported_wire_tag,
            } => write!(
                f,
                "unsupported merkle commitment encoding version wire tag {unsupported_wire_tag}"
            ),
            Self::UnknownCommitmentSchemeName { unrecognized_name } => {
                write!(f, "unknown commitment scheme name '{unrecognized_name}'")
            }
            Self::UnknownCommitmentSchemeWireCode {
                unrecognized_wire_code,
            } => write!(
                f,
                "unknown commitment scheme wire code {unrecognized_wire_code}"
            ),
            Self::UnknownDisclosureModeName { unrecognized_name } => {
                write!(f, "unknown disclosure mode name '{unrecognized_name}'")
            }
            Self::UnknownDisclosureModeWireCode {
                unrecognized_wire_code,
            } => write!(
                f,
                "unknown disclosure mode wire code {unrecognized_wire_code}"
            ),
            Self::UnknownCodecKindName { unrecognized_name } => {
                write!(f, "unknown merkle codec kind name '{unrecognized_name}'")
            }
            Self::UnknownCodecKindWireCode {
                unrecognized_wire_code,
            } => write!(
                f,
                "unknown merkle codec kind wire code {unrecognized_wire_code}"
            ),
            Self::UnexpectedRootFieldKind { actual_kind } => write!(
                f,
                "expected Bytes64 root field value, observed {}",
                actual_kind.name()
            ),
            Self::AllZeroMerkleRoot { scheme_id } => {
                write!(
                    f,
                    "all-zero active Merkle root refused for {}",
                    scheme_id.name()
                )
            }
            Self::NonCanonicalBlake3RootPadding => {
                write!(
                    f,
                    "non-zero trailing [32..64] padding refused for blake3_bao_1k root"
                )
            }
            Self::PublicPlaintextRequiresCtMerkle512 { actual_scheme_id } => write!(
                f,
                "public plaintext disclosure requires ct_merkle_512_4k_v1, got {}",
                actual_scheme_id.name()
            ),
            Self::AbsentPlaintextCarriesNonZeroRoot => {
                write!(f, "absent plaintext disclosure must carry all-zero root")
            }
            Self::FormDescriptorMismatch => {
                write!(
                    f,
                    "product form descriptor did not match accepted form descriptor"
                )
            }
            Self::ViewDoesNotMatchForm => {
                write!(f, "typed view did not match declared product form")
            }
            Self::EncodedHeaderTagMismatch => {
                write!(
                    f,
                    "decoded wire header tag disagreed with accepted form descriptor"
                )
            }
            Self::NonCanonicalReencoding => {
                write!(
                    f,
                    "canonical re-encoding of decoded frame disagreed with wire bytes"
                )
            }
            Self::InvalidVerificationSecretDescriptor {
                expected_byte_length,
                actual_descriptor,
            } => write!(
                f,
                "expected {expected_byte_length}B verification_secret descriptor, got {actual_descriptor}"
            ),
            Self::AllZeroVerificationSecret => {
                write!(f, "all-zero 32-byte verification secret refused")
            }
            Self::OutboardLengthPrefixMismatch {
                declared_total_bytes,
                prefix_total_bytes,
            } => write!(
                f,
                "outboard u64le prefix {prefix_total_bytes} != declared {declared_total_bytes}"
            ),
            Self::OutboardExceedsMaxPayloadBytes {
                max_payload_bytes,
                required_payload_bytes,
            } => write!(
                f,
                "required outboard payload {required_payload_bytes}B exceeds ceiling {max_payload_bytes}B"
            ),
            Self::OutboardByteLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "outboard byte length {actual_bytes} != expected {expected_bytes}"
            ),
            Self::SliceRangeOutOfBounds {
                total_byte_length,
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "slice [{slice_start}..+{slice_byte_length}] out of bounds for {total_byte_length}B object"
            ),
            Self::SliceLeafGeometryMismatch {
                expected_first_leaf_index,
                actual_first_leaf_index,
                expected_spanned_leaves,
                actual_spanned_leaves,
            } => write!(
                f,
                "slice leaf geometry ({actual_first_leaf_index}, {actual_spanned_leaves}) != expected ({expected_first_leaf_index}, {expected_spanned_leaves})"
            ),
            Self::SliceFinalLeafLengthMismatch {
                expected_final_leaf_bytes,
                actual_final_leaf_bytes,
            } => write!(
                f,
                "slice final leaf length {actual_final_leaf_bytes} != expected {expected_final_leaf_bytes}"
            ),
            Self::SliceBoundaryWitnessLengthMismatch {
                expected_leading_prefix_bytes,
                actual_leading_prefix_bytes,
                expected_trailing_suffix_bytes,
                actual_trailing_suffix_bytes,
            } => write!(
                f,
                "slice boundary witness lengths (leading={actual_leading_prefix_bytes}B, trailing={actual_trailing_suffix_bytes}B) != expected (leading={expected_leading_prefix_bytes}B, trailing={expected_trailing_suffix_bytes}B)"
            ),
            Self::SliceProofLengthPrefixMismatch {
                declared_total_bytes,
                prefix_total_bytes,
            } => write!(
                f,
                "slice proof u64le prefix {prefix_total_bytes} != declared {declared_total_bytes}"
            ),
            Self::SliceProofByteLengthMismatch {
                expected_proof_bytes,
                actual_proof_bytes,
            } => write!(
                f,
                "slice proof length {actual_proof_bytes} != expected {expected_proof_bytes}"
            ),
            Self::AllZeroChallengeNonce => {
                write!(f, "all-zero 32-byte custody-challenge nonce refused")
            }
            Self::ChallengeLeafIndexOutOfBounds {
                total_leaf_count,
                challenged_leaf_index,
            } => write!(
                f,
                "challenged leaf index {challenged_leaf_index} >= total leaves {total_leaf_count}"
            ),
            Self::ChallengeLeafByteLengthMismatch {
                expected_leaf_bytes,
                actual_leaf_bytes,
            } => write!(
                f,
                "challenge leaf bytes {actual_leaf_bytes} != expected {expected_leaf_bytes}"
            ),
            Self::ChallengePathLengthPrefixMismatch {
                declared_total_bytes,
                prefix_total_bytes,
            } => write!(
                f,
                "challenge path u64le prefix {prefix_total_bytes} != declared {declared_total_bytes}"
            ),
            Self::ChallengePathByteLengthMismatch {
                expected_path_bytes,
                actual_path_bytes,
            } => write!(
                f,
                "challenge path bytes {actual_path_bytes} != expected {expected_path_bytes}"
            ),
            Self::CustodyChallengeRelationMismatch => {
                write!(
                    f,
                    "custody-challenge audit packet did not match expected request"
                )
            }
        }
    }
}

impl Error for MerkleCommitmentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::EndianBoundary(err) => Some(err),
            Self::CanonicalCodec(err) => Some(err),
            Self::EmptyCanonicalEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownCommitmentSchemeName { .. }
            | Self::UnknownCommitmentSchemeWireCode { .. }
            | Self::UnknownDisclosureModeName { .. }
            | Self::UnknownDisclosureModeWireCode { .. }
            | Self::UnknownCodecKindName { .. }
            | Self::UnknownCodecKindWireCode { .. }
            | Self::UnexpectedRootFieldKind { .. }
            | Self::AllZeroMerkleRoot { .. }
            | Self::NonCanonicalBlake3RootPadding
            | Self::PublicPlaintextRequiresCtMerkle512 { .. }
            | Self::AbsentPlaintextCarriesNonZeroRoot
            | Self::FormDescriptorMismatch
            | Self::ViewDoesNotMatchForm
            | Self::EncodedHeaderTagMismatch
            | Self::NonCanonicalReencoding
            | Self::InvalidVerificationSecretDescriptor { .. }
            | Self::AllZeroVerificationSecret
            | Self::OutboardLengthPrefixMismatch { .. }
            | Self::OutboardExceedsMaxPayloadBytes { .. }
            | Self::OutboardByteLengthMismatch { .. }
            | Self::SliceRangeOutOfBounds { .. }
            | Self::SliceLeafGeometryMismatch { .. }
            | Self::SliceFinalLeafLengthMismatch { .. }
            | Self::SliceBoundaryWitnessLengthMismatch { .. }
            | Self::SliceProofLengthPrefixMismatch { .. }
            | Self::SliceProofByteLengthMismatch { .. }
            | Self::AllZeroChallengeNonce
            | Self::ChallengeLeafIndexOutOfBounds { .. }
            | Self::ChallengeLeafByteLengthMismatch { .. }
            | Self::ChallengePathLengthPrefixMismatch { .. }
            | Self::ChallengePathByteLengthMismatch { .. }
            | Self::CustodyChallengeRelationMismatch => None,
        }
    }
}
