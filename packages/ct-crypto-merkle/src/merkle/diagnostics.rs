//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter, Result as FmtResult};

use super::interface::{CtMerkleError, VerifyEmptyStreamRootParams};
use super::interface_ops::{
    CtMerkleBuildOutboardPayload, CtMerkleCommitStreamPayload, CtMerkleExtractInclusionPayload,
    CtMerkleExtractSlicePayload, CtMerkleStreamChunkPayload, CtMerkleStreamingHasher,
    CtMerkleStreamingHasherConstructorParams, CtMerkleStreamingOutboardWriter,
    CtMerkleStreamingOutboardWriterConstructorParams, CtMerkleStreamingSliceVerifier,
    CtMerkleStreamingSliceVerifierConstructorParams, CtMerkleVerifyEmptyRootPayload,
    CtMerkleVerifyInclusionPayload, CtMerkleVerifySlicePayload, ExecuteCtMerklePayload, TreeHasher,
};

const fn hasher_mode_label(hasher: &TreeHasher) -> &'static str {
    match hasher {
        TreeHasher::Unkeyed => "unkeyed_cshake256_512",
        TreeHasher::Keyed(_) => "keyed_kmac256_512",
    }
}

impl Debug for VerifyEmptyStreamRootParams<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("VerifyEmptyStreamRootParams")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .finish()
    }
}

impl Debug for CtMerkleStreamingHasherConstructorParams<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleStreamingHasherConstructorParams")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("declared_total_bytes", &self.declared_total_bytes)
            .finish()
    }
}

impl Debug for CtMerkleStreamChunkPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleStreamChunkPayload")
            .field("chunk_byte_length", &self.chunk_bytes.len())
            .finish()
    }
}

impl Debug for CtMerkleStreamingHasher {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleStreamingHasher")
            .field("compression_mode", &hasher_mode_label(&self.hasher))
            .field("declared_total_bytes", &self.declared_total_bytes)
            .field("absorbed_bytes", &self.absorbed_bytes)
            .field("completed_leaves", &self.completed_leaves)
            .field("stack_len", &self.stack_len)
            .field("leaf_buffer_len", &self.leaf_buffer_len)
            .finish()
    }
}

impl Debug for CtMerkleStreamingOutboardWriterConstructorParams<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleStreamingOutboardWriterConstructorParams")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("declared_total_bytes", &self.declared_total_bytes)
            .field("max_outboard_bytes", &self.max_outboard_bytes)
            .finish()
    }
}

impl Debug for CtMerkleStreamingOutboardWriter {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleStreamingOutboardWriter")
            .field("compression_mode", &hasher_mode_label(&self.hasher))
            .field("declared_total_bytes", &self.declared_total_bytes)
            .field("total_leaf_count", &self.total_leaf_count)
            .field("absorbed_bytes", &self.absorbed_bytes)
            .field("completed_leaves", &self.completed_leaves)
            .field("stack_len", &self.stack_len)
            .field("outboard_byte_length", &self.outboard_bytes.len())
            .finish()
    }
}

impl Debug for CtMerkleStreamingSliceVerifierConstructorParams<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleStreamingSliceVerifierConstructorParams")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("expected_root", &self.expected_root)
            .field("total_byte_length", &self.total_byte_length)
            .field("slice_start", &self.slice_start)
            .field("slice_byte_length", &self.slice_byte_length)
            .field("proof_byte_length", &self.proof_bytes.len())
            .field(
                "leading_prefix_byte_length",
                &self.leading_leaf_prefix_bytes.len(),
            )
            .field(
                "trailing_suffix_byte_length",
                &self.trailing_leaf_suffix_bytes.len(),
            )
            .finish()
    }
}

impl Debug for CtMerkleStreamingSliceVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleStreamingSliceVerifier")
            .field("compression_mode", &hasher_mode_label(&self.hasher))
            .field("expected_root", &self.expected_root)
            .field("total_byte_length", &self.total_byte_length)
            .field("slice_start", &self.slice_start)
            .field("slice_byte_length", &self.slice_byte_length)
            .field("current_leaf_index", &self.current_leaf_index)
            .field("verify_stack_len", &self.verify_stack_len)
            .field("slice_bytes_received", &self.slice_bytes_received)
            .finish()
    }
}

impl Debug for CtMerkleCommitStreamPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleCommitStreamPayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("declared_total_bytes", &self.declared_total_bytes)
            .field("chunk_count", &self.chunks.len())
            .finish()
    }
}

impl Debug for CtMerkleBuildOutboardPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleBuildOutboardPayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("declared_total_bytes", &self.declared_total_bytes)
            .field("max_outboard_bytes", &self.max_outboard_bytes)
            .field("chunk_count", &self.chunks.len())
            .finish()
    }
}

impl Debug for CtMerkleVerifyEmptyRootPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleVerifyEmptyRootPayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("candidate_root", &self.candidate_root)
            .finish()
    }
}

impl Debug for CtMerkleExtractSlicePayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleExtractSlicePayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("expected_root", &self.expected_root)
            .field("total_byte_length", &self.total_byte_length)
            .field("slice_start", &self.slice_start)
            .field("slice_byte_length", &self.slice_byte_length)
            .field("object_byte_length", &self.object_bytes.len())
            .field("outboard_byte_length", &self.outboard_bytes.len())
            .finish()
    }
}

impl Debug for CtMerkleVerifySlicePayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleVerifySlicePayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("expected_root", &self.expected_root)
            .field("total_byte_length", &self.total_byte_length)
            .field("slice_start", &self.slice_start)
            .field("slice_byte_length", &self.slice_byte_length)
            .field("proof_byte_length", &self.proof_bytes.len())
            .field("chunk_count", &self.slice_chunks.len())
            .finish()
    }
}

impl Debug for CtMerkleExtractInclusionPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleExtractInclusionPayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("expected_root", &self.expected_root)
            .field("total_byte_length", &self.total_byte_length)
            .field("leaf_index", &self.leaf_index)
            .field("object_byte_length", &self.object_bytes.len())
            .field("outboard_byte_length", &self.outboard_bytes.len())
            .finish()
    }
}

impl Debug for CtMerkleVerifyInclusionPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CtMerkleVerifyInclusionPayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("expected_root", &self.expected_root)
            .field("total_byte_length", &self.total_byte_length)
            .field("leaf_index", &self.leaf_index)
            .field("leaf_byte_length", &self.leaf_bytes.len())
            .field(
                "inclusion_path_byte_length",
                &self.inclusion_path_bytes.len(),
            )
            .finish()
    }
}

impl Debug for ExecuteCtMerklePayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::CommitStream(p) => f.debug_tuple("CommitStream").field(p).finish(),
            Self::BuildOutboard(p) => f.debug_tuple("BuildOutboard").field(p).finish(),
            Self::VerifyEmptyRoot(p) => f.debug_tuple("VerifyEmptyRoot").field(p).finish(),
            Self::ExtractSlice(p) => f.debug_tuple("ExtractSlice").field(p).finish(),
            Self::VerifySlice(p) => f.debug_tuple("VerifySlice").field(p).finish(),
            Self::ExtractInclusion(p) => f.debug_tuple("ExtractInclusion").field(p).finish(),
            Self::VerifyInclusion(p) => f.debug_tuple("VerifyInclusion").field(p).finish(),
        }
    }
}

impl Display for CtMerkleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::EndianBoundary(inner) => write!(f, "Merkle u64le header refusal: {inner}"),
            Self::UnknownCompressionModeName { unrecognized_name } => write!(
                f,
                "unrecognized CT-MERKLE-512-4K-V1 compression mode '{unrecognized_name}'"
            ),
            Self::UnknownCompressionModeWireCode { wire_code } => write!(
                f,
                "unrecognized CT-MERKLE-512-4K-V1 compression mode wire code {wire_code}"
            ),
            Self::UnexpectedVerificationSecret => {
                write!(f, "unkeyed CT-MERKLE-512-4K-V1 forbids verification_secret")
            }
            Self::MissingVerificationSecret => {
                write!(
                    f,
                    "keyed CT-MERKLE-512-4K-V1 requires a 32-byte verification_secret"
                )
            }
            Self::InvalidVerificationSecretForm { expected, actual } => write!(
                f,
                "invalid verification secret form {actual}; expected {expected}"
            ),
            Self::VerificationSecretLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "verification secret byte length {actual_bytes} does not match {expected_bytes}"
            ),
            Self::AllZeroRoot => {
                write!(f, "all-zero 64-byte CT-MERKLE-512-4K-V1 root is forbidden")
            }
            Self::EmptyLeafRootMismatch => write!(
                f,
                "candidate root does not match canonical 0-byte empty-leaf CT-MERKLE-512-4K-V1 root"
            ),
            Self::StreamLengthOverflow {
                absorbed_bytes,
                chunk_bytes,
            } => write!(
                f,
                "streaming chunk of {chunk_bytes} bytes overflowed u64 length at {absorbed_bytes}"
            ),
            Self::StreamExceedsDeclaredLength {
                declared_total_bytes,
                attempted_total_bytes,
            } => write!(
                f,
                "streamed byte count {attempted_total_bytes} exceeds declared {declared_total_bytes}"
            ),
            Self::DeclaredLengthMismatch {
                declared_total_bytes,
                actual_total_bytes,
            } => write!(
                f,
                "actual stream byte length {actual_total_bytes} differs from declared {declared_total_bytes}"
            ),
            Self::StackDepthOverflow { max_depth } => write!(
                f,
                "Merkle O(log N) stack exceeded maximum depth {max_depth}"
            ),
            Self::OutboardCapacityExceeded {
                max_outboard_bytes,
                required_outboard_bytes,
            } => write!(
                f,
                "required outboard byte length {required_outboard_bytes} exceeds maximum {max_outboard_bytes}"
            ),
            Self::OutboardByteLengthMismatch {
                total_byte_length,
                expected_outboard_bytes,
                actual_outboard_bytes,
            } => write!(
                f,
                "outboard byte length {actual_outboard_bytes} differs from expected {expected_outboard_bytes} for {total_byte_length}-byte object"
            ),
            Self::OutboardHeaderLengthMismatch {
                expected_total_bytes,
                header_total_bytes,
            } => write!(
                f,
                "outboard u64le header length {header_total_bytes} differs from expected {expected_total_bytes}"
            ),
            Self::OutboardRootMismatch { total_byte_length } => write!(
                f,
                "outboard root mismatch for {total_byte_length}-byte object"
            ),
            Self::OutboardParentChainingMismatch {
                parent_node_index,
                total_parent_nodes,
            } => write!(
                f,
                "outboard parent chaining mismatch at slot {parent_node_index} of {total_parent_nodes}"
            ),
            Self::SliceLengthExceedsCeiling {
                max_slice_bytes,
                actual_slice_bytes,
            } => write!(
                f,
                "slice byte length {actual_slice_bytes} exceeds verified-slice ceiling {max_slice_bytes}"
            ),
            Self::SliceRangeOverflow {
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "slice range [{slice_start} .. +{slice_byte_length}) overflowed u64"
            ),
            Self::EmptySliceOnNonEmptyObject {
                total_byte_length,
                slice_start,
            } => write!(
                f,
                "empty 0-byte slice at offset {slice_start} is forbidden on {total_byte_length}-byte object"
            ),
            Self::SliceOutOfBounds {
                total_byte_length,
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "slice [{slice_start} .. +{slice_byte_length}) exceeds object length {total_byte_length}"
            ),
            Self::SliceBoundaryWitnessLengthMismatch {
                expected_leading_prefix_bytes,
                actual_leading_prefix_bytes,
                expected_trailing_suffix_bytes,
                actual_trailing_suffix_bytes,
            } => write!(
                f,
                "slice boundary witness lengths ({actual_leading_prefix_bytes}, {actual_trailing_suffix_bytes}) differ from expected ({expected_leading_prefix_bytes}, {expected_trailing_suffix_bytes})"
            ),
            Self::SliceProofByteLengthMismatch {
                expected_proof_bytes,
                actual_proof_bytes,
            } => write!(
                f,
                "slice proof byte length {actual_proof_bytes} differs from expected {expected_proof_bytes}"
            ),
            Self::SliceProofHeaderMismatch {
                expected_total_bytes,
                header_total_bytes,
            } => write!(
                f,
                "slice proof u64le header {header_total_bytes} differs from expected {expected_total_bytes}"
            ),
            Self::SliceChunkExceedsDeclaredLength {
                expected_slice_bytes,
                attempted_slice_bytes,
            } => write!(
                f,
                "streamed slice byte count {attempted_slice_bytes} exceeds declared {expected_slice_bytes}"
            ),
            Self::SliceIncompleteAtFinalize {
                expected_slice_bytes,
                actual_slice_bytes,
            } => write!(
                f,
                "slice stream finalized at {actual_slice_bytes} bytes before declared {expected_slice_bytes}"
            ),
            Self::SliceAuthenticationFailed {
                total_byte_length,
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "slice authentication failed for [{slice_start} .. +{slice_byte_length}) in {total_byte_length}-byte object"
            ),
            Self::InclusionLeafOutOfBounds {
                total_byte_length,
                total_leaf_count,
                leaf_index,
            } => write!(
                f,
                "inclusion leaf index {leaf_index} exceeds leaf count {total_leaf_count} ({total_byte_length} bytes)"
            ),
            Self::InclusionLeafByteLengthMismatch {
                leaf_index,
                expected_leaf_bytes,
                actual_leaf_bytes,
            } => write!(
                f,
                "inclusion leaf {leaf_index} byte length {actual_leaf_bytes} differs from expected {expected_leaf_bytes}"
            ),
            Self::InclusionPathByteLengthMismatch {
                leaf_index,
                expected_path_bytes,
                actual_path_bytes,
            } => write!(
                f,
                "inclusion path byte length {actual_path_bytes} for leaf {leaf_index} differs from expected {expected_path_bytes}"
            ),
            Self::InclusionPathHeaderMismatch {
                expected_total_bytes,
                header_total_bytes,
            } => write!(
                f,
                "inclusion path u64le header {header_total_bytes} differs from expected {expected_total_bytes}"
            ),
            Self::InclusionAuthenticationFailed {
                total_byte_length,
                leaf_index,
            } => write!(
                f,
                "inclusion proof authentication failed for leaf {leaf_index} in {total_byte_length}-byte object"
            ),
        }
    }
}

impl Error for CtMerkleError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::EndianBoundary(inner) => Some(inner),
            Self::UnknownCompressionModeName { .. }
            | Self::UnknownCompressionModeWireCode { .. }
            | Self::UnexpectedVerificationSecret
            | Self::MissingVerificationSecret
            | Self::InvalidVerificationSecretForm { .. }
            | Self::VerificationSecretLengthMismatch { .. }
            | Self::AllZeroRoot
            | Self::EmptyLeafRootMismatch
            | Self::StreamLengthOverflow { .. }
            | Self::StreamExceedsDeclaredLength { .. }
            | Self::DeclaredLengthMismatch { .. }
            | Self::StackDepthOverflow { .. }
            | Self::OutboardCapacityExceeded { .. }
            | Self::OutboardByteLengthMismatch { .. }
            | Self::OutboardHeaderLengthMismatch { .. }
            | Self::OutboardRootMismatch { .. }
            | Self::OutboardParentChainingMismatch { .. }
            | Self::SliceLengthExceedsCeiling { .. }
            | Self::SliceRangeOverflow { .. }
            | Self::EmptySliceOnNonEmptyObject { .. }
            | Self::SliceOutOfBounds { .. }
            | Self::SliceBoundaryWitnessLengthMismatch { .. }
            | Self::SliceProofByteLengthMismatch { .. }
            | Self::SliceProofHeaderMismatch { .. }
            | Self::SliceChunkExceedsDeclaredLength { .. }
            | Self::SliceIncompleteAtFinalize { .. }
            | Self::SliceAuthenticationFailed { .. }
            | Self::InclusionLeafOutOfBounds { .. }
            | Self::InclusionLeafByteLengthMismatch { .. }
            | Self::InclusionPathByteLengthMismatch { .. }
            | Self::InclusionPathHeaderMismatch { .. }
            | Self::InclusionAuthenticationFailed { .. } => None,
        }
    }
}
