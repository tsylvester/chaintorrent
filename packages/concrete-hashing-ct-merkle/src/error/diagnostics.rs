//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`CtMerkleError`].

use std::fmt;

use hashing_port::error::BorrowedStdErrorSource;

use super::interface::CtMerkleError;

impl fmt::Display for CtMerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(inner) => {
                write!(f, "CT-Merkle declaration refusal: {inner}")
            }
            Self::HashingDeclaration(inner) => {
                write!(f, "CT-Merkle hashing family declaration refusal: {inner}")
            }
            Self::UnrecognizedIdentifierName {
                identifier_set,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized CT-Merkle `{}` identifier spelling `{unrecognized_name}`",
                identifier_set.name()
            ),
            Self::OperationKindMismatch { expected, actual } => write!(
                f,
                "CT-Merkle operation kind mismatch: expected `{}`, got `{}`",
                expected.name(),
                actual.name()
            ),
            Self::ResumeByKeyUnsupported { operation } => write!(
                f,
                "CT-Merkle pure in-process hashing does not support resume-by-key for operation `{}`",
                operation.name()
            ),
            Self::CrossSlotRelationViolation { relation } => write!(
                f,
                "CT-Merkle cross-slot relation violated: `{}`",
                relation.name()
            ),
            Self::PayloadExceedsCapacityCeiling {
                slot,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "CT-Merkle slot `{}` payload byte length {actual_bytes} exceeds ceiling {max_bytes}",
                slot.name()
            ),
            Self::MissingKeyedVerificationSecret => write!(
                f,
                "CT-Merkle keyed plaintext tree compression requires a 32-byte verification secret"
            ),
            Self::UnexpectedVerificationSecret { compression_mode } => write!(
                f,
                "CT-Merkle tree compression mode `{}` forbids a keyed verification secret",
                compression_mode.name()
            ),
            Self::VerificationSecretLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "CT-Merkle verification secret byte length mismatch: expected {expected_bytes}, got {actual_bytes}"
            ),
            Self::AbsentDisclosureForbidsTreeProof => write!(
                f,
                "CT-Merkle `absent` plaintext-root disclosure mode forbids outboard, slice-proof, and custody-challenge tree proofs"
            ),
            Self::AllZeroMerkleRoot => write!(
                f,
                "CT-Merkle rejected degenerate all-zero 64-byte Merkle root outside absent disclosure mode"
            ),
            Self::ObjectLengthMismatch {
                declared_total_bytes,
                actual_object_bytes,
            } => write!(
                f,
                "CT-Merkle object byte length mismatch: declared {declared_total_bytes}, got {actual_object_bytes}"
            ),
            Self::OutboardExceedsCapacity {
                max_outboard_bytes,
                actual_outboard_bytes,
            } => write!(
                f,
                "CT-Merkle outboard byte length {actual_outboard_bytes} exceeds capacity {max_outboard_bytes}"
            ),
            Self::OutboardByteLengthMismatch {
                total_byte_length,
                expected_outboard_bytes,
                actual_outboard_bytes,
            } => write!(
                f,
                "CT-Merkle outboard byte length mismatch for total_byte_length={total_byte_length}: expected {expected_outboard_bytes}, got {actual_outboard_bytes}"
            ),
            Self::OutboardParentChainingMismatch {
                parent_node_index,
                total_parent_nodes,
            } => write!(
                f,
                "CT-Merkle outboard parent chaining mismatch at parent_node_index={parent_node_index} of total_parent_nodes={total_parent_nodes}"
            ),
            Self::OutboardRootMismatch { total_byte_length } => write!(
                f,
                "CT-Merkle outboard root recomputation mismatch for total_byte_length={total_byte_length}"
            ),
            Self::SliceRangeOverflow {
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "CT-Merkle slice range overflow: slice_start={slice_start}, slice_byte_length={slice_byte_length}"
            ),
            Self::SliceLengthExceedsBound {
                max_slice_bytes,
                actual_slice_bytes,
            } => write!(
                f,
                "CT-Merkle slice byte length {actual_slice_bytes} exceeds bound {max_slice_bytes}"
            ),
            Self::EmptySliceOnNonEmptyObject {
                total_byte_length,
                slice_start,
            } => write!(
                f,
                "CT-Merkle empty slice refused on non-empty object: total_byte_length={total_byte_length}, slice_start={slice_start}"
            ),
            Self::SliceOutOfObjectBounds {
                total_byte_length,
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "CT-Merkle slice out of object bounds: total_byte_length={total_byte_length}, slice_start={slice_start}, slice_byte_length={slice_byte_length}"
            ),
            Self::SliceLeafGeometryMismatch {
                expected_first_leaf_index,
                actual_first_leaf_index,
                expected_spanned_leaves,
                actual_spanned_leaves,
                expected_final_leaf_bytes,
                actual_final_leaf_bytes,
            } => write!(
                f,
                "CT-Merkle slice leaf geometry mismatch: expected first_leaf_index={expected_first_leaf_index}, spanned_leaves={expected_spanned_leaves}, final_leaf_bytes={expected_final_leaf_bytes}; got first_leaf_index={actual_first_leaf_index}, spanned_leaves={actual_spanned_leaves}, final_leaf_bytes={actual_final_leaf_bytes}"
            ),
            Self::SliceBoundaryWitnessLengthMismatch {
                expected_leading_prefix_bytes,
                actual_leading_prefix_bytes,
                expected_trailing_suffix_bytes,
                actual_trailing_suffix_bytes,
            } => write!(
                f,
                "CT-Merkle slice boundary witness byte length mismatch: expected leading_prefix_bytes={expected_leading_prefix_bytes}, trailing_suffix_bytes={expected_trailing_suffix_bytes}; got leading_prefix_bytes={actual_leading_prefix_bytes}, trailing_suffix_bytes={actual_trailing_suffix_bytes}"
            ),
            Self::CandidateSliceLengthMismatch {
                expected_slice_bytes,
                actual_slice_bytes,
            } => write!(
                f,
                "CT-Merkle candidate slice byte length mismatch: expected {expected_slice_bytes}, got {actual_slice_bytes}"
            ),
            Self::SliceMetadataMismatch {
                expected_total_bytes,
                candidate_total_bytes,
            } => write!(
                f,
                "CT-Merkle slice total byte length metadata mismatch: expected {expected_total_bytes}, got {candidate_total_bytes}"
            ),
            Self::SliceProofByteLengthMismatch {
                total_byte_length,
                slice_start,
                slice_byte_length,
                expected_proof_bytes,
                actual_proof_bytes,
            } => write!(
                f,
                "CT-Merkle slice proof byte length mismatch for total_byte_length={total_byte_length}, slice_start={slice_start}, slice_byte_length={slice_byte_length}: expected {expected_proof_bytes}, got {actual_proof_bytes}"
            ),
            Self::SliceAuthenticationFailed {
                total_byte_length,
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "CT-Merkle slice authentication failed for total_byte_length={total_byte_length}, slice_start={slice_start}, slice_byte_length={slice_byte_length}"
            ),
            Self::AllZeroChallengeNonce => write!(
                f,
                "CT-Merkle rejected degenerate all-zero 32-byte custody-challenge nonce"
            ),
            Self::ChallengePacketMismatch { mismatched_field } => write!(
                f,
                "CT-Merkle custody-challenge packet mismatch on field `{}`",
                mismatched_field.name()
            ),
            Self::ChallengeLeafOutOfBounds {
                total_byte_length,
                total_leaf_count,
                challenged_leaf_index,
            } => write!(
                f,
                "CT-Merkle custody-challenge leaf index {challenged_leaf_index} out of bounds for total_leaf_count={total_leaf_count} (total_byte_length={total_byte_length})"
            ),
            Self::ChallengeLeafLengthMismatch {
                challenged_leaf_index,
                expected_leaf_bytes,
                actual_leaf_bytes,
            } => write!(
                f,
                "CT-Merkle custody-challenge leaf byte length mismatch at challenged_leaf_index={challenged_leaf_index}: expected {expected_leaf_bytes}, got {actual_leaf_bytes}"
            ),
            Self::ChallengePathByteLengthMismatch {
                total_byte_length,
                challenged_leaf_index,
                expected_path_bytes,
                actual_path_bytes,
            } => write!(
                f,
                "CT-Merkle custody-challenge sibling path byte length mismatch for total_byte_length={total_byte_length}, challenged_leaf_index={challenged_leaf_index}: expected {expected_path_bytes}, got {actual_path_bytes}"
            ),
            Self::ChallengeAuthenticationFailed {
                total_byte_length,
                challenged_leaf_index,
            } => write!(
                f,
                "CT-Merkle custody-challenge authentication failed for total_byte_length={total_byte_length}, challenged_leaf_index={challenged_leaf_index}"
            ),
            Self::InvalidSpongeCustomization {
                sponge_mode,
                domain_tag_bytes,
                max_domain_tag_bytes,
            } => write!(
                f,
                "CT-Merkle invalid sponge customization for mode `{}`: domain_tag_bytes={domain_tag_bytes}, max_domain_tag_bytes={max_domain_tag_bytes}",
                sponge_mode.name()
            ),
            Self::XofOutputLengthOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "CT-Merkle XOF output byte length {actual_bytes} lies outside [{min_bytes}, {max_bytes}]"
            ),
        }
    }
}

impl std::error::Error for CtMerkleError {
    fn source(&self) -> BorrowedStdErrorSource<'_> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::HashingDeclaration(inner) => Some(inner),
            Self::UnrecognizedIdentifierName { .. }
            | Self::OperationKindMismatch { .. }
            | Self::ResumeByKeyUnsupported { .. }
            | Self::CrossSlotRelationViolation { .. }
            | Self::PayloadExceedsCapacityCeiling { .. }
            | Self::MissingKeyedVerificationSecret
            | Self::UnexpectedVerificationSecret { .. }
            | Self::VerificationSecretLengthMismatch { .. }
            | Self::AbsentDisclosureForbidsTreeProof
            | Self::AllZeroMerkleRoot
            | Self::ObjectLengthMismatch { .. }
            | Self::OutboardExceedsCapacity { .. }
            | Self::OutboardByteLengthMismatch { .. }
            | Self::OutboardParentChainingMismatch { .. }
            | Self::OutboardRootMismatch { .. }
            | Self::SliceRangeOverflow { .. }
            | Self::SliceLengthExceedsBound { .. }
            | Self::EmptySliceOnNonEmptyObject { .. }
            | Self::SliceOutOfObjectBounds { .. }
            | Self::SliceLeafGeometryMismatch { .. }
            | Self::SliceBoundaryWitnessLengthMismatch { .. }
            | Self::CandidateSliceLengthMismatch { .. }
            | Self::SliceMetadataMismatch { .. }
            | Self::SliceProofByteLengthMismatch { .. }
            | Self::SliceAuthenticationFailed { .. }
            | Self::AllZeroChallengeNonce
            | Self::ChallengePacketMismatch { .. }
            | Self::ChallengeLeafOutOfBounds { .. }
            | Self::ChallengeLeafLengthMismatch { .. }
            | Self::ChallengePathByteLengthMismatch { .. }
            | Self::ChallengeAuthenticationFailed { .. }
            | Self::InvalidSpongeCustomization { .. }
            | Self::XofOutputLengthOutOfRange { .. } => None,
        }
    }
}
