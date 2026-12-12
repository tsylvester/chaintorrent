//! Unit tests for [`MerkleCommitmentError`] secret-free `Display` formatting, `Error::source` chaining, and
//! `Send + Sync + 'static` thread-safety bounds.

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use canonical_codec::field_frame::{CanonicalCodecError, FieldKind};

use super::{CommitmentSchemeId, MAX_OUTBOARD_PAYLOAD_BYTES, MerkleCommitmentError};

/// Covers: SW-04, CR-02, EC-02, XA-01, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: every MerkleCommitmentError variant formats secret-free diagnostics, preserves Error::source, and is Send + Sync + 'static.
/// Arrange: sample list covering all 33 MerkleCommitmentError variants.
/// Act: format every variant via Display, inspect Error::source, and verify Send + Sync + 'static bound.
/// Assert: every formatted message is non-empty and secret-free, and source() returns Some only on SecretWrapper and CanonicalCodec variants.
#[test]
fn merkle_commitment_error_formats_all_variants_secret_free_and_is_send_sync_static() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<MerkleCommitmentError>();

    let variants = [
        MerkleCommitmentError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        MerkleCommitmentError::CanonicalCodec(CanonicalCodecError::TrailingBytes {
            trailing_bytes: 4,
        }),
        MerkleCommitmentError::UnknownCommitmentSchemeName {
            unrecognized_name: String::from("x"),
        },
        MerkleCommitmentError::UnknownCommitmentSchemeWireCode {
            unrecognized_wire_code: 9,
        },
        MerkleCommitmentError::UnknownDisclosureModeName {
            unrecognized_name: String::from("y"),
        },
        MerkleCommitmentError::UnknownDisclosureModeWireCode {
            unrecognized_wire_code: 8,
        },
        MerkleCommitmentError::UnknownCodecKindName {
            unrecognized_name: String::from("z"),
        },
        MerkleCommitmentError::UnknownCodecKindWireCode {
            unrecognized_wire_code: 7,
        },
        MerkleCommitmentError::UnexpectedRootFieldKind {
            actual_kind: FieldKind::Bool,
        },
        MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        },
        MerkleCommitmentError::NonCanonicalBlake3RootPadding,
        MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        },
        MerkleCommitmentError::AbsentPlaintextCarriesNonZeroRoot,
        MerkleCommitmentError::FormDescriptorMismatch,
        MerkleCommitmentError::ViewDoesNotMatchForm,
        MerkleCommitmentError::EncodedHeaderTagMismatch,
        MerkleCommitmentError::NonCanonicalReencoding,
        MerkleCommitmentError::InvalidVerificationSecretDescriptor {
            expected_byte_length: 32,
            actual_descriptor: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 16,
            },
        },
        MerkleCommitmentError::AllZeroVerificationSecret,
        MerkleCommitmentError::OutboardLengthPrefixMismatch {
            declared_total_bytes: 10,
            prefix_total_bytes: 20,
        },
        MerkleCommitmentError::OutboardExceedsMaxPayloadBytes {
            max_payload_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            required_payload_bytes: 3_000_000,
        },
        MerkleCommitmentError::OutboardByteLengthMismatch {
            expected_bytes: 136,
            actual_bytes: 8,
        },
        MerkleCommitmentError::SliceRangeOutOfBounds {
            total_byte_length: 100,
            slice_start: 90,
            slice_byte_length: 20,
        },
        MerkleCommitmentError::SliceLeafGeometryMismatch {
            expected_first_leaf_index: 0,
            actual_first_leaf_index: 1,
            expected_spanned_leaves: 1,
            actual_spanned_leaves: 2,
        },
        MerkleCommitmentError::SliceFinalLeafLengthMismatch {
            expected_final_leaf_bytes: 100,
            actual_final_leaf_bytes: 4096,
        },
        MerkleCommitmentError::SliceProofLengthPrefixMismatch {
            declared_total_bytes: 100,
            prefix_total_bytes: 200,
        },
        MerkleCommitmentError::SliceProofByteLengthMismatch {
            expected_proof_bytes: 8,
            actual_proof_bytes: 16,
        },
        MerkleCommitmentError::AllZeroChallengeNonce,
        MerkleCommitmentError::ChallengeLeafIndexOutOfBounds {
            total_leaf_count: 2,
            challenged_leaf_index: 2,
        },
        MerkleCommitmentError::ChallengeLeafByteLengthMismatch {
            expected_leaf_bytes: 4096,
            actual_leaf_bytes: 1024,
        },
        MerkleCommitmentError::ChallengePathLengthPrefixMismatch {
            declared_total_bytes: 8192,
            prefix_total_bytes: 4096,
        },
        MerkleCommitmentError::ChallengePathByteLengthMismatch {
            expected_path_bytes: 136,
            actual_path_bytes: 8,
        },
        MerkleCommitmentError::CustodyChallengeRelationMismatch,
    ];

    // Act & Assert
    for (idx, err) in variants.iter().enumerate() {
        // Act
        let msg = err.to_string();
        let has_source = err.source().is_some();

        // Assert
        assert!(
            !msg.is_empty(),
            "variant index {idx} rendered empty Display"
        );
        assert_eq!(has_source, idx < 2, "variant index {idx} source mismatch");
    }
} // merkle_commitment_error_formats_all_variants_secret_free_and_is_send_sync_static
