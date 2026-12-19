//! Unit tests proving `From<CtMerkleDeclarationError>`, `From<HashingDeclarationError>`, exhaustive
//! `CtMerkleError::category` failure classification, member identity, `ValueRefusal` dispositions, and thread-safety
//! bounds for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use hashing_port::declaration::{
    HashingCrossSlotRelation, HashingDeclarationError, HashingIdentifier, HashingInputSlot,
    HashingOperationKind,
};
use hashing_port::error::{HashingDisposition, HashingRecoverableDisposition};

use crate::declaration::{
    CtMerkleDeclarationError, CtMerkleSpongeMode, CtMerkleTreeCompressionMode,
};

use super::{
    CtMerkleChallengeField, CtMerkleError, CtMerkleErrorIdentifierSet, CtMerkleFailureCategory,
    CtMerkleHashingErrorParams, CtMerkleSingleUseRecovery,
};

/// Covers: CR-02@v3, EC-02@v2, BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2
/// Contract: From<CtMerkleDeclarationError> and From<HashingDeclarationError> wrap upstream declaration errors unchanged, and CtMerkleError::category classifies declaration/identifier refusals as Declaration and stage/ResumeByKey/slot/disclosure refusals as InputOrDisclosure.
/// Arrange: upstream CtMerkleDeclarationError and HashingDeclarationError values converted via From::from, UnrecognizedIdentifierName, and all eight InputOrDisclosure variants (including ResumeByKeyUnsupported).
/// Act: evaluate CtMerkleError::from on both upstream declaration errors and query CtMerkleError::category across all eleven variants.
/// Assert: From::from produces Declaration(error) and HashingDeclaration(error) unchanged, and category returns Declaration for the three declaration variants and InputOrDisclosure for all eight stage/ResumeByKey/disclosure variants.
#[test]
fn from_upstream_declarations_and_category_classify_declaration_and_input_disclosure_variants() {
    // Arrange
    let upstream_ct_declaration = CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode;
    let upstream_hashing_declaration = HashingDeclarationError::EmptyDomainTagForSeparatedMode;
    let unrecognized_identifier = CtMerkleError::UnrecognizedIdentifierName {
        identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
        unrecognized_name: String::from("bogus"),
    };
    let input_or_disclosure_cases = [
        (
            "BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2:operation_kind_mismatch",
            CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::CommitMerkle,
                actual: HashingOperationKind::VerifySliceProof,
            },
        ),
        (
            "BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2:resume_by_key_unsupported",
            CtMerkleError::ResumeByKeyUnsupported {
                operation: HashingOperationKind::CommitMerkle,
            },
        ),
        (
            "BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2:cross_slot_relation_violation",
            CtMerkleError::CrossSlotRelationViolation {
                relation: HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice,
            },
        ),
        (
            "BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2:payload_exceeds_capacity_ceiling",
            CtMerkleError::PayloadExceedsCapacityCeiling {
                slot: HashingInputSlot::PayloadBytes,
                max_bytes: 16_777_216,
                actual_bytes: 16_777_217,
            },
        ),
        (
            "BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2:missing_keyed_verification_secret",
            CtMerkleError::MissingKeyedVerificationSecret,
        ),
        (
            "BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2:unexpected_verification_secret",
            CtMerkleError::UnexpectedVerificationSecret {
                compression_mode: CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
            },
        ),
        (
            "BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2:verification_secret_length_mismatch",
            CtMerkleError::VerificationSecretLengthMismatch {
                expected_bytes: 32,
                actual_bytes: 16,
            },
        ),
        (
            "BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2:absent_disclosure_forbids_tree_proof",
            CtMerkleError::AbsentDisclosureForbidsTreeProof,
        ),
    ];

    // Act
    let wrapped_ct_declaration = CtMerkleError::from(upstream_ct_declaration.clone());
    let wrapped_hashing_declaration = CtMerkleError::from(upstream_hashing_declaration.clone());
    let wrapped_ct_category = wrapped_ct_declaration.category();
    let wrapped_hashing_category = wrapped_hashing_declaration.category();
    let unrecognized_category = unrecognized_identifier.category();
    let evaluated_input_or_disclosure =
        input_or_disclosure_cases.map(|(case_name, error_case)| (case_name, error_case.category()));

    // Assert
    assert_eq!(
        wrapped_ct_declaration,
        CtMerkleError::Declaration(upstream_ct_declaration)
    );
    assert_eq!(
        wrapped_hashing_declaration,
        CtMerkleError::HashingDeclaration(upstream_hashing_declaration)
    );
    assert_eq!(wrapped_ct_category, CtMerkleFailureCategory::Declaration);
    assert_eq!(
        wrapped_hashing_category,
        CtMerkleFailureCategory::Declaration
    );
    assert_eq!(unrecognized_category, CtMerkleFailureCategory::Declaration);
    for (case_name, actual_category) in evaluated_input_or_disclosure {
        assert_eq!(
            actual_category,
            CtMerkleFailureCategory::InputOrDisclosure,
            "expected InputOrDisclosure for `{case_name}`"
        );
    }
} // from_upstream_declarations_and_category_classify_declaration_and_input_disclosure_variants

/// Covers: CR-02@v3, EC-02@v2, BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2
/// Contract: CtMerkleError::category classifies every outboard/root, verified-slice, custody-challenge, and sponge/XOF variant into Outboard, VerifiedSlice, CustodyChallenge, or SpongeOrXof.
/// Arrange: exhaustive table of all 24 Outboard (6), VerifiedSlice (10), CustodyChallenge (6), and SpongeOrXof (2) CtMerkleError variants paired with their expected CtMerkleFailureCategory.
/// Act: evaluate CtMerkleError::category on each variant.
/// Assert: every variant returns its exact expected CtMerkleFailureCategory.
#[test]
fn category_classifies_all_outboard_verified_slice_custody_challenge_and_sponge_variants() {
    // Arrange
    let cases = [
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:all_zero_merkle_root",
            CtMerkleError::AllZeroMerkleRoot,
            CtMerkleFailureCategory::Outboard,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:object_length_mismatch",
            CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: 8_192,
                actual_object_bytes: 4_096,
            },
            CtMerkleFailureCategory::Outboard,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:outboard_exceeds_capacity",
            CtMerkleError::OutboardExceedsCapacity {
                max_outboard_bytes: 2_096_128,
                actual_outboard_bytes: 2_096_256,
            },
            CtMerkleFailureCategory::Outboard,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:outboard_byte_length_mismatch",
            CtMerkleError::OutboardByteLengthMismatch {
                total_byte_length: 8_192,
                expected_outboard_bytes: 128,
                actual_outboard_bytes: 64,
            },
            CtMerkleFailureCategory::Outboard,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:outboard_parent_chaining_mismatch",
            CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: 2,
                total_parent_nodes: 7,
            },
            CtMerkleFailureCategory::Outboard,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:outboard_root_mismatch",
            CtMerkleError::OutboardRootMismatch {
                total_byte_length: 32_768,
            },
            CtMerkleFailureCategory::Outboard,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:slice_range_overflow",
            CtMerkleError::SliceRangeOverflow {
                slice_start: u64::MAX,
                slice_byte_length: 4_096,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:slice_length_exceeds_bound",
            CtMerkleError::SliceLengthExceedsBound {
                max_slice_bytes: 16_384,
                actual_slice_bytes: 20_480,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:empty_slice_on_non_empty_object",
            CtMerkleError::EmptySliceOnNonEmptyObject {
                total_byte_length: 8_192,
                slice_start: 0,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:slice_out_of_object_bounds",
            CtMerkleError::SliceOutOfObjectBounds {
                total_byte_length: 8_192,
                slice_start: 4_096,
                slice_byte_length: 8_192,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:slice_leaf_geometry_mismatch",
            CtMerkleError::SliceLeafGeometryMismatch {
                expected_first_leaf_index: 1,
                actual_first_leaf_index: 2,
                expected_spanned_leaves: 2,
                actual_spanned_leaves: 3,
                expected_final_leaf_bytes: 1_024,
                actual_final_leaf_bytes: 2_048,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:slice_boundary_witness_length_mismatch",
            CtMerkleError::SliceBoundaryWitnessLengthMismatch {
                expected_leading_prefix_bytes: 128,
                actual_leading_prefix_bytes: 64,
                expected_trailing_suffix_bytes: 256,
                actual_trailing_suffix_bytes: 192,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:candidate_slice_length_mismatch",
            CtMerkleError::CandidateSliceLengthMismatch {
                expected_slice_bytes: 4_096,
                actual_slice_bytes: 2_048,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:slice_metadata_mismatch",
            CtMerkleError::SliceMetadataMismatch {
                expected_total_bytes: 16_384,
                candidate_total_bytes: 8_192,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:slice_proof_byte_length_mismatch",
            CtMerkleError::SliceProofByteLengthMismatch {
                total_byte_length: 16_384,
                slice_start: 4_096,
                slice_byte_length: 4_096,
                expected_proof_bytes: 128,
                actual_proof_bytes: 64,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:slice_authentication_failed",
            CtMerkleError::SliceAuthenticationFailed {
                total_byte_length: 16_384,
                slice_start: 4_096,
                slice_byte_length: 4_096,
            },
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:all_zero_challenge_nonce",
            CtMerkleError::AllZeroChallengeNonce,
            CtMerkleFailureCategory::CustodyChallenge,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:challenge_packet_mismatch",
            CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::TargetRoot,
            },
            CtMerkleFailureCategory::CustodyChallenge,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:challenge_leaf_out_of_bounds",
            CtMerkleError::ChallengeLeafOutOfBounds {
                total_byte_length: 8_192,
                total_leaf_count: 2,
                challenged_leaf_index: 2,
            },
            CtMerkleFailureCategory::CustodyChallenge,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:challenge_leaf_length_mismatch",
            CtMerkleError::ChallengeLeafLengthMismatch {
                challenged_leaf_index: 1,
                expected_leaf_bytes: 1_024,
                actual_leaf_bytes: 4_096,
            },
            CtMerkleFailureCategory::CustodyChallenge,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:challenge_path_byte_length_mismatch",
            CtMerkleError::ChallengePathByteLengthMismatch {
                total_byte_length: 16_384,
                challenged_leaf_index: 3,
                expected_path_bytes: 128,
                actual_path_bytes: 64,
            },
            CtMerkleFailureCategory::CustodyChallenge,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:challenge_authentication_failed",
            CtMerkleError::ChallengeAuthenticationFailed {
                total_byte_length: 16_384,
                challenged_leaf_index: 3,
            },
            CtMerkleFailureCategory::CustodyChallenge,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:invalid_sponge_customization",
            CtMerkleError::InvalidSpongeCustomization {
                sponge_mode: CtMerkleSpongeMode::DomainSeparatedCshake256,
                domain_tag_bytes: 0,
                max_domain_tag_bytes: 256,
            },
            CtMerkleFailureCategory::SpongeOrXof,
        ),
        (
            "BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2:xof_output_length_out_of_range",
            CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: 1,
                max_bytes: 262_144,
                actual_bytes: 0,
            },
            CtMerkleFailureCategory::SpongeOrXof,
        ),
    ];

    for (case_name, error_value, expected_category) in cases {
        // Act
        let actual_category = error_value.category();

        // Assert
        assert_eq!(actual_category, expected_category, "case `{case_name}`");
    }
} // category_classifies_all_outboard_verified_slice_custody_challenge_and_sponge_variants

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-02@v3, EC-02@v2, BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION
/// Contract: every CtMerkleError reports HashingIdentifier::CtMerkle, HashingRecoverableDisposition::ValueRefusal, and HashingDisposition::ValueRefusal, and all owned error and recovery types satisfy Send + Sync + 'static.
/// Arrange: six representative CtMerkleError values spanning all six CtMerkleFailureCategory domains.
/// Act: evaluate member_identifier, recoverable_disposition, and disposition on each error and verify thread-safety trait bounds.
/// Assert: every call returns CtMerkle and ValueRefusal, and CtMerkleError, CtMerkleSingleUseRecovery, and CtMerkleHashingErrorParams are Send + Sync + 'static.
#[test]
fn member_identifier_and_dispositions_report_ct_merkle_value_refusal_across_all_categories() {
    // Arrange
    let representatives = [
        (
            "BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION:declaration_unrecognized_identifier_name",
            CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::ChallengeField,
                unrecognized_name: String::from("bad_field"),
            },
        ),
        (
            "BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION:input_or_disclosure_missing_keyed_verification_secret",
            CtMerkleError::MissingKeyedVerificationSecret,
        ),
        (
            "BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION:outboard_all_zero_merkle_root",
            CtMerkleError::AllZeroMerkleRoot,
        ),
        (
            "BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION:verified_slice_slice_authentication_failed",
            CtMerkleError::SliceAuthenticationFailed {
                total_byte_length: 4_096,
                slice_start: 0,
                slice_byte_length: 4_096,
            },
        ),
        (
            "BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION:custody_challenge_all_zero_challenge_nonce",
            CtMerkleError::AllZeroChallengeNonce,
        ),
        (
            "BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION:sponge_or_xof_xof_output_length_out_of_range",
            CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: 1,
                max_bytes: 262_144,
                actual_bytes: 300_000,
            },
        ),
    ];

    // Act
    let evaluated = representatives.map(|(case_name, error_value)| {
        (
            case_name,
            error_value.member_identifier(),
            error_value.recoverable_disposition(),
            error_value.disposition(),
        )
    });

    // Assert
    assert_send_sync_static::<CtMerkleError>();
    assert_send_sync_static::<CtMerkleSingleUseRecovery>();
    assert_send_sync_static::<CtMerkleHashingErrorParams>();
    for (case_name, member, recoverable, disposition) in evaluated {
        assert_eq!(
            member,
            HashingIdentifier::CtMerkle,
            "member_identifier `{case_name}`"
        );
        assert_eq!(
            recoverable,
            HashingRecoverableDisposition::ValueRefusal,
            "recoverable_disposition `{case_name}`"
        );
        assert_eq!(
            disposition,
            HashingDisposition::ValueRefusal,
            "disposition `{case_name}`"
        );
    }
} // member_identifier_and_dispositions_report_ct_merkle_value_refusal_across_all_categories
