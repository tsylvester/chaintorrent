//! Unit tests proving `std::error::Error::source` delegation vs local `None` across all `35` [`CtMerkleError`]
//! variants and structural `PartialEq` / `Eq` semantics across error variants and single-use recovery carriers for
//! [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use hashing_port::declaration::{
    HashingCrossSlotRelation, HashingDeclarationError, HashingInputSlot, HashingOperationKind,
    HashingSingleUseInputFormOverrides, HashingSingleUseInputProductConstructorParamsOverrides,
    HashingSingleUseInputViewOverrides, build_hashing_single_use_input_form,
    build_hashing_single_use_input_product, build_hashing_single_use_input_view,
};

use crate::declaration::{
    CtMerkleDeclarationError, CtMerkleSpongeMode, CtMerkleTreeCompressionMode,
};

use super::{
    CtMerkleChallengeField, CtMerkleError, CtMerkleErrorIdentifierSet,
    CtMerkleHashingErrorParamsOverrides, CtMerkleSingleUseRecovery,
    build_ct_merkle_hashing_error_params,
};

/// Covers: CR-02@v3, EC-02@v2, BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3
/// Contract: std::error::Error::source returns Some(inner) strictly on CtMerkleError::Declaration and CtMerkleError::HashingDeclaration and returns None on all 33 locally originated CT-MERKLE-512-4K-V1 refusal variants (including ResumeByKeyUnsupported).
/// Arrange: wrapped CtMerkleDeclarationError and HashingDeclarationError variants alongside all 33 locally originated CtMerkleError variants.
/// Act: invoke std::error::Error::source on both wrapped upstream variants and all 33 local variants.
/// Assert: wrapped Declaration and HashingDeclaration variants borrow their exact inner errors via source(), and every local variant returns None.
#[test]
fn error_source_delegates_strictly_on_wrapped_declarations_and_returns_none_on_all_local_variants()
{
    // Arrange
    let inner_ct_decl = CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode;
    let inner_hashing_decl = HashingDeclarationError::AllZeroCustodyChallengeNonce;
    let wrapped_ct_decl = CtMerkleError::Declaration(inner_ct_decl.clone());
    let wrapped_hashing_decl = CtMerkleError::HashingDeclaration(inner_hashing_decl.clone());
    let local_variants = [
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:unrecognized_identifier_name",
            CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
                unrecognized_name: String::from("bad_cat"),
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:operation_kind_mismatch",
            CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::CommitMerkle,
                actual: HashingOperationKind::ExpandXof,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:resume_by_key_unsupported",
            CtMerkleError::ResumeByKeyUnsupported {
                operation: HashingOperationKind::AnswerCustodyChallenge,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:cross_slot_relation_violation",
            CtMerkleError::CrossSlotRelationViolation {
                relation: HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:payload_exceeds_capacity_ceiling",
            CtMerkleError::PayloadExceedsCapacityCeiling {
                slot: HashingInputSlot::ObjectBytes,
                max_bytes: 16_777_216,
                actual_bytes: 16_777_220,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:missing_keyed_verification_secret",
            CtMerkleError::MissingKeyedVerificationSecret,
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:unexpected_verification_secret",
            CtMerkleError::UnexpectedVerificationSecret {
                compression_mode: CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:verification_secret_length_mismatch",
            CtMerkleError::VerificationSecretLengthMismatch {
                expected_bytes: 32,
                actual_bytes: 24,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:absent_disclosure_forbids_tree_proof",
            CtMerkleError::AbsentDisclosureForbidsTreeProof,
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:all_zero_merkle_root",
            CtMerkleError::AllZeroMerkleRoot,
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:object_length_mismatch",
            CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: 12_288,
                actual_object_bytes: 8_192,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:outboard_exceeds_capacity",
            CtMerkleError::OutboardExceedsCapacity {
                max_outboard_bytes: 2_096_128,
                actual_outboard_bytes: 2_096_256,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:outboard_byte_length_mismatch",
            CtMerkleError::OutboardByteLengthMismatch {
                total_byte_length: 12_288,
                expected_outboard_bytes: 256,
                actual_outboard_bytes: 128,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:outboard_parent_chaining_mismatch",
            CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: 4,
                total_parent_nodes: 9,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:outboard_root_mismatch",
            CtMerkleError::OutboardRootMismatch {
                total_byte_length: 20_480,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:slice_range_overflow",
            CtMerkleError::SliceRangeOverflow {
                slice_start: 18_446_744_073_709_551_600,
                slice_byte_length: 4_096,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:slice_length_exceeds_bound",
            CtMerkleError::SliceLengthExceedsBound {
                max_slice_bytes: 16_384,
                actual_slice_bytes: 32_768,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:empty_slice_on_non_empty_object",
            CtMerkleError::EmptySliceOnNonEmptyObject {
                total_byte_length: 8_192,
                slice_start: 4_096,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:slice_out_of_object_bounds",
            CtMerkleError::SliceOutOfObjectBounds {
                total_byte_length: 8_192,
                slice_start: 6_144,
                slice_byte_length: 4_096,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:slice_leaf_geometry_mismatch",
            CtMerkleError::SliceLeafGeometryMismatch {
                expected_first_leaf_index: 1,
                actual_first_leaf_index: 2,
                expected_spanned_leaves: 2,
                actual_spanned_leaves: 3,
                expected_final_leaf_bytes: 512,
                actual_final_leaf_bytes: 1_024,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:slice_boundary_witness_length_mismatch",
            CtMerkleError::SliceBoundaryWitnessLengthMismatch {
                expected_leading_prefix_bytes: 64,
                actual_leading_prefix_bytes: 32,
                expected_trailing_suffix_bytes: 128,
                actual_trailing_suffix_bytes: 96,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:candidate_slice_length_mismatch",
            CtMerkleError::CandidateSliceLengthMismatch {
                expected_slice_bytes: 4_096,
                actual_slice_bytes: 3_072,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:slice_metadata_mismatch",
            CtMerkleError::SliceMetadataMismatch {
                expected_total_bytes: 65_536,
                candidate_total_bytes: 32_768,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:slice_proof_byte_length_mismatch",
            CtMerkleError::SliceProofByteLengthMismatch {
                total_byte_length: 32_768,
                slice_start: 4_096,
                slice_byte_length: 8_192,
                expected_proof_bytes: 384,
                actual_proof_bytes: 256,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:slice_authentication_failed",
            CtMerkleError::SliceAuthenticationFailed {
                total_byte_length: 32_768,
                slice_start: 8_192,
                slice_byte_length: 4_096,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:all_zero_challenge_nonce",
            CtMerkleError::AllZeroChallengeNonce,
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:challenge_packet_mismatch",
            CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::ChallengedLeafIndex,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:challenge_leaf_out_of_bounds",
            CtMerkleError::ChallengeLeafOutOfBounds {
                total_byte_length: 16_384,
                total_leaf_count: 4,
                challenged_leaf_index: 5,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:challenge_leaf_length_mismatch",
            CtMerkleError::ChallengeLeafLengthMismatch {
                challenged_leaf_index: 3,
                expected_leaf_bytes: 512,
                actual_leaf_bytes: 4_096,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:challenge_path_byte_length_mismatch",
            CtMerkleError::ChallengePathByteLengthMismatch {
                total_byte_length: 36_864,
                challenged_leaf_index: 8,
                expected_path_bytes: 256,
                actual_path_bytes: 192,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:challenge_authentication_failed",
            CtMerkleError::ChallengeAuthenticationFailed {
                total_byte_length: 36_864,
                challenged_leaf_index: 6,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:invalid_sponge_customization",
            CtMerkleError::InvalidSpongeCustomization {
                sponge_mode: CtMerkleSpongeMode::DomainSeparatedCshake256,
                domain_tag_bytes: 300,
                max_domain_tag_bytes: 256,
            },
        ),
        (
            "BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3:xof_output_length_out_of_range",
            CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: 1,
                max_bytes: 262_144,
                actual_bytes: 262_145,
            },
        ),
    ];

    // Act
    let ct_decl_source = wrapped_ct_decl.source();
    let hashing_decl_source = wrapped_hashing_decl.source();
    let local_sources = local_variants
        .each_ref()
        .map(|(case_name, local_error)| (*case_name, local_error.source()));

    // Assert
    assert_eq!(
        ct_decl_source.and_then(|err| err.downcast_ref::<CtMerkleDeclarationError>()),
        Some(&inner_ct_decl)
    );
    assert_eq!(
        hashing_decl_source.and_then(|err| err.downcast_ref::<HashingDeclarationError>()),
        Some(&inner_hashing_decl)
    );
    for (case_name, actual_source) in local_sources {
        assert!(
            actual_source.is_none(),
            "local variant `{case_name}` must return source() == None"
        );
    }
} // error_source_delegates_strictly_on_wrapped_declarations_and_returns_none_on_all_local_variants

/// Covers: CR-02@v3, EC-02@v2, BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3
/// Contract: PartialEq and Eq compare CtMerkleError discriminants and carried non-secret coordinate fields (including ResumeByKeyUnsupported) across all configurations and compare CtMerkleSingleUseRecovery (including constant-time SingleUseWrapper equality on UnconsumedWrapper) and CtMerkleHashingErrorParams under test configuration.
/// Arrange: matching and field-differing CtMerkleError instances across slice authentication, leaf-geometry, boundary-witness, ResumeByKeyUnsupported, and challenge-field variants, plus matching and differing CtMerkleHashingErrorParams across Empty, SingleUseProduct, and UnconsumedWrapper built via build_ct_merkle_hashing_error_params.
/// Act: compare pairs for equality and inequality.
/// Assert: identical variants and fields compare equal, differing coordinate, operation, or discriminant pairs compare unequal, and test-configuration CtMerkleHashingErrorParams equality distinguishes Empty, SingleUseProduct, UnconsumedWrapper, and differing single-use payloads.
#[test]
fn partial_eq_and_eq_compare_discriminants_coordinates_and_test_recovery_carriers() {
    // Arrange
    let slice_a = CtMerkleError::SliceAuthenticationFailed {
        total_byte_length: 16_384,
        slice_start: 4_096,
        slice_byte_length: 4_096,
    };
    let slice_a_copy = CtMerkleError::SliceAuthenticationFailed {
        total_byte_length: 16_384,
        slice_start: 4_096,
        slice_byte_length: 4_096,
    };
    let slice_diff_offset = CtMerkleError::SliceAuthenticationFailed {
        total_byte_length: 16_384,
        slice_start: 8_192,
        slice_byte_length: 4_096,
    };
    let geometry_a = CtMerkleError::SliceLeafGeometryMismatch {
        expected_first_leaf_index: 1,
        actual_first_leaf_index: 2,
        expected_spanned_leaves: 3,
        actual_spanned_leaves: 4,
        expected_final_leaf_bytes: 512,
        actual_final_leaf_bytes: 1_024,
    };
    let geometry_a_copy = CtMerkleError::SliceLeafGeometryMismatch {
        expected_first_leaf_index: 1,
        actual_first_leaf_index: 2,
        expected_spanned_leaves: 3,
        actual_spanned_leaves: 4,
        expected_final_leaf_bytes: 512,
        actual_final_leaf_bytes: 1_024,
    };
    let geometry_diff_final_bytes = CtMerkleError::SliceLeafGeometryMismatch {
        expected_first_leaf_index: 1,
        actual_first_leaf_index: 2,
        expected_spanned_leaves: 3,
        actual_spanned_leaves: 4,
        expected_final_leaf_bytes: 512,
        actual_final_leaf_bytes: 2_048,
    };
    let witness_a = CtMerkleError::SliceBoundaryWitnessLengthMismatch {
        expected_leading_prefix_bytes: 64,
        actual_leading_prefix_bytes: 32,
        expected_trailing_suffix_bytes: 128,
        actual_trailing_suffix_bytes: 96,
    };
    let witness_a_copy = CtMerkleError::SliceBoundaryWitnessLengthMismatch {
        expected_leading_prefix_bytes: 64,
        actual_leading_prefix_bytes: 32,
        expected_trailing_suffix_bytes: 128,
        actual_trailing_suffix_bytes: 96,
    };
    let witness_diff_suffix = CtMerkleError::SliceBoundaryWitnessLengthMismatch {
        expected_leading_prefix_bytes: 64,
        actual_leading_prefix_bytes: 32,
        expected_trailing_suffix_bytes: 128,
        actual_trailing_suffix_bytes: 112,
    };
    let resume_a = CtMerkleError::ResumeByKeyUnsupported {
        operation: HashingOperationKind::CommitMerkle,
    };
    let resume_a_copy = CtMerkleError::ResumeByKeyUnsupported {
        operation: HashingOperationKind::CommitMerkle,
    };
    let resume_diff_operation = CtMerkleError::ResumeByKeyUnsupported {
        operation: HashingOperationKind::ExpandXof,
    };
    let challenge_mismatch = CtMerkleError::ChallengePacketMismatch {
        mismatched_field: CtMerkleChallengeField::ChallengeNonce,
    };

    let empty_params_a =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides::default());
    let empty_params_b =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides::default());
    let product_params_a =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::SingleUseProduct(
                build_hashing_single_use_input_product(
                    HashingSingleUseInputProductConstructorParamsOverrides::default(),
                ),
            )),
        });
    let product_params_b =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::SingleUseProduct(
                build_hashing_single_use_input_product(
                    HashingSingleUseInputProductConstructorParamsOverrides::default(),
                ),
            )),
        });
    let diff_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let diff_single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: diff_secret_form,
    };
    let product_params_diff_payload =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::SingleUseProduct(
                build_hashing_single_use_input_product(
                    HashingSingleUseInputProductConstructorParamsOverrides {
                        form: Some(build_hashing_single_use_input_form(
                            HashingSingleUseInputFormOverrides {
                                single_use_form: Some(diff_single_use_form),
                            },
                        )),
                        view: Some(build_hashing_single_use_input_view(
                            HashingSingleUseInputViewOverrides {
                                single_use_input: Some(build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(diff_single_use_form),
                                        material: Some(SingleUseMaterial::Secret(
                                            build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(diff_secret_form),
                                                    secret_bytes: Some(vec![0xFE; 16]),
                                                },
                                            ),
                                        )),
                                    },
                                )),
                            },
                        )),
                    },
                ),
            )),
        });
    let wrapper_params_a =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::UnconsumedWrapper(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(diff_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(diff_secret_form),
                            secret_bytes: Some(vec![0xAB; 16]),
                        },
                    ))),
                }),
            )),
        });
    let wrapper_params_b =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::UnconsumedWrapper(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(diff_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(diff_secret_form),
                            secret_bytes: Some(vec![0xAB; 16]),
                        },
                    ))),
                }),
            )),
        });
    let wrapper_params_diff_payload =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::UnconsumedWrapper(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(diff_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(diff_secret_form),
                            secret_bytes: Some(vec![0xCD; 16]),
                        },
                    ))),
                }),
            )),
        });

    // Act
    let equal_slices = slice_a == slice_a_copy;
    let unequal_slice_offsets = slice_a != slice_diff_offset;
    let equal_geometries = geometry_a == geometry_a_copy;
    let unequal_geometries = geometry_a != geometry_diff_final_bytes;
    let equal_witnesses = witness_a == witness_a_copy;
    let unequal_witnesses = witness_a != witness_diff_suffix;
    let equal_resume = resume_a == resume_a_copy;
    let unequal_resume_operation = resume_a != resume_diff_operation;
    let unequal_geometry_vs_witness = geometry_a != witness_a;
    let unequal_discriminants = slice_a != challenge_mismatch;
    let equal_empty_params = empty_params_a == empty_params_b;
    let equal_product_params = product_params_a == product_params_b;
    let equal_wrapper_params = wrapper_params_a == wrapper_params_b;
    let unequal_empty_vs_product = empty_params_a != product_params_a;
    let unequal_empty_vs_wrapper = empty_params_a != wrapper_params_a;
    let unequal_product_vs_wrapper = product_params_a != wrapper_params_a;
    let unequal_single_use_payloads = product_params_a != product_params_diff_payload;
    let unequal_wrapper_payloads = wrapper_params_a != wrapper_params_diff_payload;

    // Assert
    assert!(equal_slices);
    assert!(unequal_slice_offsets);
    assert!(equal_geometries);
    assert!(unequal_geometries);
    assert!(equal_witnesses);
    assert!(unequal_witnesses);
    assert!(equal_resume);
    assert!(unequal_resume_operation);
    assert!(unequal_geometry_vs_witness);
    assert!(unequal_discriminants);
    assert!(equal_empty_params);
    assert!(equal_product_params);
    assert!(equal_wrapper_params);
    assert!(unequal_empty_vs_product);
    assert!(unequal_empty_vs_wrapper);
    assert!(unequal_product_vs_wrapper);
    assert!(unequal_single_use_payloads);
    assert!(unequal_wrapper_payloads);
} // partial_eq_and_eq_compare_discriminants_coordinates_and_test_recovery_carriers
