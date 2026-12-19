//! Unit tests proving deterministic secret-free `Display` and `Debug` diagnostics across all `35` [`CtMerkleError`]
//! variants and secret-bearing single-use recovery carriers for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use hashing_port::declaration::{
    HashingCrossSlotRelation, HashingDeclarationError, HashingDigestSourceInput,
    HashingDigestSourceInputOverrides, HashingInputSlot, HashingOperationKind,
    HashingSecretInputFormOverrides, HashingSecretInputProductConstructorParamsOverrides,
    HashingSecretInputViewOverrides, HashingSingleUseInputFormOverrides,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSingleUseInputViewOverrides,
    build_hashing_digest_source_input, build_hashing_secret_input_form,
    build_hashing_secret_input_product, build_hashing_secret_input_view,
    build_hashing_single_use_input_form, build_hashing_single_use_input_product,
    build_hashing_single_use_input_view,
};

use crate::declaration::{
    CtMerkleDeclarationError, CtMerkleSpongeMode, CtMerkleTreeCompressionMode,
};

use super::{
    CtMerkleChallengeField, CtMerkleError, CtMerkleErrorIdentifierSet,
    CtMerkleHashingErrorParamsOverrides, CtMerkleSingleUseRecovery,
    build_ct_merkle_hashing_error_params,
};

/// Covers: CR-02@v3, EC-02@v2, BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3
/// Contract: Display and Debug on all 35 CtMerkleError variants (including ResumeByKeyUnsupported), CtMerkleSingleUseRecovery (including UnconsumedWrapper), and CtMerkleHashingErrorParams render canonical closed identifier spellings, non-secret coordinate bounds, and form-descriptor summaries while omitting raw secret and single-use payload bytes.
/// Arrange: both wrapped declaration variants, all 33 local CtMerkleError variants with expected canonical tokens, and secret-bearing CtMerkleSingleUseRecovery (DigestSource, SingleUseProduct, and UnconsumedWrapper) / CtMerkleHashingErrorParams carrying sentinel secret bytes.
/// Act: format every CtMerkleError via Display and Debug, and format secret-bearing CtMerkleHashingErrorParams via Debug.
/// Assert: every Display string contains its canonical identifier spellings and non-secret numeric coordinates, and Debug output on secret-bearing recovery params (including UnconsumedWrapper) contains form-descriptor summaries without leaking sentinel secret bytes.
#[test]
fn display_and_debug_render_canonical_identifiers_and_coordinates_with_zero_secret_leakage() {
    // Arrange
    let inner_ct_decl = CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode;
    let inner_hashing_decl = HashingDeclarationError::EmptyDomainTagForSeparatedMode;
    let wrapped_ct_decl = CtMerkleError::Declaration(inner_ct_decl.clone());
    let wrapped_hashing_decl = CtMerkleError::HashingDeclaration(inner_hashing_decl.clone());
    let local_variants = [
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:unrecognized_identifier_name",
            CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
                unrecognized_name: String::from("bad_cat"),
            },
            &["failure_category", "bad_cat"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:operation_kind_mismatch",
            CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::CommitMerkle,
                actual: HashingOperationKind::ExpandXof,
            },
            &["commit_merkle", "expand_xof"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:resume_by_key_unsupported",
            CtMerkleError::ResumeByKeyUnsupported {
                operation: HashingOperationKind::VerifySliceProof,
            },
            &["verify_slice_proof"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:cross_slot_relation_violation",
            CtMerkleError::CrossSlotRelationViolation {
                relation: HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput,
            },
            &["confidential_source_requires_secret_output"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:payload_exceeds_capacity_ceiling",
            CtMerkleError::PayloadExceedsCapacityCeiling {
                slot: HashingInputSlot::ObjectBytes,
                max_bytes: 16_777_216,
                actual_bytes: 16_777_220,
            },
            &["object_bytes", "16777216", "16777220"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:missing_keyed_verification_secret",
            CtMerkleError::MissingKeyedVerificationSecret,
            &["verification secret"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:unexpected_verification_secret",
            CtMerkleError::UnexpectedVerificationSecret {
                compression_mode: CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
            },
            &["unkeyed_cshake256_512"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:verification_secret_length_mismatch",
            CtMerkleError::VerificationSecretLengthMismatch {
                expected_bytes: 32,
                actual_bytes: 24,
            },
            &["32", "24"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:absent_disclosure_forbids_tree_proof",
            CtMerkleError::AbsentDisclosureForbidsTreeProof,
            &["absent"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:all_zero_merkle_root",
            CtMerkleError::AllZeroMerkleRoot,
            &["all-zero"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:object_length_mismatch",
            CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: 12_288,
                actual_object_bytes: 8_192,
            },
            &["12288", "8192"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:outboard_exceeds_capacity",
            CtMerkleError::OutboardExceedsCapacity {
                max_outboard_bytes: 2_096_128,
                actual_outboard_bytes: 2_096_256,
            },
            &["2096128", "2096256"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:outboard_byte_length_mismatch",
            CtMerkleError::OutboardByteLengthMismatch {
                total_byte_length: 12_288,
                expected_outboard_bytes: 256,
                actual_outboard_bytes: 128,
            },
            &["12288", "256", "128"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:outboard_parent_chaining_mismatch",
            CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: 4,
                total_parent_nodes: 9,
            },
            &["4", "9"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:outboard_root_mismatch",
            CtMerkleError::OutboardRootMismatch {
                total_byte_length: 20_480,
            },
            &["20480"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:slice_range_overflow",
            CtMerkleError::SliceRangeOverflow {
                slice_start: 18_446_744_073_709_551_600,
                slice_byte_length: 4_096,
            },
            &["18446744073709551600", "4096"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:slice_length_exceeds_bound",
            CtMerkleError::SliceLengthExceedsBound {
                max_slice_bytes: 16_384,
                actual_slice_bytes: 32_768,
            },
            &["16384", "32768"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:empty_slice_on_non_empty_object",
            CtMerkleError::EmptySliceOnNonEmptyObject {
                total_byte_length: 8_192,
                slice_start: 4_096,
            },
            &["8192", "4096"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:slice_out_of_object_bounds",
            CtMerkleError::SliceOutOfObjectBounds {
                total_byte_length: 8_192,
                slice_start: 6_144,
                slice_byte_length: 4_096,
            },
            &["8192", "6144", "4096"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:slice_leaf_geometry_mismatch",
            CtMerkleError::SliceLeafGeometryMismatch {
                expected_first_leaf_index: 11,
                actual_first_leaf_index: 12,
                expected_spanned_leaves: 3,
                actual_spanned_leaves: 4,
                expected_final_leaf_bytes: 777,
                actual_final_leaf_bytes: 888,
            },
            &["11", "12", "3", "4", "777", "888"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:slice_boundary_witness_length_mismatch",
            CtMerkleError::SliceBoundaryWitnessLengthMismatch {
                expected_leading_prefix_bytes: 123,
                actual_leading_prefix_bytes: 234,
                expected_trailing_suffix_bytes: 345,
                actual_trailing_suffix_bytes: 456,
            },
            &["123", "234", "345", "456"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:candidate_slice_length_mismatch",
            CtMerkleError::CandidateSliceLengthMismatch {
                expected_slice_bytes: 4_096,
                actual_slice_bytes: 3_072,
            },
            &["4096", "3072"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:slice_metadata_mismatch",
            CtMerkleError::SliceMetadataMismatch {
                expected_total_bytes: 65_536,
                candidate_total_bytes: 32_768,
            },
            &["65536", "32768"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:slice_proof_byte_length_mismatch",
            CtMerkleError::SliceProofByteLengthMismatch {
                total_byte_length: 32_768,
                slice_start: 4_096,
                slice_byte_length: 8_192,
                expected_proof_bytes: 384,
                actual_proof_bytes: 256,
            },
            &["32768", "4096", "8192", "384", "256"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:slice_authentication_failed",
            CtMerkleError::SliceAuthenticationFailed {
                total_byte_length: 32_768,
                slice_start: 8_192,
                slice_byte_length: 4_096,
            },
            &["32768", "8192", "4096"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:all_zero_challenge_nonce",
            CtMerkleError::AllZeroChallengeNonce,
            &["all-zero"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:challenge_packet_mismatch",
            CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::ChallengedLeafIndex,
            },
            &["challenged_leaf_index"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:challenge_leaf_out_of_bounds",
            CtMerkleError::ChallengeLeafOutOfBounds {
                total_byte_length: 16_384,
                total_leaf_count: 4,
                challenged_leaf_index: 5,
            },
            &["16384", "4", "5"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:challenge_leaf_length_mismatch",
            CtMerkleError::ChallengeLeafLengthMismatch {
                challenged_leaf_index: 3,
                expected_leaf_bytes: 512,
                actual_leaf_bytes: 4_096,
            },
            &["3", "512", "4096"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:challenge_path_byte_length_mismatch",
            CtMerkleError::ChallengePathByteLengthMismatch {
                total_byte_length: 36_864,
                challenged_leaf_index: 8,
                expected_path_bytes: 256,
                actual_path_bytes: 192,
            },
            &["36864", "8", "256", "192"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:challenge_authentication_failed",
            CtMerkleError::ChallengeAuthenticationFailed {
                total_byte_length: 36_864,
                challenged_leaf_index: 6,
            },
            &["36864", "6"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:invalid_sponge_customization",
            CtMerkleError::InvalidSpongeCustomization {
                sponge_mode: CtMerkleSpongeMode::DomainSeparatedCshake256,
                domain_tag_bytes: 300,
                max_domain_tag_bytes: 256,
            },
            &["domain_separated_cshake256", "300", "256"][..],
        ),
        (
            "BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3:xof_output_length_out_of_range",
            CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: 1,
                max_bytes: 262_144,
                actual_bytes: 262_145,
            },
            &["1", "262144", "262145"][..],
        ),
    ];

    let sentinel_ascii = b"CT_MERKLE_SECRET_SENTINEL_999999";
    let secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: sentinel_ascii.len(),
    };
    let single_use_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: sentinel_ascii.len(),
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: single_use_secret_form,
    };
    let secret_digest_params =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::DigestSource(
                build_hashing_digest_source_input(HashingDigestSourceInputOverrides {
                    value: Some(HashingDigestSourceInput::SecretMaterial(
                        build_hashing_secret_input_product(
                            HashingSecretInputProductConstructorParamsOverrides {
                                form: Some(build_hashing_secret_input_form(
                                    HashingSecretInputFormOverrides {
                                        secret_form: Some(secret_form),
                                    },
                                )),
                                view: Some(build_hashing_secret_input_view(
                                    HashingSecretInputViewOverrides {
                                        secret_bytes: Some(build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(secret_form),
                                                secret_bytes: Some(sentinel_ascii.to_vec()),
                                            },
                                        )),
                                    },
                                )),
                            },
                        ),
                    )),
                }),
            )),
        });
    let single_use_params =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::SingleUseProduct(
                build_hashing_single_use_input_product(
                    HashingSingleUseInputProductConstructorParamsOverrides {
                        form: Some(build_hashing_single_use_input_form(
                            HashingSingleUseInputFormOverrides {
                                single_use_form: Some(single_use_form),
                            },
                        )),
                        view: Some(build_hashing_single_use_input_view(
                            HashingSingleUseInputViewOverrides {
                                single_use_input: Some(build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(single_use_form),
                                        material: Some(SingleUseMaterial::Secret(
                                            build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(single_use_secret_form),
                                                    secret_bytes: Some(sentinel_ascii.to_vec()),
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

    let unconsumed_wrapper_params =
        build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
            recovery: Some(CtMerkleSingleUseRecovery::UnconsumedWrapper(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_secret_form),
                            secret_bytes: Some(sentinel_ascii.to_vec()),
                        },
                    ))),
                }),
            )),
        });

    // Act
    let expected_inner_ct_text = inner_ct_decl.to_string();
    let expected_inner_hashing_text = inner_hashing_decl.to_string();
    let wrapped_ct_text = wrapped_ct_decl.to_string();
    let wrapped_ct_debug = format!("{wrapped_ct_decl:?}");
    let wrapped_hashing_text = wrapped_hashing_decl.to_string();
    let wrapped_hashing_debug = format!("{wrapped_hashing_decl:?}");
    let rendered_local_variants =
        local_variants.map(|(case_name, local_error, expected_tokens)| {
            let display_text = local_error.to_string();
            let debug_text = format!("{local_error:?}");
            (case_name, display_text, debug_text, expected_tokens)
        });
    let secret_digest_debug = format!("{secret_digest_params:?}");
    let single_use_debug = format!("{single_use_params:?}");
    let unconsumed_wrapper_debug = format!("{unconsumed_wrapper_params:?}");

    // Assert
    assert!(wrapped_ct_text.contains(&expected_inner_ct_text));
    assert!(!wrapped_ct_debug.is_empty());
    assert!(wrapped_hashing_text.contains(&expected_inner_hashing_text));
    assert!(!wrapped_hashing_debug.is_empty());
    for (case_name, display_text, debug_text, expected_tokens) in rendered_local_variants {
        assert!(
            !display_text.is_empty() && !debug_text.is_empty(),
            "non-empty diagnostics `{case_name}`"
        );
        for token in expected_tokens {
            assert!(
                display_text.contains(token),
                "variant `{case_name}` Display `{display_text}` must contain `{token}`"
            );
        }
    }
    assert!(!secret_digest_debug.contains("CT_MERKLE_SECRET_SENTINEL_999999"));
    assert!(!secret_digest_debug.contains("67, 84, 95, 77"));
    assert!(secret_digest_debug.contains("PublisherDerivationSeed"));
    assert!(!single_use_debug.contains("CT_MERKLE_SECRET_SENTINEL_999999"));
    assert!(!single_use_debug.contains("67, 84, 95, 77"));
    assert!(single_use_debug.contains("EntropyDraw"));
    assert!(!unconsumed_wrapper_debug.contains("CT_MERKLE_SECRET_SENTINEL_999999"));
    assert!(!unconsumed_wrapper_debug.contains("67, 84, 95, 77"));
    assert!(unconsumed_wrapper_debug.contains("EntropyDraw"));
} // display_and_debug_render_canonical_identifiers_and_coordinates_with_zero_secret_leakage
