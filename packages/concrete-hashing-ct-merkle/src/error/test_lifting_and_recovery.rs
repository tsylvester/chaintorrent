//! Unit tests proving `OpaqueHashingMemberError` boxing and `CtMerkleError::into_hashing_error` single-use input
//! preservation and empty or non-single-use recovery for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_commit_params, build_single_use_wrapper,
};
use hashing_port::declaration::{
    HashingDeclarationError, HashingDigestSourceInput, HashingDigestSourceInputOverrides,
    HashingIdentifier, HashingInput, HashingInputOverrides, HashingSingleUseInputFormOverrides,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSingleUseInputViewOverrides,
    build_hashing_byte_input_product, build_hashing_digest_source_input, build_hashing_input,
    build_hashing_secret_input_product, build_hashing_single_use_input_form,
    build_hashing_single_use_input_product, build_hashing_single_use_input_view,
};
use hashing_port::error::{
    HashingDisposition, HashingErrorConstructorParamsOverrides, HashingErrorOrigin,
    HashingRecoverableDisposition, OpaqueHashingMemberError, build_hashing_error,
};

use crate::declaration::{CtMerkleDeclarationError, CtMerkleSpongeMode};

use super::{
    CtMerkleError, CtMerkleHashingErrorParamsOverrides, CtMerkleSingleUseRecovery,
    build_ct_merkle_hashing_error_params,
};

/// Covers: CR-02@v3, EC-02@v2, BRANCH-INTO-OPAQUE-MEMBER-ERROR
/// Contract: CtMerkleError::into_opaque_member_error and OpaqueHashingMemberError::from box CtMerkleError into a uniquely owned thread-safe trait object preserving runtime downcasting and nested Error::source chains.
/// Arrange: a local OutboardParentChainingMismatch refusal and a wrapped CtMerkleDeclarationError(HashingDeclarationError) refusal.
/// Act: box the local refusal via into_opaque_member_error, box the wrapped declaration refusal via OpaqueHashingMemberError::from, and embed both inside HashingError for downcast_member_source inspection.
/// Assert: downcast_ref and HashingError::downcast_member_source recover the exact CtMerkleError values, and the boxed declaration error's source() chain resolves through CtMerkleDeclarationError to HashingDeclarationError.
#[test]
fn into_opaque_member_error_and_from_preserve_concrete_downcast_and_nested_source_chain() {
    // Arrange
    let local_error = CtMerkleError::OutboardParentChainingMismatch {
        parent_node_index: 3,
        total_parent_nodes: 15,
    };
    let nested_family_error = HashingDeclarationError::FormDescriptorMismatch;
    let nested_declaration_error =
        CtMerkleDeclarationError::HashingDeclaration(nested_family_error.clone());
    let wrapped_error = CtMerkleError::Declaration(nested_declaration_error.clone());

    // Act
    let opaque_via_method = local_error.clone().into_opaque_member_error();
    let opaque_via_from = OpaqueHashingMemberError::from(wrapped_error.clone());
    let outer_local = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: local_error.clone().into_opaque_member_error(),
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });
    let outer_wrapped = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: OpaqueHashingMemberError::from(wrapped_error.clone()),
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });

    // Assert
    assert_eq!(
        opaque_via_method.downcast_ref::<CtMerkleError>(),
        Some(&local_error)
    );
    assert_eq!(
        opaque_via_from.downcast_ref::<CtMerkleError>(),
        Some(&wrapped_error)
    );
    let first_source = opaque_via_from
        .source()
        .expect("wrapped CtMerkleDeclarationError must expose Error::source()");
    assert_eq!(
        first_source.downcast_ref::<CtMerkleDeclarationError>(),
        Some(&nested_declaration_error)
    );
    let second_source = first_source
        .source()
        .expect("nested HashingDeclarationError must expose Error::source()");
    assert_eq!(
        second_source.downcast_ref::<HashingDeclarationError>(),
        Some(&nested_family_error)
    );
    assert_eq!(
        outer_local.downcast_member_source::<CtMerkleError>(),
        Some(&local_error)
    );
    assert_eq!(
        outer_wrapped.downcast_member_source::<CtMerkleError>(),
        Some(&wrapped_error)
    );
} // into_opaque_member_error_and_from_preserve_concrete_downcast_and_nested_source_chain

/// Covers: CR-02@v3, EC-02@v2, BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY
/// Contract: CtMerkleError::into_hashing_error constructs a PreEffectMember ValueRefusal HashingError for HashingIdentifier::CtMerkle with zero unconsumed single-use inputs when recovery is Empty or holds only public or multi-use SecretWrapper products.
/// Arrange: five CtMerkleHashingErrorParams cases built via build_ct_merkle_hashing_error_params (default Empty, CommitMerkle StageInput, multi-use SecretMaterial DigestBytes64 StageInput, PublicBytes DigestSource, and multi-use SecretMaterial DigestSource) and a ChallengeAuthenticationFailed refusal.
/// Act: invoke into_hashing_error for each case.
/// Assert: every resulting HashingError equals the whole expected PreEffectMember HashingError, downcasts to the exact CtMerkleError, and extracts an empty unconsumed_single_use_inputs vector.
#[test]
fn into_hashing_error_produces_empty_recovery_for_empty_public_and_multi_use_secret_inputs() {
    // Arrange
    let member_error = CtMerkleError::ChallengeAuthenticationFailed {
        total_byte_length: 65_536,
        challenged_leaf_index: 7,
    };
    let cases = [
        (
            "BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY:default_empty",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides::default()),
        ),
        (
            "BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY:stage_input_commit_merkle_public",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
                recovery: Some(CtMerkleSingleUseRecovery::StageInput(build_hashing_input(
                    HashingInputOverrides::default(),
                ))),
            }),
        ),
        (
            "BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY:stage_input_digest_multi_use_secret",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
                recovery: Some(CtMerkleSingleUseRecovery::StageInput(build_hashing_input(
                    HashingInputOverrides {
                        value: Some(HashingInput::DigestBytes64 {
                            public_prefix: Some(build_hashing_byte_input_product(
                                Default::default(),
                            )),
                            source: HashingDigestSourceInput::SecretMaterial(
                                build_hashing_secret_input_product(Default::default()),
                            ),
                        }),
                    },
                ))),
            }),
        ),
        (
            "BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY:digest_source_public_bytes",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
                recovery: Some(CtMerkleSingleUseRecovery::DigestSource(
                    build_hashing_digest_source_input(HashingDigestSourceInputOverrides::default()),
                )),
            }),
        ),
        (
            "BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY:digest_source_multi_use_secret",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
                recovery: Some(CtMerkleSingleUseRecovery::DigestSource(
                    build_hashing_digest_source_input(HashingDigestSourceInputOverrides {
                        value: Some(HashingDigestSourceInput::SecretMaterial(
                            build_hashing_secret_input_product(Default::default()),
                        )),
                    }),
                )),
            }),
        ),
    ];

    for (case_name, params) in cases {
        let expected_outer = build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(member_error.clone()),
                unconsumed_single_use_inputs: Vec::new(),
            }),
        });

        // Act
        let actual_error = member_error.clone().into_hashing_error(params);

        // Assert
        assert_eq!(actual_error, expected_outer, "outer equality `{case_name}`");
        assert_eq!(
            actual_error.disposition(),
            HashingDisposition::ValueRefusal,
            "disposition `{case_name}`"
        );
        assert_eq!(
            actual_error.member_identifier(),
            Some(HashingIdentifier::CtMerkle),
            "member_identifier `{case_name}`"
        );
        assert_eq!(
            actual_error.downcast_member_source::<CtMerkleError>(),
            Some(&member_error),
            "downcast `{case_name}`"
        );
        assert!(
            actual_error.into_unconsumed_single_use_inputs().is_empty(),
            "empty single-use recovery `{case_name}`"
        );
    }
} // into_hashing_error_produces_empty_recovery_for_empty_public_and_multi_use_secret_inputs

/// Covers: CR-02@v3, EC-02@v2, BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2
/// Contract: CtMerkleError::into_hashing_error moves unconsumed SingleUseWrapper custody out of StageInput, DigestSource, SingleUseProduct, and UnconsumedWrapper into PreEffectMember HashingError without copying or committing its payload.
/// Arrange: five distinct 8-byte Unscoped EntropyDraw SingleUseWrapper payloads carried inside DigestBytes64 StageInput, ExpandXof StageInput, SingleUseMaterial DigestSource, SingleUseProduct, and bare UnconsumedWrapper, paired with independent expected SingleUseWrapper instances.
/// Act: invoke into_hashing_error on an InvalidSpongeCustomization refusal for each single-use recovery carrier, downcast the opaque member error, extract unconsumed_single_use_inputs by move, and commit each recovered wrapper once.
/// Assert: every resulting HashingError equals the whole expected PreEffectMember HashingError, downcasts to the exact CtMerkleError, yields the exact unconsumed SingleUseWrapper by move, and commits cleanly under OutputEmission.
#[test]
fn into_hashing_error_preserves_unconsumed_single_use_wrappers_across_all_recovery_carriers() {
    // Arrange
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 8,
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let member_error = CtMerkleError::InvalidSpongeCustomization {
        sponge_mode: CtMerkleSpongeMode::UncustomizedShake256,
        domain_tag_bytes: 12,
        max_domain_tag_bytes: 256,
    };

    let digest_stage_bytes = vec![0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8];
    let xof_stage_bytes = vec![0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8];
    let source_bytes = vec![0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8];
    let product_bytes = vec![0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8];
    let wrapper_bytes = vec![0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8];

    let cases = [
        (
            "BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2:stage_input_digest_bytes64_single_use",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
                recovery: Some(CtMerkleSingleUseRecovery::StageInput(build_hashing_input(
                    HashingInputOverrides {
                        value: Some(HashingInput::DigestBytes64 {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SingleUseMaterial(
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
                                                                    form_descriptor: Some(secret_form),
                                                                    secret_bytes: Some(
                                                                        digest_stage_bytes.clone(),
                                                                    ),
                                                                },
                                                            ),
                                                        )),
                                                    },
                                                )),
                                            },
                                        )),
                                    },
                                ),
                            ),
                        }),
                    },
                ))),
            }),
            digest_stage_bytes,
        ),
        (
            "BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2:stage_input_expand_xof_single_use",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
                recovery: Some(CtMerkleSingleUseRecovery::StageInput(build_hashing_input(
                    HashingInputOverrides {
                        value: Some(HashingInput::ExpandXof {
                            public_prefix: Some(build_hashing_byte_input_product(
                                Default::default(),
                            )),
                            source: HashingDigestSourceInput::SingleUseMaterial(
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
                                                                    form_descriptor: Some(secret_form),
                                                                    secret_bytes: Some(
                                                                        xof_stage_bytes.clone(),
                                                                    ),
                                                                },
                                                            ),
                                                        )),
                                                    },
                                                )),
                                            },
                                        )),
                                    },
                                ),
                            ),
                        }),
                    },
                ))),
            }),
            xof_stage_bytes,
        ),
        (
            "BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2:digest_source_single_use",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
                recovery: Some(CtMerkleSingleUseRecovery::DigestSource(
                    build_hashing_digest_source_input(HashingDigestSourceInputOverrides {
                        value: Some(HashingDigestSourceInput::SingleUseMaterial(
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
                                                                form_descriptor: Some(secret_form),
                                                                secret_bytes: Some(
                                                                    source_bytes.clone(),
                                                                ),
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
                    }),
                )),
            }),
            source_bytes,
        ),
        (
            "BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2:single_use_product_direct",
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
                                                        form_descriptor: Some(secret_form),
                                                        secret_bytes: Some(product_bytes.clone()),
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
            }),
            product_bytes,
        ),
        (
            "BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT@v2:unconsumed_wrapper_direct",
            build_ct_merkle_hashing_error_params(CtMerkleHashingErrorParamsOverrides {
                recovery: Some(CtMerkleSingleUseRecovery::UnconsumedWrapper(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(wrapper_bytes.clone()),
                            },
                        ))),
                    }),
                )),
            }),
            wrapper_bytes,
        ),
    ];

    for (case_name, params, expected_bytes) in cases {
        let expected_wrapper_for_outer: SingleUseWrapper =
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(expected_bytes.clone()),
                    },
                ))),
            });
        let expected_wrapper_for_extracted: SingleUseWrapper =
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(expected_bytes),
                    },
                ))),
            });
        let expected_outer = build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(member_error.clone()),
                unconsumed_single_use_inputs: vec![expected_wrapper_for_outer],
            }),
        });

        // Act
        let actual_error = member_error.clone().into_hashing_error(params);

        // Assert
        assert_eq!(actual_error, expected_outer, "outer equality `{case_name}`");
        assert_eq!(
            actual_error.disposition(),
            HashingDisposition::ValueRefusal,
            "disposition `{case_name}`"
        );
        assert_eq!(
            actual_error.member_identifier(),
            Some(HashingIdentifier::CtMerkle),
            "member_identifier `{case_name}`"
        );
        assert_eq!(
            actual_error.downcast_member_source::<CtMerkleError>(),
            Some(&member_error),
            "downcast `{case_name}`"
        );
        let mut recovered = actual_error.into_unconsumed_single_use_inputs();
        assert_eq!(recovered.len(), 1, "single-use count `{case_name}`");
        let wrapper = recovered
            .pop()
            .expect("single-use recovery vector verified to have length 1");
        assert_eq!(
            wrapper, expected_wrapper_for_extracted,
            "recovered wrapper content `{case_name}`"
        );
        let receipt = wrapper
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::OutputEmission),
                },
            ))
            .expect("unconsumed single-use wrapper recovered from CtMerkleError must commit once");
        assert_eq!(
            receipt.form_descriptor, single_use_form,
            "receipt form_descriptor `{case_name}`"
        );
        assert_eq!(
            receipt.commit_mode,
            SingleUseCommitMode::OutputEmission,
            "receipt commit_mode `{case_name}`"
        );
    }
} // into_hashing_error_preserves_unconsumed_single_use_wrappers_across_all_recovery_carriers
