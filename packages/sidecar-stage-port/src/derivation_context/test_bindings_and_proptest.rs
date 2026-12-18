//! Unit tests for `verify_hash_card_alignment` and `verify_single_use_deployment_binding`.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_public_single_use_wrapper, build_single_use_commit_params,
    build_single_use_wrapper,
};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, CompatibilityStatementCommonContextOverrides,
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementView, CompatibilitySuiteError,
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardViewOverrides, PayloadCipherIvOverrides,
    PurePostQuantumCompatibilityStatementViewOverrides,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetViewOverrides, SuiteKdfIdentifier,
    build_compatibility_statement_common_context, build_compatibility_statement_product,
    build_deployment_hash_card_product, build_deployment_hash_card_view, build_payload_cipher_iv,
    build_pure_post_quantum_compatibility_statement_view, build_release_compatibility_set_product,
    build_release_compatibility_set_view,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, DeploymentIdViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view, build_deployment_id, build_deployment_id_view,
    build_parameter_set_digest, build_parameter_set_digest_view, build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root, build_plaintext_root_commitment,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, ExtentWireWidth,
    MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProductOverrides,
    PieceGeometryViewOverrides, PieceGroupSizeConstructorParamsOverrides,
    PieceSizeConstructorParamsOverrides, build_addressable_extent, build_piece_geometry,
    build_piece_geometry_product, build_piece_geometry_view, build_piece_group_size,
    build_piece_size,
};

use super::{
    DeploymentHashCardAlignmentReceiptOverrides, DeploymentInvariantField, DerivationContext,
    DerivationContextConstructorParamsOverrides, DerivationContextError, DerivationContextForm,
    DerivationContextOverrides, DerivationScopeParams, DerivationScopeTier,
    SingleUseDeploymentBindingReceiptOverrides, VerifyHashCardAlignmentParamsOverrides,
    VerifySingleUseDeploymentBindingParamsOverrides, build_deployment_hash_card_alignment_receipt,
    build_derivation_context, build_derivation_context_constructor_params,
    build_single_use_deployment_binding_receipt, build_verify_hash_card_alignment_params,
    build_verify_single_use_deployment_binding_params,
};

/// Covers: CR-05, FF-04, BRANCH-HASH-CARD-ALIGNMENT-REFUSAL, BRANCH-HASH-CARD-ALIGNMENT-VALID
/// Contract: verify_hash_card_alignment decodes DeploymentHashCardProduct (including optional release-set admission), enforces deployment_id, all deployment-fixed fields, and live_sidecars membership, and emits DeploymentHashCardAlignmentReceipt when aligned.
/// Arrange: an aligned ParameterSetGroup context and FirstFinderEscrowPublic hash card + PostQuantumOnly release set, plus unaligned contexts differing in tier, accepted hash-card form, deployment_id, ciphertext_root, and parameter_set_digest.
/// Act: invoke verify_hash_card_alignment across aligned and mismatched combinations.
/// Assert: aligned hash card returns Ok(DeploymentHashCardAlignmentReceipt), and each mismatch fails closed with its exact typed DerivationContextError.
#[test]
fn verify_hash_card_alignment_enforces_deployment_fields_and_live_sidecar_membership() {
    // Arrange
    let suite_id = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    });
    let statement =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: Some(CompatibilityStatementView::PurePostQuantumLattice(
                build_pure_post_quantum_compatibility_statement_view(
                    PurePostQuantumCompatibilityStatementViewOverrides {
                        common: Some(build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                suite_id: Some(suite_id.clone()),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        )),
                    },
                ),
            )),
        });
    let release_set = build_release_compatibility_set_product(
        ReleaseCompatibilitySetConstructorParamsOverrides {
            form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
            view: Some(build_release_compatibility_set_view(
                ReleaseCompatibilitySetViewOverrides {
                    release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                    admitted_statements: Some(vec![statement.clone()]),
                    ..ReleaseCompatibilitySetViewOverrides::default()
                },
            )),
        },
    );
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let iv = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        bytes: Some(vec![0x4D_u8; AES_CTR_64_IV_BYTES]),
    });
    let geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(MIN_PIECE_SIZE_BYTES),
        })),
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                total_bytes: Some(u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES) * 2),
            },
        )),
    });
    let geom_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let piece_geometry = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(geom_form),
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(geom),
        })),
    });
    let ciphertext_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x7C_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let plaintext_commitment =
        build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            deployment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            root_bytes: Some([0x5A_u8; MERKLE_ROOT_BYTE_LENGTH]),
        });
    let card_view = build_deployment_hash_card_view(DeploymentHashCardViewOverrides {
        hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
        deployment_id: Some(deployment_id.clone()),
        compatibility_statement: Some(statement),
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        initialization_vector: Some(iv),
        piece_geometry: Some(piece_geometry),
        deployment_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        ciphertext_root: Some(ciphertext_root),
        plaintext_commitment: Some(plaintext_commitment),
        ..DeploymentHashCardViewOverrides::default()
    });
    let hash_card =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            view: Some(card_view),
        });

    let aligned_ctx = build_derivation_context(DerivationContextOverrides::default());
    let root_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::PublisherHierarchyRoot {
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        }),
        scope: None,
    });

    let mut diff_dep_params = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup { deployment_id, .. } =
        &mut diff_dep_params.scope
    {
        *deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    }
    let diff_dep_ctx = DerivationContext::try_new(diff_dep_params).expect("valid dep ctx");

    let mut diff_ct_params = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup {
        ciphertext_root, ..
    } = &mut diff_ct_params.scope
    {
        *ciphertext_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: Some([0x19_u8; MERKLE_ROOT_BYTE_LENGTH]),
        });
    }
    let diff_ct_ctx = DerivationContext::try_new(diff_ct_params).expect("valid ct ctx");

    let missing_param_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides {
                    bytes: Some([0xC3_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let mut missing_sidecar_params = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup {
        parameter_set_digest,
        ..
    } = &mut missing_sidecar_params.scope
    {
        *parameter_set_digest = missing_param_digest.clone();
    }
    let missing_sidecar_ctx =
        DerivationContext::try_new(missing_sidecar_params).expect("valid missing sidecar ctx");

    // Act
    let valid_res =
        aligned_ctx.verify_hash_card_alignment(build_verify_hash_card_alignment_params(
            &hash_card,
            Some(&release_set),
            VerifyHashCardAlignmentParamsOverrides::default(),
        ));
    let non_dep_res = root_ctx.verify_hash_card_alignment(build_verify_hash_card_alignment_params(
        &hash_card,
        None,
        VerifyHashCardAlignmentParamsOverrides::default(),
    ));
    let wrong_card_form_res =
        aligned_ctx.verify_hash_card_alignment(build_verify_hash_card_alignment_params(
            &hash_card,
            None,
            VerifyHashCardAlignmentParamsOverrides {
                accepted_hash_card_form: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                ),
            },
        ));
    let diff_dep_res =
        diff_dep_ctx.verify_hash_card_alignment(build_verify_hash_card_alignment_params(
            &hash_card,
            None,
            VerifyHashCardAlignmentParamsOverrides::default(),
        ));
    let diff_ct_res =
        diff_ct_ctx.verify_hash_card_alignment(build_verify_hash_card_alignment_params(
            &hash_card,
            None,
            VerifyHashCardAlignmentParamsOverrides::default(),
        ));
    let missing_sidecar_res =
        missing_sidecar_ctx.verify_hash_card_alignment(build_verify_hash_card_alignment_params(
            &hash_card,
            None,
            VerifyHashCardAlignmentParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        valid_res,
        Ok(build_deployment_hash_card_alignment_receipt(
            DeploymentHashCardAlignmentReceiptOverrides {
                deployment_id: Some(deployment_id),
                compatibility_suite_id: Some(suite_id),
                live_sidecar_count: Some(1),
            }
        ))
    );
    assert_eq!(
        non_dep_res,
        Err(DerivationContextError::NonDeploymentScopedContext {
            tier: DerivationScopeTier::PublisherHierarchyRoot,
        })
    );
    assert_eq!(
        wrong_card_form_res,
        Err(DerivationContextError::CompatibilitySuite(
            CompatibilitySuiteError::DeploymentHashCardFormMismatch {
                expected_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                actual_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            }
        ))
    );
    assert_eq!(
        diff_dep_res,
        Err(DerivationContextError::HashCardDeploymentIdMismatch)
    );
    assert_eq!(
        diff_ct_res,
        Err(DerivationContextError::HashCardBindingMismatch {
            mismatch_field: DeploymentInvariantField::CiphertextRoot,
        })
    );
    assert_eq!(
        missing_sidecar_res,
        Err(DerivationContextError::HashCardMissingParameterSetSidecar {
            parameter_set_digest: missing_param_digest,
        })
    );
} // verify_hash_card_alignment_enforces_deployment_fields_and_live_sidecar_membership

/// Covers: CR-05, FF-04, BRANCH-SINGLE-USE-BINDING-REFUSAL, BRANCH-SINGLE-USE-BINDING-VALID
/// Contract: verify_single_use_deployment_binding borrow-inspects SingleUseDeploymentId and optional PayloadCipherIv SingleUseWrapper without consuming single-use custody and refuses non-deployment tiers or mismatched material/bytes.
/// Arrange: a validated 64/64 ParameterSetGroup context, matching and mismatched SingleUseDeploymentId handles, and matching, wrong-kind, wrong-length, all-zero, and mismatched-bytes SingleUseWrapper IV handles.
/// Act: invoke verify_single_use_deployment_binding across refusal and valid cases, then commit the inspected handles to prove single-use custody remained unconsumed.
/// Assert: every mismatch returns its exact typed DerivationContextError, valid checks return SingleUseDeploymentBindingReceipt, and subsequent commit calls succeed.
#[test]
fn verify_single_use_deployment_binding_borrows_without_consuming_and_refuses_mismatches() {
    // Arrange
    let ctx = build_derivation_context(DerivationContextOverrides::default());
    let root_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::PublisherHierarchyRoot {
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        }),
        scope: None,
    });
    let matching_su_dep =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides::default());
    let mismatched_su_dep =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    let expected_iv_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: AES_CTR_64_IV_BYTES,
    };
    let matching_su_iv =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(expected_iv_form),
            material: Some(SingleUseMaterial::Public(vec![
                0x4D_u8;
                AES_CTR_64_IV_BYTES
            ])),
        });
    let wrong_kind_iv =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: AES_CTR_64_IV_BYTES,
            }),
            material: Some(SingleUseMaterial::Public(vec![
                0x4D_u8;
                AES_CTR_64_IV_BYTES
            ])),
        });
    let secret_kind_iv =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let wrong_len_iv =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                declared_byte_length: 12,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x4D_u8; 12])),
        });
    let zero_iv = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected_iv_form),
        material: Some(SingleUseMaterial::Public(vec![0_u8; AES_CTR_64_IV_BYTES])),
    });
    let mismatched_iv =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(expected_iv_form),
            material: Some(SingleUseMaterial::Public(vec![
                0x99_u8;
                AES_CTR_64_IV_BYTES
            ])),
        });

    // Act
    let r_non_dep = root_ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &matching_su_dep,
            None,
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );
    let r_dep_mismatch = ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &mismatched_su_dep,
            None,
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );
    let r_wrong_kind = ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &matching_su_dep,
            Some(&wrong_kind_iv),
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );
    let r_secret_kind = ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &matching_su_dep,
            Some(&secret_kind_iv),
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );
    let r_wrong_len = ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &matching_su_dep,
            Some(&wrong_len_iv),
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );
    let r_zero_iv = ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &matching_su_dep,
            Some(&zero_iv),
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );
    let r_iv_mismatch = ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &matching_su_dep,
            Some(&mismatched_iv),
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );
    let r_valid_no_iv = ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &matching_su_dep,
            None,
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );
    let r_valid_with_iv = ctx.verify_single_use_deployment_binding(
        build_verify_single_use_deployment_binding_params(
            &matching_su_dep,
            Some(&matching_su_iv),
            VerifySingleUseDeploymentBindingParamsOverrides,
        ),
    );

    let dep_commit = matching_su_dep.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::DurableStoreCustody),
        },
    ));
    let iv_commit = matching_su_iv.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::DurableStoreCustody),
        },
    ));

    // Assert
    assert_eq!(
        r_non_dep,
        Err(DerivationContextError::NonDeploymentScopedContext {
            tier: DerivationScopeTier::PublisherHierarchyRoot,
        })
    );
    assert_eq!(
        r_dep_mismatch,
        Err(DerivationContextError::SingleUseDeploymentIdMismatch)
    );
    assert_eq!(
        r_wrong_kind,
        Err(DerivationContextError::SingleUseIvMaterialKindMismatch {
            actual_kind: Some(PublicSingleUseMaterialKind::SignedIntent),
        })
    );
    assert_eq!(
        r_secret_kind,
        Err(DerivationContextError::SingleUseIvMaterialKindMismatch { actual_kind: None })
    );
    assert_eq!(
        r_wrong_len,
        Err(DerivationContextError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: expected_iv_form,
                actual_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                    declared_byte_length: 12,
                },
            }
        ))
    );
    assert_eq!(
        r_zero_iv,
        Err(DerivationContextError::CompatibilitySuite(
            CompatibilitySuiteError::ZeroInitializationVector
        ))
    );
    assert_eq!(
        r_iv_mismatch,
        Err(DerivationContextError::SingleUseInitializationVectorMismatch)
    );
    assert_eq!(
        r_valid_no_iv,
        Ok(build_single_use_deployment_binding_receipt(
            SingleUseDeploymentBindingReceiptOverrides::default()
        ))
    );
    assert_eq!(
        r_valid_with_iv,
        Ok(build_single_use_deployment_binding_receipt(
            SingleUseDeploymentBindingReceiptOverrides {
                deployment_id_form: Some(
                    DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor()
                ),
                initialization_vector_form: Some(Some(expected_iv_form)),
            }
        ))
    );
    assert!(dep_commit.is_ok());
    assert!(iv_commit.is_ok());
} // verify_single_use_deployment_binding_borrows_without_consuming_and_refuses_mismatches
