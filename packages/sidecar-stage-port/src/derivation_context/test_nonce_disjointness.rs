//! Unit tests for [`super::DerivationContext::verify_nonce_disjointness`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, DeploymentAuthorityPosture, PayloadCipherIvOverrides, SuiteKdfIdentifier,
    build_payload_cipher_iv,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root, build_plaintext_root_commitment,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout,
    GroupIndexConstructorParamsOverrides, GroupSpanOverrides, MIN_PIECE_SIZE_BYTES,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometryConstructorParamsOverrides,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_group_index, build_group_span, build_piece_geometry,
    build_piece_geometry_product, build_piece_geometry_view, build_piece_group_size,
    build_piece_size,
};

use super::{
    DeploymentInvariantField, DerivationContext, DerivationContextConstructorParamsOverrides,
    DerivationContextError, DerivationContextForm, DerivationContextOverrides, DerivationRole,
    DerivationScopeParams, DerivationScopeTier, DerivationScopeView,
    NonceDisjointnessClassification, RelatedDisjointDerivationContextPairOverrides,
    build_derivation_context, build_derivation_context_constructor_params,
    build_related_disjoint_derivation_context_pair,
};

/// Covers: CR-05, FF-04, BRANCH-NONCE-DISJOINTNESS-NON-DEPLOYMENT-TIER-REFUSAL, BRANCH-NONCE-DISJOINTNESS-DISTINCT-DEPLOYMENTS
/// Contract: verify_nonce_disjointness refuses non-deployment-scoped contexts on either side with NonDeploymentScopedContext and classifies distinct 64-byte deployment_id allocations as DistinctDeployments.
/// Arrange: a PublisherHierarchyRoot context, an AssetSetup context, and a RelatedDisjointDerivationContextPair with DistinctDeployments.
/// Act: compare non-deployment contexts on left and right and compare the distinct-deployment pair symmetrically.
/// Assert: non-deployment comparisons return NonDeploymentScopedContext and distinct deployments return Ok(DistinctDeployments).
#[test]
fn verify_nonce_disjointness_refuses_non_deployment_tiers_and_admits_distinct_deployments() {
    // Arrange
    let root_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::PublisherHierarchyRoot {
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        }),
        scope: None,
    });
    let asset_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::AssetSetup {
            role: DerivationRole::AssetSeed,
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        }),
        scope: None,
    });
    let distinct_pair = build_related_disjoint_derivation_context_pair(
        RelatedDisjointDerivationContextPairOverrides {
            expected_classification: Some(NonceDisjointnessClassification::DistinctDeployments),
            ..RelatedDisjointDerivationContextPairOverrides::default()
        },
    );

    // Act
    let left_non_dep = root_ctx.verify_nonce_disjointness(&distinct_pair.left);
    let right_non_dep = distinct_pair.left.verify_nonce_disjointness(&asset_ctx);
    let forward = distinct_pair
        .left
        .verify_nonce_disjointness(&distinct_pair.right);
    let reverse = distinct_pair
        .right
        .verify_nonce_disjointness(&distinct_pair.left);

    // Assert
    assert_eq!(
        left_non_dep,
        Err(DerivationContextError::NonDeploymentScopedContext {
            tier: DerivationScopeTier::PublisherHierarchyRoot,
        })
    );
    assert_eq!(
        right_non_dep,
        Err(DerivationContextError::NonDeploymentScopedContext {
            tier: DerivationScopeTier::AssetSetup,
        })
    );
    assert_eq!(
        forward,
        Ok(NonceDisjointnessClassification::DistinctDeployments)
    );
    assert_eq!(
        reverse,
        Ok(NonceDisjointnessClassification::DistinctDeployments)
    );
} // verify_nonce_disjointness_refuses_non_deployment_tiers_and_admits_distinct_deployments

/// Covers: CR-05, CR-11, FF-04, BRANCH-NONCE-DISJOINTNESS-SAME-DEPLOYMENT-INVARIANT-CONFLICT, BRANCH-NONCE-DISJOINTNESS-DISJOINT-GROUPS, BRANCH-NONCE-DISJOINTNESS-DUPLICATE-OR-SEPARATED-SLOT
/// Contract: under a shared deployment_id, verify_nonce_disjointness refuses drift across every DeploymentInvariantField, admits non-overlapping group spans (refusing overlapping spans), admits separated roles or parameter sets, and refuses duplicate derivation slots.
/// Arrange: a baseline ParameterSetGroup context, variants differing in each DeploymentInvariantField, a disjoint-group pair, a separated-role pair, a separated-parameter-set context, and an identical duplicate slot.
/// Act: evaluate verify_nonce_disjointness across every conflict, disjoint-group, separated-slot, and duplicate-slot pair.
/// Assert: each invariant drift returns DeploymentNonceInvariantConflict naming that exact field, disjoint groups return DisjointGroupCounterSpans, separated role/parameter-set pairs return SeparatedRoleOrParameterSet, and identical slots return DuplicateDerivationSlot.
#[test]
fn verify_nonce_disjointness_enforces_all_same_deployment_invariants_groups_and_slots() {
    // Arrange
    let base_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let base_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(base_form),
        scope: None,
    });

    let mut diff_suite_params =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(base_form),
            scope: None,
        });
    if let DerivationScopeParams::ParameterSetGroup {
        compatibility_suite_id,
        ..
    } = &mut diff_suite_params.scope
    {
        *compatibility_suite_id =
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_compatibility_suite_id_view(
                    CompatibilitySuiteIdViewOverrides {
                        bytes: Some([0xAB_u8; BYTES64_IDENTIFIER_BYTES]),
                    },
                )),
            });
    }
    let diff_suite_ctx = DerivationContext::try_new(diff_suite_params).expect("valid suite ctx");

    let diff_posture_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::SidecarKeyWrap,
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });
    let diff_cred_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::SidecarKeyWrap,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });
    let diff_layout_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::SidecarKeyWrap,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });

    let mut diff_iv_params =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(base_form),
            scope: None,
        });
    if let DerivationScopeParams::ParameterSetGroup {
        initialization_vector,
        ..
    } = &mut diff_iv_params.scope
    {
        *initialization_vector = build_payload_cipher_iv(PayloadCipherIvOverrides {
            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
            bytes: Some(vec![0xFE_u8; AES_CTR_64_IV_BYTES]),
        });
    }
    let diff_iv_ctx = DerivationContext::try_new(diff_iv_params).expect("valid iv ctx");

    let mut diff_geom_params =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(base_form),
            scope: None,
        });
    if let DerivationScopeParams::ParameterSetGroup {
        piece_geometry,
        accepted_geometry_form,
        ..
    } = &mut diff_geom_params.scope
    {
        let alt_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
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
                    total_bytes: Some(u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES) * 3),
                },
            )),
        });
        *piece_geometry = build_piece_geometry_product(PieceGeometryProductOverrides {
            form: Some(*accepted_geometry_form),
            view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                geometry: Some(alt_geom),
            })),
        });
    }
    let diff_geom_ctx = DerivationContext::try_new(diff_geom_params).expect("valid geom ctx");

    let diff_scheme_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::SidecarKeyWrap,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });

    let mut diff_ct_params =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(base_form),
            scope: None,
        });
    if let DerivationScopeParams::ParameterSetGroup {
        ciphertext_root, ..
    } = &mut diff_ct_params.scope
    {
        *ciphertext_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: Some([0xDD_u8; MERKLE_ROOT_BYTE_LENGTH]),
        });
    }
    let diff_ct_ctx = DerivationContext::try_new(diff_ct_params).expect("valid ct ctx");

    let mut diff_pt_params =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(base_form),
            scope: None,
        });
    if let DerivationScopeParams::ParameterSetGroup {
        plaintext_commitment,
        ..
    } = &mut diff_pt_params.scope
    {
        *plaintext_commitment =
            build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
                disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                deployment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                root_bytes: Some([0xCC_u8; MERKLE_ROOT_BYTE_LENGTH]),
            });
    }
    let diff_pt_ctx = DerivationContext::try_new(diff_pt_params).expect("valid pt ctx");

    let disjoint_group_pair = build_related_disjoint_derivation_context_pair(
        RelatedDisjointDerivationContextPairOverrides {
            expected_classification: Some(
                NonceDisjointnessClassification::DisjointGroupCounterSpans,
            ),
            ..RelatedDisjointDerivationContextPairOverrides::default()
        },
    );
    let mut overlapping_right = disjoint_group_pair.right.clone();
    if let DerivationScopeView::ParameterSetGroup { group_span, .. } =
        &mut overlapping_right.scope_view
    {
        *group_span = build_group_span(GroupSpanOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(1_u64),
            })),
            starting_block_index: Some(0_u64),
            ending_block_index: Some(16_u64),
            ..GroupSpanOverrides::default()
        });
    }

    let separated_role_pair = build_related_disjoint_derivation_context_pair(
        RelatedDisjointDerivationContextPairOverrides {
            expected_classification: Some(
                NonceDisjointnessClassification::SeparatedRoleOrParameterSet,
            ),
            ..RelatedDisjointDerivationContextPairOverrides::default()
        },
    );
    let mut diff_param_set_params =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(base_form),
            scope: None,
        });
    if let DerivationScopeParams::ParameterSetGroup {
        parameter_set_digest,
        ..
    } = &mut diff_param_set_params.scope
    {
        *parameter_set_digest =
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_parameter_set_digest_view(
                    ParameterSetDigestViewOverrides {
                        bytes: Some([0x7E_u8; BYTES64_IDENTIFIER_BYTES]),
                    },
                )),
            });
    }
    let diff_param_set_ctx =
        DerivationContext::try_new(diff_param_set_params).expect("valid param set ctx");

    // Act
    let conflict_checks = [
        (
            DeploymentInvariantField::CompatibilitySuite,
            base_ctx.verify_nonce_disjointness(&diff_suite_ctx),
        ),
        (
            DeploymentInvariantField::AuthorityPosture,
            base_ctx.verify_nonce_disjointness(&diff_posture_ctx),
        ),
        (
            DeploymentInvariantField::CredentialForm,
            base_ctx.verify_nonce_disjointness(&diff_cred_ctx),
        ),
        (
            DeploymentInvariantField::CounterLayout,
            base_ctx.verify_nonce_disjointness(&diff_layout_ctx),
        ),
        (
            DeploymentInvariantField::InitializationVector,
            base_ctx.verify_nonce_disjointness(&diff_iv_ctx),
        ),
        (
            DeploymentInvariantField::Geometry,
            base_ctx.verify_nonce_disjointness(&diff_geom_ctx),
        ),
        (
            DeploymentInvariantField::CommitmentScheme,
            base_ctx.verify_nonce_disjointness(&diff_scheme_ctx),
        ),
        (
            DeploymentInvariantField::CiphertextRoot,
            base_ctx.verify_nonce_disjointness(&diff_ct_ctx),
        ),
        (
            DeploymentInvariantField::PlaintextCommitment,
            base_ctx.verify_nonce_disjointness(&diff_pt_ctx),
        ),
    ];
    let disjoint_group_res = disjoint_group_pair
        .left
        .verify_nonce_disjointness(&disjoint_group_pair.right);
    let overlap_res = disjoint_group_pair
        .left
        .verify_nonce_disjointness(&overlapping_right);
    let sep_role_res = separated_role_pair
        .left
        .verify_nonce_disjointness(&separated_role_pair.right);
    let sep_param_res = base_ctx.verify_nonce_disjointness(&diff_param_set_ctx);
    let dup_res = base_ctx.verify_nonce_disjointness(&base_ctx);

    // Assert
    for (field, outcome) in conflict_checks {
        assert_eq!(
            outcome,
            Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: field,
            })
        );
    }
    assert_eq!(
        disjoint_group_res,
        Ok(NonceDisjointnessClassification::DisjointGroupCounterSpans)
    );
    assert_eq!(
        overlap_res,
        Err(DerivationContextError::OverlappingGroupCounterSpans {
            left_group: build_group_index(GroupIndexConstructorParamsOverrides { index: Some(0) }),
            right_group: build_group_index(GroupIndexConstructorParamsOverrides { index: Some(1) }),
        })
    );
    assert_eq!(
        sep_role_res,
        Ok(NonceDisjointnessClassification::SeparatedRoleOrParameterSet)
    );
    assert_eq!(
        sep_param_res,
        Ok(NonceDisjointnessClassification::SeparatedRoleOrParameterSet)
    );
    assert_eq!(
        dup_res,
        Err(DerivationContextError::DuplicateDerivationSlot {
            role: DerivationRole::SidecarKeyWrap,
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(0),
            })),
        })
    );
} // verify_nonce_disjointness_enforces_all_same_deployment_invariants_groups_and_slots
