//! Unit tests for [`super::DerivationContext::try_new`] validation refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    AES_CTR_96_IV_BYTES, DeploymentAuthorityPosture, PayloadCipherIvOverrides, SuiteKdfIdentifier,
    build_payload_cipher_iv,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError,
    MerkleRootConstructorParamsOverrides, PlaintextRootCommitmentConstructorParamsOverrides,
    PlaintextRootDisclosureMode, build_merkle_root, build_plaintext_root_commitment,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, GroupIndexForm,
    MIN_PIECE_SIZE_BYTES, PieceGeometryConstructorParamsOverrides, PieceGeometryError,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_piece_geometry, build_piece_geometry_product,
    build_piece_geometry_view, build_piece_group_size, build_piece_size,
};

use super::{
    DerivationContext, DerivationContextConstructorParamsOverrides, DerivationContextError,
    DerivationContextForm, DerivationRole, DerivationScopeParams, DerivationScopeTier,
    build_derivation_context_constructor_params,
};

/// Covers: CR-05, CR-11, FF-04, BRANCH-CONTEXT-TRY-NEW-FORM-OR-TIER-REFUSAL
/// Contract: DerivationContext::try_new validates form ahead of scope decoding and refuses mismatched (form, scope) tiers with FormScopeMismatch.
/// Arrange: an invalid role-tier AssetSetup form and a valid PublisherHierarchyRoot form paired with an AssetSetup scope.
/// Act: invoke DerivationContext::try_new on both constructor parameter bundles.
/// Assert: invalid form propagates InvalidRoleForScopeTier and mismatched tier returns FormScopeMismatch.
#[test]
fn derivation_context_try_new_refuses_invalid_form_or_mismatched_scope_tier() {
    // Arrange
    let invalid_form = DerivationContextForm::AssetSetup {
        role: DerivationRole::SidecarKeyWrap,
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
    };
    let valid_root_form = DerivationContextForm::PublisherHierarchyRoot {
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
    };
    let asset_scope_params =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(DerivationContextForm::AssetSetup {
                role: DerivationRole::AssetSeed,
                credential_form: CredentialForm::C12MpCat5Asset,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
            }),
            scope: None,
        })
        .scope;

    // Act
    let bad_form_outcome = DerivationContext::try_new(build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides {
            form: Some(invalid_form),
            scope: Some(asset_scope_params.clone()),
        },
    ));
    let mismatch_outcome = DerivationContext::try_new(build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides {
            form: Some(valid_root_form),
            scope: Some(asset_scope_params),
        },
    ));

    // Assert
    assert_eq!(
        bad_form_outcome,
        Err(DerivationContextError::InvalidRoleForScopeTier {
            role: DerivationRole::SidecarKeyWrap,
            tier: DerivationScopeTier::AssetSetup,
        })
    );
    assert_eq!(
        mismatch_outcome,
        Err(DerivationContextError::FormScopeMismatch {
            expected_tier: DerivationScopeTier::PublisherHierarchyRoot,
            actual_tier: DerivationScopeTier::AssetSetup,
        })
    );
} // derivation_context_try_new_refuses_invalid_form_or_mismatched_scope_tier

/// Covers: CR-05, CR-11, FF-04, BRANCH-CONTEXT-TRY-NEW-PRODUCT-RECEIPT-REFUSAL, BRANCH-CONTEXT-TRY-NEW-OPTION-C1-OR-ROOT-SCHEME-REFUSAL
/// Contract: DerivationContext::try_new validates boundary product receipts and enforces universal CtMerkle512_4kV1 asset_root, PublisherCapsuleCoins presence, ciphertext_root scheme, and Option C1 plaintext_commitment consistency.
/// Arrange: ParameterSetGroup and DeploymentGroupKey constructor params carrying mismatched accepted_group_index_form, Blake3Bao1k asset_root, missing/unexpected publisher_asset_root, mismatched ciphertext_root scheme, mismatched disclosure mode, and disagreeing public asset_root.
/// Act: invoke DerivationContext::try_new across all seven refusal variations.
/// Assert: each variation fails closed with PieceGeometry, PublisherAssetRootRequiresCtMerkle512, MissingPublisherAssetRootForCapsuleCoins, UnexpectedPublisherAssetRoot, CiphertextRootSchemeMismatch, MerkleCommitment, or AssetRootDisagreesWithPublicPlaintextCommitment.
#[test]
fn derivation_context_try_new_refuses_product_receipt_and_option_c1_violations() {
    // Arrange
    let mut bad_group_receipt = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup {
        accepted_group_index_form,
        ..
    } = &mut bad_group_receipt.scope
    {
        *accepted_group_index_form = GroupIndexForm::FieldFrame;
    }

    let mut bao_asset_root_params =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(DerivationContextForm::AssetSetup {
                role: DerivationRole::AssetSeed,
                credential_form: CredentialForm::C12MpCat5Asset,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
            }),
            scope: None,
        });
    if let DerivationScopeParams::AssetSetup { asset_root, .. } = &mut bao_asset_root_params.scope {
        let mut bao_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
        bao_bytes[..32].fill(0x44);
        *asset_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            bytes: Some(bao_bytes),
        });
    }

    let capsule_coins_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::PublisherCapsuleCoins,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let mut missing_pub_root =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(capsule_coins_form),
            scope: None,
        });
    if let DerivationScopeParams::ParameterSetGroup {
        publisher_asset_root,
        ..
    } = &mut missing_pub_root.scope
    {
        *publisher_asset_root = None;
    }

    let mut unexpected_pub_root = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup {
        publisher_asset_root,
        ..
    } = &mut unexpected_pub_root.scope
    {
        *publisher_asset_root = Some(build_merkle_root(
            MerkleRootConstructorParamsOverrides::default(),
        ));
    }

    let mut bad_ciphertext_scheme = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup {
        ciphertext_root, ..
    } = &mut bad_ciphertext_scheme.scope
    {
        let mut bao_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
        bao_bytes[..32].fill(0x55);
        *ciphertext_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            bytes: Some(bao_bytes),
        });
    }

    let mut mismatched_disclosure = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup {
        plaintext_commitment,
        ..
    } = &mut mismatched_disclosure.scope
    {
        *plaintext_commitment =
            build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
                disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
                deployment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                root_bytes: Some([0x99_u8; MERKLE_ROOT_BYTE_LENGTH]),
            });
    }

    let mut disagreeing_public_root =
        build_derivation_context_constructor_params(DerivationContextConstructorParamsOverrides {
            form: Some(capsule_coins_form),
            scope: None,
        });
    if let DerivationScopeParams::ParameterSetGroup {
        publisher_asset_root,
        ..
    } = &mut disagreeing_public_root.scope
    {
        *publisher_asset_root = Some(build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: Some([0xEE_u8; MERKLE_ROOT_BYTE_LENGTH]),
        }));
    }

    // Act
    let r_receipt = DerivationContext::try_new(bad_group_receipt);
    let r_bao_asset = DerivationContext::try_new(bao_asset_root_params);
    let r_missing = DerivationContext::try_new(missing_pub_root);
    let r_unexpected = DerivationContext::try_new(unexpected_pub_root);
    let r_ct_scheme = DerivationContext::try_new(bad_ciphertext_scheme);
    let r_disclosure = DerivationContext::try_new(mismatched_disclosure);
    let r_disagree = DerivationContext::try_new(disagreeing_public_root);

    // Assert
    assert_eq!(
        r_receipt,
        Err(DerivationContextError::PieceGeometry(
            PieceGeometryError::GroupIndexFormMismatch {
                expected_form: GroupIndexForm::FieldFrame,
                actual_form: GroupIndexForm::EvmAbi,
            }
        ))
    );
    assert_eq!(
        r_bao_asset,
        Err(
            DerivationContextError::PublisherAssetRootRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        r_missing,
        Err(DerivationContextError::MissingPublisherAssetRootForCapsuleCoins)
    );
    assert_eq!(
        r_unexpected,
        Err(DerivationContextError::UnexpectedPublisherAssetRoot {
            role: DerivationRole::SidecarKeyWrap,
        })
    );
    assert_eq!(
        r_ct_scheme,
        Err(DerivationContextError::CiphertextRootSchemeMismatch {
            expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        r_disclosure,
        Err(DerivationContextError::MerkleCommitment(
            MerkleCommitmentError::FormDescriptorMismatch
        ))
    );
    assert_eq!(
        r_disagree,
        Err(DerivationContextError::AssetRootDisagreesWithPublicPlaintextCommitment)
    );
} // derivation_context_try_new_refuses_product_receipt_and_option_c1_violations

/// Covers: CR-05, FF-04, BRANCH-CONTEXT-TRY-NEW-COUNTER-LAYOUT-OR-GROUP-SPAN-REFUSAL
/// Contract: DerivationContext::try_new refuses IV or geometry CounterLayout mismatches and empty-extent or out-of-range group spans.
/// Arrange: ParameterSetGroup constructor params with a 96/32 IV under a 64/64 form and with a 0-byte total_bytes PieceGeometryProduct.
/// Act: invoke DerivationContext::try_new on both parameter sets.
/// Assert: mismatched IV layout returns CounterLayoutMismatch and 0-byte geometry returns PieceGeometry(GroupIndexOutOfRange).
#[test]
fn derivation_context_try_new_refuses_counter_layout_mismatches_and_out_of_range_group_spans() {
    // Arrange
    let mut bad_iv_layout = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup {
        initialization_vector,
        ..
    } = &mut bad_iv_layout.scope
    {
        *initialization_vector = build_payload_cipher_iv(PayloadCipherIvOverrides {
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            bytes: Some(vec![0x33_u8; AES_CTR_96_IV_BYTES]),
        });
    }

    let mut empty_geometry_params = build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides::default(),
    );
    if let DerivationScopeParams::ParameterSetGroup {
        piece_geometry,
        accepted_geometry_form,
        ..
    } = &mut empty_geometry_params.scope
    {
        let zero_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
                bytes: Some(MIN_PIECE_SIZE_BYTES),
            })),
            piece_group_size: Some(build_piece_group_size(
                PieceGroupSizeConstructorParamsOverrides {
                    bytes: Some(MIN_PIECE_SIZE_BYTES),
                },
            )),
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                    total_bytes: Some(0_u128),
                },
            )),
        });
        *piece_geometry = build_piece_geometry_product(PieceGeometryProductOverrides {
            form: Some(*accepted_geometry_form),
            view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                geometry: Some(zero_geom),
            })),
        });
    }

    // Act
    let layout_res = DerivationContext::try_new(bad_iv_layout);
    let empty_res = DerivationContext::try_new(empty_geometry_params);

    // Assert
    assert_eq!(
        layout_res,
        Err(DerivationContextError::CounterLayoutMismatch {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            iv_layout: CounterLayout::NinetySixIvThirtyTwo,
            geometry_layout: CounterLayout::SixtyFourIvSixtyFour,
        })
    );
    assert_eq!(
        empty_res,
        Err(DerivationContextError::PieceGeometry(
            PieceGeometryError::GroupIndexOutOfRange {
                index: 0,
                group_count: 0,
            }
        ))
    );
} // derivation_context_try_new_refuses_counter_layout_mismatches_and_out_of_range_group_spans
