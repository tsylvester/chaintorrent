//! Unit tests for move-only single-use custody carriers, pre-effect move recovery, secret-free `Debug`/`Display`, and [`SidecarStageDeclarationError`] `Display` / `Error::source`.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleAndKeyFormsError,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    EncapsulatedKeyViewOverrides, PieceGroupKeyFormDescriptor,
    PieceGroupKeyProductConstructorParamsOverrides, PieceGroupKeyViewOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_encapsulated_key_view, build_piece_group_key_product, build_piece_group_key_view,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    DeploymentIdentityError, SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id,
    build_deployment_id_view, build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::MerkleCommitmentError;
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::SwarmLocatorsError;

use crate::derivation_context::{DerivationContextError, DerivationRole, DerivationScopeTier};

use super::{
    KeyCustodyLifecycleMode, SidecarCapsuleCoinInput, SidecarDeploymentIdentityInput,
    SidecarEncapsulatedKeyInput, SidecarPieceGroupKeyInput, SidecarPieceGroupKeyOutput,
    SidecarStageDeclarationError, SidecarUnconsumedSingleUseItem,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-CUSTODY-CARRIER-PROJECTIONS-RECOVERY-AND-DIAGNOSTICS
/// Contract: move-only custody carriers project KeyCustodyLifecycleMode, move unconsumed single-use wrappers into Vec<SidecarUnconsumedSingleUseItem>, compare in constant time under test configuration, emit secret-free Debug/Display, and SidecarStageDeclarationError delegates Error::source across all ten callee error variants.
/// Arrange: MultiUseInMemory, SingleUseMoveOnly, ConfidentialSeed, and SingleUseEntropy custody carriers carrying distinct ASCII markers, plus SidecarStageDeclarationError values across all ten callee variants and a local variant.
/// Act: inspect custody_mode, format Debug and Display, compare PartialEq/Eq, extract into_unconsumed_single_use_items, and inspect Display and Error::source on errors.
/// Assert: multi-use equality holds, custody modes match, Debug/Display omit every raw secret or deployment byte marker, single-use extraction moves exact expected single-use items while multi-use returns Vec::new(), Error::source downcasts every callee error intact with non-empty Display, and local error source is None with canonical role spelling in Display.
#[test]
fn custody_carriers_preserve_single_use_recovery_render_secret_free_diagnostics_and_surface_error_sources()
 {
    // Arrange
    let enc_secret_bytes =
        b"SECRET_ENC_KEY_MARKER_0123456789ABCDEF0123456789ABCDEF0123456789".to_vec();
    let pgk_secret_bytes = b"SECRET_PGK_MARKER_0123456789ABCD".to_vec();
    let coin_secret_bytes = b"SECRET_COIN_SEED_MARKER_01234567".to_vec();
    let dep_marker_bytes = *b"PUBLIC_DEPLOYMENT_ID_MARKER_0123456789ABCDEF0123456789ABCDEF0123";

    let enc_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
        }),
        secret_bytes: Some(enc_secret_bytes),
    });
    let pgk_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
        }),
        secret_bytes: Some(pgk_secret_bytes),
    });
    let coin_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(coin_secret_bytes),
    });

    let multi_enc = SidecarEncapsulatedKeyInput::MultiUseInMemory(build_encapsulated_key_product(
        EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                parameter_set_digest: None,
                key_material: Some(enc_secret.clone()),
            })),
        },
    ));
    let single_enc =
        SidecarEncapsulatedKeyInput::SingleUseMoveOnly(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    parameter_set_digest: None,
                    key_material: Some(enc_secret.clone()),
                })),
            },
        ));
    let expected_single_enc = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                parameter_set_digest: None,
                key_material: Some(enc_secret),
            })),
        },
    );

    let multi_pgk = SidecarPieceGroupKeyInput::MultiUseInMemory(build_piece_group_key_product(
        PieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                key_material: Some(pgk_secret.clone()),
                ..PieceGroupKeyViewOverrides::default()
            })),
        },
    ));
    let single_pgk =
        SidecarPieceGroupKeyInput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                    key_material: Some(pgk_secret.clone()),
                    ..PieceGroupKeyViewOverrides::default()
                })),
            },
        ));
    let expected_single_pgk = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                key_material: Some(pgk_secret.clone()),
                ..PieceGroupKeyViewOverrides::default()
            })),
        },
    );

    let out_multi_pgk = SidecarPieceGroupKeyOutput::MultiUseInMemory(
        build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                key_material: Some(pgk_secret.clone()),
                ..PieceGroupKeyViewOverrides::default()
            })),
        }),
    );
    let out_single_pgk =
        SidecarPieceGroupKeyOutput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                    key_material: Some(pgk_secret.clone()),
                    ..PieceGroupKeyViewOverrides::default()
                })),
            },
        ));
    let expected_out_single_pgk = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                key_material: Some(pgk_secret),
                ..PieceGroupKeyViewOverrides::default()
            })),
        },
    );

    let multi_dep = SidecarDeploymentIdentityInput::MultiUseInMemory(build_deployment_id(
        DeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(dep_marker_bytes),
            })),
        },
    ));
    let multi_dep_same = SidecarDeploymentIdentityInput::MultiUseInMemory(build_deployment_id(
        DeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(dep_marker_bytes),
            })),
        },
    ));

    let single_dep = SidecarDeploymentIdentityInput::SingleUseMoveOnly(
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        }),
    );
    let expected_single_dep =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });

    let seed_coins = SidecarCapsuleCoinInput::ConfidentialSeed(coin_secret.clone());
    let entropy_form = SingleUseFormDescriptor::Unscoped {
        secret_form: coin_secret.form_descriptor(),
    };
    let single_coins = SidecarCapsuleCoinInput::SingleUseEntropy(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(entropy_form),
            material: Some(SingleUseMaterial::Secret(coin_secret.clone())),
        },
    ));
    let expected_single_coins =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(entropy_form),
            material: Some(SingleUseMaterial::Secret(coin_secret)),
        });

    let callee_errors = [
        SidecarStageDeclarationError::DerivationContext(
            DerivationContextError::NonDeploymentScopedContext {
                tier: DerivationScopeTier::AssetSetup,
            },
        ),
        SidecarStageDeclarationError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength),
        SidecarStageDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ZeroDeclaredByteLength,
        ),
        SidecarStageDeclarationError::DeploymentIdentity(DeploymentIdentityError::ZeroDeploymentId),
        SidecarStageDeclarationError::PieceGeometry(PieceGeometryError::EmptyProductEncoding),
        SidecarStageDeclarationError::MerkleCommitment(
            MerkleCommitmentError::EmptyCanonicalEncoding,
        ),
        SidecarStageDeclarationError::SwarmLocators(SwarmLocatorsError::EmptyCanonicalEncoding),
        SidecarStageDeclarationError::CredentialForms(CredentialFormsError::EmptyProductEncoding),
        SidecarStageDeclarationError::CapsuleAndKeyForms(
            CapsuleAndKeyFormsError::EmptyProductEncoding,
        ),
        SidecarStageDeclarationError::CompatibilitySuite(
            CompatibilitySuiteError::EmptyProductEncoding,
        ),
    ];
    let local_err = SidecarStageDeclarationError::InvalidWrapContextRole {
        expected_role: DerivationRole::SidecarKeyWrap,
        actual_role: DerivationRole::PublisherRoot,
    };

    // Act
    let multi_dep_eq = multi_dep == multi_dep_same;
    let diagnostics = format!(
        "{multi_enc:?}|{multi_enc}|{single_enc:?}|{single_enc}|{multi_pgk:?}|{multi_pgk}|{out_single_pgk:?}|{out_single_pgk}|{multi_dep:?}|{multi_dep}|{single_dep:?}|{single_dep}|{seed_coins:?}|{seed_coins}|{single_coins:?}|{single_coins}"
    );
    let modes = [
        multi_enc.custody_mode(),
        single_enc.custody_mode(),
        multi_pgk.custody_mode(),
        single_pgk.custody_mode(),
        out_multi_pgk.custody_mode(),
        out_single_pgk.custody_mode(),
        multi_dep.custody_mode(),
        single_dep.custody_mode(),
        seed_coins.custody_mode(),
        single_coins.custody_mode(),
    ];

    let empty_1 = multi_enc.into_unconsumed_single_use_items();
    let empty_2 = multi_pgk.into_unconsumed_single_use_items();
    let empty_3 = out_multi_pgk.into_unconsumed_single_use_items();
    let empty_4 = multi_dep.into_unconsumed_single_use_items();
    let empty_5 = seed_coins.into_unconsumed_single_use_items();

    let rec_enc = single_enc.into_unconsumed_single_use_items();
    let rec_pgk = single_pgk.into_unconsumed_single_use_items();
    let rec_out_pgk = out_single_pgk.into_unconsumed_single_use_items();
    let rec_dep = single_dep.into_unconsumed_single_use_items();
    let rec_coins = single_coins.into_unconsumed_single_use_items();
    let rec_item_diag = format!("{rec_enc:?}|{}", rec_enc[0]);
    let callee_displays: Vec<String> = callee_errors.iter().map(ToString::to_string).collect();
    let local_err_display = local_err.to_string();
    let local_err_has_source = local_err.source().is_some();

    // Assert
    assert!(multi_dep_eq);
    assert_eq!(
        modes,
        [
            KeyCustodyLifecycleMode::MultiUseInMemory,
            KeyCustodyLifecycleMode::SingleUseMoveOnly,
            KeyCustodyLifecycleMode::MultiUseInMemory,
            KeyCustodyLifecycleMode::SingleUseMoveOnly,
            KeyCustodyLifecycleMode::MultiUseInMemory,
            KeyCustodyLifecycleMode::SingleUseMoveOnly,
            KeyCustodyLifecycleMode::MultiUseInMemory,
            KeyCustodyLifecycleMode::SingleUseMoveOnly,
            KeyCustodyLifecycleMode::MultiUseInMemory,
            KeyCustodyLifecycleMode::SingleUseMoveOnly,
        ]
    );
    assert!(!diagnostics.contains("SECRET_ENC_KEY"));
    assert!(!diagnostics.contains("SECRET_PGK"));
    assert!(!diagnostics.contains("SECRET_COIN_SEED"));
    assert!(!diagnostics.contains("PUBLIC_DEPLOYMENT_ID"));
    assert!(!rec_item_diag.contains("SECRET_ENC_KEY"));
    assert!(
        empty_1.is_empty()
            && empty_2.is_empty()
            && empty_3.is_empty()
            && empty_4.is_empty()
            && empty_5.is_empty()
    );
    assert_eq!(
        rec_enc[0].custody_mode(),
        KeyCustodyLifecycleMode::SingleUseMoveOnly
    );
    assert_eq!(
        rec_enc,
        vec![SidecarUnconsumedSingleUseItem::EncapsulatedKey(
            expected_single_enc
        )]
    );
    assert_eq!(
        rec_pgk,
        vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(
            expected_single_pgk
        )]
    );
    assert_eq!(
        rec_out_pgk,
        vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(
            expected_out_single_pgk
        )]
    );
    assert_eq!(
        rec_dep,
        vec![SidecarUnconsumedSingleUseItem::DeploymentIdentity(
            expected_single_dep
        )]
    );
    assert_eq!(
        rec_coins,
        vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
            expected_single_coins
        )]
    );

    for (err, display) in callee_errors.iter().zip(&callee_displays) {
        assert!(!display.is_empty());
        assert!(err.source().is_some());
    }
    assert_eq!(
        callee_errors[0]
            .source()
            .and_then(|s| s.downcast_ref::<DerivationContextError>()),
        Some(&DerivationContextError::NonDeploymentScopedContext {
            tier: DerivationScopeTier::AssetSetup,
        })
    );
    assert_eq!(
        callee_errors[1]
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        callee_errors[2]
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        callee_errors[3]
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::ZeroDeploymentId)
    );
    assert_eq!(
        callee_errors[4]
            .source()
            .and_then(|s| s.downcast_ref::<PieceGeometryError>()),
        Some(&PieceGeometryError::EmptyProductEncoding)
    );
    assert_eq!(
        callee_errors[5]
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&MerkleCommitmentError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        callee_errors[6]
            .source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&SwarmLocatorsError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        callee_errors[7]
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&CredentialFormsError::EmptyProductEncoding)
    );
    assert_eq!(
        callee_errors[8]
            .source()
            .and_then(|s| s.downcast_ref::<CapsuleAndKeyFormsError>()),
        Some(&CapsuleAndKeyFormsError::EmptyProductEncoding)
    );
    assert_eq!(
        callee_errors[9]
            .source()
            .and_then(|s| s.downcast_ref::<CompatibilitySuiteError>()),
        Some(&CompatibilitySuiteError::EmptyProductEncoding)
    );
    assert!(!local_err_has_source);
    assert!(local_err_display.contains("sidecar_key_wrap"));
} // custody_carriers_preserve_single_use_recovery_render_secret_free_diagnostics_and_surface_error_sources
