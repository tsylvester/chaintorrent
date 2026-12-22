//! Unit tests covering [`ForegroundIngestInput`] and [`DeploymentBootstrapInput`] boundary validation, form projection, and move destructuring in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, HashCardUpstreamAttestationView,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    SignedUpstreamAttestationViewOverrides, UpstreamAttestationPresence,
    build_compatibility_statement_product, build_release_compatibility_set_product,
    build_signed_upstream_attestation_view,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm,
    MerkleOutboardProductConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_outboard_product,
    build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexForm, GroupIndexProductOverrides, PieceGeometryWireEncoding,
    build_group_index_product,
};

use crate::declaration::{
    FirstFinderBootstrapOrigin, MAX_FIRST_FINDER_TARBALL_BYTES, MIN_FIRST_FINDER_TARBALL_BYTES,
};
use crate::error::FirstFinderStageErrorValidationError;

use super::{
    DeploymentBootstrapInput, DeploymentBootstrapInputConstructorParamsOverrides,
    FirstFinderStagePortValidationError, ForegroundIngestInput,
    ForegroundIngestInputConstructorParamsOverrides, MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS,
    MAX_UPSTREAM_PACKAGE_KEY_BYTES, build_deployment_bootstrap_input_constructor_params,
    build_foreground_ingest_input_constructor_params,
};

/// Covers: FF-01, FF-02, BRANCH-FOREGROUND-INGEST-INVALID-PACKAGE-KEY, BRANCH-FOREGROUND-INGEST-NON-UNIVERSAL-PLAINTEXT-ROOT, BRANCH-FOREGROUND-INGEST-OUTBOARD-FORM-MISMATCH, BRANCH-FOREGROUND-INGEST-INVALID-ATTESTATION-SCHEME, BRANCH-FOREGROUND-INGEST-TARBALL-BOUNDS-VIOLATION, BRANCH-FOREGROUND-INGEST-VALID
/// Contract: ForegroundIngestInput::try_new refuses invalid package keys, non-universal plaintext roots, mismatched outboards, non-EcdsaP256 signed attestations, and out-of-bounds tarball sizes while admitting valid inputs with both SignedSourceStatement(EcdsaP256) and RecordedAbsence.
/// Arrange: valid ForegroundIngestInputConstructorParams plus targeted invalid mutations for each of the five refusal checks and a RecordedAbsence variant.
/// Act: invoke ForegroundIngestInput::try_new across every valid and invalid case.
/// Assert: each invalid case fails with its exact typed FirstFinderStagePortValidationError variant, and valid cases expose exact accessors and form projections.
#[test]
fn foreground_ingest_input_validation_and_accessors() {
    // Arrange
    let valid_signed = build_foreground_ingest_input_constructor_params(Default::default());
    let valid_absent = build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            plaintext_outboard: Some(None),
            upstream_attestation: Some(HashCardUpstreamAttestationView::RecordedAbsence),
            tarball_byte_length: Some(MIN_FIRST_FINDER_TARBALL_BYTES),
            ..Default::default()
        },
    );
    let whitespace_key = build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            upstream_package_key: Some("   \t  ".to_owned()),
            ..Default::default()
        },
    );
    let oversized_key = build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            upstream_package_key: Some(
                "a".repeat(MAX_UPSTREAM_PACKAGE_KEY_BYTES.saturating_add(1)),
            ),
            ..Default::default()
        },
    );
    let ciphertext_root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let non_universal_root = build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            plaintext_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(ciphertext_root_form),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let bad_outboard_form = MerkleOutboardForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let mismatched_outboard = build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            plaintext_outboard: Some(Some(build_merkle_outboard_product(
                MerkleOutboardProductConstructorParamsOverrides {
                    form: Some(bad_outboard_form),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    );
    let bad_attestation = build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            upstream_attestation: Some(HashCardUpstreamAttestationView::SignedSourceStatement(
                build_signed_upstream_attestation_view(SignedUpstreamAttestationViewOverrides {
                    attestation_scheme: Some(SignatureSchemeId::Ed25519),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let zero_tarball = build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            tarball_byte_length: Some(0),
            ..Default::default()
        },
    );
    let huge_tarball = build_foreground_ingest_input_constructor_params(
        ForegroundIngestInputConstructorParamsOverrides {
            tarball_byte_length: Some(MAX_FIRST_FINDER_TARBALL_BYTES.saturating_add(1)),
            ..Default::default()
        },
    );

    // Act
    let signed_built = ForegroundIngestInput::try_new(valid_signed)
        .expect("valid signed foreground ingest input succeeds");
    let absent_built = ForegroundIngestInput::try_new(valid_absent)
        .expect("valid RecordedAbsence foreground ingest input succeeds");

    // Assert
    assert_eq!(
        signed_built.upstream_package_key(),
        "@chaintorrent/sample-pkg@1.0.0"
    );
    assert_eq!(
        signed_built.plaintext_root_form(),
        MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        }
    );
    assert!(signed_built.plaintext_outboard().is_some());
    assert_eq!(
        signed_built.upstream_attestation_presence(),
        UpstreamAttestationPresence::SignedSourceStatement
    );
    assert_eq!(
        signed_built.attestation_scheme(),
        Some(SignatureSchemeId::EcdsaP256)
    );
    assert_eq!(signed_built.tarball_byte_length(), 65_536);

    assert!(absent_built.plaintext_outboard().is_none());
    assert_eq!(
        absent_built.upstream_attestation_presence(),
        UpstreamAttestationPresence::RecordedAbsence
    );
    assert_eq!(absent_built.attestation_scheme(), None);
    assert_eq!(
        absent_built.tarball_byte_length(),
        MIN_FIRST_FINDER_TARBALL_BYTES
    );

    assert_eq!(
        ForegroundIngestInput::try_new(whitespace_key),
        Err(
            FirstFinderStagePortValidationError::InvalidUpstreamPackageKey {
                byte_length: 6,
                max_bytes: MAX_UPSTREAM_PACKAGE_KEY_BYTES,
            }
        )
    );
    assert_eq!(
        ForegroundIngestInput::try_new(oversized_key),
        Err(
            FirstFinderStagePortValidationError::InvalidUpstreamPackageKey {
                byte_length: MAX_UPSTREAM_PACKAGE_KEY_BYTES.saturating_add(1),
                max_bytes: MAX_UPSTREAM_PACKAGE_KEY_BYTES,
            }
        )
    );
    assert_eq!(
        ForegroundIngestInput::try_new(non_universal_root),
        Err(
            FirstFinderStagePortValidationError::NonUniversalPlaintextRoot {
                actual_form: ciphertext_root_form,
            }
        )
    );
    assert_eq!(
        ForegroundIngestInput::try_new(mismatched_outboard),
        Err(
            FirstFinderStagePortValidationError::PlaintextOutboardFormDisagreement {
                expected_codec: MerkleCodecKind::EvmAbi,
                actual_form: bad_outboard_form,
            }
        )
    );
    assert_eq!(
        ForegroundIngestInput::try_new(bad_attestation),
        Err(
            FirstFinderStagePortValidationError::InvalidUpstreamAttestationScheme {
                presence: UpstreamAttestationPresence::SignedSourceStatement,
                actual_scheme: Some(SignatureSchemeId::Ed25519),
            }
        )
    );
    assert_eq!(
        ForegroundIngestInput::try_new(zero_tarball),
        Err(
            FirstFinderStagePortValidationError::TarballByteLengthOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_FIRST_FINDER_TARBALL_BYTES,
                max_bytes: MAX_FIRST_FINDER_TARBALL_BYTES,
            }
        )
    );
    assert_eq!(
        ForegroundIngestInput::try_new(huge_tarball),
        Err(
            FirstFinderStagePortValidationError::TarballByteLengthOutOfBounds {
                actual_bytes: MAX_FIRST_FINDER_TARBALL_BYTES.saturating_add(1),
                min_bytes: MIN_FIRST_FINDER_TARBALL_BYTES,
                max_bytes: MAX_FIRST_FINDER_TARBALL_BYTES,
            }
        )
    );
} // foreground_ingest_input_validation_and_accessors

/// Covers: FF-03, FF-04, FF-05, FF-09, CR-05, BRANCH-DEPLOYMENT-BOOTSTRAP-DISALLOWED-STATEMENT-FORM, BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-IV-FORM, BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-GROUP-INDICES, BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-PIECE-GROUP-KEYS
/// Contract: DeploymentBootstrapInput::try_new refuses disallowed release/statement forms, wrong-width or wrong-kind IV wrappers, empty or wire-encoding-mismatched group indices, and empty, arity-mismatched, or layout-mismatched piece-group keys.
/// Arrange: targeted invalid DeploymentBootstrapInputConstructorParams for each of those four branch groups.
/// Act: invoke DeploymentBootstrapInput::try_new on each invalid configuration.
/// Assert: every call returns its exact typed FirstFinderStagePortValidationError variant.
#[test]
fn deployment_bootstrap_refuses_statement_iv_group_and_key_mismatches() {
    // Arrange
    let disallowed_stmt = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            compatibility_statement: Some(build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    ..Default::default()
                },
            )),
            admitted_release_set: Some(build_release_compatibility_set_product(
                ReleaseCompatibilitySetConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                    ..Default::default()
                },
            )),
            trapdoor_intermediate: Some(None),
            ..Default::default()
        },
    );
    let wrong_iv_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: AES_CTR_96_IV_BYTES,
    };
    let bad_iv = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            payload_cipher_iv: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_iv_form),
                    material: Some(SingleUseMaterial::Public(vec![
                        0x11_u8;
                        AES_CTR_96_IV_BYTES
                    ])),
                },
            )),
            ..Default::default()
        },
    );
    let empty_groups = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            group_indices: Some(Vec::new()),
            ..Default::default()
        },
    );
    let bad_group_encoding = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            group_indices: Some(vec![build_group_index_product(
                GroupIndexProductOverrides {
                    form: Some(GroupIndexForm::FieldFrame),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    );
    let empty_keys = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            piece_group_keys: Some(Vec::new()),
            ..Default::default()
        },
    );
    let arity_mismatch_keys = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            piece_group_keys: Some(vec![
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                        ..Default::default()
                    },
                ),
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        },
    );
    let layout_mismatch_keys = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            piece_group_keys: Some(vec![build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_eq!(
        DeploymentBootstrapInput::try_new(disallowed_stmt),
        Err(
            FirstFinderStagePortValidationError::ReleaseSetDisallowsStatementForm {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(bad_iv),
        Err(
            FirstFinderStagePortValidationError::InvalidPayloadCipherIvForm {
                expected_bytes: AES_CTR_64_IV_BYTES,
                actual_form: wrong_iv_form,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(empty_groups),
        Err(
            FirstFinderStagePortValidationError::GroupIndexListOutOfBounds {
                actual_count: 0,
                max_count: crate::error::MAX_RECOVERED_PIECE_GROUP_KEYS,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(bad_group_encoding),
        Err(
            FirstFinderStagePortValidationError::PieceGeometryGroupIndexDisagreement {
                geometry_encoding: PieceGeometryWireEncoding::EvmAbi,
                group_index_encoding: PieceGeometryWireEncoding::FieldFrame,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(empty_keys),
        Err(FirstFinderStagePortValidationError::ErrorValidation(
            Box::new(FirstFinderStageErrorValidationError::EmptyRecoveredPieceGroupKeys)
        ))
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(arity_mismatch_keys),
        Err(
            FirstFinderStagePortValidationError::PieceGroupKeyCountDisagreement {
                expected_count: 1,
                actual_count: 2,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(layout_mismatch_keys),
        Err(
            FirstFinderStagePortValidationError::PieceGroupKeyCounterLayoutDisagreement {
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            }
        )
    );
} // deployment_bootstrap_refuses_statement_iv_group_and_key_mismatches

/// Covers: FF-03, FF-04, FF-05, FF-09, CR-05, BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-ROOTS-OR-SCHEME, BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-TRANSIENT-SECRETS, BRANCH-DEPLOYMENT-BOOTSTRAP-INVALID-DEPENDENCY-CLOSURE, BRANCH-DEPLOYMENT-BOOTSTRAP-VALID
/// Contract: DeploymentBootstrapInput::try_new enforces ciphertext/sidecar root roles and shared scheme, memory-only transient secrets and lattice trapdoor policy, and FF-09 dependency-closure bounds/forms, while valid inputs expose form_descriptor and into_parts.
/// Arrange: invalid roots/scheme, invalid transient secret kinds and trapdoor policy, invalid DirectOnMiss/ExplicitPublisherDependencyClosure closure lists, plus a valid ExplicitPublisherDependencyClosure input.
/// Act: call DeploymentBootstrapInput::try_new on each case and destructure the valid input via into_parts().
/// Assert: every invalid case returns its exact typed error, and the valid input projects form_descriptor and moves all fields out through into_parts().
#[test]
fn deployment_bootstrap_roots_secrets_closure_and_valid_parts() {
    // Arrange
    let wrong_ct_root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let wrong_ct_root = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            ciphertext_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(wrong_ct_root_form),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let scheme_mismatch = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            sidecar_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let bad_entropy_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: 32,
    };
    let bad_entropy = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            entropy_draw: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(bad_entropy_form),
                    secret_bytes: Some(vec![0x44_u8; 32]),
                },
            )),
            ..Default::default()
        },
    );
    let missing_trapdoor = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            trapdoor_intermediate: Some(None),
            ..Default::default()
        },
    );
    let unexpected_closure_direct = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            origin: Some(FirstFinderBootstrapOrigin::DirectOnMiss),
            dependency_closure_asset_roots: Some(vec![build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(wrong_ct_root_form),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    );
    let empty_closure_explicit = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
            dependency_closure_asset_roots: Some(Vec::new()),
            ..Default::default()
        },
    );
    let bad_closure_root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let non_universal_closure = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
            dependency_closure_asset_roots: Some(vec![build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(bad_closure_root_form),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    );
    let valid_explicit = build_deployment_bootstrap_input_constructor_params(
        DeploymentBootstrapInputConstructorParamsOverrides {
            origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
            ..Default::default()
        },
    );

    // Act
    let built = DeploymentBootstrapInput::try_new(valid_explicit)
        .expect("valid ExplicitPublisherDependencyClosure deployment bootstrap succeeds");
    let projected_form = built.form_descriptor();
    let origin = built.origin();
    let closure_len = built.dependency_closure_asset_roots().len();
    let parts = built.into_parts();

    // Assert
    assert_eq!(
        origin,
        FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure
    );
    assert_eq!(projected_form.origin(), origin);
    assert_eq!(closure_len, 1);
    assert_eq!(parts.origin, origin);
    assert_eq!(parts.piece_group_keys.len(), 1);
    assert_eq!(parts.dependency_closure_asset_roots.len(), 1);

    assert_eq!(
        DeploymentBootstrapInput::try_new(wrong_ct_root),
        Err(
            FirstFinderStagePortValidationError::InvalidBootstrapMerkleRoot {
                expected_role: MerkleObjectRole::Ciphertext,
                actual_form: wrong_ct_root_form,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(scheme_mismatch),
        Err(
            FirstFinderStagePortValidationError::BootstrapCommitmentSchemeDisagreement {
                ciphertext_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sidecar_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(bad_entropy),
        Err(
            FirstFinderStagePortValidationError::InvalidTransientSecret {
                expected_kind: SecretMaterialKind::EntropyDraw,
                actual_form: bad_entropy_form,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(missing_trapdoor),
        Err(
            FirstFinderStagePortValidationError::TrapdoorIntermediatePolicyDisagreement {
                uses_lattice: true,
                has_trapdoor_intermediate: false,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(unexpected_closure_direct),
        Err(
            FirstFinderStagePortValidationError::DependencyClosureRootsDisagreement {
                origin: FirstFinderBootstrapOrigin::DirectOnMiss,
                actual_count: 1,
                max_count: 0,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(empty_closure_explicit),
        Err(
            FirstFinderStagePortValidationError::DependencyClosureRootsDisagreement {
                origin: FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
                actual_count: 0,
                max_count: MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS,
            }
        )
    );
    assert_eq!(
        DeploymentBootstrapInput::try_new(non_universal_closure),
        Err(
            FirstFinderStagePortValidationError::NonUniversalDependencyClosureRoot {
                actual_form: bad_closure_root_form,
            }
        )
    );
} // deployment_bootstrap_roots_secrets_closure_and_valid_parts
