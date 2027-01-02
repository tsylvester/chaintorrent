//! Unit tests for foreground ingest and deployment bootstrap input slot form constructors in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm, PieceGeometryWireEncoding,
};

use super::interface::{
    ContentByteLimitPolicy, DeploymentBootstrapInputForm, FirstFinderBootstrapOrigin,
    FirstFinderStageDeclarationError, ForegroundIngestInputForm, MAX_FIRST_FINDER_FRAME_BYTES,
    MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
};
use super::mock::{
    DeploymentBootstrapInputFormConstructorParamsOverrides,
    ForegroundIngestInputFormConstructorParamsOverrides,
    build_deployment_bootstrap_input_form_constructor_params,
    build_foreground_ingest_input_form_constructor_params,
};

/// Covers: FF-01, FF-02, FF-04, BRANCH-FOREGROUND-INGEST-NON-UNIVERSAL-ROOT, BRANCH-FOREGROUND-INGEST-ATTESTATION-PAIRING-MISMATCH, BRANCH-FOREGROUND-INGEST-STREAMING-BOUNDS-INVALID, BRANCH-FOREGROUND-INGEST-VALID
/// Contract: ForegroundIngestInputForm::try_new admits PlaintextPublic with valid attestation pairing, ContentByteLimitPolicy, and <= 1 MiB slice / <= 2 MiB frame bounds, and refuses non-universal roots, invalid attestation pairings, and invalid streaming slice/frame ceilings.
/// Arrange: valid SignedSourceStatement/RecordedAbsence params plus invalid params for non-universal root, mismatched attestation pairings, zero slice, inverted slice>frame, and over-ceiling slice/frame bytes.
/// Act: invoke ForegroundIngestInputForm::try_new on each case.
/// Assert: valid cases return Ok matching all accessors; invalid cases return exact NonUniversalPlaintextRootForm, InvalidAttestationSchemePairing, and InvalidStreamingFrameBounds errors.
#[test]
fn foreground_ingest_input_form_validates_root_attestation_and_streaming_bounds() {
    // Arrange
    let signed_valid = build_foreground_ingest_input_form_constructor_params(
        ForegroundIngestInputFormConstructorParamsOverrides::default(),
    );
    let bounded_policy = ContentByteLimitPolicy::Bounded {
        max_object_bytes: NonZeroU64::new(65_536).unwrap_or(NonZeroU64::MIN),
    };
    let absence_valid = build_foreground_ingest_input_form_constructor_params(
        ForegroundIngestInputFormConstructorParamsOverrides {
            plaintext_root_form: Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            upstream_attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
            attestation_scheme: Some(None),
            content_byte_limit_policy: Some(bounded_policy),
            max_verified_slice_bytes: Some(4_096_usize),
            max_frame_bytes: Some(8_192_usize),
        },
    );
    let keyed_root = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let over_slice = MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES.saturating_add(1);
    let over_frame = MAX_FIRST_FINDER_FRAME_BYTES.saturating_add(1);
    let error_cases = [
        (
            "non_universal_plaintext_root",
            "BRANCH-FOREGROUND-INGEST-NON-UNIVERSAL-ROOT",
            build_foreground_ingest_input_form_constructor_params(
                ForegroundIngestInputFormConstructorParamsOverrides {
                    plaintext_root_form: Some(keyed_root),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonUniversalPlaintextRootForm {
                actual_form: keyed_root,
            },
        ),
        (
            "signed_missing_attestation_scheme",
            "BRANCH-FOREGROUND-INGEST-ATTESTATION-PAIRING-MISMATCH",
            build_foreground_ingest_input_form_constructor_params(
                ForegroundIngestInputFormConstructorParamsOverrides {
                    attestation_scheme: Some(None),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidAttestationSchemePairing {
                presence: UpstreamAttestationPresence::SignedSourceStatement,
                scheme_id: None,
            },
        ),
        (
            "signed_non_ecdsa_p256_scheme",
            "BRANCH-FOREGROUND-INGEST-ATTESTATION-PAIRING-MISMATCH",
            build_foreground_ingest_input_form_constructor_params(
                ForegroundIngestInputFormConstructorParamsOverrides {
                    attestation_scheme: Some(Some(SignatureSchemeId::Ed25519)),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidAttestationSchemePairing {
                presence: UpstreamAttestationPresence::SignedSourceStatement,
                scheme_id: Some(SignatureSchemeId::Ed25519),
            },
        ),
        (
            "recorded_absence_with_scheme",
            "BRANCH-FOREGROUND-INGEST-ATTESTATION-PAIRING-MISMATCH",
            build_foreground_ingest_input_form_constructor_params(
                ForegroundIngestInputFormConstructorParamsOverrides {
                    upstream_attestation_presence: Some(
                        UpstreamAttestationPresence::RecordedAbsence,
                    ),
                    attestation_scheme: Some(Some(SignatureSchemeId::EcdsaP256)),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidAttestationSchemePairing {
                presence: UpstreamAttestationPresence::RecordedAbsence,
                scheme_id: Some(SignatureSchemeId::EcdsaP256),
            },
        ),
        (
            "zero_verified_slice_bytes",
            "BRANCH-FOREGROUND-INGEST-STREAMING-BOUNDS-INVALID",
            build_foreground_ingest_input_form_constructor_params(
                ForegroundIngestInputFormConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(0),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: 0,
                max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
        (
            "over_ceiling_verified_slice_bytes",
            "BRANCH-FOREGROUND-INGEST-STREAMING-BOUNDS-INVALID",
            build_foreground_ingest_input_form_constructor_params(
                ForegroundIngestInputFormConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(over_slice),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: over_slice,
                max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
        (
            "over_ceiling_frame_bytes",
            "BRANCH-FOREGROUND-INGEST-STREAMING-BOUNDS-INVALID",
            build_foreground_ingest_input_form_constructor_params(
                ForegroundIngestInputFormConstructorParamsOverrides {
                    max_frame_bytes: Some(over_frame),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                max_frame_bytes: over_frame,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
        (
            "slice_exceeds_frame_bytes",
            "BRANCH-FOREGROUND-INGEST-STREAMING-BOUNDS-INVALID",
            build_foreground_ingest_input_form_constructor_params(
                ForegroundIngestInputFormConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(8_192),
                    max_frame_bytes: Some(4_096),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes: 8_192,
                max_frame_bytes: 4_096,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        ),
    ];

    // Act
    let signed_form = ForegroundIngestInputForm::try_new(signed_valid);
    let absence_form = ForegroundIngestInputForm::try_new(absence_valid);
    let error_results: Vec<_> = error_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, expected_err)| {
            (
                case_name,
                branch_tag,
                ForegroundIngestInputForm::try_new(params),
                expected_err,
            )
        })
        .collect();

    // Assert
    let signed = signed_form.expect("signed ingest form must succeed");
    assert_eq!(
        signed.plaintext_root_form(),
        signed_valid.plaintext_root_form
    );
    assert_eq!(
        signed.upstream_attestation_presence(),
        UpstreamAttestationPresence::SignedSourceStatement
    );
    assert_eq!(
        signed.attestation_scheme(),
        Some(SignatureSchemeId::EcdsaP256)
    );
    assert_eq!(
        signed.content_byte_limit_policy(),
        ContentByteLimitPolicy::Unbounded
    );
    assert_eq!(
        signed.max_verified_slice_bytes(),
        MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES
    );
    assert_eq!(signed.max_frame_bytes(), MAX_FIRST_FINDER_FRAME_BYTES);

    let absent = absence_form.expect("recorded absence ingest form must succeed");
    assert_eq!(
        absent.plaintext_root_form(),
        absence_valid.plaintext_root_form
    );
    assert_eq!(
        absent.upstream_attestation_presence(),
        UpstreamAttestationPresence::RecordedAbsence
    );
    assert_eq!(absent.attestation_scheme(), None);
    assert_eq!(absent.content_byte_limit_policy(), bounded_policy);
    assert_eq!(absent.max_verified_slice_bytes(), 4_096_usize);
    assert_eq!(absent.max_frame_bytes(), 8_192_usize);

    for (case_name, branch_tag, actual, expected_err) in error_results {
        assert_eq!(actual, Err(expected_err), "{case_name} ({branch_tag})");
    }
} // foreground_ingest_input_form_validates_root_attestation_and_streaming_bounds

/// Covers: FF-04, FF-05, FF-09, CR-05, BRANCH-DEPLOYMENT-BOOTSTRAP-SINGLE-USE-ID-MISMATCH, BRANCH-DEPLOYMENT-BOOTSTRAP-ROOT-OR-GEOMETRY-MISMATCH, BRANCH-DEPLOYMENT-BOOTSTRAP-SECRET-HYGIENE-REFUSED, BRANCH-DEPLOYMENT-BOOTSTRAP-VALID
/// Contract: DeploymentBootstrapInputForm::try_new enforces registry single-use deployment_id alignment, Option C1 ciphertext/sidecar root and geometry/counter-layout alignment, and MemoryOnly transient secret hygiene including lattice trapdoor policy.
/// Arrange: valid lattice and non-lattice params plus failing cases for every error variant of DeploymentBootstrapInputForm::try_new.
/// Act: invoke DeploymentBootstrapInputForm::try_new on valid and failing parameter fixtures.
/// Assert: both valid forms succeed with matching accessors and every invalid case returns its exact FirstFinderStageDeclarationError variant.
#[test]
fn deployment_bootstrap_input_form_validates_identity_roots_geometry_and_secrets() {
    // Arrange
    let lattice_valid = build_deployment_bootstrap_input_form_constructor_params(
        DeploymentBootstrapInputFormConstructorParamsOverrides::default(),
    );
    let pairing_valid = build_deployment_bootstrap_input_form_constructor_params(
        DeploymentBootstrapInputFormConstructorParamsOverrides {
            origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            trapdoor_intermediate_secret_form: Some(None),
            ..Default::default()
        },
    );
    let wrong_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let wrong_ciphertext_root = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let wrong_sidecar_root = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let blake3_sidecar_root = MerkleRootForm::Sidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let custody_secret = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: 32,
    };
    let wrong_memory_secret = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 32,
    };

    let error_cases = [
        (
            "deployment_id_single_use_mismatch",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-SINGLE-USE-ID-MISMATCH",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    deployment_id_single_use_form: Some(wrong_single_use),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::DeploymentIdSingleUseFormMismatch {
                expected_form: DeploymentIdFormDescriptor::CanonicalBytes64
                    .single_use_form_descriptor(),
                actual_form: wrong_single_use,
            },
        ),
        (
            "non_ciphertext_root_role",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-ROOT-OR-GEOMETRY-MISMATCH",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    ciphertext_root_form: Some(wrong_ciphertext_root),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidCiphertextOrSidecarRootForm {
                expected_role: MerkleObjectRole::Ciphertext,
                actual_form: wrong_ciphertext_root,
            },
        ),
        (
            "non_sidecar_root_role",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-ROOT-OR-GEOMETRY-MISMATCH",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    sidecar_root_form: Some(wrong_sidecar_root),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::InvalidCiphertextOrSidecarRootForm {
                expected_role: MerkleObjectRole::Sidecar,
                actual_form: wrong_sidecar_root,
            },
        ),
        (
            "root_commitment_scheme_disagreement",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-ROOT-OR-GEOMETRY-MISMATCH",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    sidecar_root_form: Some(blake3_sidecar_root),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::CommitmentSchemeDisagreement {
                ciphertext_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sidecar_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "geometry_wire_encoding_mismatch",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-ROOT-OR-GEOMETRY-MISMATCH",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    group_index_form: Some(GroupIndexForm::FieldFrame),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::GeometryWireEncodingMismatch {
                geometry_encoding: PieceGeometryWireEncoding::EvmAbi,
                group_index_encoding: PieceGeometryWireEncoding::FieldFrame,
            },
        ),
        (
            "piece_group_key_counter_layout_mismatch",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-ROOT-OR-GEOMETRY-MISMATCH",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                        extent_width: ExtentWireWidth::SixtyFour,
                    }),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::PieceGroupKeyCounterLayoutMismatch {
                geometry_layout: CounterLayout::NinetySixIvThirtyTwo,
                key_layout: CounterLayout::SixtyFourIvSixtyFour,
            },
        ),
        (
            "non_memory_only_entropy_draw",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-SECRET-HYGIENE-REFUSED",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    entropy_draw_secret_form: Some(custody_secret),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonMemoryOnlyTransientSecret {
                expected_kind: SecretMaterialKind::EntropyDraw,
                actual_form: custody_secret,
            },
        ),
        (
            "wrong_piece_group_key_secret_kind",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-SECRET-HYGIENE-REFUSED",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    piece_group_key_secret_form: Some(wrong_memory_secret),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonMemoryOnlyTransientSecret {
                expected_kind: SecretMaterialKind::PieceGroupKey,
                actual_form: wrong_memory_secret,
            },
        ),
        (
            "non_memory_only_cipher_state",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-SECRET-HYGIENE-REFUSED",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    cipher_state_secret_form: Some(custody_secret),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonMemoryOnlyTransientSecret {
                expected_kind: SecretMaterialKind::CipherState,
                actual_form: custody_secret,
            },
        ),
        (
            "lattice_missing_trapdoor_intermediate",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-SECRET-HYGIENE-REFUSED",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    trapdoor_intermediate_secret_form: Some(None),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::TrapdoorIntermediatePolicyMismatch {
                uses_lattice: true,
                has_trapdoor_form: false,
            },
        ),
        (
            "non_lattice_extraneous_trapdoor_intermediate",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-SECRET-HYGIENE-REFUSED",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    compatibility_statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::TrapdoorIntermediatePolicyMismatch {
                uses_lattice: false,
                has_trapdoor_form: true,
            },
        ),
        (
            "non_memory_only_trapdoor_intermediate",
            "BRANCH-DEPLOYMENT-BOOTSTRAP-SECRET-HYGIENE-REFUSED",
            build_deployment_bootstrap_input_form_constructor_params(
                DeploymentBootstrapInputFormConstructorParamsOverrides {
                    trapdoor_intermediate_secret_form: Some(Some(custody_secret)),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonMemoryOnlyTransientSecret {
                expected_kind: SecretMaterialKind::TrapdoorSetupIntermediate,
                actual_form: custody_secret,
            },
        ),
    ];

    // Act
    let lattice = DeploymentBootstrapInputForm::try_new(lattice_valid);
    let pairing = DeploymentBootstrapInputForm::try_new(pairing_valid);
    let error_results: Vec<_> = error_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, expected_err)| {
            (
                case_name,
                branch_tag,
                DeploymentBootstrapInputForm::try_new(params),
                expected_err,
            )
        })
        .collect();

    // Assert
    let built_lattice = lattice.expect("lattice bootstrap form must succeed");
    assert_eq!(
        built_lattice.origin(),
        FirstFinderBootstrapOrigin::DirectOnMiss
    );
    assert_eq!(
        built_lattice.compatibility_statement_form(),
        lattice_valid.compatibility_statement_form
    );
    assert_eq!(
        built_lattice.deployment_id_form(),
        lattice_valid.deployment_id_form
    );
    assert_eq!(
        built_lattice.deployment_id_single_use_form(),
        lattice_valid.deployment_id_single_use_form
    );
    assert_eq!(
        built_lattice.piece_geometry_form(),
        lattice_valid.piece_geometry_form
    );
    assert_eq!(
        built_lattice.group_index_form(),
        lattice_valid.group_index_form
    );
    assert_eq!(
        built_lattice.ciphertext_root_form(),
        lattice_valid.ciphertext_root_form
    );
    assert_eq!(
        built_lattice.sidecar_root_form(),
        lattice_valid.sidecar_root_form
    );
    assert_eq!(
        built_lattice.randomness_policy(),
        lattice_valid.randomness_policy
    );
    assert_eq!(
        built_lattice.piece_group_key_form(),
        lattice_valid.piece_group_key_form
    );
    assert_eq!(
        built_lattice.entropy_draw_secret_form(),
        lattice_valid.entropy_draw_secret_form
    );
    assert_eq!(
        built_lattice.piece_group_key_secret_form(),
        lattice_valid.piece_group_key_secret_form
    );
    assert_eq!(
        built_lattice.cipher_state_secret_form(),
        lattice_valid.cipher_state_secret_form
    );
    assert_eq!(
        built_lattice.trapdoor_intermediate_secret_form(),
        lattice_valid.trapdoor_intermediate_secret_form
    );

    let built_pairing = pairing.expect("pairing bootstrap form must succeed");
    assert_eq!(
        built_pairing.origin(),
        FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure
    );
    assert_eq!(
        built_pairing.compatibility_statement_form(),
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    );
    assert_eq!(built_pairing.trapdoor_intermediate_secret_form(), None);

    for (case_name, branch_tag, actual, expected_err) in error_results {
        assert_eq!(actual, Err(expected_err), "{case_name} ({branch_tag})");
    }
} // deployment_bootstrap_input_form_validates_identity_roots_geometry_and_secrets
