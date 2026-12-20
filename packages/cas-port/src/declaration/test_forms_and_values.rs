//! Unit tests for parameterized form descriptors, bounded value primitives, and single-use input slot validation in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};

use super::interface::{
    CasCommitProvenanceForm, CasCommitProvenanceKind, CasDeclarationError, CasProjectPinId,
    CasQuotaBytes, CasQuotaFormDescriptor, CasQuotaMode, CasRootFormDescriptor,
    CasTarballByteLimit, CasTarballLimitPreset, MAX_CAS_TARBALL_BYTE_LENGTH, MIN_CAS_QUOTA_BYTES,
    MIN_CAS_TARBALL_BYTE_LENGTH,
};
use super::mock::{
    CasCommitArtifactFormsCheckParamsOverrides, CasInputSlotFormsOverrides,
    CasNonZeroQuotaBytesParamsOverrides, CasProjectPinFromFingerprintParamsOverrides,
    CasProjectPinIdConstructorParamsOverrides, CasQuotaBytesConstructorParamsOverrides,
    CasTarballByteLimitConstructorParamsOverrides, CasTarballLimitPresetParamsOverrides,
    build_cas_commit_artifact_forms_check_params, build_cas_input_slot_forms,
    build_cas_non_zero_quota_bytes_params, build_cas_project_pin_from_fingerprint_params,
    build_cas_project_pin_id_constructor_params, build_cas_quota_bytes,
    build_cas_quota_bytes_constructor_params, build_cas_tarball_byte_limit_constructor_params,
    build_cas_tarball_limit_preset_params,
};

/// Covers: PR-04, PR-06, BRANCH-ROOT-FORM-PROJECTIONS, BRANCH-ROOT-FORM-ADMIT-PLAINTEXT-PUBLIC
/// Contract: CasRootFormDescriptor admits PlaintextPublic MerkleRootForm under FieldFrame and EvmAbi and projects fixed CtMerkle512_4kV1 PlaintextPublic forms.
/// Arrange: both PlaintextPublic MerkleRootForm variants (FieldFrame and EvmAbi).
/// Act: call try_from_merkle_root_form and invoke every projection method on the admitted descriptor.
/// Assert: each returns Ok(CtMerkle512PlaintextPublic) with matching codec_kind, CtMerkle512_4kV1 scheme, Plaintext role, Public disclosure, and PlaintextPublic root/outboard/slice forms.
#[test]
fn root_form_admits_plaintext_public_and_projects_forms() {
    // Arrange
    let cases = [MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi];

    // Act & Assert
    for codec_kind in cases {
        let input = MerkleRootForm::PlaintextPublic { codec_kind };
        let admitted = CasRootFormDescriptor::try_from_merkle_root_form(input);
        assert_eq!(
            admitted,
            Ok(CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind })
        );
        let descriptor = admitted.expect("PlaintextPublic root form must be admitted");
        assert_eq!(descriptor.codec_kind(), codec_kind);
        assert_eq!(descriptor.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
        assert_eq!(descriptor.object_role(), MerkleObjectRole::Plaintext);
        assert_eq!(
            descriptor.disclosure_mode(),
            PlaintextRootDisclosureMode::Public
        );
        assert_eq!(
            descriptor.into_merkle_root_form(),
            MerkleRootForm::PlaintextPublic { codec_kind }
        );
        assert_eq!(
            descriptor.into_merkle_outboard_form(),
            MerkleOutboardForm::PlaintextPublic { codec_kind }
        );
        assert_eq!(
            descriptor.into_merkle_verified_slice_form(),
            MerkleVerifiedSliceForm::PlaintextPublic { codec_kind }
        );
    }
} // root_form_admits_plaintext_public_and_projects_forms

/// Covers: PR-04, BRANCH-ROOT-FORM-REFUSE-NON-PLAINTEXT-PUBLIC
/// Contract: CasRootFormDescriptor::try_from_merkle_root_form refuses PlaintextKeyed, PlaintextAbsent, Ciphertext, Sidecar, and ClaimSet forms.
/// Arrange: all five non-PlaintextPublic MerkleRootForm variants.
/// Act: invoke CasRootFormDescriptor::try_from_merkle_root_form on each variant.
/// Assert: every call returns Err(CasDeclarationError::NonPlaintextPublicCtMerkle512RootForm { actual_form }).
#[test]
fn root_form_refuses_all_non_plaintext_public_variants() {
    // Arrange
    let rejected_forms = [
        MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        MerkleRootForm::PlaintextAbsent {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        MerkleRootForm::ClaimSet {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ];

    // Act & Assert
    for actual_form in rejected_forms {
        let outcome = CasRootFormDescriptor::try_from_merkle_root_form(actual_form);
        assert_eq!(
            outcome,
            Err(CasDeclarationError::NonPlaintextPublicCtMerkle512RootForm { actual_form }),
            "expected refusal for {actual_form:?}"
        );
    }
} // root_form_refuses_all_non_plaintext_public_variants

/// Covers: PR-04, BRANCH-ROOT-FORM-COMMIT-SLOTS-MATCH, BRANCH-ROOT-FORM-COMMIT-SLOTS-MISMATCH
/// Contract: CasRootFormDescriptor::matches_commit_artifact_forms returns true only when outboard and verified slice are PlaintextPublic with matching codec_kind.
/// Arrange: FieldFrame CasRootFormDescriptor paired with matching params and mismatched codec, PlaintextKeyed, Ciphertext, and Sidecar cases.
/// Act: evaluate matches_commit_artifact_forms on the matching params and each mismatch row.
/// Assert: matching params returns true and every mismatched outboard or verified slice form returns false.
#[test]
fn root_form_matches_and_rejects_commit_artifact_slot_combinations() {
    // Arrange
    let root_form = CasRootFormDescriptor::CtMerkle512PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let matching = build_cas_commit_artifact_forms_check_params(Default::default());
    let mismatches = [
        (
            "outboard_codec_mismatch",
            build_cas_commit_artifact_forms_check_params(
                CasCommitArtifactFormsCheckParamsOverrides {
                    outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "slice_codec_mismatch",
            build_cas_commit_artifact_forms_check_params(
                CasCommitArtifactFormsCheckParamsOverrides {
                    verified_slice_form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "outboard_plaintext_keyed",
            build_cas_commit_artifact_forms_check_params(
                CasCommitArtifactFormsCheckParamsOverrides {
                    outboard_form: Some(MerkleOutboardForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "outboard_ciphertext",
            build_cas_commit_artifact_forms_check_params(
                CasCommitArtifactFormsCheckParamsOverrides {
                    outboard_form: Some(MerkleOutboardForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    ..Default::default()
                },
            ),
        ),
        (
            "slice_sidecar",
            build_cas_commit_artifact_forms_check_params(
                CasCommitArtifactFormsCheckParamsOverrides {
                    verified_slice_form: Some(MerkleVerifiedSliceForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let matched = root_form.matches_commit_artifact_forms(matching);

    // Assert
    assert!(matched);
    for (case_name, params) in mismatches {
        assert!(
            !root_form.matches_commit_artifact_forms(params),
            "{case_name}: expected mismatch to return false"
        );
    }
} // root_form_matches_and_rejects_commit_artifact_slot_combinations

/// Covers: PR-05, PR-06, BRANCH-QUOTA-FORM-UNBOUNDED, BRANCH-QUOTA-FORM-BOUNDED, BRANCH-PROVENANCE-UPSTREAM-INGEST, BRANCH-PROVENANCE-DECRYPTION-REAUTHORIZABLE, BRANCH-PROVENANCE-DECRYPTION-EVICTION-WARNING
/// Contract: CasQuotaFormDescriptor projects mode/ceiling and CasCommitProvenanceForm projects kind, deployment_id_form, and eviction-warning obligation.
/// Arrange: UnboundedRetention and BoundedBytes quota forms alongside PublicUpstreamIngest, reauthorizable decryption, and non-reauthorizable decryption provenance forms.
/// Act: invoke mode(), max_retained_bytes(), kind(), deployment_id_form(), and requires_non_reauthorizable_eviction_warning().
/// Assert: projections match each arm exactly and only non-reauthorizable AuthorizedCiphertextDecryption requires an eviction warning.
#[test]
fn quota_and_provenance_form_descriptors_project_expected_fields() {
    // Arrange
    let quota_bytes = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(4_096),
    });
    let unbounded = CasQuotaFormDescriptor::UnboundedRetention;
    let bounded = CasQuotaFormDescriptor::BoundedBytes {
        max_retained_bytes: quota_bytes,
    };
    let upstream = CasCommitProvenanceForm::PublicUpstreamIngest;
    let reauthorizable = CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        reauthorizable_after_eviction: true,
    };
    let warning_required = CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        reauthorizable_after_eviction: false,
    };

    // Act & Assert
    assert_eq!(unbounded.mode(), CasQuotaMode::UnboundedRetention);
    assert_eq!(unbounded.max_retained_bytes(), None);
    assert_eq!(bounded.mode(), CasQuotaMode::BoundedBytes);
    assert_eq!(bounded.max_retained_bytes(), Some(quota_bytes));

    assert_eq!(
        upstream.kind(),
        CasCommitProvenanceKind::PublicUpstreamIngest
    );
    assert_eq!(upstream.deployment_id_form(), None);
    assert!(!upstream.requires_non_reauthorizable_eviction_warning());

    assert_eq!(
        reauthorizable.kind(),
        CasCommitProvenanceKind::AuthorizedCiphertextDecryption
    );
    assert_eq!(
        reauthorizable.deployment_id_form(),
        Some(DeploymentIdFormDescriptor::CanonicalBytes64)
    );
    assert!(!reauthorizable.requires_non_reauthorizable_eviction_warning());

    assert_eq!(
        warning_required.kind(),
        CasCommitProvenanceKind::AuthorizedCiphertextDecryption
    );
    assert_eq!(
        warning_required.deployment_id_form(),
        Some(DeploymentIdFormDescriptor::CanonicalBytes64)
    );
    assert!(warning_required.requires_non_reauthorizable_eviction_warning());
} // quota_and_provenance_form_descriptors_project_expected_fields

/// Covers: PR-05, BRANCH-PROJECT-PIN-ID-REJECT-ALL-ZERO, BRANCH-PROJECT-PIN-ID-TRY-NEW-VALID, BRANCH-PROJECT-PIN-ID-FROM-FINGERPRINT
/// Contract: CasProjectPinId::try_new refuses all-zero bytes, admits non-zero 64-byte buffers, and from_input_fingerprint copies the InputFingerprint digest infallibly.
/// Arrange: all-zero constructor params, valid non-zero constructor params, and fingerprint params.
/// Act: invoke try_new on all-zero and non-zero params and from_input_fingerprint on fingerprint params.
/// Assert: all-zero returns Err(AllZeroProjectPinId), non-zero exposes exact bytes via as_bytes/to_bytes, and from_input_fingerprint equals fingerprint.as_bytes().
#[test]
fn project_pin_id_validates_bounds_and_converts_from_fingerprint() {
    // Arrange
    let zero_params =
        build_cas_project_pin_id_constructor_params(CasProjectPinIdConstructorParamsOverrides {
            bytes: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
        });
    let valid_bytes = [0x9A_u8; BYTES64_IDENTIFIER_BYTES];
    let valid_params =
        build_cas_project_pin_id_constructor_params(CasProjectPinIdConstructorParamsOverrides {
            bytes: Some(valid_bytes),
        });
    let fp_params = build_cas_project_pin_from_fingerprint_params(
        CasProjectPinFromFingerprintParamsOverrides {
            ..Default::default()
        },
    );
    let expected_fp_bytes = *fp_params.fingerprint.as_bytes();

    // Act
    let zero_outcome = CasProjectPinId::try_new(zero_params);
    let valid_pin = CasProjectPinId::try_new(valid_params);
    let from_fp = CasProjectPinId::from_input_fingerprint(fp_params);

    // Assert
    assert_eq!(zero_outcome, Err(CasDeclarationError::AllZeroProjectPinId));
    let pin = valid_pin.expect("non-zero 64-byte pin must be admitted");
    assert_eq!(pin.as_bytes(), &valid_bytes);
    assert_eq!(pin.to_bytes(), valid_bytes);
    assert_eq!(from_fp.as_bytes(), &expected_fp_bytes);
    assert_eq!(from_fp.to_bytes(), expected_fp_bytes);
} // project_pin_id_validates_bounds_and_converts_from_fingerprint

/// Covers: PR-05, BRANCH-QUOTA-BYTES-REJECT-ZERO, BRANCH-QUOTA-BYTES-TRY-NEW-VALID, BRANCH-QUOTA-BYTES-FROM-NON-ZERO
/// Contract: CasQuotaBytes::try_new refuses 0_u64, admits values >= MIN_CAS_QUOTA_BYTES, and from_non_zero wraps NonZeroU64 directly.
/// Arrange: 0_u64 params, MIN_CAS_QUOTA_BYTES params, and NonZeroU64(8192) params.
/// Act: invoke try_new on zero and minimum values and from_non_zero on NonZeroU64(8192).
/// Assert: zero returns Err(ZeroQuotaByteCeiling), minimum returns get() == 1 and as_non_zero().get() == 1, and from_non_zero preserves 8192.
#[test]
fn quota_bytes_validates_positive_ceiling_and_wraps_non_zero() {
    // Arrange
    let zero_params =
        build_cas_quota_bytes_constructor_params(CasQuotaBytesConstructorParamsOverrides {
            max_retained_bytes: Some(0),
        });
    let min_params =
        build_cas_quota_bytes_constructor_params(CasQuotaBytesConstructorParamsOverrides {
            max_retained_bytes: Some(MIN_CAS_QUOTA_BYTES),
        });
    let non_zero = NonZeroU64::new(8_192).expect("8192 is nonzero");
    let nz_params = build_cas_non_zero_quota_bytes_params(CasNonZeroQuotaBytesParamsOverrides {
        max_retained_bytes: Some(non_zero),
    });

    // Act
    let zero_outcome = CasQuotaBytes::try_new(zero_params);
    let min_quota = CasQuotaBytes::try_new(min_params);
    let wrapped = CasQuotaBytes::from_non_zero(nz_params);

    // Assert
    assert_eq!(zero_outcome, Err(CasDeclarationError::ZeroQuotaByteCeiling));
    let quota = min_quota.expect("MIN_CAS_QUOTA_BYTES must be admitted");
    assert_eq!(quota.get(), MIN_CAS_QUOTA_BYTES);
    assert_eq!(quota.as_non_zero().get(), MIN_CAS_QUOTA_BYTES);
    assert_eq!(wrapped.get(), 8_192);
    assert_eq!(wrapped.as_non_zero(), non_zero);
} // quota_bytes_validates_positive_ceiling_and_wraps_non_zero

/// Covers: PR-04, PR-05, BRANCH-TARBALL-LIMIT-REJECT-ZERO, BRANCH-TARBALL-LIMIT-REJECT-ABOVE-CEILING, BRANCH-TARBALL-LIMIT-TRY-NEW-VALID, BRANCH-TARBALL-LIMIT-FROM-PRESET
/// Contract: CasTarballByteLimit refuses 0 and values above MAX_CAS_TARBALL_BYTE_LENGTH, admits [MIN, MAX], and maps all three presets to 64 MiB, 256 MiB, and 1 GiB.
/// Arrange: zero, above-ceiling, min, max, and all three CasTarballLimitPreset parameter instances.
/// Act: call try_new on boundary values and from_preset on all three presets.
/// Assert: out-of-bounds values return exact typed errors, in-bounds values preserve get(), and presets yield 67_108_864, 268_435_456, and MAX_CAS_TARBALL_BYTE_LENGTH.
#[test]
fn tarball_byte_limit_enforces_bounds_and_maps_presets() {
    // Arrange
    let zero_params = build_cas_tarball_byte_limit_constructor_params(
        CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(0),
        },
    );
    let too_large = MAX_CAS_TARBALL_BYTE_LENGTH
        .checked_add(1)
        .expect("MAX_CAS_TARBALL_BYTE_LENGTH + 1 fits in u64");
    let above_params = build_cas_tarball_byte_limit_constructor_params(
        CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(too_large),
        },
    );
    let min_params = build_cas_tarball_byte_limit_constructor_params(
        CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(MIN_CAS_TARBALL_BYTE_LENGTH),
        },
    );
    let max_params = build_cas_tarball_byte_limit_constructor_params(
        CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(MAX_CAS_TARBALL_BYTE_LENGTH),
        },
    );

    // Act
    let zero_outcome = CasTarballByteLimit::try_new(zero_params);
    let above_outcome = CasTarballByteLimit::try_new(above_params);
    let min_outcome = CasTarballByteLimit::try_new(min_params);
    let max_outcome = CasTarballByteLimit::try_new(max_params);
    let preset_64 = CasTarballByteLimit::from_preset(build_cas_tarball_limit_preset_params(
        CasTarballLimitPresetParamsOverrides {
            preset: Some(CasTarballLimitPreset::StandardPackage64MiB),
        },
    ));
    let preset_256 = CasTarballByteLimit::from_preset(build_cas_tarball_limit_preset_params(
        CasTarballLimitPresetParamsOverrides {
            preset: Some(CasTarballLimitPreset::LargeSdk256MiB),
        },
    ));
    let preset_1g = CasTarballByteLimit::from_preset(build_cas_tarball_limit_preset_params(
        CasTarballLimitPresetParamsOverrides {
            preset: Some(CasTarballLimitPreset::Maximum1GiB),
        },
    ));

    // Assert
    assert_eq!(
        zero_outcome,
        Err(CasDeclarationError::ZeroMaxTarballByteLength)
    );
    assert_eq!(
        above_outcome,
        Err(CasDeclarationError::MaxTarballByteLengthExceedsCeiling {
            declared_bytes: too_large,
            max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
        })
    );
    assert_eq!(
        min_outcome.expect("min tarball limit valid").get(),
        MIN_CAS_TARBALL_BYTE_LENGTH
    );
    assert_eq!(
        max_outcome.expect("max tarball limit valid").get(),
        MAX_CAS_TARBALL_BYTE_LENGTH
    );
    assert_eq!(preset_64.get(), 67_108_864);
    assert_eq!(preset_256.get(), 268_435_456);
    assert_eq!(preset_1g.get(), MAX_CAS_TARBALL_BYTE_LENGTH);
} // tarball_byte_limit_enforces_bounds_and_maps_presets

/// Covers: PR-04, BRANCH-SINGLE-USE-SLOT-NONE, BRANCH-SINGLE-USE-SLOT-REFUSE-SECRET, BRANCH-SINGLE-USE-SLOT-REFUSE-OUT-OF-BOUNDS, BRANCH-SINGLE-USE-SLOT-ADMIT-PUBLIC
/// Contract: CasInputSlotForms::validate_single_use_slot admits None and bounded PublicUnscoped while refusing all three secret-backed variants and out-of-bounds PublicUnscoped byte lengths.
/// Arrange: CasInputSlotForms fixtures with None, Unscoped/AssetScoped/EntitlementScoped secret descriptors, zero and oversized PublicUnscoped descriptors, and a bounded PublicUnscoped descriptor.
/// Act: invoke validate_single_use_slot on each fixture.
/// Assert: None yields Ok(None), all secret forms yield Err(SecretSingleUseFormForbiddenInCas), out-of-bounds public forms yield Err(SingleUseByteLengthOutOfBounds), and bounded public yields Ok(Some(form)).
#[test]
fn input_slot_forms_validates_single_use_ticket_slot() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let secret_cases = [
        SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseFormDescriptor::EntitlementScoped { secret_form },
    ];
    let valid_public = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 65,
    };
    let none_forms = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
        single_use_ticket_form: Some(None),
        ..Default::default()
    });
    let zero_public_forms = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
        single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 0,
        })),
        ..Default::default()
    });
    let oversized_len = MAX_SINGLE_USE_BYTE_LENGTH
        .checked_add(1)
        .expect("MAX_SINGLE_USE_BYTE_LENGTH + 1 fits in usize");
    let oversized_public_forms = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
        single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: oversized_len,
        })),
        ..Default::default()
    });
    let valid_public_forms = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
        single_use_ticket_form: Some(Some(valid_public)),
        ..Default::default()
    });

    // Act & Assert
    assert_eq!(none_forms.validate_single_use_slot(), Ok(None));
    for actual_form in secret_cases {
        let forms = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            single_use_ticket_form: Some(Some(actual_form)),
            ..Default::default()
        });
        assert_eq!(
            forms.validate_single_use_slot(),
            Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas { actual_form }),
            "expected secret refusal for {actual_form:?}"
        );
    }
    assert_eq!(
        zero_public_forms.validate_single_use_slot(),
        Err(CasDeclarationError::SingleUseByteLengthOutOfBounds {
            declared_byte_length: 0,
            min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
            max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
        })
    );
    assert_eq!(
        oversized_public_forms.validate_single_use_slot(),
        Err(CasDeclarationError::SingleUseByteLengthOutOfBounds {
            declared_byte_length: oversized_len,
            min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
            max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
        })
    );
    assert_eq!(
        valid_public_forms.validate_single_use_slot(),
        Ok(Some(valid_public))
    );
} // input_slot_forms_validates_single_use_ticket_slot
