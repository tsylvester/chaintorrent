//! Unit tests proving validated `0x0042`/`0x0051` KEM challenge ciphertexts and `Q17g` bootstrap commitment artifacts in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, SEC1_UNCOMPRESSED_POINT_TAG,
};
use protocol_products::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES;

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingKemSuite,
};

use super::{
    CommitRevealBootstrapArtifact, CommitRevealBootstrapArtifactConstructorParamsOverrides,
    MlKem1024ChallengeCiphertext, MlKem1024ChallengeCiphertextConstructorParamsOverrides,
    MlKem1024P384ChallengeCiphertext, MlKem1024P384ChallengeCiphertextConstructorParamsOverrides,
    PairingBootstrapCommitmentArtifact, PairingPortValidationError, PairwiseKemChallengeCiphertext,
    ScannedQr512BootstrapArtifact, ScannedQr512BootstrapArtifactConstructorParamsOverrides,
    build_commit_reveal_bootstrap_artifact_constructor_params,
    build_ml_kem_1024_challenge_ciphertext_constructor_params,
    build_ml_kem_1024_p384_challenge_ciphertext_constructor_params,
    build_scanned_qr512_bootstrap_artifact_constructor_params,
};

/// Covers: IW-05, X33, BRANCH-CHALLENGE-CT-PURE-ZERO-REFUSED
/// Contract: MlKem1024ChallengeCiphertext::try_new refuses all-zero 1,568-byte ML-KEM-1024 challenge ciphertext bytes.
/// Arrange: constructor params carrying [0_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES].
/// Act: call MlKem1024ChallengeCiphertext::try_new.
/// Assert: returns Err(PairingPortValidationError::ZeroMlKemChallengeCiphertext).
#[test]
fn pure_mlkem_challenge_ciphertext_refuses_all_zero_bytes() {
    // Arrange
    let params = build_ml_kem_1024_challenge_ciphertext_constructor_params(
        MlKem1024ChallengeCiphertextConstructorParamsOverrides {
            mlkem_ciphertext_ct: Some([0_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
        },
    );

    // Act
    let result = MlKem1024ChallengeCiphertext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingPortValidationError::ZeroMlKemChallengeCiphertext)
    );
} // pure_mlkem_challenge_ciphertext_refuses_all_zero_bytes

/// Covers: IW-05, X33, BRANCH-CHALLENGE-CT-PURE-VALID
/// Contract: MlKem1024ChallengeCiphertext::try_new admits non-zero 1,568-byte ciphertexts and PairwiseKemChallengeCiphertext::PureMlKem1024 projects PureMlKem1024, ciphertext bytes, and None for P-384.
/// Arrange: constructor params carrying non-zero [0x42_u8; 1_568] bytes.
/// Act: construct via MlKem1024ChallengeCiphertext::try_new, wrap in PairwiseKemChallengeCiphertext::PureMlKem1024, and read accessors.
/// Assert: kem_suite() is PureMlKem1024, mlkem_ciphertext_ct() matches input bytes, and p384_ephemeral_public_key_sec1() is None.
#[test]
fn pure_mlkem_challenge_ciphertext_validates_and_projects_suite() {
    // Arrange
    let expected_ct = [0x42_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES];
    let params = build_ml_kem_1024_challenge_ciphertext_constructor_params(
        MlKem1024ChallengeCiphertextConstructorParamsOverrides {
            mlkem_ciphertext_ct: Some(expected_ct),
        },
    );

    // Act
    let ct = MlKem1024ChallengeCiphertext::try_new(params)
        .expect("non-zero ML-KEM-1024 ciphertext must validate");
    let wrapped = PairwiseKemChallengeCiphertext::PureMlKem1024(ct);

    // Assert
    assert_eq!(ct.mlkem_ciphertext_ct(), &expected_ct);
    assert_eq!(wrapped.kem_suite(), PairingKemSuite::PureMlKem1024);
    assert_eq!(wrapped.mlkem_ciphertext_ct(), &expected_ct);
    assert_eq!(wrapped.p384_ephemeral_public_key_sec1(), None);
} // pure_mlkem_challenge_ciphertext_validates_and_projects_suite

/// Covers: IW-05, X33, BRANCH-CHALLENGE-CT-HYBRID-ZERO-MLKEM-REFUSED
/// Contract: MlKem1024P384ChallengeCiphertext::try_new rejects all-zero ML-KEM-1024 ciphertext bytes ahead of SEC1 point inspection.
/// Arrange: hybrid constructor params carrying all-zero ML-KEM ciphertext and an invalid SEC1 tag 0x02_u8.
/// Act: call MlKem1024P384ChallengeCiphertext::try_new.
/// Assert: returns Err(PairingPortValidationError::ZeroMlKemChallengeCiphertext) before SEC1 tag refusal.
#[test]
fn hybrid_challenge_ciphertext_refuses_zero_mlkem_before_sec1_check() {
    // Arrange
    let bad_sec1 = [0x02_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    let params = build_ml_kem_1024_p384_challenge_ciphertext_constructor_params(
        MlKem1024P384ChallengeCiphertextConstructorParamsOverrides {
            mlkem_ciphertext_ct: Some([0_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES]),
            p384_ephemeral_public_key_sec1: Some(bad_sec1),
        },
    );

    // Act
    let result = MlKem1024P384ChallengeCiphertext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingPortValidationError::ZeroMlKemChallengeCiphertext)
    );
} // hybrid_challenge_ciphertext_refuses_zero_mlkem_before_sec1_check

/// Covers: IW-05, X33, BRANCH-CHALLENGE-CT-HYBRID-INVALID-SEC1-TAG
/// Contract: MlKem1024P384ChallengeCiphertext::try_new refuses compressed or non-0x04 leading SEC1 point tags.
/// Arrange: non-zero ML-KEM ciphertext paired with P-384 bytes starting with compressed tag 0x03_u8.
/// Act: call MlKem1024P384ChallengeCiphertext::try_new.
/// Assert: returns Err(InvalidHybridP384EphemeralPointTag { actual_tag: 0x03_u8 }).
#[test]
fn hybrid_challenge_ciphertext_refuses_non_uncompressed_sec1_tag() {
    // Arrange
    let mut bad_sec1 = [0x55_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    bad_sec1[0] = 0x03_u8;
    let params = build_ml_kem_1024_p384_challenge_ciphertext_constructor_params(
        MlKem1024P384ChallengeCiphertextConstructorParamsOverrides {
            p384_ephemeral_public_key_sec1: Some(bad_sec1),
            ..Default::default()
        },
    );

    // Act
    let result = MlKem1024P384ChallengeCiphertext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingPortValidationError::InvalidHybridP384EphemeralPointTag {
                actual_tag: 0x03_u8,
            }
        )
    );
} // hybrid_challenge_ciphertext_refuses_non_uncompressed_sec1_tag

/// Covers: IW-05, X33, BRANCH-CHALLENGE-CT-HYBRID-ZERO-P384-COORDINATE
/// Contract: MlKem1024P384ChallengeCiphertext::try_new refuses 0x04-prefixed P-384 SEC1 points with an all-zero X coordinate or all-zero Y coordinate.
/// Arrange: one P-384 SEC1 array with zero X ([1..49]) and non-zero Y, and one with non-zero X and zero Y ([49..97]).
/// Act: call MlKem1024P384ChallengeCiphertext::try_new on both parameter sets.
/// Assert: both return Err(PairingPortValidationError::ZeroHybridP384EphemeralCoordinate).
#[test]
fn hybrid_challenge_ciphertext_refuses_zero_x_or_zero_y_coordinate() {
    // Arrange
    let mut zero_x = [0_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    zero_x[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    zero_x[49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES].fill(0x77_u8);

    let mut zero_y = [0_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    zero_y[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    zero_y[1..49].fill(0x88_u8);

    let params_x = build_ml_kem_1024_p384_challenge_ciphertext_constructor_params(
        MlKem1024P384ChallengeCiphertextConstructorParamsOverrides {
            p384_ephemeral_public_key_sec1: Some(zero_x),
            ..Default::default()
        },
    );
    let params_y = build_ml_kem_1024_p384_challenge_ciphertext_constructor_params(
        MlKem1024P384ChallengeCiphertextConstructorParamsOverrides {
            p384_ephemeral_public_key_sec1: Some(zero_y),
            ..Default::default()
        },
    );

    // Act
    let res_x = MlKem1024P384ChallengeCiphertext::try_new(params_x);
    let res_y = MlKem1024P384ChallengeCiphertext::try_new(params_y);

    // Assert
    assert_eq!(
        res_x,
        Err(PairingPortValidationError::ZeroHybridP384EphemeralCoordinate)
    );
    assert_eq!(
        res_y,
        Err(PairingPortValidationError::ZeroHybridP384EphemeralCoordinate)
    );
} // hybrid_challenge_ciphertext_refuses_zero_x_or_zero_y_coordinate

/// Covers: IW-05, X33, BRANCH-CHALLENGE-CT-HYBRID-VALID
/// Contract: MlKem1024P384ChallengeCiphertext::try_new admits non-zero ML-KEM ciphertext and 0x04-prefixed non-zero X/Y SEC1 P-384 public key, and PairwiseKemChallengeCiphertext::HybridMlKem1024P384 projects HybridMlKem1024P384 and Some(sec1).
/// Arrange: valid 1,568-byte non-zero ML-KEM ciphertext and 97-byte uncompressed SEC1 P-384 key.
/// Act: construct via MlKem1024P384ChallengeCiphertext::try_new, wrap in PairwiseKemChallengeCiphertext::HybridMlKem1024P384, and inspect accessors.
/// Assert: kem_suite() is HybridMlKem1024P384, mlkem_ciphertext_ct() matches input, and p384_ephemeral_public_key_sec1() equals Some(&expected_sec1).
#[test]
fn hybrid_challenge_ciphertext_validates_and_projects_suite_and_p384_key() {
    // Arrange
    let expected_ct = [0x91_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES];
    let mut expected_sec1 = [0_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    expected_sec1[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    expected_sec1[1..49].fill(0xA2_u8);
    expected_sec1[49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES].fill(0xB3_u8);
    let params = build_ml_kem_1024_p384_challenge_ciphertext_constructor_params(
        MlKem1024P384ChallengeCiphertextConstructorParamsOverrides {
            mlkem_ciphertext_ct: Some(expected_ct),
            p384_ephemeral_public_key_sec1: Some(expected_sec1),
        },
    );

    // Act
    let ct = MlKem1024P384ChallengeCiphertext::try_new(params)
        .expect("valid hybrid ciphertext must construct");
    let wrapped = PairwiseKemChallengeCiphertext::HybridMlKem1024P384(ct);

    // Assert
    assert_eq!(ct.mlkem_ciphertext_ct(), &expected_ct);
    assert_eq!(ct.p384_ephemeral_public_key_sec1(), &expected_sec1);
    assert_eq!(wrapped.kem_suite(), PairingKemSuite::HybridMlKem1024P384);
    assert_eq!(wrapped.mlkem_ciphertext_ct(), &expected_ct);
    assert_eq!(
        wrapped.p384_ephemeral_public_key_sec1(),
        Some(&expected_sec1)
    );
} // hybrid_challenge_ciphertext_validates_and_projects_suite_and_p384_key

/// Covers: IW-05, XA-02, BRANCH-QR512-ARTIFACT-ZERO-COMMITMENT
/// Contract: ScannedQr512BootstrapArtifact::try_new refuses all-zero 64-byte QR bootstrap commitments.
/// Arrange: constructor params carrying [0_u8; PAIRING_COMMITMENT_BYTES].
/// Act: call ScannedQr512BootstrapArtifact::try_new.
/// Assert: returns Err(PairingPortValidationError::ZeroBootstrapCommitmentBytes).
#[test]
fn scanned_qr512_artifact_refuses_zero_commitment() {
    // Arrange
    let params = build_scanned_qr512_bootstrap_artifact_constructor_params(
        ScannedQr512BootstrapArtifactConstructorParamsOverrides {
            qr_commitment: Some([0_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );

    // Act
    let result = ScannedQr512BootstrapArtifact::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingPortValidationError::ZeroBootstrapCommitmentBytes)
    );
} // scanned_qr512_artifact_refuses_zero_commitment

/// Covers: IW-05, XA-02, BRANCH-QR512-ARTIFACT-VALID
/// Contract: ScannedQr512BootstrapArtifact::try_new admits non-zero 64-byte QR commitments and PairingBootstrapCommitmentArtifact::ScannedQr512 projects ScannedQr512Commitment and exact commitment bytes.
/// Arrange: non-zero 64-byte QR commitment [0xC4_u8; 64].
/// Act: construct ScannedQr512BootstrapArtifact, wrap in PairingBootstrapCommitmentArtifact::ScannedQr512, and query projections.
/// Assert: qr_commitment() and commitment_bytes() equal expected array and commit_reveal_form() is ScannedQr512Commitment.
#[test]
fn scanned_qr512_artifact_validates_and_projects_commit_reveal_form() {
    // Arrange
    let expected = [0xC4_u8; PAIRING_COMMITMENT_BYTES];
    let params = build_scanned_qr512_bootstrap_artifact_constructor_params(
        ScannedQr512BootstrapArtifactConstructorParamsOverrides {
            qr_commitment: Some(expected),
        },
    );

    // Act
    let artifact =
        ScannedQr512BootstrapArtifact::try_new(params).expect("non-zero QR commitment validates");
    let wrapped = PairingBootstrapCommitmentArtifact::ScannedQr512(artifact);

    // Assert
    assert_eq!(artifact.qr_commitment(), &expected);
    assert_eq!(
        wrapped.commit_reveal_form(),
        PairingCommitRevealFormDescriptor::ScannedQr512Commitment
    );
    assert_eq!(wrapped.commitment_bytes(), &expected);
} // scanned_qr512_artifact_validates_and_projects_commit_reveal_form

/// Covers: IW-05, XA-02, BRANCH-COMMIT-REVEAL-ARTIFACT-ZERO-COMMITMENT
/// Contract: CommitRevealBootstrapArtifact::try_new refuses all-zero cmt_R commitments and drops the r_R token wrapper.
/// Arrange: constructor params with [0_u8; PAIRING_COMMITMENT_BYTES] and valid 32-byte r_R wrapper.
/// Act: call CommitRevealBootstrapArtifact::try_new.
/// Assert: returns Err(PairingPortValidationError::ZeroBootstrapCommitmentBytes).
#[test]
fn commit_reveal_artifact_refuses_zero_pre_commitment() {
    // Arrange
    let params = build_commit_reveal_bootstrap_artifact_constructor_params(
        CommitRevealBootstrapArtifactConstructorParamsOverrides {
            pre_commitment_cmt_r: Some([0_u8; PAIRING_COMMITMENT_BYTES]),
            ..Default::default()
        },
    );

    // Act
    let result = CommitRevealBootstrapArtifact::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingPortValidationError::ZeroBootstrapCommitmentBytes)
    );
} // commit_reveal_artifact_refuses_zero_pre_commitment

/// Covers: IW-05, XA-02, BRANCH-COMMIT-REVEAL-ARTIFACT-INVALID-TOKEN-FORM
/// Contract: CommitRevealBootstrapArtifact::try_new refuses wrong-width, public, grant-scoped, or CustodyProtected r_R token wrappers.
/// Arrange: three invalid SingleUseWrapper tokens (public PresenceConfirmationNonce, AssetScoped 32-byte EphemeralPairingSecret, and 64-byte EphemeralPairingSecret).
/// Act: call CommitRevealBootstrapArtifact::try_new for each invalid token.
/// Assert: each returns Err(InvalidCommitRevealTokenForm { expected_form, actual_form }) with exact expected and actual descriptors.
#[test]
fn commit_reveal_artifact_refuses_invalid_token_forms() {
    // Arrange
    let expected_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let asset_scoped_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let wrong_len_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_COMMITMENT_BYTES,
        },
    };
    let cases = [
        (
            "public_presence_nonce_form",
            build_commit_reveal_bootstrap_artifact_constructor_params(
                CommitRevealBootstrapArtifactConstructorParamsOverrides {
                    commit_reveal_token_r_r: Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(public_form),
                            material: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            PairingPortValidationError::InvalidCommitRevealTokenForm {
                expected_form,
                actual_form: public_form,
            },
        ),
        (
            "asset_scoped_ephemeral_secret_form",
            build_commit_reveal_bootstrap_artifact_constructor_params(
                CommitRevealBootstrapArtifactConstructorParamsOverrides {
                    commit_reveal_token_r_r: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(asset_scoped_form),
                            material: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            PairingPortValidationError::InvalidCommitRevealTokenForm {
                expected_form,
                actual_form: asset_scoped_form,
            },
        ),
        (
            "wrong_byte_length_ephemeral_secret_form",
            build_commit_reveal_bootstrap_artifact_constructor_params(
                CommitRevealBootstrapArtifactConstructorParamsOverrides {
                    commit_reveal_token_r_r: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(wrong_len_form),
                            material: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            PairingPortValidationError::InvalidCommitRevealTokenForm {
                expected_form,
                actual_form: wrong_len_form,
            },
        ),
    ];

    for (case_name, params, expected_err) in cases {
        // Act
        let result = CommitRevealBootstrapArtifact::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_err), "{case_name}");
    }
} // commit_reveal_artifact_refuses_invalid_token_forms

/// Covers: IW-05, XA-02, BRANCH-COMMIT-REVEAL-ARTIFACT-VALID-AND-PARTS
/// Contract: CommitRevealBootstrapArtifact::try_new admits non-zero cmt_R with 32-byte Unscoped EphemeralPairingSecret r_R, projects PreEncapsulationCommitThenReveal, and moves both fields intact via into_parts.
/// Arrange: valid CommitRevealBootstrapArtifactConstructorParams with distinct cmt_R bytes [0xD5_u8; 64].
/// Act: construct via try_new, inspect accessors and PairingBootstrapCommitmentArtifact projections, then consume into_parts().
/// Assert: accessors and projections match, and into_parts yields exact pre_commitment_cmt_r and 32-byte Unscoped EphemeralPairingSecret token.
#[test]
fn commit_reveal_artifact_validates_projects_and_decomposes_into_parts() {
    // Arrange
    let expected_cmt = [0xD5_u8; PAIRING_COMMITMENT_BYTES];
    let expected_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let params = build_commit_reveal_bootstrap_artifact_constructor_params(
        CommitRevealBootstrapArtifactConstructorParamsOverrides {
            pre_commitment_cmt_r: Some(expected_cmt),
            ..Default::default()
        },
    );

    // Act
    let artifact = CommitRevealBootstrapArtifact::try_new(params)
        .expect("valid commit-reveal bootstrap artifact constructs");
    assert_eq!(artifact.pre_commitment_cmt_r(), &expected_cmt);
    assert_eq!(
        artifact.commit_reveal_token_r_r().form_descriptor(),
        expected_form
    );
    let wrapped = PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(artifact);
    assert_eq!(
        wrapped.commit_reveal_form(),
        PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
    );
    assert_eq!(wrapped.commitment_bytes(), &expected_cmt);

    let PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(unwrapped) = wrapped
    else {
        unreachable!("just constructed PreEncapsulationCommitReveal");
    };
    let parts = unwrapped.into_parts();

    // Assert
    assert_eq!(parts.pre_commitment_cmt_r, expected_cmt);
    assert_eq!(
        parts.commit_reveal_token_r_r.form_descriptor(),
        expected_form
    );
} // commit_reveal_artifact_validates_projects_and_decomposes_into_parts
