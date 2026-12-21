//! Unit tests proving [`PreparedReaderBootstrapOutput`], [`IssuedRootChallengeOutput`], and [`PairingStageOutput`] kind/slot projections in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    build_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, SignatureSchemeId, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingOutputSlot,
    PairingSessionFormDescriptor,
};

use super::{
    IssuedRootChallengeOutput, IssuedRootChallengeOutputConstructorParamsOverrides,
    PairingOutputKind, PairingPortValidationError, PairingStageOutput,
    PairwiseKemChallengeCiphertext, PreparedReaderBootstrapOutput,
    PreparedReaderBootstrapOutputConstructorParamsOverrides, build_issued_root_challenge_output,
    build_issued_root_challenge_output_constructor_params,
    build_ml_kem_1024_p384_challenge_ciphertext, build_prepared_reader_bootstrap_output,
    build_prepared_reader_bootstrap_output_constructor_params, build_synced_reader_secrets_output,
    build_wrapped_secrets_output,
};

/// Covers: IW-05, BRANCH-PREPARED-BOOTSTRAP-PUBLIC-KEY-SUITE-MISMATCH
/// Contract: PreparedReaderBootstrapOutput::try_new refuses reader_ephemeral_public_key whose form disagrees with kem_suite.ephemeral_public_key_form().
/// Arrange: PureMlKem1024 suite paired with a Hybrid MlKem1024P384PairwiseEphemeral public key.
/// Act: call PreparedReaderBootstrapOutput::try_new.
/// Assert: returns Err(EphemeralPublicKeySuiteMismatch { kem_suite: PureMlKem1024, expected_form: MlKem1024PairwiseEphemeral, actual_form: MlKem1024P384PairwiseEphemeral }).
#[test]
fn prepared_bootstrap_output_refuses_mismatched_ephemeral_public_key_suite() {
    // Arrange
    let wrong_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral),
            view: None,
        });
    let params = build_prepared_reader_bootstrap_output_constructor_params(
        PreparedReaderBootstrapOutputConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            reader_ephemeral_public_key: Some(wrong_pk),
            ..Default::default()
        },
    );

    // Act
    let result = PreparedReaderBootstrapOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingPortValidationError::EphemeralPublicKeySuiteMismatch {
                kem_suite: PairingKemSuite::PureMlKem1024,
                expected_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            }
        )
    );
} // prepared_bootstrap_output_refuses_mismatched_ephemeral_public_key_suite

/// Covers: IW-05, BRANCH-PREPARED-BOOTSTRAP-VALID-AND-PARTS
/// Contract: PreparedReaderBootstrapOutput::try_new admits aligned ek_pair, exposes typed accessors, and moves all four fields intact on into_parts().
/// Arrange: valid HybridMlKem1024P384 PreparedReaderBootstrapOutputConstructorParams.
/// Act: construct via try_new, inspect all four accessors, and consume into_parts().
/// Assert: accessors and moved parts report HybridMlKem1024P384, matching ek_pair/dk_pair forms, and PreEncapsulationCommitThenReveal artifact.
#[test]
fn prepared_bootstrap_output_validates_and_decomposes_into_parts() {
    // Arrange
    let params = build_prepared_reader_bootstrap_output_constructor_params(
        PreparedReaderBootstrapOutputConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            ..Default::default()
        },
    );
    let expected_pk = params.reader_ephemeral_public_key.clone();

    // Act
    let output = PreparedReaderBootstrapOutput::try_new(params)
        .expect("aligned prepared bootstrap output must construct");
    assert_eq!(output.kem_suite(), PairingKemSuite::HybridMlKem1024P384);
    assert_eq!(output.reader_ephemeral_public_key(), &expected_pk);
    assert_eq!(
        output.ephemeral_decapsulation_key().kem_suite(),
        PairingKemSuite::HybridMlKem1024P384
    );
    assert_eq!(
        output.bootstrap_artifact().commit_reveal_form(),
        PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
    );
    let parts = output.into_parts();

    // Assert
    assert_eq!(parts.kem_suite, PairingKemSuite::HybridMlKem1024P384);
    assert_eq!(parts.reader_ephemeral_public_key, expected_pk);
    assert_eq!(
        parts.ephemeral_decapsulation_key.kem_suite(),
        PairingKemSuite::HybridMlKem1024P384
    );
    assert_eq!(
        parts.bootstrap_artifact.commit_reveal_form(),
        PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
    );
} // prepared_bootstrap_output_validates_and_decomposes_into_parts

/// Covers: IW-05, X33, BRANCH-ISSUED-CHALLENGE-NON-PQ-ROOT-COMMITMENT
/// Contract: IssuedRootChallengeOutput::try_new refuses root_device_commitment whose form is not PostQuantumOrHybridHandshake.
/// Arrange: IssuedRootChallengeOutputConstructorParams carrying a LaunchStageHandshake (Ed25519) root commitment.
/// Act: call IssuedRootChallengeOutput::try_new.
/// Assert: returns Err(NonPqOrHybridRootDeviceCommitment { actual_form: LaunchStageHandshake }).
#[test]
fn issued_challenge_output_refuses_non_pq_root_commitment() {
    // Arrange
    let classical_root =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    commitment: None,
                },
            )),
        });
    let params = build_issued_root_challenge_output_constructor_params(
        IssuedRootChallengeOutputConstructorParamsOverrides {
            root_device_commitment: Some(classical_root),
            ..Default::default()
        },
    );

    // Act
    let result = IssuedRootChallengeOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingPortValidationError::NonPqOrHybridRootDeviceCommitment {
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            }
        )
    );
} // issued_challenge_output_refuses_non_pq_root_commitment

/// Covers: IW-05, X33, BRANCH-ISSUED-CHALLENGE-CIPHERTEXT-SUITE-MISMATCH
/// Contract: IssuedRootChallengeOutput::try_new refuses challenge_ciphertext whose kem_suite differs from params.kem_suite.
/// Arrange: PureMlKem1024 suite paired with a HybridMlKem1024P384 PairwiseKemChallengeCiphertext.
/// Act: call IssuedRootChallengeOutput::try_new.
/// Assert: returns Err(ChallengeCiphertextSuiteMismatch { expected_suite: PureMlKem1024, actual_suite: HybridMlKem1024P384 }).
#[test]
fn issued_challenge_output_refuses_challenge_ciphertext_suite_mismatch() {
    // Arrange
    let hybrid_ct = PairwiseKemChallengeCiphertext::HybridMlKem1024P384(
        build_ml_kem_1024_p384_challenge_ciphertext(Default::default()),
    );
    let params = build_issued_root_challenge_output_constructor_params(
        IssuedRootChallengeOutputConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            challenge_ciphertext: Some(hybrid_ct),
            ..Default::default()
        },
    );

    // Act
    let result = IssuedRootChallengeOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingPortValidationError::ChallengeCiphertextSuiteMismatch {
                expected_suite: PairingKemSuite::PureMlKem1024,
                actual_suite: PairingKemSuite::HybridMlKem1024P384,
            }
        )
    );
} // issued_challenge_output_refuses_challenge_ciphertext_suite_mismatch

/// Covers: IW-05, X33, BRANCH-ISSUED-CHALLENGE-ZERO-RANDOMNESS
/// Contract: IssuedRootChallengeOutput::try_new refuses all-zero 32-byte root_challenge_randomness_r_i.
/// Arrange: valid root commitment and suite paired with [0_u8; PAIRING_RANDOMNESS_TOKEN_BYTES].
/// Act: call IssuedRootChallengeOutput::try_new.
/// Assert: returns Err(PairingPortValidationError::ZeroRootChallengeRandomness).
#[test]
fn issued_challenge_output_refuses_zero_root_challenge_randomness() {
    // Arrange
    let params = build_issued_root_challenge_output_constructor_params(
        IssuedRootChallengeOutputConstructorParamsOverrides {
            root_challenge_randomness_r_i: Some([0_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
            ..Default::default()
        },
    );

    // Act
    let result = IssuedRootChallengeOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingPortValidationError::ZeroRootChallengeRandomness)
    );
} // issued_challenge_output_refuses_zero_root_challenge_randomness

/// Covers: IW-05, X33, BRANCH-ISSUED-CHALLENGE-INVALID-SESSION-KEY-FORM
/// Contract: IssuedRootChallengeOutput::try_new refuses public, grant-scoped, CustodyProtected, or wrong-width pre_established_session_key wrappers.
/// Arrange: four invalid SingleUseWrapper forms (PublicUnscoped, AssetScoped, Unscoped HolderSeed, and Unscoped 16-byte EphemeralPairingSecret).
/// Act: call IssuedRootChallengeOutput::try_new for each invalid form.
/// Assert: each returns Err(InvalidPreEstablishedSessionKeyForm { actual_form }).
#[test]
fn issued_challenge_output_refuses_invalid_pre_established_session_key_forms() {
    // Arrange
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let scoped_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let custody_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let wrong_width_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 16,
        },
    };
    let cases = [
        (
            "public_presence_nonce_form",
            build_issued_root_challenge_output_constructor_params(
                IssuedRootChallengeOutputConstructorParamsOverrides {
                    pre_established_session_key: Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(public_form),
                            material: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            PairingPortValidationError::InvalidPreEstablishedSessionKeyForm {
                actual_form: public_form,
            },
        ),
        (
            "asset_scoped_ephemeral_secret_form",
            build_issued_root_challenge_output_constructor_params(
                IssuedRootChallengeOutputConstructorParamsOverrides {
                    pre_established_session_key: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(scoped_form),
                            material: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            PairingPortValidationError::InvalidPreEstablishedSessionKeyForm {
                actual_form: scoped_form,
            },
        ),
        (
            "custody_protected_holder_seed_form",
            build_issued_root_challenge_output_constructor_params(
                IssuedRootChallengeOutputConstructorParamsOverrides {
                    pre_established_session_key: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(custody_form),
                            material: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            PairingPortValidationError::InvalidPreEstablishedSessionKeyForm {
                actual_form: custody_form,
            },
        ),
        (
            "wrong_width_derived_key_form",
            build_issued_root_challenge_output_constructor_params(
                IssuedRootChallengeOutputConstructorParamsOverrides {
                    pre_established_session_key: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(wrong_width_form),
                            material: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            PairingPortValidationError::InvalidPreEstablishedSessionKeyForm {
                actual_form: wrong_width_form,
            },
        ),
    ];

    for (case_name, params, expected_err) in cases {
        // Act
        let result = IssuedRootChallengeOutput::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_err), "{case_name}");
    }
} // issued_challenge_output_refuses_invalid_pre_established_session_key_forms

/// Covers: IW-05, X33, BRANCH-ISSUED-CHALLENGE-VALID-AND-PARTS
/// Contract: IssuedRootChallengeOutput::try_new admits both 32-byte and 64-byte Unscoped EphemeralPairingSecret/DerivedKeyMaterial session keys, exposes accessors, and moves all five fields intact via into_parts.
/// Arrange: valid HybridMlKem1024P384 params with a 64-byte Unscoped DerivedKeyMaterial session key.
/// Act: construct via try_new, inspect all five accessors, and consume into_parts().
/// Assert: all accessors and moved parts match the input fields.
#[test]
fn issued_challenge_output_admits_64_byte_derived_key_and_decomposes_into_parts() {
    // Arrange
    let session_key_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: PAIRING_COMMITMENT_BYTES,
        },
    };
    let session_key = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(session_key_form),
        material: None,
    });
    let expected_r_i = [0xE6_u8; PAIRING_RANDOMNESS_TOKEN_BYTES];
    let params = build_issued_root_challenge_output_constructor_params(
        IssuedRootChallengeOutputConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            root_challenge_randomness_r_i: Some(expected_r_i),
            pre_established_session_key: Some(session_key),
            ..Default::default()
        },
    );
    let expected_root = params.root_device_commitment.clone();
    let expected_ct = params.challenge_ciphertext;

    // Act
    let output = IssuedRootChallengeOutput::try_new(params)
        .expect("64-byte DerivedKeyMaterial session key must validate");
    assert_eq!(output.kem_suite(), PairingKemSuite::HybridMlKem1024P384);
    assert_eq!(output.root_device_commitment(), &expected_root);
    assert_eq!(output.challenge_ciphertext(), &expected_ct);
    assert_eq!(output.root_challenge_randomness_r_i(), &expected_r_i);
    assert_eq!(
        output.pre_established_session_key().form_descriptor(),
        session_key_form
    );
    let parts = output.into_parts();

    // Assert
    assert_eq!(parts.kem_suite, PairingKemSuite::HybridMlKem1024P384);
    assert_eq!(parts.root_device_commitment, expected_root);
    assert_eq!(parts.challenge_ciphertext, expected_ct);
    assert_eq!(parts.root_challenge_randomness_r_i, expected_r_i);
    assert_eq!(
        parts.pre_established_session_key.form_descriptor(),
        session_key_form
    );
} // issued_challenge_output_admits_64_byte_derived_key_and_decomposes_into_parts

/// Covers: IW-05, XA-02, X33, BRANCH-STAGE-OUTPUT-KIND-AND-SLOT-PROJECTIONS
/// Contract: PairingStageOutput::kind, session_form, and output_slot classify all four variants non-consumingly onto their matching PairingOutputKind, PairingSessionFormDescriptor, and PairingOutputSlot.
/// Arrange: all four PairingStageOutput variants constructed from valid builders.
/// Act: call kind(), session_form(), and output_slot() on each variant.
/// Assert: projected triples match every arm in PairingOutputKind::ALL order.
#[test]
fn stage_output_projects_kind_session_form_and_output_slot_across_all_arms() {
    // Arrange
    let outputs = [
        (
            "prepared_bootstrap",
            PairingStageOutput::PreparedBootstrap(build_prepared_reader_bootstrap_output(
                Default::default(),
            )),
            PairingOutputKind::PreparedBootstrap,
            PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            PairingOutputSlot::PreparedReaderBootstrap,
        ),
        (
            "issued_challenge",
            PairingStageOutput::IssuedChallenge(build_issued_root_challenge_output(
                Default::default(),
            )),
            PairingOutputKind::IssuedChallenge,
            PairingSessionFormDescriptor::RootChallengeEncapsulate,
            PairingOutputSlot::IssuedRootChallenge,
        ),
        (
            "wrapped_secrets",
            PairingStageOutput::WrappedSecrets(build_wrapped_secrets_output(Default::default())),
            PairingOutputKind::WrappedSecrets,
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            PairingOutputSlot::WrappedSecretSyncEnvelope,
        ),
        (
            "synced_secrets",
            PairingStageOutput::SyncedSecrets(build_synced_reader_secrets_output(
                Default::default(),
            )),
            PairingOutputKind::SyncedSecrets,
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
            PairingOutputSlot::SyncedReaderSecrets,
        ),
    ];

    for (case_name, output, expected_kind, expected_session, expected_slot) in outputs {
        // Act
        let actual_kind = output.kind();
        let actual_session = output.session_form();
        let actual_slot = output.output_slot();

        // Assert
        assert_eq!(actual_kind, expected_kind, "{case_name}");
        assert_eq!(actual_session, expected_session, "{case_name}");
        assert_eq!(actual_slot, expected_slot, "{case_name}");
    }
} // stage_output_projects_kind_session_form_and_output_slot_across_all_arms
