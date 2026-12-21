//! Unit tests proving value-object constructor invariants, secret-free `Debug`/`Display` redaction,
//! thread-local `Drop` zeroization, constant-time test-support equality, `Lnp22VeProverError` `Display`/`Error::source`
//! chaining, and `Lnp22VeProverEngine::new` construction for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseScope, SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialFormsError, IdentityScope, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion,
    DeliveryStatementsError, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use subtle::ConstantTimeEq;

use crate::abdlop_commitment::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopCommitmentError, CSHAKE256_512_DIGEST_BYTES, FiatShamirStage,
    QromChainingDigest, RejectionSamplingMode,
};
use crate::c12_mp_kem::C12MpKemError;
use crate::discrete_gaussian::{DiscreteGaussianError, MIN_SAMPLER_SEED_BYTE_LENGTH};
use crate::mlwe_envelope_pop::MlweEnvelopePopError;
use crate::ntt_ring::{
    CyclotomicDegree, LatticeRingError, ModulusSplittingKind, RING_DEGREE_PRIMARY,
    SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::test::{clear_scrubbed_observations, take_scrubbed_cleared_containers};
use super::{
    DEFAULT_LNP22_VE_TEST_SEED, Lnp22VeDeliveryWitness,
    Lnp22VeDeliveryWitnessConstructorParamsOverrides, Lnp22VeExactNormClaimKind,
    Lnp22VeHintInvariantKind, Lnp22VeParameterPreset, Lnp22VePreparedStatement,
    Lnp22VePreparedStatementConstructorParamsOverrides, Lnp22VeProofTranscript,
    Lnp22VeProofTranscriptConstructorParamsOverrides, Lnp22VeProverError,
    Lnp22VePublicHintRelation, Lnp22VePublicHintRelationConstructorParamsOverrides,
    Lnp22VePublicParameters, Lnp22VePublicParametersConstructorParamsOverrides,
    Lnp22VeSeededDeliveryFixtureParams, Lnp22VeSingleUseProvingErrorConstructorParamsOverrides,
    Lnp22VeWireSection, RecoveredLnp22VeProvingInputs, build_default_lnp22_ve_prover_engine,
    build_lnp22_ve_delivery_witness_constructor_params,
    build_lnp22_ve_prepared_statement_constructor_params,
    build_lnp22_ve_proof_transcript_constructor_params,
    build_lnp22_ve_public_hint_relation_constructor_params,
    build_lnp22_ve_public_parameters_constructor_params, build_lnp22_ve_single_use_proving_error,
};

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-VALUE-OBJECT-CONSTRUCTOR-VALID, BRANCH-VALUE-OBJECT-CONSTRUCTOR-REFUSAL
/// Contract: Lnp22VePublicHintRelation, Lnp22VePublicParameters, Lnp22VePreparedStatement, Lnp22VeDeliveryWitness, and Lnp22VeProofTranscript admit valid inputs and refuse zero digests, wrong dimensions, missing/unexpected shared_t3/coset, out-of-bounds witness amplitudes, and duplicate/zero QROM digests.
/// Arrange: default valid constructor parameters for all five value objects plus targeted invalid overrides.
/// Act: invoke try_new on valid parameters and each counterfactual invalid parameter bundle, and project Lnp22VeProofTranscript::to_proof_view.
/// Assert: valid constructors succeed with exact getter round-trip and proof-view projection, and invalid overrides fail closed with exact Lnp22VeProverError variants.
#[test]
fn value_object_constructors_validate_invariants_and_refuse_malformed_inputs() {
    // Arrange
    let hint_ok =
        Lnp22VePublicHintRelation::try_new(build_lnp22_ve_public_hint_relation_constructor_params(
            Lnp22VePublicHintRelationConstructorParamsOverrides::default(),
        ))
        .expect("default hint relation valid");
    let zero_poly_256 = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: vec![0_i64; RING_DEGREE_PRIMARY],
    })
    .expect("zero poly valid");
    let hint_bad_len =
        Lnp22VePublicHintRelation::try_new(build_lnp22_ve_public_hint_relation_constructor_params(
            Lnp22VePublicHintRelationConstructorParamsOverrides {
                relation: Some(Lnp22VePublicHintRelation::ErasedRzLinear {
                    z_top: Vec::new(),
                    m2_hint: zero_poly_256.clone(),
                }),
                ..Default::default()
            },
        ));
    let hint_kind_mismatch =
        Lnp22VePublicHintRelation::try_new(build_lnp22_ve_public_hint_relation_constructor_params(
            Lnp22VePublicHintRelationConstructorParamsOverrides {
                relation: Some(Lnp22VePublicHintRelation::PlantedBezoutOrthogonal {
                    d_pub: Vec::new(),
                    self_adjoint_gd: zero_poly_256,
                }),
                ..Default::default()
            },
        ));
    let pp_ok =
        Lnp22VePublicParameters::try_new(build_lnp22_ve_public_parameters_constructor_params(
            Lnp22VePublicParametersConstructorParamsOverrides::default(),
        ))
        .expect("default public parameters valid");
    let pp_zero_digest =
        Lnp22VePublicParameters::try_new(build_lnp22_ve_public_parameters_constructor_params(
            Lnp22VePublicParametersConstructorParamsOverrides {
                parameter_set_digest: Some([0_u8; CSHAKE256_512_DIGEST_BYTES]),
                ..Default::default()
            },
        ));
    let pp_zero_seed =
        Lnp22VePublicParameters::try_new(build_lnp22_ve_public_parameters_constructor_params(
            Lnp22VePublicParametersConstructorParamsOverrides {
                abdlop_matrix_seed: Some([0_u8; ABDLOP_MATRIX_SEED_BYTES]),
                ..Default::default()
            },
        ));

    let st_ok =
        Lnp22VePreparedStatement::try_new(build_lnp22_ve_prepared_statement_constructor_params(
            Lnp22VePreparedStatementConstructorParamsOverrides::default(),
        ))
        .expect("default prepared statement valid");
    let st_unexpected_t3 =
        Lnp22VePreparedStatement::try_new(build_lnp22_ve_prepared_statement_constructor_params(
            Lnp22VePreparedStatementConstructorParamsOverrides {
                shared_t3_context_digest: Some(Some([0x55_u8; CSHAKE256_512_DIGEST_BYTES])),
                ..Default::default()
            },
        ));
    let st_bad_grant =
        Lnp22VePreparedStatement::try_new(build_lnp22_ve_prepared_statement_constructor_params(
            Lnp22VePreparedStatementConstructorParamsOverrides {
                statement_form: Some(
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                ),
                statement_version: Some(DeliveryStatementVersion::AlternativeDConjunctive),
                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                identity_scope: Some(IdentityScope::Entitlement),
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                purpose: Some(DeliveryPurpose::Grant),
                parameter_set: Some(
                    super::Lnp22VeParameterSet::from_preset(
                        Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
                    )
                    .expect("Cat5 Regime B valid"),
                ),
                shared_t3_context_digest: Some(Some([0x55_u8; CSHAKE256_512_DIGEST_BYTES])),
                ..Default::default()
            },
        ));

    let wit_ok =
        Lnp22VeDeliveryWitness::try_new(build_lnp22_ve_delivery_witness_constructor_params(
            Lnp22VeDeliveryWitnessConstructorParamsOverrides::default(),
        ))
        .expect("default delivery witness valid");
    let wit_unexpected_coset =
        Lnp22VeDeliveryWitness::try_new(build_lnp22_ve_delivery_witness_constructor_params(
            Lnp22VeDeliveryWitnessConstructorParamsOverrides {
                witness_origin: Some(WitnessOrigin::MintIssuance),
                coset_perturbation_r: Some(Some(wit_ok.a_head()[0].clone())),
                ..Default::default()
            },
        ));
    let bad_ternary_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: vec![3_i64; RING_DEGREE_PRIMARY],
    })
    .expect("poly valid");
    let wit_bad_kem_noise =
        Lnp22VeDeliveryWitness::try_new(build_lnp22_ve_delivery_witness_constructor_params(
            Lnp22VeDeliveryWitnessConstructorParamsOverrides {
                e_kem_1: Some(bad_ternary_poly),
                ..Default::default()
            },
        ));

    let tr_ok =
        Lnp22VeProofTranscript::try_new(build_lnp22_ve_proof_transcript_constructor_params(
            Lnp22VeProofTranscriptConstructorParamsOverrides::default(),
        ))
        .expect("default proof transcript valid");
    let dup_digests = FiatShamirStage::ALL.map(|stage| QromChainingDigest {
        stage,
        bytes: [0x19_u8; CSHAKE256_512_DIGEST_BYTES],
    });
    let tr_dup_digest =
        Lnp22VeProofTranscript::try_new(build_lnp22_ve_proof_transcript_constructor_params(
            Lnp22VeProofTranscriptConstructorParamsOverrides {
                round_challenge_digests: Some(dup_digests),
                ..Default::default()
            },
        ));
    let tr_bad_wire_len =
        Lnp22VeProofTranscript::try_new(build_lnp22_ve_proof_transcript_constructor_params(
            Lnp22VeProofTranscriptConstructorParamsOverrides {
                commitment_and_opening_bytes: Some(vec![0xAA_u8; 64]),
                ..Default::default()
            },
        ));

    // Act
    let proof_view = tr_ok.to_proof_view();

    // Assert
    assert_eq!(hint_ok.kind(), Lnp22VeHintInvariantKind::ErasedRzLinear);
    assert_eq!(
        pp_ok.a_rest_rows().len(),
        pp_ok.parameter_set().module_rank()
    );
    assert_eq!(st_ok.shared_t3_context_digest(), None);
    assert_eq!(wit_ok.coset_perturbation_r(), None);
    assert_eq!(proof_view.verifier_form, tr_ok.verifier_form());
    assert_eq!(proof_view.purpose, tr_ok.purpose());
    assert_eq!(
        proof_view.abdlop_commitment_and_opening_bytes.len(),
        tr_ok.parameter_set().encoded_proof_byte_length()
    );

    assert_eq!(
        hint_bad_len,
        Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: pp_ok.parameter_set().module_rank()
                + pp_ok.parameter_set().e_rest_len()
                - 2,
            actual_length: 0,
        })
    );
    assert_eq!(
        hint_kind_mismatch,
        Err(Lnp22VeProverError::HintInvariantKindMismatch {
            expected_kind: Lnp22VeHintInvariantKind::ErasedRzLinear,
            actual_kind: Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal,
        })
    );
    assert_eq!(
        pp_zero_digest,
        Err(Lnp22VeProverError::ZeroParameterSetDigest)
    );
    assert_eq!(
        pp_zero_seed,
        Err(Lnp22VeProverError::DegenerateZeroPublicComponent)
    );
    assert_eq!(
        st_unexpected_t3,
        Err(Lnp22VeProverError::UnexpectedSharedT3ContextDigest)
    );
    assert_eq!(
        st_bad_grant,
        Err(
            Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement {
                purpose: DeliveryPurpose::Grant,
            }
        )
    );
    assert_eq!(
        wit_unexpected_coset,
        Err(Lnp22VeProverError::WitnessOriginMismatch {
            expected_origin: WitnessOrigin::MintIssuance,
            actual_origin: WitnessOrigin::TransferReissue,
        })
    );
    assert_eq!(
        wit_bad_kem_noise,
        Err(Lnp22VeProverError::EnvelopeCiphertextWitnessMismatch)
    );
    assert_eq!(
        tr_dup_digest,
        Err(Lnp22VeProverError::DuplicateRoundChallengeDigest {
            first_index: 0,
            second_index: 1,
        })
    );
    assert_eq!(
        tr_bad_wire_len,
        Err(Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        })
    );
} // value_object_constructors_validate_invariants_and_refuse_malformed_inputs

/// Covers: CD-01, CD-02, CR-09, BRANCH-SECRET-WITNESS-AND-RECOVERY-REDACTED-ZEROIZED-CT-EQ, BRANCH-ENGINE-NEW
/// Contract: Lnp22VeDeliveryWitness, RecoveredLnp22VeProvingInputs, Lnp22VeSingleUseProvingError, and Lnp22VeProverEngine redact secret material in Debug/Display, scrub witness vectors on Drop (retaining snapshots only while ARMED inside clear_*..take_* and retaining zero snapshots when disarmed), support constant-time ConstantTimeEq/PartialEq, and recover unconsumed single-use inputs cleanly.
/// Arrange: witnesses carrying distinct marker coefficient 777123, equal/distinct single-use proving errors wrapping marker secret bytes, and Lnp22VeProverEngine constructed via build_default_lnp22_ve_prover_engine.
/// Act: format Debug/Display on witness, error, recovered inputs, and engine; compare equal and distinct witnesses, recovered inputs, and proving errors via ConstantTimeEq and PartialEq; drop witness both inside and outside the armed observation window; recover and inspect unconsumed single-use inputs.
/// Assert: neither "777123" nor "SECRET_RECOVERY_SEED_MARKER!" appears in any Debug/Display string, armed Drop records "Lnp22VeDeliveryWitness" while disarmed Drop retains zero snapshots, ConstantTimeEq/PartialEq distinguish equal vs modified secrets, and error.source()/into_unconsumed preserve inner error and unconsumed wrappers.
#[test]
fn secret_witness_recovery_and_engine_redact_zeroize_on_drop_and_preserve_unconsumed_inputs() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let setup_for_sample = |sample_index: u64| {
        super::mock_seeded::build_seeded_delivery_setup(
            Lnp22VeSeededDeliveryFixtureParams {
                preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
                verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
                purpose: DeliveryPurpose::Mint,
                seed: DEFAULT_LNP22_VE_TEST_SEED,
                sample_index,
            },
            false,
        )
    };
    let super::mock_seeded::Lnp22VeSeededDeliverySetupBundle {
        setup: fixture,
        single_use_inputs: su_inputs,
    } = setup_for_sample(0);
    let su_inputs_eq = setup_for_sample(0).single_use_inputs;
    let su_inputs_diff = setup_for_sample(1).single_use_inputs;
    let mut marked_coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
    marked_coeffs[0] = 777_123;
    let marked_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: marked_coeffs,
    })
    .expect("marked poly valid");
    let witness_a =
        Lnp22VeDeliveryWitness::try_new(super::Lnp22VeDeliveryWitnessConstructorParams {
            parameter_set: fixture.parameter_set.clone(),
            witness_origin: fixture.witness.witness_origin(),
            a_head: vec![marked_poly; fixture.parameter_set.module_rank()],
            e_rest: fixture.witness.e_rest().to_vec(),
            coset_perturbation_r: fixture.witness.coset_perturbation_r().cloned(),
            b_eph_pos: fixture.witness.b_eph_pos().to_vec(),
            b_eph_neg: fixture.witness.b_eph_neg().to_vec(),
            s_eph: fixture.witness.s_eph().to_vec(),
            r_kem_0: fixture.witness.r_kem_0().to_vec(),
            e_kem_0: fixture.witness.e_kem_0().to_vec(),
            e_kem_1: fixture.witness.e_kem_1().clone(),
            e_str: fixture.witness.e_str().to_vec(),
        })
        .expect("marked witness valid");
    let witness_a_clone = witness_a.clone();
    let witness_disarmed = witness_a.clone();
    let witness_b = fixture.witness;

    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let make_coin = |bytes: &[u8]| {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(bytes.to_vec()),
                },
            ))),
        })
    };
    let su_err = build_lnp22_ve_single_use_proving_error(
        RecoveredLnp22VeProvingInputs {
            witness_product: su_inputs.witness_product,
            wrap_coins_product: su_inputs.wrap_coins_product,
            proving_coin: make_coin(b"SECRET_RECOVERY_SEED_MARKER!0123"),
        },
        Lnp22VeSingleUseProvingErrorConstructorParamsOverrides {
            reason: Some(Lnp22VeProverError::ParallelRepetitionForbidden {
                requested_executions: 3,
            }),
        },
    );
    let su_err_eq = build_lnp22_ve_single_use_proving_error(
        RecoveredLnp22VeProvingInputs {
            witness_product: su_inputs_eq.witness_product,
            wrap_coins_product: su_inputs_eq.wrap_coins_product,
            proving_coin: make_coin(b"SECRET_RECOVERY_SEED_MARKER!0123"),
        },
        Lnp22VeSingleUseProvingErrorConstructorParamsOverrides {
            reason: Some(Lnp22VeProverError::ParallelRepetitionForbidden {
                requested_executions: 3,
            }),
        },
    );
    let su_err_diff = build_lnp22_ve_single_use_proving_error(
        RecoveredLnp22VeProvingInputs {
            witness_product: su_inputs_diff.witness_product,
            wrap_coins_product: su_inputs_diff.wrap_coins_product,
            proving_coin: make_coin(b"DIFFERENT_RECOVERY_SEED_MARK0123"),
        },
        Lnp22VeSingleUseProvingErrorConstructorParamsOverrides {
            reason: Some(Lnp22VeProverError::ParallelRepetitionForbidden {
                requested_executions: 3,
            }),
        },
    );

    // Act
    let engine_dbg = format!("{engine:?}");
    let wit_dbg = format!("{witness_a:?}");
    let wit_disp = format!("{witness_a}");
    let ct_eq_same = bool::from(witness_a.ct_eq(&witness_a_clone));
    let ct_eq_diff = bool::from(witness_a.ct_eq(&witness_b));
    let eq_same = witness_a == witness_a_clone;
    let eq_diff = witness_a == witness_b;

    let scrubbed_armed = {
        let _obs_guard = clear_scrubbed_observations();
        drop(witness_a);
        drop(witness_a_clone);
        drop(witness_b);
        take_scrubbed_cleared_containers()
    };
    // After ScrubbedObservationGuard drops and take_scrubbed_cleared_containers disarms ARMED, drops retain zero snapshots.
    drop(witness_disarmed);
    let scrubbed_disarmed = take_scrubbed_cleared_containers();

    let su_err_ct_same = bool::from(su_err.ct_eq(&su_err_eq));
    let su_err_ct_diff = bool::from(su_err.ct_eq(&su_err_diff));
    let su_err_eq_same = su_err == su_err_eq;
    let su_err_eq_diff = su_err == su_err_diff;
    let err_dbg = format!("{su_err:?}");
    let err_disp = format!("{su_err}");
    let has_source = su_err.source().is_some();
    let reason = su_err.reason().clone();
    let recovered = su_err.into_unconsumed();
    let recovered_eq = su_err_eq.into_unconsumed();
    let recovered_diff = su_err_diff.into_unconsumed();
    let rec_ct_same = bool::from(recovered.ct_eq(&recovered_eq));
    let rec_ct_diff = bool::from(recovered.ct_eq(&recovered_diff));
    let rec_eq_same = recovered == recovered_eq;
    let rec_eq_diff = recovered == recovered_diff;
    let rec_dbg = format!("{recovered:?}");
    let rec_disp = format!("{recovered}");

    // Assert
    assert!(engine_dbg.contains("Lnp22VeProverEngine"));
    assert!(wit_dbg.contains("[REDACTED]"));
    assert!(wit_disp.contains("REDACTED"));
    assert!(!wit_dbg.contains("777123"));
    assert!(!wit_disp.contains("777123"));
    assert!(ct_eq_same);
    assert!(!ct_eq_diff);
    assert!(eq_same);
    assert!(!eq_diff);
    assert_eq!(
        scrubbed_armed,
        vec![
            "Lnp22VeDeliveryWitness",
            "Lnp22VeDeliveryWitness",
            "Lnp22VeDeliveryWitness"
        ]
    );
    assert!(scrubbed_disarmed.is_empty());
    assert!(su_err_ct_same);
    assert!(!su_err_ct_diff);
    assert!(su_err_eq_same);
    assert!(!su_err_eq_diff);
    assert!(rec_ct_same);
    assert!(!rec_ct_diff);
    assert!(rec_eq_same);
    assert!(!rec_eq_diff);
    assert!(!err_dbg.contains("SECRET_RECOVERY_SEED_MARKER"));
    assert!(!err_disp.contains("SECRET_RECOVERY_SEED_MARKER"));
    assert!(!rec_dbg.contains("SECRET_RECOVERY_SEED_MARKER"));
    assert!(!rec_disp.contains("SECRET_RECOVERY_SEED_MARKER"));
    assert!(has_source);
    assert_eq!(
        reason,
        Lnp22VeProverError::ParallelRepetitionForbidden {
            requested_executions: 3,
        }
    );
    let receipt = recovered
        .proving_coin
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered proving coin remained unconsumed");
    assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
} // secret_witness_recovery_and_engine_redact_zeroize_on_drop_and_preserve_unconsumed_inputs

/// Covers: CR-09, X29, X31, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every local and collaborator Lnp22VeProverError variant produces a secret-free non-empty Display message and returns None (local) or Some(&dyn Error) (collaborator) from std::error::Error::source.
/// Arrange: representative instances across local closed-set/parameter/statement/witness/QROM variants and all 10 collaborator wrapper variants.
/// Act: format each variant with Display and inspect Error::source().
/// Assert: every local variant has non-empty Display and source().is_none(), and every collaborator variant has non-empty Display and source().is_some().
#[test]
fn prover_error_display_and_source_cover_local_and_collaborator_variants() {
    // Arrange
    let local_errors = [
        Lnp22VeProverError::UnknownParameterPresetName {
            unrecognized_name: "x".to_owned(),
        },
        Lnp22VeProverError::UnknownHintInvariantKindName {
            unrecognized_name: "x".to_owned(),
        },
        Lnp22VeProverError::UnknownExactNormClaimKindName {
            unrecognized_name: "x".to_owned(),
        },
        Lnp22VeProverError::UnknownWireSectionName {
            unrecognized_name: "x".to_owned(),
        },
        Lnp22VeProverError::PrimaryDegreeRequired {
            actual_degree: CyclotomicDegree::Subring128,
        },
        Lnp22VeProverError::ModulusSplittingNotFiveModEight {
            modulus: 12_289,
            actual_kind: ModulusSplittingKind::IncompleteNttNative,
        },
        Lnp22VeProverError::UnsupportedVerifierForm {
            verifier_form: VerifierForm::SchnorrG2Direct,
        },
        Lnp22VeProverError::UnsupportedCredentialForm {
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        },
        Lnp22VeProverError::ZeroParameterSetDigest,
        Lnp22VeProverError::ParameterSetMismatch,
        Lnp22VeProverError::ParameterSetDigestMismatch,
        Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement {
            purpose: DeliveryPurpose::Grant,
        },
        Lnp22VeProverError::CredentialSyndromeMismatch { row_index: 0 },
        Lnp22VeProverError::CredentialNormBoundExceeded {
            max_linf: 100,
            max_l2_squared: 1_000,
        },
        Lnp22VeProverError::HintInvariantNormExceeded {
            claim_kind: Lnp22VeExactNormClaimKind::LinearInvariantPhi1,
            max_l2_squared: 1_000,
        },
        Lnp22VeProverError::EnvelopeCiphertextWitnessMismatch,
        Lnp22VeProverError::ParallelRepetitionForbidden {
            requested_executions: 2,
        },
        Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 16 },
        Lnp22VeProverError::RoundChallengeDigestZero { round_index: 0 },
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        },
        Lnp22VeProverError::ProofChallengeMismatch,
    ];
    let inner_sw = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::DecryptedCredential,
    };
    let inner_su = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let inner_cf = CredentialFormsError::ZeroParameterSetComponent;
    let inner_ef = EnvelopeFormsError::SingleUseWrapper(inner_su);
    let inner_ds = DeliveryStatementsError::EmptyProductEncoding;
    let inner_lr = LatticeRingError::CompositeModulus { modulus: 9 };
    let inner_dg = DiscreteGaussianError::CosetCenterNumeratorMinOverflow;
    let inner_c12 = C12MpKemError::UnknownPresetProfileName {
        unrecognized_name: "bad".to_owned(),
    };
    let inner_ab = AbdlopCommitmentError::RejectionSampleAborted {
        mode: RejectionSamplingMode::BimodalRej0,
    };
    let inner_mlwe = MlweEnvelopePopError::ZeroParameterSetDigest;
    let collab_errors = [
        Lnp22VeProverError::SecretWrapper(inner_sw),
        Lnp22VeProverError::SingleUseWrapper(inner_su),
        Lnp22VeProverError::CredentialForms(inner_cf.clone()),
        Lnp22VeProverError::EnvelopeForms(inner_ef.clone()),
        Lnp22VeProverError::DeliveryStatements(inner_ds.clone()),
        Lnp22VeProverError::LatticeRing(inner_lr.clone()),
        Lnp22VeProverError::DiscreteGaussian(inner_dg.clone()),
        Lnp22VeProverError::C12MpKem(inner_c12.clone()),
        Lnp22VeProverError::AbdlopCommitment(inner_ab.clone()),
        Lnp22VeProverError::MlweEnvelopePop(inner_mlwe.clone()),
    ];

    fn assert_source_downcast<E: Error + PartialEq + std::fmt::Debug + 'static>(
        outer: &Lnp22VeProverError,
        expected: &E,
    ) {
        assert_eq!(
            outer.source().and_then(|s| s.downcast_ref::<E>()),
            Some(expected)
        );
    }

    // Act & Assert
    for err in &local_errors {
        assert!(!format!("{err}").is_empty());
        assert!(err.source().is_none());
    }
    for err in &collab_errors {
        assert!(!format!("{err}").is_empty());
    }
    assert_source_downcast(&collab_errors[0], &inner_sw);
    assert_source_downcast(&collab_errors[1], &inner_su);
    assert_source_downcast(&collab_errors[2], &inner_cf);
    assert_source_downcast(&collab_errors[3], &inner_ef);
    assert_source_downcast(&collab_errors[4], &inner_ds);
    assert_source_downcast(&collab_errors[5], &inner_lr);
    assert_source_downcast(&collab_errors[6], &inner_dg);
    assert_source_downcast(&collab_errors[7], &inner_c12);
    assert_source_downcast(&collab_errors[8], &inner_ab);
    assert_source_downcast(&collab_errors[9], &inner_mlwe);
} // prover_error_display_and_source_cover_local_and_collaborator_variants
