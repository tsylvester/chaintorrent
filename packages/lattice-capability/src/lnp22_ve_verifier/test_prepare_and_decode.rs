//! Unit tests proving [`super::Lnp22VeVerifierEngine::new`], `prepare_delivery_statement`, and
//! `decode_proof_transcript` success and refusal branches (`CD-03`, `CR-09`, `X29`, `X31`).

#![allow(clippy::expect_used)]

use std::error::Error;

use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    VerifierForm, build_delivery_statement_product,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams,
    CSHAKE256_512_DIGEST_BYTES, FiatShamirStage,
};
use crate::discrete_gaussian::{DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams};
use crate::lnp22_ve_prover::{
    DEFAULT_LNP22_VE_TEST_SEED, Lnp22VeParameterPreset, Lnp22VeParameterSet, Lnp22VeProverError,
    Lnp22VeSeededDeliveryFixtureParams, Lnp22VeWireSection, build_seeded_lnp22_ve_delivery_fixture,
};
use crate::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};

use super::{
    ILnp22VeVerifierCapability, Lnp22VeVerifierEngine, Lnp22VeVerifierEngineConstructorParams,
    Lnp22VeVerifierEngineConstructorParamsOverrides, Lnp22VeVerifierError,
    VerifierDecodeTranscriptParams, VerifierDecodeTranscriptPayload,
    VerifierPrepareStatementParams, VerifierPrepareStatementPayload,
    build_lnp22_ve_verifier_engine,
};

pub(super) fn test_verifier_engine() -> Lnp22VeVerifierEngine {
    let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let gauss = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
    let abdlop = AbdlopCommitmentEngine::new(AbdlopCommitmentEngineConstructorParams {
        ring_capability: ring,
        gaussian_capability: gauss,
    });
    Lnp22VeVerifierEngine::new(Lnp22VeVerifierEngineConstructorParams {
        lattice_ring: ring,
        abdlop_commitment: abdlop,
    })
}

/// Covers: CD-03, CR-09, BRANCH-ENGINE-NEW, BRANCH-PREPARE-STATEMENT-SUCCESS
/// Contract: Lnp22VeVerifierEngine::new constructs a stateless verifier engine and prepare_delivery_statement deterministically frames pure-PQ and Alternative D DeliveryStatementProduct instances matching Lnp22VePreparedStatement.
/// Arrange: default stateless verifier engine constructed via both new and build_lnp22_ve_verifier_engine, plus seeded Cat3 Regime B pure-PQ and Cat5 Regime B Alternative D fixtures.
/// Act: invoke prepare_delivery_statement on both fixtures.
/// Assert: constructed engines are equal and both calls return Ok matching the fixture's prepared_statement identically.
#[test]
fn verifier_engine_new_and_prepare_delivery_statement_succeed_across_pure_pq_and_alt_d() {
    // Arrange
    let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let gauss = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
    let abdlop = AbdlopCommitmentEngine::new(AbdlopCommitmentEngineConstructorParams {
        ring_capability: ring,
        gaussian_capability: gauss,
    });
    let engine_direct = test_verifier_engine();
    let engine_built = build_lnp22_ve_verifier_engine(
        ring,
        abdlop,
        Lnp22VeVerifierEngineConstructorParamsOverrides::default(),
    );
    let pure_fixture = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let alt_d_fixture =
        build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            purpose: DeliveryPurpose::Mint,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        });

    // Act
    let pure_res = engine_direct.prepare_delivery_statement(
        VerifierPrepareStatementParams {
            parameters: pure_fixture.parameter_set.clone(),
        },
        VerifierPrepareStatementPayload {
            public_parameters: &pure_fixture.public_parameters,
            statement_product: &pure_fixture.statement_product,
        },
    );
    let alt_d_res = engine_built.prepare_delivery_statement(
        VerifierPrepareStatementParams {
            parameters: alt_d_fixture.parameter_set.clone(),
        },
        VerifierPrepareStatementPayload {
            public_parameters: &alt_d_fixture.public_parameters,
            statement_product: &alt_d_fixture.statement_product,
        },
    );

    // Assert
    assert_eq!(engine_direct, engine_built);
    assert_eq!(
        pure_res
            .expect("pure-PQ statement prepares")
            .prepared_statement,
        pure_fixture.prepared_statement
    );
    assert_eq!(
        alt_d_res
            .expect("Alt D statement prepares")
            .prepared_statement,
        alt_d_fixture.prepared_statement
    );
} // verifier_engine_new_and_prepare_delivery_statement_succeed_across_pure_pq_and_alt_d

/// Covers: CD-03, CR-09, BRANCH-PREPARE-STATEMENT-REFUSAL
/// Contract: prepare_delivery_statement refuses parameter-set mismatches with ParameterSetMismatch and surfaces Lnp22VeProverError intact when given a non-lattice ChainedSchnorr statement.
/// Arrange: default verifier engine, Cat3 Regime B fixture, a Cat5 Regime B parameter set, and a ChainedSchnorrBls12_381AssetMint statement product.
/// Act: invoke prepare_delivery_statement with mismatched parameter set and with the pairing statement.
/// Assert: mismatched parameter set returns ParameterSetMismatch; pairing statement returns Lnp22VeProver(UnsupportedVerifierForm) with intact Error::source downcasting.
#[test]
fn prepare_delivery_statement_refuses_parameter_mismatch_and_non_lattice_statement() {
    // Arrange
    let verifier = test_verifier_engine();
    let fixture = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let wrong_params =
        Lnp22VeParameterSet::from_preset(Lnp22VeParameterPreset::SubgaussianCat5RegimeB)
            .expect("Cat5 preset valid");
    let pairing_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            ..Default::default()
        });

    // Act
    let mismatch_res = verifier.prepare_delivery_statement(
        VerifierPrepareStatementParams {
            parameters: wrong_params,
        },
        VerifierPrepareStatementPayload {
            public_parameters: &fixture.public_parameters,
            statement_product: &fixture.statement_product,
        },
    );
    let pairing_res = verifier.prepare_delivery_statement(
        VerifierPrepareStatementParams {
            parameters: fixture.parameter_set.clone(),
        },
        VerifierPrepareStatementPayload {
            public_parameters: &fixture.public_parameters,
            statement_product: &pairing_stmt,
        },
    );

    // Assert
    assert_eq!(
        mismatch_res,
        Err(Lnp22VeVerifierError::ParameterSetMismatch)
    );
    let expected_inner = Lnp22VeProverError::UnsupportedVerifierForm {
        verifier_form: VerifierForm::SchnorrG2Direct,
    };
    let err = pairing_res.expect_err("pairing statement refused");
    assert_eq!(
        err,
        Lnp22VeVerifierError::Lnp22VeProver(expected_inner.clone())
    );
    assert_eq!(
        err.source()
            .and_then(|s| s.downcast_ref::<Lnp22VeProverError>()),
        Some(&expected_inner)
    );
} // prepare_delivery_statement_refuses_parameter_mismatch_and_non_lattice_statement

/// Covers: CD-03, CR-09, X31, BRANCH-DECODE-TRANSCRIPT-SUCCESS, BRANCH-DECODE-TRANSCRIPT-REFUSAL
/// Contract: decode_proof_transcript unpacks canonical fixed-width wire bytes identically to the fixture transcript and refuses unadmitted VerifierForm, CD-08 Grant on Alternative D, wrong wire width, out-of-order/zero/duplicate round digests, and corrupted header magic.
/// Arrange: default verifier engine and seeded Cat3 Regime B and Cat5 Regime B Alternative D fixtures.
/// Act: invoke decode_proof_transcript on valid bytes and on each of the 7 refusal inputs.
/// Assert: valid bytes reproduce the exact Lnp22VeProofTranscript and every invalid case returns its exact expected Lnp22VeVerifierError.
#[test]
fn decode_proof_transcript_round_trips_and_refuses_every_wire_or_digest_defect() {
    // Arrange
    let verifier = test_verifier_engine();
    let fixture = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let cat5_params =
        Lnp22VeParameterSet::from_preset(Lnp22VeParameterPreset::SubgaussianCat5RegimeB)
            .expect("Cat5 preset valid");
    let valid_digests = *fixture.transcript.round_challenge_digests();
    let valid_wire = fixture.transcript.commitment_and_opening_bytes();

    let mut swapped_digests = valid_digests;
    swapped_digests.swap(2, 3);
    let mut zero_digests = valid_digests;
    zero_digests[1].bytes = [0_u8; CSHAKE256_512_DIGEST_BYTES];
    let mut dup_digests = valid_digests;
    dup_digests[3].bytes = dup_digests[0].bytes;
    let mut bad_magic_wire = valid_wire.to_vec();
    bad_magic_wire[0] ^= 0xFF;

    // Act
    let ok_res = verifier.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: valid_digests,
            commitment_and_opening_bytes: valid_wire,
        },
    );
    let bad_vf = verifier.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            purpose: DeliveryPurpose::Mint,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: valid_digests,
            commitment_and_opening_bytes: valid_wire,
        },
    );
    let bad_grant = verifier.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: cat5_params,
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            purpose: DeliveryPurpose::Grant,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: valid_digests,
            commitment_and_opening_bytes: valid_wire,
        },
    );
    let bad_len = verifier.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: valid_digests,
            commitment_and_opening_bytes: &valid_wire[..valid_wire.len().saturating_sub(1)],
        },
    );
    let bad_order = verifier.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: swapped_digests,
            commitment_and_opening_bytes: valid_wire,
        },
    );
    let bad_zero = verifier.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: zero_digests,
            commitment_and_opening_bytes: valid_wire,
        },
    );
    let bad_dup = verifier.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: dup_digests,
            commitment_and_opening_bytes: valid_wire,
        },
    );
    let bad_magic = verifier.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: valid_digests,
            commitment_and_opening_bytes: &bad_magic_wire,
        },
    );

    // Assert
    assert_eq!(
        ok_res.expect("valid transcript decodes").transcript,
        fixture.transcript
    );
    assert_eq!(
        bad_vf,
        Err(Lnp22VeVerifierError::UnsupportedVerifierForm {
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        })
    );
    assert_eq!(
        bad_grant,
        Err(
            Lnp22VeVerifierError::HolderAssistedGrantRefusedForEntitlement {
                purpose: DeliveryPurpose::Grant,
            }
        )
    );
    let expected_width = fixture.parameter_set.encoded_proof_byte_length();
    assert_eq!(
        bad_len,
        Err(Lnp22VeVerifierError::ProofWireWidthOutOfBounds {
            binding_regime: AbdlopBindingRegime::CompressingRegimeB,
            min_bytes: expected_width,
            max_bytes: expected_width,
            actual_bytes: expected_width.saturating_sub(1),
        })
    );
    assert_eq!(
        bad_order,
        Err(Lnp22VeVerifierError::RoundChallengeStageOrderInvalid {
            expected_stage: FiatShamirStage::BatchingStage,
            actual_stage: FiatShamirStage::ChallengeStage,
            round_index: 2,
        })
    );
    assert_eq!(
        bad_zero,
        Err(Lnp22VeVerifierError::RoundChallengeDigestZero { round_index: 1 })
    );
    assert_eq!(
        bad_dup,
        Err(Lnp22VeVerifierError::DuplicateRoundChallengeDigest {
            first_index: 0,
            second_index: 3,
        })
    );
    assert_eq!(
        bad_magic,
        Err(Lnp22VeVerifierError::Lnp22VeProver(
            Lnp22VeProverError::InvalidProofTranscriptEncoding {
                section: Lnp22VeWireSection::CommitmentFrame,
            }
        ))
    );
} // decode_proof_transcript_round_trips_and_refuses_every_wire_or_digest_defect
