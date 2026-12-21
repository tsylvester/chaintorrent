//! Unit tests proving `encode_proof_transcript`, `decode_proof_transcript` (capability and inherent entry
//! points), and `assemble_delivery_proof_product` across `CompressingRegimeB`, `StatisticallyBindingRegimeA`,
//! and `Alternative D` for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryPurpose, VerifierForm,
};

use crate::abdlop_commitment::{
    AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams, CSHAKE256_512_DIGEST_BYTES,
    FiatShamirStage, QromChainingDigest,
};
use crate::discrete_gaussian::{DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams};
use crate::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};

use super::{
    AssembleDeliveryProofProductParams, AssembleDeliveryProofProductPayload,
    DEFAULT_LNP22_VE_TEST_SEED, DecodeProofTranscriptDeps, DecodeProofTranscriptParams,
    DecodeProofTranscriptPayload, EncodeProofTranscriptParams, EncodeProofTranscriptPayload,
    ILnp22VeProverCapability, Lnp22VeParameterPreset, Lnp22VeProverError,
    Lnp22VeSeededDeliveryFixtureParams, Lnp22VeWireSection, build_default_lnp22_ve_prover_engine,
    build_seeded_lnp22_ve_delivery_fixture,
};

/// Covers: CR-09, BRANCH-ENCODE-TRANSCRIPT-SUCCESS, BRANCH-ENCODE-TRANSCRIPT-MISMATCH, BRANCH-DECODE-TRANSCRIPT-SUCCESS, BRANCH-DECODE-TRANSCRIPT-REFUSAL, BRANCH-ASSEMBLE-PROOF-PRODUCT-SUCCESS
/// Contract: encode_proof_transcript, decode_proof_transcript (capability and inherent), and assemble_delivery_proof_product round-trip fixed-width Regime B proofs and refuse mismatched parameters, tampered headers, and zero digests.
/// Arrange: seeded Cat3 Regime B fixture, Regime A parameter set for mismatch refusal, and standalone ring/abdlop engines.
/// Act: encode and decode Regime B transcript via capability and inherent methods, assemble pure-PQ DeliveryProofProduct, and test mismatched parameter set, corrupted header magic, and zero QROM digest.
/// Assert: round-tripped transcripts equal original transcript, pure-PQ proof product decodes cleanly against statement_product, and malformed inputs return exact Lnp22VeProverError variants.
#[test]
fn wire_transcript_codec_and_proof_product_assembly_roundtrip_regime_b_and_refuse_tampering() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let abdlop = AbdlopCommitmentEngine::new(AbdlopCommitmentEngineConstructorParams {
        ring_capability: ring,
        gaussian_capability: DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams),
    });
    let cat3_b = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let cat3_a_ps =
        super::Lnp22VeParameterSet::from_preset(Lnp22VeParameterPreset::SubgaussianCat3RegimeA)
            .expect("Cat3 Regime A preset valid");

    // Act
    let encoded_b = engine
        .encode_proof_transcript(
            EncodeProofTranscriptParams {
                parameters: cat3_b.parameter_set.clone(),
            },
            EncodeProofTranscriptPayload {
                transcript: &cat3_b.transcript,
            },
        )
        .expect("encode Regime B succeeds")
        .commitment_and_opening_bytes;
    let decoded_b_cap = engine
        .decode_proof_transcript(
            DecodeProofTranscriptParams {
                parameters: cat3_b.parameter_set.clone(),
                verifier_form: cat3_b.transcript.verifier_form(),
                purpose: cat3_b.transcript.purpose(),
            },
            DecodeProofTranscriptPayload {
                round_challenge_digests: *cat3_b.transcript.round_challenge_digests(),
                commitment_and_opening_bytes: &encoded_b,
            },
        )
        .expect("capability decode Regime B succeeds")
        .transcript;
    let decoded_b_inh = super::Lnp22VeParameterSet::decode_proof_transcript(
        &DecodeProofTranscriptDeps {
            lattice_ring: &ring,
            abdlop_commitment: &abdlop,
        },
        DecodeProofTranscriptParams {
            parameters: cat3_b.parameter_set.clone(),
            verifier_form: cat3_b.transcript.verifier_form(),
            purpose: cat3_b.transcript.purpose(),
        },
        DecodeProofTranscriptPayload {
            round_challenge_digests: *cat3_b.transcript.round_challenge_digests(),
            commitment_and_opening_bytes: &encoded_b,
        },
    )
    .expect("associated four-slot decode Regime B succeeds")
    .transcript;
    let assembled = engine
        .assemble_delivery_proof_product(
            AssembleDeliveryProofProductParams {
                parameters: cat3_b.parameter_set.clone(),
            },
            AssembleDeliveryProofProductPayload {
                statement_product: &cat3_b.statement_product,
                transcript: &cat3_b.transcript,
            },
        )
        .expect("pure-PQ assemble_delivery_proof_product succeeds")
        .delivery_proof_product;

    let err_enc_mismatch = engine.encode_proof_transcript(
        EncodeProofTranscriptParams {
            parameters: cat3_a_ps,
        },
        EncodeProofTranscriptPayload {
            transcript: &cat3_b.transcript,
        },
    );
    let mut bad_magic = encoded_b.clone();
    bad_magic[0] ^= 0xFF;
    let err_bad_magic = engine.decode_proof_transcript(
        DecodeProofTranscriptParams {
            parameters: cat3_b.parameter_set.clone(),
            verifier_form: cat3_b.transcript.verifier_form(),
            purpose: cat3_b.transcript.purpose(),
        },
        DecodeProofTranscriptPayload {
            round_challenge_digests: *cat3_b.transcript.round_challenge_digests(),
            commitment_and_opening_bytes: &bad_magic,
        },
    );
    let zero_digests = FiatShamirStage::ALL.map(|stage| QromChainingDigest {
        stage,
        bytes: [0_u8; CSHAKE256_512_DIGEST_BYTES],
    });
    let err_zero_digest = engine.decode_proof_transcript(
        DecodeProofTranscriptParams {
            parameters: cat3_b.parameter_set,
            verifier_form: cat3_b.transcript.verifier_form(),
            purpose: cat3_b.transcript.purpose(),
        },
        DecodeProofTranscriptPayload {
            round_challenge_digests: zero_digests,
            commitment_and_opening_bytes: &encoded_b,
        },
    );

    // Assert
    assert_eq!(encoded_b, cat3_b.transcript.commitment_and_opening_bytes());
    assert_eq!(decoded_b_cap, cat3_b.transcript);
    assert_eq!(decoded_b_inh, cat3_b.transcript);
    assert!(
        assembled
            .decode_receipt(DeliveryProofReceiptParams {
                accepted_form: cat3_b
                    .statement_product
                    .form_descriptor()
                    .expected_proof_form(),
                expected_statement: Some(&cat3_b.statement_product),
            })
            .is_ok()
    );
    assert_eq!(
        err_enc_mismatch,
        Err(Lnp22VeProverError::ParameterSetMismatch)
    );
    assert_eq!(
        err_bad_magic,
        Err(Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        })
    );
    assert_eq!(
        err_zero_digest,
        Err(Lnp22VeProverError::RoundChallengeDigestZero { round_index: 0 })
    );
} // wire_transcript_codec_and_proof_product_assembly_roundtrip_regime_b_and_refuse_tampering

/// Covers: CR-09, BRANCH-DECODE-TRANSCRIPT-SUCCESS
/// Contract: decode_proof_transcript round-trips StatisticallyBindingRegimeA proofs verbatim.
/// Arrange: seeded Cat3 Regime A fixture.
/// Act: decode Regime A transcript bytes.
/// Assert: decoded Regime A transcript equals original transcript.
#[test]
fn wire_transcript_codec_roundtrips_regime_a() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let cat3_a = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeA,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeA,
        purpose: DeliveryPurpose::Resale,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });

    // Act
    let decoded_a = engine
        .decode_proof_transcript(
            DecodeProofTranscriptParams {
                parameters: cat3_a.parameter_set,
                verifier_form: cat3_a.transcript.verifier_form(),
                purpose: cat3_a.transcript.purpose(),
            },
            DecodeProofTranscriptPayload {
                round_challenge_digests: *cat3_a.transcript.round_challenge_digests(),
                commitment_and_opening_bytes: cat3_a.transcript.commitment_and_opening_bytes(),
            },
        )
        .expect("decode Regime A succeeds")
        .transcript;

    // Assert
    assert_eq!(decoded_a, cat3_a.transcript);
} // wire_transcript_codec_roundtrips_regime_a

/// Covers: CR-09, BRANCH-ASSEMBLE-PROOF-PRODUCT-REFUSAL
/// Contract: assemble_delivery_proof_product refuses conjunctive Alternative D statements with UnsupportedVerifierForm.
/// Arrange: seeded Cat5 Alternative D fixture.
/// Act: invoke assemble_delivery_proof_product on Alternative D.
/// Assert: returns Err(Lnp22VeProverError::UnsupportedVerifierForm { verifier_form: AlternativeDConjunctiveRegimeB }).
#[test]
fn assemble_delivery_proof_product_refuses_alt_d_conjunctive_statement() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let alt_d = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
        verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
        purpose: DeliveryPurpose::Resale,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });

    // Act
    let err_alt_d_assemble = engine.assemble_delivery_proof_product(
        AssembleDeliveryProofProductParams {
            parameters: alt_d.parameter_set,
        },
        AssembleDeliveryProofProductPayload {
            statement_product: &alt_d.statement_product,
            transcript: &alt_d.transcript,
        },
    );

    // Assert
    assert_eq!(
        err_alt_d_assemble,
        Err(Lnp22VeProverError::UnsupportedVerifierForm {
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
        })
    );
} // assemble_delivery_proof_product_refuses_alt_d_conjunctive_statement
