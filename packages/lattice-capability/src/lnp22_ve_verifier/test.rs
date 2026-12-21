//! Unit tests proving closed identifiers (`Lnp22VeLinearRelationKind`, `Lnp22VeVerificationStage`,
//! `Lnp22VeVerifierConformanceCheck`), [`super::Lnp22VeVerifiedDeliveryReceipt::try_new`], and
//! [`super::Lnp22VeVerifierError`] `Display` and `Error::source` contracts (`CD-03`, `CR-09`, `X29`, `X31`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementsError,
    MAX_LNP22_REGIME_A_PROOF_BYTES, MAX_LNP22_REGIME_B_PROOF_BYTES, MIN_LNP22_REGIME_A_PROOF_BYTES,
    MIN_LNP22_REGIME_B_PROOF_BYTES, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitmentError, CSHAKE256_512_DIGEST_BYTES, FiatShamirStage,
};
use crate::lnp22_ve_prover::{
    ERASED_RZ_EXACT_NORM_CLAIM_COUNT, Lnp22VeHintInvariantKind, Lnp22VeProverError,
    PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT,
};
use crate::ntt_ring::LatticeRingError;

use super::{
    LNP22_VE_LINEAR_EQUATION_COUNT, Lnp22VeLinearRelationKind, Lnp22VeVerificationStage,
    Lnp22VeVerifiedDeliveryReceipt, Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides,
    Lnp22VeVerifierConformanceCheck, Lnp22VeVerifierError,
    build_lnp22_ve_verified_delivery_receipt_constructor_params,
};

/// Covers: CD-03, CR-09, BRANCH-CLOSED-IDENTIFIER-METADATA, BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN, BRANCH-CLOSED-IDENTIFIER-NAME-UNKNOWN, BRANCH-CLOSED-SET-ORDER
/// Contract: Lnp22VeLinearRelationKind and Lnp22VeVerificationStage expose distinct canonical names, ascending tags 1..=N matching Ord and BTreeSet order, round-trip boundary parsing, and fail closed on unknown spellings; Lnp22VeVerifierConformanceCheck exposes ascending Ord, tags, and distinct spellings.
/// Arrange: ALL slices of Lnp22VeLinearRelationKind, Lnp22VeVerificationStage, and Lnp22VeVerifierConformanceCheck alongside unrecognized boundary strings.
/// Act: inspect (name, tag), collect reversed ALL into BTreeSet, parse every canonical spelling via try_from_name and TryFrom<&str>, and submit unrecognized names.
/// Assert: every tag sequence is 1..=N matching strictly ascending Ord and BTreeSet reproduction, every canonical name round-trips, and unknown spellings return typed refusal errors.
#[test]
fn closed_identifiers_metadata_ordering_and_boundary_parsing() {
    // Arrange
    let rel_all = Lnp22VeLinearRelationKind::ALL;
    let stage_all = Lnp22VeVerificationStage::ALL;
    let conf_all = Lnp22VeVerifierConformanceCheck::ALL;

    // Act
    let rel_set: BTreeSet<_> = rel_all.iter().copied().rev().collect();
    let stage_set: BTreeSet<_> = stage_all.iter().copied().rev().collect();
    let conf_set: BTreeSet<_> = conf_all.iter().copied().rev().collect();
    let bad_rel = Lnp22VeLinearRelationKind::try_from_name("unknown_relation");
    let bad_stage = Lnp22VeVerificationStage::try_from("unknown_stage");

    // Assert
    assert_eq!(rel_set.into_iter().collect::<Vec<_>>(), rel_all);
    assert_eq!(stage_set.into_iter().collect::<Vec<_>>(), stage_all);
    assert_eq!(conf_set.into_iter().collect::<Vec<_>>(), conf_all);
    for (idx, rel) in rel_all.iter().copied().enumerate() {
        let expected_tag = u8::try_from(idx.saturating_add(1)).expect("tag fits u8");
        assert_eq!(rel.tag(), expected_tag);
        assert_eq!(
            Lnp22VeLinearRelationKind::try_from_name(rel.name()),
            Ok(rel)
        );
        assert_eq!(Lnp22VeLinearRelationKind::try_from(rel.name()), Ok(rel));
    }
    for (idx, stage) in stage_all.iter().copied().enumerate() {
        let expected_tag = u8::try_from(idx.saturating_add(1)).expect("tag fits u8");
        assert_eq!(stage.tag(), expected_tag);
        assert_eq!(
            Lnp22VeVerificationStage::try_from_name(stage.name()),
            Ok(stage)
        );
        assert_eq!(Lnp22VeVerificationStage::try_from(stage.name()), Ok(stage));
    }
    let conf_names: BTreeSet<_> = conf_all.iter().map(|c| c.name()).collect();
    assert_eq!(conf_names.len(), conf_all.len());
    for (idx, check) in conf_all.iter().copied().enumerate() {
        let expected_tag = u8::try_from(idx.saturating_add(1)).expect("tag fits u8");
        assert_eq!(check.tag(), expected_tag);
    }
    assert_eq!(
        bad_rel,
        Err(Lnp22VeVerifierError::UnknownLinearRelationKindName {
            unrecognized_name: "unknown_relation".to_owned(),
        })
    );
    assert_eq!(
        bad_stage,
        Err(Lnp22VeVerifierError::UnknownVerificationStageName {
            unrecognized_name: "unknown_stage".to_owned(),
        })
    );
} // closed_identifiers_metadata_ordering_and_boundary_parsing

/// Covers: CD-03, CR-09, X29, X31, BRANCH-VERIFIED-RECEIPT-CONSTRUCTOR-VALID
/// Contract: Lnp22VeVerifiedDeliveryReceipt::try_new constructs valid pure-PQ Regime B (7 claims) and Alternative D Regime A (5 claims) receipts with final_stage fixed to QromRoundChainAndExactNorms.
/// Arrange: valid pure-PQ Cat3 Regime B constructor params and valid Alternative D Cat5 Regime A PlantedBezoutOrthogonal params with non-zero shared_t3_context_digest.
/// Act: invoke Lnp22VeVerifiedDeliveryReceipt::try_new on both parameter bundles.
/// Assert: both succeed and every read-only accessor reflects the validated input with final_stage == QromRoundChainAndExactNorms.
#[test]
fn verified_delivery_receipt_try_new_admits_valid_pure_pq_and_alt_d_receipts() {
    // Arrange
    let pure_params = build_lnp22_ve_verified_delivery_receipt_constructor_params(
        Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides::default(),
    );
    let t3 = [0x99_u8; CSHAKE256_512_DIGEST_BYTES];
    let alt_d_params = build_lnp22_ve_verified_delivery_receipt_constructor_params(
        Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
            ),
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
            binding_regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            hint_invariant_kind: Some(Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal),
            purpose: Some(DeliveryPurpose::Resale),
            shared_t3_context_digest: Some(Some(t3)),
            verified_exact_norm_claims: Some(PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT),
            verified_proof_byte_length: Some(MIN_LNP22_REGIME_A_PROOF_BYTES),
            ..Default::default()
        },
    );

    // Act
    let pure_receipt = Lnp22VeVerifiedDeliveryReceipt::try_new(pure_params.clone())
        .expect("pure-PQ Regime B receipt valid");
    let alt_d_receipt = Lnp22VeVerifiedDeliveryReceipt::try_new(alt_d_params.clone())
        .expect("Alt D Regime A PlantedBezout receipt valid");

    // Assert
    assert_eq!(pure_receipt.statement_form(), pure_params.statement_form);
    assert_eq!(pure_receipt.verifier_form(), pure_params.verifier_form);
    assert_eq!(
        pure_receipt.binding_regime(),
        AbdlopBindingRegime::CompressingRegimeB
    );
    assert_eq!(
        pure_receipt.hint_invariant_kind(),
        Lnp22VeHintInvariantKind::ErasedRzLinear
    );
    assert_eq!(pure_receipt.purpose(), pure_params.purpose);
    assert_eq!(
        pure_receipt.parameter_set_digest(),
        &pure_params.parameter_set_digest
    );
    assert_eq!(pure_receipt.shared_t3_context_digest(), None);
    assert_eq!(
        pure_receipt.round_challenge_digests(),
        &pure_params.round_challenge_digests
    );
    assert_eq!(
        pure_receipt.verified_linear_equations(),
        LNP22_VE_LINEAR_EQUATION_COUNT
    );
    assert_eq!(
        pure_receipt.verified_exact_norm_claims(),
        ERASED_RZ_EXACT_NORM_CLAIM_COUNT
    );
    assert_eq!(
        pure_receipt.verified_proof_byte_length(),
        pure_params.verified_proof_byte_length
    );
    assert_eq!(
        pure_receipt.final_stage(),
        Lnp22VeVerificationStage::QromRoundChainAndExactNorms
    );

    assert_eq!(
        alt_d_receipt.binding_regime(),
        AbdlopBindingRegime::StatisticallyBindingRegimeA
    );
    assert_eq!(alt_d_receipt.shared_t3_context_digest(), Some(&t3));
    assert_eq!(
        alt_d_receipt.verified_exact_norm_claims(),
        PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT
    );
    assert_eq!(
        alt_d_receipt.final_stage(),
        Lnp22VeVerificationStage::QromRoundChainAndExactNorms
    );
} // verified_delivery_receipt_try_new_admits_valid_pure_pq_and_alt_d_receipts

/// Covers: CD-03, CR-09, X29, X31, BRANCH-VERIFIED-RECEIPT-CONSTRUCTOR-REFUSAL
/// Contract: Lnp22VeVerifiedDeliveryReceipt::try_new refuses every invalid digest, form/regime/purpose mismatch, CD-08 grant violation, shared_t3 violation, E84 round-digest violation, arity violation, and proof byte-width violation with the exact typed Lnp22VeVerifierError.
/// Arrange: 15 named refusal cases built via direct builder calls with single-invariant overrides in table order.
/// Act: invoke Lnp22VeVerifiedDeliveryReceipt::try_new on each named invalid case.
/// Assert: every named case fails with whole-error equality against its exact expected Lnp22VeVerifierError variant.
#[test]
fn verified_delivery_receipt_try_new_refuses_every_invariant_violation() {
    // Arrange
    let default_digests = build_lnp22_ve_verified_delivery_receipt_constructor_params(
        Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides::default(),
    )
    .round_challenge_digests;
    let mut swapped_digests = default_digests;
    swapped_digests.swap(0, 1);
    let mut zero_round_digests = default_digests;
    zero_round_digests[2].bytes = [0_u8; CSHAKE256_512_DIGEST_BYTES];
    let mut dup_round_digests = default_digests;
    dup_round_digests[3].bytes = dup_round_digests[1].bytes;

    let cases = [
        (
            "zero_parameter_set_digest",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    parameter_set_digest: Some([0_u8; CSHAKE256_512_DIGEST_BYTES]),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::ZeroParameterSetDigest,
        ),
        (
            "non_lattice_verifier_form",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    verifier_form: Some(VerifierForm::SchnorrG2Direct),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::UnsupportedVerifierForm {
                verifier_form: VerifierForm::SchnorrG2Direct,
            },
        ),
        (
            "binding_regime_mismatch",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    binding_regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::BindingRegimeMismatch {
                expected_regime: AbdlopBindingRegime::CompressingRegimeB,
                actual_regime: AbdlopBindingRegime::StatisticallyBindingRegimeA,
            },
        ),
        (
            "conjunctive_hybrid_grant_refused",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    statement_form: Some(
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                    ),
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                    purpose: Some(DeliveryPurpose::Grant),
                    shared_t3_context_digest: Some(Some([0x77_u8; CSHAKE256_512_DIGEST_BYTES])),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::HolderAssistedGrantRefusedForEntitlement {
                purpose: DeliveryPurpose::Grant,
            },
        ),
        (
            "purpose_disallowed_for_statement",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    statement_form: Some(
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                    ),
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                    purpose: Some(DeliveryPurpose::Resale),
                    shared_t3_context_digest: Some(Some([0x77_u8; CSHAKE256_512_DIGEST_BYTES])),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::PurposeDisallowedForStatement {
                statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                purpose: DeliveryPurpose::Resale,
            },
        ),
        (
            "missing_alt_d_shared_t3_digest",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    statement_form: Some(
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                    ),
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                    purpose: Some(DeliveryPurpose::Mint),
                    shared_t3_context_digest: Some(None),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::MissingSharedT3ContextDigest,
        ),
        (
            "zero_alt_d_shared_t3_digest",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    statement_form: Some(
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                    ),
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                    purpose: Some(DeliveryPurpose::Mint),
                    shared_t3_context_digest: Some(Some([0_u8; CSHAKE256_512_DIGEST_BYTES])),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::MissingSharedT3ContextDigest,
        ),
        (
            "unexpected_pure_pq_shared_t3_digest",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    shared_t3_context_digest: Some(Some([0x33_u8; CSHAKE256_512_DIGEST_BYTES])),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::UnexpectedSharedT3ContextDigest,
        ),
        (
            "round_challenge_stage_order_invalid",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    round_challenge_digests: Some(swapped_digests),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::RoundChallengeStageOrderInvalid {
                expected_stage: FiatShamirStage::ProjectionStage,
                actual_stage: FiatShamirStage::AggregationStage,
                round_index: 0,
            },
        ),
        (
            "round_challenge_digest_zero",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    round_challenge_digests: Some(zero_round_digests),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::RoundChallengeDigestZero { round_index: 2 },
        ),
        (
            "duplicate_round_challenge_digest",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    round_challenge_digests: Some(dup_round_digests),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::DuplicateRoundChallengeDigest {
                first_index: 1,
                second_index: 3,
            },
        ),
        (
            "verified_linear_equation_count_invalid",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    verified_linear_equations: Some(3),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::VerifiedEquationCountInvalid {
                expected_count: LNP22_VE_LINEAR_EQUATION_COUNT,
                actual_count: 3,
            },
        ),
        (
            "verified_exact_norm_claim_count_invalid",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    verified_exact_norm_claims: Some(5),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::VerifiedExactClaimCountInvalid {
                expected_count: ERASED_RZ_EXACT_NORM_CLAIM_COUNT,
                actual_count: 5,
            },
        ),
        (
            "regime_b_proof_wire_width_below_minimum",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    verified_proof_byte_length: Some(
                        MIN_LNP22_REGIME_B_PROOF_BYTES.saturating_sub(1),
                    ),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::ProofWireWidthOutOfBounds {
                binding_regime: AbdlopBindingRegime::CompressingRegimeB,
                min_bytes: MIN_LNP22_REGIME_B_PROOF_BYTES,
                max_bytes: MAX_LNP22_REGIME_B_PROOF_BYTES,
                actual_bytes: MIN_LNP22_REGIME_B_PROOF_BYTES.saturating_sub(1),
            },
        ),
        (
            "regime_a_proof_wire_width_above_maximum",
            build_lnp22_ve_verified_delivery_receipt_constructor_params(
                Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides {
                    statement_form: Some(
                        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
                    ),
                    verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeA),
                    binding_regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
                    verified_proof_byte_length: Some(
                        MAX_LNP22_REGIME_A_PROOF_BYTES.saturating_add(1),
                    ),
                    ..Default::default()
                },
            ),
            Lnp22VeVerifierError::ProofWireWidthOutOfBounds {
                binding_regime: AbdlopBindingRegime::StatisticallyBindingRegimeA,
                min_bytes: MIN_LNP22_REGIME_A_PROOF_BYTES,
                max_bytes: MAX_LNP22_REGIME_A_PROOF_BYTES,
                actual_bytes: MAX_LNP22_REGIME_A_PROOF_BYTES.saturating_add(1),
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, expected_err)| {
            (
                case_name,
                Lnp22VeVerifiedDeliveryReceipt::try_new(params),
                expected_err,
            )
        })
        .collect();

    // Assert
    for (case_name, result, expected_err) in outcomes {
        assert_eq!(result, Err(expected_err), "case {case_name}");
    }
} // verified_delivery_receipt_try_new_refuses_every_invariant_violation

/// Covers: CD-03, CR-09, X29, X31, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every local Lnp22VeVerifierError variant formats non-empty secret-free diagnostics and returns None from Error::source, while all 5 collaborator variants delegate Display and expose their exact inner error via Error::source downcasting.
/// Arrange: all 26 local variants and all 5 collaborator variants of Lnp22VeVerifierError.
/// Act: format each variant via Display and inspect Error::source() / downcast_ref.
/// Assert: every formatted message is non-empty, every local source is None, and every collaborator source downcasts to the exact inner error.
#[test]
fn verifier_error_display_and_source_cover_all_local_and_collaborator_variants() {
    // Arrange
    let local_variants = [
        Lnp22VeVerifierError::UnknownLinearRelationKindName {
            unrecognized_name: "bad_rel".to_owned(),
        },
        Lnp22VeVerifierError::UnknownVerificationStageName {
            unrecognized_name: "bad_stage".to_owned(),
        },
        Lnp22VeVerifierError::ParallelRepetitionForbidden {
            requested_executions: 4,
        },
        Lnp22VeVerifierError::TranscriptContextExceedsMaximum {
            max_byte_length: 65_536,
            actual_byte_length: 70_000,
        },
        Lnp22VeVerifierError::ParameterSetMismatch,
        Lnp22VeVerifierError::ZeroParameterSetDigest,
        Lnp22VeVerifierError::ParameterSetDigestMismatch,
        Lnp22VeVerifierError::UnsupportedVerifierForm {
            verifier_form: VerifierForm::SchnorrG2Direct,
        },
        Lnp22VeVerifierError::BindingRegimeMismatch {
            expected_regime: AbdlopBindingRegime::CompressingRegimeB,
            actual_regime: AbdlopBindingRegime::StatisticallyBindingRegimeA,
        },
        Lnp22VeVerifierError::PurposeMismatch {
            expected_purpose: DeliveryPurpose::Mint,
            actual_purpose: DeliveryPurpose::Resale,
        },
        Lnp22VeVerifierError::PurposeDisallowedForStatement {
            statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
            purpose: DeliveryPurpose::Resale,
        },
        Lnp22VeVerifierError::HolderAssistedGrantRefusedForEntitlement {
            purpose: DeliveryPurpose::Grant,
        },
        Lnp22VeVerifierError::MissingSharedT3ContextDigest,
        Lnp22VeVerifierError::UnexpectedSharedT3ContextDigest,
        Lnp22VeVerifierError::SharedT3ContextDigestMismatch,
        Lnp22VeVerifierError::RoundChallengeDigestZero { round_index: 0 },
        Lnp22VeVerifierError::DuplicateRoundChallengeDigest {
            first_index: 0,
            second_index: 2,
        },
        Lnp22VeVerifierError::RoundChallengeStageOrderInvalid {
            expected_stage: FiatShamirStage::ProjectionStage,
            actual_stage: FiatShamirStage::ChallengeStage,
            round_index: 0,
        },
        Lnp22VeVerifierError::ProofWireWidthOutOfBounds {
            binding_regime: AbdlopBindingRegime::CompressingRegimeB,
            min_bytes: MIN_LNP22_REGIME_B_PROOF_BYTES,
            max_bytes: MAX_LNP22_REGIME_B_PROOF_BYTES,
            actual_bytes: 128,
        },
        Lnp22VeVerifierError::NonCanonicalTranscriptWireBytes {
            stage: Lnp22VeVerificationStage::TranscriptWireAndChallenge,
        },
        Lnp22VeVerifierError::MissingRegimeBHighBitsVector,
        Lnp22VeVerifierError::UnexpectedRegimeAHighBitsVector,
        Lnp22VeVerifierError::VerifiedEquationCountInvalid {
            expected_count: 4,
            actual_count: 3,
        },
        Lnp22VeVerifierError::VerifiedExactClaimCountInvalid {
            expected_count: 7,
            actual_count: 5,
        },
        Lnp22VeVerifierError::QromRoundDigestMismatch {
            stage: FiatShamirStage::ChallengeStage,
            round_index: 3,
        },
        Lnp22VeVerifierError::SymmetricChallengeTranscriptMismatch,
    ];
    let env_inner = EnvelopeFormsError::ZeroEnvelopeComponent;
    let stmt_inner = DeliveryStatementsError::ZeroChainId;
    let ring_inner = LatticeRingError::SignedCoefficientMinOverflow { index: 0 };
    let ab_inner = AbdlopCommitmentError::OpeningRelationMismatch;
    let prover_inner = Lnp22VeProverError::ZeroParameterSetDigest;

    let env_err = Lnp22VeVerifierError::EnvelopeForms(env_inner.clone());
    let stmt_err = Lnp22VeVerifierError::DeliveryStatements(stmt_inner.clone());
    let ring_err = Lnp22VeVerifierError::LatticeRing(ring_inner.clone());
    let ab_err = Lnp22VeVerifierError::AbdlopCommitment(ab_inner.clone());
    let prover_err = Lnp22VeVerifierError::Lnp22VeProver(prover_inner.clone());

    // Act
    let local_rendered: Vec<_> = local_variants
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();
    let collab_messages = [
        env_err.to_string(),
        stmt_err.to_string(),
        ring_err.to_string(),
        ab_err.to_string(),
        prover_err.to_string(),
    ];

    // Assert
    for (msg, has_no_source) in local_rendered {
        assert!(!msg.is_empty());
        assert!(has_no_source);
    }
    for msg in collab_messages {
        assert!(!msg.is_empty());
    }
    assert_eq!(
        env_err
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeFormsError>()),
        Some(&env_inner)
    );
    assert_eq!(
        stmt_err
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryStatementsError>()),
        Some(&stmt_inner)
    );
    assert_eq!(
        ring_err
            .source()
            .and_then(|s| s.downcast_ref::<LatticeRingError>()),
        Some(&ring_inner)
    );
    assert_eq!(
        ab_err
            .source()
            .and_then(|s| s.downcast_ref::<AbdlopCommitmentError>()),
        Some(&ab_inner)
    );
    assert_eq!(
        prover_err
            .source()
            .and_then(|s| s.downcast_ref::<Lnp22VeProverError>()),
        Some(&prover_inner)
    );
} // verifier_error_display_and_source_cover_all_local_and_collaborator_variants
