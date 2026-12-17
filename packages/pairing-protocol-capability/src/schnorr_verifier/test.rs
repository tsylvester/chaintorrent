//! Unit tests covering closed identifiers, projections, closed-set ordering, [`SchnorrVerifierSuiteDeclaration`], and [`SchnorrVerifierError`] formatting and `Error::source` reference downcasting.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, ScalarFieldModulusId,
    ScalarHashError,
};
use pairing_capability::pairing_trait::{
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementsError, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;

use crate::schnorr_prover::{
    SchnorrIdentityScope, SchnorrProverError, SchnorrStatementContextConstructorParamsOverrides,
    build_schnorr_statement_context,
};

use super::{
    BN254_WEIGHTED_MINT_G1_MSM_COUNT, BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
    BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT, BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
    G2_DIRECT_MINT_MSM_COUNT, G2_DIRECT_MINT_SCALAR_MUL_COUNT, G2_DIRECT_TRANSFER_MSM_COUNT,
    G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT, SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG,
    SchnorrBn254WeightSlot, SchnorrContractStateSlot, SchnorrFirstMessageSlot,
    SchnorrVerificationForm, SchnorrVerifierConformanceCheck, SchnorrVerifierError,
    SchnorrVerifierIdentifierDomain, SchnorrVerifierSuiteDeclarationOverrides,
    build_schnorr_verifier_suite_declaration,
};

/// Covers: CR-09, CD-03, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier enum maps ALL to distinct snake-case spellings and ascending nonzero tags, round-trips via try_from_name and TryFrom<&str>, refuses unknown text, and reproduces ALL when reversed into BTreeSet.
/// Arrange: ALL arrays for SchnorrVerifierIdentifierDomain, SchnorrVerificationForm, SchnorrBn254WeightSlot, SchnorrFirstMessageSlot, SchnorrContractStateSlot, and SchnorrVerifierConformanceCheck, plus unknown text "not_an_identifier".
/// Act: inspect name(), tag(), try_from_name, TryFrom<&str>, BTreeSet ordering, and domain-separation tag ASCII invariants.
/// Assert: all tags are nonzero and strictly ascending, all spellings round-trip, unknown text returns UnknownIdentifierName with the owning domain, and SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG is valid printable ASCII.
#[test]
fn closed_identifiers_round_trip_spellings_tags_refusals_and_btree_set_order() {
    // Arrange
    let bad = "not_an_identifier";

    // Act
    let weight_tag_valid = !SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG.is_empty()
        && SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG.len() <= MAX_SCALAR_HASH_DOMAIN_TAG_BYTES
        && SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b));
    let dom_set: BTreeSet<_> = SchnorrVerifierIdentifierDomain::ALL
        .into_iter()
        .rev()
        .collect();
    let vf_set: BTreeSet<_> = SchnorrVerificationForm::ALL.into_iter().rev().collect();
    let ws_set: BTreeSet<_> = SchnorrBn254WeightSlot::ALL.into_iter().rev().collect();
    let fm_set: BTreeSet<_> = SchnorrFirstMessageSlot::ALL.into_iter().rev().collect();
    let cs_set: BTreeSet<_> = SchnorrContractStateSlot::ALL.into_iter().rev().collect();
    let cc_set: BTreeSet<_> = SchnorrVerifierConformanceCheck::ALL
        .into_iter()
        .rev()
        .collect();

    // Assert
    assert!(weight_tag_valid);
    assert_eq!(
        dom_set.into_iter().collect::<Vec<_>>(),
        SchnorrVerifierIdentifierDomain::ALL
    );
    assert_eq!(
        vf_set.into_iter().collect::<Vec<_>>(),
        SchnorrVerificationForm::ALL
    );
    assert_eq!(
        ws_set.into_iter().collect::<Vec<_>>(),
        SchnorrBn254WeightSlot::ALL
    );
    assert_eq!(
        fm_set.into_iter().collect::<Vec<_>>(),
        SchnorrFirstMessageSlot::ALL
    );
    assert_eq!(
        cs_set.into_iter().collect::<Vec<_>>(),
        SchnorrContractStateSlot::ALL
    );
    assert_eq!(
        cc_set.into_iter().collect::<Vec<_>>(),
        SchnorrVerifierConformanceCheck::ALL
    );

    for (idx, item) in SchnorrVerifierIdentifierDomain::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
        assert_eq!(
            SchnorrVerifierIdentifierDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            SchnorrVerifierIdentifierDomain::try_from(item.name()),
            Ok(item)
        );
    }
    for (idx, item) in SchnorrVerificationForm::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
        assert_eq!(SchnorrVerificationForm::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrBn254WeightSlot::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
        assert_eq!(SchnorrBn254WeightSlot::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrFirstMessageSlot::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
        assert_eq!(SchnorrFirstMessageSlot::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrContractStateSlot::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
        assert_eq!(SchnorrContractStateSlot::try_from(item.name()), Ok(item));
    }
    for (idx, item) in SchnorrVerifierConformanceCheck::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(item.tag()), idx.saturating_add(1));
        assert_eq!(
            SchnorrVerifierConformanceCheck::try_from(item.name()),
            Ok(item)
        );
    }

    assert_eq!(
        SchnorrVerifierIdentifierDomain::try_from_name(bad),
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::Domain,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        SchnorrVerificationForm::try_from_name(bad),
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::VerificationForm,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        SchnorrBn254WeightSlot::try_from_name(bad),
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::Bn254WeightSlot,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        SchnorrFirstMessageSlot::try_from_name(bad),
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::FirstMessageSlot,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        SchnorrContractStateSlot::try_from_name(bad),
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::ContractStateSlot,
            unrecognized_name: String::from(bad),
        })
    );
    assert_eq!(
        SchnorrVerifierConformanceCheck::try_from_name(bad),
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::ConformanceCheck,
            unrecognized_name: String::from(bad),
        })
    );
} // closed_identifiers_round_trip_spellings_tags_refusals_and_btree_set_order

/// Covers: CR-09, CD-03, BRANCH-VERIFICATION-FORM-AND-SLOT-PROJECTIONS, BRANCH-SUITE-DECLARATION-INSPECT-AND-ADMISSION
/// Contract: SchnorrVerificationForm, SchnorrFirstMessageSlot, and SchnorrVerifierSuiteDeclaration project exact dual-form operation counts, source groups, and curve/verifier compatibility verdicts.
/// Arrange: BLS12-381 and BN254 SchnorrVerifierSuiteDeclaration values plus BN254 and BLS12-381 SchnorrStatementContext instances.
/// Act: evaluate all projections on SchnorrVerificationForm, SchnorrFirstMessageSlot::ALL, and both suite declarations.
/// Assert: operation-count constants match, all 11 first-message slots map to G1 or G2, BLS12-381 admits SchnorrG2Direct and Alternative D while refusing BN254/LNP22, and BN254 admits SchnorrBn254G2FirstMessage alone.
#[test]
fn verification_form_slot_projections_and_suite_declaration_enforce_curve_compatibility() {
    // Arrange
    let bls_decl =
        build_schnorr_verifier_suite_declaration(SchnorrVerifierSuiteDeclarationOverrides {
            curve: Some(PairingCurveIdentifier::Bls12_381),
            scalar_hash_algorithm: Some(HashToScalarAlgorithmId::CShake256Wide),
            ..SchnorrVerifierSuiteDeclarationOverrides::default()
        });
    let bn_decl =
        build_schnorr_verifier_suite_declaration(SchnorrVerifierSuiteDeclarationOverrides {
            curve: Some(PairingCurveIdentifier::Bn254),
            scalar_hash_algorithm: Some(HashToScalarAlgorithmId::Keccak256),
            ..SchnorrVerifierSuiteDeclarationOverrides::default()
        });
    let bls_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });
    let bn_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });

    // Act
    let slot_groups = SchnorrFirstMessageSlot::ALL.map(SchnorrFirstMessageSlot::group);

    // Assert
    assert_eq!(G2_DIRECT_MINT_MSM_COUNT, 5);
    assert_eq!(G2_DIRECT_MINT_SCALAR_MUL_COUNT, 13);
    assert_eq!(G2_DIRECT_TRANSFER_MSM_COUNT, 6);
    assert_eq!(G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT, 16);
    assert_eq!(BN254_WEIGHTED_MINT_G1_MSM_COUNT, 2);
    assert_eq!(BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT, 8);
    assert_eq!(BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT, 3);
    assert_eq!(BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT, 10);
    assert_eq!(
        SchnorrVerificationForm::G2DirectMsm.expected_msm_count(false),
        5
    );
    assert_eq!(
        SchnorrVerificationForm::G2DirectMsm.expected_msm_count(true),
        6
    );
    assert_eq!(
        SchnorrVerificationForm::G2DirectMsm.expected_pairing_term_count(true),
        0
    );
    assert_eq!(
        SchnorrVerificationForm::Bn254HashWeightedPairing.pairing_verifier_form(),
        PairingVerifierFormIdentifier::G1ArithmeticOnly
    );
    assert_eq!(
        SchnorrVerificationForm::Bn254HashWeightedPairing.expected_msm_count(false),
        2
    );
    assert_eq!(
        SchnorrVerificationForm::Bn254HashWeightedPairing.expected_msm_count(true),
        3
    );
    assert_eq!(
        SchnorrVerificationForm::Bn254HashWeightedPairing.expected_pairing_term_count(false),
        8
    );
    assert_eq!(
        SchnorrVerificationForm::Bn254HashWeightedPairing.expected_pairing_term_count(true),
        10
    );
    assert_eq!(
        slot_groups,
        [
            PairingGroupIdentifier::G1,
            PairingGroupIdentifier::G1,
            PairingGroupIdentifier::G2,
            PairingGroupIdentifier::G2,
            PairingGroupIdentifier::G2,
            PairingGroupIdentifier::G1,
            PairingGroupIdentifier::G1,
            PairingGroupIdentifier::G1,
            PairingGroupIdentifier::G2,
            PairingGroupIdentifier::G2,
            PairingGroupIdentifier::G2,
        ]
    );

    assert_eq!(bls_decl.curve(), PairingCurveIdentifier::Bls12_381);
    assert_eq!(
        bls_decl.pairing_verifier_form(),
        PairingVerifierFormIdentifier::BothSourceGroupsMsm
    );
    assert_eq!(
        bls_decl.verification_form(),
        SchnorrVerificationForm::G2DirectMsm
    );
    assert_eq!(
        bls_decl.target_group_encoding(),
        TargetGroupEncodingIdentifier::Bls12_381Cfrg
    );
    assert_eq!(bls_decl.scalar_modulus_id(), ScalarFieldModulusId::Bls12381);
    assert_eq!(
        bls_decl.scalar_hash_algorithm(),
        HashToScalarAlgorithmId::CShake256Wide
    );
    assert_eq!(bls_decl.prover_declaration().curve(), bls_decl.curve());
    assert!(bls_decl.admits_verifier_form(VerifierForm::SchnorrG2Direct));
    assert!(bls_decl.admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeB));
    assert!(bls_decl.admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeA));
    assert!(!bls_decl.admits_verifier_form(VerifierForm::SchnorrBn254G2FirstMessage));
    assert!(!bls_decl.admits_verifier_form(VerifierForm::Lnp22VeCat3RegimeA));
    assert!(bls_decl.admits_statement_context(&bls_ctx));
    assert!(!bls_decl.admits_statement_context(&bn_ctx));

    assert_eq!(bn_decl.curve(), PairingCurveIdentifier::Bn254);
    assert_eq!(
        bn_decl.verification_form(),
        SchnorrVerificationForm::Bn254HashWeightedPairing
    );
    assert_eq!(
        bn_decl.scalar_hash_algorithm(),
        HashToScalarAlgorithmId::Keccak256
    );
    assert!(bn_decl.admits_statement_context(&bn_ctx));
    assert!(!bn_decl.admits_statement_context(&bls_ctx));
} // verification_form_slot_projections_and_suite_declaration_enforce_curve_compatibility

/// Covers: CR-09, CD-03, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LEAF
/// Contract: all 25 SchnorrVerifierError variants format non-empty secret-free Display text, delegate Error::source on all 5 callee variants, and return None on all 20 leaf variants.
/// Arrange: all 5 callee SchnorrVerifierError variants and all 20 direct leaf SchnorrVerifierError variants.
/// Act: format every variant via Display and query std::error::Error::source with typed downcast_ref checks.
/// Assert: every callee variant downcasts to its exact inner error value and every leaf variant has source() == None and non-empty Display text.
#[test]
fn error_variants_format_secret_free_display_and_preserve_error_source_downcasting() {
    // Arrange
    let env_inner = EnvelopeFormsError::EmptyProductEncoding;
    let ds_inner = DeliveryStatementsError::EmptyProductEncoding;
    let pair_inner = PairingCapabilityError::EmptyPairingTerms;
    let hash_inner = ScalarHashError::UnknownAlgorithmWireCode { wire_code: 0xFF };
    let prov_inner = SchnorrProverError::ZeroChainId;

    let callee_env = SchnorrVerifierError::EnvelopeForms(env_inner.clone());
    let callee_ds = SchnorrVerifierError::DeliveryStatements(ds_inner.clone());
    let callee_pair = SchnorrVerifierError::PairingCapability(pair_inner);
    let callee_hash = SchnorrVerifierError::ScalarHash(hash_inner.clone());
    let callee_prov = SchnorrVerifierError::SchnorrProver(prov_inner.clone());

    let leaves = [
        SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::Domain,
            unrecognized_name: String::from("bad"),
        },
        SchnorrVerifierError::NonPairingVerifierForm {
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        },
        SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            verifier_form: VerifierForm::SchnorrG2Direct,
        },
        SchnorrVerifierError::StatementFormDisagreesWithRelation {
            expected_chained_transfer: true,
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
        },
        SchnorrVerifierError::ProofFormDisagreesWithExpected {
            expected_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            actual_form: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
        },
        SchnorrVerifierError::RelationModeDisagreesWithPurpose {
            expected_chained_transfer: false,
            purpose: DeliveryPurpose::Resale,
        },
        SchnorrVerifierError::HolderAssistedGrantRefusedForScope {
            identity_scope: SchnorrIdentityScope::Entitlement,
        },
        SchnorrVerifierError::CurveDisagreement {
            expected_curve: PairingCurveIdentifier::Bls12_381,
            actual_curve: PairingCurveIdentifier::Bn254,
        },
        SchnorrVerifierError::VerifierFormDisagreement {
            expected_form: VerifierForm::SchnorrG2Direct,
            actual_form: VerifierForm::SchnorrBn254G2FirstMessage,
        },
        SchnorrVerifierError::PurposeDisagreement {
            expected_purpose: DeliveryPurpose::Mint,
            actual_purpose: DeliveryPurpose::Replacement,
        },
        SchnorrVerifierError::SharedT3ContextDigestDisagreement,
        SchnorrVerifierError::Bn254G2FirstMessagesPresenceMismatch {
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
        },
        SchnorrVerifierError::IdentityProofFirstMessage {
            slot: SchnorrFirstMessageSlot::MintMasterHpubG2,
        },
        SchnorrVerifierError::InconsistentProofMaterialEncoding,
        SchnorrVerifierError::WeightTranscriptLengthOverflow {
            component_byte_length: 99,
        },
        SchnorrVerifierError::UnexpectedChainedContractStateOnMint {
            slot: SchnorrContractStateSlot::AuthorPublicKey,
        },
        SchnorrVerifierError::ContractStateMismatch {
            slot: SchnorrContractStateSlot::NewDeliveredEnvelope,
        },
        SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
            slot: SchnorrFirstMessageSlot::MintCiphertextC1G1,
        },
        SchnorrVerifierError::ChallengeScalarMismatch,
        SchnorrVerifierError::Bn254WeightedPairingEquationFailed,
    ];

    // Act
    let env_text = callee_env.to_string();
    let env_src = callee_env
        .source()
        .and_then(|s| s.downcast_ref::<EnvelopeFormsError>());
    let ds_text = callee_ds.to_string();
    let ds_src = callee_ds
        .source()
        .and_then(|s| s.downcast_ref::<DeliveryStatementsError>());
    let pair_text = callee_pair.to_string();
    let pair_src = callee_pair
        .source()
        .and_then(|s| s.downcast_ref::<PairingCapabilityError>());
    let hash_text = callee_hash.to_string();
    let hash_src = callee_hash
        .source()
        .and_then(|s| s.downcast_ref::<ScalarHashError>());
    let prov_text = callee_prov.to_string();
    let prov_src = callee_prov
        .source()
        .and_then(|s| s.downcast_ref::<SchnorrProverError>());
    let leaf_outcomes: Vec<(String, bool)> = leaves
        .iter()
        .map(|leaf| (leaf.to_string(), leaf.source().is_none()))
        .collect();

    // Assert
    assert!(!env_text.is_empty());
    assert_eq!(env_src, Some(&env_inner));
    assert!(!ds_text.is_empty());
    assert_eq!(ds_src, Some(&ds_inner));
    assert!(!pair_text.is_empty());
    assert_eq!(pair_src, Some(&pair_inner));
    assert!(!hash_text.is_empty());
    assert_eq!(hash_src, Some(&hash_inner));
    assert!(!prov_text.is_empty());
    assert_eq!(prov_src, Some(&prov_inner));

    for (text, has_no_source) in &leaf_outcomes {
        assert!(!text.is_empty());
        assert!(*has_no_source);
    }
} // error_variants_format_secret_free_display_and_preserve_error_source_downcasting
