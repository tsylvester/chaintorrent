//! Unit tests for closed declaration identifiers and `DeliveryProofIdentifier` algebra, construction, collaborator, and transfer-secret projections.

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteEnvelopeConstructionIdentifier,
    SuiteHashToScalarIdentifier, SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::DeliveryStatementVersion;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor,
};

use super::{
    DeliveryProofChainingMode, DeliveryProofCollaboratorRole, DeliveryProofCrashRepetitionPolicy,
    DeliveryProofCrossSlotRelation, DeliveryProofDeclarationDomain, DeliveryProofDeclarationError,
    DeliveryProofFinalityPosture, DeliveryProofIdentifier, DeliveryProofInheritedProperty,
    DeliveryProofInputSlot, DeliveryProofOperationKind, DeliveryProofSoundnessMode,
};

fn assert_identifier_contract<T>(
    all: &[T],
    expected_names: &[&str],
    domain: DeliveryProofDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    admit_name_fn: fn(&str) -> Result<T, DeliveryProofDeclarationError>,
    code_fn: fn(T) -> u8,
    admit_code_fn: fn(u8) -> Result<T, DeliveryProofDeclarationError>,
) where
    T: Copy
        + Eq
        + Ord
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = DeliveryProofDeclarationError>
        + TryFrom<u8, Error = DeliveryProofDeclarationError>,
{
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    for (idx, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let one_based = idx.checked_add(1).expect("closed identifier index + 1");
        let expected_code = u8::try_from(one_based).expect("closed identifier count fits in u8");
        assert_eq!(name_fn(variant), expected_name);
        assert!(seen_names.insert(name_fn(variant)));
        assert_eq!(admit_name_fn(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(code_fn(variant), expected_code);
        assert_eq!(admit_code_fn(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    let unknown_name_err = DeliveryProofDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: "unrecognized_variant".to_owned(),
    };
    assert_eq!(
        admit_name_fn("unrecognized_variant"),
        Err(unknown_name_err.clone())
    );
    assert_eq!(T::try_from("unrecognized_variant"), Err(unknown_name_err));

    let zero_err = DeliveryProofDeclarationError::UnknownWireCode {
        domain,
        wire_code: 0_u8,
    };
    assert_eq!(admit_code_fn(0_u8), Err(zero_err.clone()));
    assert_eq!(T::try_from(0_u8), Err(zero_err));

    let next_len = all.len().checked_add(1).expect("closed identifier len + 1");
    let out_of_range = u8::try_from(next_len).expect("out-of-range code fits in u8");
    let high_err = DeliveryProofDeclarationError::UnknownWireCode {
        domain,
        wire_code: out_of_range,
    };
    assert_eq!(admit_code_fn(out_of_range), Err(high_err.clone()));
    assert_eq!(T::try_from(out_of_range), Err(high_err));
}

/// Covers: CR-09, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed declaration identifier enum maps ALL to distinct canonical snake-case spellings and 1-based wire codes, admits known spellings and codes, and fails closed on unknown text, 0_u8, and out-of-range codes.
/// Arrange: canonical ALL slices and expected spelling arrays across all eleven owned identifier enums.
/// Act: invoke name, try_from_name, TryFrom<&str>, wire_code, try_from_wire_code, and TryFrom<u8> across every enum.
/// Assert: every variant matches its declared spelling and 1..=N wire code, round-trips through text and u8 admissions, and rejects unknown text, 0_u8, and N+1 with typed domain errors.
#[test]
fn closed_declaration_identifiers_round_trip_names_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let domain_names = [
        "domain",
        "delivery_proof_member",
        "delivery_proof_operation",
        "delivery_proof_chaining_mode",
        "delivery_proof_soundness_mode",
        "delivery_proof_finality_posture",
        "delivery_proof_crash_repetition_policy",
        "delivery_proof_input_slot",
        "delivery_proof_cross_slot_relation",
        "delivery_proof_inherited_property",
        "delivery_proof_collaborator_role",
    ];
    let member_names = [
        "lnp22_ve_cat5",
        "lnp22_ve_cat3",
        "dual_lnp22_schnorr_bls12_381",
        "schnorr_bls12_381_arkworks",
        "schnorr_bls12_381_halo2curves",
        "schnorr_bn254_arkworks",
        "schnorr_bn254_halo2curves",
    ];
    let operation_names = ["prove_mint", "prove_transfer", "verify"];
    let chaining_names = [
        "one_step_unchained_en",
        "conjunctive_hybrid_shared_t3_context",
        "previous_envelope_eo_chained_transfer",
    ];
    let soundness_names = [
        "qrom_exact_lnp22_zero_outer_repetition",
        "conjunctive_qrom_lnp22_and_rom_schnorr",
        "classical_rom_pairing_schnorr",
    ];
    let finality_names = ["no_irreversible_effect"];
    let repetition_names = [
        "safe_stateless_replay",
        "fresh_single_use_inputs_after_crash",
    ];
    let slot_names = [
        "parameter_set",
        "delivery_statement",
        "single_use_witness",
        "single_use_wrap_coins",
        "author_envelope_secret_key",
        "delivery_proof",
    ];
    let relation_names = [
        "parameter_set_digest_equality",
        "witness_credential_and_origin_agreement",
        "wrap_coins_new_envelope_consistency",
        "author_secret_previous_envelope_consistency",
        "statement_and_proof_binding",
    ];
    let inherited_names = [
        "statement_version",
        "verifier_form",
        "delivery_purpose",
        "credential_form",
        "envelope_algebra",
        "chain_addressing_widths",
        "shared_t3_context_presence",
    ];
    let collaborator_names = [
        "prover_masking_entropy",
        "transcript_digest_and_xof",
        "canonical_chain_forms",
        "credential_kem_slot",
        "recipient_envelope_slot",
        "ledger_verifier_slot",
    ];

    // Act
    // Assert
    assert_identifier_contract(
        &DeliveryProofDeclarationDomain::ALL,
        &domain_names,
        DeliveryProofDeclarationDomain::Domain,
        DeliveryProofDeclarationDomain::name,
        DeliveryProofDeclarationDomain::try_from_name,
        DeliveryProofDeclarationDomain::wire_code,
        DeliveryProofDeclarationDomain::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofIdentifier::ALL,
        &member_names,
        DeliveryProofDeclarationDomain::MemberIdentifier,
        DeliveryProofIdentifier::name,
        DeliveryProofIdentifier::try_from_name,
        DeliveryProofIdentifier::wire_code,
        DeliveryProofIdentifier::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofOperationKind::ALL,
        &operation_names,
        DeliveryProofDeclarationDomain::OperationKind,
        DeliveryProofOperationKind::name,
        DeliveryProofOperationKind::try_from_name,
        DeliveryProofOperationKind::wire_code,
        DeliveryProofOperationKind::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofChainingMode::ALL,
        &chaining_names,
        DeliveryProofDeclarationDomain::ChainingMode,
        DeliveryProofChainingMode::name,
        DeliveryProofChainingMode::try_from_name,
        DeliveryProofChainingMode::wire_code,
        DeliveryProofChainingMode::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofSoundnessMode::ALL,
        &soundness_names,
        DeliveryProofDeclarationDomain::SoundnessMode,
        DeliveryProofSoundnessMode::name,
        DeliveryProofSoundnessMode::try_from_name,
        DeliveryProofSoundnessMode::wire_code,
        DeliveryProofSoundnessMode::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofFinalityPosture::ALL,
        &finality_names,
        DeliveryProofDeclarationDomain::FinalityPosture,
        DeliveryProofFinalityPosture::name,
        DeliveryProofFinalityPosture::try_from_name,
        DeliveryProofFinalityPosture::wire_code,
        DeliveryProofFinalityPosture::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofCrashRepetitionPolicy::ALL,
        &repetition_names,
        DeliveryProofDeclarationDomain::CrashRepetitionPolicy,
        DeliveryProofCrashRepetitionPolicy::name,
        DeliveryProofCrashRepetitionPolicy::try_from_name,
        DeliveryProofCrashRepetitionPolicy::wire_code,
        DeliveryProofCrashRepetitionPolicy::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofInputSlot::ALL,
        &slot_names,
        DeliveryProofDeclarationDomain::InputSlot,
        DeliveryProofInputSlot::name,
        DeliveryProofInputSlot::try_from_name,
        DeliveryProofInputSlot::wire_code,
        DeliveryProofInputSlot::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofCrossSlotRelation::ALL,
        &relation_names,
        DeliveryProofDeclarationDomain::CrossSlotRelation,
        DeliveryProofCrossSlotRelation::name,
        DeliveryProofCrossSlotRelation::try_from_name,
        DeliveryProofCrossSlotRelation::wire_code,
        DeliveryProofCrossSlotRelation::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofInheritedProperty::ALL,
        &inherited_names,
        DeliveryProofDeclarationDomain::InheritedProperty,
        DeliveryProofInheritedProperty::name,
        DeliveryProofInheritedProperty::try_from_name,
        DeliveryProofInheritedProperty::wire_code,
        DeliveryProofInheritedProperty::try_from_wire_code,
    );
    assert_identifier_contract(
        &DeliveryProofCollaboratorRole::ALL,
        &collaborator_names,
        DeliveryProofDeclarationDomain::CollaboratorRole,
        DeliveryProofCollaboratorRole::name,
        DeliveryProofCollaboratorRole::try_from_name,
        DeliveryProofCollaboratorRole::wire_code,
        DeliveryProofCollaboratorRole::try_from_wire_code,
    );
} // closed_declaration_identifiers_round_trip_names_and_wire_codes_and_refuse_unknowns

/// Covers: CD-02, CR-09, S32, BRANCH-MEMBER-ALGEBRA-AND-CONSTRUCTION-PROJECTIONS, BRANCH-MEMBER-PAIRING-COLLABORATOR-NONE-PURE-PQ, BRANCH-MEMBER-PAIRING-COLLABORATOR-SOME-HYBRID-OR-CLASSICAL, BRANCH-MEMBER-AUTHOR-SECRET-KEY-OMITTED-ON-UNCHAINED-LNP22, BRANCH-MEMBER-AUTHOR-SECRET-KEY-REQUIRED-ON-CHAINED-TRANSFER
/// Contract: DeliveryProofIdentifier projects exact vendor-free algebra, suite constructions, chaining/soundness modes, pairing collaborators, and transfer author-secret requirements across all seven members.
/// Arrange: table covering all seven DeliveryProofIdentifier variants and their expected projections.
/// Act: evaluate every projection method on each member row.
/// Assert: every member matches its expected capability_choice, envelope_algebra, statement_version, constructions, chaining_mode, soundness_mode, lattice/pairing flags, collaborators, and transfer author-secret form.
#[test]
fn delivery_proof_identifier_projects_algebra_constructions_collaborators_and_transfer_secrets() {
    // Arrange
    let cases = [
        (
            DeliveryProofIdentifier::Lnp22VeCat5,
            AlgebraicCapabilityChoice::ModuleLweCat5,
            EnvelopeAlgebraIdentifier::ModuleLweCat5,
            DeliveryStatementVersion::UnchainedLnp22,
            SuiteKemConstructionIdentifier::C12Mp,
            SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
            SuiteProofConstructionIdentifier::Lnp22Ve,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            DeliveryProofChainingMode::OneStepUnchainedEn,
            DeliveryProofSoundnessMode::QromExactLnp22ZeroOuterRepetition,
            true,
            false,
            None,
            None,
            None,
            false,
        ),
        (
            DeliveryProofIdentifier::Lnp22VeCat3,
            AlgebraicCapabilityChoice::ModuleLweCat3,
            EnvelopeAlgebraIdentifier::ModuleLweCat3,
            DeliveryStatementVersion::UnchainedLnp22,
            SuiteKemConstructionIdentifier::C12Mp,
            SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
            SuiteProofConstructionIdentifier::Lnp22Ve,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            DeliveryProofChainingMode::OneStepUnchainedEn,
            DeliveryProofSoundnessMode::QromExactLnp22ZeroOuterRepetition,
            true,
            false,
            None,
            None,
            None,
            false,
        ),
        (
            DeliveryProofIdentifier::DualLnp22SchnorrBls12_381,
            AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            DeliveryStatementVersion::AlternativeDConjunctive,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal,
            SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context,
            DeliveryProofSoundnessMode::ConjunctiveQromLnp22AndRomSchnorr,
            true,
            true,
            Some(SuiteHashToScalarIdentifier::CShake256Wide),
            Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537),
            Some(EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient),
            true,
        ),
        (
            DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            AlgebraicCapabilityChoice::Bls12_381,
            EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            DeliveryStatementVersion::ChainedSchnorr,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            SuiteProofConstructionIdentifier::SchnorrFs,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer,
            DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr,
            false,
            true,
            Some(SuiteHashToScalarIdentifier::Keccak256),
            Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537),
            Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
            true,
        ),
        (
            DeliveryProofIdentifier::SchnorrBls12_381Halo2curves,
            AlgebraicCapabilityChoice::Bls12_381,
            EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            DeliveryStatementVersion::ChainedSchnorr,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            SuiteProofConstructionIdentifier::SchnorrFs,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer,
            DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr,
            false,
            true,
            Some(SuiteHashToScalarIdentifier::Keccak256),
            Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537),
            Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
            true,
        ),
        (
            DeliveryProofIdentifier::SchnorrBn254Arkworks,
            AlgebraicCapabilityChoice::Bn254,
            EnvelopeAlgebraIdentifier::ElGamalBn254,
            DeliveryStatementVersion::ChainedSchnorr,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            SuiteProofConstructionIdentifier::SchnorrFs,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer,
            DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr,
            false,
            true,
            Some(SuiteHashToScalarIdentifier::Keccak256),
            Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197),
            Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
            true,
        ),
        (
            DeliveryProofIdentifier::SchnorrBn254Halo2curves,
            AlgebraicCapabilityChoice::Bn254,
            EnvelopeAlgebraIdentifier::ElGamalBn254,
            DeliveryStatementVersion::ChainedSchnorr,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            SuiteProofConstructionIdentifier::SchnorrFs,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer,
            DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr,
            false,
            true,
            Some(SuiteHashToScalarIdentifier::Keccak256),
            Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197),
            Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
            true,
        ),
    ];

    // Act
    for (
        member,
        expected_capability,
        expected_envelope_algebra,
        expected_version,
        expected_kem,
        expected_envelope_construction,
        expected_proof_construction,
        expected_compat_form,
        expected_chaining,
        expected_soundness,
        expected_lattice,
        expected_pairing,
        expected_hash_to_scalar,
        expected_target_group,
        expected_author_secret_form,
        expected_requires_secret,
    ) in cases
    {
        // Assert
        assert_eq!(
            member.capability_choice(),
            expected_capability,
            "{}",
            member.name()
        );
        assert_eq!(
            member.envelope_algebra(),
            expected_envelope_algebra,
            "{}",
            member.name()
        );
        assert_eq!(
            member.statement_version(),
            expected_version,
            "{}",
            member.name()
        );
        assert_eq!(member.kem_construction(), expected_kem, "{}", member.name());
        assert_eq!(
            member.envelope_construction(),
            expected_envelope_construction,
            "{}",
            member.name()
        );
        assert_eq!(
            member.proof_construction(),
            expected_proof_construction,
            "{}",
            member.name()
        );
        assert_eq!(
            member.compatibility_statement_form(),
            expected_compat_form,
            "{}",
            member.name()
        );
        assert_eq!(
            member.chaining_mode(),
            expected_chaining,
            "{}",
            member.name()
        );
        assert_eq!(
            member.soundness_mode(),
            expected_soundness,
            "{}",
            member.name()
        );
        assert_eq!(
            member.uses_lattice_prover(),
            expected_lattice,
            "{}",
            member.name()
        );
        assert_eq!(
            member.uses_pairing_prover(),
            expected_pairing,
            "{}",
            member.name()
        );
        assert_eq!(
            member.hash_to_scalar(),
            expected_hash_to_scalar,
            "{}",
            member.name()
        );
        assert_eq!(
            member.target_group_encoding(),
            expected_target_group,
            "{}",
            member.name()
        );
        assert_eq!(
            member.author_secret_key_form_on_transfer(),
            expected_author_secret_form,
            "{}",
            member.name()
        );
        assert_eq!(
            member.requires_author_envelope_secret_on_transfer(),
            expected_requires_secret,
            "{}",
            member.name()
        );
    }
} // delivery_proof_identifier_projects_algebra_constructions_collaborators_and_transfer_secrets
