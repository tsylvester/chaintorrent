//! Unit tests for `DeliveryProofMemberDeclaration`, slot-expectation wrapper descriptors, `resolve_slot_profile`, seeded `proptest` generators, and `DeliveryProofDeclarationError`.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, EnvelopeAlgebraIdentifier, WrapCoinsFormDescriptor,
};

use super::{
    DeliveryProofAuthorSecretSlotExpectationOverrides, DeliveryProofCrashRepetitionPolicy,
    DeliveryProofDeclarationError, DeliveryProofFinalityPosture, DeliveryProofIdentifier,
    DeliveryProofInputSlot, DeliveryProofIntervalSlotForms, DeliveryProofMemberDeclaration,
    DeliveryProofMemberDeclarationParamsOverrides, DeliveryProofOperationKind,
    DeliveryProofWitnessSlotExpectationOverrides, DeliveryProofWrapCoinsSlotExpectationOverrides,
    build_delivery_proof_author_secret_slot_expectation,
    build_delivery_proof_member_declaration_params, build_delivery_proof_witness_slot_expectation,
    build_delivery_proof_wrap_coins_slot_expectation, build_lnp22_qrom_soundness_profile,
};

/// Covers: CD-01, CD-02, CR-09, S32, X31, BRANCH-DECLARATION-SOUNDNESS-PROFILE-PRESENCE-MISMATCH, BRANCH-DECLARATION-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED, BRANCH-DECLARATION-EMPTY-ADMITTED-FORMS-REFUSED, BRANCH-DECLARATION-ALGEBRA-OR-CONSTRUCTION-MISMATCH, BRANCH-DECLARATION-PAIRING-COLLABORATOR-MISMATCH
/// Contract: DeliveryProofMemberDeclaration::try_new refuses missing or unexpected LNP22 soundness profiles, pairwise non-recipient envelope algebras, empty admitted slot sets, capability or construction/form mismatches, and pairing collaborator mismatches.
/// Arrange: overridden DeliveryProofMemberDeclarationParams cases violating each invariant one at a time.
/// Act: invoke DeliveryProofMemberDeclaration::try_new on every invalid parameter record.
/// Assert: each case returns its exact typed DeliveryProofDeclarationError variant.
#[test]
fn member_declaration_try_new_refuses_soundness_algebra_empty_set_construction_and_collaborator_violations()
 {
    // Arrange
    let missing_soundness = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            lnp22_soundness_profile: Some(None),
            ..Default::default()
        },
    );
    let unexpected_soundness = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
            lnp22_soundness_profile: Some(Some(build_lnp22_qrom_soundness_profile(
                Default::default(),
            ))),
            ..Default::default()
        },
    );
    let pairwise_algebra = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
            ..Default::default()
        },
    );
    let empty_verifiers = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            admitted_verifier_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_credentials = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            admitted_credential_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_proofs = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            admitted_proof_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_mint_witnesses = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            admitted_mint_witness_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_wrap_coins = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            admitted_wrap_coins_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let capability_mismatch = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            capability_choice: Some(AlgebraicCapabilityChoice::ModuleLweCat3),
            ..Default::default()
        },
    );
    let construction_mismatch = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            proof_construction: Some(SuiteProofConstructionIdentifier::SchnorrFs),
            ..Default::default()
        },
    );
    let cat3_form_on_cat5 = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            admitted_verifier_forms: Some(BTreeSet::from([VerifierForm::Lnp22VeCat3RegimeB])),
            ..Default::default()
        },
    );
    let chain_pq_on_classical = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBn254Arkworks),
            admitted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            ..Default::default()
        },
    );
    let pure_pq_with_hash_to_scalar = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            hash_to_scalar: Some(Some(SuiteHashToScalarIdentifier::CShake256Wide)),
            ..Default::default()
        },
    );
    let hybrid_with_keccak = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
            hash_to_scalar: Some(Some(SuiteHashToScalarIdentifier::Keccak256)),
            ..Default::default()
        },
    );
    let bls_with_bn254_target = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Halo2curves),
            target_group_encoding: Some(Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197)),
            ..Default::default()
        },
    );

    // Act
    // Assert
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(missing_soundness),
        Err(
            DeliveryProofDeclarationError::MissingLnp22SoundnessProfile {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            }
        )
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(unexpected_soundness),
        Err(
            DeliveryProofDeclarationError::UnexpectedLnp22SoundnessProfile {
                identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            }
        )
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(pairwise_algebra),
        Err(DeliveryProofDeclarationError::NonRecipientEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        })
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(empty_verifiers),
        Err(DeliveryProofDeclarationError::EmptyAdmittedFormSet {
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            slot: DeliveryProofInputSlot::DeliveryStatement,
        })
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(empty_credentials),
        Err(DeliveryProofDeclarationError::EmptyAdmittedFormSet {
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            slot: DeliveryProofInputSlot::ParameterSet,
        })
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(empty_proofs),
        Err(DeliveryProofDeclarationError::EmptyAdmittedFormSet {
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            slot: DeliveryProofInputSlot::DeliveryProof,
        })
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(empty_mint_witnesses),
        Err(DeliveryProofDeclarationError::EmptyAdmittedFormSet {
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            slot: DeliveryProofInputSlot::SingleUseWitness,
        })
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(empty_wrap_coins),
        Err(DeliveryProofDeclarationError::EmptyAdmittedFormSet {
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            slot: DeliveryProofInputSlot::SingleUseWrapCoins,
        })
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(capability_mismatch),
        Err(
            DeliveryProofDeclarationError::DeclarationCapabilityMismatch {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                expected_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_choice: AlgebraicCapabilityChoice::ModuleLweCat3,
            }
        )
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(construction_mismatch),
        Err(
            DeliveryProofDeclarationError::DeclarationConstructionMismatch {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            }
        )
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(cat3_form_on_cat5),
        Err(
            DeliveryProofDeclarationError::DeclarationConstructionMismatch {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            }
        )
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(chain_pq_on_classical),
        Err(
            DeliveryProofDeclarationError::DeclarationConstructionMismatch {
                identifier: DeliveryProofIdentifier::SchnorrBn254Arkworks,
            }
        )
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(pure_pq_with_hash_to_scalar),
        Err(
            DeliveryProofDeclarationError::DeclarationCollaboratorMismatch {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            }
        )
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(hybrid_with_keccak),
        Err(
            DeliveryProofDeclarationError::DeclarationCollaboratorMismatch {
                identifier: DeliveryProofIdentifier::DualLnp22SchnorrBls12_381,
            }
        )
    );
    assert_eq!(
        DeliveryProofMemberDeclaration::try_new(bls_with_bn254_target),
        Err(
            DeliveryProofDeclarationError::DeclarationCollaboratorMismatch {
                identifier: DeliveryProofIdentifier::SchnorrBls12_381Halo2curves,
            }
        )
    );
} // member_declaration_try_new_refuses_soundness_algebra_empty_set_construction_and_collaborator_violations

/// Covers: CD-01, CD-02, CR-09, S32, X31, BRANCH-DECLARATION-VALID, BRANCH-IDENTIFIER-CANONICAL-DECLARATION, BRANCH-DECLARATION-FORM-MEMBERSHIP-ADMITTED, BRANCH-DECLARATION-FORM-MEMBERSHIP-REFUSED, BRANCH-DECLARATION-INTERVAL-AND-WRAPPER-DESCRIPTOR-PROJECTIONS
/// Contract: every DeliveryProofIdentifier::declaration_params record passes try_new with non-irreversible finality posture, accurate form-membership predicates, per-purpose interval mappings, and scoped/unscoped wrapper form projections.
/// Arrange: all seven DeliveryProofIdentifier members plus asset, entitlement, and pairwise wrap-coins slot expectations.
/// Act: construct canonical declarations, query getters and admits_* predicates, and evaluate interval_forms_for_purpose, expected_single_use_form, and expected_secret_form.
/// Assert: all seven declarations succeed with exact getters, non-irreversible posture, Cat5/Cat3/ChainPq isolation, per-purpose interval descriptors, and exact SingleUseFormDescriptor / SecretFormDescriptor projections.
#[test]
fn canonical_member_declarations_project_getters_form_membership_intervals_and_wrapper_descriptors()
{
    // Arrange
    let cat5_decl = DeliveryProofMemberDeclaration::try_new(
        DeliveryProofIdentifier::Lnp22VeCat5
            .declaration_params()
            .expect("cat5 declaration_params"),
    )
    .expect("cat5 declaration");
    let classical_decl = DeliveryProofMemberDeclaration::try_new(
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
            .declaration_params()
            .expect("bls declaration_params"),
    )
    .expect("bls declaration");
    let asset_witness = build_delivery_proof_witness_slot_expectation(Default::default());
    let entitlement_witness = build_delivery_proof_witness_slot_expectation(
        DeliveryProofWitnessSlotExpectationOverrides {
            witness_form: Some(ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint),
            ..Default::default()
        },
    );
    let pairwise_coins = build_delivery_proof_wrap_coins_slot_expectation(
        DeliveryProofWrapCoinsSlotExpectationOverrides {
            wrap_coins_form: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            ..Default::default()
        },
    );
    let author_secret = build_delivery_proof_author_secret_slot_expectation(
        DeliveryProofAuthorSecretSlotExpectationOverrides::default(),
    );

    // Act
    for member in DeliveryProofIdentifier::ALL {
        let params = member
            .declaration_params()
            .expect("canonical declaration_params");
        let decl = DeliveryProofMemberDeclaration::try_new(params).expect("canonical try_new");
        // Assert
        assert_eq!(decl.identifier(), member);
        assert_eq!(decl.capability_choice(), member.capability_choice());
        assert_eq!(decl.envelope_algebra(), member.envelope_algebra());
        assert_eq!(decl.statement_version(), member.statement_version());
        assert_eq!(decl.kem_construction(), member.kem_construction());
        assert_eq!(decl.envelope_construction(), member.envelope_construction());
        assert_eq!(decl.proof_construction(), member.proof_construction());
        assert_eq!(
            decl.compatibility_statement_form(),
            member.compatibility_statement_form()
        );
        assert_eq!(decl.chaining_mode(), member.chaining_mode());
        assert_eq!(decl.soundness_mode(), member.soundness_mode());
        assert_eq!(
            decl.lnp22_soundness_profile().is_some(),
            member.uses_lattice_prover()
        );
        assert_eq!(decl.hash_to_scalar(), member.hash_to_scalar());
        assert_eq!(decl.target_group_encoding(), member.target_group_encoding());
        assert_eq!(
            decl.author_secret_key_form_on_transfer(),
            member.author_secret_key_form_on_transfer()
        );
        assert!(!decl.admitted_parameter_set_forms().is_empty());
        assert!(!decl.admitted_statement_forms().is_empty());
        assert!(!decl.admitted_proof_forms().is_empty());
        assert!(!decl.admitted_mint_witness_forms().is_empty());
        assert!(!decl.admitted_transfer_witness_forms().is_empty());
        assert!(!decl.admitted_wrap_coins_forms().is_empty());
        assert!(!decl.admitted_principal_forms().is_empty());
        assert!(!decl.admitted_entitlement_forms().is_empty());
        assert_eq!(
            decl.finality_posture(),
            DeliveryProofFinalityPosture::NoIrreversibleEffect
        );
        assert!(!decl.performs_irreversible_effect());
        assert!(decl.can_raise_post_admission_refusal());
        assert!(!decl.refusal_can_follow_own_effect());
        assert!(decl.requires_entropy_for_operation(DeliveryProofOperationKind::ProveMint));
        assert!(!decl.requires_entropy_for_operation(DeliveryProofOperationKind::Verify));
        assert_eq!(
            decl.crash_repetition_for_operation(DeliveryProofOperationKind::ProveTransfer),
            DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
        );
        assert_eq!(
            decl.crash_repetition_for_operation(DeliveryProofOperationKind::Verify),
            DeliveryProofCrashRepetitionPolicy::SafeStatelessReplay
        );
    }

    assert!(cat5_decl.admits_verifier_form(VerifierForm::Lnp22VeCat5RegimeB));
    assert!(!cat5_decl.admits_verifier_form(VerifierForm::Lnp22VeCat3RegimeB));
    assert!(cat5_decl.admits_credential_form(CredentialForm::C12MpCat5Asset));
    assert!(!cat5_decl.admits_credential_form(CredentialForm::C12MpCat3Asset));
    assert!(cat5_decl.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));
    assert!(classical_decl.admits_chain_forms(SuiteChainFormsIdentifier::Evm));
    assert!(!classical_decl.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));
    assert_eq!(
        cat5_decl.admitted_parameter_set_forms(),
        &BTreeSet::from([ParameterSetFormDescriptor::C12MpCat5Asset])
    );
    assert_eq!(
        cat5_decl.admitted_principal_forms(),
        &BTreeSet::from([
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ])
    );
    assert_eq!(
        classical_decl.admitted_entitlement_forms(),
        &BTreeSet::from([EntitlementIdFormDescriptor::EvmUint256])
    );

    assert_eq!(
        cat5_decl.interval_forms_for_purpose(DeliveryPurpose::Mint),
        DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
        }
    );
    assert_eq!(
        cat5_decl.interval_forms_for_purpose(DeliveryPurpose::Grant),
        DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
            new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
        }
    );
    assert_eq!(
        cat5_decl.interval_forms_for_purpose(DeliveryPurpose::Resale),
        DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
            new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        }
    );
    assert_eq!(
        cat5_decl.interval_forms_for_purpose(DeliveryPurpose::Replacement),
        DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
            new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        }
    );

    assert_eq!(
        asset_witness.expected_single_use_form(4096),
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 4096,
            },
        }
    );
    assert_eq!(
        entitlement_witness.expected_single_use_form(8192),
        SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 8192,
            },
        }
    );
    assert_eq!(
        pairwise_coins.expected_single_use_form(129),
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 129,
            },
        }
    );
    assert_eq!(
        author_secret.expected_secret_form(ELGAMAL_SECRET_KEY_ENCODED_BYTES),
        SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: ELGAMAL_SECRET_KEY_ENCODED_BYTES,
        }
    );
} // canonical_member_declarations_project_getters_form_membership_intervals_and_wrapper_descriptors
