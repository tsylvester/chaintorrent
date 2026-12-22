//! Unit tests for member, collaborator, release-compatibility, and verifier-form admission refusals in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{
    ClaimLineageFormConstructorParamsOverrides, ClaimLineageMode, DeliveryStageFormDescriptor,
    DeliveryStageIdentifier, DeliveryStageInnerFamilyRole, DeliveryStageInputSlot,
    DeliveryStageMemberDeclarationConstructorParamsOverrides, DeliveryStageOperationKind,
    DeliveryStageOutputInheritanceOverrides, DeliveryStageOutputSlot, DeliveryStageSlotRelation,
    MintDeliveryFormConstructorParamsOverrides, build_archive_envelope_pickup_form,
    build_claim_lineage_form, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration, build_delivery_stage_output_inheritance,
    build_mint_delivery_form,
};

use super::admit_delivery_stage_composition;
use super::interface_error::DeliveryStageCompositionRefusal;
use super::mock::{
    DeliveryStageInputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: IC-05, BRANCH-ADMIT-UNACCEPTED-FORM
/// Contract: admit_delivery_stage_composition refuses any DeliveryStageFormDescriptor absent from declaration.accepted_forms() ahead of collaborator, release, finality, and slot checks.
/// Arrange: default member declaration and plan params selecting an unaccepted Cat3 Mint form with mismatched roles and empty inputs.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm { member_id, form }).
#[test]
fn admit_refuses_unaccepted_delivery_form_ahead_of_later_checks() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let unaccepted = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(
        MintDeliveryFormConstructorParamsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset),
            ..Default::default()
        },
    ));
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        selected_form: Some(unaccepted),
        wired_inner_family_roles: Some(BTreeSet::new()),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
        slots: Some(BTreeMap::new()),
    });

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm {
            member_id: DeliveryStageIdentifier::SettlementDelivery,
            form: unaccepted,
        })
    );
} // admit_refuses_unaccepted_delivery_form_ahead_of_later_checks

/// Covers: IC-05, BRANCH-ADMIT-COLLABORATOR-SET-MISMATCH
/// Contract: admit_delivery_stage_composition refuses when wired_inner_family_roles disagrees with declaration.inner_family_roles().
/// Arrange: default declaration and plan params omitting IdempotencyCustody from wired_inner_family_roles.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::CollaboratorSetMismatch { declared_roles, wired_roles }).
#[test]
fn admit_refuses_collaborator_set_mismatch() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let mut wired = BTreeSet::from(DeliveryStageInnerFamilyRole::ALL);
    wired.remove(&DeliveryStageInnerFamilyRole::IdempotencyCustody);
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        wired_inner_family_roles: Some(wired.clone()),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::CollaboratorSetMismatch {
            declared_roles: declaration.inner_family_roles().clone(),
            wired_roles: wired,
        })
    );
} // admit_refuses_collaborator_set_mismatch

/// Covers: IC-05, BRANCH-ADMIT-RELEASE-FORM-NOT-ADMITTED
/// Contract: admit_delivery_stage_composition refuses a release compatibility-set form absent from declaration.admitted_release_forms().
/// Arrange: declaration admitting only PostQuantumOnly and plan params requesting DualStage.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::ReleaseFormNotAdmitted { release_form: DualStage }).
#[test]
fn admit_refuses_release_form_not_admitted_by_member() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            admitted_release_forms: Some(BTreeSet::from([
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ])),
            ..Default::default()
        },
    );
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::ReleaseFormNotAdmitted {
            release_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
        })
    );
} // admit_refuses_release_form_not_admitted_by_member

/// Covers: IC-05, BRANCH-ADMIT-COMPATIBILITY-STATEMENT-MISMATCH
/// Contract: admit_delivery_stage_composition refuses when compatibility_statement_form disagrees with CompatibilityStatementFormDescriptor::from_capability_choice(selected_form).
/// Arrange: default PurePostQuantumLattice Mint form paired with HybridDualCombiner compatibility_statement_form.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::CompatibilityStatementFormMismatch { expected_form: PurePostQuantumLattice, actual_form: HybridDualCombiner }).
#[test]
fn admit_refuses_compatibility_statement_form_mismatch() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
        ),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            }
        )
    );
} // admit_refuses_compatibility_statement_form_mismatch

/// Covers: IC-05, BRANCH-ADMIT-RELEASE-DISALLOWS-SUITE
/// Contract: PostQuantumOnly refuses classical statement forms, classical ClaimLineage source suites paired with hybrid/PQ claimants ahead of the Evm check, and Evm chain forms.
/// Arrange: table of three named PostQuantumOnly cases built directly via build_* builders: classical Evm Mint, Evm ClaimLineage(SidecarAddition) with classical source and HybridDualCombiner claimant, and Evm AlternativeD Mint.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row returns ReleaseFormDisallowsCompatibilityStatement with its expected statement_form and chain_forms.
#[test]
fn admit_refuses_release_form_disallowing_statement_source_or_evm_chain() {
    // Arrange
    let classical_mint = build_mint_delivery_form(MintDeliveryFormConstructorParamsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        ..Default::default()
    });
    let mixed_claim = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::SidecarAddition),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        claim_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        source_parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
        claimant_parameter_set_form: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let evm_hybrid_mint = build_mint_delivery_form(MintDeliveryFormConstructorParamsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        ..Default::default()
    });
    let mint_inputs_set = BTreeSet::from([
        DeliveryStageInputSlot::DeploymentHashCard,
        DeliveryStageInputSlot::ParameterSet,
        DeliveryStageInputSlot::IssuanceSecret,
        DeliveryStageInputSlot::ReissueWitness,
        DeliveryStageInputSlot::RecipientEnvelopeKey,
        DeliveryStageInputSlot::WrapCoins,
        DeliveryStageInputSlot::DeliveryStatement,
        DeliveryStageInputSlot::SignedIntent,
        DeliveryStageInputSlot::PaymentAsset,
    ]);
    let mint_outputs_set = BTreeSet::from([
        DeliveryStageOutputSlot::DeliveredEnvelope,
        DeliveryStageOutputSlot::DeliveryStatement,
        DeliveryStageOutputSlot::DeliveryProof,
        DeliveryStageOutputSlot::SettledInterval,
        DeliveryStageOutputSlot::SettledPaymentAsset,
    ]);
    let cases = [
        (
            "classical_evm_mint_under_pq_only",
            "BRANCH-ADMIT-RELEASE-DISALLOWS-SUITE",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([DeliveryStageFormDescriptor::Mint(
                        classical_mint,
                    )])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        mint_inputs_set.clone(),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        mint_outputs_set.clone(),
                    )])),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::Mint(classical_mint)),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(classical_mint.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(Default::default()),
            DeliveryStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        ),
        (
            "classical_claim_source_with_hybrid_claimant_under_pq_only",
            "BRANCH-ADMIT-RELEASE-DISALLOWS-SUITE",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ClaimLineage(mixed_claim),
                    ])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        BTreeSet::from([
                            DeliveryStageInputSlot::DeploymentHashCard,
                            DeliveryStageInputSlot::ParameterSet,
                            DeliveryStageInputSlot::SignedIntent,
                            DeliveryStageInputSlot::ClaimVoucher,
                            DeliveryStageInputSlot::SidecarMerkleRoot,
                        ]),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        BTreeSet::from([DeliveryStageOutputSlot::ClaimSidecarRoot]),
                    )])),
                    output_inheritances: Some(BTreeSet::from([
                        build_delivery_stage_output_inheritance(
                            DeliveryStageOutputInheritanceOverrides {
                                output_slot: Some(DeliveryStageOutputSlot::ClaimSidecarRoot),
                                source_input_slot: Some(DeliveryStageInputSlot::SignedIntent),
                                relation: Some(
                                    DeliveryStageSlotRelation::SignedIntentBindsChainAndReplayMode,
                                ),
                            },
                        ),
                    ])),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(mixed_claim)),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::HybridDualCombiner,
                ),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(Default::default()),
            DeliveryStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        ),
        (
            "evm_hybrid_mint_under_pq_only",
            "BRANCH-ADMIT-RELEASE-DISALLOWS-SUITE",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([DeliveryStageFormDescriptor::Mint(
                        evm_hybrid_mint,
                    )])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        mint_inputs_set,
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        mint_outputs_set,
                    )])),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::Mint(evm_hybrid_mint)),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::HybridDualCombiner,
                ),
                expected_verifier_form: Some(Some(evm_hybrid_mint.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(Default::default()),
            DeliveryStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, branch_tag, declaration, params, inputs, expected)| {
                (
                    case_name,
                    branch_tag,
                    admit_delivery_stage_composition(&declaration, params, inputs),
                    expected,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in outcomes {
        assert_eq!(actual, Err(expected), "{case_name} ({branch_tag})");
    }
} // admit_refuses_release_form_disallowing_statement_source_or_evm_chain

/// Covers: CD-03, BRANCH-ADMIT-VERIFIER-FORM-MISSING
/// Contract: admit_delivery_stage_composition refuses proof-bearing delivery stages when expected_verifier_form is None.
/// Arrange: default Mint declaration and inputs with expected_verifier_form overridden to None.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::MissingVerifierForm { operation_kind: Mint, expected_verifier_form: Lnp22VeCat5RegimeB }).
#[test]
fn admit_refuses_missing_verifier_form_on_proof_bearing_stage() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        expected_verifier_form: Some(None),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::MissingVerifierForm {
            operation_kind: DeliveryStageOperationKind::Mint,
            expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        })
    );
} // admit_refuses_missing_verifier_form_on_proof_bearing_stage

/// Covers: CD-03, CD-04, CD-06, BRANCH-ADMIT-VERIFIER-FORM-UNEXPECTED
/// Contract: admit_delivery_stage_composition refuses an expected_verifier_form binding on non-proof operations such as ArchiveEnvelopePickup.
/// Arrange: default member declaration with plan params selecting default ArchiveEnvelopePickup and expected_verifier_form = Some(Lnp22VeCat5RegimeB).
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::UnexpectedVerifierForm { operation_kind: ArchiveEnvelopePickup, unexpected_verifier_form: Lnp22VeCat5RegimeB }).
#[test]
fn admit_refuses_unexpected_verifier_form_on_non_proof_stage() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        selected_form: Some(DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
            build_archive_envelope_pickup_form(Default::default()),
        )),
        expected_verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::UnexpectedVerifierForm {
            operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
            unexpected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        })
    );
} // admit_refuses_unexpected_verifier_form_on_non_proof_stage

/// Covers: CD-03, BRANCH-ADMIT-VERIFIER-FORM-MISMATCH
/// Contract: admit_delivery_stage_composition refuses a proof-bearing delivery stage when expected_verifier_form disagrees with selected_form.verifier_form().
/// Arrange: default Mint declaration and inputs with expected_verifier_form overridden to Some(Lnp22VeCat5RegimeA).
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::VerifierFormMismatch { operation_kind: Mint, expected_verifier_form: Lnp22VeCat5RegimeB, actual_verifier_form: Lnp22VeCat5RegimeA }).
#[test]
fn admit_refuses_mismatched_verifier_form() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        expected_verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeA)),
        ..Default::default()
    });
    let inputs = build_delivery_stage_input_forms(Default::default());

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageCompositionRefusal::VerifierFormMismatch {
            operation_kind: DeliveryStageOperationKind::Mint,
            expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            actual_verifier_form: VerifierForm::Lnp22VeCat5RegimeA,
        })
    );
} // admit_refuses_mismatched_verifier_form
