//! Unit tests for canonical closed-set `PartialOrd` and `Ord` ordering (`BRANCH-CLOSED-SET-ORDER`).

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;

use super::{
    DeliveryProofAuthorSecretSlotExpectationOverrides, DeliveryProofChainingMode,
    DeliveryProofCollaboratorExpectationOverrides, DeliveryProofCollaboratorRole,
    DeliveryProofCrashRepetitionPolicy, DeliveryProofCrossSlotConstraintOverrides,
    DeliveryProofCrossSlotRelation, DeliveryProofDeclarationDomain, DeliveryProofFinalityPosture,
    DeliveryProofIdentifier, DeliveryProofInheritedProperty, DeliveryProofInputFormSetOverrides,
    DeliveryProofInputSlot, DeliveryProofIntervalSlotFormsOverrides,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofMemberDeclarationParamsOverrides,
    DeliveryProofOperationKind, DeliveryProofOutputForm, DeliveryProofOutputInheritanceOverrides,
    DeliveryProofSlotProfileOverrides, DeliveryProofSoundnessMode,
    DeliveryProofStagePlanParamsOverrides, DeliveryProofWitnessSlotExpectationOverrides,
    DeliveryProofWrapCoinsSlotExpectationOverrides, Lnp22QromSoundnessProfileOverrides,
    Lnp22QromSoundnessProfileParamsOverrides, build_delivery_proof_author_secret_slot_expectation,
    build_delivery_proof_collaborator_expectation, build_delivery_proof_cross_slot_constraint,
    build_delivery_proof_input_form_set, build_delivery_proof_interval_slot_forms,
    build_delivery_proof_member_declaration, build_delivery_proof_member_declaration_params,
    build_delivery_proof_output_inheritance, build_delivery_proof_slot_profile,
    build_delivery_proof_stage_plan_params, build_delivery_proof_witness_slot_expectation,
    build_delivery_proof_wrap_coins_slot_expectation, build_lnp22_qrom_soundness_profile,
    build_lnp22_qrom_soundness_profile_params,
};

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(all: &[T], code_fn: fn(T) -> u8) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "{:?} must be < {:?}", pair[0], pair[1]);
        assert!(
            code_fn(pair[0]) < code_fn(pair[1]),
            "wire_code({:?}) must be < wire_code({:?})",
            pair[0],
            pair[1]
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().rev().collect();
    let ordered_vec: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered_vec.as_slice(), all);
}

/// Covers: CR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: derived PartialOrd and Ord order every closed declaration identifier enum in strictly ascending ALL and wire_code order, and order parameterized output forms, slot expectations, constraints, plan params, profiles, and declarations deterministically by variant and declared field order.
/// Arrange: ALL arrays for all eleven identifier enums plus pairs differing in variant or single fields across DeliveryProofOutputForm and all owned declaration structs.
/// Act: compare adjacent ALL elements, collect reversed slices into BTreeSet, and compare single-field struct/variant pairs under Ord.
/// Assert: every ALL slice and wire_code sequence is strictly ascending, BTreeSet iteration reproduces ALL, and every parameterized struct and DeliveryProofOutputForm orders strictly by variant and declared field order.
#[test]
fn closed_set_identifiers_and_ordered_declaration_records_obey_canonical_ord() {
    // Arrange
    let emitted_low = DeliveryProofOutputForm::EmittedDeliveryProof {
        proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    let emitted_high = DeliveryProofOutputForm::EmittedDeliveryProof {
        proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };
    let verified_form = DeliveryProofOutputForm::VerifiedDelivery {
        statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };

    let soundness_params_low = build_lnp22_qrom_soundness_profile_params(Default::default());
    let soundness_params_high =
        build_lnp22_qrom_soundness_profile_params(Lnp22QromSoundnessProfileParamsOverrides {
            outer_parallel_repetitions: Some(1_u8),
            ..Default::default()
        });
    let soundness_low = build_lnp22_qrom_soundness_profile(Default::default());
    let soundness_high = build_lnp22_qrom_soundness_profile(Lnp22QromSoundnessProfileOverrides {
        outer_parallel_repetitions: Some(1_u8),
        ..Default::default()
    });
    let interval_low = build_delivery_proof_interval_slot_forms(Default::default());
    let interval_high =
        build_delivery_proof_interval_slot_forms(DeliveryProofIntervalSlotFormsOverrides {
            new_interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            ..Default::default()
        });
    let witness_low = build_delivery_proof_witness_slot_expectation(
        DeliveryProofWitnessSlotExpectationOverrides {
            max_encoded_bytes: Some(200),
            ..Default::default()
        },
    );
    let witness_high = build_delivery_proof_witness_slot_expectation(
        DeliveryProofWitnessSlotExpectationOverrides {
            max_encoded_bytes: Some(201),
            ..Default::default()
        },
    );
    let coins_low = build_delivery_proof_wrap_coins_slot_expectation(
        DeliveryProofWrapCoinsSlotExpectationOverrides {
            max_encoded_bytes: Some(192),
            ..Default::default()
        },
    );
    let coins_high = build_delivery_proof_wrap_coins_slot_expectation(
        DeliveryProofWrapCoinsSlotExpectationOverrides {
            max_encoded_bytes: Some(193),
            ..Default::default()
        },
    );
    let secret_low = build_delivery_proof_author_secret_slot_expectation(
        DeliveryProofAuthorSecretSlotExpectationOverrides {
            max_encoded_bytes: Some(160),
            ..Default::default()
        },
    );
    let secret_high = build_delivery_proof_author_secret_slot_expectation(
        DeliveryProofAuthorSecretSlotExpectationOverrides {
            max_encoded_bytes: Some(161),
            ..Default::default()
        },
    );
    let constraint_low = build_delivery_proof_cross_slot_constraint(Default::default());
    let constraint_high =
        build_delivery_proof_cross_slot_constraint(DeliveryProofCrossSlotConstraintOverrides {
            relation: Some(DeliveryProofCrossSlotRelation::StatementAndProofBinding),
            ..Default::default()
        });
    let collab_low = build_delivery_proof_collaborator_expectation(
        DeliveryProofCollaboratorExpectationOverrides {
            required_for_operation: Some(false),
            ..Default::default()
        },
    );
    let collab_high = build_delivery_proof_collaborator_expectation(
        DeliveryProofCollaboratorExpectationOverrides {
            required_for_operation: Some(true),
            ..Default::default()
        },
    );
    let plan_low = build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
        operation: Some(DeliveryProofOperationKind::ProveMint),
        ..Default::default()
    });
    let plan_high = build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
        operation: Some(DeliveryProofOperationKind::Verify),
        ..Default::default()
    });
    let input_set_low = build_delivery_proof_input_form_set(Default::default());
    let input_set_high = build_delivery_proof_input_form_set(DeliveryProofInputFormSetOverrides {
        delivery_proof_form: Some(Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB)),
        ..Default::default()
    });
    let inherit_low = build_delivery_proof_output_inheritance(Default::default());
    let inherit_high =
        build_delivery_proof_output_inheritance(DeliveryProofOutputInheritanceOverrides {
            property: Some(DeliveryProofInheritedProperty::SharedT3ContextPresence),
            ..Default::default()
        });
    let profile_low = build_delivery_proof_slot_profile(Default::default());
    let profile_high = build_delivery_proof_slot_profile(DeliveryProofSlotProfileOverrides {
        member_identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
        ..Default::default()
    });
    let decl_params_low = build_delivery_proof_member_declaration_params(Default::default());
    let decl_params_high = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
            ..Default::default()
        },
    );
    let decl_low = build_delivery_proof_member_declaration(Default::default());
    let decl_high =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
            ..Default::default()
        });

    // Act
    // Assert
    assert_strictly_ascending_all(
        &DeliveryProofDeclarationDomain::ALL,
        DeliveryProofDeclarationDomain::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofIdentifier::ALL,
        DeliveryProofIdentifier::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofOperationKind::ALL,
        DeliveryProofOperationKind::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofChainingMode::ALL,
        DeliveryProofChainingMode::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofSoundnessMode::ALL,
        DeliveryProofSoundnessMode::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofFinalityPosture::ALL,
        DeliveryProofFinalityPosture::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofCrashRepetitionPolicy::ALL,
        DeliveryProofCrashRepetitionPolicy::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofInputSlot::ALL,
        DeliveryProofInputSlot::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofCrossSlotRelation::ALL,
        DeliveryProofCrossSlotRelation::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofInheritedProperty::ALL,
        DeliveryProofInheritedProperty::wire_code,
    );
    assert_strictly_ascending_all(
        &DeliveryProofCollaboratorRole::ALL,
        DeliveryProofCollaboratorRole::wire_code,
    );

    assert!(emitted_low < emitted_high);
    assert!(emitted_high < verified_form);
    assert!(soundness_params_low < soundness_params_high);
    assert!(soundness_low < soundness_high);
    assert!(interval_low < interval_high);
    assert!(witness_low < witness_high);
    assert!(coins_low < coins_high);
    assert!(secret_low < secret_high);
    assert!(constraint_low < constraint_high);
    assert!(collab_low < collab_high);
    assert!(plan_low < plan_high);
    assert!(input_set_low < input_set_high);
    assert!(inherit_low < inherit_high);
    assert!(profile_low < profile_high);
    assert!(decl_params_low < decl_params_high);
    assert!(decl_low < decl_high);
} // closed_set_identifiers_and_ordered_declaration_records_obey_canonical_ord
