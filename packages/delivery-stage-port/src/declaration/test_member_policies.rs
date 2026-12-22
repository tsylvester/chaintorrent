//! Unit tests for [`DeliveryStageMemberDeclaration`] slot relations, output inheritances, per-operation finality, inner family roles, release forms, and query methods in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use super::interface::{
    DeliveryStageCrashRepetitionBehavior, DeliveryStageDeclarationError, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageInnerFamilyRole,
    DeliveryStageInputSlot, DeliveryStageMemberDeclaration, DeliveryStageOperationKind,
    DeliveryStageOutputSlot, DeliveryStageSlotRelation,
};
use super::mock::{
    DeliveryStageFinalityDeclarationConstructorParamsOverrides,
    DeliveryStageMemberDeclarationConstructorParamsOverrides,
    DeliveryStageOutputInheritanceOverrides, MintDeliveryFormConstructorParamsOverrides,
    ResaleTransferFormConstructorParamsOverrides, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration_constructor_params,
    build_delivery_stage_output_inheritance, build_mint_delivery_form, build_resale_transfer_form,
};

/// Covers: CD-02, CD-03, CD-04, CD-06, CD-08, LC-05, LC-11, BRANCH-MEMBER-DECL-MISSING-REQUIRED-RELATION
/// Contract: DeliveryStageMemberDeclaration::try_new refuses declarations omitting form-mandated cross-slot relations.
/// Arrange: default params omitting GrantRequiresAssetIdentityScope, plus a chained resale params omitting ChainedEnvelopeMatchesAuthorKey.
/// Act: call DeliveryStageMemberDeclaration::try_new on both.
/// Assert: returns MissingRequiredSlotRelation for each missing relation.
#[test]
fn member_declaration_refuses_missing_required_slot_relations() {
    // Arrange
    let mut missing_grant_rel =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_grant_rel
        .slot_relations
        .remove(&DeliveryStageSlotRelation::GrantRequiresAssetIdentityScope);

    let mut missing_chain_rel =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_chain_rel
        .accepted_forms
        .insert(DeliveryStageFormDescriptor::ResaleTransfer(
            build_resale_transfer_form(ResaleTransferFormConstructorParamsOverrides {
                statement_form: Some(
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                ),
                ..Default::default()
            }),
        ));
    let resale_in = missing_chain_rel
        .accepted_input_slots
        .get_mut(&DeliveryStageOperationKind::ResaleTransfer)
        .expect("resale inputs");
    resale_in.insert(DeliveryStageInputSlot::AuthorEnvelopeKey);
    resale_in.insert(DeliveryStageInputSlot::PreviousEnvelope);

    // Act
    let missing_grant_res = DeliveryStageMemberDeclaration::try_new(missing_grant_rel);
    let missing_chain_res = DeliveryStageMemberDeclaration::try_new(missing_chain_rel);

    // Assert
    assert_eq!(
        missing_grant_res,
        Err(DeliveryStageDeclarationError::MissingRequiredSlotRelation {
            relation: DeliveryStageSlotRelation::GrantRequiresAssetIdentityScope,
        })
    );
    assert_eq!(
        missing_chain_res,
        Err(DeliveryStageDeclarationError::MissingRequiredSlotRelation {
            relation: DeliveryStageSlotRelation::ChainedEnvelopeMatchesAuthorKey,
        })
    );
} // member_declaration_refuses_missing_required_slot_relations

/// Covers: CD-01, LC-11, BRANCH-MEMBER-DECL-OUTPUT-INHERITANCE-INVALID
/// Contract: DeliveryStageMemberDeclaration::try_new refuses empty output_inheritances, inheritances citing undeclared relations, and inheritances whose (source_input_slot, output_slot) pair never coexists in a declared operation.
/// Arrange: empty inheritances, undeclared-relation inheritance, and cross-operation dangling slot pair.
/// Act: call DeliveryStageMemberDeclaration::try_new on all three.
/// Assert: returns EmptyOutputInheritances and DanglingOutputInheritance { inheritance } respectively.
#[test]
fn member_declaration_refuses_empty_or_dangling_output_inheritances() {
    // Arrange
    let empty_inh = build_delivery_stage_member_declaration_constructor_params(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            output_inheritances: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let undeclared_rel_entry =
        build_delivery_stage_output_inheritance(DeliveryStageOutputInheritanceOverrides {
            relation: Some(DeliveryStageSlotRelation::ChainedEnvelopeMatchesAuthorKey),
            ..Default::default()
        });
    let undeclared_rel = build_delivery_stage_member_declaration_constructor_params(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            output_inheritances: Some(BTreeSet::from([undeclared_rel_entry])),
            ..Default::default()
        },
    );
    let dangling_pair_entry =
        build_delivery_stage_output_inheritance(DeliveryStageOutputInheritanceOverrides {
            output_slot: Some(DeliveryStageOutputSlot::ClaimSidecarRoot),
            source_input_slot: Some(DeliveryStageInputSlot::IssuanceSecret),
            relation: Some(DeliveryStageSlotRelation::ClaimVoucherMatchesClaimLineageSet),
        });
    let dangling_pair = build_delivery_stage_member_declaration_constructor_params(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            output_inheritances: Some(BTreeSet::from([dangling_pair_entry])),
            ..Default::default()
        },
    );

    // Act
    let empty_res = DeliveryStageMemberDeclaration::try_new(empty_inh);
    let undeclared_res = DeliveryStageMemberDeclaration::try_new(undeclared_rel);
    let dangling_res = DeliveryStageMemberDeclaration::try_new(dangling_pair);

    // Assert
    assert_eq!(
        empty_res,
        Err(DeliveryStageDeclarationError::EmptyOutputInheritances)
    );
    assert_eq!(
        undeclared_res,
        Err(DeliveryStageDeclarationError::DanglingOutputInheritance {
            inheritance: undeclared_rel_entry,
        })
    );
    assert_eq!(
        dangling_res,
        Err(DeliveryStageDeclarationError::DanglingOutputInheritance {
            inheritance: dangling_pair_entry,
        })
    );
} // member_declaration_refuses_empty_or_dangling_output_inheritances

/// Covers: CD-04, LC-05, LC-11, BRANCH-MEMBER-DECL-DISALLOWED-FINALITY-FOR-OPERATION
/// Contract: DeliveryStageMemberDeclaration::try_new refuses Resumable on Mint/ResaleTransfer/AssetScopeGrant and refuses Compensable/Terminal on ArchiveEnvelopePickup.
/// Arrange: default params setting Mint to Resumable vs setting ArchiveEnvelopePickup to Terminal.
/// Act: call DeliveryStageMemberDeclaration::try_new on both.
/// Assert: returns DisallowedFinalityModeForOperation with exact operation kind and finality mode.
#[test]
fn member_declaration_refuses_disallowed_finality_for_operation() {
    // Arrange
    let resumable = build_delivery_stage_finality_declaration(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Resumable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease),
            ..Default::default()
        },
    );
    let terminal = build_delivery_stage_finality_declaration(Default::default());
    let mut mint_resumable =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    mint_resumable
        .finality_by_operation
        .insert(DeliveryStageOperationKind::Mint, resumable);
    let mut archive_terminal =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    archive_terminal
        .finality_by_operation
        .insert(DeliveryStageOperationKind::ArchiveEnvelopePickup, terminal);

    // Act
    let mint_res = DeliveryStageMemberDeclaration::try_new(mint_resumable);
    let archive_res = DeliveryStageMemberDeclaration::try_new(archive_terminal);

    // Assert
    assert_eq!(
        mint_res,
        Err(
            DeliveryStageDeclarationError::DisallowedFinalityModeForOperation {
                operation_kind: DeliveryStageOperationKind::Mint,
                finality_mode: DeliveryStageFinalityMode::Resumable,
            }
        )
    );
    assert_eq!(
        archive_res,
        Err(
            DeliveryStageDeclarationError::DisallowedFinalityModeForOperation {
                operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
                finality_mode: DeliveryStageFinalityMode::Terminal,
            }
        )
    );
} // member_declaration_refuses_disallowed_finality_for_operation

/// Covers: CD-01, CD-04, LC-05, LC-11, BRANCH-MEMBER-DECL-MISSING-INNER-FAMILY-ROLE
/// Contract: DeliveryStageMemberDeclaration::try_new refuses declarations omitting IdempotencyCustody, LedgerChain, or any form-mandated inner family role.
/// Arrange: default params omitting PaymentSettlement and omitting IdempotencyCustody.
/// Act: call DeliveryStageMemberDeclaration::try_new on both.
/// Assert: returns MissingRequiredInnerFamilyRole for PaymentSettlement and IdempotencyCustody.
#[test]
fn member_declaration_refuses_missing_inner_family_roles() {
    // Arrange
    let mut missing_payment =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_payment
        .inner_family_roles
        .remove(&DeliveryStageInnerFamilyRole::PaymentSettlement);
    let mut missing_idempotency =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_idempotency
        .inner_family_roles
        .remove(&DeliveryStageInnerFamilyRole::IdempotencyCustody);

    // Act
    let payment_res = DeliveryStageMemberDeclaration::try_new(missing_payment);
    let idempotency_res = DeliveryStageMemberDeclaration::try_new(missing_idempotency);

    // Assert
    assert_eq!(
        payment_res,
        Err(
            DeliveryStageDeclarationError::MissingRequiredInnerFamilyRole {
                role: DeliveryStageInnerFamilyRole::PaymentSettlement,
            }
        )
    );
    assert_eq!(
        idempotency_res,
        Err(
            DeliveryStageDeclarationError::MissingRequiredInnerFamilyRole {
                role: DeliveryStageInnerFamilyRole::IdempotencyCustody,
            }
        )
    );
} // member_declaration_refuses_missing_inner_family_roles

/// Covers: CD-01, LC-11, BRANCH-MEMBER-DECL-RELEASE-FORMS-INVALID
/// Contract: DeliveryStageMemberDeclaration::try_new refuses empty admitted_release_forms and classical Evm forms when DualStage is omitted.
/// Arrange: empty admitted_release_forms, and an Evm Mint form paired with PostQuantumOnly alone.
/// Act: call DeliveryStageMemberDeclaration::try_new on both.
/// Assert: returns EmptyAdmittedReleaseForms and ClassicalFormRequiresDualStageRelease { form }.
#[test]
fn member_declaration_refuses_empty_release_forms_or_classical_under_pq_only() {
    // Arrange
    let empty_rel = build_delivery_stage_member_declaration_constructor_params(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            admitted_release_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let evm_mint = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(
        MintDeliveryFormConstructorParamsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        },
    ));
    let mut pq_only_with_evm =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    pq_only_with_evm.accepted_forms.insert(evm_mint);
    pq_only_with_evm.admitted_release_forms =
        BTreeSet::from([ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly]);

    // Act
    let empty_res = DeliveryStageMemberDeclaration::try_new(empty_rel);
    let classical_res = DeliveryStageMemberDeclaration::try_new(pq_only_with_evm);

    // Assert
    assert_eq!(
        empty_res,
        Err(DeliveryStageDeclarationError::EmptyAdmittedReleaseForms)
    );
    assert_eq!(
        classical_res,
        Err(
            DeliveryStageDeclarationError::ClassicalFormRequiresDualStageRelease { form: evm_mint }
        )
    );
} // member_declaration_refuses_empty_release_forms_or_classical_under_pq_only

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, LC-05, LC-11, BRANCH-MEMBER-DECL-VALID-AND-QUERIES
/// Contract: DeliveryStageMemberDeclaration::try_new constructs a validated declaration and answers accepts_form, finality_for_operation, and single_use_input_slots_for_operation deterministically.
/// Arrange: default valid five-operation member declaration plus a single-operation Mint-only declaration.
/// Act: construct both declarations and query all getters plus accepts_form, finality_for_operation, and single_use_input_slots_for_operation.
/// Assert: declared forms return true, undeclared forms return false, finality matches per operation (None when absent), and single-use input sets match exact single-use slot subsets.
#[test]
fn member_declaration_valid_answers_accepts_finality_and_single_use_queries() {
    // Arrange
    let full_params =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let undeclared_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(
        MintDeliveryFormConstructorParamsOverrides {
            is_priced: Some(false),
            ..Default::default()
        },
    ));
    let single_op_params = build_delivery_stage_member_declaration_constructor_params(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            accepted_forms: Some(BTreeSet::from([mint_form])),
            accepted_input_slots: Some(BTreeMap::from([(
                DeliveryStageOperationKind::Mint,
                full_params
                    .accepted_input_slots
                    .get(&DeliveryStageOperationKind::Mint)
                    .expect("mint slots")
                    .clone(),
            )])),
            emitted_output_slots: Some(BTreeMap::from([(
                DeliveryStageOperationKind::Mint,
                full_params
                    .emitted_output_slots
                    .get(&DeliveryStageOperationKind::Mint)
                    .expect("mint outputs")
                    .clone(),
            )])),
            finality_by_operation: Some(BTreeMap::from([(
                DeliveryStageOperationKind::Mint,
                build_delivery_stage_finality_declaration(Default::default()),
            )])),
            output_inheritances: Some(BTreeSet::from([build_delivery_stage_output_inheritance(
                Default::default(),
            )])),
            ..Default::default()
        },
    );

    // Act
    let full_decl = DeliveryStageMemberDeclaration::try_new(full_params).expect("valid full decl");
    let mint_only =
        DeliveryStageMemberDeclaration::try_new(single_op_params).expect("valid mint-only decl");

    // Assert
    assert_eq!(
        full_decl.member_id(),
        DeliveryStageIdentifier::SettlementDelivery
    );
    assert_eq!(full_decl.accepted_forms().len(), 5);
    assert_eq!(full_decl.accepted_input_slots().len(), 5);
    assert_eq!(full_decl.emitted_output_slots().len(), 5);
    assert!(!full_decl.slot_relations().is_empty());
    assert!(!full_decl.output_inheritances().is_empty());
    assert_eq!(full_decl.finality_by_operation().len(), 5);
    assert_eq!(full_decl.inner_family_roles().len(), 8);
    assert_eq!(full_decl.admitted_release_forms().len(), 2);
    assert!(full_decl.accepts_form(mint_form));
    assert!(!full_decl.accepts_form(undeclared_form));
    assert_eq!(
        full_decl
            .finality_for_operation(DeliveryStageOperationKind::ArchiveEnvelopePickup)
            .map(|f| f.finality_mode()),
        Some(DeliveryStageFinalityMode::Resumable)
    );
    assert_eq!(
        mint_only.finality_for_operation(DeliveryStageOperationKind::ArchiveEnvelopePickup),
        None
    );
    assert_eq!(
        full_decl.single_use_input_slots_for_operation(DeliveryStageOperationKind::Mint),
        BTreeSet::from([
            DeliveryStageInputSlot::IssuanceSecret,
            DeliveryStageInputSlot::ReissueWitness,
            DeliveryStageInputSlot::WrapCoins,
            DeliveryStageInputSlot::SignedIntent,
        ])
    );
    assert_eq!(
        full_decl.single_use_input_slots_for_operation(DeliveryStageOperationKind::ResaleTransfer),
        BTreeSet::from([
            DeliveryStageInputSlot::HolderCredential,
            DeliveryStageInputSlot::ReissueWitness,
            DeliveryStageInputSlot::WrapCoins,
            DeliveryStageInputSlot::SignedIntent,
        ])
    );
    assert_eq!(
        full_decl.single_use_input_slots_for_operation(DeliveryStageOperationKind::AssetScopeGrant),
        BTreeSet::from([
            DeliveryStageInputSlot::HolderCredential,
            DeliveryStageInputSlot::ReissueWitness,
            DeliveryStageInputSlot::WrapCoins,
            DeliveryStageInputSlot::SignedIntent,
        ])
    );
    assert_eq!(
        mint_only.single_use_input_slots_for_operation(
            DeliveryStageOperationKind::ArchiveEnvelopePickup
        ),
        BTreeSet::new()
    );
} // member_declaration_valid_answers_accepts_finality_and_single_use_queries
