//! Unit tests for [`DeliveryStageMemberDeclaration`] form-count bounds, operation map agreement, forbidden issuance-secret checks, and per-operation input/output slot validation in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use super::interface::{
    ClaimLineageMode, DeliveryStageDeclarationError, DeliveryStageFormDescriptor,
    DeliveryStageInputSlot, DeliveryStageMemberDeclaration, DeliveryStageOperationKind,
    DeliveryStageOutputSlot, MAX_DECLARED_DELIVERY_FORMS, MintDeliveryForm,
};
use super::mock::{
    ClaimLineageFormConstructorParamsOverrides,
    DeliveryStageMemberDeclarationConstructorParamsOverrides,
    MintDeliveryFormConstructorParamsOverrides, ResaleTransferFormConstructorParamsOverrides,
    build_claim_lineage_form, build_delivery_stage_member_declaration_constructor_params,
    build_mint_delivery_form_constructor_params, build_resale_transfer_form,
};

/// Covers: CD-01, LC-11, BRANCH-MEMBER-DECL-FORMS-OUT-OF-BOUNDS
/// Contract: DeliveryStageMemberDeclaration::try_new refuses empty accepted_forms and sets exceeding MAX_DECLARED_DELIVERY_FORMS (128).
/// Arrange: one empty accepted_forms set and one 129-form accepted_forms set built from valid MintDeliveryForm variants.
/// Act: invoke DeliveryStageMemberDeclaration::try_new on both.
/// Assert: returns AcceptedFormsCountOutOfBounds for 0 and 129 with max_count == MAX_DECLARED_DELIVERY_FORMS.
#[test]
fn member_declaration_refuses_empty_or_oversized_accepted_forms() {
    // Arrange
    let empty_params = build_delivery_stage_member_declaration_constructor_params(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            accepted_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let mut oversized = BTreeSet::new();
    for stmt in DeliveryStatementFormDescriptor::ALL {
        for chain in SuiteChainFormsIdentifier::ALL {
            let intent = match chain {
                SuiteChainFormsIdentifier::Evm => SignedIntentFormDescriptor::EvmEip712,
                SuiteChainFormsIdentifier::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
            };
            for hash_card in DeploymentHashCardFormDescriptor::ALL {
                for tier in SettlementTierIdentifier::ALL {
                    for is_priced in [false, true] {
                        if let Ok(form) =
                            MintDeliveryForm::try_new(build_mint_delivery_form_constructor_params(
                                MintDeliveryFormConstructorParamsOverrides {
                                    statement_form: Some(stmt),
                                    chain_forms: Some(chain),
                                    signed_intent_form: Some(intent),
                                    hash_card_form: Some(hash_card),
                                    minimum_settlement_tier: Some(tier),
                                    is_priced: Some(is_priced),
                                },
                            ))
                        {
                            oversized.insert(DeliveryStageFormDescriptor::Mint(form));
                            if oversized.len() > MAX_DECLARED_DELIVERY_FORMS {
                                break;
                            }
                        }
                    }
                    if oversized.len() > MAX_DECLARED_DELIVERY_FORMS {
                        break;
                    }
                }
                if oversized.len() > MAX_DECLARED_DELIVERY_FORMS {
                    break;
                }
            }
            if oversized.len() > MAX_DECLARED_DELIVERY_FORMS {
                break;
            }
        }
        if oversized.len() > MAX_DECLARED_DELIVERY_FORMS {
            break;
        }
    }
    let expected_oversized = MAX_DECLARED_DELIVERY_FORMS
        .checked_add(1)
        .expect("MAX_DECLARED_DELIVERY_FORMS + 1 fits in usize");
    assert_eq!(oversized.len(), expected_oversized);
    let oversized_params = build_delivery_stage_member_declaration_constructor_params(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            accepted_forms: Some(oversized),
            ..Default::default()
        },
    );

    // Act
    let empty_res = DeliveryStageMemberDeclaration::try_new(empty_params);
    let oversized_res = DeliveryStageMemberDeclaration::try_new(oversized_params);

    // Assert
    assert_eq!(
        empty_res,
        Err(
            DeliveryStageDeclarationError::AcceptedFormsCountOutOfBounds {
                actual_count: 0,
                max_count: MAX_DECLARED_DELIVERY_FORMS,
            }
        )
    );
    assert_eq!(
        oversized_res,
        Err(
            DeliveryStageDeclarationError::AcceptedFormsCountOutOfBounds {
                actual_count: expected_oversized,
                max_count: MAX_DECLARED_DELIVERY_FORMS,
            }
        )
    );
} // member_declaration_refuses_empty_or_oversized_accepted_forms

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, BRANCH-MEMBER-DECL-OPERATION-MAP-MISMATCH
/// Contract: DeliveryStageMemberDeclaration::try_new requires exact operation-kind key-set agreement across accepted_forms, accepted_input_slots, emitted_output_slots, and finality_by_operation.
/// Arrange: three copies of default params omitting ClaimLineage from accepted_input_slots, ArchiveEnvelopePickup from emitted_output_slots, and Mint from finality_by_operation.
/// Act: invoke DeliveryStageMemberDeclaration::try_new on all three.
/// Assert: each returns OperationKindMapMismatch for the mismatched operation kind.
#[test]
fn member_declaration_refuses_operation_map_key_mismatches() {
    // Arrange
    let mut missing_input =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_input
        .accepted_input_slots
        .remove(&DeliveryStageOperationKind::ClaimLineage);
    let mut missing_output =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_output
        .emitted_output_slots
        .remove(&DeliveryStageOperationKind::ArchiveEnvelopePickup);
    let mut missing_finality =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_finality
        .finality_by_operation
        .remove(&DeliveryStageOperationKind::Mint);

    // Act
    let input_res = DeliveryStageMemberDeclaration::try_new(missing_input);
    let output_res = DeliveryStageMemberDeclaration::try_new(missing_output);
    let finality_res = DeliveryStageMemberDeclaration::try_new(missing_finality);

    // Assert
    assert_eq!(
        input_res,
        Err(DeliveryStageDeclarationError::OperationKindMapMismatch {
            operation_kind: DeliveryStageOperationKind::ClaimLineage,
        })
    );
    assert_eq!(
        output_res,
        Err(DeliveryStageDeclarationError::OperationKindMapMismatch {
            operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
        })
    );
    assert_eq!(
        finality_res,
        Err(DeliveryStageDeclarationError::OperationKindMapMismatch {
            operation_kind: DeliveryStageOperationKind::Mint,
        })
    );
} // member_declaration_refuses_operation_map_key_mismatches

/// Covers: CD-02, CD-05, BRANCH-MEMBER-DECL-FORBIDDEN-ISSUANCE-SECRET
/// Contract: DeliveryStageMemberDeclaration::try_new refuses IssuanceSecret in accepted_input_slots for ResaleTransfer and AssetScopeGrant.
/// Arrange: default params inserting IssuanceSecret into ResaleTransfer vs AssetScopeGrant input slots.
/// Act: call DeliveryStageMemberDeclaration::try_new on both.
/// Assert: returns ForbiddenIssuanceSecretInputSlot for each operation kind.
#[test]
fn member_declaration_forbids_issuance_secret_on_resale_and_grant() {
    // Arrange
    let mut resale_secret =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    resale_secret
        .accepted_input_slots
        .get_mut(&DeliveryStageOperationKind::ResaleTransfer)
        .expect("resale slots present")
        .insert(DeliveryStageInputSlot::IssuanceSecret);
    let mut grant_secret =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    grant_secret
        .accepted_input_slots
        .get_mut(&DeliveryStageOperationKind::AssetScopeGrant)
        .expect("grant slots present")
        .insert(DeliveryStageInputSlot::IssuanceSecret);

    // Act
    let resale_res = DeliveryStageMemberDeclaration::try_new(resale_secret);
    let grant_res = DeliveryStageMemberDeclaration::try_new(grant_secret);

    // Assert
    assert_eq!(
        resale_res,
        Err(
            DeliveryStageDeclarationError::ForbiddenIssuanceSecretInputSlot {
                operation_kind: DeliveryStageOperationKind::ResaleTransfer,
            }
        )
    );
    assert_eq!(
        grant_res,
        Err(
            DeliveryStageDeclarationError::ForbiddenIssuanceSecretInputSlot {
                operation_kind: DeliveryStageOperationKind::AssetScopeGrant,
            }
        )
    );
} // member_declaration_forbids_issuance_secret_on_resale_and_grant

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, LC-05, BRANCH-MEMBER-DECL-MISSING-REQUIRED-INPUT-SLOT
/// Contract: DeliveryStageMemberDeclaration::try_new refuses missing base, priced, chained-envelope, and claim-lineage mode input slots.
/// Arrange: member declaration variants omitting PaymentAsset on priced Mint, AuthorEnvelopeKey on chained ResaleTransfer, and SidecarMerkleRoot on ClaimLineage(SidecarAddition).
/// Act: call DeliveryStageMemberDeclaration::try_new on each variant.
/// Assert: returns exact MissingRequiredInputSlot for each omitted slot.
#[test]
fn member_declaration_refuses_missing_required_input_slots() {
    // Arrange
    let mut missing_mint_payment =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_mint_payment
        .accepted_input_slots
        .get_mut(&DeliveryStageOperationKind::Mint)
        .expect("mint slots")
        .remove(&DeliveryStageInputSlot::PaymentAsset);

    let mut chained_resale_missing_author =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    chained_resale_missing_author.accepted_forms.insert(
        DeliveryStageFormDescriptor::ResaleTransfer(build_resale_transfer_form(
            ResaleTransferFormConstructorParamsOverrides {
                statement_form: Some(
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                ),
                ..Default::default()
            },
        )),
    );

    let mut sidecar_missing_root =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    sidecar_missing_root
        .accepted_forms
        .insert(DeliveryStageFormDescriptor::ClaimLineage(
            build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
                lineage_mode: Some(ClaimLineageMode::SidecarAddition),
                replacement_statement_form: Some(None),
                ..Default::default()
            }),
        ));
    sidecar_missing_root
        .accepted_input_slots
        .get_mut(&DeliveryStageOperationKind::ClaimLineage)
        .expect("lineage slots")
        .insert(DeliveryStageInputSlot::DeploymentHashCard);

    // Act
    let mint_res = DeliveryStageMemberDeclaration::try_new(missing_mint_payment);
    let resale_res = DeliveryStageMemberDeclaration::try_new(chained_resale_missing_author);
    let sidecar_res = DeliveryStageMemberDeclaration::try_new(sidecar_missing_root);

    // Assert
    assert_eq!(
        mint_res,
        Err(DeliveryStageDeclarationError::MissingRequiredInputSlot {
            operation_kind: DeliveryStageOperationKind::Mint,
            slot: DeliveryStageInputSlot::PaymentAsset,
        })
    );
    assert_eq!(
        resale_res,
        Err(DeliveryStageDeclarationError::MissingRequiredInputSlot {
            operation_kind: DeliveryStageOperationKind::ResaleTransfer,
            slot: DeliveryStageInputSlot::AuthorEnvelopeKey,
        })
    );
    assert_eq!(
        sidecar_res,
        Err(DeliveryStageDeclarationError::MissingRequiredInputSlot {
            operation_kind: DeliveryStageOperationKind::ClaimLineage,
            slot: DeliveryStageInputSlot::SidecarMerkleRoot,
        })
    );
} // member_declaration_refuses_missing_required_input_slots

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, LC-05, LC-11, BRANCH-MEMBER-DECL-MISSING-REQUIRED-OUTPUT-SLOT
/// Contract: DeliveryStageMemberDeclaration::try_new refuses missing base, priced, and claim-lineage mode output slots.
/// Arrange: member declaration variants omitting SettledPaymentAsset on priced ResaleTransfer and HandedOverIssuanceSecret on ClaimLineage(IssuanceSecretHandover).
/// Act: call DeliveryStageMemberDeclaration::try_new on both.
/// Assert: returns exact MissingRequiredOutputSlot for each omitted output slot.
#[test]
fn member_declaration_refuses_missing_required_output_slots() {
    // Arrange
    let mut missing_resale_payment =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    missing_resale_payment
        .emitted_output_slots
        .get_mut(&DeliveryStageOperationKind::ResaleTransfer)
        .expect("resale outputs")
        .remove(&DeliveryStageOutputSlot::SettledPaymentAsset);

    let mut handover_missing_secret =
        build_delivery_stage_member_declaration_constructor_params(Default::default());
    handover_missing_secret
        .accepted_forms
        .insert(DeliveryStageFormDescriptor::ClaimLineage(
            build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
                lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
                replacement_statement_form: Some(None),
                ..Default::default()
            }),
        ));

    // Act
    let resale_res = DeliveryStageMemberDeclaration::try_new(missing_resale_payment);
    let handover_res = DeliveryStageMemberDeclaration::try_new(handover_missing_secret);

    // Assert
    assert_eq!(
        resale_res,
        Err(DeliveryStageDeclarationError::MissingRequiredOutputSlot {
            operation_kind: DeliveryStageOperationKind::ResaleTransfer,
            slot: DeliveryStageOutputSlot::SettledPaymentAsset,
        })
    );
    assert_eq!(
        handover_res,
        Err(DeliveryStageDeclarationError::MissingRequiredOutputSlot {
            operation_kind: DeliveryStageOperationKind::ClaimLineage,
            slot: DeliveryStageOutputSlot::HandedOverIssuanceSecret,
        })
    );
} // member_declaration_refuses_missing_required_output_slots
