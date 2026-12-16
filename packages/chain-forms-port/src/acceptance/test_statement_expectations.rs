//! Unit tests proving `DeliveryStatement` Option C1 asset-root, recipient post-quantum anchor, settlement-tier floor, stage plan expectations, and valid `Evm`/`Pq` delivery transcript emission (`BRANCH-ACCEPT-DELIVERY-ROOT-ANCHOR-TIER-OR-EXPECTATION-REFUSAL`, `BRANCH-ACCEPT-DELIVERY-STATEMENT-VALID`).

use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainFormsOperationInputForms,
    ChainFormsOperationOutputForms, ChainFormsPlanParamsOverrides, ChainStatementInputForms,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout, ContentTermsFormExpectation,
    DeliveryStatementInputFormsOverrides, HashCardFormExpectation, PQ_CHAIN_FORMS_DECLARATION,
    PaymentAssetFormExpectation, build_chain_forms_plan_params,
    build_delivery_statement_input_forms,
};

use super::{
    ChainFormsAcceptanceDepsOverrides, ChainFormsAcceptanceParamsOverrides,
    ChainFormsAcceptancePayloadOverrides, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
    accept_chain_forms, build_chain_forms_acceptance_deps, build_chain_forms_acceptance_params,
    build_chain_forms_acceptance_payload,
};

/// Covers: IC-05, BS33, BRANCH-ACCEPT-DELIVERY-ROOT-ANCHOR-TIER-OR-EXPECTATION-REFUSAL
/// Contract: DeliveryStatement refuses non-Plaintext asset roots, Blake3Bao1k commitments on Chain_PQ, non-initial recipient PQ anchors, settlement tiers below floor, and violated hash-card, disclosure-mode, content-terms, or payment-asset expectations.
/// Arrange: Evm and Pq params with stage expectations paired with DeliveryStatementInputForms varying asset_root_form, recipient_pq_anchor_form, settlement_tier, hash_card_form, content_terms_form, and payment_asset_form.
/// Act: invoke accept_chain_forms across each single-slot violation.
/// Assert: returns InadmissibleAssetRootForm, InadmissiblePqAnchorForm, InsufficientSettlementTier, and PlanExpectationViolated for DeploymentHashCard, ContentTerms, and PaymentAsset.
#[test]
fn accept_chain_forms_refuses_delivery_asset_root_anchor_tier_and_plan_expectation_violations() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });
    let constrained_evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
            plan_params: Some(build_chain_forms_plan_params(
                ChainFormsPlanParamsOverrides {
                    expected_settlement_tier_floor: Some(SettlementTierIdentifier::Hard),
                    expected_hash_card_form: Some(HashCardFormExpectation::Required(
                        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    )),
                    expected_content_terms_form: Some(ContentTermsFormExpectation::Required(
                        ContentTermsFormDescriptor::RightsHolder,
                    )),
                    expected_payment_asset_form: Some(PaymentAssetFormExpectation::Required(
                        PaymentAssetIdFormDescriptor::Caip19Native,
                    )),
                    ..ChainFormsPlanParamsOverrides::default()
                },
            )),
            ..ChainFormsAcceptanceParamsOverrides::default()
        });
    let ciphertext_root = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let bao_keyed_root = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let ct512_keyed_root = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };

    // Act
    let role_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                    DeliveryStatementInputFormsOverrides {
                        asset_root_form: Some(ciphertext_root),
                        ..DeliveryStatementInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let pq_bao_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                    DeliveryStatementInputFormsOverrides {
                        statement_form: Some(
                            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                        ),
                        word_layout: Some(ChainWordLayout::PqWords512),
                        asset_root_form: Some(bao_keyed_root),
                        ..DeliveryStatementInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let anchor_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                    DeliveryStatementInputFormsOverrides {
                        recipient_pq_anchor_form: Some(
                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        ),
                        ..DeliveryStatementInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let tier_err = accept_chain_forms(
        &deps,
        constrained_evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                    DeliveryStatementInputFormsOverrides {
                        settlement_tier: Some(SettlementTierIdentifier::Soft),
                        ..DeliveryStatementInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let disclosure_err = accept_chain_forms(
        &deps,
        constrained_evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                    DeliveryStatementInputFormsOverrides {
                        settlement_tier: Some(SettlementTierIdentifier::Hard),
                        asset_root_form: Some(ct512_keyed_root),
                        hash_card_form: Some(HashCardFormExpectation::Required(
                            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        )),
                        ..DeliveryStatementInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let terms_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                    DeliveryStatementInputFormsOverrides {
                        hash_card_form: Some(HashCardFormExpectation::Required(
                            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        )),
                        content_terms_form: Some(ContentTermsFormExpectation::Required(
                            ContentTermsFormDescriptor::ProjectPackage,
                        )),
                        ..DeliveryStatementInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let payment_err = accept_chain_forms(
        &deps,
        constrained_evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                    DeliveryStatementInputFormsOverrides {
                        settlement_tier: Some(SettlementTierIdentifier::Hard),
                        hash_card_form: Some(HashCardFormExpectation::Required(
                            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        )),
                        content_terms_form: Some(ContentTermsFormExpectation::Required(
                            ContentTermsFormDescriptor::RightsHolder,
                        )),
                        payment_asset_form: Some(PaymentAssetFormExpectation::Required(
                            PaymentAssetIdFormDescriptor::Digest,
                        )),
                        ..DeliveryStatementInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        role_err,
        Err(ChainFormsCompositionRefusal::InadmissibleAssetRootForm {
            chain_forms: ChainFormsIdentifier::Evm,
            asset_root_form: ciphertext_root,
        })
    );
    assert_eq!(
        pq_bao_err,
        Err(ChainFormsCompositionRefusal::InadmissibleAssetRootForm {
            chain_forms: ChainFormsIdentifier::Pq,
            asset_root_form: bao_keyed_root,
        })
    );
    assert_eq!(
        anchor_err,
        Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm {
            slot: ChainFormsAcceptanceSlot::PostQuantumAnchor,
            expected_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            actual_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        tier_err,
        Err(ChainFormsCompositionRefusal::InsufficientSettlementTier {
            attempted_tier: SettlementTierIdentifier::Soft,
            required_floor: SettlementTierIdentifier::Hard,
        })
    );
    assert_eq!(
        disclosure_err,
        Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
        })
    );
    assert_eq!(
        terms_err,
        Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::ContentTerms,
        })
    );
    assert_eq!(
        payment_err,
        Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::PaymentAsset,
        })
    );
} // accept_chain_forms_refuses_delivery_asset_root_anchor_tier_and_plan_expectation_violations

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-DELIVERY-STATEMENT-VALID
/// Contract: DeliveryStatement under FoldDeclarationOnly computes EvmChainedSchnorr, EvmUnchainedLnp22, PqUnchainedLnp22, and PqAlternativeDConjunctive delivery transcript forms when collaborator, suite, width, layout, interval, root, anchor, tier, and plan expectations hold.
/// Arrange: Evm params for Mint and Grant delivery statements and constrained Pq PostQuantumOnly params for AlternativeDConjunctive Resale with satisfied hash-card, content-terms, and payment-asset expectations.
/// Act: invoke accept_chain_forms across all three valid delivery payloads.
/// Assert: returns Ok(StatementTranscript(Delivery(EvmChainedSchnorr))), Ok(StatementTranscript(Delivery(EvmUnchainedLnp22))), and Ok(StatementTranscript(Delivery(PqAlternativeDConjunctive))).
#[test]
fn accept_chain_forms_admits_valid_evm_and_pq_delivery_statements() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        plan_params: Some(build_chain_forms_plan_params(
            ChainFormsPlanParamsOverrides {
                expected_chain_forms: Some(ChainFormsIdentifier::Pq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                expected_settlement_tier_floor: Some(SettlementTierIdentifier::Hard),
                expected_hash_card_form: Some(HashCardFormExpectation::Required(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                )),
                expected_content_terms_form: Some(ContentTermsFormExpectation::Required(
                    ContentTermsFormDescriptor::ProjectPackage,
                )),
                expected_payment_asset_form: Some(PaymentAssetFormExpectation::Required(
                    PaymentAssetIdFormDescriptor::Caip19ContractAsset,
                )),
                ..ChainFormsPlanParamsOverrides::default()
            },
        )),
    });
    let evm_grant = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        purpose: Some(DeliveryPurpose::Grant),
        old_interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
        new_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
        ..DeliveryStatementInputFormsOverrides::default()
    });
    let pq_alt_d = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
        statement_form: Some(
            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
        ),
        purpose: Some(DeliveryPurpose::Resale),
        word_layout: Some(ChainWordLayout::PqWords512),
        old_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
        new_interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
        asset_root_form: Some(MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        settlement_tier: Some(SettlementTierIdentifier::Settled),
        hash_card_form: Some(HashCardFormExpectation::Required(
            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
        )),
        content_terms_form: Some(ContentTermsFormExpectation::Required(
            ContentTermsFormDescriptor::ProjectPackage,
        )),
        payment_asset_form: Some(PaymentAssetFormExpectation::Required(
            PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        )),
        ..DeliveryStatementInputFormsOverrides::default()
    });

    // Act
    let evm_mint_out = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(build_delivery_statement_input_forms(
                    DeliveryStatementInputFormsOverrides::default(),
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let evm_grant_out = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(evm_grant),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let pq_alt_d_out = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(pq_alt_d),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        evm_mint_out,
        Ok(ChainFormsOperationOutputForms::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            ),
        ))
    );
    assert_eq!(
        evm_grant_out,
        Ok(ChainFormsOperationOutputForms::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
            ),
        ))
    );
    assert_eq!(
        pq_alt_d_out,
        Ok(ChainFormsOperationOutputForms::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
            ),
        ))
    );
} // accept_chain_forms_admits_valid_evm_and_pq_delivery_statements
