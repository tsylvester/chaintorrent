//! Unit tests proving `accept_chain` for `EstimateFeeAndResources` width, pricing-policy, transcript, verifier, voucher-form refusals, and valid output forms.

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout,
};
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, IntentActionKind, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    PQ_CLAIM_VOUCHER_ENCODED_BYTES, SignedIntentFormDescriptor,
};

use crate::declaration::{
    BaseServiceCapabilitiesOverrides, ChainInputForms, ChainMemberDeclarationOverrides,
    ChainOperation, ChainOutputForms, ChainServiceCapabilities, ChainStagePlanParamsOverrides,
    EstimateFeeAndResourcesInputFormsOverrides, EstimateFeeAndResourcesOutputForms,
    ResourceEstimationInputForm, build_base_service_capabilities, build_chain_member_declaration,
    build_chain_stage_plan_params, build_estimate_fee_and_resources_input_forms,
};
use crate::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, ChainSingleUseInspection, accept_chain,
    build_chain_acceptance_deps, build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-ESTIMATE-WIDTH-POLICY-TRANSCRIPT-OR-VOUCHER-FORM-REFUSAL
/// Contract: EstimateFeeAndResources refuses word-layout/principal width conflicts, priced ClaimEscrow, priced Base deployments without ProjectDogfoodFlowProof or pinned project-package hash card, mismatched unsigned/statement transcripts, unsupported delivery statement versions/verifiers, and mismatched ClaimVoucherFormDescriptor.
/// Arrange: Base EstimateFeeAndResources fixtures exercising every width, pricing-policy, transcript, delivery-version, and claim-voucher refusal condition.
/// Act: invoke accept_chain over each refusal trigger.
/// Assert: returns exact WordLayoutConflict, PrincipalWidthConflict, InadmissibleHashCardPolicy, PlanExpectationViolated, ChainFormsMemberDisagreement, UnsupportedServiceVerifierForm, and UnsupportedDeliveryStatementVersion errors.
#[test]
fn accept_chain_estimate_refuses_width_pricing_transcript_verifier_and_voucher_form_violations() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let narrow_verifier_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        service_capabilities: Some(ChainServiceCapabilities::Base(
            build_base_service_capabilities(BaseServiceCapabilitiesOverrides {
                admitted_verifier_forms: Some(BTreeSet::from([VerifierForm::Lnp22VeCat5RegimeB])),
                ..BaseServiceCapabilitiesOverrides::default()
            }),
        )),
        ..ChainMemberDeclarationOverrides::default()
    });
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: Some(narrow_verifier_decl.clone()),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                expected_verifier_form: Some(None),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let priced_base_no_dogfood_params =
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(build_chain_member_declaration(
                ChainMemberDeclarationOverrides {
                    service_capabilities: Some(ChainServiceCapabilities::Base(
                        build_base_service_capabilities(BaseServiceCapabilitiesOverrides {
                            admitted_pricing_policies: Some(BTreeSet::from([
                                BaseCatalogPricingPolicy::PublicPlaintextZeroPrice,
                            ])),
                            ..BaseServiceCapabilitiesOverrides::default()
                        }),
                    )),
                    ..ChainMemberDeclarationOverrides::default()
                },
            )),
            plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::EstimateFeeAndResources),
                    is_priced_deployment: Some(true),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
        });
    let priced_base_unpinned_card = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                is_priced_deployment: Some(true),
                expected_hash_card_form: Some(None),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pinned_unsupported_verifier =
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(narrow_verifier_decl),
            plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::EstimateFeeAndResources),
                    expected_verifier_form: Some(Some(VerifierForm::SchnorrBn254G2FirstMessage)),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
        });

    // Act
    let bad_layout = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        word_layout: Some(ChainWordLayout::PqWords512),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_principal = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        acting_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_priced_claim_escrow = accept_chain(
        &deps,
        priced_base_unpinned_card.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        action_kind: Some(IntentActionKind::ClaimEscrow),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_priced_no_dogfood = accept_chain(
        &deps,
        priced_base_no_dogfood_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides::default(),
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_priced_unpinned = accept_chain(
        &deps,
        priced_base_unpinned_card,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides::default(),
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_unsigned_transcript = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        target_form: Some(ResourceEstimationInputForm::UnsignedIntentTranscript(
                            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                        )),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_stmt_chain_forms = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        target_form: Some(ResourceEstimationInputForm::StatementTranscript(
                            ChainStatementTranscriptFormDescriptor::RecipientPop(
                                ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey,
                            ),
                        )),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_service_verifier = accept_chain(
        &deps,
        pinned_unsupported_verifier,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        target_form: Some(ResourceEstimationInputForm::StatementTranscript(
                            ChainStatementTranscriptFormDescriptor::Delivery(
                                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
                            ),
                        )),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_stmt_version = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        target_form: Some(ResourceEstimationInputForm::StatementTranscript(
                            ChainStatementTranscriptFormDescriptor::Delivery(
                                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
                            ),
                        )),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_voucher_form = accept_chain(
        &deps,
        base_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        target_form: Some(ResourceEstimationInputForm::BorrowedClaimVoucher(
                            ClaimVoucherFormDescriptor::PqPureMlDsa87,
                        )),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        bad_layout,
        Err(ChainCompositionRefusal::WordLayoutConflict {
            slot: ChainAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        })
    );
    assert_eq!(
        bad_principal,
        Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        bad_priced_claim_escrow,
        Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain: ChainIdentifier::Base,
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            is_priced: true,
        })
    );
    assert_eq!(
        bad_priced_no_dogfood,
        Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain: ChainIdentifier::Base,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
            is_priced: true,
        })
    );
    assert_eq!(
        bad_priced_unpinned,
        Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::DeploymentHashCard,
        })
    );
    assert_eq!(
        bad_unsigned_transcript,
        Err(ChainCompositionRefusal::ChainFormsMemberDisagreement {
            slot: ChainAcceptanceSlot::ResourceEstimationTarget,
            expected_chain_forms: ChainFormsIdentifier::Evm,
            actual_chain_forms: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        bad_stmt_chain_forms,
        Err(ChainCompositionRefusal::ChainFormsMemberDisagreement {
            slot: ChainAcceptanceSlot::ResourceEstimationTarget,
            expected_chain_forms: ChainFormsIdentifier::Evm,
            actual_chain_forms: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        bad_service_verifier,
        Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm {
            chain: ChainIdentifier::Base,
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
        })
    );
    assert_eq!(
        bad_stmt_version,
        Err(
            ChainCompositionRefusal::UnsupportedDeliveryStatementVersion {
                chain: ChainIdentifier::Base,
                statement_version: DeliveryStatementVersion::ChainedSchnorr,
            }
        )
    );
    assert_eq!(
        bad_voucher_form,
        Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ClaimVoucher,
        })
    );
} // accept_chain_estimate_refuses_width_pricing_transcript_verifier_and_voucher_form_violations

/// Covers: IC-05, BRANCH-ACCEPT-ESTIMATE-FEE-AND-RESOURCES-VALID
/// Contract: EstimateFeeAndResources computes EstimateFeeAndResourcesOutputForms across UnsignedIntentTranscript, StatementTranscript, BorrowedSignedIntent, and BorrowedClaimVoucher in both FoldDeclarationOnly and BorrowedReceiptWrapper modes without consuming custody.
/// Arrange: valid Base and ChainPq EstimateFeeAndResources fixtures across all four target forms and non-consuming inspection modes.
/// Act: invoke accept_chain for each valid target form.
/// Assert: every call returns Ok(ChainOutputForms::EstimateFeeAndResources) preserving all six output form descriptors.
#[test]
fn accept_chain_estimate_computes_valid_output_forms_for_all_targets_and_inspection_modes() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                expected_chain: Some(ChainIdentifier::ChainPq),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let cases = [
        (
            "base_unsigned_intent_transcript",
            base_params.clone(),
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    target_form: Some(ResourceEstimationInputForm::UnsignedIntentTranscript(
                        ChainIntentTranscriptFormDescriptor::EvmEip712,
                    )),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
            ChainSingleUseInspection::FoldDeclarationOnly,
            EstimateFeeAndResourcesOutputForms {
                chain_identifier: ChainIdentifier::Base,
                word_layout: ChainWordLayout::EvmWords256,
                acting_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                action_kind: IntentActionKind::Deliver,
                target_form: ResourceEstimationInputForm::UnsignedIntentTranscript(
                    ChainIntentTranscriptFormDescriptor::EvmEip712,
                ),
                includes_sponsorship_evaluation: true,
            },
        ),
        (
            "base_delivery_statement_transcript",
            base_params.clone(),
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    target_form: Some(ResourceEstimationInputForm::StatementTranscript(
                        ChainStatementTranscriptFormDescriptor::Delivery(
                            ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
                        ),
                    )),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
            ChainSingleUseInspection::FoldDeclarationOnly,
            EstimateFeeAndResourcesOutputForms {
                chain_identifier: ChainIdentifier::Base,
                word_layout: ChainWordLayout::EvmWords256,
                acting_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                action_kind: IntentActionKind::Deliver,
                target_form: ResourceEstimationInputForm::StatementTranscript(
                    ChainStatementTranscriptFormDescriptor::Delivery(
                        ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
                    ),
                ),
                includes_sponsorship_evaluation: true,
            },
        ),
        (
            "base_borrowed_signed_intent",
            base_params,
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    target_form: Some(ResourceEstimationInputForm::BorrowedSignedIntent(
                        SignedIntentFormDescriptor::EvmEip712,
                    )),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
            ChainSingleUseInspection::BorrowedReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
                },
            ),
            EstimateFeeAndResourcesOutputForms {
                chain_identifier: ChainIdentifier::Base,
                word_layout: ChainWordLayout::EvmWords256,
                acting_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                action_kind: IntentActionKind::Deliver,
                target_form: ResourceEstimationInputForm::BorrowedSignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                ),
                includes_sponsorship_evaluation: true,
            },
        ),
        (
            "chain_pq_borrowed_claim_voucher",
            pq_params,
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::ChainPq),
                    action_kind: Some(IntentActionKind::ClaimEscrow),
                    target_form: Some(ResourceEstimationInputForm::BorrowedClaimVoucher(
                        ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    )),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
            ChainSingleUseInspection::BorrowedReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                    declared_byte_length: PQ_CLAIM_VOUCHER_ENCODED_BYTES,
                },
            ),
            EstimateFeeAndResourcesOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                word_layout: ChainWordLayout::PqWords512,
                acting_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                action_kind: IntentActionKind::ClaimEscrow,
                target_form: ResourceEstimationInputForm::BorrowedClaimVoucher(
                    ClaimVoucherFormDescriptor::PqPureMlDsa87,
                ),
                includes_sponsorship_evaluation: true,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, input, inspection, expected_output)| {
            let outcome = accept_chain(
                &deps,
                params,
                build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
                    input_forms: Some(ChainInputForms::EstimateFeeAndResources(input)),
                    single_use_inspection: Some(inspection),
                    ..ChainAcceptancePayloadOverrides::default()
                }),
            );
            (case_name, expected_output, outcome)
        })
        .collect();

    // Assert
    for (case_name, expected_output, result) in results {
        assert_eq!(
            result,
            Ok(ChainOutputForms::EstimateFeeAndResources(expected_output)),
            "{case_name}",
        );
    }
} // accept_chain_estimate_computes_valid_output_forms_for_all_targets_and_inspection_modes
