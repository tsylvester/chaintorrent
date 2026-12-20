//! Unit tests proving `accept_chain` for `ReadServiceDeclaration`, `CurrentSettlementReference`, and `InspectReferenceTier`.

use std::collections::BTreeSet;

use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainIdentityFormDescriptor, ChainWordLayout,
};
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    BaseServiceCapabilitiesOverrides, ChainInputForms, ChainMemberDeclarationOverrides,
    ChainOperation, ChainOutputForms, ChainServiceCapabilities, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, CurrentSettlementReferenceOutputForms,
    InspectReferenceTierInputFormsOverrides, InspectReferenceTierOutputForms,
    ReadServiceDeclarationInputFormsOverrides, ReadServiceDeclarationOutputForms,
    build_base_service_capabilities, build_chain_member_declaration, build_chain_stage_plan_params,
    build_current_settlement_reference_input_forms, build_inspect_reference_tier_input_forms,
    build_read_service_declaration_input_forms,
};
use crate::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, accept_chain, build_chain_acceptance_deps,
    build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-READ-SERVICE-DECLARATION-FORMS-TLS-OR-CAPABILITY-REFUSAL
/// Contract: ReadServiceDeclaration refuses mismatched ChainFormsIdentifier, mismatched TlsProfileDescriptorFormDescriptor, and stage plan hash-card, content-terms, payment-asset, or verifier expectations unsupported by service capabilities.
/// Arrange: Base ReadServiceDeclaration fixtures varying expected_chain_forms, tls_profile_form, priced project-dogfood policy, content_terms, payment_asset, and verifier expectations.
/// Act: invoke accept_chain over each refusal trigger.
/// Assert: returns exact ChainFormsMemberDisagreement, TlsTransportProfileDisagreement, InadmissibleHashCardPolicy, UnsupportedServiceContentTermsForm, UnsupportedServicePaymentAssetForm, and UnsupportedServiceVerifierForm errors.
#[test]
fn accept_chain_read_service_declaration_refuses_forms_tls_and_capability_mismatches() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let narrow_caps_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        service_capabilities: Some(ChainServiceCapabilities::Base(
            build_base_service_capabilities(BaseServiceCapabilitiesOverrides {
                admitted_pricing_policies: Some(BTreeSet::from([
                    BaseCatalogPricingPolicy::PublicPlaintextZeroPrice,
                ])),
                admitted_content_terms_forms: Some(BTreeSet::from([
                    ContentTermsFormDescriptor::RightsHolder,
                ])),
                admitted_payment_asset_forms: Some(BTreeSet::from([
                    PaymentAssetIdFormDescriptor::Caip19Native,
                ])),
                admitted_verifier_forms: Some(BTreeSet::from([VerifierForm::Lnp22VeCat5RegimeB])),
                ..BaseServiceCapabilitiesOverrides::default()
            }),
        )),
        ..ChainMemberDeclarationOverrides::default()
    });
    let base_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::ReadServiceDeclaration),
        ..ChainStagePlanParamsOverrides::default()
    });
    let valid_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::ReadServiceDeclaration(
            build_read_service_declaration_input_forms(
                ReadServiceDeclarationInputFormsOverrides::default(),
            ),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let bad_forms = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: None,
            plan_params: Some(base_plan.clone()),
        }),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadServiceDeclaration(
                build_read_service_declaration_input_forms(
                    ReadServiceDeclarationInputFormsOverrides {
                        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
                        ..ReadServiceDeclarationInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_tls = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: None,
            plan_params: Some(base_plan),
        }),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadServiceDeclaration(
                build_read_service_declaration_input_forms(
                    ReadServiceDeclarationInputFormsOverrides {
                        tls_profile_form: Some(
                            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                        ),
                        ..ReadServiceDeclarationInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_hash_card = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(narrow_caps_decl.clone()),
            plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::ReadServiceDeclaration),
                    is_priced_deployment: Some(true),
                    expected_hash_card_form: Some(Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
                    )),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
        }),
        valid_payload,
    );
    let bad_terms = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(narrow_caps_decl.clone()),
            plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::ReadServiceDeclaration),
                    expected_content_terms_form: Some(Some(
                        ContentTermsFormDescriptor::ProjectPackage,
                    )),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
        }),
        valid_payload,
    );
    let bad_payment = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(narrow_caps_decl.clone()),
            plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::ReadServiceDeclaration),
                    expected_payment_asset_form: Some(Some(PaymentAssetIdFormDescriptor::Digest)),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
        }),
        valid_payload,
    );
    let bad_verifier = accept_chain(
        &deps,
        build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: Some(narrow_caps_decl),
            plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::ReadServiceDeclaration),
                    expected_verifier_form: Some(Some(VerifierForm::SchnorrBn254G2FirstMessage)),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
        }),
        valid_payload,
    );

    // Assert
    assert_eq!(
        bad_forms,
        Err(ChainCompositionRefusal::ChainFormsMemberDisagreement {
            slot: ChainAcceptanceSlot::ChainFormsSelection,
            expected_chain_forms: ChainFormsIdentifier::Evm,
            actual_chain_forms: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        bad_tls,
        Err(ChainCompositionRefusal::TlsTransportProfileDisagreement {
            expected_profile: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            actual_profile: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        })
    );
    assert_eq!(
        bad_hash_card,
        Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain: ChainIdentifier::Base,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
            is_priced: true,
        })
    );
    assert_eq!(
        bad_terms,
        Err(
            ChainCompositionRefusal::UnsupportedServiceContentTermsForm {
                chain: ChainIdentifier::Base,
                content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
            }
        )
    );
    assert_eq!(
        bad_payment,
        Err(
            ChainCompositionRefusal::UnsupportedServicePaymentAssetForm {
                chain: ChainIdentifier::Base,
                payment_asset_form: PaymentAssetIdFormDescriptor::Digest,
            }
        )
    );
    assert_eq!(
        bad_verifier,
        Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm {
            chain: ChainIdentifier::Base,
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
        })
    );
} // accept_chain_read_service_declaration_refuses_forms_tls_and_capability_mismatches

/// Covers: IC-05, BRANCH-ACCEPT-READ-SERVICE-DECLARATION-VALID
/// Contract: ReadServiceDeclaration computes ReadServiceDeclarationOutputForms projecting chain_forms, word_layout, identity_form, principal_form, entitlement_form, and tls_profile_form for both Base and ChainPq.
/// Arrange: valid Base and ChainPq ReadServiceDeclaration params and payloads.
/// Act: invoke accept_chain for Base and ChainPq.
/// Assert: returns exact ReadServiceDeclarationOutputForms matching each chain's static projections.
#[test]
fn accept_chain_read_service_declaration_computes_output_forms_for_base_and_chain_pq() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);

    let cases = [
        (
            "base_service_declaration",
            ChainIdentifier::Base,
            ReadServiceDeclarationOutputForms {
                chain_identifier: ChainIdentifier::Base,
                chain_forms: ChainFormsIdentifier::Evm,
                word_layout: ChainWordLayout::EvmWords256,
                identity_form: ChainIdentityFormDescriptor::EvmBytes20,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
        ),
        (
            "chain_pq_service_declaration",
            ChainIdentifier::ChainPq,
            ReadServiceDeclarationOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                chain_forms: ChainFormsIdentifier::Pq,
                word_layout: ChainWordLayout::PqWords512,
                identity_form: ChainIdentityFormDescriptor::PqBytes64Native,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
        ),
    ];

    for (case_name, chain, expected_output) in cases {
        let params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
            declaration: None,
            plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::ReadServiceDeclaration),
                    expected_chain: Some(chain),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
        });
        let payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadServiceDeclaration(
                build_read_service_declaration_input_forms(
                    ReadServiceDeclarationInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadServiceDeclarationInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        });

        // Act
        let result = accept_chain(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Ok(ChainOutputForms::ReadServiceDeclaration(expected_output)),
            "{case_name}",
        );
    }
} // accept_chain_read_service_declaration_computes_output_forms_for_base_and_chain_pq

/// Covers: IC-05, BRANCH-ACCEPT-SETTLEMENT-REFERENCE-PRICING-PROOF-OR-FLOOR-REFUSAL
/// Contract: CurrentSettlementReference and InspectReferenceTier refuse mismatched word layout, InspectReferenceTier pricing or proof-requirement parity mismatches, Included on priced deployments, and tiers below minimum_settlement_tier().
/// Arrange: Base and ChainPq fixtures violating word_layout, is_priced_deployment, requires_ct_jmt_and_receipt_proofs, priced Included tier, and Soft below Hard floor.
/// Act: invoke accept_chain across each failure mode.
/// Assert: returns WordLayoutConflict, PlanExpectationViolated, InadmissibleProofTransportOperation, PricedDeploymentRequiresSoftOrHigherTier, and InsufficientSettlementTier.
#[test]
fn accept_chain_settlement_reference_and_inspect_tier_refuse_layout_pricing_proof_and_floor_violations()
 {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let current_priced_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::CurrentSettlementReference),
                is_priced_deployment: Some(true),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let inspect_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::InspectReferenceTier),
                expected_chain: Some(ChainIdentifier::ChainPq),
                is_priced_deployment: Some(true),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });

    // Act
    let bad_layout = accept_chain(
        &deps,
        current_priced_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::CurrentSettlementReference(
                build_current_settlement_reference_input_forms(
                    CurrentSettlementReferenceInputFormsOverrides {
                        word_layout: Some(ChainWordLayout::PqWords512),
                        target_settlement_tier: Some(SettlementTierIdentifier::Hard),
                        ..CurrentSettlementReferenceInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let priced_included = accept_chain(
        &deps,
        current_priced_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::CurrentSettlementReference(
                build_current_settlement_reference_input_forms(
                    CurrentSettlementReferenceInputFormsOverrides {
                        target_settlement_tier: Some(SettlementTierIdentifier::Included),
                        ..CurrentSettlementReferenceInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let below_floor = accept_chain(
        &deps,
        current_priced_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::CurrentSettlementReference(
                build_current_settlement_reference_input_forms(
                    CurrentSettlementReferenceInputFormsOverrides {
                        target_settlement_tier: Some(SettlementTierIdentifier::Soft),
                        ..CurrentSettlementReferenceInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let pricing_mismatch = accept_chain(
        &deps,
        inspect_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::InspectReferenceTier(
                build_inspect_reference_tier_input_forms(InspectReferenceTierInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::ChainPq),
                    required_minimum_tier: Some(SettlementTierIdentifier::Hard),
                    is_priced_deployment: Some(false),
                    requires_ct_jmt_and_receipt_proofs: Some(true),
                    ..InspectReferenceTierInputFormsOverrides::default()
                }),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let proof_flag_mismatch = accept_chain(
        &deps,
        inspect_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::InspectReferenceTier(
                build_inspect_reference_tier_input_forms(InspectReferenceTierInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::ChainPq),
                    required_minimum_tier: Some(SettlementTierIdentifier::Hard),
                    is_priced_deployment: Some(true),
                    requires_ct_jmt_and_receipt_proofs: Some(false),
                    ..InspectReferenceTierInputFormsOverrides::default()
                }),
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
        priced_included,
        Err(
            ChainCompositionRefusal::PricedDeploymentRequiresSoftOrHigherTier {
                slot: ChainAcceptanceSlot::SettlementTier,
                attempted_tier: SettlementTierIdentifier::Included,
            }
        )
    );
    assert_eq!(
        below_floor,
        Err(ChainCompositionRefusal::InsufficientSettlementTier {
            slot: ChainAcceptanceSlot::SettlementTier,
            attempted_tier: SettlementTierIdentifier::Soft,
            required_floor: SettlementTierIdentifier::Hard,
        })
    );
    assert_eq!(
        pricing_mismatch,
        Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::SettlementTier,
        })
    );
    assert_eq!(
        proof_flag_mismatch,
        Err(
            ChainCompositionRefusal::InadmissibleProofTransportOperation {
                chain: ChainIdentifier::ChainPq,
                slot: ChainAcceptanceSlot::ProofTransportPacket,
            }
        )
    );
} // accept_chain_settlement_reference_and_inspect_tier_refuse_layout_pricing_proof_and_floor_violations

/// Covers: IC-05, BRANCH-ACCEPT-SETTLEMENT-REFERENCE-VALID
/// Contract: CurrentSettlementReference and InspectReferenceTier compute their output forms when word layout, pricing/proof parity, and settlement-tier floors hold.
/// Arrange: valid Base CurrentSettlementReference and ChainPq InspectReferenceTier params and payloads.
/// Act: invoke accept_chain over both operations.
/// Assert: returns exact CurrentSettlementReferenceOutputForms and InspectReferenceTierOutputForms.
#[test]
fn accept_chain_settlement_reference_and_inspect_tier_compute_valid_output_forms() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let current_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::CurrentSettlementReference),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let current_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::CurrentSettlementReference(
            build_current_settlement_reference_input_forms(
                CurrentSettlementReferenceInputFormsOverrides {
                    target_settlement_tier: Some(SettlementTierIdentifier::Hard),
                    ..CurrentSettlementReferenceInputFormsOverrides::default()
                },
            ),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });
    let inspect_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::InspectReferenceTier),
                expected_chain: Some(ChainIdentifier::ChainPq),
                is_priced_deployment: Some(true),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let inspect_payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::InspectReferenceTier(
            build_inspect_reference_tier_input_forms(InspectReferenceTierInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::ChainPq),
                required_minimum_tier: Some(SettlementTierIdentifier::Settled),
                is_priced_deployment: Some(true),
                requires_ct_jmt_and_receipt_proofs: Some(true),
                ..InspectReferenceTierInputFormsOverrides::default()
            }),
        )),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let current_out = accept_chain(&deps, current_params, current_payload);
    let inspect_out = accept_chain(&deps, inspect_params, inspect_payload);

    // Assert
    assert_eq!(
        current_out,
        Ok(ChainOutputForms::CurrentSettlementReference(
            CurrentSettlementReferenceOutputForms {
                chain_identifier: ChainIdentifier::Base,
                word_layout: ChainWordLayout::EvmWords256,
                settlement_tier: SettlementTierIdentifier::Hard,
            }
        ))
    );
    assert_eq!(
        inspect_out,
        Ok(ChainOutputForms::InspectReferenceTier(
            InspectReferenceTierOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                word_layout: ChainWordLayout::PqWords512,
                effective_minimum_tier: SettlementTierIdentifier::Settled,
                is_priced_deployment: true,
                requires_ct_jmt_and_receipt_proofs: true,
            }
        ))
    );
} // accept_chain_settlement_reference_and_inspect_tier_compute_valid_output_forms
