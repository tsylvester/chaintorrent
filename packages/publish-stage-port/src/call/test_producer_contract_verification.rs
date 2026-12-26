//! Unit tests for `run_publish_stage_producer_contract` output receipt conformance failures and four-operation plus `ResumeByKey` full-suite verification in [`super`].

use std::collections::BTreeMap;
use std::future::ready;

use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    UpstreamAttestationPresence, build_deployment_hash_card_product,
};
use protocol_products::deployment_identity::{
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, build_interval_index,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, GroupIndexProductOverrides, PieceGeometryForm,
    PieceGeometryProductOverrides, build_group_index_product, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    PublishKeyHierarchyFormOverrides, PublishStageIdentifier, PublishStageInputFormsOverrides,
    PublishStageOperationKind, PublishStageOutputSlotRole, PublishStagePlanParamsOverrides,
    build_publish_key_hierarchy_form, build_publish_stage_input_forms,
    build_publish_stage_plan_params,
};
use crate::port::{
    AbsentEscrowDependencyTargetOverrides, BootstrapDependencyClosureInputOverrides,
    BoxedPublishStagePort, DependencyClosureBootstrapTarget, DerivePublisherKeysInputOverrides,
    IPublishStagePort, PresentDependencyTargetOverrides, PublishDeploymentOutputOverrides,
    PublishInvocationEnvelope, PublishStageCallFuture, PublishStageInput, PublishStageOutput,
    PublishStagePayload, PublishStagePayloadOverrides, PublishStagePortParams,
    PublishStageSettlementObservation, PublishStageSettlementQueryFuture,
    PublishStageSettlementQueryPayload, SetDynamicPricingAndMintInputOverrides,
    SetDynamicPricingAndMintOutputOverrides, build_absent_escrow_dependency_target,
    build_bootstrap_dependency_closure_input, build_derive_publisher_keys_input,
    build_present_dependency_target, build_publish_deployment_output, build_publish_stage_payload,
    build_set_dynamic_pricing_and_mint_input, build_set_dynamic_pricing_and_mint_output,
};

use super::test_harness::{AlignedSuccessPort, poll_ready};
use super::{
    PublishStageCallDepsOverrides, PublishStageMemberBindingOverrides,
    PublishStageProducerContractCaseOverrides, PublishStageProducerContractDepsOverrides,
    PublishStageProducerContractErrorReturn, PublishStageProducerContractParamsOverrides,
    PublishStageProducerContractPayload, PublishStageProducerContractPayloadOverrides,
    build_publish_stage_call_deps, build_publish_stage_member_binding,
    build_publish_stage_producer_contract_case, build_publish_stage_producer_contract_deps,
    build_publish_stage_producer_contract_params, build_publish_stage_producer_contract_payload,
    run_publish_stage_producer_contract,
};

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-PRODUCER-CONTRACT-RECEIPT-CONFORMANCE-FAILED
/// Contract: run_publish_stage_producer_contract returns OutputReceiptConformanceFailed naming the failing output slot when an emitted hash card, ciphertext locator, or mint interval index fails receipt conformance.
/// Arrange: three stub ports emitting (1) mismatched hash card form, (2) mismatched ciphertext locator form, and (3) PostGenesisPositive interval index on SetDynamicPricingAndMint.
/// Act: invoke run_publish_stage_producer_contract against each stub port.
/// Assert: each fails with OutputReceiptConformanceFailed naming DeploymentHashCard, CiphertextLocator, and DeliveryStatementAndProof respectively.
#[test]
fn producer_contract_reports_output_receipt_conformance_failures() {
    // Arrange
    struct BadHashCardPort;
    impl IPublishStagePort for BadHashCardPort {
        fn invoke<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStagePayload,
        ) -> PublishStageCallFuture<'a> {
            let bad_card =
                build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                    form_descriptor: Some(
                        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    ),
                    view: None,
                });
            Box::pin(ready(Ok(PublishStageOutput::PublishDeployment(Box::new(
                build_publish_deployment_output(PublishDeploymentOutputOverrides {
                    deployment_hash_card: Some(bad_card),
                    ..Default::default()
                }),
            )))))
        }
        fn observe_settlement<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStageSettlementQueryPayload,
        ) -> PublishStageSettlementQueryFuture<'a> {
            Box::pin(ready(Ok(
                PublishStageSettlementObservation::NoEffectRecorded,
            )))
        }
    }
    struct BadLocatorPort;
    impl IPublishStagePort for BadLocatorPort {
        fn invoke<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStagePayload,
        ) -> PublishStageCallFuture<'a> {
            let bad_locator = build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id:
                            protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            );
            Box::pin(ready(Ok(PublishStageOutput::PublishDeployment(Box::new(
                build_publish_deployment_output(PublishDeploymentOutputOverrides {
                    seeded_ciphertext_locators: Some(vec![bad_locator]),
                    ..Default::default()
                }),
            )))))
        }
        fn observe_settlement<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStageSettlementQueryPayload,
        ) -> PublishStageSettlementQueryFuture<'a> {
            Box::pin(ready(Ok(
                PublishStageSettlementObservation::NoEffectRecorded,
            )))
        }
    }
    struct BadIntervalMintPort;
    impl IPublishStagePort for BadIntervalMintPort {
        fn invoke<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStagePayload,
        ) -> PublishStageCallFuture<'a> {
            let bad_interval = build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                view: None,
            });
            Box::pin(ready(Ok(PublishStageOutput::SetDynamicPricingAndMint(
                Box::new(build_set_dynamic_pricing_and_mint_output(
                    SetDynamicPricingAndMintOutputOverrides {
                        interval_index: Some(bad_interval),
                        ..Default::default()
                    },
                )),
            ))))
        }
        fn observe_settlement<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStageSettlementQueryPayload,
        ) -> PublishStageSettlementQueryFuture<'a> {
            Box::pin(ready(Ok(
                PublishStageSettlementObservation::NoEffectRecorded,
            )))
        }
    }

    let params = build_publish_stage_producer_contract_params(
        PublishStageProducerContractParamsOverrides::default(),
    );
    let mint_case =
        build_publish_stage_producer_contract_case(PublishStageProducerContractCaseOverrides {
            plan_params: Some(build_publish_stage_plan_params(
                PublishStagePlanParamsOverrides {
                    operation: Some(PublishStageOperationKind::SetDynamicPricingAndMint),
                    ..Default::default()
                },
            )),
            payload: Some(build_publish_stage_payload(PublishStagePayloadOverrides {
                envelope: Some(PublishInvocationEnvelope::Fresh(
                    PublishStageInput::SetDynamicPricingAndMint(Box::new(
                        build_set_dynamic_pricing_and_mint_input(
                            SetDynamicPricingAndMintInputOverrides {
                                chain_id: Some(build_caip2_chain_id(
                                    Caip2ChainIdConstructorParamsOverrides {
                                        namespace: Some(Caip2ChainNamespace::ChainPq),
                                        chain_id: Some(1),
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                    )),
                )),
                ..Default::default()
            })),
            ..Default::default()
        });

    let cases: [(
        &str,
        &str,
        BoxedPublishStagePort,
        PublishStageProducerContractPayload,
        PublishStageOutputSlotRole,
    ); 3] = [
        (
            "wrong_hash_card_form",
            "BRANCH-PRODUCER-CONTRACT-RECEIPT-CONFORMANCE-FAILED",
            Box::new(BadHashCardPort),
            build_publish_stage_producer_contract_payload(
                PublishStageProducerContractPayloadOverrides::default(),
            ),
            PublishStageOutputSlotRole::DeploymentHashCard,
        ),
        (
            "wrong_ciphertext_locator_form",
            "BRANCH-PRODUCER-CONTRACT-RECEIPT-CONFORMANCE-FAILED",
            Box::new(BadLocatorPort),
            build_publish_stage_producer_contract_payload(
                PublishStageProducerContractPayloadOverrides::default(),
            ),
            PublishStageOutputSlotRole::CiphertextLocator,
        ),
        (
            "post_genesis_mint_interval",
            "BRANCH-PRODUCER-CONTRACT-RECEIPT-CONFORMANCE-FAILED",
            Box::new(BadIntervalMintPort),
            build_publish_stage_producer_contract_payload(
                PublishStageProducerContractPayloadOverrides {
                    cases: Some(vec![mint_case]),
                },
            ),
            PublishStageOutputSlotRole::DeliveryStatementAndProof,
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        &str,
        PublishStageProducerContractErrorReturn,
        PublishStageOutputSlotRole,
    )> = cases
        .into_iter()
        .map(|(case_name, branch_tag, port, payload, expected_slot)| {
            let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    PublishStageIdentifier::ExplicitPublisher,
                    build_publish_stage_member_binding(
                        port,
                        PublishStageMemberBindingOverrides::default(),
                    ),
                )])),
                ..Default::default()
            });
            let actual_err = poll_ready(run_publish_stage_producer_contract(
                &build_publish_stage_producer_contract_deps(&call_deps, Default::default()),
                params,
                payload,
            ))
            .expect_err("non-conforming emitted product must fail receipt conformance");
            (case_name, branch_tag, actual_err, expected_slot)
        })
        .collect();

    // Assert
    for (case_name, branch_tag, err, expected_slot) in results {
        match err {
            PublishStageProducerContractErrorReturn::OutputReceiptConformanceFailed {
                case_index,
                slot,
                detail,
            } => {
                assert_eq!(
                    case_index, 0,
                    "case {case_name} ({branch_tag}): expected case_index 0"
                );
                assert_eq!(
                    slot, expected_slot,
                    "case {case_name} ({branch_tag}): failing output slot mismatch"
                );
                assert!(
                    !detail.is_empty(),
                    "case {case_name} ({branch_tag}): diagnostic detail must be non-empty"
                );
            }
            PublishStageProducerContractErrorReturn::EmptyCaseList
            | PublishStageProducerContractErrorReturn::MemberNotRegistered { .. }
            | PublishStageProducerContractErrorReturn::CaseAdmissionRefused { .. }
            | PublishStageProducerContractErrorReturn::InvocationFailed { .. }
            | PublishStageProducerContractErrorReturn::OutputOperationMismatch { .. } => {
                panic!(
                    "case {case_name} ({branch_tag}): expected OutputReceiptConformanceFailed for {expected_slot:?}, got {err:?}"
                );
            }
        }
    }
} // producer_contract_reports_output_receipt_conformance_failures

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-PRODUCER-CONTRACT-ALL-CASES-VERIFIED
/// Contract: run_publish_stage_producer_contract verifies all four Fresh operations plus ResumeByKey through admission, call_publish_stage, and owning receipt decoders, returning exact verified_case_count and ordered verified_output_forms.
/// Arrange: AlignedSuccessPort deps and five coherent cases (all four operations Fresh + one PublishDeployment ResumeByKey).
/// Act: invoke run_publish_stage_producer_contract and poll to completion.
/// Assert: resolves to Ok with verified_case_count == 5 and verified_output_forms.len() == 5 matching each case's expected_hash_card_form().
#[test]
fn producer_contract_verifies_all_four_operations_and_resume_by_key() {
    // Arrange
    let call_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps = build_publish_stage_producer_contract_deps(
        &call_deps,
        PublishStageProducerContractDepsOverrides::default(),
    );
    let params = build_publish_stage_producer_contract_params(
        PublishStageProducerContractParamsOverrides::default(),
    );
    let evm_geom = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        }),
        view: None,
    });
    let chain_pq = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let derive_case =
        build_publish_stage_producer_contract_case(PublishStageProducerContractCaseOverrides {
            plan_params: Some(build_publish_stage_plan_params(
                PublishStagePlanParamsOverrides {
                    operation: Some(PublishStageOperationKind::DerivePublisherKeys),
                    ..Default::default()
                },
            )),
            payload: Some(build_publish_stage_payload(PublishStagePayloadOverrides {
                envelope: Some(PublishInvocationEnvelope::Fresh(
                    PublishStageInput::DerivePublisherKeys(Box::new(
                        build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
                            piece_geometry: Some(evm_geom.clone()),
                            target_group_indices: Some(vec![build_group_index_product(
                                GroupIndexProductOverrides {
                                    form: Some(GroupIndexForm::EvmAbi),
                                    view: None,
                                },
                            )]),
                            ..Default::default()
                        }),
                    )),
                )),
                ..Default::default()
            })),
            ..Default::default()
        });
    let publish_case = build_publish_stage_producer_contract_case(
        PublishStageProducerContractCaseOverrides::default(),
    );
    let bootstrap_case =
        build_publish_stage_producer_contract_case(PublishStageProducerContractCaseOverrides {
            plan_params: Some(build_publish_stage_plan_params(
                PublishStagePlanParamsOverrides {
                    operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
                    catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
                    key_hierarchy_form: Some(build_publish_key_hierarchy_form(
                        PublishKeyHierarchyFormOverrides {
                            lineage: Some(KeyDerivationLineage::FirstFinderRandom),
                            publisher_seed_form: Some(None),
                            ..Default::default()
                        },
                    )),
                    dependency_closure_mode: Some(
                        DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
                    ),
                    declared_closure_dependency_count: Some(2),
                    require_day_one_pq_key_commitment: Some(false),
                    ..Default::default()
                },
            )),
            input_forms: Some(build_publish_stage_input_forms(
                PublishStageInputFormsOverrides {
                    payment_asset_form: Some(None),
                    publisher_seed_form: Some(None),
                    authority_proof_class: Some(None),
                    claim_voucher_form: Some(None),
                    upstream_attestation_presence: Some(
                        UpstreamAttestationPresence::RecordedAbsence,
                    ),
                    ..Default::default()
                },
            )),
            payload: Some(build_publish_stage_payload(PublishStagePayloadOverrides {
                envelope: Some(PublishInvocationEnvelope::Fresh(
                    PublishStageInput::BootstrapDependencyClosure(Box::new(
                        build_bootstrap_dependency_closure_input(
                            BootstrapDependencyClosureInputOverrides {
                                chain_id: Some(chain_pq.clone()),
                                dependency_targets: Some(vec![
                                    DependencyClosureBootstrapTarget::Present(
                                        build_present_dependency_target(
                                            PresentDependencyTargetOverrides::default(),
                                        ),
                                    ),
                                    DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                                        build_absent_escrow_dependency_target(
                                            AbsentEscrowDependencyTargetOverrides {
                                                piece_geometry: Some(evm_geom),
                                                ..Default::default()
                                            },
                                        ),
                                    )),
                                ]),
                                ..Default::default()
                            },
                        ),
                    )),
                )),
                ..Default::default()
            })),
        });
    let mint_case =
        build_publish_stage_producer_contract_case(PublishStageProducerContractCaseOverrides {
            plan_params: Some(build_publish_stage_plan_params(
                PublishStagePlanParamsOverrides {
                    operation: Some(PublishStageOperationKind::SetDynamicPricingAndMint),
                    ..Default::default()
                },
            )),
            payload: Some(build_publish_stage_payload(PublishStagePayloadOverrides {
                envelope: Some(PublishInvocationEnvelope::Fresh(
                    PublishStageInput::SetDynamicPricingAndMint(Box::new(
                        build_set_dynamic_pricing_and_mint_input(
                            SetDynamicPricingAndMintInputOverrides {
                                chain_id: Some(chain_pq),
                                ..Default::default()
                            },
                        ),
                    )),
                )),
                ..Default::default()
            })),
            ..Default::default()
        });
    let resume_case =
        build_publish_stage_producer_contract_case(PublishStageProducerContractCaseOverrides {
            payload: Some(build_publish_stage_payload(PublishStagePayloadOverrides {
                envelope: Some(PublishInvocationEnvelope::ResumeByKey),
                ..Default::default()
            })),
            ..Default::default()
        });
    let cases = vec![
        derive_case,
        publish_case,
        bootstrap_case,
        mint_case,
        resume_case,
    ];
    let expected_hash_cards: Vec<_> = cases
        .iter()
        .map(|case| case.plan_params.expected_hash_card_form())
        .collect();

    // Act
    let success = poll_ready(run_publish_stage_producer_contract(
        &deps,
        params,
        build_publish_stage_producer_contract_payload(
            PublishStageProducerContractPayloadOverrides { cases: Some(cases) },
        ),
    ))
    .expect("all five coherent cases must pass producer contract");

    // Assert
    assert_eq!(success.verified_case_count, 5);
    assert_eq!(success.verified_output_forms.len(), 5);
    let actual_hash_cards: Vec<_> = success
        .verified_output_forms
        .iter()
        .map(|forms| forms.hash_card_form())
        .collect();
    assert_eq!(actual_hash_cards, expected_hash_cards);
} // producer_contract_verifies_all_four_operations_and_resume_by_key
