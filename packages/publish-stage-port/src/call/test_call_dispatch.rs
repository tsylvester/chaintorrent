//! Unit tests for `call_publish_stage` member lookup, `ResumeByKey` dispatch, and `Fresh` dispatch across all four operations in [`super`].

use std::collections::BTreeMap;

use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, GroupIndexProductOverrides, PieceGeometryForm,
    PieceGeometryProductOverrides, build_group_index_product, build_piece_geometry_product,
};

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    PublishKeyHierarchyFormOverrides, PublishStageIdentifier, PublishStageInputFormsOverrides,
    PublishStageOperationKind, PublishStagePlanParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_stage_input_forms, build_publish_stage_plan_params,
};
use crate::error::{
    PostEffectMemberErrorParamsOverrides, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction, build_post_effect_member_error_params,
    build_publish_stage_member_error,
};
use crate::port::{
    AbsentEscrowDependencyTargetOverrides, BootstrapDependencyClosureInputOverrides,
    DependencyClosureBootstrapTarget, DerivePublisherKeysInputOverrides,
    PresentDependencyTargetOverrides, PublishInvocationEnvelope, PublishStageInput,
    PublishStagePayloadOverrides, SetDynamicPricingAndMintInputOverrides,
    build_absent_escrow_dependency_target, build_bootstrap_dependency_closure_input,
    build_derive_publisher_keys_input, build_present_dependency_target,
    build_publish_stage_payload, build_set_dynamic_pricing_and_mint_input,
};

use super::test_harness::{
    AlignedSuccessPort, MemberSourceErrorPort, TestMemberSentinelError, poll_ready,
};
use super::{
    PublishStageCallDepsOverrides, PublishStageCallParamsOverrides,
    PublishStageMemberBindingOverrides, PublishStageProducerContractCaseOverrides,
    build_publish_stage_call_deps, build_publish_stage_call_params,
    build_publish_stage_member_binding, build_publish_stage_producer_contract_case,
    call_publish_stage,
};

/// Covers: PC-01@v3, PC-02@v3, CR-05@v3, R10@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: call_publish_stage refuses an unregistered PublishStageIdentifier ahead of acceptance and port dispatch, moving all single-use inputs into PublishStageError on Fresh and returning empty single-use inputs on ResumeByKey.
/// Arrange: empty PublishStageCallDeps, a Fresh PublishDeployment payload, and a ResumeByKey payload.
/// Act: invoke call_publish_stage for both payloads and poll both futures.
/// Assert: both fail with whole-error equality against expected UnselectedIdentifier ValueRefusal; Fresh recovers every single-use wrapper with identical constant-time content; ResumeByKey returns empty single-use inputs.
#[test]
fn call_publish_stage_refuses_unselected_identifier_and_recovers_single_use_inputs() {
    // Arrange
    let deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides::default());
    let params = build_publish_stage_call_params(PublishStageCallParamsOverrides::default());
    let fresh_payload = build_publish_stage_producer_contract_case(
        PublishStageProducerContractCaseOverrides::default(),
    )
    .payload;
    let expected_inputs = build_publish_stage_producer_contract_case(
        PublishStageProducerContractCaseOverrides::default(),
    )
    .payload
    .into_unconsumed_single_use_inputs();
    let expected_fresh_err =
        PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PublishStagePreEffectDisposition::ValueRefusal,
            operation: PublishStageOperationKind::PublishDeployment,
            failed_capability: PublishStageFailedCapability::FamilyDispatch,
            recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            detail: PublishStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: PublishStageIdentifier::ExplicitPublisher,
            },
            unconsumed_single_use_inputs: expected_inputs,
        });
    let resume_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let expected_resume_err =
        PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PublishStagePreEffectDisposition::ValueRefusal,
            operation: PublishStageOperationKind::PublishDeployment,
            failed_capability: PublishStageFailedCapability::FamilyDispatch,
            recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            detail: PublishStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: PublishStageIdentifier::ExplicitPublisher,
            },
            unconsumed_single_use_inputs: Vec::new(),
        });

    // Act
    let fresh_err = poll_ready(call_publish_stage(&deps, params, fresh_payload))
        .expect_err("unselected identifier must refuse Fresh payload");
    let resume_err = poll_ready(call_publish_stage(&deps, params, resume_payload))
        .expect_err("unselected identifier must refuse ResumeByKey payload");

    // Assert
    assert_eq!(fresh_err, expected_fresh_err);
    assert_eq!(
        fresh_err.into_unconsumed_single_use_inputs(),
        expected_fresh_err.into_unconsumed_single_use_inputs()
    );
    assert_eq!(resume_err, expected_resume_err);
    assert!(resume_err.into_unconsumed_single_use_inputs().is_empty());
} // call_publish_stage_refuses_unselected_identifier_and_recovers_single_use_inputs

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CALL-DISPATCH-RESUME-BY-KEY@v3
/// Contract: call_publish_stage dispatches ResumeByKey payloads directly to IPublishStagePort::invoke after acceptance passes, preserving both Ok outputs and opaque member error sources unchanged.
/// Arrange: registered deps with AlignedSuccessPort and MemberSourceErrorPort (post-effect) alongside ResumeByKey payloads.
/// Act: invoke call_publish_stage against both ports and poll to completion.
/// Assert: success port resolves to Ok(PublishDeployment); error port matches whole expected PublishStageError, downcasts to exact TestMemberSentinelError, and carries empty single-use inputs.
#[test]
fn call_publish_stage_dispatches_resume_by_key_and_preserves_member_outcome_and_source() {
    // Arrange
    let ok_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let err_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(MemberSourceErrorPort {
                    tag: "resume_settled_sentinel",
                    post_effect: true,
                }),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let params = build_publish_stage_call_params(PublishStageCallParamsOverrides::default());
    let resume_ok_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let resume_err_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let expected_err =
        PublishStageError::from_post_effect_member_source(build_post_effect_member_error_params(
            Box::new(TestMemberSentinelError {
                tag: "resume_settled_sentinel",
            }),
            PostEffectMemberErrorParamsOverrides {
                operation: Some(PublishStageOperationKind::PublishDeployment),
                ..Default::default()
            },
        ));

    // Act
    let ok_out = poll_ready(call_publish_stage(&ok_deps, params, resume_ok_payload))
        .expect("ResumeByKey against AlignedSuccessPort must succeed");
    let err_out = poll_ready(call_publish_stage(&err_deps, params, resume_err_payload))
        .expect_err("ResumeByKey against MemberSourceErrorPort must preserve member error");

    // Assert
    assert_eq!(
        ok_out.operation(),
        PublishStageOperationKind::PublishDeployment
    );
    assert_eq!(err_out, expected_err);
    assert_eq!(
        err_out.downcast_member_source::<TestMemberSentinelError>(),
        Some(&TestMemberSentinelError {
            tag: "resume_settled_sentinel",
        })
    );
    assert!(err_out.into_unconsumed_single_use_inputs().is_empty());
} // call_publish_stage_dispatches_resume_by_key_and_preserves_member_outcome_and_source

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CALL-DISPATCH-FRESH@v3
/// Contract: call_publish_stage admits coherent Fresh payloads for all four operations, dispatches directly to IPublishStagePort::invoke, and preserves both Ok outputs and pre-effect member-source errors with moved single-use inputs.
/// Arrange: coherent Fresh calls for all four PublishStageOperationKind variants against AlignedSuccessPort and a Fresh call against pre-effect MemberSourceErrorPort.
/// Act: invoke call_publish_stage across all four operations and the error-returning member port.
/// Assert: all four operations return matching PublishStageOutput variants, and the pre-effect member error matches whole expected PublishStageError, preserves TestMemberSentinelError, and recovers all single-use inputs unchanged.
#[test]
fn call_publish_stage_dispatches_coherent_fresh_calls_across_all_four_operations() {
    // Arrange
    let ok_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let err_deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(MemberSourceErrorPort {
                    tag: "fresh_pre_effect_sentinel",
                    post_effect: false,
                }),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let derive_params = build_publish_stage_call_params(PublishStageCallParamsOverrides {
        plan_params: Some(build_publish_stage_plan_params(
            PublishStagePlanParamsOverrides {
                operation: Some(PublishStageOperationKind::DerivePublisherKeys),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let derive_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_input(
                DerivePublisherKeysInputOverrides {
                    piece_geometry: Some(build_piece_geometry_product(
                        PieceGeometryProductOverrides {
                            form: Some(PieceGeometryForm::EvmAbi {
                                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                                extent_width: ExtentWireWidth::SixtyFour,
                            }),
                            view: None,
                        },
                    )),
                    target_group_indices: Some(vec![build_group_index_product(
                        GroupIndexProductOverrides {
                            form: Some(GroupIndexForm::EvmAbi),
                            view: None,
                        },
                    )]),
                    ..Default::default()
                },
            ))),
        )),
        ..Default::default()
    });
    let publish_params =
        build_publish_stage_call_params(PublishStageCallParamsOverrides::default());
    let publish_payload = build_publish_stage_producer_contract_case(
        PublishStageProducerContractCaseOverrides::default(),
    )
    .payload;
    let bootstrap_params = build_publish_stage_call_params(PublishStageCallParamsOverrides {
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
                upstream_attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let bootstrap_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::BootstrapDependencyClosure(Box::new(
                build_bootstrap_dependency_closure_input(
                    BootstrapDependencyClosureInputOverrides {
                        chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::ChainPq),
                                chain_id: Some(1),
                            },
                        )),
                        dependency_targets: Some(vec![
                            DependencyClosureBootstrapTarget::Present(
                                build_present_dependency_target(
                                    PresentDependencyTargetOverrides::default(),
                                ),
                            ),
                            DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                                build_absent_escrow_dependency_target(
                                    AbsentEscrowDependencyTargetOverrides {
                                        piece_geometry: Some(build_piece_geometry_product(
                                            PieceGeometryProductOverrides {
                                                form: Some(PieceGeometryForm::EvmAbi {
                                                    counter_layout:
                                                        CounterLayout::SixtyFourIvSixtyFour,
                                                    extent_width: ExtentWireWidth::SixtyFour,
                                                }),
                                                view: None,
                                            },
                                        )),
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
    });
    let mint_params = build_publish_stage_call_params(PublishStageCallParamsOverrides {
        plan_params: Some(build_publish_stage_plan_params(
            PublishStagePlanParamsOverrides {
                operation: Some(PublishStageOperationKind::SetDynamicPricingAndMint),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mint_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::SetDynamicPricingAndMint(Box::new(
                build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
                    chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(1),
                        },
                    )),
                    ..Default::default()
                }),
            )),
        )),
        ..Default::default()
    });
    let all_four = [
        (
            "derive_publisher_keys",
            "BRANCH-CALL-DISPATCH-FRESH@v3",
            derive_params,
            derive_payload,
        ),
        (
            "publish_deployment",
            "BRANCH-CALL-DISPATCH-FRESH@v3",
            publish_params,
            publish_payload,
        ),
        (
            "bootstrap_dependency_closure",
            "BRANCH-CALL-DISPATCH-FRESH@v3",
            bootstrap_params,
            bootstrap_payload,
        ),
        (
            "set_dynamic_pricing_and_mint",
            "BRANCH-CALL-DISPATCH-FRESH@v3",
            mint_params,
            mint_payload,
        ),
    ];
    let err_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_input(
                DerivePublisherKeysInputOverrides {
                    piece_geometry: Some(build_piece_geometry_product(
                        PieceGeometryProductOverrides {
                            form: Some(PieceGeometryForm::EvmAbi {
                                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                                extent_width: ExtentWireWidth::SixtyFour,
                            }),
                            view: None,
                        },
                    )),
                    target_group_indices: Some(vec![build_group_index_product(
                        GroupIndexProductOverrides {
                            form: Some(GroupIndexForm::EvmAbi),
                            view: None,
                        },
                    )]),
                    ..Default::default()
                },
            ))),
        )),
        ..Default::default()
    });
    let expected_inputs = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_input(
                DerivePublisherKeysInputOverrides {
                    piece_geometry: Some(build_piece_geometry_product(
                        PieceGeometryProductOverrides {
                            form: Some(PieceGeometryForm::EvmAbi {
                                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                                extent_width: ExtentWireWidth::SixtyFour,
                            }),
                            view: None,
                        },
                    )),
                    target_group_indices: Some(vec![build_group_index_product(
                        GroupIndexProductOverrides {
                            form: Some(GroupIndexForm::EvmAbi),
                            view: None,
                        },
                    )]),
                    ..Default::default()
                },
            ))),
        )),
        ..Default::default()
    })
    .into_unconsumed_single_use_inputs();
    let expected_member_err = build_publish_stage_member_error(
        Box::new(TestMemberSentinelError {
            tag: "fresh_pre_effect_sentinel",
        }),
        PreEffectMemberErrorParamsOverrides {
            operation: Some(PublishStageOperationKind::DerivePublisherKeys),
            unconsumed_single_use_inputs: Some(expected_inputs),
            ..Default::default()
        },
    );

    // Act
    let outputs: Vec<(
        &str,
        &str,
        PublishStageOperationKind,
        PublishStageOperationKind,
    )> = all_four
        .into_iter()
        .map(|(case_name, branch_tag, params, payload)| {
            let expected_op = params.plan_params.operation();
            let out = poll_ready(call_publish_stage(&ok_deps, params, payload))
                .expect("coherent Fresh payload must dispatch and succeed");
            (case_name, branch_tag, expected_op, out.operation())
        })
        .collect();
    let member_err = poll_ready(call_publish_stage(&err_deps, derive_params, err_payload))
        .expect_err("MemberSourceErrorPort must surface opaque member error");

    // Assert
    for (case_name, branch_tag, expected_op, actual_op) in outputs {
        assert_eq!(
            actual_op, expected_op,
            "case {case_name} ({branch_tag}): emitted operation mismatch"
        );
    }
    assert_eq!(member_err, expected_member_err);
    assert_eq!(
        member_err.downcast_member_source::<TestMemberSentinelError>(),
        Some(&TestMemberSentinelError {
            tag: "fresh_pre_effect_sentinel",
        })
    );
    assert_eq!(
        member_err.into_unconsumed_single_use_inputs(),
        expected_member_err.into_unconsumed_single_use_inputs()
    );
} // call_publish_stage_dispatches_coherent_fresh_calls_across_all_four_operations
