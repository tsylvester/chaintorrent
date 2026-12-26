//! Unit tests for `call_publish_stage` `Fresh` slot-alignment refusals on `BootstrapDependencyClosure` in [`super`].

use std::collections::BTreeMap;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProductConstructorParamsOverrides,
    build_content_terms_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_signed_intent_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceGeometryProductOverrides,
    build_piece_geometry_product,
};

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    PublishKeyHierarchyFormOverrides, PublishStageIdentifier, PublishStageInputFormsOverrides,
    PublishStageInputSlotRole, PublishStageOperationKind, PublishStagePlanParamsOverrides,
    build_publish_key_hierarchy_form, build_publish_stage_input_forms,
    build_publish_stage_plan_params,
};
use crate::error::{
    ContentTermsRejectionReason, PreEffectRefusalErrorParams, PublishStageError,
    PublishStageFailedCapability, PublishStagePreEffectDisposition,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction,
};
use crate::port::{
    AbsentEscrowDependencyTargetOverrides, BootstrapDependencyClosureInputOverrides,
    DependencyClosureBootstrapTarget, PresentDependencyTargetOverrides, PublishInvocationEnvelope,
    PublishStageInput, PublishStagePayloadOverrides, build_absent_escrow_dependency_target,
    build_bootstrap_dependency_closure_input, build_present_dependency_target,
    build_publish_stage_payload,
};

use super::test_harness::{PanicOnInvokePort, poll_ready};
use super::{
    PublishStageCallDepsOverrides, PublishStageCallParamsOverrides,
    PublishStageMemberBindingOverrides, build_publish_stage_call_deps,
    build_publish_stage_call_params, build_publish_stage_member_binding, call_publish_stage,
};

/// Covers: FF-09@v3, PC-02@v3, CR-05@v3, LC-03@v3, LI-01@v3, BRANCH-CALL-FRESH-BOOTSTRAP-CLOSURE-SLOT-REFUSED@v3
/// Contract: call_publish_stage refuses mismatched BootstrapDependencyClosureInput slots (chain namespace, target count, Present non-Plaintext root, and AbsentEscrow content terms and signed intent) without invoking the port while recovering absent-escrow single-use wrappers in topological order.
/// Arrange: PanicOnInvokePort deps, coherent BootstrapDependencyClosure params, and mismatched Fresh payloads.
/// Act: invoke call_publish_stage for each mismatched payload.
/// Assert: every case matches its whole expected PublishStageError and recovers absent-escrow single-use inputs unchanged by constant-time equality.
#[test]
fn call_publish_stage_refuses_mismatched_bootstrap_closure_slots_without_invoking_port() {
    // Arrange
    let deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(PanicOnInvokePort),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let params = build_publish_stage_call_params(PublishStageCallParamsOverrides {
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
    let chain_pq = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let evm_geom = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        }),
        view: None,
    });
    let cases = [
        (
            "wrong_chain_namespace",
            "BRANCH-CALL-FRESH-BOOTSTRAP-CLOSURE-SLOT-REFUSED@v3",
            build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
                chain_id: Some(build_caip2_chain_id(
                    Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::Eip155),
                        chain_id: Some(8453),
                    },
                )),
                ..Default::default()
            }),
            PublishStageInput::BootstrapDependencyClosure(Box::new(
                build_bootstrap_dependency_closure_input(
                    BootstrapDependencyClosureInputOverrides::default(),
                ),
            ))
            .into_unconsumed_single_use_inputs(),
            PublishStageFailedCapability::CatalogPolicyAdmission,
            PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::Eip155,
                pricing_tier: CatalogPricingTier::EscrowZeroPricePublic,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "wrong_target_count",
            "BRANCH-CALL-FRESH-BOOTSTRAP-CLOSURE-SLOT-REFUSED@v3",
            build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
                chain_id: Some(chain_pq.clone()),
                dependency_targets: Some(vec![DependencyClosureBootstrapTarget::Present(
                    build_present_dependency_target(PresentDependencyTargetOverrides::default()),
                )]),
                ..Default::default()
            }),
            Vec::new(),
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::DependencyClosurePlan,
            },
        ),
        (
            "present_non_plaintext_root",
            "BRANCH-CALL-FRESH-BOOTSTRAP-CLOSURE-SLOT-REFUSED@v3",
            build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
                chain_id: Some(chain_pq.clone()),
                dependency_targets: Some(vec![
                    DependencyClosureBootstrapTarget::Present(build_present_dependency_target(
                        PresentDependencyTargetOverrides {
                            dependency_plaintext_root: Some(build_merkle_root_product(
                                MerkleRootProductConstructorParamsOverrides {
                                    form: Some(MerkleRootForm::Ciphertext {
                                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                        codec_kind: MerkleCodecKind::EvmAbi,
                                    }),
                                    view: None,
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                        build_absent_escrow_dependency_target(
                            AbsentEscrowDependencyTargetOverrides {
                                piece_geometry: Some(evm_geom.clone()),
                                ..Default::default()
                            },
                        ),
                    )),
                ]),
                ..Default::default()
            }),
            PublishStageInput::BootstrapDependencyClosure(Box::new(
                build_bootstrap_dependency_closure_input(
                    BootstrapDependencyClosureInputOverrides::default(),
                ),
            ))
            .into_unconsumed_single_use_inputs(),
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::DependencyClosurePlan,
            },
        ),
        (
            "absent_escrow_wrong_content_terms",
            "BRANCH-CALL-FRESH-BOOTSTRAP-CLOSURE-SLOT-REFUSED@v3",
            build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
                chain_id: Some(chain_pq.clone()),
                dependency_targets: Some(vec![
                    DependencyClosureBootstrapTarget::Present(build_present_dependency_target(
                        PresentDependencyTargetOverrides::default(),
                    )),
                    DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                        build_absent_escrow_dependency_target(
                            AbsentEscrowDependencyTargetOverrides {
                                piece_geometry: Some(evm_geom.clone()),
                                escrow_content_terms: Some(build_content_terms_product(
                                    ContentTermsProductConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            ContentTermsFormDescriptor::ProjectPackage,
                                        ),
                                        view: None,
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                    )),
                ]),
                ..Default::default()
            }),
            PublishStageInput::BootstrapDependencyClosure(Box::new(
                build_bootstrap_dependency_closure_input(
                    BootstrapDependencyClosureInputOverrides::default(),
                ),
            ))
            .into_unconsumed_single_use_inputs(),
            PublishStageFailedCapability::ContentTermsBinding,
            PublishStageRecoveryAction::AttachCompliantContentTermsAndRetry,
            PublishStagePreEffectRefusalDetail::ContentTermsRejected {
                pricing_tier: CatalogPricingTier::EscrowZeroPricePublic,
                content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
                reason: ContentTermsRejectionReason::PolicyIncompatibleWithTier,
            },
        ),
        (
            "absent_escrow_wrong_signed_intent",
            "BRANCH-CALL-FRESH-BOOTSTRAP-CLOSURE-SLOT-REFUSED@v3",
            build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
                chain_id: Some(chain_pq),
                dependency_targets: Some(vec![
                    DependencyClosureBootstrapTarget::Present(build_present_dependency_target(
                        PresentDependencyTargetOverrides::default(),
                    )),
                    DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                        build_absent_escrow_dependency_target(
                            AbsentEscrowDependencyTargetOverrides {
                                piece_geometry: Some(evm_geom),
                                signed_intent: Some(build_signed_intent_product(
                                    SignedIntentConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SignedIntentFormDescriptor::EvmEip712,
                                        ),
                                        view: None,
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                    )),
                ]),
                ..Default::default()
            }),
            PublishStageInput::BootstrapDependencyClosure(Box::new(
                build_bootstrap_dependency_closure_input(
                    BootstrapDependencyClosureInputOverrides {
                        dependency_targets: Some(vec![
                            DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                                build_absent_escrow_dependency_target(
                                    AbsentEscrowDependencyTargetOverrides {
                                        signed_intent: Some(build_signed_intent_product(
                                            SignedIntentConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SignedIntentFormDescriptor::EvmEip712,
                                                ),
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
            ))
            .into_unconsumed_single_use_inputs(),
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::SignedIntentAndLocators,
            },
        ),
    ];

    // Act
    let results: Vec<(&str, &str, PublishStageError, PublishStageError)> = cases
        .into_iter()
        .map(
            |(
                case_name,
                branch_tag,
                input,
                expected_inputs,
                expected_cap,
                expected_action,
                expected_detail,
            )| {
                let payload = build_publish_stage_payload(PublishStagePayloadOverrides {
                    envelope: Some(PublishInvocationEnvelope::Fresh(
                        PublishStageInput::BootstrapDependencyClosure(Box::new(input)),
                    )),
                    ..Default::default()
                });
                let expected_err =
                    PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PublishStagePreEffectDisposition::ValueRefusal,
                        operation: PublishStageOperationKind::BootstrapDependencyClosure,
                        failed_capability: expected_cap,
                        recovery_action: expected_action,
                        detail: expected_detail,
                        unconsumed_single_use_inputs: expected_inputs,
                    });
                let actual_err = poll_ready(call_publish_stage(&deps, params, payload))
                    .expect_err("mismatched BootstrapDependencyClosure slot must refuse");
                (case_name, branch_tag, actual_err, expected_err)
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, actual_err, expected_err) in results {
        assert_eq!(
            actual_err, expected_err,
            "case {case_name} ({branch_tag}): outer PublishStageError mismatch"
        );
        assert_eq!(
            actual_err.into_unconsumed_single_use_inputs(),
            expected_err.into_unconsumed_single_use_inputs(),
            "case {case_name} ({branch_tag}): recovered single-use inputs must match by constant-time equality"
        );
    }
} // call_publish_stage_refuses_mismatched_bootstrap_closure_slots_without_invoking_port
