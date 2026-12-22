//! Unit tests for member-declaration, closure-capacity, finality, crash-repetition, forward execution-scope, and required inner-collaborator admission checks in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::ContentTermsFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PostAdmissionRefusalProfile,
    PublishKeyHierarchyFormOverrides, PublishStageCrashRepetitionBehavior,
    PublishStageFinalityDeclarationOverrides, PublishStageFinalityMode,
    PublishStageInnerFamilyKind, PublishStageInputFormsOverrides,
    PublishStageMemberDeclarationOverrides, PublishStageOperationKind,
    PublishStagePlanParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_stage_finality_declaration, build_publish_stage_input_forms,
    build_publish_stage_member_declaration, build_publish_stage_plan_params,
};

use super::{PublishStageCompositionRefusal, admit_publish_stage_composition};

/// Covers: IC-05, PC-01, PC-02, LC-03, LI-01, FF-09, R10, BRANCH-ACCEPT-OPERATION-NOT-ACCEPTED, BRANCH-ACCEPT-CHAIN-NAMESPACE-NOT-ACCEPTED, BRANCH-ACCEPT-PRICING-TIER-NOT-ACCEPTED, BRANCH-ACCEPT-KEY-LINEAGE-NOT-ACCEPTED, BRANCH-ACCEPT-KDF-SUITE-NOT-ACCEPTED, BRANCH-ACCEPT-CONTENT-TERMS-NOT-ACCEPTED, BRANCH-ACCEPT-DISCLOSURE-MODE-NOT-ACCEPTED, BRANCH-ACCEPT-STATEMENT-FORM-NOT-ACCEPTED, BRANCH-ACCEPT-CREDENTIAL-FORM-NOT-ACCEPTED, BRANCH-ACCEPT-CLOSURE-MODE-NOT-ACCEPTED
/// Contract: admit_publish_stage_composition refuses any planned operation, chain namespace, pricing tier, key lineage, KDF suite, content-terms form, disclosure mode, statement form, credential form, or closure mode omitted by the member declaration.
/// Arrange: default explicit-publisher ChainPq plan and inputs paired with ten restricted PublishStageMemberDeclaration cases (each omitting one planned attribute, with chain_namespace_not_accepted also restricting accepted_pricing_tiers to satisfy PublishStageMemberDeclaration::try_new while proving chain namespace precedes pricing tier).
/// Act: invoke admit_publish_stage_composition for each restricted member declaration case.
/// Assert: each call returns the exact typed *NotAccepted refusal carrying the rejected planned value.
#[test]
fn refuses_unaccepted_member_declaration_capabilities_in_order() {
    // Arrange
    let plan = build_publish_stage_plan_params(Default::default());
    let inputs = build_publish_stage_input_forms(Default::default());
    let cases = [
        (
            "operation_not_accepted",
            "BRANCH-ACCEPT-OPERATION-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                supported_operations: Some(BTreeSet::from([
                    PublishStageOperationKind::DerivePublisherKeys,
                ])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::OperationNotAccepted {
                operation: PublishStageOperationKind::PublishDeployment,
            },
        ),
        (
            "chain_namespace_not_accepted",
            "BRANCH-ACCEPT-CHAIN-NAMESPACE-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
                accepted_pricing_tiers: Some(BTreeSet::from([
                    CatalogPricingTier::ExplicitZeroPricePublic,
                ])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::ChainNamespaceNotAccepted {
                chain_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "pricing_tier_not_accepted",
            "BRANCH-ACCEPT-PRICING-TIER-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_pricing_tiers: Some(BTreeSet::from([
                    CatalogPricingTier::ExplicitZeroPricePublic,
                ])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::PricingTierNotAccepted {
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            },
        ),
        (
            "key_lineage_not_accepted",
            "BRANCH-ACCEPT-KEY-LINEAGE-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_key_lineages: Some(BTreeSet::from([
                    KeyDerivationLineage::FirstFinderRandom,
                ])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::KeyLineageNotAccepted {
                lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
            },
        ),
        (
            "kdf_suite_not_accepted",
            "BRANCH-ACCEPT-KDF-SUITE-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_kdf_suites: Some(BTreeSet::from([SuiteKdfIdentifier::Blake3Keyed])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::KdfSuiteNotAccepted {
                kdf_suite: SuiteKdfIdentifier::Kmac256,
            },
        ),
        (
            "content_terms_not_accepted",
            "BRANCH-ACCEPT-CONTENT-TERMS-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_content_terms_forms: Some(BTreeSet::from([
                    ContentTermsFormDescriptor::ProjectPackage,
                ])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::ContentTermsFormNotAccepted {
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
            },
        ),
        (
            "disclosure_mode_not_accepted",
            "BRANCH-ACCEPT-DISCLOSURE-MODE-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_disclosure_modes: Some(BTreeSet::from([
                    PlaintextRootDisclosureMode::Keyed,
                ])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::DisclosureModeNotAccepted {
                disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
        ),
        (
            "statement_form_not_accepted",
            "BRANCH-ACCEPT-STATEMENT-FORM-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_statement_forms: Some(BTreeSet::from([
                    CompatibilityStatementFormDescriptor::HybridDualCombiner,
                ])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::StatementFormNotAccepted {
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "credential_form_not_accepted",
            "BRANCH-ACCEPT-CREDENTIAL-FORM-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_credential_forms: Some(BTreeSet::from([CredentialForm::C12MpCat3Asset])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::CredentialFormNotAccepted {
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "closure_mode_not_accepted",
            "BRANCH-ACCEPT-CLOSURE-MODE-NOT-ACCEPTED",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                accepted_closure_modes: Some(BTreeSet::from([
                    DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
                ])),
                ..Default::default()
            }),
            PublishStageCompositionRefusal::ClosureModeNotAccepted {
                closure_mode: DependencyClosureMode::LeafPackageZeroDependencies,
            },
        ),
    ];

    for (case_name, branch_tag, declaration, expected_refusal) in cases {
        // Act
        let result = admit_publish_stage_composition(&declaration, &plan, &inputs);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name} ({branch_tag})");
    }
} // refuses_unaccepted_member_declaration_capabilities_in_order

/// Covers: IC-05, FF-09, BRANCH-ACCEPT-CLOSURE-COUNT-EXCEEDS-CAPACITY
/// Contract: admit_publish_stage_composition refuses a planned closure dependency count strictly greater than declaration.max_closure_dependencies().
/// Arrange: member declaration with max_closure_dependencies == 3, plan declaring 4 dependencies under VerifyPresentAndBootstrapAbsentAsEscrow, and default inputs.
/// Act: call admit_publish_stage_composition.
/// Assert: returns Err(ClosureDependencyCountExceedsDeclarationCapacity { declared_count: 4, declaration_max_count: 3 }).
#[test]
fn refuses_closure_dependency_count_exceeding_declaration_capacity() {
    // Arrange
    let declaration =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            max_closure_dependencies: Some(3),
            ..Default::default()
        });
    let plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        dependency_closure_mode: Some(
            DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
        ),
        declared_closure_dependency_count: Some(4),
        ..Default::default()
    });
    let inputs = build_publish_stage_input_forms(Default::default());

    // Act
    let result = admit_publish_stage_composition(&declaration, &plan, &inputs);

    // Assert
    assert_eq!(
        result,
        Err(
            PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity {
                declared_count: 4,
                declaration_max_count: 3,
            }
        )
    );
} // refuses_closure_dependency_count_exceeding_declaration_capacity

/// Covers: IC-05, BRANCH-ACCEPT-FINALITY-MODE-NOT-DECLARED
/// Contract: admit_publish_stage_composition refuses a planned PublishStageFinalityMode absent from declaration.finality_declarations.
/// Arrange: member declaration declaring only Compensable finality, plan requesting Terminal finality, and default inputs.
/// Act: call admit_publish_stage_composition.
/// Assert: returns Err(FinalityModeNotDeclared { finality_mode: PublishStageFinalityMode::Terminal }).
#[test]
fn refuses_undeclared_finality_mode() {
    // Arrange
    let compensable = build_publish_stage_finality_declaration(Default::default());
    let declaration =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            finality_declarations: Some(BTreeMap::from([(
                PublishStageFinalityMode::Compensable,
                compensable,
            )])),
            ..Default::default()
        });
    let plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        finality_mode: Some(PublishStageFinalityMode::Terminal),
        ..Default::default()
    });
    let inputs = build_publish_stage_input_forms(Default::default());

    // Act
    let result = admit_publish_stage_composition(&declaration, &plan, &inputs);

    // Assert
    assert_eq!(
        result,
        Err(PublishStageCompositionRefusal::FinalityModeNotDeclared {
            finality_mode: PublishStageFinalityMode::Terminal,
        })
    );
} // refuses_undeclared_finality_mode

/// Covers: IC-05, BRANCH-ACCEPT-CRASH-REPETITION-NOT-ADMITTED
/// Contract: admit_publish_stage_composition refuses a crash-repeatable finality declaration when plan_params.admit_crash_repetition() is false, and admits it when true.
/// Arrange: member declaration whose Resumable finality entry requires plan crash-repetition admission, two plans differing solely in admit_crash_repetition (false vs true), and default inputs.
/// Act: call admit_publish_stage_composition with admit_crash_repetition == false and with admit_crash_repetition == true.
/// Assert: false returns Err(CrashRepetitionNotAdmitted { operation: PublishDeployment, finality_mode: Resumable }) and true returns Ok(_).
#[test]
fn refuses_unadmitted_crash_repetition_and_admits_when_plan_allows_it() {
    // Arrange
    let resumable_repeat =
        build_publish_stage_finality_declaration(PublishStageFinalityDeclarationOverrides {
            finality_mode: Some(PublishStageFinalityMode::Resumable),
            crash_repetition: Some(
                PublishStageCrashRepetitionBehavior::MayRepeatAfterCrashRequiresPlanAdmission,
            ),
            refusal_profile: Some(PostAdmissionRefusalProfile::NeverRefusesAfterAdmission),
            ..Default::default()
        });
    let declaration =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            finality_declarations: Some(BTreeMap::from([(
                PublishStageFinalityMode::Resumable,
                resumable_repeat,
            )])),
            ..Default::default()
        });
    let refused_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        finality_mode: Some(PublishStageFinalityMode::Resumable),
        admit_crash_repetition: Some(false),
        ..Default::default()
    });
    let admitted_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        finality_mode: Some(PublishStageFinalityMode::Resumable),
        admit_crash_repetition: Some(true),
        ..Default::default()
    });
    let inputs = build_publish_stage_input_forms(Default::default());

    // Act
    let refused = admit_publish_stage_composition(&declaration, &refused_plan, &inputs);
    let admitted = admit_publish_stage_composition(&declaration, &admitted_plan, &inputs);

    // Assert
    assert_eq!(
        refused,
        Err(PublishStageCompositionRefusal::CrashRepetitionNotAdmitted {
            operation: PublishStageOperationKind::PublishDeployment,
            finality_mode: PublishStageFinalityMode::Resumable,
        })
    );
    assert!(admitted.is_ok());
} // refuses_unadmitted_crash_repetition_and_admits_when_plan_allows_it

/// Covers: IC-05, BRANCH-ACCEPT-INVALID-FORWARD-EXECUTION-SCOPE
/// Contract: admit_publish_stage_composition refuses SagaCompensation and SagaFinalizer execution scopes on forward stage admission while admitting StageExecution and InnerFamilyCall.
/// Arrange: four member declarations whose Compensable finality declaration varies across SagaCompensation, SagaFinalizer, StageExecution, and InnerFamilyCall, with default plan and inputs.
/// Act: invoke admit_publish_stage_composition against each execution scope case.
/// Assert: SagaCompensation and SagaFinalizer fail with InvalidForwardExecutionScope carrying the exact actual_scope, while StageExecution and InnerFamilyCall succeed.
#[test]
fn refuses_compensation_and_finalizer_scopes_on_forward_admission() {
    // Arrange
    let plan = build_publish_stage_plan_params(Default::default());
    let inputs = build_publish_stage_input_forms(Default::default());
    let refused_cases = [
        (
            "saga_compensation_refused",
            "BRANCH-ACCEPT-INVALID-FORWARD-EXECUTION-SCOPE",
            ExecutionIdempotencyScopeKind::SagaCompensation,
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                finality_declarations: Some(BTreeMap::from([(
                    PublishStageFinalityMode::Compensable,
                    build_publish_stage_finality_declaration(
                        PublishStageFinalityDeclarationOverrides {
                            execution_scope_kind: Some(
                                ExecutionIdempotencyScopeKind::SagaCompensation,
                            ),
                            ..Default::default()
                        },
                    ),
                )])),
                ..Default::default()
            }),
        ),
        (
            "saga_finalizer_refused",
            "BRANCH-ACCEPT-INVALID-FORWARD-EXECUTION-SCOPE",
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                finality_declarations: Some(BTreeMap::from([(
                    PublishStageFinalityMode::Compensable,
                    build_publish_stage_finality_declaration(
                        PublishStageFinalityDeclarationOverrides {
                            execution_scope_kind: Some(
                                ExecutionIdempotencyScopeKind::SagaFinalizer,
                            ),
                            ..Default::default()
                        },
                    ),
                )])),
                ..Default::default()
            }),
        ),
    ];
    let admitted_cases = [
        (
            "stage_execution_admitted",
            "BRANCH-ACCEPT-INVALID-FORWARD-EXECUTION-SCOPE",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                finality_declarations: Some(BTreeMap::from([(
                    PublishStageFinalityMode::Compensable,
                    build_publish_stage_finality_declaration(
                        PublishStageFinalityDeclarationOverrides {
                            execution_scope_kind: Some(
                                ExecutionIdempotencyScopeKind::StageExecution,
                            ),
                            ..Default::default()
                        },
                    ),
                )])),
                ..Default::default()
            }),
        ),
        (
            "inner_family_call_admitted",
            "BRANCH-ACCEPT-INVALID-FORWARD-EXECUTION-SCOPE",
            build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
                finality_declarations: Some(BTreeMap::from([(
                    PublishStageFinalityMode::Compensable,
                    build_publish_stage_finality_declaration(
                        PublishStageFinalityDeclarationOverrides {
                            execution_scope_kind: Some(
                                ExecutionIdempotencyScopeKind::InnerFamilyCall,
                            ),
                            ..Default::default()
                        },
                    ),
                )])),
                ..Default::default()
            }),
        ),
    ];

    for (case_name, branch_tag, scope, declaration) in refused_cases {
        // Act
        let result = admit_publish_stage_composition(&declaration, &plan, &inputs);

        // Assert
        assert_eq!(
            result,
            Err(
                PublishStageCompositionRefusal::InvalidForwardExecutionScope {
                    finality_mode: PublishStageFinalityMode::Compensable,
                    actual_scope: scope,
                }
            ),
            "{case_name} ({branch_tag})"
        );
    }
    for (case_name, branch_tag, declaration) in admitted_cases {
        // Act
        let result = admit_publish_stage_composition(&declaration, &plan, &inputs);

        // Assert
        assert!(result.is_ok(), "{case_name} ({branch_tag})");
    }
} // refuses_compensation_and_finalizer_scopes_on_forward_admission

/// Covers: IC-05, PC-01, PC-02, FF-09, R10, BRANCH-ACCEPT-REQUIRED-INNER-FAMILY-MISSING
/// Contract: admit_publish_stage_composition enforces exact operation-specific required inner families in canonical PublishStageInnerFamilyKind::ALL ascending Ord order, requiring Ingest on PublishDeployment iff closure mode is VerifyPresentAndBootstrapAbsentAsEscrow.
/// Arrange: plans for DerivePublisherKeys, PublishDeployment (leaf vs closure bootstrap), BootstrapDependencyClosure, and SetDynamicPricingAndMint paired with member declarations omitting required inner families (including multi-missing cases to verify earliest-Ord selection) and minimal exact sets.
/// Act: call admit_publish_stage_composition across each missing-family and exact-minimal-family case.
/// Assert: missing required families return RequiredInnerFamilyMissing for the earliest missing family in ascending Ord order; PublishDeployment leaf succeeds without Ingest while PublishDeployment bootstrap refuses missing Ingest; minimal exact collaborator sets for DerivePublisherKeys and SetDynamicPricingAndMint succeed.
#[test]
fn enforces_required_inner_families_per_operation_in_canonical_ord_order() {
    // Arrange
    let inputs = build_publish_stage_input_forms(Default::default());
    let escrow_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        payment_asset_form: Some(None),
        publisher_seed_form: Some(None),
        authority_proof_class: Some(None),
        claim_voucher_form: Some(None),
        ..Default::default()
    });
    let derive_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::DerivePublisherKeys),
        ..Default::default()
    });
    let publish_leaf_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::PublishDeployment),
        dependency_closure_mode: Some(DependencyClosureMode::LeafPackageZeroDependencies),
        declared_closure_dependency_count: Some(0),
        ..Default::default()
    });
    let publish_bootstrap_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::PublishDeployment),
        dependency_closure_mode: Some(
            DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
        ),
        declared_closure_dependency_count: Some(1),
        ..Default::default()
    });
    let escrow_hierarchy = build_publish_key_hierarchy_form(PublishKeyHierarchyFormOverrides {
        lineage: Some(KeyDerivationLineage::FirstFinderRandom),
        publisher_seed_form: Some(None),
        ..Default::default()
    });
    let escrow_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
        catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
        key_hierarchy_form: Some(escrow_hierarchy),
        dependency_closure_mode: Some(
            DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
        ),
        declared_closure_dependency_count: Some(1),
        ..Default::default()
    });
    let mint_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::SetDynamicPricingAndMint),
        ..Default::default()
    });

    let derive_minimal =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            fixed_inner_families: Some(BTreeSet::from([
                PublishStageInnerFamilyKind::Kdf,
                PublishStageInnerFamilyKind::Kem,
                PublishStageInnerFamilyKind::Hashing,
                PublishStageInnerFamilyKind::Identity,
                PublishStageInnerFamilyKind::IdempotencyStore,
            ])),
            ..Default::default()
        });
    let derive_missing_kdf_and_identity =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            fixed_inner_families: Some(BTreeSet::from([
                PublishStageInnerFamilyKind::Kem,
                PublishStageInnerFamilyKind::Hashing,
                PublishStageInnerFamilyKind::IdempotencyStore,
            ])),
            ..Default::default()
        });
    let without_ingest =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            fixed_inner_families: Some(BTreeSet::from([
                PublishStageInnerFamilyKind::Kdf,
                PublishStageInnerFamilyKind::Kem,
                PublishStageInnerFamilyKind::Hashing,
                PublishStageInnerFamilyKind::Cipher,
                PublishStageInnerFamilyKind::SidecarStage,
                PublishStageInnerFamilyKind::PublisherProof,
                PublishStageInnerFamilyKind::Identity,
                PublishStageInnerFamilyKind::Chain,
                PublishStageInnerFamilyKind::Submission,
                PublishStageInnerFamilyKind::SeedHost,
                PublishStageInnerFamilyKind::IdempotencyStore,
            ])),
            ..Default::default()
        });
    let escrow_missing_cipher_and_seed_host =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            fixed_inner_families: Some(BTreeSet::from([
                PublishStageInnerFamilyKind::Kdf,
                PublishStageInnerFamilyKind::Kem,
                PublishStageInnerFamilyKind::Hashing,
                PublishStageInnerFamilyKind::SidecarStage,
                PublishStageInnerFamilyKind::Identity,
                PublishStageInnerFamilyKind::Chain,
                PublishStageInnerFamilyKind::Submission,
                PublishStageInnerFamilyKind::Ingest,
                PublishStageInnerFamilyKind::IdempotencyStore,
            ])),
            ..Default::default()
        });
    let mint_minimal =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            fixed_inner_families: Some(BTreeSet::from([
                PublishStageInnerFamilyKind::Kem,
                PublishStageInnerFamilyKind::PublisherProof,
                PublishStageInnerFamilyKind::Identity,
                PublishStageInnerFamilyKind::Chain,
                PublishStageInnerFamilyKind::Submission,
                PublishStageInnerFamilyKind::IdempotencyStore,
            ])),
            ..Default::default()
        });
    let mint_missing_publisher_proof_and_chain =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            fixed_inner_families: Some(BTreeSet::from([
                PublishStageInnerFamilyKind::Kem,
                PublishStageInnerFamilyKind::Identity,
                PublishStageInnerFamilyKind::Submission,
                PublishStageInnerFamilyKind::IdempotencyStore,
            ])),
            ..Default::default()
        });

    // Act
    let derive_ok = admit_publish_stage_composition(&derive_minimal, &derive_plan, &inputs);
    let derive_err =
        admit_publish_stage_composition(&derive_missing_kdf_and_identity, &derive_plan, &inputs);
    let publish_leaf_ok =
        admit_publish_stage_composition(&without_ingest, &publish_leaf_plan, &inputs);
    let publish_bootstrap_err =
        admit_publish_stage_composition(&without_ingest, &publish_bootstrap_plan, &inputs);
    let escrow_err = admit_publish_stage_composition(
        &escrow_missing_cipher_and_seed_host,
        &escrow_plan,
        &escrow_inputs,
    );
    let mint_ok = admit_publish_stage_composition(&mint_minimal, &mint_plan, &inputs);
    let mint_err = admit_publish_stage_composition(
        &mint_missing_publisher_proof_and_chain,
        &mint_plan,
        &inputs,
    );

    // Assert
    assert!(derive_ok.is_ok());
    assert_eq!(
        derive_err,
        Err(PublishStageCompositionRefusal::RequiredInnerFamilyMissing {
            operation: PublishStageOperationKind::DerivePublisherKeys,
            inner_family: PublishStageInnerFamilyKind::Kdf,
        })
    );
    assert!(publish_leaf_ok.is_ok());
    assert_eq!(
        publish_bootstrap_err,
        Err(PublishStageCompositionRefusal::RequiredInnerFamilyMissing {
            operation: PublishStageOperationKind::PublishDeployment,
            inner_family: PublishStageInnerFamilyKind::Ingest,
        })
    );
    assert_eq!(
        escrow_err,
        Err(PublishStageCompositionRefusal::RequiredInnerFamilyMissing {
            operation: PublishStageOperationKind::BootstrapDependencyClosure,
            inner_family: PublishStageInnerFamilyKind::Cipher,
        })
    );
    assert!(mint_ok.is_ok());
    assert_eq!(
        mint_err,
        Err(PublishStageCompositionRefusal::RequiredInnerFamilyMissing {
            operation: PublishStageOperationKind::SetDynamicPricingAndMint,
            inner_family: PublishStageInnerFamilyKind::PublisherProof,
        })
    );
} // enforces_required_inner_families_per_operation_in_canonical_ord_order
