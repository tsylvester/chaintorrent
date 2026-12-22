//! Unit tests for `PublishStagePlanParams::try_new` and total expected-form projections in [`super`].

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteError, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    MAX_DEPENDENCY_CLOSURE_ENTRIES, PublishStageDeclarationError, PublishStageFinalityMode,
    PublishStageOperationKind, PublishStagePlanParams, SupplyIssuancePolicy,
};
use super::mock::{
    PublishKeyHierarchyFormConstructorParamsOverrides,
    PublishStagePlanParamsConstructorParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_stage_plan_params_constructor_params,
};

/// Covers: LC-03, LI-01, PC-01, PC-02, BRANCH-PLAN-PARAMS-REFUSE-TIER-ON-CHAIN, BRANCH-PLAN-PARAMS-REFUSE-HASH-CARD-RESOLVE, BRANCH-PLAN-PARAMS-REFUSE-DISCLOSURE, BRANCH-PLAN-PARAMS-REFUSE-CONTENT-TERMS, BRANCH-PLAN-PARAMS-REFUSE-STATEMENT-POLICY
/// Contract: PublishStagePlanParams::try_new refuses disallowed tiers on Eip155, upstream hash-card resolution refusals ahead of tier checks, disallowed disclosure modes, disallowed content-terms forms, and classical statement forms on ChainPq.
/// Arrange: six invalid plan parameter bundles targeting tier-on-chain, escrow keyed/project-package hash-card resolve refusals, explicit disclosure refusal, dogfood RightsHolder terms refusal, and ChainPq classical statement refusal.
/// Act: invoke PublishStagePlanParams::try_new on each bundle.
/// Assert: each bundle returns its exact PublishStageDeclarationError variant including unchanged upstream CompatibilitySuiteError variants.
#[test]
fn plan_params_refuses_catalog_policy_and_hash_card_resolution_violations() {
    // Arrange
    let escrow_keys =
        build_publish_key_hierarchy_form(PublishKeyHierarchyFormConstructorParamsOverrides {
            lineage: Some(KeyDerivationLineage::FirstFinderRandom),
            publisher_seed_form: Some(None),
            ..Default::default()
        });
    let general_on_base = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            chain_namespace: Some(Caip2ChainNamespace::Eip155),
            catalog_pricing_tier: Some(CatalogPricingTier::ExplicitPricedGeneralCatalog),
            ..Default::default()
        },
    );
    let escrow_keyed = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
            catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
            key_hierarchy_form: Some(escrow_keys),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            ..Default::default()
        },
    );
    let escrow_project_terms = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
            catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
            key_hierarchy_form: Some(escrow_keys),
            content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
            ..Default::default()
        },
    );
    let public_tier_keyed = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            catalog_pricing_tier: Some(CatalogPricingTier::ExplicitZeroPricePublic),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            ..Default::default()
        },
    );
    let dogfood_rights_holder = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            catalog_pricing_tier: Some(CatalogPricingTier::ExplicitPricedProjectDogfood),
            content_terms_form: Some(ContentTermsFormDescriptor::RightsHolder),
            ..Default::default()
        },
    );
    let classical_on_chain_pq = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            chain_namespace: Some(Caip2ChainNamespace::ChainPq),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            ..Default::default()
        },
    );

    // Act
    let r_tier = PublishStagePlanParams::try_new(general_on_base);
    let r_escrow_keyed = PublishStagePlanParams::try_new(escrow_keyed);
    let r_escrow_terms = PublishStagePlanParams::try_new(escrow_project_terms);
    let r_disclosure = PublishStagePlanParams::try_new(public_tier_keyed);
    let r_terms = PublishStagePlanParams::try_new(dogfood_rights_holder);
    let r_stmt = PublishStagePlanParams::try_new(classical_on_chain_pq);

    // Assert
    assert_eq!(
        r_tier,
        Err(
            PublishStageDeclarationError::PricingTierRefusedOnChainNamespace {
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                chain_namespace: Caip2ChainNamespace::Eip155,
            }
        )
    );
    assert_eq!(
        r_escrow_keyed,
        Err(PublishStageDeclarationError::CompatibilitySuite(
            CompatibilitySuiteError::DisclosureModeDisallowedForHashCardForm {
                form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                actual_mode: PlaintextRootDisclosureMode::Keyed,
            }
        ))
    );
    assert_eq!(
        r_escrow_terms,
        Err(PublishStageDeclarationError::CompatibilitySuite(
            CompatibilitySuiteError::ContentTermsFormDisallowedForHashCardForm {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
            }
        ))
    );
    assert_eq!(
        r_disclosure,
        Err(
            PublishStageDeclarationError::DisclosureModeRefusedForPricingTier {
                pricing_tier: CatalogPricingTier::ExplicitZeroPricePublic,
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            }
        )
    );
    assert_eq!(
        r_terms,
        Err(
            PublishStageDeclarationError::ContentTermsRefusedForPricingTier {
                pricing_tier: CatalogPricingTier::ExplicitPricedProjectDogfood,
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
            }
        )
    );
    assert_eq!(
        r_stmt,
        Err(
            PublishStageDeclarationError::StatementFormRefusedForCatalogPolicy {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
} // plan_params_refuses_catalog_policy_and_hash_card_resolution_violations

/// Covers: CR-05, FF-09, PC-01, PC-02, BRANCH-PLAN-PARAMS-REFUSE-LINEAGE-POSTURE, BRANCH-PLAN-PARAMS-REFUSE-ESCROW-ENTITLEMENT-SCOPE, BRANCH-PLAN-PARAMS-REFUSE-KDF-FOR-CAPABILITY, BRANCH-PLAN-PARAMS-REFUSE-STATEMENT-CAPABILITY, BRANCH-PLAN-PARAMS-REFUSE-OPERATION-POSTURE, BRANCH-PLAN-PARAMS-REFUSE-MISSING-BASE-PQ-COMMITMENT, BRANCH-PLAN-PARAMS-REFUSE-CLOSURE-COUNT
/// Contract: PublishStagePlanParams::try_new refuses lineage-posture mismatch, escrow entitlement scope, classical KDF on PQ suite, statement-credential mismatch, operation-posture mismatch, missing Day-1 Base pq_key_commitment, and invalid dependency-closure counts.
/// Arrange: nine invalid parameter bundles exercising each refusal condition plus all three closure-count bounds (leaf nonzero, bootstrap zero, bootstrap over max).
/// Act: invoke PublishStagePlanParams::try_new on each bundle.
/// Assert: each invocation returns its exact expected PublishStageDeclarationError variant.
#[test]
fn plan_params_refuses_lineage_suite_posture_base_commitment_and_closure_violations() {
    // Arrange
    let escrow_keys =
        build_publish_key_hierarchy_form(PublishKeyHierarchyFormConstructorParamsOverrides {
            lineage: Some(KeyDerivationLineage::FirstFinderRandom),
            publisher_seed_form: Some(None),
            ..Default::default()
        });
    let blake3_explicit_keys =
        build_publish_key_hierarchy_form(PublishKeyHierarchyFormConstructorParamsOverrides {
            kdf_suite: Some(SuiteKdfIdentifier::Blake3Keyed),
            sidecar_wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            ..Default::default()
        });
    let lineage_mismatch = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            key_hierarchy_form: Some(escrow_keys),
            ..Default::default()
        },
    );
    let escrow_entitlement_scope = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
            catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
            key_hierarchy_form: Some(escrow_keys),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::HybridDualCombiner,
            ),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            ..Default::default()
        },
    );
    let blake3_on_pq = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            key_hierarchy_form: Some(blake3_explicit_keys),
            credential_form: Some(CredentialForm::C12MpCat5Asset),
            ..Default::default()
        },
    );
    let stmt_cred_mismatch = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::HybridDualCombiner,
            ),
            credential_form: Some(CredentialForm::C12MpCat5Asset),
            ..Default::default()
        },
    );
    let op_posture_mismatch = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
            ..Default::default()
        },
    );
    let missing_base_pq = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            chain_namespace: Some(Caip2ChainNamespace::Eip155),
            catalog_pricing_tier: Some(CatalogPricingTier::ExplicitZeroPricePublic),
            require_day_one_pq_key_commitment: Some(false),
            ..Default::default()
        },
    );
    let leaf_nonzero = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            dependency_closure_mode: Some(DependencyClosureMode::LeafPackageZeroDependencies),
            declared_closure_dependency_count: Some(1),
            ..Default::default()
        },
    );
    let bootstrap_zero = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            dependency_closure_mode: Some(
                DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
            ),
            declared_closure_dependency_count: Some(0),
            ..Default::default()
        },
    );
    let bootstrap_over_max = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            dependency_closure_mode: Some(
                DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
            ),
            declared_closure_dependency_count: Some(
                MAX_DEPENDENCY_CLOSURE_ENTRIES.saturating_add(1),
            ),
            ..Default::default()
        },
    );

    // Act
    let r_lineage = PublishStagePlanParams::try_new(lineage_mismatch);
    let r_escrow_scope = PublishStagePlanParams::try_new(escrow_entitlement_scope);
    let r_kdf = PublishStagePlanParams::try_new(blake3_on_pq);
    let r_stmt_cred = PublishStagePlanParams::try_new(stmt_cred_mismatch);
    let r_op_posture = PublishStagePlanParams::try_new(op_posture_mismatch);
    let r_base_pq = PublishStagePlanParams::try_new(missing_base_pq);
    let r_leaf = PublishStagePlanParams::try_new(leaf_nonzero);
    let r_boot_zero = PublishStagePlanParams::try_new(bootstrap_zero);
    let r_boot_max = PublishStagePlanParams::try_new(bootstrap_over_max);

    // Assert
    assert_eq!(
        r_lineage,
        Err(PublishStageDeclarationError::LineagePostureMismatch {
            lineage: KeyDerivationLineage::FirstFinderRandom,
            pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
        })
    );
    assert_eq!(
        r_escrow_scope,
        Err(
            PublishStageDeclarationError::FirstFinderEscrowRequiresAssetScope {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
            }
        )
    );
    assert_eq!(
        r_kdf,
        Err(
            PublishStageDeclarationError::KdfRefusedForCapabilityChoice {
                kdf_suite: SuiteKdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            }
        )
    );
    assert_eq!(
        r_stmt_cred,
        Err(
            PublishStageDeclarationError::StatementFormCredentialCapabilityMismatch {
                statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                credential_form: CredentialForm::C12MpCat5Asset,
            }
        )
    );
    assert_eq!(
        r_op_posture,
        Err(
            PublishStageDeclarationError::OperationAuthorityPostureMismatch {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
                posture: DeploymentAuthorityPosture::ExplicitPublisher,
            }
        )
    );
    assert_eq!(
        r_base_pq,
        Err(PublishStageDeclarationError::MissingDayOnePqKeyCommitmentOnBase)
    );
    assert_eq!(
        r_leaf,
        Err(
            PublishStageDeclarationError::ClosureDependencyCountMismatch {
                closure_mode: DependencyClosureMode::LeafPackageZeroDependencies,
                declared_count: 1,
                max_count: MAX_DEPENDENCY_CLOSURE_ENTRIES,
            }
        )
    );
    assert_eq!(
        r_boot_zero,
        Err(
            PublishStageDeclarationError::ClosureDependencyCountMismatch {
                closure_mode: DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
                declared_count: 0,
                max_count: MAX_DEPENDENCY_CLOSURE_ENTRIES,
            }
        )
    );
    assert_eq!(
        r_boot_max,
        Err(
            PublishStageDeclarationError::ClosureDependencyCountMismatch {
                closure_mode: DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
                declared_count: MAX_DEPENDENCY_CLOSURE_ENTRIES.saturating_add(1),
                max_count: MAX_DEPENDENCY_CLOSURE_ENTRIES,
            }
        )
    );
} // plan_params_refuses_lineage_suite_posture_base_commitment_and_closure_violations

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10, BRANCH-PLAN-PARAMS-VALID
/// Contract: PublishStagePlanParams::try_new admits valid Base dogfood, ChainPq confidential, and Base escrow bootstrap plans and computes exact total expected_* projections and field getters.
/// Arrange: valid Eip155 dogfood plan, valid ChainPq confidential plan, and valid Eip155 escrow bootstrap plan (with require_day_one_pq_key_commitment = false).
/// Act: construct all three plans via PublishStagePlanParams::try_new and inspect getters and expected_* projections.
/// Assert: Eip155 projects Evm/EvmBytes20/EvmUint256/EvmEip712/BaseDualSigned, ChainPq projects ChainPq/ProtocolBytes64/ProtocolBytes64/PqNativeMlDsa87/PqPureMlDsa87, hash-card and settlement-tier projections match each tier, and all field getters round-trip.
#[test]
fn plan_params_admits_valid_base_chain_pq_and_escrow_plans_with_exact_projections() {
    // Arrange
    let escrow_keys =
        build_publish_key_hierarchy_form(PublishKeyHierarchyFormConstructorParamsOverrides {
            lineage: Some(KeyDerivationLineage::FirstFinderRandom),
            publisher_seed_form: Some(None),
            ..Default::default()
        });
    let base_dogfood_params = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            operation: Some(PublishStageOperationKind::SetDynamicPricingAndMint),
            chain_namespace: Some(Caip2ChainNamespace::Eip155),
            catalog_pricing_tier: Some(CatalogPricingTier::ExplicitPricedProjectDogfood),
            content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            dependency_closure_mode: Some(
                DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
            ),
            declared_closure_dependency_count: Some(MAX_DEPENDENCY_CLOSURE_ENTRIES),
            finality_mode: Some(PublishStageFinalityMode::Terminal),
            admit_crash_repetition: Some(true),
            require_day_one_pq_key_commitment: Some(true),
            ..Default::default()
        },
    );
    let chain_pq_confidential_params = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            chain_namespace: Some(Caip2ChainNamespace::ChainPq),
            catalog_pricing_tier: Some(CatalogPricingTier::ExplicitConfidentialZeroPrice),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
            ..Default::default()
        },
    );
    let base_escrow_params = build_publish_stage_plan_params_constructor_params(
        PublishStagePlanParamsConstructorParamsOverrides {
            operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
            chain_namespace: Some(Caip2ChainNamespace::Eip155),
            catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
            key_hierarchy_form: Some(escrow_keys),
            require_day_one_pq_key_commitment: Some(false),
            ..Default::default()
        },
    );

    // Act
    let base_dogfood = PublishStagePlanParams::try_new(base_dogfood_params);
    let chain_pq_conf = PublishStagePlanParams::try_new(chain_pq_confidential_params);
    let base_escrow = PublishStagePlanParams::try_new(base_escrow_params);

    // Assert
    let (Ok(dogfood), Ok(conf), Ok(escrow)) = (&base_dogfood, &chain_pq_conf, &base_escrow) else {
        assert!(base_dogfood.is_ok() && chain_pq_conf.is_ok() && base_escrow.is_ok());
        return;
    };
    assert_eq!(
        dogfood.operation(),
        PublishStageOperationKind::SetDynamicPricingAndMint
    );
    assert_eq!(dogfood.chain_namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(
        dogfood.catalog_pricing_tier(),
        CatalogPricingTier::ExplicitPricedProjectDogfood
    );
    assert_eq!(
        dogfood.supply_policy(),
        SupplyIssuancePolicy::UnboundedDiscretionary
    );
    assert_eq!(
        dogfood.key_hierarchy_form(),
        base_dogfood_params.key_hierarchy_form
    );
    assert_eq!(
        dogfood.content_terms_form(),
        ContentTermsFormDescriptor::ProjectPackage
    );
    assert_eq!(
        dogfood.plaintext_disclosure_mode(),
        PlaintextRootDisclosureMode::Public
    );
    assert_eq!(
        dogfood.compatibility_statement_form(),
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    );
    assert_eq!(
        dogfood.credential_form(),
        CredentialForm::BonehBoyenBls12_381Asset
    );
    assert_eq!(
        dogfood.dependency_closure_mode(),
        DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow
    );
    assert_eq!(
        dogfood.declared_closure_dependency_count(),
        MAX_DEPENDENCY_CLOSURE_ENTRIES
    );
    assert_eq!(dogfood.finality_mode(), PublishStageFinalityMode::Terminal);
    assert!(dogfood.admit_crash_repetition());
    assert!(dogfood.require_day_one_pq_key_commitment());
    assert_eq!(
        dogfood.expected_hash_card_form(),
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
    );
    assert_eq!(
        dogfood.expected_chain_forms(),
        SuiteChainFormsIdentifier::Evm
    );
    assert_eq!(
        dogfood.expected_principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        dogfood.expected_entitlement_form(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(
        dogfood.expected_signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        dogfood.expected_claim_voucher_form(),
        ClaimVoucherFormDescriptor::BaseDualSigned
    );
    assert_eq!(
        dogfood.expected_minimum_settlement_tier(),
        SettlementTierIdentifier::Soft
    );

    assert_eq!(
        conf.expected_hash_card_form(),
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential
    );
    assert_eq!(
        conf.expected_chain_forms(),
        SuiteChainFormsIdentifier::ChainPq
    );
    assert_eq!(
        conf.expected_principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        conf.expected_entitlement_form(),
        EntitlementIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        conf.expected_signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        conf.expected_claim_voucher_form(),
        ClaimVoucherFormDescriptor::PqPureMlDsa87
    );
    assert_eq!(
        conf.expected_minimum_settlement_tier(),
        SettlementTierIdentifier::Included
    );

    assert_eq!(
        escrow.expected_hash_card_form(),
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
    );
    assert_eq!(
        escrow.expected_minimum_settlement_tier(),
        SettlementTierIdentifier::Included
    );
    assert!(!escrow.require_day_one_pq_key_commitment());
} // plan_params_admits_valid_base_chain_pq_and_escrow_plans_with_exact_projections
