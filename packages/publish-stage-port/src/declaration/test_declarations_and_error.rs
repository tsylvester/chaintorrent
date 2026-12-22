//! Unit tests for `PublishStageFinalityDeclaration` and `PublishStageMemberDeclaration` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, MAX_DEPENDENCY_CLOSURE_ENTRIES,
    PostAdmissionRefusalProfile, PublishStageAcceptedFormSetKind, PublishStageDeclarationError,
    PublishStageFinalityDeclaration, PublishStageFinalityMode, PublishStageInnerFamilyKind,
    PublishStageMemberDeclaration,
};
use super::mock::{
    PublishStageFinalityDeclarationConstructorParamsOverrides,
    PublishStageMemberDeclarationConstructorParamsOverrides,
    build_publish_stage_finality_declaration,
    build_publish_stage_finality_declaration_constructor_params,
    build_publish_stage_member_declaration_constructor_params,
};

/// Covers: PC-01, PC-02, BRANCH-FINALITY-DECL-REFUSE-NON-IRREVERSIBLE, BRANCH-FINALITY-DECL-REFUSE-POST-EFFECT-ON-NON-COMPENSABLE, BRANCH-FINALITY-DECL-VALID
/// Contract: PublishStageFinalityDeclaration::try_new refuses non-irreversible entries and post-effect refusal on Terminal or Resumable modes while admitting valid irreversible Compensable, Terminal, and Resumable entries.
/// Arrange: non-irreversible params, Terminal/Resumable params carrying RefusesBeforeOrAfterOwnEffect, and valid Compensable/Terminal/Resumable params.
/// Act: invoke PublishStageFinalityDeclaration::try_new across all six cases and inspect getters on all three valid declarations.
/// Assert: invalid cases fail with exact errors and valid Compensable, Terminal, and Resumable declarations succeed with matching field getters.
#[test]
fn finality_declaration_enforces_irreversibility_and_post_effect_ordering() {
    // Arrange
    let non_irreversible = build_publish_stage_finality_declaration_constructor_params(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            performs_irreversible_side_effect: Some(false),
            ..Default::default()
        },
    );
    let terminal_post_effect = build_publish_stage_finality_declaration_constructor_params(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Terminal),
            refusal_profile: Some(PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect),
            ..Default::default()
        },
    );
    let resumable_post_effect = build_publish_stage_finality_declaration_constructor_params(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Resumable),
            refusal_profile: Some(PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect),
            ..Default::default()
        },
    );
    let valid_compensable =
        build_publish_stage_finality_declaration_constructor_params(Default::default());
    let valid_terminal = build_publish_stage_finality_declaration_constructor_params(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Terminal),
            refusal_profile: Some(PostAdmissionRefusalProfile::RefusesBeforeOwnEffectOnly),
            ..Default::default()
        },
    );
    let valid_resumable = build_publish_stage_finality_declaration_constructor_params(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Resumable),
            refusal_profile: Some(PostAdmissionRefusalProfile::NeverRefusesAfterAdmission),
            ..Default::default()
        },
    );

    // Act
    let r_non_irrev = PublishStageFinalityDeclaration::try_new(non_irreversible);
    let r_term = PublishStageFinalityDeclaration::try_new(terminal_post_effect);
    let r_resum = PublishStageFinalityDeclaration::try_new(resumable_post_effect);
    let r_valid_comp = PublishStageFinalityDeclaration::try_new(valid_compensable);
    let r_valid_term = PublishStageFinalityDeclaration::try_new(valid_terminal);
    let r_valid_resum = PublishStageFinalityDeclaration::try_new(valid_resumable);

    // Assert
    assert_eq!(
        r_non_irrev,
        Err(PublishStageDeclarationError::NonIrreversibleFinalityDeclarationRefused)
    );
    assert_eq!(
        r_term,
        Err(
            PublishStageDeclarationError::RefusalProfileIncompatibleWithFinality {
                refusal_profile: PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect,
                finality_mode: PublishStageFinalityMode::Terminal,
            }
        )
    );
    assert_eq!(
        r_resum,
        Err(
            PublishStageDeclarationError::RefusalProfileIncompatibleWithFinality {
                refusal_profile: PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect,
                finality_mode: PublishStageFinalityMode::Resumable,
            }
        )
    );
    let (Ok(comp_decl), Ok(term_decl), Ok(resum_decl)) =
        (&r_valid_comp, &r_valid_term, &r_valid_resum)
    else {
        assert!(r_valid_comp.is_ok() && r_valid_term.is_ok() && r_valid_resum.is_ok());
        return;
    };
    assert_eq!(comp_decl.finality_mode(), valid_compensable.finality_mode);
    assert!(comp_decl.performs_irreversible_side_effect());
    assert_eq!(
        comp_decl.crash_repetition(),
        valid_compensable.crash_repetition
    );
    assert_eq!(
        comp_decl.refusal_profile(),
        valid_compensable.refusal_profile
    );
    assert_eq!(
        comp_decl.execution_scope_kind(),
        valid_compensable.execution_scope_kind
    );
    assert_eq!(
        term_decl.finality_mode(),
        PublishStageFinalityMode::Terminal
    );
    assert!(term_decl.performs_irreversible_side_effect());
    assert_eq!(
        term_decl.refusal_profile(),
        PostAdmissionRefusalProfile::RefusesBeforeOwnEffectOnly
    );
    assert_eq!(
        resum_decl.finality_mode(),
        PublishStageFinalityMode::Resumable
    );
    assert!(resum_decl.performs_irreversible_side_effect());
    assert_eq!(
        resum_decl.refusal_profile(),
        PostAdmissionRefusalProfile::NeverRefusesAfterAdmission
    );
} // finality_declaration_enforces_irreversibility_and_post_effect_ordering

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10, BRANCH-MEMBER-DECL-EMPTY-SET
/// Contract: PublishStageMemberDeclaration::try_new refuses every empty accepted-form set or finality map naming its exact PublishStageAcceptedFormSetKind.
/// Arrange: 17 member-declaration parameter bundles built directly with overrides clearing each distinct collection in PublishStageAcceptedFormSetKind::ALL.
/// Act: invoke PublishStageMemberDeclaration::try_new on each of the 17 bundles.
/// Assert: all 17 PublishStageAcceptedFormSetKind variants are covered and every bundle fails with EmptyAcceptedFormSet { set_kind } matching the cleared collection.
#[test]
fn member_declaration_refuses_every_empty_collection_with_exact_set_kind() {
    // Arrange
    let cases = [
        (
            PublishStageAcceptedFormSetKind::Operations,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    supported_operations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::ChainNamespaces,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_chain_namespaces: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::PricingTiers,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_pricing_tiers: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::KeyLineages,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_key_lineages: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::KdfSuites,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_kdf_suites: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::SupplyPolicies,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_supply_policies: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::ContentTermsForms,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_content_terms_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::DisclosureModes,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_disclosure_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::StatementForms,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_statement_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::CredentialForms,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_credential_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::ClosureModes,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_closure_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::ProofClasses,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_proof_classes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::SignedIntentForms,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_signed_intent_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::ClaimVoucherForms,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_claim_voucher_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::SwarmLocatorForms,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    accepted_swarm_locator_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::FixedInnerFamilies,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    fixed_inner_families: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
        ),
        (
            PublishStageAcceptedFormSetKind::FinalityDeclarations,
            "BRANCH-MEMBER-DECL-EMPTY-SET",
            build_publish_stage_member_declaration_constructor_params(
                PublishStageMemberDeclarationConstructorParamsOverrides {
                    finality_declarations: Some(BTreeMap::new()),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(kind, branch_tag, params)| {
            (
                kind,
                branch_tag,
                PublishStageMemberDeclaration::try_new(params),
            )
        })
        .collect();

    // Assert
    assert_eq!(results.len(), PublishStageAcceptedFormSetKind::ALL.len());
    for (kind, branch_tag, result) in results {
        assert_eq!(
            result,
            Err(PublishStageDeclarationError::EmptyAcceptedFormSet { set_kind: kind }),
            "empty {} ({branch_tag}) must be refused",
            kind.name()
        );
    }
} // member_declaration_refuses_every_empty_collection_with_exact_set_kind

/// Covers: FF-09, LC-03, PC-01, PC-02, BRANCH-MEMBER-DECL-MISSING-IDEMPOTENCY-STORE, BRANCH-MEMBER-DECL-FINALITY-KEY-MISMATCH, BRANCH-MEMBER-DECL-MISSING-CHAIN-PQ-FOR-CATALOG, BRANCH-MEMBER-DECL-CLOSURE-CAPACITY-INVALID, BRANCH-MEMBER-DECL-VALID
/// Contract: PublishStageMemberDeclaration::try_new requires IdempotencyStore, exact finality map keys, ChainPq for general/confidential catalogs, and bounded closure capacity, and valid declarations expose all getters and finality_declaration_for lookup.
/// Arrange: six invalid member-declaration bundles covering each refusal invariant plus one valid full member declaration and one leaf-only zero-capacity Base declaration.
/// Act: invoke PublishStageMemberDeclaration::try_new on all eight bundles and query finality_declaration_for and getters.
/// Assert: every invalid bundle returns its exact refusal error, and valid declarations return exact field slices and Some/None finality lookups.
#[test]
fn member_declaration_enforces_custody_finality_keys_chain_pq_closure_and_valid_lookups() {
    // Arrange
    let mut no_idem = BTreeSet::from(PublishStageInnerFamilyKind::ALL);
    no_idem.remove(&PublishStageInnerFamilyKind::IdempotencyStore);
    let missing_idem = build_publish_stage_member_declaration_constructor_params(
        PublishStageMemberDeclarationConstructorParamsOverrides {
            fixed_inner_families: Some(no_idem),
            ..Default::default()
        },
    );
    let compensable_decl = build_publish_stage_finality_declaration(Default::default());
    let bad_finality_map = build_publish_stage_member_declaration_constructor_params(
        PublishStageMemberDeclarationConstructorParamsOverrides {
            finality_declarations: Some(BTreeMap::from([(
                PublishStageFinalityMode::Terminal,
                compensable_decl,
            )])),
            ..Default::default()
        },
    );
    let general_without_pq = build_publish_stage_member_declaration_constructor_params(
        PublishStageMemberDeclarationConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_pricing_tiers: Some(BTreeSet::from([
                CatalogPricingTier::ExplicitPricedGeneralCatalog,
            ])),
            ..Default::default()
        },
    );
    let confidential_without_pq = build_publish_stage_member_declaration_constructor_params(
        PublishStageMemberDeclarationConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_pricing_tiers: Some(BTreeSet::from([
                CatalogPricingTier::ExplicitConfidentialZeroPrice,
            ])),
            ..Default::default()
        },
    );
    let over_max_closure = build_publish_stage_member_declaration_constructor_params(
        PublishStageMemberDeclarationConstructorParamsOverrides {
            max_closure_dependencies: Some(MAX_DEPENDENCY_CLOSURE_ENTRIES.saturating_add(1)),
            ..Default::default()
        },
    );
    let zero_bootstrap_closure = build_publish_stage_member_declaration_constructor_params(
        PublishStageMemberDeclarationConstructorParamsOverrides {
            max_closure_dependencies: Some(0),
            ..Default::default()
        },
    );
    let valid_full = build_publish_stage_member_declaration_constructor_params(Default::default());
    let valid_leaf_base = build_publish_stage_member_declaration_constructor_params(
        PublishStageMemberDeclarationConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_pricing_tiers: Some(BTreeSet::from([
                CatalogPricingTier::EscrowZeroPricePublic,
                CatalogPricingTier::ExplicitZeroPricePublic,
                CatalogPricingTier::ExplicitPricedProjectDogfood,
            ])),
            accepted_closure_modes: Some(BTreeSet::from([
                DependencyClosureMode::LeafPackageZeroDependencies,
            ])),
            finality_declarations: Some(BTreeMap::from([(
                PublishStageFinalityMode::Compensable,
                compensable_decl,
            )])),
            max_closure_dependencies: Some(0),
            ..Default::default()
        },
    );

    // Act
    let r_idem = PublishStageMemberDeclaration::try_new(missing_idem);
    let r_map = PublishStageMemberDeclaration::try_new(bad_finality_map);
    let r_gen = PublishStageMemberDeclaration::try_new(general_without_pq);
    let r_conf = PublishStageMemberDeclaration::try_new(confidential_without_pq);
    let r_max = PublishStageMemberDeclaration::try_new(over_max_closure);
    let r_zero = PublishStageMemberDeclaration::try_new(zero_bootstrap_closure);
    let r_full = PublishStageMemberDeclaration::try_new(valid_full.clone());
    let r_leaf = PublishStageMemberDeclaration::try_new(valid_leaf_base);

    // Assert
    assert_eq!(
        r_idem,
        Err(PublishStageDeclarationError::MissingIdempotencyStoreInnerFamily)
    );
    assert_eq!(
        r_map,
        Err(PublishStageDeclarationError::FinalityMapKeyMismatch {
            map_key: PublishStageFinalityMode::Terminal,
            declaration_mode: PublishStageFinalityMode::Compensable,
        })
    );
    assert_eq!(
        r_gen,
        Err(PublishStageDeclarationError::ChainPqRequiredForGeneralOrConfidentialCatalog)
    );
    assert_eq!(
        r_conf,
        Err(PublishStageDeclarationError::ChainPqRequiredForGeneralOrConfidentialCatalog)
    );
    assert_eq!(
        r_max,
        Err(
            PublishStageDeclarationError::ClosureCapacityExceedsMaximum {
                max_closure_dependencies: MAX_DEPENDENCY_CLOSURE_ENTRIES.saturating_add(1),
                ceiling: MAX_DEPENDENCY_CLOSURE_ENTRIES,
            }
        )
    );
    assert_eq!(
        r_zero,
        Err(
            PublishStageDeclarationError::ClosureCapacityRequiredForBootstrapMode {
                max_closure_dependencies: 0,
            }
        )
    );
    let (Ok(full), Ok(leaf)) = (&r_full, &r_leaf) else {
        assert!(r_full.is_ok() && r_leaf.is_ok());
        return;
    };
    assert_eq!(full.member_id(), valid_full.member_id);
    assert_eq!(
        full.supported_operations(),
        &valid_full.supported_operations
    );
    assert_eq!(
        full.accepted_chain_namespaces(),
        &valid_full.accepted_chain_namespaces
    );
    assert_eq!(
        full.accepted_pricing_tiers(),
        &valid_full.accepted_pricing_tiers
    );
    assert_eq!(
        full.accepted_key_lineages(),
        &valid_full.accepted_key_lineages
    );
    assert_eq!(full.accepted_kdf_suites(), &valid_full.accepted_kdf_suites);
    assert_eq!(
        full.accepted_supply_policies(),
        &valid_full.accepted_supply_policies
    );
    assert_eq!(
        full.accepted_content_terms_forms(),
        &valid_full.accepted_content_terms_forms
    );
    assert_eq!(
        full.accepted_disclosure_modes(),
        &valid_full.accepted_disclosure_modes
    );
    assert_eq!(
        full.accepted_statement_forms(),
        &valid_full.accepted_statement_forms
    );
    assert_eq!(
        full.accepted_credential_forms(),
        &valid_full.accepted_credential_forms
    );
    assert_eq!(
        full.accepted_closure_modes(),
        &valid_full.accepted_closure_modes
    );
    assert_eq!(
        full.accepted_proof_classes(),
        &valid_full.accepted_proof_classes
    );
    assert_eq!(
        full.accepted_signed_intent_forms(),
        &valid_full.accepted_signed_intent_forms
    );
    assert_eq!(
        full.accepted_claim_voucher_forms(),
        &valid_full.accepted_claim_voucher_forms
    );
    assert_eq!(
        full.accepted_swarm_locator_forms(),
        &valid_full.accepted_swarm_locator_forms
    );
    assert_eq!(
        full.fixed_inner_families(),
        &valid_full.fixed_inner_families
    );
    assert_eq!(
        full.finality_declarations(),
        &valid_full.finality_declarations
    );
    assert_eq!(
        full.max_closure_dependencies(),
        MAX_DEPENDENCY_CLOSURE_ENTRIES
    );
    assert_eq!(
        full.finality_declaration_for(PublishStageFinalityMode::Compensable),
        Some(&compensable_decl)
    );
    assert_eq!(
        leaf.finality_declaration_for(PublishStageFinalityMode::Terminal),
        None
    );
    assert_eq!(leaf.max_closure_dependencies(), 0);
} // member_declaration_enforces_custody_finality_keys_chain_pq_closure_and_valid_lookups
