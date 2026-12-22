//! Unit tests for closed-set ordering, identifier spellings and boundary name admission, operation posture, and key-derivation lineage in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, SuiteKdfIdentifier};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;

use super::interface::{
    ASSET_SEED_KMAC_CUSTOMIZATION, CatalogPricingTier, DependencyClosureMode,
    ISSUANCE_SECRET_DERIVATION_LABEL, KeyDerivationLineage, MAX_DEPENDENCY_CLOSURE_ENTRIES,
    MAX_PUBLISHER_DERIVATION_SEED_BYTES, MIN_PUBLISHER_DERIVATION_SEED_BYTES,
    PARAMETER_SET_PUBLIC_DERIVATION_LABEL, PIECE_GROUP_KEY_DERIVATION_LABEL,
    PUBLISHER_ROOT_KMAC_CUSTOMIZATION, PostAdmissionRefusalProfile,
    PublishStageAcceptedFormSetKind, PublishStageCrashRepetitionBehavior,
    PublishStageDeclarationError, PublishStageDomain, PublishStageFinalityMode,
    PublishStageIdentifier, PublishStageInnerFamilyKind, PublishStageInputSlotRole,
    PublishStageOperationKind, PublishStageOutputSlotRole, SupplyIssuancePolicy,
};
use super::mock::{
    PublishKeyHierarchyFormConstructorParamsOverrides,
    PublishStageFinalityDeclarationConstructorParamsOverrides,
    PublishStageOutputInheritanceParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_stage_finality_declaration, build_publish_stage_output_inheritance,
};

fn check_closed_set_order<T: Copy + Ord>(all: &[T]) -> (bool, bool, bool) {
    let mut set = BTreeSet::new();
    let mut strictly_ascending = true;
    for pair in all.windows(2) {
        if let [prev, next] = pair {
            strictly_ascending &= prev < next;
        }
    }
    for &variant in all {
        set.insert(variant);
    }
    let collected: Vec<T> = set.into_iter().collect();
    (
        !all.is_empty(),
        strictly_ascending,
        collected.as_slice() == all,
    )
}

struct IdentifierNameOutcome {
    actual_names: Vec<&'static str>,
    expected_names: Vec<&'static str>,
    unique_count: usize,
    expected_count: usize,
    from_name_ok: Vec<bool>,
    try_from_ok: Vec<bool>,
    unknown_from_name: Result<String, PublishStageDeclarationError>,
    unknown_try_from: Result<String, PublishStageDeclarationError>,
    domain: PublishStageDomain,
}

fn measure_identifier_names<T>(
    all: &[T],
    expected_names: &[&'static str],
    domain: PublishStageDomain,
    name_fn: fn(T) -> &'static str,
    from_name: fn(&str) -> Result<T, PublishStageDeclarationError>,
) -> IdentifierNameOutcome
where
    T: Copy + Eq + std::fmt::Debug + TryFrom<&'static str, Error = PublishStageDeclarationError>,
{
    let actual_names: Vec<&'static str> = all.iter().map(|&variant| name_fn(variant)).collect();
    let unique_names: BTreeSet<&'static str> = actual_names.iter().copied().collect();
    let from_name_ok = all
        .iter()
        .zip(expected_names.iter())
        .map(|(&variant, &name)| from_name(name) == Ok(variant))
        .collect();
    let try_from_ok = all
        .iter()
        .zip(expected_names.iter())
        .map(|(&variant, &name)| T::try_from(name) == Ok(variant))
        .collect();
    IdentifierNameOutcome {
        actual_names,
        expected_names: expected_names.to_vec(),
        unique_count: unique_names.len(),
        expected_count: all.len(),
        from_name_ok,
        try_from_ok,
        unknown_from_name: from_name("unrecognized_publish_stage_identifier")
            .map(|variant| format!("{variant:?}")),
        unknown_try_from: T::try_from("unrecognized_publish_stage_identifier")
            .map(|variant| format!("{variant:?}")),
        domain,
    }
}

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL across all 14 closed identifiers is strictly ascending under derived Ord matching BTreeSet order, composite form structs compare deterministically by field declaration order, and Option H1 domain constants hold exact declared bounds.
/// Arrange: ALL slices of all 14 closed identifiers plus ordered pairs of PublishKeyHierarchyForm, PublishStageOutputInheritance, and PublishStageFinalityDeclaration.
/// Act: check adjacent Ord ascent and BTreeSet iteration across all 14 identifiers and compare composite descriptor pairs and constants.
/// Assert: every identifier's ALL is non-empty, strictly ascending, and matches BTreeSet order; composite pairs order strictly by declared fields; constants match exact declared bytes and ceilings.
#[test]
fn closed_set_identifiers_and_composite_forms_have_canonical_total_order() {
    // Arrange
    let key_explicit = build_publish_key_hierarchy_form(Default::default());
    let key_escrow =
        build_publish_key_hierarchy_form(PublishKeyHierarchyFormConstructorParamsOverrides {
            lineage: Some(KeyDerivationLineage::FirstFinderRandom),
            publisher_seed_form: Some(None),
            ..Default::default()
        });
    let inh_a =
        build_publish_stage_output_inheritance(PublishStageOutputInheritanceParamsOverrides {
            hash_card_terms_source: Some(PublishStageInputSlotRole::DeploymentAllocation),
            ..Default::default()
        });
    let inh_b =
        build_publish_stage_output_inheritance(PublishStageOutputInheritanceParamsOverrides {
            hash_card_terms_source: Some(PublishStageInputSlotRole::ContentTerms),
            ..Default::default()
        });
    let fin_comp = build_publish_stage_finality_declaration(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Compensable),
            refusal_profile: Some(PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect),
            ..Default::default()
        },
    );
    let fin_term = build_publish_stage_finality_declaration(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Terminal),
            refusal_profile: Some(PostAdmissionRefusalProfile::RefusesBeforeOwnEffectOnly),
            ..Default::default()
        },
    );

    // Act
    let order_outcomes = [
        check_closed_set_order(&PublishStageDomain::ALL),
        check_closed_set_order(&PublishStageIdentifier::ALL),
        check_closed_set_order(&PublishStageOperationKind::ALL),
        check_closed_set_order(&KeyDerivationLineage::ALL),
        check_closed_set_order(&SupplyIssuancePolicy::ALL),
        check_closed_set_order(&CatalogPricingTier::ALL),
        check_closed_set_order(&DependencyClosureMode::ALL),
        check_closed_set_order(&PublishStageFinalityMode::ALL),
        check_closed_set_order(&PublishStageCrashRepetitionBehavior::ALL),
        check_closed_set_order(&PostAdmissionRefusalProfile::ALL),
        check_closed_set_order(&PublishStageInputSlotRole::ALL),
        check_closed_set_order(&PublishStageOutputSlotRole::ALL),
        check_closed_set_order(&PublishStageAcceptedFormSetKind::ALL),
        check_closed_set_order(&PublishStageInnerFamilyKind::ALL),
    ];

    // Assert
    for outcome in order_outcomes {
        assert_eq!(outcome, (true, true, true));
    }
    assert!(key_explicit < key_escrow);
    assert!(inh_a < inh_b);
    assert!(fin_comp < fin_term);
    assert_eq!(PUBLISHER_ROOT_KMAC_CUSTOMIZATION, b"ct.publisher-root.v1");
    assert_eq!(ASSET_SEED_KMAC_CUSTOMIZATION, b"ct.asset-seed.v1");
    assert_eq!(ISSUANCE_SECRET_DERIVATION_LABEL, b"issuance-secret");
    assert_eq!(
        PARAMETER_SET_PUBLIC_DERIVATION_LABEL,
        b"parameter-set-public"
    );
    assert_eq!(PIECE_GROUP_KEY_DERIVATION_LABEL, b"piece-group-key");
    assert_eq!(MIN_PUBLISHER_DERIVATION_SEED_BYTES, 32);
    assert_eq!(MAX_PUBLISHER_DERIVATION_SEED_BYTES, 1_024);
    assert_eq!(MAX_DEPENDENCY_CLOSURE_ENTRIES, 4_096_u16);
} // closed_set_identifiers_and_composite_forms_have_canonical_total_order

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: every closed identifier maps all variants to distinct canonical snake-case spellings, round-trips try_from_name and TryFrom<&str>, and refuses unrecognized text with UnknownIdentifierName naming its exact PublishStageDomain.
/// Arrange: expected canonical snake-case spelling tables for all 14 closed identifiers alongside an unrecognized boundary string.
/// Act: evaluate name(), try_from_name(), and TryFrom<&str> across every variant and invalid text for all 14 identifiers.
/// Assert: every variant matches its exact distinct spelling, round-trips Ok(variant), and unrecognized text returns UnknownIdentifierName with the exact domain.
#[test]
fn closed_identifiers_round_trip_canonical_names_and_refuse_unknown_text() {
    // Arrange
    let domain_names = [
        "domain",
        "member_identifier",
        "operation_kind",
        "key_derivation_lineage",
        "supply_issuance_policy",
        "catalog_pricing_tier",
        "dependency_closure_mode",
        "finality_mode",
        "crash_repetition_behavior",
        "post_admission_refusal_profile",
        "input_slot_role",
        "output_slot_role",
        "accepted_form_set_kind",
        "inner_family_selection",
    ];
    let input_slot_names = [
        "deployment_allocation",
        "publisher_derivation_secret",
        "publisher_authority_proof",
        "content_terms",
        "compatibility_statement",
        "piece_geometry",
        "merkle_commitments",
        "credential_and_sidecar",
        "envelope_and_delivery",
        "signed_intent_and_locators",
        "dependency_closure_plan",
    ];
    let accepted_set_names = [
        "operations",
        "chain_namespaces",
        "pricing_tiers",
        "key_lineages",
        "kdf_suites",
        "supply_policies",
        "content_terms_forms",
        "disclosure_modes",
        "statement_forms",
        "credential_forms",
        "closure_modes",
        "proof_classes",
        "signed_intent_forms",
        "claim_voucher_forms",
        "swarm_locator_forms",
        "fixed_inner_families",
        "finality_declarations",
    ];
    let inner_family_names = [
        "kdf",
        "kem",
        "hashing",
        "cipher",
        "sidecar_stage",
        "publisher_proof",
        "identity",
        "chain",
        "submission",
        "seed_host",
        "ingest",
        "idempotency_store",
    ];

    // Act
    let outcomes = [
        measure_identifier_names(
            &PublishStageDomain::ALL,
            &domain_names,
            PublishStageDomain::Domain,
            PublishStageDomain::name,
            PublishStageDomain::try_from_name,
        ),
        measure_identifier_names(
            &PublishStageIdentifier::ALL,
            &["explicit_publisher"],
            PublishStageDomain::MemberIdentifier,
            PublishStageIdentifier::name,
            PublishStageIdentifier::try_from_name,
        ),
        measure_identifier_names(
            &PublishStageOperationKind::ALL,
            &[
                "derive_publisher_keys",
                "publish_deployment",
                "bootstrap_dependency_closure",
                "set_dynamic_pricing_and_mint",
            ],
            PublishStageDomain::OperationKind,
            PublishStageOperationKind::name,
            PublishStageOperationKind::try_from_name,
        ),
        measure_identifier_names(
            &KeyDerivationLineage::ALL,
            &["explicit_publisher_hierarchy", "first_finder_random"],
            PublishStageDomain::KeyDerivationLineage,
            KeyDerivationLineage::name,
            KeyDerivationLineage::try_from_name,
        ),
        measure_identifier_names(
            &SupplyIssuancePolicy::ALL,
            &["unbounded_discretionary"],
            PublishStageDomain::SupplyIssuancePolicy,
            SupplyIssuancePolicy::name,
            SupplyIssuancePolicy::try_from_name,
        ),
        measure_identifier_names(
            &CatalogPricingTier::ALL,
            &[
                "escrow_zero_price_public",
                "explicit_zero_price_public",
                "explicit_priced_project_dogfood",
                "explicit_priced_general_catalog",
                "explicit_confidential_zero_price",
            ],
            PublishStageDomain::CatalogPricingTier,
            CatalogPricingTier::name,
            CatalogPricingTier::try_from_name,
        ),
        measure_identifier_names(
            &DependencyClosureMode::ALL,
            &[
                "leaf_package_zero_dependencies",
                "verify_present_and_bootstrap_absent_as_escrow",
            ],
            PublishStageDomain::DependencyClosureMode,
            DependencyClosureMode::name,
            DependencyClosureMode::try_from_name,
        ),
        measure_identifier_names(
            &PublishStageFinalityMode::ALL,
            &["compensable", "terminal", "resumable"],
            PublishStageDomain::FinalityMode,
            PublishStageFinalityMode::name,
            PublishStageFinalityMode::try_from_name,
        ),
        measure_identifier_names(
            &PublishStageCrashRepetitionBehavior::ALL,
            &[
                "deduplicated_by_idempotency_key",
                "may_repeat_after_crash_requires_plan_admission",
            ],
            PublishStageDomain::CrashRepetitionBehavior,
            PublishStageCrashRepetitionBehavior::name,
            PublishStageCrashRepetitionBehavior::try_from_name,
        ),
        measure_identifier_names(
            &PostAdmissionRefusalProfile::ALL,
            &[
                "never_refuses_after_admission",
                "refuses_before_own_effect_only",
                "refuses_before_or_after_own_effect",
            ],
            PublishStageDomain::PostAdmissionRefusalProfile,
            PostAdmissionRefusalProfile::name,
            PostAdmissionRefusalProfile::try_from_name,
        ),
        measure_identifier_names(
            &PublishStageInputSlotRole::ALL,
            &input_slot_names,
            PublishStageDomain::InputSlotRole,
            PublishStageInputSlotRole::name,
            PublishStageInputSlotRole::try_from_name,
        ),
        measure_identifier_names(
            &PublishStageOutputSlotRole::ALL,
            &[
                "deployment_hash_card",
                "header_sidecar_entry",
                "ciphertext_locator",
                "sidecar_locator",
                "delivery_statement_and_proof",
            ],
            PublishStageDomain::OutputSlotRole,
            PublishStageOutputSlotRole::name,
            PublishStageOutputSlotRole::try_from_name,
        ),
        measure_identifier_names(
            &PublishStageAcceptedFormSetKind::ALL,
            &accepted_set_names,
            PublishStageDomain::AcceptedFormSetKind,
            PublishStageAcceptedFormSetKind::name,
            PublishStageAcceptedFormSetKind::try_from_name,
        ),
        measure_identifier_names(
            &PublishStageInnerFamilyKind::ALL,
            &inner_family_names,
            PublishStageDomain::InnerFamilySelection,
            PublishStageInnerFamilyKind::name,
            PublishStageInnerFamilyKind::try_from_name,
        ),
    ];

    // Assert
    for outcome in outcomes {
        assert_eq!(outcome.actual_names, outcome.expected_names);
        assert_eq!(outcome.unique_count, outcome.expected_count);
        assert!(outcome.from_name_ok.iter().all(|&ok| ok));
        assert!(outcome.try_from_ok.iter().all(|&ok| ok));
        let expected_err = Err(PublishStageDeclarationError::UnknownIdentifierName {
            domain: outcome.domain,
            unrecognized_name: String::from("unrecognized_publish_stage_identifier"),
        });
        assert_eq!(outcome.unknown_from_name, expected_err);
        assert_eq!(outcome.unknown_try_from, expected_err);
    }
} // closed_identifiers_round_trip_canonical_names_and_refuse_unknown_text

/// Covers: PC-01, PC-02, CR-05, FF-09, R10, BRANCH-OPERATION-POSTURE-EXPLICIT, BRANCH-OPERATION-POSTURE-ESCROW-CLOSURE
/// Contract: PublishStageOperationKind::authority_posture maps DerivePublisherKeys, PublishDeployment, and SetDynamicPricingAndMint to ExplicitPublisher and BootstrapDependencyClosure to FirstFinderEscrow.
/// Arrange: all four closed PublishStageOperationKind variants.
/// Act: invoke authority_posture() on every variant.
/// Assert: explicit-publisher operations map to ExplicitPublisher and BootstrapDependencyClosure maps to FirstFinderEscrow.
#[test]
fn operation_kind_projects_explicit_and_escrow_authority_postures() {
    // Arrange
    let explicit_ops = [
        PublishStageOperationKind::DerivePublisherKeys,
        PublishStageOperationKind::PublishDeployment,
        PublishStageOperationKind::SetDynamicPricingAndMint,
    ];
    let escrow_op = PublishStageOperationKind::BootstrapDependencyClosure;

    // Act
    let explicit_postures = explicit_ops.map(PublishStageOperationKind::authority_posture);
    let escrow_posture = escrow_op.authority_posture();

    // Assert
    assert_eq!(
        explicit_postures,
        [
            DeploymentAuthorityPosture::ExplicitPublisher,
            DeploymentAuthorityPosture::ExplicitPublisher,
            DeploymentAuthorityPosture::ExplicitPublisher,
        ]
    );
    assert_eq!(
        escrow_posture,
        DeploymentAuthorityPosture::FirstFinderEscrow
    );
} // operation_kind_projects_explicit_and_escrow_authority_postures

/// Covers: CR-05, PC-01, PC-02, FF-09, BRANCH-LINEAGE-PROJECTIONS, BRANCH-LINEAGE-ADMIT-KDF-VALID, BRANCH-LINEAGE-REFUSE-KDF-CLASSICAL-ON-PQ
/// Contract: KeyDerivationLineage projects authority posture and seed requirement, admits Kmac256 across all capability choices and Blake3Keyed on Bls12_381/Bn254, and refuses Blake3Keyed on ModuleLweCat5, ModuleLweCat3, and DualModuleLweBls12_381.
/// Arrange: both KeyDerivationLineage variants across all SuiteKdfIdentifier and AlgebraicCapabilityChoice pairs.
/// Act: query authority_posture, requires_publisher_derivation_seed, and admits_kdf_suite across the full Cartesian product.
/// Assert: lineage projections match ExplicitPublisher/true and FirstFinderEscrow/false; Kmac256 admits all 5 capabilities; Blake3Keyed admits Bls12_381 and Bn254 and refuses the 3 lattice/hybrid capabilities.
#[test]
fn key_derivation_lineage_projects_posture_seed_and_kdf_capability_matrix() {
    // Arrange
    let explicit = KeyDerivationLineage::ExplicitPublisherHierarchy;
    let escrow = KeyDerivationLineage::FirstFinderRandom;
    let classical_choices = [
        AlgebraicCapabilityChoice::Bls12_381,
        AlgebraicCapabilityChoice::Bn254,
    ];
    let pq_or_hybrid_choices = [
        AlgebraicCapabilityChoice::ModuleLweCat5,
        AlgebraicCapabilityChoice::ModuleLweCat3,
        AlgebraicCapabilityChoice::DualModuleLweBls12_381,
    ];

    // Act
    let explicit_meta = (
        explicit.authority_posture(),
        explicit.requires_publisher_derivation_seed(),
    );
    let escrow_meta = (
        escrow.authority_posture(),
        escrow.requires_publisher_derivation_seed(),
    );

    // Assert
    assert_eq!(
        explicit_meta,
        (DeploymentAuthorityPosture::ExplicitPublisher, true)
    );
    assert_eq!(
        escrow_meta,
        (DeploymentAuthorityPosture::FirstFinderEscrow, false)
    );
    for lineage in KeyDerivationLineage::ALL {
        for choice in AlgebraicCapabilityChoice::ALL {
            assert!(lineage.admits_kdf_suite(SuiteKdfIdentifier::Kmac256, choice));
        }
        for choice in classical_choices {
            assert!(lineage.admits_kdf_suite(SuiteKdfIdentifier::Blake3Keyed, choice));
        }
        for choice in pq_or_hybrid_choices {
            assert!(!lineage.admits_kdf_suite(SuiteKdfIdentifier::Blake3Keyed, choice));
        }
    }
} // key_derivation_lineage_projects_posture_seed_and_kdf_capability_matrix
