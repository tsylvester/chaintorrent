//! Unit tests for `CatalogPricingTier`, `PublishStageFinalityMode`, `PostAdmissionRefusalProfile`, and `PublishKeyHierarchyForm` in [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteKdfIdentifier,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use super::interface::{
    CatalogPricingTier, KeyDerivationLineage, MAX_PUBLISHER_DERIVATION_SEED_BYTES,
    MIN_PUBLISHER_DERIVATION_SEED_BYTES, PostAdmissionRefusalProfile, PublishKeyHierarchyForm,
    PublishStageDeclarationError, PublishStageFinalityMode,
};
use super::mock::{
    PublishKeyHierarchyFormConstructorParamsOverrides,
    build_publish_key_hierarchy_form_constructor_params,
};

/// Covers: LC-03, LI-01, PC-02, R10, BRANCH-CATALOG-TIER-METADATA, BRANCH-CATALOG-TIER-CHAIN-ADMITTED, BRANCH-CATALOG-TIER-CHAIN-REFUSED-BASE
/// Contract: CatalogPricingTier projects exact posture, pricing, settlement-tier floor, and LC-03 Base vs ChainPq chain admission.
/// Arrange: all five CatalogPricingTier variants paired with Eip155 and ChainPq namespaces.
/// Act: query authority_posture, is_priced, minimum_settlement_tier, and admits_chain_namespace across all five tiers.
/// Assert: metadata matches each tier's specification, all five tiers are admitted on ChainPq, only the three public tiers are admitted on Eip155, and general paid/confidential tiers are refused on Eip155.
#[test]
fn catalog_pricing_tier_enforces_metadata_and_lc03_chain_namespace_matrix() {
    // Arrange
    let expected_meta = [
        (
            CatalogPricingTier::EscrowZeroPricePublic,
            DeploymentAuthorityPosture::FirstFinderEscrow,
            false,
            SettlementTierIdentifier::Included,
            true,
            true,
        ),
        (
            CatalogPricingTier::ExplicitZeroPricePublic,
            DeploymentAuthorityPosture::ExplicitPublisher,
            false,
            SettlementTierIdentifier::Included,
            true,
            true,
        ),
        (
            CatalogPricingTier::ExplicitPricedProjectDogfood,
            DeploymentAuthorityPosture::ExplicitPublisher,
            true,
            SettlementTierIdentifier::Soft,
            true,
            true,
        ),
        (
            CatalogPricingTier::ExplicitPricedGeneralCatalog,
            DeploymentAuthorityPosture::ExplicitPublisher,
            true,
            SettlementTierIdentifier::Soft,
            false,
            true,
        ),
        (
            CatalogPricingTier::ExplicitConfidentialZeroPrice,
            DeploymentAuthorityPosture::ExplicitPublisher,
            false,
            SettlementTierIdentifier::Included,
            false,
            true,
        ),
    ];

    // Act
    let actual: Vec<_> = CatalogPricingTier::ALL
        .iter()
        .map(|&tier| {
            (
                tier,
                tier.authority_posture(),
                tier.is_priced(),
                tier.minimum_settlement_tier(),
                tier.admits_chain_namespace(Caip2ChainNamespace::Eip155),
                tier.admits_chain_namespace(Caip2ChainNamespace::ChainPq),
            )
        })
        .collect();

    // Assert
    assert_eq!(actual.as_slice(), &expected_meta);
} // catalog_pricing_tier_enforces_metadata_and_lc03_chain_namespace_matrix

/// Covers: LC-03, LI-01, PC-02, BRANCH-CATALOG-TIER-DISCLOSURE-CHECK, BRANCH-CATALOG-TIER-TERMS-CHECK, BRANCH-CATALOG-TIER-STATEMENT-CHECK
/// Contract: CatalogPricingTier enforces exact disclosure-mode, content-terms, and chain-conditioned compatibility-statement admission across all tiers.
/// Arrange: all five CatalogPricingTier variants combined with every PlaintextRootDisclosureMode, ContentTermsFormDescriptor, Caip2ChainNamespace, and CompatibilityStatementFormDescriptor.
/// Act: evaluate admits_disclosure_mode, admits_content_terms_form, and admits_compatibility_statement_form across the complete matrices.
/// Assert: public tiers admit only Public disclosure, general admits all three, confidential admits Keyed/Absent; escrow requires RightsHolder, dogfood requires ProjectPackage, others admit both; ChainPq refuses ClassicalPairingLaunch and Eip155 refuses general/confidential tiers under all statement forms.
#[test]
fn catalog_pricing_tier_enforces_disclosure_terms_and_statement_matrices() {
    // Arrange
    let tiers = CatalogPricingTier::ALL;
    let modes = PlaintextRootDisclosureMode::ALL;
    let terms_forms = ContentTermsFormDescriptor::ALL;
    let statement_forms = CompatibilityStatementFormDescriptor::ALL;

    // Act
    let mut disclosure_pairs = Vec::new();
    let mut terms_pairs = Vec::new();
    let mut statement_triples = Vec::new();
    for tier in tiers {
        for mode in modes {
            let expected = match tier {
                CatalogPricingTier::EscrowZeroPricePublic
                | CatalogPricingTier::ExplicitZeroPricePublic
                | CatalogPricingTier::ExplicitPricedProjectDogfood => {
                    mode == PlaintextRootDisclosureMode::Public
                }
                CatalogPricingTier::ExplicitPricedGeneralCatalog => true,
                CatalogPricingTier::ExplicitConfidentialZeroPrice => {
                    mode != PlaintextRootDisclosureMode::Public
                }
            };
            disclosure_pairs.push((tier.admits_disclosure_mode(mode), expected));
        }

        for terms in terms_forms {
            let expected = match tier {
                CatalogPricingTier::EscrowZeroPricePublic => {
                    terms == ContentTermsFormDescriptor::RightsHolder
                }
                CatalogPricingTier::ExplicitPricedProjectDogfood => {
                    terms == ContentTermsFormDescriptor::ProjectPackage
                }
                CatalogPricingTier::ExplicitZeroPricePublic
                | CatalogPricingTier::ExplicitPricedGeneralCatalog
                | CatalogPricingTier::ExplicitConfidentialZeroPrice => true,
            };
            terms_pairs.push((tier.admits_content_terms_form(terms), expected));
        }

        for namespace in Caip2ChainNamespace::ALL {
            for stmt in statement_forms {
                let expected = match namespace {
                    Caip2ChainNamespace::Eip155 => match tier {
                        CatalogPricingTier::EscrowZeroPricePublic
                        | CatalogPricingTier::ExplicitZeroPricePublic
                        | CatalogPricingTier::ExplicitPricedProjectDogfood => true,
                        CatalogPricingTier::ExplicitPricedGeneralCatalog
                        | CatalogPricingTier::ExplicitConfidentialZeroPrice => false,
                    },
                    Caip2ChainNamespace::ChainPq => {
                        stmt != CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
                    }
                };
                statement_triples.push((
                    tier.admits_compatibility_statement_form(namespace, stmt),
                    expected,
                ));
            }
        }
    }

    // Assert
    for (actual, expected) in disclosure_pairs {
        assert_eq!(actual, expected);
    }
    for (actual, expected) in terms_pairs {
        assert_eq!(actual, expected);
    }
    for (actual, expected) in statement_triples {
        assert_eq!(actual, expected);
    }
} // catalog_pricing_tier_enforces_disclosure_terms_and_statement_matrices

/// Covers: PC-01, PC-02, BRANCH-FINALITY-MODE-PREDICATES, BRANCH-REFUSAL-PROFILE-PREDICATES
/// Contract: PublishStageFinalityMode admits compensation/finalizer and post-effect refusal solely on Compensable, and PostAdmissionRefusalProfile projects exact refusal capabilities and finality compatibility.
/// Arrange: all three PublishStageFinalityMode variants and all three PostAdmissionRefusalProfile variants.
/// Act: evaluate requires_compensation_and_finalizer, admits_post_effect_refusal, can_raise_post_admission_refusal, refusal_can_follow_own_effect, and is_compatible_with_finality.
/// Assert: only Compensable returns true for compensation/post-effect refusal; RefusesBeforeOrAfterOwnEffect is compatible solely with Compensable while the other two profiles are compatible with all three finality modes.
#[test]
fn finality_mode_and_refusal_profile_predicates_enforce_post_effect_ordering() {
    // Arrange
    let modes = PublishStageFinalityMode::ALL;
    let profiles = PostAdmissionRefusalProfile::ALL;

    // Act
    let mode_flags: Vec<_> = modes
        .iter()
        .map(|&mode| {
            (
                mode,
                mode.requires_compensation_and_finalizer(),
                mode.admits_post_effect_refusal(),
            )
        })
        .collect();
    let profile_flags: Vec<_> = profiles
        .iter()
        .map(|&profile| {
            (
                profile,
                profile.can_raise_post_admission_refusal(),
                profile.refusal_can_follow_own_effect(),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        mode_flags,
        vec![
            (PublishStageFinalityMode::Compensable, true, true),
            (PublishStageFinalityMode::Terminal, false, false),
            (PublishStageFinalityMode::Resumable, false, false),
        ]
    );
    assert_eq!(
        profile_flags,
        vec![
            (
                PostAdmissionRefusalProfile::NeverRefusesAfterAdmission,
                false,
                false
            ),
            (
                PostAdmissionRefusalProfile::RefusesBeforeOwnEffectOnly,
                true,
                false
            ),
            (
                PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect,
                true,
                true
            ),
        ]
    );
    for profile in profiles {
        for mode in modes {
            let expected = match profile {
                PostAdmissionRefusalProfile::NeverRefusesAfterAdmission
                | PostAdmissionRefusalProfile::RefusesBeforeOwnEffectOnly => true,
                PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect => {
                    mode == PublishStageFinalityMode::Compensable
                }
            };
            assert_eq!(profile.is_compatible_with_finality(mode), expected);
        }
    }
} // finality_mode_and_refusal_profile_predicates_enforce_post_effect_ordering

/// Covers: CR-05, PC-01, PC-02, BRANCH-KEY-HIERARCHY-KDF-WRAP-MISMATCH, BRANCH-KEY-HIERARCHY-MISSING-PUBLISHER-SEED, BRANCH-KEY-HIERARCHY-UNEXPECTED-ESCROW-SEED, BRANCH-KEY-HIERARCHY-INVALID-SEED-KIND, BRANCH-KEY-HIERARCHY-SEED-LENGTH-OUT-OF-BOUNDS
/// Contract: PublishKeyHierarchyForm::try_new refuses KDF/wrap-suite mismatches, missing explicit seed, unexpected escrow seed, wrong secret material kind, and out-of-bounds seed byte lengths.
/// Arrange: invalid PublishKeyHierarchyFormConstructorParams variants covering each refusal branch and both length bounds (31 and 1025 bytes).
/// Act: invoke PublishKeyHierarchyForm::try_new on each invalid parameter bundle.
/// Assert: each invocation fails with its exact PublishStageDeclarationError variant and payload fields.
#[test]
fn publish_key_hierarchy_form_refuses_inconsistent_kdf_wrap_and_seed_configurations() {
    // Arrange
    let kmac_with_blake3_wrap = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            kdf_suite: Some(SuiteKdfIdentifier::Kmac256),
            sidecar_wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            ..Default::default()
        },
    );
    let blake3_with_kmac_wrap = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            kdf_suite: Some(SuiteKdfIdentifier::Blake3Keyed),
            sidecar_wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
            ..Default::default()
        },
    );
    let missing_seed = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            lineage: Some(KeyDerivationLineage::ExplicitPublisherHierarchy),
            publisher_seed_form: Some(None),
            ..Default::default()
        },
    );
    let unexpected_escrow_seed = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            lineage: Some(KeyDerivationLineage::FirstFinderRandom),
            publisher_seed_form: Some(Some(SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 64,
            })),
            ..Default::default()
        },
    );
    let wrong_kind_seed = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            publisher_seed_form: Some(Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: 64,
            })),
            ..Default::default()
        },
    );
    let short_seed = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            publisher_seed_form: Some(Some(SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: MIN_PUBLISHER_DERIVATION_SEED_BYTES.saturating_sub(1),
            })),
            ..Default::default()
        },
    );
    let long_seed = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            publisher_seed_form: Some(Some(SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: MAX_PUBLISHER_DERIVATION_SEED_BYTES.saturating_add(1),
            })),
            ..Default::default()
        },
    );

    // Act
    let r_kmac_mismatch = PublishKeyHierarchyForm::try_new(kmac_with_blake3_wrap);
    let r_blake3_mismatch = PublishKeyHierarchyForm::try_new(blake3_with_kmac_wrap);
    let r_missing = PublishKeyHierarchyForm::try_new(missing_seed);
    let r_unexpected = PublishKeyHierarchyForm::try_new(unexpected_escrow_seed);
    let r_wrong_kind = PublishKeyHierarchyForm::try_new(wrong_kind_seed);
    let r_short = PublishKeyHierarchyForm::try_new(short_seed);
    let r_long = PublishKeyHierarchyForm::try_new(long_seed);

    // Assert
    assert_eq!(
        r_kmac_mismatch,
        Err(PublishStageDeclarationError::KdfWrapSuiteMismatch {
            kdf_suite: SuiteKdfIdentifier::Kmac256,
            sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );
    assert_eq!(
        r_blake3_mismatch,
        Err(PublishStageDeclarationError::KdfWrapSuiteMismatch {
            kdf_suite: SuiteKdfIdentifier::Blake3Keyed,
            sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        })
    );
    assert_eq!(
        r_missing,
        Err(PublishStageDeclarationError::MissingPublisherDerivationSeedForm)
    );
    assert_eq!(
        r_unexpected,
        Err(PublishStageDeclarationError::UnexpectedPublisherDerivationSeedForm)
    );
    assert_eq!(
        r_wrong_kind,
        Err(
            PublishStageDeclarationError::InvalidPublisherSeedMaterialKind {
                actual_kind: SecretMaterialKind::HolderSeed,
            }
        )
    );
    assert_eq!(
        r_short,
        Err(
            PublishStageDeclarationError::PublisherSeedByteLengthOutOfBounds {
                declared_byte_length: 31,
                min_bytes: MIN_PUBLISHER_DERIVATION_SEED_BYTES,
                max_bytes: MAX_PUBLISHER_DERIVATION_SEED_BYTES,
            }
        )
    );
    assert_eq!(
        r_long,
        Err(
            PublishStageDeclarationError::PublisherSeedByteLengthOutOfBounds {
                declared_byte_length: 1_025,
                min_bytes: MIN_PUBLISHER_DERIVATION_SEED_BYTES,
                max_bytes: MAX_PUBLISHER_DERIVATION_SEED_BYTES,
            }
        )
    );
} // publish_key_hierarchy_form_refuses_inconsistent_kdf_wrap_and_seed_configurations

/// Covers: CR-05, PC-01, PC-02, BRANCH-KEY-HIERARCHY-VALID
/// Contract: PublishKeyHierarchyForm::try_new admits valid explicit-publisher (at both 32-byte and 1024-byte boundaries) and FirstFinderRandom forms and projects single_use_deployment_id_form() accurately.
/// Arrange: valid explicit-publisher params at min/max seed bounds and valid FirstFinderRandom params with Blake3Keyed/Blake3KeyedClassical and None seed.
/// Act: construct all three PublishKeyHierarchyForm values and inspect all getters and single_use_deployment_id_form().
/// Assert: every getter returns the exact constructed descriptor and single_use_deployment_id_form() delegates to DeploymentIdFormDescriptor::single_use_form_descriptor().
#[test]
fn publish_key_hierarchy_form_admits_valid_explicit_and_escrow_configurations() {
    // Arrange
    let explicit_min = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            publisher_seed_form: Some(Some(SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: MIN_PUBLISHER_DERIVATION_SEED_BYTES,
            })),
            ..Default::default()
        },
    );
    let explicit_max = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            publisher_seed_form: Some(Some(SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: MAX_PUBLISHER_DERIVATION_SEED_BYTES,
            })),
            ..Default::default()
        },
    );
    let escrow_blake3 = build_publish_key_hierarchy_form_constructor_params(
        PublishKeyHierarchyFormConstructorParamsOverrides {
            lineage: Some(KeyDerivationLineage::FirstFinderRandom),
            kdf_suite: Some(SuiteKdfIdentifier::Blake3Keyed),
            sidecar_wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            publisher_seed_form: Some(None),
            ..Default::default()
        },
    );

    // Act
    let form_min = PublishKeyHierarchyForm::try_new(explicit_min);
    let form_max = PublishKeyHierarchyForm::try_new(explicit_max);
    let form_escrow = PublishKeyHierarchyForm::try_new(escrow_blake3);

    // Assert
    let Ok(min_ok) = form_min else {
        assert!(form_min.is_ok());
        return;
    };
    let Ok(max_ok) = form_max else {
        assert!(form_max.is_ok());
        return;
    };
    let Ok(escrow_ok) = form_escrow else {
        assert!(form_escrow.is_ok());
        return;
    };
    assert_eq!(
        min_ok.lineage(),
        KeyDerivationLineage::ExplicitPublisherHierarchy
    );
    assert_eq!(min_ok.kdf_suite(), SuiteKdfIdentifier::Kmac256);
    assert_eq!(
        min_ok.sidecar_wrap_suite(),
        SidecarWrapSuiteIdentifier::Kmac256OptionH1
    );
    assert_eq!(
        min_ok.deployment_id_form(),
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(min_ok.group_index_form(), explicit_min.group_index_form);
    assert_eq!(
        min_ok.piece_group_key_form(),
        explicit_min.piece_group_key_form
    );
    assert_eq!(
        min_ok.publisher_seed_form(),
        explicit_min.publisher_seed_form
    );
    assert_eq!(
        min_ok.single_use_deployment_id_form(),
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor()
    );
    assert_eq!(
        max_ok.publisher_seed_form(),
        explicit_max.publisher_seed_form
    );
    assert_eq!(escrow_ok.lineage(), KeyDerivationLineage::FirstFinderRandom);
    assert_eq!(escrow_ok.kdf_suite(), SuiteKdfIdentifier::Blake3Keyed);
    assert_eq!(
        escrow_ok.sidecar_wrap_suite(),
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical
    );
    assert_eq!(escrow_ok.publisher_seed_form(), None);
} // publish_key_hierarchy_form_admits_valid_explicit_and_escrow_configurations
