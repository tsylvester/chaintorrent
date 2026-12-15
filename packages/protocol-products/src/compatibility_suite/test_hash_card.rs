//! Unit tests for [`DeploymentHashCardProduct::try_new`] posture, First Finder escrow, confidentiality, pricing/tier/`LI-01@v2`, counter-layout/IV, commitment-scheme, and freshness-window refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use crate::credential_forms::{AlgebraicCapabilityChoice, IdentityScope};
use crate::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProductConstructorParamsOverrides,
    DeploymentIdentityError, SettlementTierIdentifier, build_content_terms_product,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, PlaintextRootCommitmentConstructorParamsOverrides,
    PlaintextRootDisclosureMode, build_plaintext_root_commitment,
};
use crate::piece_geometry::CounterLayout;

use super::mock::default_statement_view_for_form_and_chain;
use super::{
    AES_CTR_96_IV_BYTES, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilitySuiteError, DeploymentAuthorityPosture,
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardProduct, DeploymentHashCardViewOverrides,
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, PayloadCipherIvOverrides, SuiteChainFormsIdentifier,
    build_compatibility_statement_product, build_deployment_hash_card_constructor_params,
    build_deployment_hash_card_view, build_payload_cipher_iv,
};

/// Covers: CR-06@v2, IC-05@v2, LI-01@v2, XA-01@v2, BRANCH-HASH-CARD-ENCODE-FORM-OR-POSTURE-MISMATCH@v2, BRANCH-HASH-CARD-ENCODE-ESCROW-CONFIDENTIALITY-OR-PRICING-REFUSAL@v2, BRANCH-HASH-CARD-ENCODE-GEOMETRY-OPTION-C1-OR-FRESHNESS-REFUSAL@v2
/// Contract: DeploymentHashCardProduct::try_new refuses form/posture/disclosure/terms mismatches, IdentityScope::Entitlement or priced FirstFinderEscrow, confidential disclosure on Evm/classical suites, priced classical Base without ContentTermsFormDescriptor::ProjectPackage, priced Included settlement tier, IV/geometry counter-layout or commitment-scheme mismatches, and 0 or over-86_400s freshness windows.
/// Arrange: valid DeploymentHashCardView fixtures selectively mutated for each posture, escrow, confidentiality, pricing, tier, counter-layout, commitment-scheme, and freshness-window violation.
/// Act: invoke DeploymentHashCardProduct::try_new on each violating constructor parameter struct.
/// Assert: each call fails closed with the exact whole CompatibilitySuiteError variant.
#[test]
fn deployment_hash_card_try_new_refuses_posture_escrow_confidentiality_pricing_and_geometry_violations()
 {
    // Arrange
    let base_escrow = build_deployment_hash_card_view(DeploymentHashCardViewOverrides::default());
    let hybrid_ent_stmt =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
            view: None,
        });
    let pq_evm_stmt =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: Some(default_statement_view_for_form_and_chain(
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                Some(SuiteChainFormsIdentifier::Evm),
                Some(0x41),
            )),
        });
    let classical_evm_stmt =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
            view: None,
        });

    // Act
    let r_form_err =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                ),
                view: Some(base_escrow),
            },
        ));
    let r_posture_err =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_disc_err =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        plaintext_commitment: Some(build_plaintext_root_commitment(
                            PlaintextRootCommitmentConstructorParamsOverrides {
                                disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
                                ..PlaintextRootCommitmentConstructorParamsOverrides::default()
                            },
                        )),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_terms_err =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        content_terms: Some(build_content_terms_product(
                            ContentTermsProductConstructorParamsOverrides {
                                form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackage),
                                view: None,
                            },
                        )),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_escrow_scope =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        compatibility_statement: Some(hybrid_ent_stmt),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_escrow_priced =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        is_priced: Some(true),
                        min_settlement_tier: Some(SettlementTierIdentifier::Soft),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_conf_evm =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                ),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        hash_card_form: Some(
                            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                        ),
                        compatibility_statement: Some(pq_evm_stmt),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_classical_priced_rh =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                ),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        hash_card_form: Some(
                            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                        ),
                        compatibility_statement: Some(classical_evm_stmt),
                        is_priced: Some(true),
                        min_settlement_tier: Some(SettlementTierIdentifier::Soft),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_priced_included =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
                ),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        hash_card_form: Some(
                            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
                        ),
                        is_priced: Some(true),
                        min_settlement_tier: Some(SettlementTierIdentifier::Included),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_iv_layout =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        initialization_vector: Some(build_payload_cipher_iv(
                            PayloadCipherIvOverrides {
                                counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                                bytes: Some(vec![0x55_u8; AES_CTR_96_IV_BYTES]),
                            },
                        )),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_scheme_mismatch =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_tau_zero =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        tau_soft_seconds: Some(0),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_tau_over =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        tau_wallet_seconds: Some(MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS + 1),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));

    // Assert
    assert_eq!(
        r_form_err,
        Err(CompatibilitySuiteError::DeploymentHashCardFormMismatch {
            expected_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            actual_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        })
    );
    assert_eq!(
        r_posture_err,
        Err(CompatibilitySuiteError::AuthorityPostureMismatch {
            expected_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        })
    );
    assert_eq!(
        r_disc_err,
        Err(
            CompatibilitySuiteError::DisclosureModeDisallowedForHashCardForm {
                form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                actual_mode: PlaintextRootDisclosureMode::Absent,
            }
        )
    );
    assert_eq!(
        r_terms_err,
        Err(
            CompatibilitySuiteError::ContentTermsFormDisallowedForHashCardForm {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
            }
        )
    );
    assert_eq!(
        r_escrow_scope,
        Err(
            CompatibilitySuiteError::FirstFinderEscrowRequiresAssetScope {
                actual_scope: IdentityScope::Entitlement,
            }
        )
    );
    assert_eq!(
        r_escrow_priced,
        Err(CompatibilitySuiteError::FirstFinderEscrowMustBeZeroPrice)
    );
    assert_eq!(
        r_conf_evm,
        Err(
            CompatibilitySuiteError::ConfidentialDisclosureRequiresPostQuantumChainAndLattice {
                actual_mode: PlaintextRootDisclosureMode::Keyed,
                chain_forms: SuiteChainFormsIdentifier::Evm,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            }
        )
    );
    assert_eq!(
        r_classical_priced_rh,
        Err(
            CompatibilitySuiteError::ClassicalBasePricedDeploymentRequiresProjectTerms {
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
            }
        )
    );
    assert_eq!(
        r_priced_included,
        Err(CompatibilitySuiteError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            }
        ))
    );
    assert_eq!(
        r_iv_layout,
        Err(CompatibilitySuiteError::CounterLayoutMismatch {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            actual_layout: CounterLayout::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(
        r_scheme_mismatch,
        Err(CompatibilitySuiteError::CommitmentSchemeMismatch {
            statement_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        r_tau_zero,
        Err(CompatibilitySuiteError::AttemptFreshnessWindowOutOfBounds {
            window_seconds: 0,
            max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        r_tau_over,
        Err(CompatibilitySuiteError::AttemptFreshnessWindowOutOfBounds {
            window_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS + 1,
            max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
        })
    );
} // deployment_hash_card_try_new_refuses_posture_escrow_confidentiality_pricing_and_geometry_violations
