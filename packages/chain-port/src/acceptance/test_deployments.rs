//! Unit tests proving `accept_chain` for `ReadDeploymentAndLocators`.

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorScope};

use crate::declaration::{
    BaseServiceCapabilitiesOverrides, ChainInputForms, ChainMemberDeclarationOverrides,
    ChainOperation, ChainOutputForms, ChainServiceCapabilities, ChainStagePlanParamsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides, ReadDeploymentAndLocatorsOutputForms,
    build_base_service_capabilities, build_chain_member_declaration, build_chain_stage_plan_params,
    build_read_deployment_and_locators_input_forms,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, accept_chain, build_chain_acceptance_deps,
    build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-DEPLOYMENT-POLICY-SUITE-OR-TERMS-REFUSAL
/// Contract: ReadDeploymentAndLocators refuses chain/release-inadmissible compatibility statements, service-inadmissible hash-card policies, unsupported service content terms, hash-card/content-terms incompatibility, and stage plan expectation disagreements.
/// Arrange: Base and ChainPq ReadDeploymentAndLocators fixtures violating suite admission, Base Confidential hash-card policy, unsupported content terms, ExplicitPublisherPublicProjectPackage with RightsHolder terms, and plan expected_hash_card_form / expected_content_terms_form.
/// Act: invoke accept_chain over each refusal trigger.
/// Assert: returns exact IncompatibleSuiteOrReleaseCapability, InadmissibleHashCardPolicy, UnsupportedServiceContentTermsForm, and PlanExpectationViolated errors.
#[test]
fn accept_chain_read_deployment_refuses_suite_policy_terms_and_plan_expectation_violations() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadDeploymentAndLocators),
                expected_chain: Some(ChainIdentifier::ChainPq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: Some(build_chain_member_declaration(
            ChainMemberDeclarationOverrides {
                service_capabilities: Some(ChainServiceCapabilities::Base(
                    build_base_service_capabilities(BaseServiceCapabilitiesOverrides {
                        admitted_content_terms_forms: Some(BTreeSet::from([
                            ContentTermsFormDescriptor::RightsHolder,
                        ])),
                        ..BaseServiceCapabilitiesOverrides::default()
                    }),
                )),
                ..ChainMemberDeclarationOverrides::default()
            },
        )),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadDeploymentAndLocators),
                expected_hash_card_form: Some(None),
                expected_content_terms_form: Some(None),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pinned_base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadDeploymentAndLocators),
                expected_hash_card_form: Some(Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                )),
                expected_content_terms_form: Some(Some(ContentTermsFormDescriptor::RightsHolder)),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });

    // Act
    let bad_suite = accept_chain(
        &deps,
        pq_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        compatibility_statement_form: Some(
                            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                        ),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_confidential_on_base = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        hash_card_form: Some(
                            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                        ),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_service_terms = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_card_terms_pair = accept_chain(
        &deps,
        base_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        hash_card_form: Some(
                            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
                        ),
                        content_terms_form: Some(ContentTermsFormDescriptor::RightsHolder),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_plan_hash_card = accept_chain(
        &deps,
        pinned_base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        hash_card_form: Some(
                            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        ),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let pinned_terms_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadDeploymentAndLocators),
                expected_hash_card_form: Some(None),
                expected_content_terms_form: Some(Some(ContentTermsFormDescriptor::ProjectPackage)),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let bad_plan_terms = accept_chain(
        &deps,
        pinned_terms_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides::default(),
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        bad_suite,
        Err(
            ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability {
                slot: ChainAcceptanceSlot::CompatibilitySuite,
                chain: ChainIdentifier::ChainPq,
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(
        bad_confidential_on_base,
        Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain: ChainIdentifier::Base,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            is_priced: false,
        })
    );
    assert_eq!(
        bad_service_terms,
        Err(
            ChainCompositionRefusal::UnsupportedServiceContentTermsForm {
                chain: ChainIdentifier::Base,
                content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
            }
        )
    );
    assert_eq!(
        bad_card_terms_pair,
        Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain: ChainIdentifier::Base,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
            is_priced: false,
        })
    );
    assert_eq!(
        bad_plan_hash_card,
        Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::DeploymentHashCard,
        })
    );
    assert_eq!(
        bad_plan_terms,
        Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ContentTerms,
        })
    );
} // accept_chain_read_deployment_refuses_suite_policy_terms_and_plan_expectation_violations

/// Covers: IC-05, BRANCH-ACCEPT-DEPLOYMENT-GEOMETRY-OR-LOCATOR-REFUSAL
/// Contract: ReadDeploymentAndLocators refuses wrong ciphertext/sidecar scopes, cross-locator commitment-scheme mismatch, non-CtMerkle512_4kV1 under lattice algebra or ChainPq, and PieceGeometryForm codec divergence.
/// Arrange: Base ReadDeploymentAndLocators fixtures violating ciphertext scope, sidecar scope, sidecar scheme mismatch, lattice Blake3Bao1k scheme, and FieldFrame-vs-EvmAbi codec divergence.
/// Act: invoke accept_chain over each geometry/locator refusal trigger.
/// Assert: each returns InadmissibleSwarmLocatorForm with SwarmLocator slot, expected_scope, and offending actual_form.
#[test]
fn accept_chain_read_deployment_refuses_geometry_codec_scope_and_scheme_locator_violations() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadDeploymentAndLocators),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let root_only_ct = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let wrong_sidecar_scope = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let blake3_ct = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let blake3_sidecar = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let field_frame_sidecar = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

    // Act
    let bad_ct_scope = accept_chain(
        &deps,
        params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        ciphertext_locator_form: Some(root_only_ct),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_sidecar_scope = accept_chain(
        &deps,
        params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        sidecar_locator_form: Some(wrong_sidecar_scope),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_lattice_scheme = accept_chain(
        &deps,
        params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        compatibility_statement_form: Some(
                            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                        ),
                        ciphertext_locator_form: Some(blake3_ct),
                        sidecar_locator_form: Some(blake3_sidecar),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_sidecar_scheme = accept_chain(
        &deps,
        params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        compatibility_statement_form: Some(
                            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                        ),
                        sidecar_locator_form: Some(blake3_sidecar),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_codec = accept_chain(
        &deps,
        params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(
                build_read_deployment_and_locators_input_forms(
                    ReadDeploymentAndLocatorsInputFormsOverrides {
                        piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                            extent_width: ExtentWireWidth::SixtyFour,
                        }),
                        sidecar_locator_form: Some(field_frame_sidecar),
                        ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        bad_ct_scope,
        Err(ChainCompositionRefusal::InadmissibleSwarmLocatorForm {
            slot: ChainAcceptanceSlot::SwarmLocator,
            expected_scope: SwarmLocatorScope::DeploymentCiphertext,
            actual_form: root_only_ct,
        })
    );
    assert_eq!(
        bad_sidecar_scope,
        Err(ChainCompositionRefusal::InadmissibleSwarmLocatorForm {
            slot: ChainAcceptanceSlot::SwarmLocator,
            expected_scope: SwarmLocatorScope::DeploymentSidecar,
            actual_form: wrong_sidecar_scope,
        })
    );
    assert_eq!(
        bad_lattice_scheme,
        Err(ChainCompositionRefusal::InadmissibleSwarmLocatorForm {
            slot: ChainAcceptanceSlot::SwarmLocator,
            expected_scope: SwarmLocatorScope::DeploymentCiphertext,
            actual_form: blake3_ct,
        })
    );
    assert_eq!(
        bad_sidecar_scheme,
        Err(ChainCompositionRefusal::InadmissibleSwarmLocatorForm {
            slot: ChainAcceptanceSlot::SwarmLocator,
            expected_scope: SwarmLocatorScope::DeploymentSidecar,
            actual_form: blake3_sidecar,
        })
    );
    assert_eq!(
        bad_codec,
        Err(ChainCompositionRefusal::InadmissibleSwarmLocatorForm {
            slot: ChainAcceptanceSlot::SwarmLocator,
            expected_scope: SwarmLocatorScope::DeploymentSidecar,
            actual_form: field_frame_sidecar,
        })
    );
} // accept_chain_read_deployment_refuses_geometry_codec_scope_and_scheme_locator_violations

/// Covers: IC-05, BRANCH-ACCEPT-DEPLOYMENT-AND-LOCATORS-VALID
/// Contract: ReadDeploymentAndLocators computes ReadDeploymentAndLocatorsOutputForms inheriting all eight deployment, policy, geometry, and locator form descriptors when all rules hold.
/// Arrange: valid ChainPq ReadDeploymentAndLocators params and payload under PostQuantumOnly.
/// Act: invoke accept_chain.
/// Assert: returns Ok(ChainOutputForms::ReadDeploymentAndLocators) with all eight descriptors preserved verbatim.
#[test]
fn accept_chain_read_deployment_and_locators_computes_valid_output_forms() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadDeploymentAndLocators),
                expected_chain: Some(ChainIdentifier::ChainPq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let input = build_read_deployment_and_locators_input_forms(
        ReadDeploymentAndLocatorsInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
        },
    );
    let payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::ReadDeploymentAndLocators(input)),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let result = accept_chain(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(ChainOutputForms::ReadDeploymentAndLocators(
            ReadDeploymentAndLocatorsOutputForms {
                chain_identifier: ChainIdentifier::ChainPq,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                compatibility_statement_form:
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form:
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                piece_geometry_form: PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                },
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                ciphertext_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                sidecar_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            }
        ))
    );
} // accept_chain_read_deployment_and_locators_computes_valid_output_forms
