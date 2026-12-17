//! Unit tests for pre-fold chain-service validation and Layer-2 `SeederMap` (`BS16`, `BS20`) branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use crate::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, DiscoveryStagePlanParamsOverrides,
    SeederMapInnerChainReadExpectationOverrides, build_discovery_declaration,
    build_discovery_stage_plan_params, build_seeder_map_inner_chain_read_expectation,
};

use super::{
    AcceptDiscoveryDepsOverrides, AcceptDiscoveryParamsOverrides, AcceptDiscoveryPayloadOverrides,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryCompositionRefusal,
    SeederMapChainServiceFormsOverrides, accept_discovery, build_accept_discovery_deps,
    build_accept_discovery_params, build_accept_discovery_payload,
    build_seeder_map_chain_service_forms,
};

/// Covers: IC-05, BS16, BS20, BRANCH-UNEXPECTED-SEEDER-MAP-CHAIN-SERVICE
/// Contract: accept_discovery refuses supplying SeederMapChainServiceForms when no evaluated declaration carries DiscoveryInnerServiceExpectation::SeederMapChainLocators(_).
/// Arrange: SingleMember Dht declaration evaluated against a stage plan configuring {Dht, SeederMap}, with seeder_map_chain_service supplied as Some(_).
/// Act: invoke accept_discovery on the non-SeederMap SingleMember declaration with SeederMapChainServiceForms present.
/// Assert: returns Err(DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource).
#[test]
fn accept_discovery_refuses_unexpected_seeder_map_chain_service_without_seeder_map_declaration() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        ..DiscoveryDeclarationOverrides::default()
    });
    let chain_service =
        build_seeder_map_chain_service_forms(SeederMapChainServiceFormsOverrides::default());
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(dht_decl)),
        seeder_map_chain_service: Some(Some(chain_service)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource)
    );
} // accept_discovery_refuses_unexpected_seeder_map_chain_service_without_seeder_map_declaration

/// Covers: IC-05, BS16, BS20, BRANCH-SEEDER-MAP-MISSING-CHAIN-SERVICE-IN-FOLD
/// Contract: in DiscoveryAcceptanceMode::PreRunFold, accept_discovery fails closed when an evaluated declaration carries SeederMapChainLocators and seeder_map_chain_service is None.
/// Arrange: default multi-source ConfiguredStage including SeederMap with seeder_map_chain_service overridden to None in PreRunFold mode.
/// Act: invoke accept_discovery with seeder_map_chain_service == None in PreRunFold mode.
/// Assert: returns Err(DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms).
#[test]
fn accept_discovery_refuses_missing_seeder_map_chain_service_in_pre_run_fold() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        seeder_map_chain_service: Some(None),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        mode: Some(DiscoveryAcceptanceMode::PreRunFold),
        ..AcceptDiscoveryPayloadOverrides::default()
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms)
    );
} // accept_discovery_refuses_missing_seeder_map_chain_service_in_pre_run_fold

/// Covers: IC-05, BS16, BS20, BRANCH-CHAIN-SERVICE-EMPTY-SETTLEMENT-TIERS
/// Contract: accept_discovery refuses SeederMapChainServiceForms with an empty available_settlement_tiers set ahead of member evaluation.
/// Arrange: default multi-source ConfiguredStage including SeederMap with chain_service.available_settlement_tiers overridden to empty.
/// Act: invoke accept_discovery with the empty chain-service settlement-tier set.
/// Assert: returns Err(DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers).
#[test]
fn accept_discovery_refuses_empty_chain_service_settlement_tiers() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let chain_service = build_seeder_map_chain_service_forms(SeederMapChainServiceFormsOverrides {
        available_settlement_tiers: Some(BTreeSet::new()),
        ..SeederMapChainServiceFormsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        seeder_map_chain_service: Some(Some(chain_service)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers)
    );
} // accept_discovery_refuses_empty_chain_service_settlement_tiers

/// Covers: IC-05, BS16, BS20, BRANCH-CHAIN-SERVICE-EMPTY-LOCATOR-FORMS
/// Contract: accept_discovery refuses SeederMapChainServiceForms with non-empty settlement tiers and an empty emitted_chain_locator_forms set ahead of member evaluation.
/// Arrange: default multi-source ConfiguredStage including SeederMap with chain_service.emitted_chain_locator_forms overridden to empty.
/// Act: invoke accept_discovery with the empty chain-service locator-form set.
/// Assert: returns Err(DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms).
#[test]
fn accept_discovery_refuses_empty_chain_service_locator_forms() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let chain_service = build_seeder_map_chain_service_forms(SeederMapChainServiceFormsOverrides {
        emitted_chain_locator_forms: Some(BTreeSet::new()),
        ..SeederMapChainServiceFormsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        seeder_map_chain_service: Some(Some(chain_service)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms)
    );
} // accept_discovery_refuses_empty_chain_service_locator_forms

/// Covers: IC-05, BS16, BS20, BRANCH-CHAIN-SERVICE-ROOT-ONLY-LOCATOR
/// Contract: accept_discovery refuses the lowest-ordered SwarmLocatorScope::RootOnly form in chain_service.emitted_chain_locator_forms.
/// Arrange: SeederMapChainServiceForms emitting one deployment-scoped form plus two RootOnly forms (BitTorrentV1RootOnly and MerkleStreamRootOnly).
/// Act: invoke accept_discovery with RootOnly descriptors present in emitted_chain_locator_forms.
/// Assert: fails closed on the lowest-ordered RootOnly form with Err(RootOnlyLocatorInChainServiceForms { offending_form: BitTorrentV1RootOnly }).
#[test]
fn accept_discovery_refuses_lowest_ordered_root_only_locator_in_chain_service_forms() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let deployment_form = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let lowest_root_only = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let higher_root_only = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let chain_service = build_seeder_map_chain_service_forms(SeederMapChainServiceFormsOverrides {
        emitted_chain_locator_forms: Some(BTreeSet::from([
            deployment_form,
            lowest_root_only,
            higher_root_only,
        ])),
        ..SeederMapChainServiceFormsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        seeder_map_chain_service: Some(Some(chain_service)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::RootOnlyLocatorInChainServiceForms {
                offending_form: lowest_root_only,
            }
        )
    );
} // accept_discovery_refuses_lowest_ordered_root_only_locator_in_chain_service_forms

/// Covers: BS16, BS20, BRANCH-SEEDER-MAP-REQUIRES-DEPLOYMENT-SCOPE
/// Contract: even when SeederMap's accepted_query_forms contains a RootOnly form, accept_discovery refuses RootOnly queries on SeederMap because Layer-2 seeder_map requires DeploymentId-bound queries.
/// Arrange: SingleMember SeederMap declaration accepting a RootOnly query form, evaluated against a stage plan including SeederMap with that RootOnly query form.
/// Act: invoke accept_discovery with payload.query_form set to the RootOnly form.
/// Assert: returns Err(DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery { query_form: root_query_form }).
#[test]
fn accept_discovery_refuses_root_only_query_on_seeder_map_even_when_listed_in_accepted_forms() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let root_query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([root_query_form])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(seeder_decl)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(root_query_form),
        ..AcceptDiscoveryPayloadOverrides::default()
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery {
                query_form: root_query_form,
            }
        )
    );
} // accept_discovery_refuses_root_only_query_on_seeder_map_even_when_listed_in_accepted_forms

/// Covers: IC-05, BS16, BS20, BRANCH-SEEDER-MAP-SETTLEMENT-TIER-BELOW-MEMBER-FLOOR
/// Contract: accept_discovery refuses when stage_plan_params.minimum_seeder_map_settlement_tier() is weaker than SeederMap's declared minimum_settlement_tier floor.
/// Arrange: SingleMember SeederMap requiring Hard minimum settlement tier evaluated against a stage plan requesting Soft minimum settlement tier on a DeploymentCiphertext query.
/// Act: invoke accept_discovery with stage minimum Soft below member floor Hard.
/// Assert: returns Err(SeederMapSettlementTierBelowMemberMinimum { stage_minimum_tier: Soft, member_minimum_tier: Hard }).
#[test]
fn accept_discovery_refuses_stage_settlement_tier_below_seeder_map_member_minimum() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let hard_expectation = build_seeder_map_inner_chain_read_expectation(
        SeederMapInnerChainReadExpectationOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            ..SeederMapInnerChainReadExpectationOverrides::default()
        },
    );
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            hard_expectation,
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        minimum_seeder_map_settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(seeder_decl)),
        stage_plan_params: Some(stage_plan_params),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(query_form),
        ..AcceptDiscoveryPayloadOverrides::default()
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::SeederMapSettlementTierBelowMemberMinimum {
                stage_minimum_tier: SettlementTierIdentifier::Soft,
                member_minimum_tier: SettlementTierIdentifier::Hard,
            }
        )
    );
} // accept_discovery_refuses_stage_settlement_tier_below_seeder_map_member_minimum

/// Covers: IC-05, BS16, BS20, BRANCH-SEEDER-MAP-EXPECTATION-INCOMPATIBLE-WITH-QUERY
/// Contract: accept_discovery refuses when SeederMap's expected_chain_locator_forms holds zero descriptors matching both payload.query_form.scope() and payload.query_form.scheme_id().
/// Arrange: SingleMember SeederMap accepting a DeploymentSidecar Blake3Bao1k query form while its inner chain expectation declares one DeploymentCiphertext Blake3Bao1k form (matching scheme only) and one DeploymentSidecar CtMerkle512_4kV1 form (matching scope only).
/// Act: invoke accept_discovery with the DeploymentSidecar Blake3Bao1k query.
/// Assert: returns Err(SeederMapExpectationIncompatibleWithQuery { query_form: sidecar_query_form }).
#[test]
fn accept_discovery_refuses_seeder_map_expectation_incompatible_with_query_scope_or_scheme() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let sidecar_query_form = DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    };
    let split_scope_and_scheme_expectation = build_seeder_map_inner_chain_read_expectation(
        SeederMapInnerChainReadExpectationOverrides {
            expected_chain_locator_forms: Some(BTreeSet::from([
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            ])),
            ..SeederMapInnerChainReadExpectationOverrides::default()
        },
    );
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([sidecar_query_form])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            split_scope_and_scheme_expectation,
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(seeder_decl)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(sidecar_query_form),
        ..AcceptDiscoveryPayloadOverrides::default()
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::SeederMapExpectationIncompatibleWithQuery {
                query_form: sidecar_query_form,
            }
        )
    );
} // accept_discovery_refuses_seeder_map_expectation_incompatible_with_query_scope_or_scheme

/// Covers: IC-05, BS16, BS20, BRANCH-SEEDER-MAP-CHAIN-SERVICE-UNSUPPORTED-TIER
/// Contract: accept_discovery refuses when chain_service.available_settlement_tiers does not contain stage_plan_params.minimum_seeder_map_settlement_tier().
/// Arrange: stage plan requesting Hard minimum settlement tier, SeederMap member floor Soft, and chain service supporting only Included, Soft, and Settled (omitting Hard).
/// Act: invoke accept_discovery with Hard absent from chain_service.available_settlement_tiers.
/// Assert: returns Err(SeederMapSettlementTierUnsupportedByChainService { requested_tier: Hard }).
#[test]
fn accept_discovery_refuses_chain_service_lacking_stage_settlement_tier() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let stage_plan_params = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        minimum_seeder_map_settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let chain_service = build_seeder_map_chain_service_forms(SeederMapChainServiceFormsOverrides {
        available_settlement_tiers: Some(BTreeSet::from([
            SettlementTierIdentifier::Included,
            SettlementTierIdentifier::Soft,
            SettlementTierIdentifier::Settled,
        ])),
        ..SeederMapChainServiceFormsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        stage_plan_params: Some(stage_plan_params),
        seeder_map_chain_service: Some(Some(chain_service)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::SeederMapSettlementTierUnsupportedByChainService {
                requested_tier: SettlementTierIdentifier::Hard,
            }
        )
    );
} // accept_discovery_refuses_chain_service_lacking_stage_settlement_tier

/// Covers: IC-05, BS16, BS20, BRANCH-SEEDER-MAP-CHAIN-SERVICE-UNACCEPTED-LOCATOR-FORM
/// Contract: accept_discovery fails closed on the lowest-ordered SwarmLocatorForm in chain_service.emitted_chain_locator_forms absent from SeederMap's expected_chain_locator_forms.
/// Arrange: SeederMap expecting only BitTorrentV1DeploymentCiphertext FieldFrame while chain_service emits that form plus two unaccepted forms (BitTorrentV1DeploymentSidecar and MerkleStreamDeploymentCiphertext).
/// Act: invoke accept_discovery with the superset chain_service.emitted_chain_locator_forms.
/// Assert: returns Err(SeederMapChainLocatorFormUnaccepted { offending_service_form: BitTorrentV1DeploymentSidecar }).
#[test]
fn accept_discovery_refuses_lowest_ordered_unaccepted_chain_service_locator_form() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let accepted_form = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let lowest_unaccepted = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let higher_unaccepted = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let chain_service = build_seeder_map_chain_service_forms(SeederMapChainServiceFormsOverrides {
        emitted_chain_locator_forms: Some(BTreeSet::from([
            accepted_form,
            lowest_unaccepted,
            higher_unaccepted,
        ])),
        ..SeederMapChainServiceFormsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        seeder_map_chain_service: Some(Some(chain_service)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides::default());

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::SeederMapChainLocatorFormUnaccepted {
                offending_service_form: lowest_unaccepted,
            }
        )
    );
} // accept_discovery_refuses_lowest_ordered_unaccepted_chain_service_locator_form

/// Covers: IC-05, BS16, BS20, BRANCH-SEEDER-MAP-CHAIN-SERVICE-LACKS-QUERY-SCOPE-OR-SCHEME
/// Contract: when chain_service.emitted_chain_locator_forms is a valid subset of SeederMap's expected_chain_locator_forms, accept_discovery refuses if zero emitted forms match payload.query_form.scope() and scheme_id().
/// Arrange: SeederMap expecting DeploymentCiphertext Blake3Bao1k, DeploymentSidecar CtMerkle512_4kV1, and DeploymentSidecar Blake3Bao1k, queried with DeploymentSidecar Blake3Bao1k while chain_service emits the two-form subset {DeploymentCiphertext Blake3Bao1k, DeploymentSidecar CtMerkle512_4kV1}.
/// Act: invoke accept_discovery with the DeploymentSidecar Blake3Bao1k query.
/// Assert: subset check succeeds and scope-and-scheme check returns Err(SeederMapChainServiceLacksMatchingQueryLocatorForm { query_form }).
#[test]
fn accept_discovery_refuses_chain_service_lacking_query_scope_or_scheme_despite_subset_match() {
    // Arrange
    let deps = build_accept_discovery_deps(AcceptDiscoveryDepsOverrides::default());
    let sidecar_query_form = DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    };
    let service_same_scheme_wrong_scope = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let service_same_scope_wrong_scheme = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_sidecar_form = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let wide_expectation = build_seeder_map_inner_chain_read_expectation(
        SeederMapInnerChainReadExpectationOverrides {
            expected_chain_locator_forms: Some(BTreeSet::from([
                service_same_scheme_wrong_scope,
                service_same_scope_wrong_scheme,
                expected_sidecar_form,
            ])),
            ..SeederMapInnerChainReadExpectationOverrides::default()
        },
    );
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([sidecar_query_form])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            wide_expectation,
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let chain_service = build_seeder_map_chain_service_forms(SeederMapChainServiceFormsOverrides {
        emitted_chain_locator_forms: Some(BTreeSet::from([
            service_same_scheme_wrong_scope,
            service_same_scope_wrong_scheme,
        ])),
        ..SeederMapChainServiceFormsOverrides::default()
    });
    let params = build_accept_discovery_params(AcceptDiscoveryParamsOverrides {
        declarations: Some(DiscoveryAcceptanceDeclarations::SingleMember(seeder_decl)),
        seeder_map_chain_service: Some(Some(chain_service)),
        ..AcceptDiscoveryParamsOverrides::default()
    });
    let payload = build_accept_discovery_payload(AcceptDiscoveryPayloadOverrides {
        query_form: Some(sidecar_query_form),
        ..AcceptDiscoveryPayloadOverrides::default()
    });

    // Act
    let outcome = accept_discovery(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            DiscoveryCompositionRefusal::SeederMapChainServiceLacksMatchingQueryLocatorForm {
                query_form: sidecar_query_form,
            }
        )
    );
} // accept_discovery_refuses_chain_service_lacking_query_scope_or_scheme_despite_subset_match
