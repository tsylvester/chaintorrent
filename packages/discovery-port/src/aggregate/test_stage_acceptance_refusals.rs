//! Unit tests for [`super::aggregate_discovery`] `ResumeByKey` refusal and pre-decode stage `accept_discovery` / `QueryReceipt` refusal mapping (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::{
    SeederMapChainServiceFormsOverrides, build_seeder_map_chain_service_forms,
};
use crate::declaration::{
    DiscoveryDeclarationError, DiscoveryDeclarationOverrides, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInputSlot,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryStagePlanParamsOverrides,
    SeederMapInnerChainReadExpectationOverrides, build_discovery_declaration,
    build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_stage_plan_params, build_seeder_map_inner_chain_read_expectation,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParamsOverrides, build_refusal_discovery_error,
};

use super::test::{ScriptedDiscoveryPort, ScriptedDiscoveryPortParams, poll_future_to_completion};
use super::{
    AggregateDiscoveryDepsOverrides, AggregateDiscoveryParamsOverrides,
    AggregateDiscoveryPayloadOverrides, AggregateDiscoveryReturn, DiscoveryMemberPortMap,
    aggregate_discovery, build_aggregate_discovery_deps, build_aggregate_discovery_params,
    build_aggregate_discovery_payload,
};

/// Covers: SW-02@v3, BRANCH-UNSUPPORTED-RESUME-ENVELOPE@v2
/// Contract: aggregate_discovery refuses DiscoveryInvocationEnvelope::ResumeByKey ahead of declaration acceptance or port dispatch with stage-level ValueRefusal and UnsupportedResumeEnvelope carrying the caller StageIdempotencyKey and ReadOnlyNonIrreversible posture.
/// Arrange: an intentionally empty declaration map and a recorded Dht port in deps, paired with a ResumeByKey DiscoveryInvocationPayload carrying a specific StageIdempotencyKey.
/// Act: invoke aggregate_discovery and poll its future to completion.
/// Assert: returns Err(DiscoveryError) equal to stage-level ValueRefusal (member: None) with UnsupportedResumeEnvelope ahead of declaration checks, and the Dht port records 0 invocations.
#[test]
fn aggregate_discovery_refuses_resume_by_key_ahead_of_acceptance_and_port_dispatch() {
    // Arrange
    let dht_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Err(build_refusal_discovery_error(
                DiscoveryRefusalDetailErrorParamsOverrides::default(),
            ))
        }),
    }));
    let deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([(DiscoveryIdentifier::Dht, dht_port.as_dyn_port())]),
        AggregateDiscoveryDepsOverrides,
    );
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        declarations: Some(BTreeMap::new()),
        stage_plan: Some(stage_plan),
        seeder_map_chain_service: Some(None),
    });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_555_000_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let payload = build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides {
        invocation: Some(build_discovery_invocation_payload(
            DiscoveryInvocationPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(DiscoveryInvocationEnvelope::ResumeByKey),
            },
        )),
        existing_peer_set: Some(None),
    });

    // Act
    let (outcome, _) = poll_future_to_completion(aggregate_discovery(&deps, params, payload));

    // Assert
    assert_eq!(dht_port.invocation_count(), 0);
    assert_eq!(
        outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                    idempotency_key: key,
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                }),
            }
        ))
    );
} // aggregate_discovery_refuses_resume_by_key_ahead_of_acceptance_and_port_dispatch

/// Covers: SW-02@v3, BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL@v2
/// Contract: aggregate_discovery maps stage declaration-bijection, SeederMap chain-service, member query/codec, and query-receipt idempotency-scope refusals from pre-decode accept_discovery exhaustively into ValueRefusal DiscoveryError ahead of port dispatch.
/// Arrange: recorded Dht and SeederMap ports and seven invalid stage/receipt cases (missing configured declaration, unconfigured declaration, key-identifier mismatch, unexpected chain-service without SeederMap, RootOnly locator in chain-service forms, RootOnly query on SeederMap, and SagaRun idempotency scope).
/// Act: invoke aggregate_discovery across all seven cases and poll each future to completion.
/// Assert: every case returns the exact mapped ValueRefusal DiscoveryError with zero IDiscoveryPort::invoke calls made.
#[test]
fn aggregate_discovery_maps_stage_acceptance_and_query_receipt_refusals_before_port_dispatch() {
    // Arrange
    let dht_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Err(build_refusal_discovery_error(
                DiscoveryRefusalDetailErrorParamsOverrides::default(),
            ))
        }),
    }));
    let seeder_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Err(build_refusal_discovery_error(
                DiscoveryRefusalDetailErrorParamsOverrides::default(),
            ))
        }),
    }));
    let deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, dht_port.as_dyn_port()),
            (DiscoveryIdentifier::SeederMap, seeder_port.as_dyn_port()),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
    let dht_only_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let dht_seeder_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::SeederMap,
        ])),
        minimum_seeder_map_settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let root_query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let deployment_query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let root_only_locator_form = root_query_form.swarm_locator_form();
    let default_payload =
        build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides::default());
    let deployment_payload =
        build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides {
            invocation: Some(build_discovery_invocation_payload(
                DiscoveryInvocationPayloadOverrides {
                    envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                        build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                            query_form: Some(deployment_query_form),
                            locators: None,
                        }),
                    )),
                    ..DiscoveryInvocationPayloadOverrides::default()
                },
            )),
            existing_peer_set: Some(None),
        });

    let cases = [
        (
            "BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL: missing configured declaration",
            build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
                declarations: Some(BTreeMap::new()),
                stage_plan: Some(dht_only_plan.clone()),
                seeder_map_chain_service: Some(None),
            }),
            default_payload.clone(),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Dht,
                }),
            }),
        ),
        (
            "BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL: unconfigured member declaration",
            build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
                declarations: Some(BTreeMap::from([
                    (
                        DiscoveryIdentifier::Dht,
                        build_discovery_declaration(DiscoveryDeclarationOverrides {
                            identifier: Some(DiscoveryIdentifier::Dht),
                            ..DiscoveryDeclarationOverrides::default()
                        }),
                    ),
                    (
                        DiscoveryIdentifier::Pex,
                        build_discovery_declaration(DiscoveryDeclarationOverrides {
                            identifier: Some(DiscoveryIdentifier::Pex),
                            ..DiscoveryDeclarationOverrides::default()
                        }),
                    ),
                ])),
                stage_plan: Some(dht_only_plan.clone()),
                seeder_map_chain_service: Some(None),
            }),
            default_payload.clone(),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Pex)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Pex,
                }),
            }),
        ),
        (
            "BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL: declaration map key mismatch",
            build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
                declarations: Some(BTreeMap::from([(
                    DiscoveryIdentifier::Dht,
                    build_discovery_declaration(DiscoveryDeclarationOverrides {
                        identifier: Some(DiscoveryIdentifier::Tracker),
                        ..DiscoveryDeclarationOverrides::default()
                    }),
                )])),
                stage_plan: Some(dht_only_plan.clone()),
                seeder_map_chain_service: Some(None),
            }),
            default_payload.clone(),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Tracker,
                }),
            }),
        ),
        (
            "BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL: unexpected chain service without seeder_map",
            build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
                stage_plan: Some(dht_only_plan.clone()),
                seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
                    SeederMapChainServiceFormsOverrides::default(),
                ))),
                ..AggregateDiscoveryParamsOverrides::default()
            }),
            default_payload.clone(),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::SeederMap,
                }),
            }),
        ),
        (
            "BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL: root-only locator in chain service forms",
            build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
                stage_plan: Some(dht_seeder_plan.clone()),
                seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
                    SeederMapChainServiceFormsOverrides {
                        emitted_chain_locator_forms: Some(BTreeSet::from([root_only_locator_form])),
                        ..SeederMapChainServiceFormsOverrides::default()
                    },
                ))),
                ..AggregateDiscoveryParamsOverrides::default()
            }),
            deployment_payload,
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::SeederMap)),
                detail: Some(DiscoveryRefusalDetail::Declaration(
                    DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                        offending_form: root_only_locator_form,
                    },
                )),
            }),
        ),
        (
            "BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL: seeder_map requires deployment-scoped query",
            build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
                declarations: Some(BTreeMap::from([
                    (
                        DiscoveryIdentifier::Dht,
                        build_discovery_declaration(DiscoveryDeclarationOverrides {
                            identifier: Some(DiscoveryIdentifier::Dht),
                            accepted_query_forms: Some(BTreeSet::from([root_query_form])),
                            ..DiscoveryDeclarationOverrides::default()
                        }),
                    ),
                    (
                        DiscoveryIdentifier::SeederMap,
                        build_discovery_declaration(DiscoveryDeclarationOverrides {
                            identifier: Some(DiscoveryIdentifier::SeederMap),
                            accepted_query_forms: Some(BTreeSet::from([root_query_form])),
                            inner_service_expectation: Some(
                                DiscoveryInnerServiceExpectation::SeederMapChainLocators(
                                    build_seeder_map_inner_chain_read_expectation(
                                        SeederMapInnerChainReadExpectationOverrides::default(),
                                    ),
                                ),
                            ),
                            ..DiscoveryDeclarationOverrides::default()
                        }),
                    ),
                ])),
                stage_plan: Some(dht_seeder_plan),
                seeder_map_chain_service: Some(None),
            }),
            default_payload,
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::SeederMap)),
                detail: Some(DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                        slot: DiscoveryInputSlot::LocatorQuery,
                        received_form: root_query_form,
                    },
                }),
            }),
        ),
        (
            "BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL: saga-run idempotency scope rejected on query receipt",
            build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
                stage_plan: Some(dht_only_plan),
                ..AggregateDiscoveryParamsOverrides::default()
            }),
            build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides {
                invocation: Some(build_discovery_invocation_payload(
                    DiscoveryInvocationPayloadOverrides {
                        idempotency_key: Some(build_stage_idempotency_key(
                            StageIdempotencyKeyConstructorParamsOverrides {
                                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                                ..StageIdempotencyKeyConstructorParamsOverrides::default()
                            },
                        )),
                        ..DiscoveryInvocationPayloadOverrides::default()
                    },
                )),
                existing_peer_set: Some(None),
            }),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                        slot: DiscoveryInputSlot::LocatorQuery,
                        received_form: root_query_form,
                    },
                }),
            }),
        ),
    ];

    // Act
    let outcomes: Vec<(&str, AggregateDiscoveryReturn, _)> = cases
        .into_iter()
        .map(|(case_name, params, payload, expected_error)| {
            let (outcome, _) =
                poll_future_to_completion(aggregate_discovery(&deps, params, payload));
            (case_name, outcome, expected_error)
        })
        .collect();

    // Assert
    for (case_name, outcome, expected_error) in outcomes {
        assert_eq!(outcome, Err(expected_error), "case failed: {case_name}");
    }
    assert_eq!(dht_port.invocation_count(), 0);
    assert_eq!(seeder_port.invocation_count(), 0);
} // aggregate_discovery_maps_stage_acceptance_and_query_receipt_refusals_before_port_dispatch
