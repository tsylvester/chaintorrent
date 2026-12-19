//! Unit tests for [`super::call_discovery`] pre-dispatch `ResumeByKey`, unselected `SingleMember`, and configured-stage `accept_discovery` (`QueryReceipt`) refusals with thread-routed `tracing` telemetry verification (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use crate::acceptance::{
    SeederMapChainServiceFormsOverrides, build_seeder_map_chain_service_forms,
};
use crate::aggregate::DiscoveryMemberPortMap;
use crate::declaration::{
    DiscoveryDeclarationError, DiscoveryDeclarationOverrides, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm, DiscoveryLocatorQueryOverrides,
    DiscoveryMemberCandidateBatchOverrides, DiscoveryStagePlanParamsOverrides,
    build_discovery_declaration, build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParamsOverrides, build_refusal_discovery_error,
};

use super::test_telemetry_harness::{
    ScriptedDiscoveryPort, ScriptedDiscoveryPortParams, ThreadRoutedTelemetryGuard,
    poll_call_future,
};
use super::{
    DiscoveryCallDepsOverrides, DiscoveryCallParamsOverrides, DiscoveryCallPayloadOverrides,
    DiscoveryCallSelection, build_discovery_call_deps, build_discovery_call_params,
    build_discovery_call_payload, call_discovery,
};

/// Covers: SW-02, BRANCH-CALL-UNSUPPORTED-RESUME-ENVELOPE
/// Contract: when payload.invocation.envelope is DiscoveryInvocationEnvelope::ResumeByKey, call_discovery refuses ahead of member selection, declaration acceptance, or port dispatch with ValueRefusal, member: None, and UnsupportedResumeEnvelope inside the family-call tracing span.
/// Arrange: a ThreadRoutedTelemetryGuard, a Dht scripted port, SingleMember(Local) over a {Dht} stage plan (proving ResumeByKey runs ahead of unselected single-member checks), and a ResumeByKey invocation payload.
/// Act: invoke call_discovery and poll its future to completion.
/// Assert: returns Err(DiscoveryError) with ValueRefusal, member: None, and UnsupportedResumeEnvelope, records 0 port invocations, and captures a balanced "discovery_port.call" span plus an in-span refusal event carrying canonical disposition and refusal_kind spellings.
#[test]
fn call_discovery_refuses_resume_by_key_ahead_of_selection_and_emits_structured_telemetry() {
    // Arrange
    let telemetry = ThreadRoutedTelemetryGuard::install();
    let dht_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([(DiscoveryIdentifier::Dht, dht_port.as_dyn_port())]),
        DiscoveryCallDepsOverrides,
    );
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_discovery_call_params(DiscoveryCallParamsOverrides {
        selection: Some(DiscoveryCallSelection::SingleMember(
            DiscoveryIdentifier::Local,
        )),
        stage_plan: Some(stage_plan),
        ..DiscoveryCallParamsOverrides::default()
    });
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0xAB_u8; 32]),
            stage_identity_digest: Some([0xCD_u8; 64]),
            issued_at_unix_millis: Some(1_700_000_123_u64),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let payload = build_discovery_call_payload(DiscoveryCallPayloadOverrides {
        invocation: Some(build_discovery_invocation_payload(
            DiscoveryInvocationPayloadOverrides {
                idempotency_key: Some(idempotency_key),
                envelope: Some(DiscoveryInvocationEnvelope::ResumeByKey),
            },
        )),
        existing_peer_set: Some(None),
    });

    // Act
    let completion = poll_call_future(call_discovery(&deps, params, payload));
    let snapshot = telemetry.snapshot();

    // Assert
    assert_eq!(dht_port.invocation_count(), 0);
    assert_eq!(
        completion.outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                    idempotency_key,
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                }),
            }
        ))
    );
    let call_span = snapshot
        .spans
        .iter()
        .find(|span| span.name == "discovery_port.call")
        .expect("discovery_port.call span recorded on current thread");
    assert!(call_span.enter_count >= 1);
    assert_eq!(call_span.enter_count, call_span.exit_count);
    assert_eq!(
        call_span
            .fields
            .get("run_correlation_id")
            .map(String::as_str),
        Some("abababababababababababababababababababababababababababababababab")
    );
    assert_eq!(
        call_span.fields.get("selection_mode").map(String::as_str),
        Some("single_member")
    );
    assert_eq!(
        call_span.fields.get("selected_member").map(String::as_str),
        Some("local")
    );
    assert_eq!(
        call_span
            .fields
            .get("configured_sources")
            .map(String::as_str),
        Some("dht")
    );
    assert_eq!(
        call_span
            .fields
            .get("configured_source_count")
            .map(String::as_str),
        Some("1")
    );
    let err_event = snapshot
        .events
        .iter()
        .find(|ev| ev.active_span_id == Some(call_span.id))
        .expect("refusal event recorded inside discovery_port.call span");
    assert_eq!(
        err_event.fields.get("disposition").map(String::as_str),
        Some("value_refusal")
    );
    assert_eq!(
        err_event.fields.get("refusal_kind").map(String::as_str),
        Some("unsupported_resume_envelope")
    );
} // call_discovery_refuses_resume_by_key_ahead_of_selection_and_emits_structured_telemetry

/// Covers: SW-02, BRANCH-CALL-UNSELECTED-SINGLE-MEMBER
/// Contract: when payload.invocation.envelope is Fresh and params.selection is SingleMember(selected_member) outside params.stage_plan.configured_sources(), call_discovery refuses ahead of declaration evaluation or port dispatch with ValueRefusal, member: Some(selected_member), and UnselectedIdentifier.
/// Arrange: a ThreadRoutedTelemetryGuard, scripted Dht and Local ports, a stage plan configuring {Dht, Tracker} with intentionally empty declarations (proving SingleMember membership runs before accept_discovery), and selection SingleMember(Local).
/// Act: invoke call_discovery and poll its future to completion.
/// Assert: returns Err(DiscoveryError) with ValueRefusal, member: Some(Local), and UnselectedIdentifier { identifier: Local }, invokes neither port, and records an in-span refusal event attributing member "local".
#[test]
fn call_discovery_refuses_unselected_single_member_before_declaration_evaluation() {
    // Arrange
    let telemetry = ThreadRoutedTelemetryGuard::install();
    let dht_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let local_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, dht_port.as_dyn_port()),
            (DiscoveryIdentifier::Local, local_port.as_dyn_port()),
        ]),
        DiscoveryCallDepsOverrides,
    );
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_discovery_call_params(DiscoveryCallParamsOverrides {
        selection: Some(DiscoveryCallSelection::SingleMember(
            DiscoveryIdentifier::Local,
        )),
        declarations: Some(BTreeMap::new()),
        stage_plan: Some(stage_plan),
        seeder_map_chain_service: Some(None),
    });
    let payload = build_discovery_call_payload(DiscoveryCallPayloadOverrides::default());

    // Act
    let completion = poll_call_future(call_discovery(&deps, params, payload));
    let snapshot = telemetry.snapshot();

    // Assert
    assert_eq!(dht_port.invocation_count(), 0);
    assert_eq!(local_port.invocation_count(), 0);
    assert_eq!(
        completion.outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Local)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Local,
                }),
            }
        ))
    );
    let call_span = snapshot
        .spans
        .iter()
        .find(|span| span.name == "discovery_port.call")
        .expect("discovery_port.call span recorded");
    let err_event = snapshot
        .events
        .iter()
        .find(|ev| ev.active_span_id == Some(call_span.id))
        .expect("unselected single-member refusal event recorded");
    assert_eq!(
        err_event.fields.get("member").map(String::as_str),
        Some("local")
    );
    assert_eq!(
        err_event.fields.get("refusal_kind").map(String::as_str),
        Some("unselected_identifier")
    );
} // call_discovery_refuses_unselected_single_member_before_declaration_evaluation

/// Covers: SW-02, BRANCH-CALL-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL
/// Contract: when pre-decode ConfiguredStage QueryReceipt accept_discovery fails across declaration-membership mismatches, SeederMap chain-service or RootOnly violations, unaccepted query forms, unsupported output codecs, or disallowed idempotency scopes, call_discovery maps each refusal exhaustively into a ValueRefusal DiscoveryError ahead of port dispatch.
/// Arrange: scripted Dht and SeederMap ports and seven table-driven (params, payload, expected_error) cases spanning missing declaration, extra declaration, key-identifier mismatch, unexpected chain service without SeederMap, RootOnly chain-service locator form, unsupported member output codec, and SagaRun idempotency scope.
/// Act: invoke call_discovery for each table row and poll each future to completion.
/// Assert: every row returns its exact expected ValueRefusal DiscoveryError, both ports record 0 invocations across all rows, and structured refusal events are recorded inside "discovery_port.call" spans.
#[test]
fn call_discovery_maps_stage_acceptance_and_query_receipt_refusals_without_port_dispatch() {
    // Arrange
    let telemetry = ThreadRoutedTelemetryGuard::install();
    let dht_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let seeder_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, dht_port.as_dyn_port()),
            (DiscoveryIdentifier::SeederMap, seeder_port.as_dyn_port()),
        ]),
        DiscoveryCallDepsOverrides,
    );

    let deployment_query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let deployment_payload = build_discovery_call_payload(DiscoveryCallPayloadOverrides {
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

    let dht_only_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let dht_decl_field_only = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([deployment_query_form])),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let dht_decl_evm = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([deployment_query_form])),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::EvmAbi])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let tracker_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Tracker),
        accepted_query_forms: Some(BTreeSet::from([deployment_query_form])),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::EvmAbi])),
        ..DiscoveryDeclarationOverrides::default()
    });

    let root_only_locator_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let default_params = build_discovery_call_params(DiscoveryCallParamsOverrides::default());

    let saga_run_payload = build_discovery_call_payload(DiscoveryCallPayloadOverrides {
        invocation: Some(build_discovery_invocation_payload(
            DiscoveryInvocationPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaRun),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                )),
                envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                    build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                        query_form: Some(deployment_query_form),
                        locators: None,
                    }),
                )),
            },
        )),
        existing_peer_set: Some(None),
    });

    let cases = vec![
        (
            "missing_configured_member_declaration",
            build_discovery_call_params(DiscoveryCallParamsOverrides {
                stage_plan: Some(dht_only_plan.clone()),
                declarations: Some(BTreeMap::new()),
                seeder_map_chain_service: Some(None),
                ..DiscoveryCallParamsOverrides::default()
            }),
            deployment_payload.clone(),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Dht,
                }),
            }),
        ),
        (
            "unconfigured_extra_member_declaration",
            build_discovery_call_params(DiscoveryCallParamsOverrides {
                stage_plan: Some(dht_only_plan.clone()),
                declarations: Some(BTreeMap::from([
                    (DiscoveryIdentifier::Dht, dht_decl_evm.clone()),
                    (DiscoveryIdentifier::Tracker, tracker_decl.clone()),
                ])),
                seeder_map_chain_service: Some(None),
                ..DiscoveryCallParamsOverrides::default()
            }),
            deployment_payload.clone(),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Tracker)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Tracker,
                }),
            }),
        ),
        (
            "declaration_key_identifier_mismatch",
            build_discovery_call_params(DiscoveryCallParamsOverrides {
                stage_plan: Some(dht_only_plan.clone()),
                declarations: Some(BTreeMap::from([(DiscoveryIdentifier::Dht, tracker_decl)])),
                seeder_map_chain_service: Some(None),
                ..DiscoveryCallParamsOverrides::default()
            }),
            deployment_payload.clone(),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Tracker,
                }),
            }),
        ),
        (
            "unexpected_seeder_map_chain_service_without_seeder_map_source",
            build_discovery_call_params(DiscoveryCallParamsOverrides {
                stage_plan: Some(dht_only_plan.clone()),
                declarations: Some(BTreeMap::from([(
                    DiscoveryIdentifier::Dht,
                    dht_decl_evm.clone(),
                )])),
                seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
                    SeederMapChainServiceFormsOverrides::default(),
                ))),
                ..DiscoveryCallParamsOverrides::default()
            }),
            deployment_payload.clone(),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::SeederMap,
                }),
            }),
        ),
        (
            "root_only_locator_in_chain_service_forms_under_single_member_selection",
            build_discovery_call_params(DiscoveryCallParamsOverrides {
                selection: Some(DiscoveryCallSelection::SingleMember(
                    DiscoveryIdentifier::Dht,
                )),
                declarations: Some(default_params.declarations.clone()),
                stage_plan: Some(default_params.stage_plan.clone()),
                seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
                    SeederMapChainServiceFormsOverrides {
                        emitted_chain_locator_forms: Some(BTreeSet::from([root_only_locator_form])),
                        ..SeederMapChainServiceFormsOverrides::default()
                    },
                ))),
            }),
            deployment_payload.clone(),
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
            "unsupported_member_output_codec",
            build_discovery_call_params(DiscoveryCallParamsOverrides {
                stage_plan: Some(dht_only_plan.clone()),
                declarations: Some(BTreeMap::from([(
                    DiscoveryIdentifier::Dht,
                    dht_decl_field_only,
                )])),
                seeder_map_chain_service: Some(None),
                ..DiscoveryCallParamsOverrides::default()
            }),
            deployment_payload,
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                        slot: DiscoveryInputSlot::LocatorQuery,
                        received_form: deployment_query_form,
                    },
                }),
            }),
        ),
        (
            "invalid_receipt_idempotency_scope",
            build_discovery_call_params(DiscoveryCallParamsOverrides {
                stage_plan: Some(dht_only_plan),
                declarations: Some(BTreeMap::from([(DiscoveryIdentifier::Dht, dht_decl_evm)])),
                seeder_map_chain_service: Some(None),
                ..DiscoveryCallParamsOverrides::default()
            }),
            saga_run_payload,
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                        slot: DiscoveryInputSlot::LocatorQuery,
                        received_form: deployment_query_form,
                    },
                }),
            }),
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        super::DiscoveryCallReturn,
        crate::error::DiscoveryError,
    )> = cases
        .into_iter()
        .map(|(label, case_params, case_payload, expected_err)| {
            let completion = poll_call_future(call_discovery(&deps, case_params, case_payload));
            (label, completion.outcome, expected_err)
        })
        .collect();
    let snapshot = telemetry.snapshot();

    // Assert
    for (label, actual_outcome, expected_err) in results {
        assert_eq!(actual_outcome, Err(expected_err), "case failed: {label}");
    }
    assert_eq!(dht_port.invocation_count(), 0);
    assert_eq!(seeder_port.invocation_count(), 0);
    let call_spans: Vec<_> = snapshot
        .spans
        .iter()
        .filter(|s| s.name == "discovery_port.call")
        .collect();
    assert_eq!(call_spans.len(), 7);
    for call_span in call_spans {
        assert!(call_span.enter_count >= 1);
        assert_eq!(call_span.enter_count, call_span.exit_count);
        let refusal_event = snapshot
            .events
            .iter()
            .find(|ev| ev.active_span_id == Some(call_span.id))
            .expect("stage acceptance refusal event recorded inside discovery_port.call span");
        assert_eq!(
            refusal_event.fields.get("outcome").map(String::as_str),
            Some("err")
        );
        assert_eq!(
            refusal_event.fields.get("branch").map(String::as_str),
            Some("stage_acceptance_or_query_receipt_refusal")
        );
        assert_eq!(
            refusal_event.fields.get("disposition").map(String::as_str),
            Some("value_refusal")
        );
    }
} // call_discovery_maps_stage_acceptance_and_query_receipt_refusals_without_port_dispatch
