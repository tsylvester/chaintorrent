//! `#[cfg(test)]` telemetry verification through `telemetry-capture/capture` (`RO-04`, `RO-05@v2`)
//! and full `discovery-port` producer, consumer, port-contract, and `admit_peers` conformance tests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU8;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_port::ledger_views::{
    ChainIdentifier, DeploymentLedgerRecordViewOverrides, DeploymentLocatorsViewOverrides,
    DeploymentSidecarLocatorEntryOverrides, build_deployment_ledger_record_view,
    build_deployment_locators_view, build_deployment_sidecar_locator_entry,
};
use chain_port::port_substitute::{
    UpsertLedgerRecordsParams, UpsertLedgerRecordsPayloadOverrides,
    build_upsert_ledger_records_payload,
};
use clock_port::declaration::ClockOperationKind;
use discovery_port::admit_peers::{
    AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload, admit_peers,
};
use discovery_port::call::{
    DiscoveryConsumerContractDeps, DiscoveryConsumerContractParams,
    DiscoveryConsumerContractPayload, DiscoveryProducerContractDeps,
    DiscoveryProducerContractParams, DiscoveryProducerContractPayload, IDiscoveryContractFixture,
    run_discovery_consumer_contract, run_discovery_producer_contract,
};
use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryPerSourceCandidateLimit,
    DiscoveryStagePlanParamsOverrides, NonZeroU8PerSourceCandidateLimitParams,
    SingleDiscoveryLocatorQueryParams, build_discovery_stage_plan_params,
};
use discovery_port::port::{DiscoveryPortParams, IDiscoveryPort};
use discovery_port::port_substitute::{
    DiscoveryPortContractDeps, DiscoveryPortContractParams, DiscoveryPortContractPayload,
    IDiscoveryPortContractHarness, run_discovery_port_contract,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementView,
    PairingCompatibilityStatementViewOverrides, SuiteCanonicalCodecIdentifier,
    SuiteChainFormsIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_pairing_compatibility_statement_view,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    SettlementTierIdentifier, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView, SwarmLocatorView,
    build_swarm_locator_product,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{CallDeadlineExpiredParams, SeederMapDiscoveryError};
use crate::settings::{
    SeederMapDiscoverySettingField, SeederMapDiscoverySettingsOverrides,
    build_seeder_map_discovery_settings,
};

use super::interface::{SEEDER_MAP_INVOKE_SPAN_NAME, SEEDER_MAP_TELEMETRY_TARGET};
use super::mock::{
    SeederMapDiscoveryContractFixture, build_default_deployment_locator,
    build_default_overlay_endpoint, build_seeder_map_contract_fixture_bundle,
};

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..4_096_usize {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("deterministic contract future must complete within 4096 polls");
}

// Covers: RO-04, RO-05@v2, XA-10@v3, BRANCH-SEEDER-MAP-INVOKE-SUCCESS, BRANCH-SEEDER-MAP-INVOKE-RETRY-BACKOFF-WAIT-AND-ERROR, BRANCH-SEEDER-MAP-INVOKE-CALL-DEADLINE-EXPIRED
// Contract: SeederMapDiscoveryAdapter emits secret-free tracing spans and structured outcome/retry/bound/deadline events on SEEDER_MAP_TELEMETRY_TARGET with zero measured durations and balanced enter/exit counts.
// Arrange: a retry-enabled bundle with max_deployment_locators_per_query == 1, max_candidates_per_query == 1, 2 chain locators, 2 overlay endpoints, and 1 transient overlay error ahead of success.
// Act: arm telemetry-capture on SEEDER_MAP_TELEMETRY_TARGET, invoke the adapter, then disarm and inspect spans and events.
// Assert: span name is discovery_seeder_map_invoke with required identifiers, zero duration_* fields, balanced enter/exit counts, setting-named retry and bound events, and outcome == "ok".
#[test]
fn telemetry_capture_verifies_span_retry_bounds_outcome_and_zero_durations() {
    // Arrange
    let settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        max_deployment_locators_per_query: Some(1),
        max_candidates_per_query: Some(DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
            NonZeroU8PerSourceCandidateLimitParams {
                limit: NonZeroU8::new(1).expect("1 is non-zero"),
            },
        )),
        max_retry_attempts: Some(2),
        retry_initial_backoff_millis: Some(50),
        retry_backoff_ceiling_millis: Some(100),
        call_deadline_millis: Some(5_000),
        ..SeederMapDiscoverySettingsOverrides::default()
    });
    let bundle = build_seeder_map_contract_fixture_bundle(settings);
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x71_u8; 64]),
    });
    let common = build_compatibility_statement_common_context(
        CompatibilityStatementCommonContextOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            canonical_codec: Some(SuiteCanonicalCodecIdentifier::EvmAbi),
            ..CompatibilityStatementCommonContextOverrides::default()
        },
    );
    let statement =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
            view: Some(CompatibilityStatementView::ClassicalPairingLaunch(
                build_pairing_compatibility_statement_view(
                    PairingCompatibilityStatementViewOverrides {
                        common: Some(common),
                        ..PairingCompatibilityStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let loc_1 = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: dep_id.clone(),
                object_root: root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    });
    let loc_2 = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: dep_id.clone(),
                object_root: root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: Some("https://relay-b.chaintorrent.example:443".to_owned()),
            }),
        }),
    });
    let dummy_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let dummy_sc_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x72_u8; 64]),
    });
    let sc_loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: dep_id.clone(),
                parameter_set_digest: dummy_digest.clone(),
                object_root: dummy_sc_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    });
    let sc_entry = build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides {
        deployment_id: Some(dep_id.clone()),
        parameter_set_digest: Some(dummy_digest),
        sidecar_root: Some(dummy_sc_root),
        locators: Some(vec![sc_loc]),
    });
    let locators_view = build_deployment_locators_view(DeploymentLocatorsViewOverrides {
        settlement_reference: Some(bundle.head_reference),
        deployment_id: Some(dep_id.clone()),
        commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        ciphertext_root: Some(root),
        ciphertext_locators: Some(vec![loc_1, loc_2]),
        sidecar_locators: Some(vec![sc_entry]),
        ..DeploymentLocatorsViewOverrides::default()
    });
    let record = build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
        settlement_reference: Some(bundle.head_reference),
        deployment_id: Some(dep_id.clone()),
        compatibility_statement: Some(statement),
        commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        ciphertext_root: Some(root),
        locators_view: Some(locators_view),
        min_settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..DeploymentLedgerRecordViewOverrides::default()
    });
    let _ = bundle.chain_substitute.upsert_ledger_records(
        UpsertLedgerRecordsParams {
            expected_chain: ChainIdentifier::Base,
        },
        build_upsert_ledger_records_payload(UpsertLedgerRecordsPayloadOverrides {
            deployments: Some(vec![record]),
            ..UpsertLedgerRecordsPayloadOverrides::default()
        }),
    );
    bundle
        .overlay_stub
        .enqueue_outcome(Err(SeederMapDiscoveryError::call_deadline_expired(
            CallDeadlineExpiredParams {
                clock_operation: ClockOperationKind::MonotonicSample,
                deadline_millis: 5_000,
            },
        )));
    bundle.overlay_stub.set_endpoints_for_root(
        root,
        vec![
            build_default_overlay_endpoint(0x11_u8),
            build_default_overlay_endpoint(0x22_u8),
        ],
    );
    let query = DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams {
        locator: build_default_deployment_locator(dep_id, root),
    });
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(64),
        max_aggregated_candidates: Some(256),
        minimum_seeder_map_settlement_tier: Some(SettlementTierIdentifier::Soft),
    });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![SEEDER_MAP_TELEMETRY_TARGET.to_owned()],
        max_records: 32,
    });
    let batch = poll_ready(bundle.adapter.invoke(
        DiscoveryPortParams {
            plan_params: stage_plan.clone(),
        },
        DiscoveryInvocationPayload {
            idempotency_key: key,
            envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
        },
    ))
    .expect("retry-then-succeed invoke must pass");
    let captured = guard.finish();

    // Also verify admit_peers accepts the batch cleanly
    let admitted = admit_peers(
        &AdmitPeersDeps,
        AdmitPeersParams {
            stage_plan,
            expected_member_forms: BTreeMap::new(),
        },
        AdmitPeersPayload {
            query,
            existing_peer_set: None,
            batches: vec![batch],
        },
    )
    .expect("admit_peers must admit SeederMap OverlayRelay batch");

    // Assert
    assert_eq!(admitted.newly_admitted_count, 1);
    assert_eq!(captured.spans.len(), 1);
    let span = &captured.spans[0];
    assert_eq!(span.name, SEEDER_MAP_INVOKE_SPAN_NAME);
    assert_eq!(span.target, SEEDER_MAP_TELEMETRY_TARGET);
    assert_eq!(span.field("member_id"), Some("seeder_map"));
    assert_eq!(span.field("chain_id"), Some("base"));
    assert!(span.field("run_key").is_some());
    assert!(span.field("stage_id").is_some());
    assert!(span.field("idempotency_scope").is_some());
    assert_eq!(span.enter_count, span.exit_count);
    assert!(span.enter_count >= 1);
    for field_name in span.fields.keys() {
        assert!(!field_name.contains("duration"));
    }

    let has_retry_event = captured.events.iter().any(|ev| {
        ev.parent_span_id == Some(span.id)
            && ev.field("setting_initial_backoff")
                == Some(SeederMapDiscoverySettingField::RetryInitialBackoffMillis.name())
            && ev.field("setting_backoff_ceiling")
                == Some(SeederMapDiscoverySettingField::RetryBackoffCeilingMillis.name())
            && ev.field("setting_max_retry_attempts")
                == Some(SeederMapDiscoverySettingField::MaxRetryAttempts.name())
    });
    let has_locator_bound = captured.events.iter().any(|ev| {
        ev.parent_span_id == Some(span.id)
            && ev.field("setting")
                == Some(SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery.name())
    });
    let has_candidate_bound = captured.events.iter().any(|ev| {
        ev.parent_span_id == Some(span.id)
            && ev.field("setting")
                == Some(SeederMapDiscoverySettingField::MaxCandidatesPerQuery.name())
    });
    let has_ok_outcome = captured.events.iter().any(|ev| {
        ev.parent_span_id == Some(span.id)
            && ev.field("outcome") == Some("ok")
            && ev.field("candidate_count") == Some("1")
            && ev.field("locators_evaluated") == Some("1")
            && ev.field("attempts_completed") == Some("2")
    });
    assert!(has_retry_event);
    assert!(has_locator_bound);
    assert!(has_candidate_bound);
    assert!(has_ok_outcome);
    for ev in &captured.events {
        for field_name in ev.fields.keys() {
            assert!(!field_name.contains("duration"));
        }
    }
} // telemetry_capture_verifies_span_retry_bounds_outcome_and_zero_durations

// Covers: SW-02@v3, BS16@v2, BS20@v2, BX09, BX12, XA-04@v4, XA-10@v3, RO-04, RO-05@v2
// Contract: SeederMapDiscoveryAdapter passes run_discovery_producer_contract, run_discovery_consumer_contract, and run_discovery_port_contract end to end.
// Arrange: a deterministic SeederMapDiscoveryContractFixtureBundle with 0-retry MonotonicReadOnly settings and SeederMapChainServiceForms.
// Act: run producer contract, consumer contract, and full port contract runners against the live SeederMapDiscoveryAdapter.
// Assert: all three runners resolve Ok with non-zero verified case counts and conserved total_cases_verified.
#[test]
fn discovery_port_producer_consumer_and_port_contracts_pass_on_seeder_map_adapter() {
    // Arrange
    let settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        max_retry_attempts: Some(0),
        ..SeederMapDiscoverySettingsOverrides::default()
    });
    let bundle = build_seeder_map_contract_fixture_bundle(settings);
    let declaration = bundle.adapter.declaration().clone();
    let chain_service = Some(SeederMapDiscoveryContractFixture::chain_service_forms());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let port_concrete = Arc::clone(&bundle.adapter);
    let port_arc: Arc<dyn IDiscoveryPort> = port_concrete;
    let fixture_concrete = Arc::clone(&bundle.fixture);
    let fixture_arc: Arc<dyn IDiscoveryContractFixture> = fixture_concrete;
    let harness_concrete = Arc::clone(&bundle.fixture);
    let harness_arc: Arc<dyn IDiscoveryPortContractHarness> = harness_concrete;

    // Act
    let producer_ok = poll_ready(run_discovery_producer_contract(
        &DiscoveryProducerContractDeps {
            port: Arc::clone(&port_arc),
            fixture: Arc::clone(&fixture_arc),
        },
        DiscoveryProducerContractParams {
            declaration: declaration.clone(),
            seeder_map_chain_service: chain_service.clone(),
            cases_per_accepted_form: 1,
        },
        DiscoveryProducerContractPayload {
            idempotency_key: key,
            regression_cases: Vec::new(),
        },
    ))
    .expect("run_discovery_producer_contract must pass");

    let consumer_ok = poll_ready(run_discovery_consumer_contract(
        &DiscoveryConsumerContractDeps {
            port: Arc::clone(&port_arc),
            fixture: Arc::clone(&fixture_arc),
        },
        DiscoveryConsumerContractParams {
            declaration: declaration.clone(),
            seeder_map_chain_service: chain_service.clone(),
            cases_per_accepted_form: 1,
        },
        DiscoveryConsumerContractPayload {
            idempotency_key: key,
            regression_cases: Vec::new(),
        },
    ))
    .expect("run_discovery_consumer_contract must pass");

    let port_ok = poll_ready(run_discovery_port_contract(
        &DiscoveryPortContractDeps {
            port: port_arc,
            fixture: fixture_arc,
            harness: harness_arc,
        },
        DiscoveryPortContractParams {
            declaration,
            seeder_map_chain_service: chain_service,
            cases_per_accepted_form: 1,
        },
        DiscoveryPortContractPayload {
            idempotency_key: key,
            producer_regressions: Vec::new(),
            consumer_regressions: Vec::new(),
        },
    ))
    .expect("run_discovery_port_contract must pass");

    // Assert
    assert!(producer_ok.cases_verified > 0);
    assert!(consumer_ok.cases_verified > 0);
    assert!(port_ok.producer_cases_verified > 0);
    assert!(port_ok.consumer_cases_verified > 0);
    assert!(port_ok.stateful_and_resilience_cases_verified > 0);
    assert_eq!(
        port_ok.total_cases_verified,
        port_ok
            .producer_cases_verified
            .checked_add(port_ok.consumer_cases_verified)
            .and_then(|sum| sum.checked_add(port_ok.stateful_and_resilience_cases_verified))
            .expect("verified counts must not overflow")
    );
} // discovery_port_producer_consumer_and_port_contracts_pass_on_seeder_map_adapter
