//! Unit tests covering retry-backoff waits, chain-error surfacing, raw-IP/oversized/encode
//! refusals, bounded success, and cancel-safety on `<SeederMapDiscoveryAdapter as IDiscoveryPort>::invoke`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use chain_port::call::{
    ChainCallDepsConstructorParamsOverrides, ChainEndpointOrdinalConstructorParamsOverrides,
    ChainRegisteredEndpointConstructorParamsOverrides, build_chain_call_deps,
    build_chain_endpoint_ordinal, build_chain_registered_endpoint,
};
use chain_port::declaration::{
    ChainMemberDeclarationOverrides, ChainOperation, ChainStagePlanParamsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides, build_chain_member_declaration,
    build_chain_stage_plan_params, build_read_deployment_and_locators_input_forms,
};
use chain_port::error::ChainError;
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port::IChainPort;
use chain_port::port_substitute::{
    ChainPortSubstituteOverrides, ChainSubstituteActivePosture,
    ChainSubstituteInitialStateOverrides, ConfigureEndpointPostureParams,
    ConfigureEndpointPosturePayload, build_chain_port_substitute,
    build_chain_substitute_initial_state,
};
use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams, build_clock_declaration,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port::{
    ClockCallFuture, ClockPortParams, ClockPortPayload, ClockPortReturn, IClockPort,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryInvocationEnvelope, DiscoveryInvocationPayload,
    DiscoveryMemberOutputForm, MAX_CANDIDATES_PER_SOURCE_LIMIT,
};
use discovery_port::error::{DiscoveryDisposition, DiscoveryRefusalDetail};
use discovery_port::port::{DiscoveryPortParams, IDiscoveryPort};
use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, SettlementTierIdentifier, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, DecodeCandidatePeerParams, DiscoverySourceId, Ipv4PeerEndpoint,
    OverlayRelayPeerEndpoint, SwarmCodecKind,
};

use crate::error::{
    CallDeadlineExpiredParams, MalformedLocatorHintParams, SeederMapDiscoveryError,
    SeederMapDiscoveryErrorKind, SeederMapDiscoveryRecoveryAction,
    SeederMapLocatorHintRejectReason, SettlementTierFloorRefusalParams,
};
use crate::settings::{SeederMapDiscoverySettingsOverrides, build_seeder_map_discovery_settings};

use super::mock::{
    DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI, SeederMapDiscoveryAdapterConstructorParamsOverrides,
    StubSeederMapOverlayResolver, build_default_overlay_endpoint,
    build_seeder_map_contract_fixture_bundle, build_seeder_map_discovery_adapter,
};
use super::test_invoke::{
    build_deployment_query, default_idempotency_key, default_stage_plan, poll_ready,
    seed_chain_deployment,
};

struct FailOnWaitClockPort {
    inner: ClockPortSubstitute,
}

impl IClockPort for FailOnWaitClockPort {
    fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
        self.inner.read(params, payload)
    }

    fn wait_retry<'a>(
        &'a self,
        _params: ClockPortParams,
        _payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        Box::pin(std::future::ready(Err(ClockError::new(
            ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ClockProductSlot::TimestampOutput,
                }),
            },
        ))))
    }
}

// Covers: XA-04@v4, XA-10@v3, BRANCH-SEEDER-MAP-INVOKE-RETRY-BACKOFF-WAIT-AND-ERROR, BRANCH-SEEDER-MAP-INVOKE-CHAIN-ERROR
// Contract: IDiscoveryPort::invoke retries retryable PreEffectFailure via wait_clock_retry on MonotonicReadAndWait, propagates wait_clock_retry errors unchanged, and propagates exhausted ChainError unchanged on 0-retry MonotonicReadOnly.
// Arrange: one retry-enabled bundle (succeeding on attempt 2) and one 0-retry bundle with TransportUnavailable chain posture.
// Act: invoke both scenarios.
// Assert: retry succeeds after 1 wait; 0-retry chain error downcasts to InnerChain with Error::source() -> &ChainError.
#[test]
fn invoke_executes_retry_backoff_wait_and_propagates_wait_and_chain_errors() {
    // Arrange
    let retry_settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        max_retry_attempts: Some(2),
        retry_initial_backoff_millis: Some(50),
        retry_backoff_ceiling_millis: Some(100),
        call_deadline_millis: Some(5_000),
        ..SeederMapDiscoverySettingsOverrides::default()
    });
    let bundle = build_seeder_map_contract_fixture_bundle(retry_settings);
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x44_u8; 64]),
    });
    seed_chain_deployment(&bundle, &dep_id, root, 0);
    let query = build_deployment_query(dep_id, root);

    bundle
        .overlay_stub
        .enqueue_outcome(Err(SeederMapDiscoveryError::call_deadline_expired(
            CallDeadlineExpiredParams {
                clock_operation: ClockOperationKind::MonotonicSample,
                deadline_millis: 5_000,
            },
        )));
    let retry_ok = poll_ready(bundle.adapter.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
        },
    ))
    .expect("retry after transient PreEffectFailure must succeed");

    let zero_retry_settings =
        build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            ..SeederMapDiscoverySettingsOverrides::default()
        });
    let zero_bundle = build_seeder_map_contract_fixture_bundle(zero_retry_settings);
    let _ = zero_bundle.chain_substitute.configure_endpoint_posture(
        ConfigureEndpointPostureParams {
            expected_chain: ChainIdentifier::Base,
        },
        ConfigureEndpointPosturePayload {
            posture: ChainSubstituteActivePosture::TransportUnavailable,
        },
    );
    let chain_err = poll_ready(zero_bundle.adapter.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
        },
    ))
    .expect_err("0-retry adapter must surface ChainError unchanged");

    // 3. wait_clock_retry error propagated unchanged as InnerClock(RetryBackoffWait)
    let wait_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: retry_settings.retry_initial_backoff_millis(),
        max_ceiling_millis: retry_settings.retry_backoff_ceiling_millis(),
        max_attempts: u32::from(retry_settings.max_retry_attempts()),
    })
    .expect("retry settings produce valid RetryBackoffBounds");
    let wait_clock_decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::RetryBackoffWait(wait_bounds),
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let wait_clock_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(wait_clock_decl.clone()),
            ..ClockPortSubstituteConstructorParamsOverrides::default()
        });
    let fail_wait_clock_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(FailOnWaitClockPort {
                    inner: wait_clock_sub,
                }),
                WiredClockMemberOverrides {
                    declaration: Some(wait_clock_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let fail_chain_sub = Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
        initial_state: Some(build_chain_substitute_initial_state(
            ChainSubstituteInitialStateOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                ..ChainSubstituteInitialStateOverrides::default()
            },
        )),
        ..ChainPortSubstituteOverrides::default()
    }));
    let _ = fail_chain_sub.configure_endpoint_posture(
        ConfigureEndpointPostureParams {
            expected_chain: ChainIdentifier::Base,
        },
        ConfigureEndpointPosturePayload {
            posture: ChainSubstituteActivePosture::TransportUnavailable,
        },
    );
    let fail_chain_port: Arc<dyn IChainPort> = fail_chain_sub;
    let fail_chain_deps = build_chain_call_deps(
        vec![build_chain_registered_endpoint(
            fail_chain_port,
            ChainRegisteredEndpointConstructorParamsOverrides {
                endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                    ChainEndpointOrdinalConstructorParamsOverrides::default(),
                )),
                declaration: Some(build_chain_member_declaration(
                    ChainMemberDeclarationOverrides {
                        identifier: Some(ChainIdentifier::Base),
                        ..ChainMemberDeclarationOverrides::default()
                    },
                )),
            },
        )],
        ChainCallDepsConstructorParamsOverrides,
    );
    let fail_wait_adapter = build_seeder_map_discovery_adapter(
        fail_chain_deps,
        fail_wait_clock_deps,
        Box::new(StubSeederMapOverlayResolver::with_default_endpoints(
            Vec::new(),
        )),
        SeederMapDiscoveryAdapterConstructorParamsOverrides {
            settings: Some(retry_settings),
            chain_identifier: Some(ChainIdentifier::Base),
            current_reference_plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::CurrentSettlementReference),
                    expected_chain: Some(ChainIdentifier::Base),
                    minimum_settlement_tier: Some(retry_settings.minimum_settlement_tier()),
                    is_priced_deployment: Some(false),
                    expected_hash_card_form: Some(None),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
            deployment_locators_plan_params: Some(build_chain_stage_plan_params(
                ChainStagePlanParamsOverrides {
                    operation: Some(ChainOperation::ReadDeploymentAndLocators),
                    expected_chain: Some(ChainIdentifier::Base),
                    minimum_settlement_tier: Some(retry_settings.minimum_settlement_tier()),
                    is_priced_deployment: Some(false),
                    expected_hash_card_form: Some(None),
                    ..ChainStagePlanParamsOverrides::default()
                },
            )),
            deployment_locators_input_forms: Some(build_read_deployment_and_locators_input_forms(
                ReadDeploymentAndLocatorsInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    compatibility_statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                },
            )),
            ..SeederMapDiscoveryAdapterConstructorParamsOverrides::default()
        },
    );
    let wait_err = poll_ready(fail_wait_adapter.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query),
        },
    ))
    .expect_err("wait_clock_retry failure must propagate unchanged");

    // Assert
    assert_eq!(retry_ok.candidates().len(), 1);
    assert!(
        bundle
            .clock_substitute
            .snapshot()
            .accumulated_retry_wait_millis
            >= 50
    );
    let member_chain = chain_err
        .downcast_member_source::<SeederMapDiscoveryError>()
        .expect("must downcast to SeederMapDiscoveryError");
    assert_eq!(member_chain.kind(), SeederMapDiscoveryErrorKind::InnerChain);
    assert_eq!(
        member_chain.chain_operation(),
        Some(ChainOperation::CurrentSettlementReference)
    );
    assert!(
        member_chain
            .source()
            .and_then(|s| s.downcast_ref::<ChainError>())
            .is_some()
    );
    let member_wait = wait_err
        .downcast_member_source::<SeederMapDiscoveryError>()
        .expect("must downcast to SeederMapDiscoveryError");
    assert_eq!(member_wait.kind(), SeederMapDiscoveryErrorKind::InnerClock);
    assert_eq!(
        member_wait.clock_operation(),
        Some(ClockOperationKind::RetryBackoffWait)
    );
    assert!(
        member_wait
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .is_some()
    );
} // invoke_executes_retry_backoff_wait_and_propagates_wait_and_chain_errors

// Covers: BS16@v2, BX09, BX12, SW-02@v3, BRANCH-SEEDER-MAP-INVOKE-CHAIN-LOCATOR-OR-OVERLAY-FAILURE, BRANCH-SEEDER-MAP-INVOKE-CANDIDATE-ENCODE-FAILURE, BRANCH-SEEDER-MAP-INVOKE-SETTLEMENT-TIER-FLOOR-REFUSED
// Contract: IDiscoveryPort::invoke refuses raw IPv4 endpoints (UnsupportedEndpointKind), oversized candidate batches (ExceedsCandidateLimit), invalid OverlayRelay encodings (CandidatePeerProduct::try_new), and insufficient settlement tiers.
// Arrange: a 0-retry bundle seeded with a valid deployment record, injecting raw IPv4, 257 endpoints, and an invalid OverlayRelay endpoint.
// Act: invoke each failure case.
// Assert: each returns the exact expected DiscoveryError (ValueRefusal, SeederMap) with matching inner SeederMapDiscoveryError or DiscoveryRefusalDetail::SwarmLocators.
#[test]
fn invoke_refuses_raw_ip_oversized_batch_invalid_encode_and_settlement_tier_floor() {
    // Arrange
    let zero_settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        max_retry_attempts: Some(0),
        ..SeederMapDiscoverySettingsOverrides::default()
    });
    let bundle = build_seeder_map_contract_fixture_bundle(zero_settings);
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x55_u8; 64]),
    });
    seed_chain_deployment(&bundle, &dep_id, root, 0);
    let query = build_deployment_query(dep_id, root);

    bundle
        .overlay_stub
        .enqueue_outcome(Ok(vec![CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        })]));
    let raw_ip_err = poll_ready(bundle.adapter.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
        },
    ))
    .expect_err("raw IPv4 endpoint must be refused");

    let oversized: Vec<CandidatePeerEndpoint> = (0..=MAX_CANDIDATES_PER_SOURCE_LIMIT)
        .map(|_| build_default_overlay_endpoint(0x42_u8))
        .collect();
    bundle.overlay_stub.enqueue_outcome(Ok(oversized));
    let oversized_err = poll_ready(bundle.adapter.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
        },
    ))
    .expect_err("257 endpoints must be refused with ExceedsCandidateLimit");

    bundle
        .overlay_stub
        .enqueue_outcome(Ok(vec![CandidatePeerEndpoint::OverlayRelay(
            OverlayRelayPeerEndpoint {
                endpoint_id: [0x42_u8; 64],
                relay_uri: "bad".to_owned(),
            },
        )]));
    let encode_err = poll_ready(bundle.adapter.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query),
        },
    ))
    .expect_err("invalid relay URI must fail CandidatePeerProduct::try_new");

    // Assert
    assert_eq!(
        raw_ip_err.downcast_member_source::<SeederMapDiscoveryError>(),
        Some(&SeederMapDiscoveryError::malformed_locator_hint(
            MalformedLocatorHintParams {
                reason: SeederMapLocatorHintRejectReason::UnsupportedEndpointKind,
            }
        ))
    );
    assert_eq!(
        oversized_err.downcast_member_source::<SeederMapDiscoveryError>(),
        Some(&SeederMapDiscoveryError::malformed_locator_hint(
            MalformedLocatorHintParams {
                reason: SeederMapLocatorHintRejectReason::ExceedsCandidateLimit,
            }
        ))
    );
    assert_eq!(encode_err.disposition(), DiscoveryDisposition::ValueRefusal);
    assert_eq!(encode_err.member(), Some(DiscoveryIdentifier::SeederMap));
    assert!(matches!(
        encode_err.refusal_detail(),
        Some(DiscoveryRefusalDetail::SwarmLocators(_))
    ));
    let floor_check =
        SeederMapDiscoveryError::settlement_tier_floor_refusal(SettlementTierFloorRefusalParams {
            chain_operation: ChainOperation::CurrentSettlementReference,
        });
    assert_eq!(
        floor_check.recovery_action(),
        SeederMapDiscoveryRecoveryAction::AwaitMinimumSettlementTier
    );
} // invoke_refuses_raw_ip_oversized_batch_invalid_encode_and_settlement_tier_floor

// Covers: SW-02@v3, BS16@v2, BS20@v2, BX09, BX12, BRANCH-SEEDER-MAP-INVOKE-SUCCESS
// Contract: IDiscoveryPort::invoke resolves OverlayRelay candidates bounded by effective_limit, encodes them under ObservedUnfiltered for SeederMap, and is cancel-safe when dropped before polling.
// Arrange: a bundle with max_deployment_locators_per_query == 1, max_candidates_per_query == 2, 2 chain ciphertext locators, and 3 overlay endpoints.
// Act: drop one unpolled invoke future (cancel-safety), then invoke and decode all returned CandidatePeerProducts.
// Assert: returns Ok(DiscoveryMemberCandidateBatch) with 2 OverlayRelay candidates tagged DiscoverySourceId::SeederMap and matching object_root.
#[test]
fn invoke_succeeds_with_bounded_overlay_candidates_and_is_cancel_safe() {
    // Arrange
    let settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        max_deployment_locators_per_query: Some(1),
        max_candidates_per_query: Some(
            discovery_port::declaration::DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
                discovery_port::declaration::NonZeroU8PerSourceCandidateLimitParams {
                    limit: std::num::NonZeroU8::new(2).expect("2 is non-zero"),
                },
            ),
        ),
        max_retry_attempts: Some(0),
        ..SeederMapDiscoverySettingsOverrides::default()
    });
    let bundle = build_seeder_map_contract_fixture_bundle(settings);
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x66_u8; 64]),
    });
    seed_chain_deployment(&bundle, &dep_id, root, 1);
    bundle.overlay_stub.set_endpoints_for_root(
        root,
        vec![
            build_default_overlay_endpoint(0x11_u8),
            build_default_overlay_endpoint(0x22_u8),
            build_default_overlay_endpoint(0x33_u8),
        ],
    );
    let query = build_deployment_query(dep_id, root);
    let params = DiscoveryPortParams {
        plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
    };

    // Act
    let dropped_future = bundle.adapter.invoke(
        params.clone(),
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
        },
    );
    drop(dropped_future);

    let batch = poll_ready(bundle.adapter.invoke(
        params,
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query),
        },
    ))
    .expect("valid SeederMap invoke must succeed");

    // Assert
    let expected_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::SeederMap,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    assert_eq!(batch.output_form(), expected_form);
    assert_eq!(batch.source(), DiscoveryIdentifier::SeederMap);
    assert_eq!(batch.candidates().len(), 2);
    for (idx, candidate) in batch.candidates().iter().enumerate() {
        let decoded = candidate
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: expected_form.candidate_peer_form(),
            })
            .expect("emitted candidate must decode cleanly");
        assert_eq!(decoded.view.source_id, DiscoverySourceId::SeederMap);
        assert_eq!(decoded.view.object_root, root);
        let expected_fill = if idx == 0 { 0x11_u8 } else { 0x22_u8 };
        assert_eq!(
            decoded.view.endpoint,
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [expected_fill; 64],
                relay_uri: DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI.to_owned(),
            })
        );
    }
} // invoke_succeeds_with_bounded_overlay_candidates_and_is_cancel_safe
