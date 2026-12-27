//! Unit tests for `SeederMapDiscoveryAdapter::try_new`, read-only accessors and `Debug`,
//! and `OverlaySeederMapResolver`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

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
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port::IChainPort;
use chain_port::port_substitute::{
    ChainPortSubstituteOverrides, ChainSubstituteInitialStateOverrides,
    build_chain_port_substitute, build_chain_substitute_initial_state,
};
use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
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
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use discovery_port::declaration::DiscoveryIdentifier;
use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::swarm_locators::{CandidatePeerEndpoint, CandidatePeerEndpointKind};

use crate::error::{
    DeploymentLocatorQueryRefusalParams, InnerClockErrorParams, MalformedLocatorHintParams,
    SeederMapDiscoveryError, SeederMapDiscoveryErrorKind, SeederMapLocatorHintRejectReason,
    SettlementTierFloorRefusalParams,
};
use crate::settings::{
    SeederMapDiscoverySettings, SeederMapDiscoverySettingsOverrides,
    build_seeder_map_discovery_settings,
};

use super::interface::{
    ISeederMapOverlayResolver, OverlaySeederMapResolver, OverlaySeederMapResolverParams,
    SeederMapDiscoveryAdapter, SeederMapOverlayResolveParams,
};
use super::mock::{
    DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI, SeederMapDiscoveryAdapterConstructorParamsOverrides,
    SeederMapOverlayResolveParamsOverrides, SeederMapOverlayResolvePayloadOverrides,
    StubSeederMapOverlayResolver, build_default_overlay_endpoint,
    build_seeder_map_discovery_adapter_constructor_params,
};

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("deterministic test future must complete on first poll"),
    }
}

fn build_base_chain_deps() -> chain_port::call::ChainCallDeps {
    let init = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..ChainSubstituteInitialStateOverrides::default()
    });
    let sub = Arc::new(build_chain_port_substitute(ChainPortSubstituteOverrides {
        initial_state: Some(init),
        ..ChainPortSubstituteOverrides::default()
    }));
    let port: Arc<dyn IChainPort> = sub;
    let decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        ..ChainMemberDeclarationOverrides::default()
    });
    let ep = build_chain_registered_endpoint(
        port,
        ChainRegisteredEndpointConstructorParamsOverrides {
            endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                ChainEndpointOrdinalConstructorParamsOverrides::default(),
            )),
            declaration: Some(decl),
        },
    );
    build_chain_call_deps(vec![ep], ChainCallDepsConstructorParamsOverrides)
}

fn build_clock_deps_with_scope(
    scope: ClockAuthorityScope,
    forms: BTreeSet<ClockRequestForm>,
) -> CallClockDeps {
    let decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(scope),
        accepted_request_forms: Some(forms),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(decl.clone()),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(sub),
                WiredClockMemberOverrides {
                    declaration: Some(decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    )
}

// Covers: XA-10@v3, BRANCH-SEEDER-MAP-ADAPTER-NEW-UNSELECTED-CLOCK
// Contract: SeederMapDiscoveryAdapter::try_new fails closed with InnerClock (UnselectedIdentifier) when clock_identifier is absent from clock_deps.members.
// Arrange: constructor params with an empty CallClockDeps table.
// Act: call SeederMapDiscoveryAdapter::try_new.
// Assert: returns Err equal to SeederMapDiscoveryError::from_clock_error with UnselectedIdentifier and downcastable Error::source().
#[test]
fn try_new_refuses_unselected_clock() {
    // Arrange
    let empty_clock = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
    let params = build_seeder_map_discovery_adapter_constructor_params(
        build_base_chain_deps(),
        empty_clock,
        Box::new(StubSeederMapOverlayResolver::with_default_endpoints(
            Vec::new(),
        )),
        SeederMapDiscoveryAdapterConstructorParamsOverrides::default(),
    );
    let expected_clock_err = ClockError::new(ClockErrorConstructorParams {
        disposition: ClockDisposition::ValueRefusal,
        cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
            identifier: ClockIdentifier::OsClock,
        }),
    });
    let expected_err = SeederMapDiscoveryError::from_clock_error(InnerClockErrorParams {
        clock_operation: ClockOperationKind::MonotonicSample,
        source: expected_clock_err,
    });

    // Act
    let actual = SeederMapDiscoveryAdapter::try_new(params).expect_err("must refuse absent clock");

    // Assert
    assert_eq!(actual, expected_err);
    assert_eq!(actual.kind(), SeederMapDiscoveryErrorKind::InnerClock);
    assert!(
        actual
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .is_some()
    );
} // try_new_refuses_unselected_clock

// Covers: XA-10@v3, BRANCH-SEEDER-MAP-ADAPTER-NEW-CLOCK-ACCEPTANCE-REFUSED
// Contract: SeederMapDiscoveryAdapter::try_new refuses an under-authorized MonotonicReadOnly clock when max_retry_attempts >= 1.
// Arrange: default settings (max_retry_attempts == 3) paired with a MonotonicReadOnly clock handle.
// Act: call SeederMapDiscoveryAdapter::try_new.
// Assert: returns Err equal to InnerClock carrying ReceiptFormRefusal { expected_slot: RequestInput }.
#[test]
fn try_new_refuses_under_authorized_clock_for_retries() {
    // Arrange
    let read_only_clock = build_clock_deps_with_scope(
        ClockAuthorityScope::MonotonicReadOnly,
        BTreeSet::from([ClockRequestForm::MonotonicSample]),
    );
    let params = build_seeder_map_discovery_adapter_constructor_params(
        build_base_chain_deps(),
        read_only_clock,
        Box::new(StubSeederMapOverlayResolver::with_default_endpoints(
            Vec::new(),
        )),
        SeederMapDiscoveryAdapterConstructorParamsOverrides::default(),
    );
    let expected_err = SeederMapDiscoveryError::from_clock_error(InnerClockErrorParams {
        clock_operation: ClockOperationKind::MonotonicSample,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
        }),
    });

    // Act
    let actual =
        SeederMapDiscoveryAdapter::try_new(params).expect_err("must refuse under-authorized clock");

    // Assert
    assert_eq!(actual, expected_err);
} // try_new_refuses_under_authorized_clock_for_retries

// Covers: BS20@v2, BRANCH-SEEDER-MAP-ADAPTER-NEW-CHAIN-UNWIRED-OR-ACCEPTANCE-REFUSED
// Contract: SeederMapDiscoveryAdapter::try_new fails closed with DeploymentLocatorQuery when chain endpoint is unwired or stage plan operation mismatches.
// Arrange: valid MonotonicReadOnly clock with 0-retry settings, Base chain_deps, and a mismatched ChainIdentifier::ChainPq selection.
// Act: call SeederMapDiscoveryAdapter::try_new.
// Assert: returns Err equal to SeederMapDiscoveryError::deployment_locator_query_refusal(ReadDeploymentAndLocators).
#[test]
fn try_new_refuses_unwired_chain_endpoint() {
    // Arrange
    let zero_retry_settings =
        build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            ..SeederMapDiscoverySettingsOverrides::default()
        });
    let read_only_clock = build_clock_deps_with_scope(
        ClockAuthorityScope::MonotonicReadOnly,
        BTreeSet::from([ClockRequestForm::MonotonicSample]),
    );
    let params = build_seeder_map_discovery_adapter_constructor_params(
        build_base_chain_deps(),
        read_only_clock,
        Box::new(StubSeederMapOverlayResolver::with_default_endpoints(
            Vec::new(),
        )),
        SeederMapDiscoveryAdapterConstructorParamsOverrides {
            settings: Some(zero_retry_settings),
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..SeederMapDiscoveryAdapterConstructorParamsOverrides::default()
        },
    );
    let expected_err = SeederMapDiscoveryError::deployment_locator_query_refusal(
        DeploymentLocatorQueryRefusalParams {
            chain_operation: ChainOperation::ReadDeploymentAndLocators,
        },
    );

    // Act
    let actual =
        SeederMapDiscoveryAdapter::try_new(params).expect_err("must refuse unwired chain endpoint");

    // Assert
    assert_eq!(actual, expected_err);
} // try_new_refuses_unwired_chain_endpoint

// Covers: BS16@v2, BRANCH-SEEDER-MAP-ADAPTER-NEW-SETTLEMENT-TIER-MISMATCH
// Contract: SeederMapDiscoveryAdapter::try_new refuses chain stage plans whose minimum_settlement_tier weakens settings.minimum_settlement_tier().
// Arrange: settings requiring Hard settlement tier paired with a CurrentSettlementReference stage plan declaring Soft.
// Act: call SeederMapDiscoveryAdapter::try_new.
// Assert: returns Err equal to SeederMapDiscoveryError::settlement_tier_floor_refusal(ReadDeploymentAndLocators).
#[test]
fn try_new_refuses_weakened_settlement_tier_plan() {
    // Arrange
    let hard_settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
        max_retry_attempts: Some(0),
        ..SeederMapDiscoverySettingsOverrides::default()
    });
    let read_only_clock = build_clock_deps_with_scope(
        ClockAuthorityScope::MonotonicReadOnly,
        BTreeSet::from([ClockRequestForm::MonotonicSample]),
    );
    let soft_current_ref_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::CurrentSettlementReference),
        expected_chain: Some(ChainIdentifier::Base),
        minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
        is_priced_deployment: Some(false),
        expected_hash_card_form: Some(None),
        ..ChainStagePlanParamsOverrides::default()
    });
    let input_forms = build_read_deployment_and_locators_input_forms(
        ReadDeploymentAndLocatorsInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
        },
    );
    let params = build_seeder_map_discovery_adapter_constructor_params(
        build_base_chain_deps(),
        read_only_clock,
        Box::new(StubSeederMapOverlayResolver::with_default_endpoints(
            Vec::new(),
        )),
        SeederMapDiscoveryAdapterConstructorParamsOverrides {
            settings: Some(hard_settings),
            current_reference_plan_params: Some(soft_current_ref_plan),
            deployment_locators_input_forms: Some(input_forms),
            ..SeederMapDiscoveryAdapterConstructorParamsOverrides::default()
        },
    );
    let expected_err =
        SeederMapDiscoveryError::settlement_tier_floor_refusal(SettlementTierFloorRefusalParams {
            chain_operation: ChainOperation::ReadDeploymentAndLocators,
        });

    // Act
    let actual = SeederMapDiscoveryAdapter::try_new(params)
        .expect_err("must refuse weakened settlement tier");

    // Assert
    assert_eq!(actual, expected_err);
} // try_new_refuses_weakened_settlement_tier_plan

// Covers: XA-10@v3, BRANCH-SEEDER-MAP-ADAPTER-NEW-ZERO-RETRY-MONOTONIC-READ-ONLY, BRANCH-SEEDER-MAP-ADAPTER-NEW-RETRY-ENABLED-MONOTONIC-READ-AND-WAIT, BRANCH-SEEDER-MAP-ADAPTER-INSPECT-AND-DEBUG
// Contract: SeederMapDiscoveryAdapter::try_new pairs 0-retry settings with MonotonicReadOnly (None backoff) and retry-enabled settings with MonotonicReadAndWait (Some bounds), exposing exact accessors and secret-free Debug output.
// Arrange: one 0-retry MonotonicReadOnly adapter and one 3-retry MonotonicReadAndWait adapter.
// Act: construct both via try_new, inspect all read-only accessors, and format Debug output.
// Assert: accessors match exact settings/scope/bounds and Debug renders non-exhaustive metadata without opaque handles.
#[test]
fn try_new_succeeds_for_zero_retry_and_retry_enabled_and_exposes_accessors_and_debug() {
    // Arrange
    let zero_retry_settings =
        build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            ..SeederMapDiscoverySettingsOverrides::default()
        });
    let read_only_clock = build_clock_deps_with_scope(
        ClockAuthorityScope::MonotonicReadOnly,
        BTreeSet::from([ClockRequestForm::MonotonicSample]),
    );
    let retry_settings = SeederMapDiscoverySettings::defaults();
    let expected_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: retry_settings.retry_initial_backoff_millis(),
        max_ceiling_millis: retry_settings.retry_backoff_ceiling_millis(),
        max_attempts: u32::from(retry_settings.max_retry_attempts()),
    })
    .expect("default settings produce valid RetryBackoffBounds");
    let read_wait_clock = build_clock_deps_with_scope(
        ClockAuthorityScope::MonotonicReadAndWait,
        BTreeSet::from([
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::RetryBackoffWait(expected_bounds),
        ]),
    );
    let input_forms = build_read_deployment_and_locators_input_forms(
        ReadDeploymentAndLocatorsInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
        },
    );

    // Act
    let zero_adapter =
        SeederMapDiscoveryAdapter::try_new(build_seeder_map_discovery_adapter_constructor_params(
            build_base_chain_deps(),
            read_only_clock,
            Box::new(StubSeederMapOverlayResolver::with_default_endpoints(
                Vec::new(),
            )),
            SeederMapDiscoveryAdapterConstructorParamsOverrides {
                settings: Some(zero_retry_settings),
                deployment_locators_input_forms: Some(input_forms),
                ..SeederMapDiscoveryAdapterConstructorParamsOverrides::default()
            },
        ))
        .expect("zero-retry adapter must construct cleanly");
    let retry_adapter =
        SeederMapDiscoveryAdapter::try_new(build_seeder_map_discovery_adapter_constructor_params(
            build_base_chain_deps(),
            read_wait_clock,
            Box::new(StubSeederMapOverlayResolver::with_default_endpoints(vec![
                build_default_overlay_endpoint(0x42_u8),
            ])),
            SeederMapDiscoveryAdapterConstructorParamsOverrides {
                settings: Some(retry_settings),
                deployment_locators_input_forms: Some(input_forms),
                ..SeederMapDiscoveryAdapterConstructorParamsOverrides::default()
            },
        ))
        .expect("retry-enabled adapter must construct cleanly");
    let debug_text = format!("{retry_adapter:?}");

    // Assert
    assert_eq!(zero_adapter.settings(), zero_retry_settings);
    assert_eq!(
        zero_adapter.declaration().identifier(),
        DiscoveryIdentifier::SeederMap
    );
    assert_eq!(zero_adapter.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(zero_adapter.chain_endpoint_ordinal().index(), 0_u8);
    assert_eq!(zero_adapter.retry_backoff_bounds(), None);
    assert_eq!(
        zero_adapter.required_clock_scope(),
        ClockAuthorityScope::MonotonicReadOnly
    );
    assert_eq!(retry_adapter.retry_backoff_bounds(), Some(expected_bounds));
    assert_eq!(
        retry_adapter.required_clock_scope(),
        ClockAuthorityScope::MonotonicReadAndWait
    );
    assert!(debug_text.contains("SeederMapDiscoveryAdapter"));
    assert!(debug_text.contains(".."));
} // try_new_succeeds_for_zero_retry_and_retry_enabled_and_exposes_accessors_and_debug

// Covers: BS16@v2, BX09, BX12, BRANCH-OVERLAY-RESOLVER-NO-RELAYS-CONFIGURED, BRANCH-OVERLAY-RESOLVER-NON-OVERLAY-ENDPOINT-REFUSED, BRANCH-OVERLAY-RESOLVER-RESOLVED
// Contract: OverlaySeederMapResolver returns empty on zero configured relays, refuses raw IP-literal non-overlay relays with UnsupportedEndpointKind, and resolves strictly OverlayRelay endpoints up to max_candidates on valid relay URIs.
// Arrange: empty-relay resolver, raw-IP-literal relay resolver, and two-URI valid relay resolver alongside a validated resolve payload.
// Act: poll resolve_overlay_peers on all three resolvers.
// Assert: empty resolves Ok(vec![]), raw IP resolves Err(MalformedLocatorHint(UnsupportedEndpointKind)), and valid resolver emits OverlayRelay endpoints bounded by max_candidates.
#[test]
fn overlay_seeder_map_resolver_covers_empty_refused_and_resolved_branches() {
    // Arrange
    let payload = super::mock::build_seeder_map_overlay_resolve_payload(
        SeederMapOverlayResolvePayloadOverrides::default(),
    );
    let params = super::mock::build_seeder_map_overlay_resolve_params(
        SeederMapOverlayResolveParamsOverrides {
            max_candidates: Some(1),
            remaining_deadline_millis: Some(2_000),
        },
    );
    let empty_resolver = OverlaySeederMapResolver::new(OverlaySeederMapResolverParams {
        overlay_relay_uris: Vec::new(),
    });
    let raw_ip_resolver = OverlaySeederMapResolver::new(OverlaySeederMapResolverParams {
        overlay_relay_uris: vec!["https://192.168.1.10:443".to_owned()],
    });
    let valid_resolver = OverlaySeederMapResolver::new(OverlaySeederMapResolverParams {
        overlay_relay_uris: vec![
            DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI.to_owned(),
            "https://relay-2.chaintorrent.example:443".to_owned(),
        ],
    });
    let expected_ip_err =
        SeederMapDiscoveryError::malformed_locator_hint(MalformedLocatorHintParams {
            reason: SeederMapLocatorHintRejectReason::UnsupportedEndpointKind,
        });

    // Act
    let empty_res = poll_ready(empty_resolver.resolve_overlay_peers(params, payload.clone()))
        .expect("empty relay resolver must succeed");
    let raw_ip_res = poll_ready(raw_ip_resolver.resolve_overlay_peers(params, payload.clone()));
    let valid_res = poll_ready(valid_resolver.resolve_overlay_peers(
        SeederMapOverlayResolveParams {
            max_candidates: 1,
            remaining_deadline_millis: 2_000,
        },
        payload,
    ))
    .expect("valid relay resolver must succeed");

    // Assert
    assert!(empty_res.is_empty());
    assert_eq!(raw_ip_res, Err(expected_ip_err));
    assert_eq!(valid_res.len(), 1);
    assert_eq!(valid_res[0].kind(), CandidatePeerEndpointKind::OverlayRelay);
    match &valid_res[0] {
        CandidatePeerEndpoint::OverlayRelay(ep) => {
            assert_ne!(ep.endpoint_id, [0_u8; 64]);
            assert_eq!(ep.relay_uri, DEFAULT_SEEDER_MAP_OVERLAY_RELAY_URI);
        }
        CandidatePeerEndpoint::Ipv4(_) | CandidatePeerEndpoint::Ipv6(_) => {
            panic!("OverlaySeederMapResolver must never emit raw IP endpoints");
        }
    }
} // overlay_seeder_map_resolver_covers_empty_refused_and_resolved_branches
