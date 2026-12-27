//! Unit tests covering [`LocalDiscoverySocketBinding`], post-fold [`LocalDiscoveryAdapter::try_new`]
//! (both single-shot `MonotonicReadOnly` and retrying `MonotonicReadAndWait`), and pre-I/O
//! `IDiscoveryPort::invoke` refusals with `telemetry_capture::capture` verification.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, build_stage_idempotency_key,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::error::{ClockProductSlot, ClockRefusalDetail};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
    DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
    DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
};
use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryEffectPosture, DiscoveryIdentifier,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams,
};
use discovery_port::error::{DiscoveryDisposition, DiscoveryRefusalDetail, DiscoveryRefusalKind};
use discovery_port::port::{DiscoveryPortParams, IDiscoveryPort};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
    arb_malformed_swarm_locator_product_for_form,
};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, arm};

use crate::declaration::{
    DeclareLocalDiscoveryDeps, DeclareLocalDiscoveryParams, DeclareLocalDiscoveryPayload,
    LocalDiscoveryDeclaration, LocalDiscoveryDeclarationError, LocalDiscoveryDeclarationScopeKind,
    declare_local_discovery,
};
use crate::error::{
    LocalDiscoveryFailureKind, LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase,
};
use crate::settings::{
    LocalDiscoverySettingsOverrides, LocalInterfaceScope, build_local_discovery_settings,
};

use super::{
    LOCAL_DISCOVERY_DEFAULT_MDNS_PORT, LOCAL_DISCOVERY_TRACING_TARGET, LocalDiscoveryAdapter,
    LocalDiscoveryAdapterConstructorParams, LocalDiscoveryAdapterConstructorParamsOverrides,
    LocalDiscoverySocketBinding, LocalDiscoverySocketBindingParams,
    LocalDiscoverySocketBindingParamsOverrides, build_local_discovery_adapter,
    build_local_discovery_socket_binding,
};

pub(super) fn run_async<F: std::future::Future<Output = ()>>(future: F) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("current_thread tokio runtime must build");
    runtime.block_on(future);
}

pub(super) fn build_scoped_declaration(
    overrides: LocalDiscoverySettingsOverrides,
) -> LocalDiscoveryDeclaration {
    let settings = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        interface_scope: Some(
            overrides
                .interface_scope
                .unwrap_or(LocalInterfaceScope::LoopbackOnly),
        ),
        ..overrides
    });
    declare_local_discovery(
        &DeclareLocalDiscoveryDeps {},
        DeclareLocalDiscoveryParams {},
        DeclareLocalDiscoveryPayload::SettingsScoped(settings),
    )
    .expect("settings-scoped declaration must build")
    .declaration
}

pub(super) fn build_clock_for_declaration(
    decl: &LocalDiscoveryDeclaration,
    auto_step_millis: u64,
    initial_state: ClockSubstituteServiceState,
) -> (CallClockDeps, ClockPortSubstitute) {
    let (scope, forms) = if decl.max_retry_attempts() == 0 {
        (
            ClockAuthorityScope::MonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
        )
    } else {
        let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: decl.retry_initial_backoff_millis(),
            max_ceiling_millis: decl.retry_backoff_ceiling_millis(),
            max_attempts: u32::from(decl.max_retry_attempts()),
        })
        .expect("retry bounds must build");
        (
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([
                ClockRequestForm::MonotonicSample,
                ClockRequestForm::RetryBackoffWait(bounds),
            ]),
        )
    };
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: scope,
        accepted_request_forms: forms,
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("clock declaration must build");
    let sub = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
        declaration: clock_decl.clone(),
        initial_service_state: initial_state,
        initial_wall_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
        initial_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
        auto_step_millis,
        couple_retry_wait_to_wall_clock: true,
        queued_faults: Vec::new(),
    })
    .expect("clock substitute must build");
    let deps = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(sub.clone()),
            },
        )]),
    };
    (deps, sub)
}

pub(super) fn build_local_plan_params(max_candidates_per_source: usize) -> DiscoveryPortParams {
    DiscoveryPortParams {
        plan_params: DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
            configured_sources: BTreeSet::from([DiscoveryIdentifier::Local]),
            admitted_peer_policy: DiscoveryAdmittedPeerPolicy::LocalNetwork,
            output_codec_kind: SwarmCodecKind::FieldFrame,
            max_candidates_per_source,
            max_aggregated_candidates: max_candidates_per_source,
            minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
        })
        .expect("local stage plan must build"),
    }
}

pub(super) fn build_root_only_query(root_byte: u8) -> (MerkleRoot, DiscoveryLocatorQuery) {
    let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [root_byte; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("merkle root must build");
    let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::RootOnly { object_root },
            addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih: [root_byte; BTIH_V1_BYTE_LENGTH],
                magnet_uri: format!(
                    "magnet:?xt=urn:btih:{}",
                    format!("{root_byte:02x}").repeat(BTIH_V1_BYTE_LENGTH)
                ),
            }),
        },
    })
    .expect("locator must build");
    let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form: DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        locators: vec![locator],
    })
    .expect("query must build");
    (object_root, query)
}

pub(super) fn assert_no_duration_fields(captured: &CapturedTelemetry) {
    for span in &captured.spans {
        for key in span.fields.keys() {
            assert!(
                !key.contains("duration") && !key.contains("elapsed_ms"),
                "span must not carry measured duration field `{key}`"
            );
        }
    }
    for event in &captured.events {
        for key in event.fields.keys() {
            assert!(
                !key.contains("duration") && !key.contains("elapsed_ms"),
                "event must not carry measured duration field `{key}`"
            );
        }
    }
}

/// Covers: SW-02@v3, XA-04@v4, BRANCH-SOCKET-BINDING-INVALID-FAMILY-OR-PORT, BRANCH-SOCKET-BINDING-SCOPE-VIOLATION, BRANCH-SOCKET-BINDING-VALID-AND-DEFAULT
/// Contract: LocalDiscoverySocketBinding refuses mismatched IP families, zero target port, and non-loopback addresses under LoopbackOnly, while accepting valid and canonical bindings.
/// Arrange: IPv4/IPv6 loopback addresses, zero-port target, and mDNS LAN target under LoopbackOnly and canonical scopes.
/// Act: invoke LocalDiscoverySocketBinding::try_new on each invalid tuple, for_interface_scope on all three scopes, and build_local_discovery_socket_binding.
/// Assert: invalid tuples fail with SocketIo Bind AddressNotAvailable (raw_os_code None); canonical bindings match expected loopback and mDNS addresses.
#[test]
fn socket_binding_enforces_family_port_scope_and_canonical_defaults() {
    // Arrange
    let v4_loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let v6_loopback = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 5353, 0, 0));
    let v4_zero_port = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let v4_lan_target = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(224, 0, 0, 251),
        LOCAL_DISCOVERY_DEFAULT_MDNS_PORT,
    ));

    // Act
    let family_err = LocalDiscoverySocketBinding::try_new(LocalDiscoverySocketBindingParams {
        interface_scope: LocalInterfaceScope::LoopbackOnly,
        bind_addr: v4_loopback,
        target_addr: v6_loopback,
    })
    .expect_err("mismatched IPv4/IPv6 family must fail");
    let port_err = LocalDiscoverySocketBinding::try_new(LocalDiscoverySocketBindingParams {
        interface_scope: LocalInterfaceScope::LoopbackOnly,
        bind_addr: v4_loopback,
        target_addr: v4_zero_port,
    })
    .expect_err("zero target port must fail");
    let scope_err = LocalDiscoverySocketBinding::try_new(LocalDiscoverySocketBindingParams {
        interface_scope: LocalInterfaceScope::LoopbackOnly,
        bind_addr: v4_loopback,
        target_addr: v4_lan_target,
    })
    .expect_err("non-loopback target under LoopbackOnly must fail");
    let loopback_canonical =
        LocalDiscoverySocketBinding::for_interface_scope(LocalInterfaceScope::LoopbackOnly);
    let private_canonical =
        LocalDiscoverySocketBinding::for_interface_scope(LocalInterfaceScope::PrivateLanInterfaces);
    let all_canonical =
        LocalDiscoverySocketBinding::for_interface_scope(LocalInterfaceScope::AllLocalInterfaces);
    let built =
        build_local_discovery_socket_binding(LocalDiscoverySocketBindingParamsOverrides::default());

    // Assert
    for err in [family_err, port_err, scope_err] {
        assert_eq!(err.kind(), LocalDiscoveryFailureKind::SocketIo);
        assert_eq!(err.socket_phase(), Some(LocalDiscoverySocketPhase::Bind));
        assert_eq!(
            err.socket_error_kind(),
            Some(LocalDiscoverySocketErrorKind::AddressNotAvailable)
        );
        assert_eq!(err.raw_os_code(), None);
    }
    assert_eq!(loopback_canonical, built);
    assert!(loopback_canonical.bind_addr().ip().is_loopback());
    assert!(loopback_canonical.target_addr().ip().is_loopback());
    assert_eq!(
        private_canonical.target_addr(),
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(224, 0, 0, 251),
            LOCAL_DISCOVERY_DEFAULT_MDNS_PORT
        ))
    );
    assert_eq!(private_canonical, all_canonical);
} // socket_binding_enforces_family_port_scope_and_canonical_defaults

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, BRANCH-ADAPTER-TRY-NEW-UNSCOPED-DECLARATION, BRANCH-ADAPTER-TRY-NEW-CLOCK-UNWIRED-OR-INSUFFICIENT, BRANCH-ADAPTER-TRY-NEW-BINDING-SCOPE-MISMATCH, BRANCH-ADAPTER-TRY-NEW-VALID
/// Contract: LocalDiscoveryAdapter::try_new refuses StaticFullCapability declarations, unwired or insufficient clock authority (MonotonicReadOnly for 0 retries vs MonotonicReadAndWait for >0 retries), and LoopbackOnly binding mismatches.
/// Arrange: StaticFullCapability, 0-retry, and 2-retry declarations with loopback and LAN socket bindings and operational clock substitutes.
/// Act: invoke LocalDiscoveryAdapter::try_new for each invalid combination and both valid 0-retry and retrying configurations.
/// Assert: each invalid case returns the exact LocalDiscoveryError kind/detail; valid adapters expose expected declarations and Local identifier.
#[test]
fn adapter_try_new_enforces_settings_scope_least_authority_clock_and_binding_scope() {
    // Arrange
    let static_decl = declare_local_discovery(
        &DeclareLocalDiscoveryDeps {},
        DeclareLocalDiscoveryParams {},
        DeclareLocalDiscoveryPayload::StaticFullCapability,
    )
    .expect("static declaration must build")
    .declaration;
    let zero_retry_decl = build_scoped_declaration(LocalDiscoverySettingsOverrides {
        max_retry_attempts: Some(0),
        ..LocalDiscoverySettingsOverrides::default()
    });
    let retrying_decl = build_scoped_declaration(LocalDiscoverySettingsOverrides {
        max_retry_attempts: Some(2),
        ..LocalDiscoverySettingsOverrides::default()
    });
    let loopback_binding =
        LocalDiscoverySocketBinding::for_interface_scope(LocalInterfaceScope::LoopbackOnly);
    let lan_binding =
        LocalDiscoverySocketBinding::for_interface_scope(LocalInterfaceScope::PrivateLanInterfaces);

    // Act
    let operational_clock = |decl: &LocalDiscoveryDeclaration| {
        build_clock_for_declaration(
            decl,
            DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS,
            ClockSubstituteServiceState::Operational,
        )
        .0
    };
    let unscoped_err = LocalDiscoveryAdapter::try_new(LocalDiscoveryAdapterConstructorParams {
        declaration: static_decl,
        clock_deps: operational_clock(&zero_retry_decl),
        clock_identifier: ClockIdentifier::OsClock,
        socket_binding: lan_binding,
    })
    .expect_err("StaticFullCapability declaration must be refused");

    let unwired_err = LocalDiscoveryAdapter::try_new(LocalDiscoveryAdapterConstructorParams {
        declaration: zero_retry_decl.clone(),
        clock_deps: CallClockDeps {
            members: BTreeMap::new(),
        },
        clock_identifier: ClockIdentifier::OsClock,
        socket_binding: loopback_binding,
    })
    .expect_err("unwired clock must be refused");

    let insufficient_retry_clock_err =
        LocalDiscoveryAdapter::try_new(LocalDiscoveryAdapterConstructorParams {
            declaration: retrying_decl.clone(),
            clock_deps: operational_clock(&zero_retry_decl),
            clock_identifier: ClockIdentifier::OsClock,
            socket_binding: loopback_binding,
        })
        .expect_err("MonotonicReadOnly clock must be refused when max_retry_attempts > 0");

    let binding_mismatch_err =
        LocalDiscoveryAdapter::try_new(LocalDiscoveryAdapterConstructorParams {
            declaration: retrying_decl.clone(),
            clock_deps: operational_clock(&retrying_decl),
            clock_identifier: ClockIdentifier::OsClock,
            socket_binding: lan_binding,
        })
        .expect_err("non-loopback binding under LoopbackOnly declaration must be refused");

    let valid_zero_adapter =
        LocalDiscoveryAdapter::try_new(LocalDiscoveryAdapterConstructorParams {
            declaration: zero_retry_decl.clone(),
            clock_deps: operational_clock(&zero_retry_decl),
            clock_identifier: ClockIdentifier::OsClock,
            socket_binding: loopback_binding,
        })
        .expect("0-retry adapter with MonotonicReadOnly clock must succeed");

    let valid_retry_adapter = build_local_discovery_adapter(
        operational_clock(&retrying_decl),
        LocalDiscoveryAdapterConstructorParamsOverrides {
            declaration: Some(retrying_decl.clone()),
            ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
        },
    );

    // Assert
    assert_eq!(
        unscoped_err.kind(),
        LocalDiscoveryFailureKind::DeclarationInvariant
    );
    assert_eq!(
        unscoped_err.declaration_error(),
        Some(&LocalDiscoveryDeclarationError::ScopeBoundsMismatch {
            scope_kind: LocalDiscoveryDeclarationScopeKind::StaticFullCapability,
        })
    );
    assert_eq!(
        unwired_err.kind(),
        LocalDiscoveryFailureKind::ClockDependency
    );
    assert_eq!(
        unwired_err.clock_error().and_then(|e| e.refusal_detail()),
        Some(&ClockRefusalDetail::UnselectedIdentifier {
            identifier: ClockIdentifier::OsClock
        })
    );
    assert_eq!(
        insufficient_retry_clock_err.kind(),
        LocalDiscoveryFailureKind::ClockDependency
    );
    assert_eq!(
        insufficient_retry_clock_err.clock_operation(),
        Some(ClockOperationKind::RetryBackoffWait)
    );
    assert_eq!(
        insufficient_retry_clock_err
            .clock_error()
            .and_then(|e| e.refusal_detail()),
        Some(&ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot: ClockProductSlot::RequestInput,
        })
    );
    assert_eq!(
        binding_mismatch_err.kind(),
        LocalDiscoveryFailureKind::SocketIo
    );
    assert_eq!(valid_zero_adapter.declaration(), &zero_retry_decl);
    assert_eq!(valid_retry_adapter.declaration(), &retrying_decl);
    assert_eq!(
        valid_retry_adapter.member_declaration().identifier(),
        DiscoveryIdentifier::Local
    );
} // adapter_try_new_enforces_settings_scope_least_authority_clock_and_binding_scope

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED, BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH
/// Contract: invoke refuses ResumeByKey, pre-decode acceptance mismatches, malformed locators, and multi-homed root mismatches before any clock or UDP I/O, emitting span and error outcome events with zero duration fields.
/// Arrange: 0-retry LocalDiscoveryAdapter with armed telemetry capture, ResumeByKey envelope, DHT-only plan, SagaRun scope key, mismatched-root query, and generated malformed locator query.
/// Act: invoke the adapter on all five invalid payloads and finish telemetry capture.
/// Assert: clock invocation count remains 0, each error carries its exact DiscoveryRefusalDetail/kind, 5 spans and 5 outcome=err events are captured with refusal_kind, and zero duration fields appear.
#[test]
fn invoke_refuses_resume_acceptance_and_locator_defects_with_zero_io() {
    run_async(async {
        // Arrange
        let decl = build_scoped_declaration(LocalDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            ..LocalDiscoverySettingsOverrides::default()
        });
        let (clock_deps, clock_sub) = build_clock_for_declaration(
            &decl,
            DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS,
            ClockSubstituteServiceState::Operational,
        );
        let adapter = build_local_discovery_adapter(
            clock_deps,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        );
        let key = build_stage_idempotency_key(Default::default());
        let plan = build_local_plan_params(16);
        let (_, valid_query) = build_root_only_query(0x31);
        let dht_only_plan = DiscoveryPortParams {
            plan_params: DiscoveryStagePlanParams::try_new(
                DiscoveryStagePlanParamsConstructorParams {
                    configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
                    admitted_peer_policy: DiscoveryAdmittedPeerPolicy::LocalNetwork,
                    output_codec_kind: SwarmCodecKind::FieldFrame,
                    max_candidates_per_source: 16,
                    max_aggregated_candidates: 16,
                    minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
                },
            )
            .expect("dht plan must build"),
        };
        let bad_scope_key = build_stage_idempotency_key(
            boundary_wrappers::idempotency_primitives::StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            },
        );

        let (_, query_a) = build_root_only_query(0x41);
        let (_, query_b) = build_root_only_query(0x42);
        let mismatched_root_query =
            DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                query_form: query_a.query_form(),
                locators: vec![query_a.locators()[0].clone(), query_b.locators()[0].clone()],
            })
            .expect("mismatched-root query must build");

        let mut runner = proptest::test_runner::TestRunner::deterministic();
        let malformed_locator = proptest::strategy::ValueTree::current(
            &proptest::strategy::Strategy::new_tree(
                &arb_malformed_swarm_locator_product_for_form(
                    valid_query.query_form().swarm_locator_form(),
                ),
                &mut runner,
            )
            .expect("malformed locator tree must generate"),
        );
        let malformed_query =
            DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                query_form: valid_query.query_form(),
                locators: vec![malformed_locator],
            })
            .expect("malformed query wrapper must build");

        let capture_guard = arm(ArmCaptureParams {
            targets: vec![LOCAL_DISCOVERY_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let resume_err = adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect_err("ResumeByKey must be refused");
        let unselected_err = adapter
            .invoke(
                dht_only_plan,
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(valid_query.clone()),
                },
            )
            .await
            .expect_err("unselected Local member must be refused");
        let scope_err = adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: bad_scope_key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(valid_query),
                },
            )
            .await
            .expect_err("SagaRun scope must be refused");
        let root_mismatch_err = adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(mismatched_root_query),
                },
            )
            .await
            .expect_err("divergent multi-homed root must be refused");
        let malformed_err = adapter
            .invoke(
                plan,
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(malformed_query),
                },
            )
            .await
            .expect_err("malformed locator must be refused");
        let captured = capture_guard.finish();

        // Assert
        assert_eq!(clock_sub.snapshot().invocation_count, 0);
        assert_eq!(resume_err.disposition(), DiscoveryDisposition::ValueRefusal);
        assert_eq!(
            resume_err.refusal_detail(),
            Some(&DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key: key,
                effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
            })
        );
        assert_eq!(
            unselected_err.refusal_detail(),
            Some(&DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::Local,
            })
        );
        assert_eq!(
            scope_err.refusal_detail().map(DiscoveryRefusalDetail::kind),
            Some(DiscoveryRefusalKind::ReceiptFormRefusal)
        );
        assert_eq!(
            root_mismatch_err
                .refusal_detail()
                .map(DiscoveryRefusalDetail::kind),
            Some(DiscoveryRefusalKind::QueryObjectRootMismatch)
        );
        assert_eq!(
            malformed_err
                .refusal_detail()
                .map(DiscoveryRefusalDetail::kind),
            Some(DiscoveryRefusalKind::SwarmLocators)
        );
        assert_eq!(captured.spans.len(), 5);
        assert_eq!(captured.events.len(), 5);
        for event in &captured.events {
            assert_eq!(event.field("outcome"), Some("err"));
            assert_eq!(event.field("member"), Some("local"));
            assert!(event.field("refusal_kind").is_some());
        }
        assert_no_duration_fields(&captured);
    });
} // invoke_refuses_resume_acceptance_and_locator_defects_with_zero_io
