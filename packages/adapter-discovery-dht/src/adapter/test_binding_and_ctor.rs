//! Unit tests covering [`DhtDiscoverySocketBinding`] and [`DhtDiscoveryAdapter`] construction,
//! least-authority `clock-port` scoping, and `test-support` builders.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteServiceState,
    build_clock_port_substitute,
};
use discovery_port::declaration::DiscoveryIdentifier;

use crate::declaration::{
    DeclareDhtDiscoveryDepsOverrides, DeclareDhtDiscoveryParamsOverrides,
    DeclareDhtDiscoveryPayload, DhtDiscoveryDeclarationError, DhtDiscoveryDeclarationScopeKind,
    build_declare_dht_discovery_deps, build_declare_dht_discovery_params, declare_dht_discovery,
};
use crate::error::{
    DhtClockDependencyErrorParams, DhtDeclarationInvariantErrorParams, DhtDiscoveryError,
    DhtSocketErrorKind, DhtSocketPhase, DhtUdpSocketIoErrorParams,
};
use crate::settings::{
    DhtDiscoverySettingsOverrides, DhtUdpBindScope, MAX_BOOTSTRAP_NODES, MIN_EXPLICIT_UDP_BIND_PORT,
};

use super::test::{build_clock_for_declaration, build_scoped_declaration};
use super::{
    DHT_DISCOVERY_TRACING_TARGET, DHT_KRPC_COMPACT_IPV4_PEER_BYTES,
    DHT_KRPC_COMPACT_IPV6_PEER_BYTES, DHT_KRPC_INFO_HASH_BYTES, DHT_KRPC_TRANSACTION_ID_BYTES,
    DhtDiscoveryAdapter, DhtDiscoveryAdapterConstructorParams, DhtDiscoveryAdapterOverrides,
    DhtDiscoveryScopeBindingParams, DhtDiscoveryScopeBindingParamsOverrides,
    DhtDiscoverySocketBinding, DhtDiscoverySocketBindingOverrides, DhtDiscoverySocketBindingParams,
    build_dht_discovery_adapter, build_dht_discovery_scope_binding_params,
    build_dht_discovery_socket_binding,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn expected_bind_addr_not_available_err() -> DhtDiscoveryError {
    DhtDiscoveryError::from_udp_socket_io(DhtUdpSocketIoErrorParams {
        phase: DhtSocketPhase::Bind,
        io_kind: DhtSocketErrorKind::AddressNotAvailable,
        raw_os_code: None,
    })
}

/// Covers: SW-02@v3, XA-04@v4, BRANCH-SOCKET-BINDING-EMPTY-OR-EXCESS-BOOTSTRAP
/// Contract: DhtDiscoverySocketBinding::try_new refuses 0 and > MAX_BOOTSTRAP_NODES bootstrap endpoints fail-closed as UdpSocketIo / Bind / AddressNotAvailable.
/// Arrange: loopback ephemeral bind_addr with an empty bootstrap list and a list of MAX_BOOTSTRAP_NODES + 1 loopback bootstrap addresses.
/// Act: call DhtDiscoverySocketBinding::try_new on both invalid parameter sets.
/// Assert: both calls return Err equal to DhtDiscoveryError::from_udp_socket_io(Bind, AddressNotAvailable, None).
#[test]
fn socket_binding_rejects_empty_and_excess_bootstrap_lists() {
    // Arrange
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let excess: Vec<SocketAddr> = (0..=MAX_BOOTSTRAP_NODES)
        .map(|idx| {
            let port = 6_881_u16.saturating_add(u16::try_from(idx).expect("small index"));
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        })
        .collect();

    // Act
    let empty_err = DhtDiscoverySocketBinding::try_new(DhtDiscoverySocketBindingParams {
        udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
        bind_addr,
        bootstrap_addrs: Vec::new(),
    })
    .expect_err("empty bootstrap list must be refused");
    let excess_err = DhtDiscoverySocketBinding::try_new(DhtDiscoverySocketBindingParams {
        udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
        bind_addr,
        bootstrap_addrs: excess,
    })
    .expect_err("excess bootstrap list must be refused");

    // Assert
    let expected = expected_bind_addr_not_available_err();
    assert_eq!(empty_err, expected);
    assert_eq!(excess_err, expected);
} // socket_binding_rejects_empty_and_excess_bootstrap_lists

/// Covers: SW-02@v3, XA-04@v4, BRANCH-SOCKET-BINDING-INVALID-PORT-OR-FAMILY
/// Contract: DhtDiscoverySocketBinding::try_new refuses privileged bind ports (1..1024), port-0 bootstrap addresses, and mismatched IPv4/IPv6 families.
/// Arrange: valid loopback IPv4 bootstrap, port-0 loopback bootstrap, and IPv6 loopback bootstrap paired with privileged bind port, ephemeral IPv4 bind, and unspecified IPv4 bind.
/// Act: call DhtDiscoverySocketBinding::try_new on all three invalid configurations.
/// Assert: each call returns Err equal to DhtDiscoveryError::from_udp_socket_io(Bind, AddressNotAvailable, None).
#[test]
fn socket_binding_rejects_privileged_bind_port_zero_bootstrap_port_and_family_mismatch() {
    // Arrange
    let valid_v4_bootstrap = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6_881);
    let zero_port_bootstrap = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let v6_bootstrap = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 6_881);

    // Act
    let privileged_err = DhtDiscoverySocketBinding::try_new(DhtDiscoverySocketBindingParams {
        udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
        bind_addr: SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            MIN_EXPLICIT_UDP_BIND_PORT - 1,
        ),
        bootstrap_addrs: vec![valid_v4_bootstrap],
    })
    .expect_err("privileged bind port refused");
    let zero_bootstrap_err = DhtDiscoverySocketBinding::try_new(DhtDiscoverySocketBindingParams {
        udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        bootstrap_addrs: vec![zero_port_bootstrap],
    })
    .expect_err("port-0 bootstrap refused");
    let family_err = DhtDiscoverySocketBinding::try_new(DhtDiscoverySocketBindingParams {
        udp_bind_scope: DhtUdpBindScope::DualStackUnspecified,
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        bootstrap_addrs: vec![v6_bootstrap],
    })
    .expect_err("IPv4 bind with IPv6 bootstrap refused");

    // Assert
    let expected = expected_bind_addr_not_available_err();
    assert_eq!(privileged_err, expected);
    assert_eq!(zero_bootstrap_err, expected);
    assert_eq!(family_err, expected);
} // socket_binding_rejects_privileged_bind_port_zero_bootstrap_port_and_family_mismatch

/// Covers: SW-02@v3, XA-04@v4, BRANCH-SOCKET-BINDING-SCOPE-VIOLATION, BRANCH-SOCKET-BINDING-VALID
/// Contract: DhtDiscoverySocketBinding enforces LoopbackOnly and Ipv4Unspecified confinement and derives scope-appropriate bind addresses via for_bind_scope.
/// Arrange: loopback IPv4, public IPv4, and loopback IPv6 bootstrap addresses tested against LoopbackOnly, Ipv4Unspecified, and DualStackUnspecified scopes.
/// Act: call try_new with out-of-scope addresses and for_bind_scope for all three DhtUdpBindScope variants.
/// Assert: out-of-scope bindings equal DhtDiscoveryError::from_udp_socket_io(Bind, AddressNotAvailable, None), derived bindings expose expected bind_addr/bootstrap_addrs, and public tracing/KRPC constants match declared values.
#[test]
fn socket_binding_enforces_udp_bind_scope_confinement_and_valid_derivation() {
    // Arrange
    let loopback_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6_881);
    let public_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 6_881);
    let loopback_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 6_881);

    // Act
    let loopback_bind_violation =
        DhtDiscoverySocketBinding::try_new(DhtDiscoverySocketBindingParams {
            udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            bootstrap_addrs: vec![loopback_v4],
        })
        .expect_err("0.0.0.0 bind refused under LoopbackOnly");
    let ipv4_scope_v6_violation =
        DhtDiscoverySocketBinding::try_new(DhtDiscoverySocketBindingParams {
            udp_bind_scope: DhtUdpBindScope::Ipv4Unspecified,
            bind_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            bootstrap_addrs: vec![loopback_v6],
        })
        .expect_err("IPv6 bind refused under Ipv4Unspecified");
    let derived_loopback =
        DhtDiscoverySocketBinding::for_bind_scope(build_dht_discovery_scope_binding_params(
            DhtDiscoveryScopeBindingParamsOverrides::default(),
        ))
        .expect("LoopbackOnly derivation succeeds");
    let derived_v4 = DhtDiscoverySocketBinding::for_bind_scope(DhtDiscoveryScopeBindingParams {
        udp_bind_scope: DhtUdpBindScope::Ipv4Unspecified,
        udp_bind_port: MIN_EXPLICIT_UDP_BIND_PORT,
        bootstrap_addrs: vec![public_v4],
    })
    .expect("Ipv4Unspecified derivation succeeds");
    let derived_v6 = DhtDiscoverySocketBinding::for_bind_scope(DhtDiscoveryScopeBindingParams {
        udp_bind_scope: DhtUdpBindScope::DualStackUnspecified,
        udp_bind_port: 0,
        bootstrap_addrs: vec![loopback_v6],
    })
    .expect("DualStackUnspecified derivation succeeds");

    // Assert
    let expected = expected_bind_addr_not_available_err();
    assert_eq!(loopback_bind_violation, expected);
    assert_eq!(ipv4_scope_v6_violation, expected);
    assert_eq!(
        derived_loopback.bind_addr(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    );
    assert_eq!(
        derived_v4.bind_addr(),
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            MIN_EXPLICIT_UDP_BIND_PORT
        )
    );
    assert_eq!(derived_v4.bootstrap_addrs(), &[public_v4]);
    assert_eq!(
        derived_v6.bind_addr(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    );
    assert_eq!(derived_v6.bootstrap_addrs(), &[loopback_v6]);
    assert_eq!(
        DHT_DISCOVERY_TRACING_TARGET,
        "adapter_discovery_dht::adapter"
    );
    assert_eq!(DHT_KRPC_INFO_HASH_BYTES, 20);
    assert_eq!(DHT_KRPC_TRANSACTION_ID_BYTES, 2);
    assert_eq!(DHT_KRPC_COMPACT_IPV4_PEER_BYTES, 6);
    assert_eq!(DHT_KRPC_COMPACT_IPV6_PEER_BYTES, 18);
} // socket_binding_enforces_udp_bind_scope_confinement_and_valid_derivation

/// Covers: SW-02@v3, XA-04@v4, BRANCH-ADAPTER-TRY-NEW-UNSCOPED-DECLARATION, BRANCH-ADAPTER-TRY-NEW-BINDING-SCOPE-MISMATCH
/// Contract: DhtDiscoveryAdapter::try_new refuses StaticFullCapability declarations and refuses wider socket bindings that violate declaration.udp_bind_scope().
/// Arrange: a StaticFullCapability declaration, a LoopbackOnly SettingsScoped declaration, operational ClockPortSubstitute deps, a loopback binding, and an Ipv4Unspecified wide binding.
/// Act: call DhtDiscoveryAdapter::try_new with the unscoped declaration and with the wide binding under the LoopbackOnly declaration.
/// Assert: unscoped declaration returns whole DhtDiscoveryError::from_declaration_error(ScopeBoundsMismatch { StaticFullCapability }) and wider binding returns whole DhtDiscoveryError::from_udp_socket_io(Bind, AddressNotAvailable, None).
#[test]
fn adapter_try_new_refuses_unscoped_declaration_and_binding_scope_mismatch() {
    // Arrange
    let static_decl = declare_dht_discovery(
        &build_declare_dht_discovery_deps(DeclareDhtDiscoveryDepsOverrides::default()),
        build_declare_dht_discovery_params(DeclareDhtDiscoveryParamsOverrides::default()),
        DeclareDhtDiscoveryPayload::StaticFullCapability,
    )
    .expect("static declaration")
    .declaration;
    let loopback_decl = build_scoped_declaration(DhtDiscoverySettingsOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    let (clock_deps_1, _) =
        build_clock_for_declaration(&loopback_decl, 0, ClockSubstituteServiceState::Operational);
    let (clock_deps_2, _) =
        build_clock_for_declaration(&loopback_decl, 0, ClockSubstituteServiceState::Operational);
    let loopback_binding =
        build_dht_discovery_socket_binding(DhtDiscoverySocketBindingOverrides::default());
    let wide_binding = DhtDiscoverySocketBinding::for_bind_scope(DhtDiscoveryScopeBindingParams {
        udp_bind_scope: DhtUdpBindScope::Ipv4Unspecified,
        udp_bind_port: 0,
        bootstrap_addrs: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            6_881,
        )],
    })
    .expect("wide binding");

    // Act
    let unscoped_err = DhtDiscoveryAdapter::try_new(DhtDiscoveryAdapterConstructorParams {
        declaration: static_decl,
        clock_deps: clock_deps_1,
        clock_identifier: ClockIdentifier::OsClock,
        socket_binding: loopback_binding,
    })
    .expect_err("StaticFullCapability refused");
    let scope_mismatch_err = DhtDiscoveryAdapter::try_new(DhtDiscoveryAdapterConstructorParams {
        declaration: loopback_decl,
        clock_deps: clock_deps_2,
        clock_identifier: ClockIdentifier::OsClock,
        socket_binding: wide_binding,
    })
    .expect_err("wider socket binding refused under LoopbackOnly declaration");

    // Assert
    assert_eq!(
        unscoped_err,
        DhtDiscoveryError::from_declaration_error(DhtDeclarationInvariantErrorParams {
            source: DhtDiscoveryDeclarationError::ScopeBoundsMismatch {
                scope_kind: DhtDiscoveryDeclarationScopeKind::StaticFullCapability,
            },
        })
    );
    assert_eq!(scope_mismatch_err, expected_bind_addr_not_available_err());
} // adapter_try_new_refuses_unscoped_declaration_and_binding_scope_mismatch

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, BRANCH-ADAPTER-TRY-NEW-CLOCK-UNWIRED-OR-INSUFFICIENT, BRANCH-ADAPTER-TRY-NEW-VALID
/// Contract: DhtDiscoveryAdapter::try_new requires MonotonicReadOnly for 0-retry declarations (retry_bounds == None), requires MonotonicReadAndWait + exact RetryBackoffWait for >= 1-retry declarations (retry_bounds == Some), and refuses unwired or insufficient clocks.
/// Arrange: 0-retry and 2-retry SettingsScoped declarations with empty, WallClockReadOnly, MonotonicReadOnly, and MonotonicReadAndWait ClockPortSubstitute deps.
/// Act: construct DhtDiscoveryAdapter with unwired, WallClockReadOnly, insufficient MonotonicReadOnly, and valid least-authority clock deps.
/// Assert: each refusal equals the expected whole DhtDiscoveryError::from_clock_error, while valid 0-retry and 2-retry adapters expose matching declarations, member identifier Dht, and expected retry_bounds.
#[test]
fn adapter_try_new_enforces_least_authority_clock_wiring_for_zero_and_nonzero_retries() {
    // Arrange
    assert_send_sync_static::<DhtDiscoveryAdapter>();
    let zero_retry_decl = build_scoped_declaration(DhtDiscoverySettingsOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    let two_retry_decl = build_scoped_declaration(DhtDiscoverySettingsOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        retry_initial_backoff_millis: Some(100),
        retry_backoff_ceiling_millis: Some(1_000),
        max_retry_attempts: Some(2),
        ..Default::default()
    });
    let binding = build_dht_discovery_socket_binding(DhtDiscoverySocketBindingOverrides::default());

    let empty_clock_deps =
        build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
    let (read_only_clock_deps_for_zero, _) = build_clock_for_declaration(
        &zero_retry_decl,
        0,
        ClockSubstituteServiceState::Operational,
    );
    let (read_only_clock_deps_for_two, _) = build_clock_for_declaration(
        &zero_retry_decl,
        0,
        ClockSubstituteServiceState::Operational,
    );
    let (read_and_wait_clock_deps, _) =
        build_clock_for_declaration(&two_retry_decl, 0, ClockSubstituteServiceState::Operational);

    // Wall-only clock insufficient even for 0-retry
    let wall_only_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::WallClockReadOnly,
        accepted_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("wall-only clock decl");
    let wall_only_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(wall_only_decl.clone()),
            ..Default::default()
        });
    let wall_only_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(wall_only_sub),
                WiredClockMemberOverrides {
                    declaration: Some(wall_only_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );

    // Act
    let unwired_err = DhtDiscoveryAdapter::try_new(DhtDiscoveryAdapterConstructorParams {
        declaration: zero_retry_decl.clone(),
        clock_deps: empty_clock_deps,
        clock_identifier: ClockIdentifier::OsClock,
        socket_binding: binding.clone(),
    })
    .expect_err("unwired clock identifier refused");
    let wall_only_err = DhtDiscoveryAdapter::try_new(DhtDiscoveryAdapterConstructorParams {
        declaration: zero_retry_decl.clone(),
        clock_deps: wall_only_deps,
        clock_identifier: ClockIdentifier::OsClock,
        socket_binding: binding.clone(),
    })
    .expect_err("WallClockReadOnly refused for 0-retry adapter");
    let missing_wait_err = DhtDiscoveryAdapter::try_new(DhtDiscoveryAdapterConstructorParams {
        declaration: two_retry_decl.clone(),
        clock_deps: read_only_clock_deps_for_two,
        clock_identifier: ClockIdentifier::OsClock,
        socket_binding: binding.clone(),
    })
    .expect_err("MonotonicReadOnly refused for >= 1-retry adapter");
    let zero_retry_adapter = build_dht_discovery_adapter(
        read_only_clock_deps_for_zero,
        DhtDiscoveryAdapterOverrides {
            declaration: Some(zero_retry_decl.clone()),
            clock_identifier: None,
            socket_binding: Some(binding.clone()),
        },
    );
    let two_retry_adapter = build_dht_discovery_adapter(
        read_and_wait_clock_deps,
        DhtDiscoveryAdapterOverrides {
            declaration: Some(two_retry_decl.clone()),
            clock_identifier: None,
            socket_binding: Some(binding.clone()),
        },
    );

    // Assert
    assert_eq!(
        unwired_err,
        DhtDiscoveryError::from_clock_error(DhtClockDependencyErrorParams {
            operation: ClockOperationKind::MonotonicSample,
            source: ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                    identifier: ClockIdentifier::OsClock,
                }),
            }),
        })
    );
    let expected_clock_receipt_refusal =
        DhtDiscoveryError::from_clock_error(DhtClockDependencyErrorParams {
            operation: ClockOperationKind::MonotonicSample,
            source: ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ClockProductSlot::RequestInput,
                }),
            }),
        });
    assert_eq!(wall_only_err, expected_clock_receipt_refusal);
    assert_eq!(missing_wait_err, expected_clock_receipt_refusal);

    assert_eq!(zero_retry_adapter.declaration(), &zero_retry_decl);
    assert_eq!(
        zero_retry_adapter.member_declaration().identifier(),
        DiscoveryIdentifier::Dht
    );
    assert_eq!(zero_retry_adapter.retry_bounds(), None);
    assert_eq!(two_retry_adapter.declaration(), &two_retry_decl);
    let expected_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: 100,
        max_ceiling_millis: 1_000,
        max_attempts: 2,
    })
    .expect("expected RetryBackoffBounds");
    assert_eq!(two_retry_adapter.retry_bounds(), Some(expected_bounds));
} // adapter_try_new_enforces_least_authority_clock_wiring_for_zero_and_nonzero_retries
