//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`super`]
//! socket-binding and adapter construction types.

#![allow(clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use clock_port::call::CallClockDeps;
use clock_port::declaration::ClockIdentifier;

use crate::declaration::{
    DeclareDhtDiscoveryDepsOverrides, DeclareDhtDiscoveryParamsOverrides,
    DeclareDhtDiscoveryPayload, DhtDiscoveryDeclaration, build_declare_dht_discovery_deps,
    build_declare_dht_discovery_params, declare_dht_discovery,
};
use crate::settings::{
    DhtDiscoverySettingsOverrides, DhtUdpBindScope, build_dht_discovery_settings,
};

use super::interface::{
    DhtDiscoveryAdapter, DhtDiscoveryAdapterConstructorParams, DhtDiscoveryScopeBindingParams,
    DhtDiscoverySocketBinding, DhtDiscoverySocketBindingParams,
};

const DEFAULT_LOOPBACK_BOOTSTRAP_PORT: u16 = 6_881_u16;

fn default_loopback_bind_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn default_loopback_bootstrap_addrs() -> Vec<SocketAddr> {
    vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        DEFAULT_LOOPBACK_BOOTSTRAP_PORT,
    )]
}

fn default_settings_scoped_loopback_declaration() -> DhtDiscoveryDeclaration {
    let settings = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        ..Default::default()
    });
    declare_dht_discovery(
        &build_declare_dht_discovery_deps(DeclareDhtDiscoveryDepsOverrides::default()),
        build_declare_dht_discovery_params(DeclareDhtDiscoveryParamsOverrides::default()),
        DeclareDhtDiscoveryPayload::SettingsScoped(settings),
    )
    .expect("built loopback SettingsScoped DhtDiscoveryDeclaration always succeeds")
    .declaration
}

/// Optional field overrides for [`build_dht_discovery_socket_binding_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoverySocketBindingParamsOverrides {
    /// Optional replacement UDP bind scope (defaults to [`DhtUdpBindScope::LoopbackOnly`]).
    pub udp_bind_scope: Option<DhtUdpBindScope>,
    /// Optional replacement local UDP bind address (defaults to `127.0.0.1:0`).
    pub bind_addr: Option<SocketAddr>,
    /// Optional replacement resolved bootstrap address list (defaults to `[127.0.0.1:6881]`).
    pub bootstrap_addrs: Option<Vec<SocketAddr>>,
}

/// Builds valid [`DhtDiscoverySocketBindingParams`] defaulting to loopback-only ephemeral bind and `127.0.0.1:6881`.
#[must_use]
pub fn build_dht_discovery_socket_binding_params(
    overrides: DhtDiscoverySocketBindingParamsOverrides,
) -> DhtDiscoverySocketBindingParams {
    DhtDiscoverySocketBindingParams {
        udp_bind_scope: overrides
            .udp_bind_scope
            .unwrap_or(DhtUdpBindScope::LoopbackOnly),
        bind_addr: overrides
            .bind_addr
            .unwrap_or_else(default_loopback_bind_addr),
        bootstrap_addrs: overrides
            .bootstrap_addrs
            .unwrap_or_else(default_loopback_bootstrap_addrs),
    }
}

/// Optional field overrides for [`build_dht_discovery_scope_binding_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoveryScopeBindingParamsOverrides {
    /// Optional replacement UDP bind scope (defaults to [`DhtUdpBindScope::LoopbackOnly`]).
    pub udp_bind_scope: Option<DhtUdpBindScope>,
    /// Optional replacement local UDP bind port (defaults to `0`).
    pub udp_bind_port: Option<u16>,
    /// Optional replacement resolved bootstrap address list (defaults to `[127.0.0.1:6881]`).
    pub bootstrap_addrs: Option<Vec<SocketAddr>>,
}

/// Builds valid [`DhtDiscoveryScopeBindingParams`] defaulting to loopback-only port `0` and `127.0.0.1:6881`.
#[must_use]
pub fn build_dht_discovery_scope_binding_params(
    overrides: DhtDiscoveryScopeBindingParamsOverrides,
) -> DhtDiscoveryScopeBindingParams {
    DhtDiscoveryScopeBindingParams {
        udp_bind_scope: overrides
            .udp_bind_scope
            .unwrap_or(DhtUdpBindScope::LoopbackOnly),
        udp_bind_port: overrides.udp_bind_port.unwrap_or(0),
        bootstrap_addrs: overrides
            .bootstrap_addrs
            .unwrap_or_else(default_loopback_bootstrap_addrs),
    }
}

/// Optional field overrides for [`build_dht_discovery_socket_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoverySocketBindingOverrides {
    /// Optional replacement UDP bind scope (defaults to [`DhtUdpBindScope::LoopbackOnly`]).
    pub udp_bind_scope: Option<DhtUdpBindScope>,
    /// Optional replacement local UDP bind address (defaults to `127.0.0.1:0`).
    pub bind_addr: Option<SocketAddr>,
    /// Optional replacement resolved bootstrap address list (defaults to `[127.0.0.1:6881]`).
    pub bootstrap_addrs: Option<Vec<SocketAddr>>,
}

/// Builds a validated [`DhtDiscoverySocketBinding`] through [`DhtDiscoverySocketBinding::try_new`].
#[must_use]
pub fn build_dht_discovery_socket_binding(
    overrides: DhtDiscoverySocketBindingOverrides,
) -> DhtDiscoverySocketBinding {
    let params =
        build_dht_discovery_socket_binding_params(DhtDiscoverySocketBindingParamsOverrides {
            udp_bind_scope: overrides.udp_bind_scope,
            bind_addr: overrides.bind_addr,
            bootstrap_addrs: overrides.bootstrap_addrs,
        });
    DhtDiscoverySocketBinding::try_new(params)
        .expect("built DhtDiscoverySocketBindingOverrides satisfy all socket-binding invariants")
}

/// Optional field overrides for [`build_dht_discovery_adapter_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoveryAdapterConstructorParamsOverrides {
    /// Optional replacement `SettingsScoped` [`DhtDiscoveryDeclaration`].
    pub declaration: Option<DhtDiscoveryDeclaration>,
    /// Optional replacement [`ClockIdentifier`] (defaults to [`ClockIdentifier::OsClock`]).
    pub clock_identifier: Option<ClockIdentifier>,
    /// Optional replacement [`DhtDiscoverySocketBinding`].
    pub socket_binding: Option<DhtDiscoverySocketBinding>,
}

/// Builds valid [`DhtDiscoveryAdapterConstructorParams`] taking handed `clock_deps` ahead of `overrides`.
#[must_use]
pub fn build_dht_discovery_adapter_constructor_params(
    clock_deps: CallClockDeps,
    overrides: DhtDiscoveryAdapterConstructorParamsOverrides,
) -> DhtDiscoveryAdapterConstructorParams {
    DhtDiscoveryAdapterConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(default_settings_scoped_loopback_declaration),
        clock_deps,
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        socket_binding: overrides
            .socket_binding
            .unwrap_or_else(|| build_dht_discovery_socket_binding(Default::default())),
    }
}

/// Optional field overrides for [`build_dht_discovery_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoveryAdapterOverrides {
    /// Optional replacement `SettingsScoped` [`DhtDiscoveryDeclaration`].
    pub declaration: Option<DhtDiscoveryDeclaration>,
    /// Optional replacement [`ClockIdentifier`] (defaults to [`ClockIdentifier::OsClock`]).
    pub clock_identifier: Option<ClockIdentifier>,
    /// Optional replacement [`DhtDiscoverySocketBinding`].
    pub socket_binding: Option<DhtDiscoverySocketBinding>,
}

/// Builds a validated [`DhtDiscoveryAdapter`] taking handed `clock_deps` ahead of `overrides`.
#[must_use]
pub fn build_dht_discovery_adapter(
    clock_deps: CallClockDeps,
    overrides: DhtDiscoveryAdapterOverrides,
) -> DhtDiscoveryAdapter {
    let params = build_dht_discovery_adapter_constructor_params(
        clock_deps,
        DhtDiscoveryAdapterConstructorParamsOverrides {
            declaration: overrides.declaration,
            clock_identifier: overrides.clock_identifier,
            socket_binding: overrides.socket_binding,
        },
    );
    DhtDiscoveryAdapter::try_new(params)
        .expect("built DhtDiscoveryAdapterOverrides satisfy all adapter construction invariants")
}
