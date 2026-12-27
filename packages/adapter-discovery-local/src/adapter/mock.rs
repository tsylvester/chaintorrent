//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`super`] owned
//! socket-binding and adapter constructor types.

#![allow(clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use clock_port::call::CallClockDeps;
use clock_port::declaration::ClockIdentifier;

use crate::declaration::{
    DeclareLocalDiscoveryDeps, DeclareLocalDiscoveryParams, DeclareLocalDiscoveryPayload,
    LocalDiscoveryDeclaration, declare_local_discovery,
};
use crate::settings::{
    LocalDiscoverySettingsOverrides, LocalInterfaceScope, build_local_discovery_settings,
};

use super::interface::{
    LOCAL_DISCOVERY_DEFAULT_MDNS_PORT, LocalDiscoveryAdapter,
    LocalDiscoveryAdapterConstructorParams, LocalDiscoverySocketBinding,
    LocalDiscoverySocketBindingParams,
};

/// Optional field overrides for [`build_local_discovery_socket_binding_params`] and
/// [`build_local_discovery_socket_binding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalDiscoverySocketBindingParamsOverrides {
    /// Optional override for [`LocalDiscoverySocketBindingParams::interface_scope`].
    pub interface_scope: Option<LocalInterfaceScope>,
    /// Optional override for [`LocalDiscoverySocketBindingParams::bind_addr`].
    pub bind_addr: Option<SocketAddr>,
    /// Optional override for [`LocalDiscoverySocketBindingParams::target_addr`].
    pub target_addr: Option<SocketAddr>,
}

/// Builds valid [`LocalDiscoverySocketBindingParams`] defaulting to `LoopbackOnly` binding
/// `127.0.0.1:0` targeting `127.0.0.1:5353`.
#[must_use]
pub fn build_local_discovery_socket_binding_params(
    overrides: LocalDiscoverySocketBindingParamsOverrides,
) -> LocalDiscoverySocketBindingParams {
    let interface_scope = overrides
        .interface_scope
        .unwrap_or(LocalInterfaceScope::LoopbackOnly);
    let default_binding = LocalDiscoverySocketBinding::for_interface_scope(interface_scope);
    LocalDiscoverySocketBindingParams {
        interface_scope,
        bind_addr: overrides
            .bind_addr
            .unwrap_or_else(|| default_binding.bind_addr()),
        target_addr: overrides
            .target_addr
            .unwrap_or_else(|| default_binding.target_addr()),
    }
}

/// Builds a valid [`LocalDiscoverySocketBinding`] via [`LocalDiscoverySocketBinding::try_new`].
///
/// # Panics
///
/// Panics only if caller overrides violate [`LocalDiscoverySocketBinding::try_new`] invariants.
#[must_use]
pub fn build_local_discovery_socket_binding(
    overrides: LocalDiscoverySocketBindingParamsOverrides,
) -> LocalDiscoverySocketBinding {
    let params = build_local_discovery_socket_binding_params(overrides);
    LocalDiscoverySocketBinding::try_new(params)
        .expect("build_local_discovery_socket_binding overrides must be valid")
}

/// Optional field overrides for [`build_local_discovery_adapter_constructor_params`] and
/// [`build_local_discovery_adapter`] (omitting handed `clock_deps: CallClockDeps`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalDiscoveryAdapterConstructorParamsOverrides {
    /// Optional override for [`LocalDiscoveryAdapterConstructorParams::declaration`].
    pub declaration: Option<LocalDiscoveryDeclaration>,
    /// Optional override for [`LocalDiscoveryAdapterConstructorParams::clock_identifier`].
    pub clock_identifier: Option<ClockIdentifier>,
    /// Optional override for [`LocalDiscoveryAdapterConstructorParams::socket_binding`].
    pub socket_binding: Option<LocalDiscoverySocketBinding>,
}

fn default_settings_scoped_declaration() -> LocalDiscoveryDeclaration {
    let settings = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        interface_scope: Some(LocalInterfaceScope::LoopbackOnly),
        ..LocalDiscoverySettingsOverrides::default()
    });
    declare_local_discovery(
        &DeclareLocalDiscoveryDeps {},
        DeclareLocalDiscoveryParams {},
        DeclareLocalDiscoveryPayload::SettingsScoped(settings),
    )
    .expect("default settings-scoped local discovery declaration must succeed")
    .declaration
}

/// Builds valid [`LocalDiscoveryAdapterConstructorParams`] taking handed `clock_deps` ahead of
/// `overrides` and defaulting to a `LoopbackOnly` `SettingsScoped` declaration, `ClockIdentifier::OsClock`,
/// and a loopback socket binding matching `declaration.interface_scope()`.
#[must_use]
pub fn build_local_discovery_adapter_constructor_params(
    clock_deps: CallClockDeps,
    overrides: LocalDiscoveryAdapterConstructorParamsOverrides,
) -> LocalDiscoveryAdapterConstructorParams {
    let declaration = overrides
        .declaration
        .unwrap_or_else(default_settings_scoped_declaration);
    let socket_binding =
        overrides
            .socket_binding
            .unwrap_or_else(|| match declaration.interface_scope() {
                LocalInterfaceScope::LoopbackOnly => build_local_discovery_socket_binding(
                    LocalDiscoverySocketBindingParamsOverrides {
                        interface_scope: Some(LocalInterfaceScope::LoopbackOnly),
                        bind_addr: Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))),
                        target_addr: Some(SocketAddr::V4(SocketAddrV4::new(
                            Ipv4Addr::LOCALHOST,
                            LOCAL_DISCOVERY_DEFAULT_MDNS_PORT,
                        ))),
                    },
                ),
                LocalInterfaceScope::PrivateLanInterfaces
                | LocalInterfaceScope::AllLocalInterfaces => {
                    LocalDiscoverySocketBinding::for_interface_scope(declaration.interface_scope())
                }
            });
    LocalDiscoveryAdapterConstructorParams {
        declaration,
        clock_deps,
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        socket_binding,
    }
}

/// Builds a valid [`LocalDiscoveryAdapter`] via [`LocalDiscoveryAdapter::try_new`], taking handed
/// `clock_deps` ahead of `overrides`.
///
/// # Panics
///
/// Panics only if `clock_deps` or caller overrides violate [`LocalDiscoveryAdapter::try_new`] invariants.
#[must_use]
pub fn build_local_discovery_adapter(
    clock_deps: CallClockDeps,
    overrides: LocalDiscoveryAdapterConstructorParamsOverrides,
) -> LocalDiscoveryAdapter {
    let params = build_local_discovery_adapter_constructor_params(clock_deps, overrides);
    LocalDiscoveryAdapter::try_new(params)
        .expect("build_local_discovery_adapter inputs must be valid")
}
