//! `test-support` builders for [`super`] owned constructor parameters and [`RqbitTransportAdapter`].

use clock_port::call::CallClockDeps;
use hashing_port::call::HashingCallDeps;

use crate::settings::{
    ListenInterfaceScope, ListenPortPolicy, RqbitTransportSettings,
    RqbitTransportSettingsOverrides, build_rqbit_transport_settings,
};

use super::interface::{RqbitTransportAdapter, RqbitTransportAdapterConstructorParams};

/// Optional field overrides for [`build_rqbit_transport_adapter_constructor_params`] and
/// [`build_rqbit_transport_adapter`], omitting handed `hashing_deps` and `clock_deps`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RqbitTransportAdapterConstructorParamsOverrides {
    /// Optional replacement admitted [`RqbitTransportSettings`] (defaults to loopback-only
    /// settings with UPnP disabled and random ephemeral port).
    pub settings: Option<RqbitTransportSettings>,
}

/// Builds valid [`RqbitTransportAdapterConstructorParams`] taking handed `hashing_deps` and
/// `clock_deps` in declared field order ahead of `overrides`.
#[must_use]
pub fn build_rqbit_transport_adapter_constructor_params(
    hashing_deps: HashingCallDeps,
    clock_deps: CallClockDeps,
    overrides: RqbitTransportAdapterConstructorParamsOverrides,
) -> RqbitTransportAdapterConstructorParams {
    RqbitTransportAdapterConstructorParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
                listen_interface: Some(ListenInterfaceScope::LoopbackOnly),
                listen_port: Some(ListenPortPolicy::RandomEphemeral),
                enable_upnp_port_mapping: Some(false),
                ..Default::default()
            })
        }),
        hashing_deps,
        clock_deps,
    }
}

/// Builds a real [`RqbitTransportAdapter`] from handed `hashing_deps` and `clock_deps` and
/// optional [`RqbitTransportAdapterConstructorParamsOverrides`].
#[must_use]
pub fn build_rqbit_transport_adapter(
    hashing_deps: HashingCallDeps,
    clock_deps: CallClockDeps,
    overrides: RqbitTransportAdapterConstructorParamsOverrides,
) -> RqbitTransportAdapter {
    let params =
        build_rqbit_transport_adapter_constructor_params(hashing_deps, clock_deps, overrides);
    RqbitTransportAdapter::from_built_params(params)
}
