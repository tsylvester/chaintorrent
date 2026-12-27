//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`super`]
//! adapter construction types.

#![allow(clippy::expect_used)]

use clock_port::call::CallClockDeps;
use clock_port::declaration::ClockIdentifier;

use crate::settings::{
    TrackerDiscoverySettings, TrackerDiscoverySettingsOverrides, build_tracker_discovery_settings,
};

use super::interface::{TrackerDiscoveryAdapter, TrackerDiscoveryAdapterConstructorParams};

/// Optional field overrides for [`build_tracker_discovery_adapter_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerDiscoveryAdapterConstructorParamsOverrides {
    /// Optional replacement admitted [`TrackerDiscoverySettings`].
    pub settings: Option<TrackerDiscoverySettings>,
    /// Optional replacement [`ClockIdentifier`] (defaults to [`ClockIdentifier::OsClock`]).
    pub clock_identifier: Option<ClockIdentifier>,
}

/// Builds valid [`TrackerDiscoveryAdapterConstructorParams`] taking handed `clock_deps` ahead of `overrides`.
#[must_use]
pub fn build_tracker_discovery_adapter_constructor_params(
    clock_deps: CallClockDeps,
    overrides: TrackerDiscoveryAdapterConstructorParamsOverrides,
) -> TrackerDiscoveryAdapterConstructorParams {
    TrackerDiscoveryAdapterConstructorParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides::default())
        }),
        clock_deps,
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
    }
}

/// Optional field overrides for [`build_tracker_discovery_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerDiscoveryAdapterOverrides {
    /// Optional replacement admitted [`TrackerDiscoverySettings`].
    pub settings: Option<TrackerDiscoverySettings>,
    /// Optional replacement [`ClockIdentifier`] (defaults to [`ClockIdentifier::OsClock`]).
    pub clock_identifier: Option<ClockIdentifier>,
}

/// Builds a validated [`TrackerDiscoveryAdapter`] taking handed `clock_deps` ahead of `overrides`.
#[must_use]
pub fn build_tracker_discovery_adapter(
    clock_deps: CallClockDeps,
    overrides: TrackerDiscoveryAdapterOverrides,
) -> TrackerDiscoveryAdapter {
    let params = build_tracker_discovery_adapter_constructor_params(
        clock_deps,
        TrackerDiscoveryAdapterConstructorParamsOverrides {
            settings: overrides.settings,
            clock_identifier: overrides.clock_identifier,
        },
    );
    TrackerDiscoveryAdapter::try_new(params).expect(
        "built TrackerDiscoveryAdapterOverrides satisfy all adapter construction invariants",
    )
}
