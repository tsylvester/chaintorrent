//! Reusable `test-support` builders for quorum RPC lists, tracker lists, schedule windows, firewall port ranges, and per-object seeding policies in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use seed_host_port::declaration::{ObjectSeedingDirective, SeedHostHoldingKind};

use crate::declaration::{
    SeedingScheduleWindow, SeedingScheduleWindowConstructorParamsOverrides, SettingIdentifier,
    SettingsLoopbackPort, SettingsLoopbackPortConstructorParamsOverrides,
    build_seeding_schedule_window, build_settings_loopback_port,
};

use super::interface::{
    DefaultPerObjectSeedingPolicyParams, SingleFirewallPortRangeParams, SingleScheduleWindowParams,
    SingleTrackerUrlParams, ValidatedExplicitFirewallPortRange,
    ValidatedExplicitFirewallPortRangeConstructorParams, ValidatedHttpsEndpointUrl,
    ValidatedObjectSeedingEntry, ValidatedObjectSeedingEntryConstructorParams,
    ValidatedObjectSeedingEntrySpecParams, ValidatedObjectSeedingSpec,
    ValidatedPerObjectSeedingPolicy, ValidatedPerObjectSeedingPolicyConstructorParams,
    ValidatedRpcEndpointList, ValidatedRpcEndpointListConstructorParams,
    ValidatedScheduleWindowList, ValidatedScheduleWindowListConstructorParams,
    ValidatedTrackerUrlList, ValidatedTrackerUrlListConstructorParams,
};
use super::mock_values::{
    ValidatedHttpsEndpointUrlConstructorParamsOverrides, build_validated_https_endpoint_url,
};

/// Optional field overrides for [`build_validated_rpc_endpoint_list_constructor_params`] and [`build_validated_rpc_endpoint_list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedRpcEndpointListConstructorParamsOverrides {
    /// Optional replacement quorum RPC endpoint list.
    pub endpoints: Option<Vec<ValidatedHttpsEndpointUrl>>,
}

/// Builds a valid [`ValidatedRpcEndpointListConstructorParams`] holding three distinct HTTPS RPC endpoints.
#[must_use]
pub fn build_validated_rpc_endpoint_list_constructor_params(
    overrides: ValidatedRpcEndpointListConstructorParamsOverrides,
) -> ValidatedRpcEndpointListConstructorParams {
    ValidatedRpcEndpointListConstructorParams {
        endpoints: overrides.endpoints.unwrap_or_else(|| {
            vec![
                build_validated_https_endpoint_url(
                    ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                        setting: Some(SettingIdentifier::ChainRpcEndpoints),
                        raw_url: Some("https://rpc-1.chaintorrent.example/v1".to_owned()),
                    },
                ),
                build_validated_https_endpoint_url(
                    ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                        setting: Some(SettingIdentifier::ChainRpcEndpoints),
                        raw_url: Some("https://rpc-2.chaintorrent.example/v1".to_owned()),
                    },
                ),
                build_validated_https_endpoint_url(
                    ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                        setting: Some(SettingIdentifier::ChainRpcEndpoints),
                        raw_url: Some("https://rpc-3.chaintorrent.example/v1".to_owned()),
                    },
                ),
            ]
        }),
    }
}

/// Builds a validated [`ValidatedRpcEndpointList`] via [`ValidatedRpcEndpointList::try_new`].
#[must_use]
pub fn build_validated_rpc_endpoint_list(
    overrides: ValidatedRpcEndpointListConstructorParamsOverrides,
) -> ValidatedRpcEndpointList {
    ValidatedRpcEndpointList::try_new(build_validated_rpc_endpoint_list_constructor_params(
        overrides,
    ))
    .expect("built ValidatedRpcEndpointListConstructorParams satisfy 3..=16 quorum RPC bounds")
}

/// Optional field overrides for [`build_validated_tracker_url_list_constructor_params`] and [`build_validated_tracker_url_list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedTrackerUrlListConstructorParamsOverrides {
    /// Optional replacement tracker URL list.
    pub urls: Option<Vec<ValidatedHttpsEndpointUrl>>,
}

/// Builds a valid [`ValidatedTrackerUrlListConstructorParams`].
#[must_use]
pub fn build_validated_tracker_url_list_constructor_params(
    overrides: ValidatedTrackerUrlListConstructorParamsOverrides,
) -> ValidatedTrackerUrlListConstructorParams {
    ValidatedTrackerUrlListConstructorParams {
        urls: overrides.urls.unwrap_or_else(|| {
            vec![build_validated_https_endpoint_url(
                ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                    setting: Some(SettingIdentifier::DiscoveryTrackerUrls),
                    raw_url: Some("https://tracker-1.chaintorrent.example/announce".to_owned()),
                },
            )]
        }),
    }
}

/// Optional field overrides for [`build_single_tracker_url_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SingleTrackerUrlParamsOverrides {
    /// Optional replacement single tracker URL.
    pub url: Option<ValidatedHttpsEndpointUrl>,
}

/// Builds a valid [`SingleTrackerUrlParams`].
#[must_use]
pub fn build_single_tracker_url_params(
    overrides: SingleTrackerUrlParamsOverrides,
) -> SingleTrackerUrlParams {
    SingleTrackerUrlParams {
        url: overrides.url.unwrap_or_else(|| {
            build_validated_https_endpoint_url(
                ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                    setting: Some(SettingIdentifier::DiscoveryTrackerUrls),
                    raw_url: Some("https://tracker-1.chaintorrent.example/announce".to_owned()),
                },
            )
        }),
    }
}

/// Builds a validated [`ValidatedTrackerUrlList`] via [`ValidatedTrackerUrlList::try_new`].
#[must_use]
pub fn build_validated_tracker_url_list(
    overrides: ValidatedTrackerUrlListConstructorParamsOverrides,
) -> ValidatedTrackerUrlList {
    ValidatedTrackerUrlList::try_new(build_validated_tracker_url_list_constructor_params(
        overrides,
    ))
    .expect("built ValidatedTrackerUrlListConstructorParams satisfy 0..=32 distinct URL bounds")
}

/// Optional field overrides for [`build_validated_schedule_window_list_constructor_params`] and [`build_validated_schedule_window_list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedScheduleWindowListConstructorParamsOverrides {
    /// Optional replacement seeding schedule window list.
    pub windows: Option<Vec<SeedingScheduleWindow>>,
}

/// Builds a valid [`ValidatedScheduleWindowListConstructorParams`].
#[must_use]
pub fn build_validated_schedule_window_list_constructor_params(
    overrides: ValidatedScheduleWindowListConstructorParamsOverrides,
) -> ValidatedScheduleWindowListConstructorParams {
    ValidatedScheduleWindowListConstructorParams {
        windows: overrides.windows.unwrap_or_else(|| {
            vec![build_seeding_schedule_window(
                SeedingScheduleWindowConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_single_schedule_window_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SingleScheduleWindowParamsOverrides {
    /// Optional replacement single schedule window.
    pub window: Option<SeedingScheduleWindow>,
}

/// Builds a valid [`SingleScheduleWindowParams`].
#[must_use]
pub fn build_single_schedule_window_params(
    overrides: SingleScheduleWindowParamsOverrides,
) -> SingleScheduleWindowParams {
    SingleScheduleWindowParams {
        window:
            overrides.window.unwrap_or_else(|| {
                build_seeding_schedule_window(
                    SeedingScheduleWindowConstructorParamsOverrides::default(),
                )
            }),
    }
}

/// Builds a validated [`ValidatedScheduleWindowList`] via [`ValidatedScheduleWindowList::try_new`].
#[must_use]
pub fn build_validated_schedule_window_list(
    overrides: ValidatedScheduleWindowListConstructorParamsOverrides,
) -> ValidatedScheduleWindowList {
    ValidatedScheduleWindowList::try_new(build_validated_schedule_window_list_constructor_params(
        overrides,
    ))
    .expect("built ValidatedScheduleWindowListConstructorParams satisfy sorted non-overlapping schedule bounds")
}

/// Optional field overrides for [`build_validated_explicit_firewall_port_range_constructor_params`] and [`build_validated_explicit_firewall_port_range`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatedExplicitFirewallPortRangeConstructorParamsOverrides {
    /// Optional replacement inclusive start port.
    pub start_port: Option<SettingsLoopbackPort>,
    /// Optional replacement inclusive end port.
    pub end_port: Option<SettingsLoopbackPort>,
}

/// Builds a valid [`ValidatedExplicitFirewallPortRangeConstructorParams`].
#[must_use]
pub fn build_validated_explicit_firewall_port_range_constructor_params(
    overrides: ValidatedExplicitFirewallPortRangeConstructorParamsOverrides,
) -> ValidatedExplicitFirewallPortRangeConstructorParams {
    let start_port = overrides.start_port.unwrap_or_else(|| {
        build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
            port: Some(41_000),
        })
    });
    let end_port = overrides.end_port.unwrap_or_else(|| {
        build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
            port: Some(41_015),
        })
    });
    ValidatedExplicitFirewallPortRangeConstructorParams {
        start_port,
        end_port,
    }
}

/// Optional field overrides for [`build_single_firewall_port_range_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SingleFirewallPortRangeParamsOverrides {
    /// Optional replacement single unprivileged listening port.
    pub port: Option<SettingsLoopbackPort>,
}

/// Builds a valid [`SingleFirewallPortRangeParams`].
#[must_use]
pub fn build_single_firewall_port_range_params(
    overrides: SingleFirewallPortRangeParamsOverrides,
) -> SingleFirewallPortRangeParams {
    SingleFirewallPortRangeParams {
        port: overrides.port.unwrap_or_else(|| {
            build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
                port: Some(41_000),
            })
        }),
    }
}

/// Builds a validated [`ValidatedExplicitFirewallPortRange`] via [`ValidatedExplicitFirewallPortRange::try_new`].
#[must_use]
pub fn build_validated_explicit_firewall_port_range(
    overrides: ValidatedExplicitFirewallPortRangeConstructorParamsOverrides,
) -> ValidatedExplicitFirewallPortRange {
    ValidatedExplicitFirewallPortRange::try_new(
        build_validated_explicit_firewall_port_range_constructor_params(overrides),
    )
    .expect("built ValidatedExplicitFirewallPortRangeConstructorParams satisfy 1..=64 port span")
}

/// Optional field overrides for [`build_validated_object_seeding_entry_constructor_params`] and [`build_validated_object_seeding_entry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatedObjectSeedingEntryConstructorParamsOverrides {
    /// Optional replacement holding obligation class.
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional replacement seeding directive.
    pub directive: Option<ObjectSeedingDirective>,
}

/// Builds a valid [`ValidatedObjectSeedingEntryConstructorParams`].
#[must_use]
pub fn build_validated_object_seeding_entry_constructor_params(
    overrides: ValidatedObjectSeedingEntryConstructorParamsOverrides,
) -> ValidatedObjectSeedingEntryConstructorParams {
    ValidatedObjectSeedingEntryConstructorParams {
        holding_kind: overrides
            .holding_kind
            .unwrap_or(SeedHostHoldingKind::Obligated),
        directive: overrides.directive.unwrap_or(ObjectSeedingDirective::Seed),
    }
}

/// Optional field overrides for [`build_validated_object_seeding_entry_spec_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatedObjectSeedingEntrySpecParamsOverrides {
    /// Optional replacement validated object seeding spec.
    pub spec: Option<ValidatedObjectSeedingSpec>,
}

/// Builds a valid [`ValidatedObjectSeedingEntrySpecParams`].
#[must_use]
pub fn build_validated_object_seeding_entry_spec_params(
    overrides: ValidatedObjectSeedingEntrySpecParamsOverrides,
) -> ValidatedObjectSeedingEntrySpecParams {
    ValidatedObjectSeedingEntrySpecParams {
        spec: overrides
            .spec
            .unwrap_or(ValidatedObjectSeedingSpec::ObligatedSeed),
    }
}

/// Builds a validated [`ValidatedObjectSeedingEntry`] via [`ValidatedObjectSeedingEntry::try_new`].
#[must_use]
pub fn build_validated_object_seeding_entry(
    overrides: ValidatedObjectSeedingEntryConstructorParamsOverrides,
) -> ValidatedObjectSeedingEntry {
    ValidatedObjectSeedingEntry::try_new(build_validated_object_seeding_entry_constructor_params(
        overrides,
    ))
    .expect(
        "built ValidatedObjectSeedingEntryConstructorParams satisfy obligated-holding protection",
    )
}

/// Optional field overrides for [`build_validated_per_object_seeding_policy_constructor_params`] and [`build_validated_per_object_seeding_policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedPerObjectSeedingPolicyConstructorParamsOverrides {
    /// Optional replacement default seeding directive.
    pub default_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement per-root override map.
    pub overrides: Option<BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], ValidatedObjectSeedingEntry>>,
}

/// Builds a valid [`ValidatedPerObjectSeedingPolicyConstructorParams`].
#[must_use]
pub fn build_validated_per_object_seeding_policy_constructor_params(
    overrides: ValidatedPerObjectSeedingPolicyConstructorParamsOverrides,
) -> ValidatedPerObjectSeedingPolicyConstructorParams {
    let default_directive = overrides
        .default_directive
        .unwrap_or(ObjectSeedingDirective::Seed);
    let entry_overrides = overrides.overrides.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        map.insert(
            [0x31_u8; BYTES64_IDENTIFIER_BYTES],
            build_validated_object_seeding_entry(
                ValidatedObjectSeedingEntryConstructorParamsOverrides::default(),
            ),
        );
        map
    });
    ValidatedPerObjectSeedingPolicyConstructorParams {
        default_directive,
        overrides: entry_overrides,
    }
}

/// Optional field overrides for [`build_default_per_object_seeding_policy_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DefaultPerObjectSeedingPolicyParamsOverrides {
    /// Optional replacement default seeding directive.
    pub default_directive: Option<ObjectSeedingDirective>,
}

/// Builds a valid [`DefaultPerObjectSeedingPolicyParams`].
#[must_use]
pub fn build_default_per_object_seeding_policy_params(
    overrides: DefaultPerObjectSeedingPolicyParamsOverrides,
) -> DefaultPerObjectSeedingPolicyParams {
    DefaultPerObjectSeedingPolicyParams {
        default_directive: overrides
            .default_directive
            .unwrap_or(ObjectSeedingDirective::Seed),
    }
}

/// Builds a validated [`ValidatedPerObjectSeedingPolicy`] via [`ValidatedPerObjectSeedingPolicy::try_new`].
#[must_use]
pub fn build_validated_per_object_seeding_policy(
    overrides: ValidatedPerObjectSeedingPolicyConstructorParamsOverrides,
) -> ValidatedPerObjectSeedingPolicy {
    ValidatedPerObjectSeedingPolicy::try_new(
        build_validated_per_object_seeding_policy_constructor_params(overrides),
    )
    .expect("built ValidatedPerObjectSeedingPolicyConstructorParams satisfy non-zero root and count bounds")
}
