//! Reusable `test-support` [`DiscoveryPortParamsOverrides`] and [`build_discovery_port_params`] builder for [`super`].

use crate::declaration::{
    DiscoveryStagePlanParams, DiscoveryStagePlanParamsOverrides, build_discovery_stage_plan_params,
};

use super::interface::DiscoveryPortParams;

/// Optional field overrides for [`build_discovery_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryPortParamsOverrides {
    /// Optional override for [`DiscoveryPortParams::plan_params`].
    pub plan_params: Option<DiscoveryStagePlanParams>,
}

/// Builds valid [`DiscoveryPortParams`], defaulting `plan_params` via [`build_discovery_stage_plan_params`].
///
/// # Examples
///
/// ```
/// // Covers: SW-02
/// // Contract: build_discovery_port_params constructs valid multi-source DiscoveryPortParams defaults and applies explicit plan_params overrides verbatim.
/// // Arrange: default DiscoveryPortParamsOverrides and an explicit Local-plus-Pex LocalNetwork DiscoveryStagePlanParams override.
/// // Act: invoke build_discovery_port_params with Default::default() and with the custom plan_params override.
/// // Assert: default params configure {Dht, Tracker, SeederMap} with GlobalUnicast and 256 per-source ceiling, while overridden params preserve {Local, Pex}, LocalNetwork, EvmAbi, and 24 per-source ceiling.
/// use std::collections::BTreeSet;
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryStagePlanParamsOverrides,
///     MAX_CANDIDATES_PER_SOURCE_LIMIT, build_discovery_stage_plan_params,
/// };
/// use discovery_port::port::{DiscoveryPortParamsOverrides, build_discovery_port_params};
/// use protocol_products::swarm_locators::SwarmCodecKind;
///
/// // Arrange
/// let custom_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
///     configured_sources: Some(BTreeSet::from([
///         DiscoveryIdentifier::Local,
///         DiscoveryIdentifier::Pex,
///     ])),
///     admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
///     output_codec_kind: Some(SwarmCodecKind::EvmAbi),
///     max_candidates_per_source: Some(24),
///     ..DiscoveryStagePlanParamsOverrides::default()
/// });
///
/// // Act
/// let default_params = build_discovery_port_params(DiscoveryPortParamsOverrides::default());
/// let overridden_params = build_discovery_port_params(DiscoveryPortParamsOverrides {
///     plan_params: Some(custom_plan),
/// });
///
/// // Assert
/// assert_eq!(
///     default_params.plan_params.configured_sources(),
///     &BTreeSet::from([
///         DiscoveryIdentifier::Dht,
///         DiscoveryIdentifier::Tracker,
///         DiscoveryIdentifier::SeederMap,
///     ])
/// );
/// assert_eq!(
///     default_params.plan_params.admitted_peer_policy(),
///     DiscoveryAdmittedPeerPolicy::GlobalUnicast
/// );
/// assert_eq!(
///     default_params.plan_params.max_candidates_per_source(),
///     MAX_CANDIDATES_PER_SOURCE_LIMIT
/// );
/// assert_eq!(
///     overridden_params.plan_params.configured_sources(),
///     &BTreeSet::from([DiscoveryIdentifier::Local, DiscoveryIdentifier::Pex])
/// );
/// assert_eq!(
///     overridden_params.plan_params.admitted_peer_policy(),
///     DiscoveryAdmittedPeerPolicy::LocalNetwork
/// );
/// assert_eq!(
///     overridden_params.plan_params.output_codec_kind(),
///     SwarmCodecKind::EvmAbi
/// );
/// assert_eq!(overridden_params.plan_params.max_candidates_per_source(), 24);
/// ```
#[must_use]
pub fn build_discovery_port_params(overrides: DiscoveryPortParamsOverrides) -> DiscoveryPortParams {
    DiscoveryPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default())
        }),
    }
}
