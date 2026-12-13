//! Closed identifier projections and boundary text/wire-code admissions for [`super`].

use super::interface::{
    CandidatePeerEndpointKind, CandidatePeerEndpointKindAdmissionReturn, CandidatePeerPolicy,
    CandidatePeerPolicyAdmissionReturn, DiscoverySourceId, DiscoverySourceIdAdmissionReturn,
    InternalAdmissionReturn, PeerIpReachability, PeerIpReachabilityAdmissionReturn, SwarmCodecKind,
    SwarmCodecKindAdmissionReturn, SwarmLocatorDomain, SwarmLocatorDomainAdmissionReturn,
    SwarmLocatorKind, SwarmLocatorKindAdmissionReturn, SwarmLocatorScope,
    SwarmLocatorScopeAdmissionReturn, SwarmLocatorsError,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SwarmLocatorDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(SwarmLocatorsError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: SwarmLocatorDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(SwarmLocatorsError::UnknownWireCode { domain, wire_code })
}

impl SwarmLocatorDomain {
    /// Complete ordered array of all eight closed [`SwarmLocatorDomain`] variants.
    pub const ALL: [Self; 8] = [
        Self::Domain,
        Self::CodecKind,
        Self::LocatorKind,
        Self::LocatorScope,
        Self::DiscoverySource,
        Self::CandidatePeerPolicy,
        Self::CandidatePeerEndpointKind,
        Self::PeerIpReachability,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::CodecKind => "codec_kind",
            Self::LocatorKind => "locator_kind",
            Self::LocatorScope => "locator_scope",
            Self::DiscoverySource => "discovery_source",
            Self::CandidatePeerPolicy => "candidate_peer_policy",
            Self::CandidatePeerEndpointKind => "candidate_peer_endpoint_kind",
            Self::PeerIpReachability => "peer_ip_reachability",
        }
    }

    /// Admits boundary text into its owning [`SwarmLocatorDomain`] variant.
    pub fn try_from_name(name: &str) -> SwarmLocatorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::CodecKind => 2_u8,
            Self::LocatorKind => 3_u8,
            Self::LocatorScope => 4_u8,
            Self::DiscoverySource => 5_u8,
            Self::CandidatePeerPolicy => 6_u8,
            Self::CandidatePeerEndpointKind => 7_u8,
            Self::PeerIpReachability => 8_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SwarmLocatorDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SwarmLocatorDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for SwarmLocatorDomain {
    type Error = SwarmLocatorsError;

    fn try_from(value: &str) -> SwarmLocatorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SwarmLocatorDomain {
    type Error = SwarmLocatorsError;

    fn try_from(value: u8) -> SwarmLocatorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SwarmCodecKind {
    /// Complete ordered array of all two closed [`SwarmCodecKind`] variants.
    pub const ALL: [Self; 2] = [Self::FieldFrame, Self::EvmAbi];

    /// Total canonical lowercase snake-case spelling for this codec kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FieldFrame => "field_frame",
            Self::EvmAbi => "evm_abi",
        }
    }

    /// Admits boundary text into its owning [`SwarmCodecKind`] variant.
    pub fn try_from_name(name: &str) -> SwarmCodecKindAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, SwarmLocatorDomain::CodecKind, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FieldFrame => 1_u8,
            Self::EvmAbi => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SwarmCodecKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SwarmCodecKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SwarmLocatorDomain::CodecKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SwarmCodecKind {
    type Error = SwarmLocatorsError;

    fn try_from(value: &str) -> SwarmCodecKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SwarmCodecKind {
    type Error = SwarmLocatorsError;

    fn try_from(value: u8) -> SwarmCodecKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SwarmLocatorKind {
    /// Complete ordered array of all two closed [`SwarmLocatorKind`] variants.
    pub const ALL: [Self; 2] = [Self::BitTorrentV1, Self::MerkleStreamNative];

    /// Total canonical lowercase snake-case spelling for this locator kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BitTorrentV1 => "bittorrent_v1",
            Self::MerkleStreamNative => "merkle_stream_native",
        }
    }

    /// Admits boundary text into its owning [`SwarmLocatorKind`] variant.
    pub fn try_from_name(name: &str) -> SwarmLocatorKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SwarmLocatorDomain::LocatorKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BitTorrentV1 => 1_u8,
            Self::MerkleStreamNative => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SwarmLocatorKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SwarmLocatorKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SwarmLocatorDomain::LocatorKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SwarmLocatorKind {
    type Error = SwarmLocatorsError;

    fn try_from(value: &str) -> SwarmLocatorKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SwarmLocatorKind {
    type Error = SwarmLocatorsError;

    fn try_from(value: u8) -> SwarmLocatorKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SwarmLocatorScope {
    /// Complete ordered array of all three closed [`SwarmLocatorScope`] variants.
    pub const ALL: [Self; 3] = [
        Self::RootOnly,
        Self::DeploymentCiphertext,
        Self::DeploymentSidecar,
    ];

    /// Total canonical lowercase snake-case spelling for this locator scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RootOnly => "root_only",
            Self::DeploymentCiphertext => "deployment_ciphertext",
            Self::DeploymentSidecar => "deployment_sidecar",
        }
    }

    /// Admits boundary text into its owning [`SwarmLocatorScope`] variant.
    pub fn try_from_name(name: &str) -> SwarmLocatorScopeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SwarmLocatorDomain::LocatorScope,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RootOnly => 1_u8,
            Self::DeploymentCiphertext => 2_u8,
            Self::DeploymentSidecar => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SwarmLocatorScope`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SwarmLocatorScopeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SwarmLocatorDomain::LocatorScope,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SwarmLocatorScope {
    type Error = SwarmLocatorsError;

    fn try_from(value: &str) -> SwarmLocatorScopeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SwarmLocatorScope {
    type Error = SwarmLocatorsError;

    fn try_from(value: u8) -> SwarmLocatorScopeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DiscoverySourceId {
    /// Complete ordered array of all five closed [`DiscoverySourceId`] variants.
    pub const ALL: [Self; 5] = [
        Self::Local,
        Self::Dht,
        Self::Pex,
        Self::Tracker,
        Self::SeederMap,
    ];

    /// Total canonical lowercase snake-case spelling for this discovery source.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Dht => "dht",
            Self::Pex => "pex",
            Self::Tracker => "tracker",
            Self::SeederMap => "seeder_map",
        }
    }

    /// Admits boundary text into its owning [`DiscoverySourceId`] variant.
    pub fn try_from_name(name: &str) -> DiscoverySourceIdAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SwarmLocatorDomain::DiscoverySource,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Local => 1_u8,
            Self::Dht => 2_u8,
            Self::Pex => 3_u8,
            Self::Tracker => 4_u8,
            Self::SeederMap => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`DiscoverySourceId`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> DiscoverySourceIdAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SwarmLocatorDomain::DiscoverySource,
            wire_code,
        )
    }
}

impl TryFrom<&str> for DiscoverySourceId {
    type Error = SwarmLocatorsError;

    fn try_from(value: &str) -> DiscoverySourceIdAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DiscoverySourceId {
    type Error = SwarmLocatorsError;

    fn try_from(value: u8) -> DiscoverySourceIdAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CandidatePeerPolicy {
    /// Complete ordered array of all three closed [`CandidatePeerPolicy`] variants.
    pub const ALL: [Self; 3] = [
        Self::ObservedUnfiltered,
        Self::LocalNetworkAdmitted,
        Self::GlobalUnicastAdmitted,
    ];

    /// Total canonical lowercase snake-case spelling for this candidate-peer policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ObservedUnfiltered => "observed_unfiltered",
            Self::LocalNetworkAdmitted => "local_network_admitted",
            Self::GlobalUnicastAdmitted => "global_unicast_admitted",
        }
    }

    /// Admits boundary text into its owning [`CandidatePeerPolicy`] variant.
    pub fn try_from_name(name: &str) -> CandidatePeerPolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SwarmLocatorDomain::CandidatePeerPolicy,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ObservedUnfiltered => 1_u8,
            Self::LocalNetworkAdmitted => 2_u8,
            Self::GlobalUnicastAdmitted => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CandidatePeerPolicy`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CandidatePeerPolicyAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SwarmLocatorDomain::CandidatePeerPolicy,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CandidatePeerPolicy {
    type Error = SwarmLocatorsError;

    fn try_from(value: &str) -> CandidatePeerPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CandidatePeerPolicy {
    type Error = SwarmLocatorsError;

    fn try_from(value: u8) -> CandidatePeerPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CandidatePeerEndpointKind {
    /// Complete ordered array of all three closed [`CandidatePeerEndpointKind`] variants.
    pub const ALL: [Self; 3] = [Self::Ipv4, Self::Ipv6, Self::OverlayRelay];

    /// Total canonical lowercase snake-case spelling for this endpoint kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::OverlayRelay => "overlay_relay",
        }
    }

    /// Admits boundary text into its owning [`CandidatePeerEndpointKind`] variant.
    pub fn try_from_name(name: &str) -> CandidatePeerEndpointKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SwarmLocatorDomain::CandidatePeerEndpointKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Ipv4 => 1_u8,
            Self::Ipv6 => 2_u8,
            Self::OverlayRelay => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CandidatePeerEndpointKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CandidatePeerEndpointKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SwarmLocatorDomain::CandidatePeerEndpointKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CandidatePeerEndpointKind {
    type Error = SwarmLocatorsError;

    fn try_from(value: &str) -> CandidatePeerEndpointKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CandidatePeerEndpointKind {
    type Error = SwarmLocatorsError;

    fn try_from(value: u8) -> CandidatePeerEndpointKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PeerIpReachability {
    /// Complete ordered array of all four closed [`PeerIpReachability`] variants.
    pub const ALL: [Self; 4] = [
        Self::GlobalUnicast,
        Self::PrivateOrLan,
        Self::Loopback,
        Self::Bogon,
    ];

    /// Total canonical lowercase snake-case spelling for this IP reachability class.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::GlobalUnicast => "global_unicast",
            Self::PrivateOrLan => "private_or_lan",
            Self::Loopback => "loopback",
            Self::Bogon => "bogon",
        }
    }

    /// Admits boundary text into its owning [`PeerIpReachability`] variant.
    pub fn try_from_name(name: &str) -> PeerIpReachabilityAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SwarmLocatorDomain::PeerIpReachability,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::GlobalUnicast => 1_u8,
            Self::PrivateOrLan => 2_u8,
            Self::Loopback => 3_u8,
            Self::Bogon => 4_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`PeerIpReachability`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> PeerIpReachabilityAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SwarmLocatorDomain::PeerIpReachability,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PeerIpReachability {
    type Error = SwarmLocatorsError;

    fn try_from(value: &str) -> PeerIpReachabilityAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PeerIpReachability {
    type Error = SwarmLocatorsError;

    fn try_from(value: u8) -> PeerIpReachabilityAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
