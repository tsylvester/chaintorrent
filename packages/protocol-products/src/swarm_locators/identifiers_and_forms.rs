//! Closed identifier projections and boundary text/wire-code admissions for [`super`].

use super::interface::{
    CandidatePeerEndpointKind, CandidatePeerEndpointKindAdmissionReturn, CandidatePeerPolicy,
    CandidatePeerPolicyAdmissionReturn, DiscoverySourceId, DiscoverySourceIdAdmissionReturn,
    InternalAdmissionReturn, PeerIpReachability, PeerIpReachabilityAdmissionReturn, SwarmCodecKind,
    SwarmCodecKindAdmissionReturn, SwarmLocatorDomain, SwarmLocatorDomainAdmissionReturn,
    SwarmLocatorEncodingVersion, SwarmLocatorEncodingVersionAdmissionReturn, SwarmLocatorKind,
    SwarmLocatorKindAdmissionReturn, SwarmLocatorScope, SwarmLocatorScopeAdmissionReturn,
    SwarmLocatorsError,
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

macro_rules! impl_closed_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = SwarmLocatorsError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SwarmLocatorsError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl SwarmLocatorDomain {
    /// Complete ordered array of all nine closed [`SwarmLocatorDomain`] variants.
    pub const ALL: [Self; 9] = [
        Self::Domain,
        Self::EncodingVersion,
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
            Self::EncodingVersion => "encoding_version",
            Self::CodecKind => "codec_kind",
            Self::LocatorKind => "locator_kind",
            Self::LocatorScope => "locator_scope",
            Self::DiscoverySource => "discovery_source",
            Self::CandidatePeerPolicy => "candidate_peer_policy",
            Self::CandidatePeerEndpointKind => "candidate_peer_endpoint_kind",
            Self::PeerIpReachability => "peer_ip_reachability",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::EncodingVersion => 2_u8,
            Self::CodecKind => 3_u8,
            Self::LocatorKind => 4_u8,
            Self::LocatorScope => 5_u8,
            Self::DiscoverySource => 6_u8,
            Self::CandidatePeerPolicy => 7_u8,
            Self::CandidatePeerEndpointKind => 8_u8,
            Self::PeerIpReachability => 9_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    SwarmLocatorDomain,
    SwarmLocatorDomainAdmissionReturn,
    SwarmLocatorDomain::Domain
);

impl SwarmLocatorEncodingVersion {
    /// Complete ordered array of all closed [`SwarmLocatorEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    SwarmLocatorEncodingVersion,
    SwarmLocatorEncodingVersionAdmissionReturn,
    SwarmLocatorDomain::EncodingVersion
);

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

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FieldFrame => 1_u8,
            Self::EvmAbi => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    SwarmCodecKind,
    SwarmCodecKindAdmissionReturn,
    SwarmLocatorDomain::CodecKind
);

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

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BitTorrentV1 => 1_u8,
            Self::MerkleStreamNative => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    SwarmLocatorKind,
    SwarmLocatorKindAdmissionReturn,
    SwarmLocatorDomain::LocatorKind
);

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

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RootOnly => 1_u8,
            Self::DeploymentCiphertext => 2_u8,
            Self::DeploymentSidecar => 3_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    SwarmLocatorScope,
    SwarmLocatorScopeAdmissionReturn,
    SwarmLocatorDomain::LocatorScope
);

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
}

impl_closed_identifier_admissions!(
    DiscoverySourceId,
    DiscoverySourceIdAdmissionReturn,
    SwarmLocatorDomain::DiscoverySource
);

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

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ObservedUnfiltered => 1_u8,
            Self::LocalNetworkAdmitted => 2_u8,
            Self::GlobalUnicastAdmitted => 3_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    CandidatePeerPolicy,
    CandidatePeerPolicyAdmissionReturn,
    SwarmLocatorDomain::CandidatePeerPolicy
);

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

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Ipv4 => 1_u8,
            Self::Ipv6 => 2_u8,
            Self::OverlayRelay => 3_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    CandidatePeerEndpointKind,
    CandidatePeerEndpointKindAdmissionReturn,
    SwarmLocatorDomain::CandidatePeerEndpointKind
);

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
}

impl_closed_identifier_admissions!(
    PeerIpReachability,
    PeerIpReachabilityAdmissionReturn,
    SwarmLocatorDomain::PeerIpReachability
);
