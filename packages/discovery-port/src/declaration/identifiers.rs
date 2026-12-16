//! Closed identifier `ALL` slices, canonical spellings, nonzero `u8` wire codes, boundary admissions, and source/policy projections for [`super`].

use protocol_products::swarm_locators::{CandidatePeerPolicy, DiscoverySourceId};

use super::interface::{
    DiscoveryAdmittedPeerPolicy, DiscoveryAdmittedPeerPolicyAdmissionReturn,
    DiscoveryCrashRepetition, DiscoveryCrashRepetitionAdmissionReturn, DiscoveryDeclarationDomain,
    DiscoveryDeclarationDomainAdmissionReturn, DiscoveryDeclarationError, DiscoveryEffectPosture,
    DiscoveryEffectPostureAdmissionReturn, DiscoveryIdentifier, DiscoveryIdentifierAdmissionReturn,
    DiscoveryInputSlot, DiscoveryInputSlotAdmissionReturn, DiscoveryOutputSlot,
    DiscoveryOutputSlotAdmissionReturn,
};

macro_rules! impl_closed_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text matching one variant in `Self::ALL` or fails closed with [`DiscoveryDeclarationError::UnknownIdentifierName`].
            pub fn try_from_name(name: &str) -> $ret {
                for variant in Self::ALL {
                    if variant.name() == name {
                        return Ok(variant);
                    }
                }
                Err(DiscoveryDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Admits a nonzero boundary `u8` wire code matching one variant in `Self::ALL` or fails closed with [`DiscoveryDeclarationError::UnknownWireCode`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                for variant in Self::ALL {
                    if variant.wire_code() == wire_code {
                        return Ok(variant);
                    }
                }
                Err(DiscoveryDeclarationError::UnknownWireCode {
                    domain: $domain,
                    wire_code,
                })
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = DiscoveryDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = DiscoveryDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl DiscoveryDeclarationDomain {
    /// Complete ordered array of all seven closed [`DiscoveryDeclarationDomain`] variants.
    pub const ALL: [Self; 7] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::AdmittedPeerPolicy,
        Self::InputSlot,
        Self::OutputSlot,
        Self::EffectPosture,
        Self::CrashRepetition,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "member_identifier",
            Self::AdmittedPeerPolicy => "admitted_peer_policy",
            Self::InputSlot => "input_slot",
            Self::OutputSlot => "output_slot",
            Self::EffectPosture => "effect_posture",
            Self::CrashRepetition => "crash_repetition",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::MemberIdentifier => 2_u8,
            Self::AdmittedPeerPolicy => 3_u8,
            Self::InputSlot => 4_u8,
            Self::OutputSlot => 5_u8,
            Self::EffectPosture => 6_u8,
            Self::CrashRepetition => 7_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    DiscoveryDeclarationDomain,
    DiscoveryDeclarationDomainAdmissionReturn,
    DiscoveryDeclarationDomain::Domain
);

impl DiscoveryIdentifier {
    /// Complete ordered array of all five closed [`DiscoveryIdentifier`] variants.
    pub const ALL: [Self; 5] = [
        Self::Local,
        Self::Dht,
        Self::Pex,
        Self::Tracker,
        Self::SeederMap,
    ];

    /// Total canonical lowercase snake-case spelling for this discovery member identifier.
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

    /// Maps this member identifier onto its bijectively paired [`DiscoverySourceId`].
    #[must_use]
    pub const fn source_id(self) -> DiscoverySourceId {
        match self {
            Self::Local => DiscoverySourceId::Local,
            Self::Dht => DiscoverySourceId::Dht,
            Self::Pex => DiscoverySourceId::Pex,
            Self::Tracker => DiscoverySourceId::Tracker,
            Self::SeederMap => DiscoverySourceId::SeederMap,
        }
    }

    /// Maps a [`DiscoverySourceId`] onto its bijectively paired [`DiscoveryIdentifier`].
    #[must_use]
    pub const fn from_source_id(source_id: DiscoverySourceId) -> Self {
        match source_id {
            DiscoverySourceId::Local => Self::Local,
            DiscoverySourceId::Dht => Self::Dht,
            DiscoverySourceId::Pex => Self::Pex,
            DiscoverySourceId::Tracker => Self::Tracker,
            DiscoverySourceId::SeederMap => Self::SeederMap,
        }
    }
}

impl_closed_identifier_admissions!(
    DiscoveryIdentifier,
    DiscoveryIdentifierAdmissionReturn,
    DiscoveryDeclarationDomain::MemberIdentifier
);

impl DiscoveryAdmittedPeerPolicy {
    /// Complete ordered array of all two closed [`DiscoveryAdmittedPeerPolicy`] variants.
    pub const ALL: [Self; 2] = [Self::LocalNetwork, Self::GlobalUnicast];

    /// Total canonical lowercase snake-case spelling for this admitted peer policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalNetwork => "local_network_admitted",
            Self::GlobalUnicast => "global_unicast_admitted",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LocalNetwork => 1_u8,
            Self::GlobalUnicast => 2_u8,
        }
    }

    /// Projects this stage-admitted policy onto [`CandidatePeerPolicy`] (structurally excluding `ObservedUnfiltered`).
    #[must_use]
    pub const fn to_candidate_peer_policy(self) -> CandidatePeerPolicy {
        match self {
            Self::LocalNetwork => CandidatePeerPolicy::LocalNetworkAdmitted,
            Self::GlobalUnicast => CandidatePeerPolicy::GlobalUnicastAdmitted,
        }
    }
}

impl_closed_identifier_admissions!(
    DiscoveryAdmittedPeerPolicy,
    DiscoveryAdmittedPeerPolicyAdmissionReturn,
    DiscoveryDeclarationDomain::AdmittedPeerPolicy
);

impl DiscoveryInputSlot {
    /// Complete ordered array of all closed [`DiscoveryInputSlot`] variants.
    pub const ALL: [Self; 1] = [Self::LocatorQuery];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocatorQuery => "locator_query",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LocatorQuery => 1_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    DiscoveryInputSlot,
    DiscoveryInputSlotAdmissionReturn,
    DiscoveryDeclarationDomain::InputSlot
);

impl DiscoveryOutputSlot {
    /// Complete ordered array of all closed [`DiscoveryOutputSlot`] variants.
    pub const ALL: [Self; 1] = [Self::CandidatePeerSet];

    /// Total canonical lowercase snake-case spelling for this output slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CandidatePeerSet => "candidate_peer_set",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CandidatePeerSet => 1_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    DiscoveryOutputSlot,
    DiscoveryOutputSlotAdmissionReturn,
    DiscoveryDeclarationDomain::OutputSlot
);

impl DiscoveryEffectPosture {
    /// Complete ordered array of all closed [`DiscoveryEffectPosture`] variants.
    pub const ALL: [Self; 1] = [Self::ReadOnlyNonIrreversible];

    /// Total canonical lowercase snake-case spelling for this effect posture.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReadOnlyNonIrreversible => "read_only_non_irreversible",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReadOnlyNonIrreversible => 1_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    DiscoveryEffectPosture,
    DiscoveryEffectPostureAdmissionReturn,
    DiscoveryDeclarationDomain::EffectPosture
);

impl DiscoveryCrashRepetition {
    /// Complete ordered array of all closed [`DiscoveryCrashRepetition`] variants.
    pub const ALL: [Self; 1] = [Self::SafeIdempotentRetry];

    /// Total canonical lowercase snake-case spelling for this crash-repetition posture.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SafeIdempotentRetry => "safe_idempotent_retry",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SafeIdempotentRetry => 1_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    DiscoveryCrashRepetition,
    DiscoveryCrashRepetitionAdmissionReturn,
    DiscoveryDeclarationDomain::CrashRepetition
);
