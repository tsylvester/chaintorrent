//! Closed-set `ALL` arrays, canonical `name` spellings, mode projections, and keys-only `Debug` for [`ClaimVerifierPortContractDeps`] in [`super`].

use std::fmt::{Debug, Formatter};

use super::interface::{ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierSubstituteServiceMode};
use super::interface_contract::{
    ClaimVerifierPortContractDeps, ClaimVerifierPortContractSection,
    ClaimVerifierPortLifecycleOutcome,
};

impl ClaimVerifierOuterEdgeRefusalKind {
    /// Complete closed outer-edge refusal set in declared, strictly ascending [`Ord`] order (`XA-11`).
    pub const ALL: [Self; 4] = [
        Self::TransportTimeout,
        Self::EndpointUnavailable,
        Self::RateLimited,
        Self::TlsHandshakeRefused,
    ];

    /// Total lowercase snake-case canonical spelling for this outer-edge refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TransportTimeout => "transport_timeout",
            Self::EndpointUnavailable => "endpoint_unavailable",
            Self::RateLimited => "rate_limited",
            Self::TlsHandshakeRefused => "tls_handshake_refused",
        }
    }
}

impl ClaimVerifierSubstituteServiceMode {
    /// Complete closed substitute service-mode set in declared, strictly ascending [`Ord`] order (`XA-11`).
    pub const ALL: [Self; 5] = [
        Self::Healthy,
        Self::TransportTimeout,
        Self::EndpointUnavailable,
        Self::RateLimited,
        Self::TlsHandshakeRefused,
    ];

    /// Total lowercase snake-case canonical spelling for this substitute service mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::TransportTimeout => "transport_timeout",
            Self::EndpointUnavailable => "endpoint_unavailable",
            Self::RateLimited => "rate_limited",
            Self::TlsHandshakeRefused => "tls_handshake_refused",
        }
    }

    /// Projects non-healthy service modes to their [`ClaimVerifierOuterEdgeRefusalKind`] (`None` for [`Self::Healthy`]).
    #[must_use]
    pub const fn outer_edge_refusal(self) -> Option<ClaimVerifierOuterEdgeRefusalKind> {
        match self {
            Self::Healthy => None,
            Self::TransportTimeout => Some(ClaimVerifierOuterEdgeRefusalKind::TransportTimeout),
            Self::EndpointUnavailable => {
                Some(ClaimVerifierOuterEdgeRefusalKind::EndpointUnavailable)
            }
            Self::RateLimited => Some(ClaimVerifierOuterEdgeRefusalKind::RateLimited),
            Self::TlsHandshakeRefused => {
                Some(ClaimVerifierOuterEdgeRefusalKind::TlsHandshakeRefused)
            }
        }
    }

    /// Bijectively lifts a [`ClaimVerifierOuterEdgeRefusalKind`] into the corresponding non-healthy service mode.
    #[must_use]
    pub const fn from_outer_edge_refusal(refusal: ClaimVerifierOuterEdgeRefusalKind) -> Self {
        match refusal {
            ClaimVerifierOuterEdgeRefusalKind::TransportTimeout => Self::TransportTimeout,
            ClaimVerifierOuterEdgeRefusalKind::EndpointUnavailable => Self::EndpointUnavailable,
            ClaimVerifierOuterEdgeRefusalKind::RateLimited => Self::RateLimited,
            ClaimVerifierOuterEdgeRefusalKind::TlsHandshakeRefused => Self::TlsHandshakeRefused,
        }
    }
}

impl ClaimVerifierPortContractSection {
    /// Complete closed port-contract section set in declared, strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::ConsumerContract,
        Self::KeyQuery,
        Self::RoundTrip,
        Self::KeyLifecycle,
        Self::OuterEdgeRefusal,
    ];

    /// Total lowercase snake-case canonical spelling for this port-contract section.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConsumerContract => "consumer_contract",
            Self::KeyQuery => "key_query",
            Self::RoundTrip => "round_trip",
            Self::KeyLifecycle => "key_lifecycle",
            Self::OuterEdgeRefusal => "outer_edge_refusal",
        }
    }
}

impl ClaimVerifierPortLifecycleOutcome {
    /// Complete closed key-lifecycle outcome set in declared, strictly ascending [`Ord`] order (`PC-07`).
    pub const ALL: [Self; 2] = [Self::Admitted, Self::RefusedValue];

    /// Total lowercase snake-case canonical spelling for this lifecycle outcome.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::RefusedValue => "refused_value",
        }
    }
}

impl Debug for ClaimVerifierPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let refusal_keys: Vec<ClaimVerifierOuterEdgeRefusalKind> =
            self.outer_edge_refusal_deps.keys().copied().collect();
        f.debug_struct("ClaimVerifierPortContractDeps")
            .field("call_deps", &self.call_deps)
            .field("outer_edge_refusal_deps", &refusal_keys)
            .finish()
    }
}
