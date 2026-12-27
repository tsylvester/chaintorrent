//! Canonical `ALL` ordering slices, `name()` spellings, and `Display` implementations for
//! [`SeederMapDiscoveryErrorKind`], [`SeederMapDiscoveryRecoveryAction`], and
//! [`SeederMapLocatorHintRejectReason`].

use std::fmt::{Display, Formatter};

use super::interface::{
    SeederMapDiscoveryErrorKind, SeederMapDiscoveryRecoveryAction, SeederMapLocatorHintRejectReason,
};

impl SeederMapDiscoveryErrorKind {
    /// Complete ordered array of all six [`SeederMapDiscoveryErrorKind`] variants in ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::DeploymentLocatorQuery,
        Self::SettlementTierFloor,
        Self::MalformedLocatorHint,
        Self::CallDeadlineExpired,
        Self::InnerChain,
        Self::InnerClock,
    ];

    /// Returns the canonical lowercase snake-case spelling for this error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentLocatorQuery => "deployment_locator_query",
            Self::SettlementTierFloor => "settlement_tier_floor",
            Self::MalformedLocatorHint => "malformed_locator_hint",
            Self::CallDeadlineExpired => "call_deadline_expired",
            Self::InnerChain => "inner_chain",
            Self::InnerClock => "inner_clock",
        }
    }
}

impl Display for SeederMapDiscoveryErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl SeederMapDiscoveryRecoveryAction {
    /// Complete ordered array of all five [`SeederMapDiscoveryRecoveryAction`] variants in ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::InspectQueryAndDeclaration,
        Self::AwaitMinimumSettlementTier,
        Self::RetryWithinDeadlineBudget,
        Self::FollowChainQuorumGuidance,
        Self::InspectClockAuthorityScope,
    ];

    /// Returns the canonical lowercase snake-case spelling for this safe recovery action (`XA-04@v4`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InspectQueryAndDeclaration => "inspect_query_and_declaration",
            Self::AwaitMinimumSettlementTier => "await_minimum_settlement_tier",
            Self::RetryWithinDeadlineBudget => "retry_within_deadline_budget",
            Self::FollowChainQuorumGuidance => "follow_chain_quorum_guidance",
            Self::InspectClockAuthorityScope => "inspect_clock_authority_scope",
        }
    }
}

impl Display for SeederMapDiscoveryRecoveryAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl SeederMapLocatorHintRejectReason {
    /// Complete ordered array of all four [`SeederMapLocatorHintRejectReason`] variants in ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::NonDeploymentScopedLocator,
        Self::UnsupportedEndpointKind,
        Self::InvalidLocatorEncoding,
        Self::ExceedsCandidateLimit,
    ];

    /// Returns the canonical lowercase snake-case spelling for this locator-hint rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NonDeploymentScopedLocator => "non_deployment_scoped_locator",
            Self::UnsupportedEndpointKind => "unsupported_endpoint_kind",
            Self::InvalidLocatorEncoding => "invalid_locator_encoding",
            Self::ExceedsCandidateLimit => "exceeds_candidate_limit",
        }
    }
}

impl Display for SeederMapLocatorHintRejectReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
