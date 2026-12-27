//! Public closed-set identifiers, constructor parameter structs, and pointer-sized
//! [`SeederMapDiscoveryError`] surface for [`super`].

use chain_port::declaration::ChainOperation;
use chain_port::error::ChainError;
use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;

/// Closed-set failure classification for Layer-2 `seeder_map` discovery errors (`SW-02@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeederMapDiscoveryErrorKind {
    /// On-chain `Deployment.locators` query was refused locally.
    DeploymentLocatorQuery,
    /// Observed chain read did not meet the configured minimum settlement-tier floor.
    SettlementTierFloor,
    /// Query or returned locator hint was malformed, non-deployment-scoped, or exceeded limits.
    MalformedLocatorHint,
    /// Read-only `seeder_map` call exceeded its configured operational deadline budget.
    CallDeadlineExpired,
    /// Inner `chain-port` call returned a [`ChainError`].
    InnerChain,
    /// Inner `clock-port` call returned a [`ClockError`].
    InnerClock,
}

/// Closed-set safe recovery action projected from [`SeederMapDiscoveryError`] (`XA-04@v4`).
///
/// Structurally excludes any bypass of `2-of-3` quorum verification, settlement-tier floors,
/// or deployment-scoped locator validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeederMapDiscoveryRecoveryAction {
    /// Inspect the locator query inputs and static `seeder_map` declaration compatibility.
    InspectQueryAndDeclaration,
    /// Wait for the deployment record to reach the configured minimum settlement tier.
    AwaitMinimumSettlementTier,
    /// Retry the read-only discovery call within the configured deadline and backoff budget.
    RetryWithinDeadlineBudget,
    /// Follow the inner `chain-port` `2-of-3` quorum and finality recovery guidance.
    FollowChainQuorumGuidance,
    /// Inspect the injected `clock-port` least-authority scope grants.
    InspectClockAuthorityScope,
}

/// Closed-set classification for malformed or non-deployment-scoped locator-hint refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeederMapLocatorHintRejectReason {
    /// Locator lacked a `DeploymentId` scope (`RootOnly` locator refused on `seeder_map`).
    NonDeploymentScopedLocator,
    /// Candidate peer endpoint kind was outside the `OverlayRelay`-only contract.
    UnsupportedEndpointKind,
    /// Locator payload or frame encoding failed structural validation.
    InvalidLocatorEncoding,
    /// Resolved candidate set exceeded the configured per-query candidate limit.
    ExceedsCandidateLimit,
}

/// Constructor parameters for [`SeederMapDiscoveryError::deployment_locator_query_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentLocatorQueryRefusalParams {
    /// Inner `chain-port` operation during which the deployment-locator query was refused.
    pub chain_operation: ChainOperation,
}

/// Constructor parameters for [`SeederMapDiscoveryError::settlement_tier_floor_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SettlementTierFloorRefusalParams {
    /// Inner `chain-port` operation whose read failed the minimum settlement-tier floor.
    pub chain_operation: ChainOperation,
}

/// Constructor parameters for [`SeederMapDiscoveryError::malformed_locator_hint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MalformedLocatorHintParams {
    /// Closed reason classifying why the locator hint was refused.
    pub reason: SeederMapLocatorHintRejectReason,
}

/// Constructor parameters for [`SeederMapDiscoveryError::call_deadline_expired`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CallDeadlineExpiredParams {
    /// Inner `clock-port` operation associated with the expired deadline budget.
    pub clock_operation: ClockOperationKind,
    /// Configured call deadline budget in milliseconds that elapsed.
    pub deadline_millis: u64,
}

/// Constructor parameters for [`SeederMapDiscoveryError::from_chain_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct InnerChainErrorParams {
    /// Inner `chain-port` operation that raised `source`.
    pub chain_operation: ChainOperation,
    /// Unchanged boxed [`ChainError`] returned by `chain-port`.
    pub source: Box<ChainError>,
}

/// Constructor parameters for [`SeederMapDiscoveryError::from_clock_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct InnerClockErrorParams {
    /// Inner `clock-port` operation that raised `source`.
    pub clock_operation: ClockOperationKind,
    /// Unchanged [`ClockError`] returned by `clock-port`.
    pub source: ClockError,
}

/// Private boxed representation backing pointer-sized [`SeederMapDiscoveryError`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SeederMapDiscoveryErrorRepr {
    /// Local deployment-locator query refusal.
    DeploymentLocatorQuery {
        /// Inner `chain-port` operation associated with the refusal.
        chain_operation: ChainOperation,
    },
    /// Local minimum settlement-tier floor refusal.
    SettlementTierFloor {
        /// Inner `chain-port` operation associated with the refusal.
        chain_operation: ChainOperation,
    },
    /// Local malformed or non-deployment-scoped locator-hint refusal.
    MalformedLocatorHint {
        /// Closed locator-hint rejection reason.
        reason: SeederMapLocatorHintRejectReason,
    },
    /// Operational read-only call deadline expiry.
    CallDeadlineExpired {
        /// Inner `clock-port` operation associated with the deadline.
        clock_operation: ClockOperationKind,
        /// Configured call deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Preserved inner `chain-port` family error.
    InnerChain {
        /// Inner `chain-port` operation that failed.
        chain_operation: ChainOperation,
        /// Unchanged boxed [`ChainError`].
        source: Box<ChainError>,
    },
    /// Preserved inner `clock-port` family error.
    InnerClock {
        /// Inner `clock-port` operation that failed.
        clock_operation: ClockOperationKind,
        /// Unchanged [`ClockError`].
        source: ClockError,
    },
}

/// Thread-safe uniquely owned Layer-2 `seeder_map` member error (`SW-02@v2`, `XA-04@v4`).
///
/// Stores its private representation behind `Box` indirection so
/// `std::mem::size_of::<SeederMapDiscoveryError>() == std::mem::size_of::<usize>()` while
/// preserving `!Clone` unique ownership and unchanged inner [`ChainError`] and [`ClockError`]
/// causes for standard reference downcasting.
#[derive(Debug, PartialEq, Eq)]
pub struct SeederMapDiscoveryError {
    pub(super) repr: Box<SeederMapDiscoveryErrorRepr>,
}
