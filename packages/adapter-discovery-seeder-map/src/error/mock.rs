//! Reusable `test-support` builders for [`super`], reusing `build_chain_error` from
//! [`chain_port::error`] and `build_clock_error` from [`clock_port::error`].

use chain_port::declaration::ChainOperation;
use chain_port::error::{ChainError, ChainErrorOverrides, build_chain_error};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};

use crate::declaration::SEEDER_MAP_INNER_CHAIN_OPERATION;

use super::interface::{
    CallDeadlineExpiredParams, DeploymentLocatorQueryRefusalParams, InnerChainErrorParams,
    InnerClockErrorParams, MalformedLocatorHintParams, SeederMapDiscoveryError,
    SeederMapDiscoveryErrorKind, SeederMapLocatorHintRejectReason,
    SettlementTierFloorRefusalParams,
};

const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Optional field overrides for [`build_deployment_locator_query_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentLocatorQueryRefusalParamsOverrides {
    /// Optional replacement [`ChainOperation`].
    pub chain_operation: Option<ChainOperation>,
}

/// Builds valid [`DeploymentLocatorQueryRefusalParams`] defaulting to
/// [`SEEDER_MAP_INNER_CHAIN_OPERATION`].
#[must_use]
pub fn build_deployment_locator_query_refusal_params(
    overrides: DeploymentLocatorQueryRefusalParamsOverrides,
) -> DeploymentLocatorQueryRefusalParams {
    DeploymentLocatorQueryRefusalParams {
        chain_operation: overrides
            .chain_operation
            .unwrap_or(SEEDER_MAP_INNER_CHAIN_OPERATION),
    }
}

/// Optional field overrides for [`build_settlement_tier_floor_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SettlementTierFloorRefusalParamsOverrides {
    /// Optional replacement [`ChainOperation`].
    pub chain_operation: Option<ChainOperation>,
}

/// Builds valid [`SettlementTierFloorRefusalParams`] defaulting to
/// [`SEEDER_MAP_INNER_CHAIN_OPERATION`].
#[must_use]
pub fn build_settlement_tier_floor_refusal_params(
    overrides: SettlementTierFloorRefusalParamsOverrides,
) -> SettlementTierFloorRefusalParams {
    SettlementTierFloorRefusalParams {
        chain_operation: overrides
            .chain_operation
            .unwrap_or(SEEDER_MAP_INNER_CHAIN_OPERATION),
    }
}

/// Optional field overrides for [`build_malformed_locator_hint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MalformedLocatorHintParamsOverrides {
    /// Optional replacement [`SeederMapLocatorHintRejectReason`].
    pub reason: Option<SeederMapLocatorHintRejectReason>,
}

/// Builds valid [`MalformedLocatorHintParams`] defaulting to
/// [`SeederMapLocatorHintRejectReason::NonDeploymentScopedLocator`].
#[must_use]
pub fn build_malformed_locator_hint_params(
    overrides: MalformedLocatorHintParamsOverrides,
) -> MalformedLocatorHintParams {
    MalformedLocatorHintParams {
        reason: overrides
            .reason
            .unwrap_or(SeederMapLocatorHintRejectReason::NonDeploymentScopedLocator),
    }
}

/// Optional field overrides for [`build_call_deadline_expired_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CallDeadlineExpiredParamsOverrides {
    /// Optional replacement [`ClockOperationKind`].
    pub clock_operation: Option<ClockOperationKind>,
    /// Optional replacement call deadline in milliseconds.
    pub deadline_millis: Option<u64>,
}

/// Builds valid [`CallDeadlineExpiredParams`] defaulting to
/// [`ClockOperationKind::RetryBackoffWait`] and `5_000` ms.
#[must_use]
pub fn build_call_deadline_expired_params(
    overrides: CallDeadlineExpiredParamsOverrides,
) -> CallDeadlineExpiredParams {
    CallDeadlineExpiredParams {
        clock_operation: overrides
            .clock_operation
            .unwrap_or(ClockOperationKind::RetryBackoffWait),
        deadline_millis: overrides
            .deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_inner_chain_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InnerChainErrorParamsOverrides {
    /// Optional replacement [`ChainOperation`].
    pub chain_operation: Option<ChainOperation>,
    /// Optional replacement boxed inner [`ChainError`].
    pub source: Option<Box<ChainError>>,
}

/// Builds valid [`InnerChainErrorParams`] reusing [`build_chain_error`].
#[must_use]
pub fn build_inner_chain_error_params(
    overrides: InnerChainErrorParamsOverrides,
) -> InnerChainErrorParams {
    let chain_operation = overrides
        .chain_operation
        .unwrap_or(SEEDER_MAP_INNER_CHAIN_OPERATION);
    let source = overrides.source.unwrap_or_else(|| {
        Box::new(build_chain_error(ChainErrorOverrides {
            operation: Some(chain_operation),
            ..ChainErrorOverrides::default()
        }))
    });
    InnerChainErrorParams {
        chain_operation,
        source,
    }
}

/// Optional field overrides for [`build_inner_clock_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InnerClockErrorParamsOverrides {
    /// Optional replacement [`ClockOperationKind`].
    pub clock_operation: Option<ClockOperationKind>,
    /// Optional replacement inner [`ClockError`].
    pub source: Option<ClockError>,
}

/// Builds valid [`InnerClockErrorParams`] reusing [`build_clock_error`].
#[must_use]
pub fn build_inner_clock_error_params(
    overrides: InnerClockErrorParamsOverrides,
) -> InnerClockErrorParams {
    InnerClockErrorParams {
        clock_operation: overrides
            .clock_operation
            .unwrap_or(ClockOperationKind::RetryBackoffWait),
        source: overrides
            .source
            .unwrap_or_else(|| build_clock_error(ClockErrorConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_seeder_map_discovery_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeederMapDiscoveryErrorOverrides {
    /// Optional replacement [`SeederMapDiscoveryErrorKind`] selecting the variant to build.
    pub kind: Option<SeederMapDiscoveryErrorKind>,
    /// Optional replacement [`ChainOperation`] for chain-associated variants.
    pub chain_operation: Option<ChainOperation>,
    /// Optional replacement [`SeederMapLocatorHintRejectReason`] for `MalformedLocatorHint`.
    pub reason: Option<SeederMapLocatorHintRejectReason>,
    /// Optional replacement [`ClockOperationKind`] for clock-associated variants.
    pub clock_operation: Option<ClockOperationKind>,
    /// Optional replacement deadline in milliseconds for `CallDeadlineExpired`.
    pub deadline_millis: Option<u64>,
    /// Optional replacement boxed [`ChainError`] for `InnerChain`.
    pub chain_error: Option<Box<ChainError>>,
    /// Optional replacement [`ClockError`] for `InnerClock`.
    pub clock_error: Option<ClockError>,
}

/// Builds a real [`SeederMapDiscoveryError`] defaulting to
/// [`SeederMapDiscoveryErrorKind::DeploymentLocatorQuery`].
#[must_use]
pub fn build_seeder_map_discovery_error(
    overrides: SeederMapDiscoveryErrorOverrides,
) -> SeederMapDiscoveryError {
    match overrides
        .kind
        .unwrap_or(SeederMapDiscoveryErrorKind::DeploymentLocatorQuery)
    {
        SeederMapDiscoveryErrorKind::DeploymentLocatorQuery => {
            SeederMapDiscoveryError::deployment_locator_query_refusal(
                build_deployment_locator_query_refusal_params(
                    DeploymentLocatorQueryRefusalParamsOverrides {
                        chain_operation: overrides.chain_operation,
                    },
                ),
            )
        }
        SeederMapDiscoveryErrorKind::SettlementTierFloor => {
            SeederMapDiscoveryError::settlement_tier_floor_refusal(
                build_settlement_tier_floor_refusal_params(
                    SettlementTierFloorRefusalParamsOverrides {
                        chain_operation: overrides.chain_operation,
                    },
                ),
            )
        }
        SeederMapDiscoveryErrorKind::MalformedLocatorHint => {
            SeederMapDiscoveryError::malformed_locator_hint(build_malformed_locator_hint_params(
                MalformedLocatorHintParamsOverrides {
                    reason: overrides.reason,
                },
            ))
        }
        SeederMapDiscoveryErrorKind::CallDeadlineExpired => {
            SeederMapDiscoveryError::call_deadline_expired(build_call_deadline_expired_params(
                CallDeadlineExpiredParamsOverrides {
                    clock_operation: overrides.clock_operation,
                    deadline_millis: overrides.deadline_millis,
                },
            ))
        }
        SeederMapDiscoveryErrorKind::InnerChain => SeederMapDiscoveryError::from_chain_error(
            build_inner_chain_error_params(InnerChainErrorParamsOverrides {
                chain_operation: overrides.chain_operation,
                source: overrides.chain_error,
            }),
        ),
        SeederMapDiscoveryErrorKind::InnerClock => SeederMapDiscoveryError::from_clock_error(
            build_inner_clock_error_params(InnerClockErrorParamsOverrides {
                clock_operation: overrides.clock_operation,
                source: overrides.clock_error,
            }),
        ),
    }
}
