//! Secret-free `Display` and `std::error::Error` implementations and metadata-only `Debug` implementations for [`super`].

use std::fmt;

use super::interface::{ChainSubstituteError, ChainSubstituteMemberError};
use super::interface_contract::{ChainPortContractDeps, ChainPortContractFailure};
use super::interface_state::ChainPortSubstitute;

impl fmt::Display for ChainSubstituteMemberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreFoldTransportTimeout { chain } => {
                write!(
                    f,
                    "chain substitute pre-fold transport timeout on `{}`",
                    chain.name()
                )
            }
            Self::RpcEndpointUnavailable { chain, operation } => {
                write!(
                    f,
                    "chain substitute RPC endpoint unavailable on `{}` for `{}`",
                    chain.name(),
                    operation.name()
                )
            }
            Self::TargetTierNotYetReached {
                chain,
                requested_tier,
                highest_available_tier,
            } => {
                write!(
                    f,
                    "chain substitute target tier `{}` not yet reached on `{}` (highest `{}`)",
                    requested_tier.name(),
                    chain.name(),
                    highest_available_tier.name()
                )
            }
            Self::UnseededLedgerResource { chain, operation } => {
                write!(
                    f,
                    "chain substitute resource unseeded on `{}` for `{}`",
                    chain.name(),
                    operation.name()
                )
            }
            Self::EndpointDataCorruption { chain, operation } => {
                write!(
                    f,
                    "chain substitute endpoint data corruption on `{}` for `{}`",
                    chain.name(),
                    operation.name()
                )
            }
        }
    }
}

impl std::error::Error for ChainSubstituteMemberError {}

impl fmt::Display for ChainSubstituteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    f,
                    "unknown identifier spelling in domain `{}`",
                    domain.name()
                )
            }
            Self::UnrecognizedWireCode { domain, wire_code } => {
                write!(
                    f,
                    "unrecognized wire code {wire_code} in domain `{}`",
                    domain.name()
                )
            }
            Self::ChainIdentityMismatch {
                expected_chain,
                actual_chain,
            } => {
                write!(
                    f,
                    "chain identity mismatch: expected `{}`, got `{}`",
                    expected_chain.name(),
                    actual_chain.name()
                )
            }
            Self::ChainIdNumberMismatch {
                expected_chain_id,
                actual_chain_id,
            } => {
                write!(
                    f,
                    "numeric chain ID mismatch: expected {expected_chain_id}, got {actual_chain_id}"
                )
            }
            Self::InspectionReferenceMismatch {
                expected_height,
                actual_height,
            } => {
                write!(
                    f,
                    "inspection reference mismatch: expected block height {expected_height}, got {actual_height}"
                )
            }
            Self::TimelineCanonicalSupersededConflict { block_height } => {
                write!(
                    f,
                    "timeline canonical and superseded conflict at block height {block_height}"
                )
            }
            Self::TableCapacityExceeded {
                table,
                actual_count,
                max_count,
            } => {
                write!(
                    f,
                    "table `{}` capacity exceeded: {actual_count} > {max_count}",
                    table.name()
                )
            }
            Self::DuplicateLedgerEntryKey { table } => {
                write!(f, "duplicate ledger entry key in table `{}`", table.name())
            }
            Self::UnseededAliasTargetRoot => {
                write!(f, "alias target root is not seeded in assets_by_root")
            }
            Self::NonMonotonicTierTimeline {
                lower_tier,
                higher_tier,
            } => {
                write!(
                    f,
                    "non-monotonic tier timeline ordering between `{}` and `{}`",
                    lower_tier.name(),
                    higher_tier.name()
                )
            }
            Self::BackwardHeadProgressionRefused {
                current_height,
                current_tier,
                proposed_height,
                proposed_tier,
            } => {
                write!(
                    f,
                    "backward head progression refused from ({current_height}, `{}`) to ({proposed_height}, `{}`)",
                    current_tier.name(),
                    proposed_tier.name()
                )
            }
            Self::FinalizedReferenceReorgForbidden {
                finalized_tier,
                block_height,
            } => {
                write!(
                    f,
                    "reorganization forbidden on finalized tier `{}` at block height {block_height}",
                    finalized_tier.name()
                )
            }
            Self::ReorgReplacementInvalid { block_height } => {
                write!(
                    f,
                    "reorganization replacement reference invalid at block height {block_height}"
                )
            }
            Self::InvalidTransferStageProgression {
                from_stage,
                attempted_stage,
                observed_tier,
            } => {
                write!(
                    f,
                    "invalid transfer stage progression from `{}` to `{}` at tier `{}`",
                    from_stage.name(),
                    attempted_stage.name(),
                    observed_tier.name()
                )
            }
            Self::EvaluationStageMismatch {
                stage,
                decision,
                denial_reason,
                reached_hard_destruction_tier,
            } => {
                let reason_name = denial_reason.map_or("none", |r| r.name());
                write!(
                    f,
                    "evaluation stage mismatch for `{}`: decision=`{}`, denial_reason=`{reason_name}`, hard_destruction={reached_hard_destruction_tier}",
                    stage.name(),
                    decision.name()
                )
            }
            Self::RevokedDeviceMissingInAccountState => {
                write!(
                    f,
                    "revoked device signer entry missing or still active in account state"
                )
            }
        }
    }
}

impl std::error::Error for ChainSubstituteError {}

impl fmt::Display for ChainPortContractFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingScenarioPort { slot } => {
                write!(
                    f,
                    "port contract missing required scenario port `{}`",
                    slot.name()
                )
            }
            Self::PreFoldDeclarationUnexpectedOutcome { slot } => match slot {
                Some(s) => write!(
                    f,
                    "port contract unexpected pre-fold declaration outcome on scenario `{}`",
                    s.name()
                ),
                None => write!(
                    f,
                    "port contract unexpected pre-fold declaration outcome on active port"
                ),
            },
            Self::CallDepsWiringRejected { source } => {
                write!(f, "port contract call deps wiring rejected: {source}")
            }
            Self::AcceptanceCheckFailed { operation, source } => {
                write!(
                    f,
                    "port contract acceptance check failed for `{}`: {source}",
                    operation.name()
                )
            }
            Self::PostAdmissionOperationFailed {
                operation,
                disposition,
            } => {
                write!(
                    f,
                    "port contract post-admission `{}` failed with disposition `{}`",
                    operation.name(),
                    disposition.name()
                )
            }
            Self::IdempotentReadReplayDrift { operation } => {
                write!(
                    f,
                    "port contract idempotent read replay drift on `{}`",
                    operation.name()
                )
            }
            Self::BorrowedSingleUseCustodyCorrupted { operation } => {
                write!(
                    f,
                    "port contract borrowed single-use custody corrupted on `{}`",
                    operation.name()
                )
            }
            Self::ScenarioExpectationViolated { slot, operation } => {
                write!(
                    f,
                    "port contract scenario `{}` violated expectation on `{}`",
                    slot.name(),
                    operation.name()
                )
            }
            Self::CounterOverflow => {
                write!(f, "port contract summary counter overflowed usize")
            }
        }
    }
}

impl std::error::Error for ChainPortContractFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CallDepsWiringRejected { source } => Some(source),
            Self::AcceptanceCheckFailed { source, .. } => Some(source.as_ref()),
            Self::MissingScenarioPort { .. }
            | Self::PreFoldDeclarationUnexpectedOutcome { .. }
            | Self::PostAdmissionOperationFailed { .. }
            | Self::IdempotentReadReplayDrift { .. }
            | Self::BorrowedSingleUseCustodyCorrupted { .. }
            | Self::ScenarioExpectationViolated { .. }
            | Self::CounterOverflow => None,
        }
    }
}

impl fmt::Debug for ChainPortSubstitute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainPortSubstitute")
            .field("chain_identifier", &self.chain_identifier.name())
            .field("endpoint_health", &self.endpoint_health().name())
            .finish()
    }
}

impl fmt::Debug for ChainPortContractDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scenario_keys: Vec<&'static str> =
            self.scenario_ports.keys().map(|slot| slot.name()).collect();
        f.debug_struct("ChainPortContractDeps")
            .field("scenario_ports", &scenario_keys)
            .finish()
    }
}
