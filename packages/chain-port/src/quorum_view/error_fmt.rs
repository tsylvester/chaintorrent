//! Secret-free `Display`, `std::error::Error`, and [`QuorumViewError::recovery_action`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use clock_port::error::ClockDisposition;

use crate::error::ChainSafeRecoveryAction;

use super::interface::{QuorumViewError, QuorumViewValidationError};

impl Display for QuorumViewValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    f,
                    "unknown quorum view identifier name in {}",
                    domain.name()
                )
            }
            Self::UnrecognizedWireCode { domain, wire_code } => write!(
                f,
                "unrecognized quorum view wire code {wire_code} in {}",
                domain.name()
            ),
            Self::DisallowedNonQuorumOperation { operation } => write!(
                f,
                "disallowed non-quorum chain operation {}",
                operation.name()
            ),
            Self::OperationMismatch {
                plan_operation,
                forms_operation,
                query_operation,
            } => write!(
                f,
                "quorum operation mismatch: plan={}, forms={}, query={}",
                plan_operation.name(),
                forms_operation.name(),
                query_operation.name()
            ),
            Self::ChainIdentityMismatch {
                expected_chain,
                actual_chain,
            } => write!(
                f,
                "quorum chain identity mismatch: expected={}, actual={}",
                expected_chain.name(),
                actual_chain.name()
            ),
            Self::MissingStageIdempotencyKey => {
                f.write_str("quorum observation context requires stage_idempotency_key")
            }
            Self::DisallowedSagaRunScope => {
                f.write_str("quorum observation context rejects top-level saga_run scope")
            }
            Self::TauSoftWindowOutOfBounds {
                supplied_seconds,
                max_seconds,
            } => write!(
                f,
                "quorum tau_soft_seconds {supplied_seconds} outside 1..={max_seconds}"
            ),
            Self::ClockPlanRequiresFreshnessCheck { actual_operation } => write!(
                f,
                "quorum clock plan requires freshness_window_check, got {}",
                actual_operation.name()
            ),
            Self::ClockFreshnessWindowIncompatible {
                clock_window_millis,
                expected_max_window_millis,
            } => write!(
                f,
                "quorum clock window {clock_window_millis} ms incompatible with max {expected_max_window_millis} ms"
            ),
            Self::TimestampConversionOverflow => {
                f.write_str("quorum timestamp unit conversion overflowed u64")
            }
            Self::MissingChainPqProofCompanion { operation } => write!(
                f,
                "chain_pq operation {} requires a ChainPqProofCompanion",
                operation.name()
            ),
            Self::UnexpectedBaseProofCompanion { operation } => write!(
                f,
                "unexpected ChainPqProofCompanion supplied for operation {}",
                operation.name()
            ),
            Self::InvalidProofCompanion { operation } => write!(
                f,
                "invalid ChainPqProofCompanion for operation {}",
                operation.name()
            ),
            Self::DeploymentIdentity(err) => {
                write!(f, "quorum proof companion deployment identity error: {err}")
            }
            Self::ChainAcceptance(err) => {
                write!(f, "quorum pre-fanout chain acceptance refused: {err}")
            }
            Self::ClockAcceptance(err) => {
                write!(f, "quorum pre-fanout clock acceptance refused: {err}")
            }
        }
    }
}

impl Error for QuorumViewValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeploymentIdentity(err) => Some(err.as_ref()),
            Self::ChainAcceptance(err) => Some(err.as_ref()),
            Self::ClockAcceptance(err) => Some(err.as_ref()),
            Self::UnknownIdentifierName { .. }
            | Self::UnrecognizedWireCode { .. }
            | Self::DisallowedNonQuorumOperation { .. }
            | Self::OperationMismatch { .. }
            | Self::ChainIdentityMismatch { .. }
            | Self::MissingStageIdempotencyKey
            | Self::DisallowedSagaRunScope
            | Self::TauSoftWindowOutOfBounds { .. }
            | Self::ClockPlanRequiresFreshnessCheck { .. }
            | Self::ClockFreshnessWindowIncompatible { .. }
            | Self::TimestampConversionOverflow
            | Self::MissingChainPqProofCompanion { .. }
            | Self::UnexpectedBaseProofCompanion { .. }
            | Self::InvalidProofCompanion { .. } => None,
        }
    }
}

impl QuorumViewError {
    /// Projects actionable safe-recovery guidance without ever suggesting insecure protocol bypasses (`XA-06`, `BS36`).
    #[must_use]
    pub fn recovery_action(&self) -> ChainSafeRecoveryAction {
        match self {
            Self::Chain(err) => err.recovery_action(),
            Self::Validation(_)
            | Self::LedgerViews(_)
            | Self::ChainInvariant(_)
            | Self::IdempotencyPrimitives(_) => {
                ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
            }
            Self::Clock(err) => match err.disposition() {
                ClockDisposition::ValueRefusal => {
                    ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
                }
                ClockDisposition::PreEffectFailure
                | ClockDisposition::SettledPostEffectFailure
                | ClockDisposition::AmbiguousInFlightFailure => {
                    ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
                }
            },
            Self::ClockDeclaration(_) | Self::BackwardClockRegression(_) => {
                ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
            }
            Self::LicenseWindowClampedExpired(_) => {
                ChainSafeRecoveryAction::VerifyOnChainResourceState
            }
        }
    }
}

impl Display for QuorumViewError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let action = self.recovery_action().name();
        match self {
            Self::Validation(err) => {
                write!(f, "quorum view validation failed ({action}): {err}")
            }
            Self::Chain(err) => write!(f, "quorum view chain error ({action}): {err}"),
            Self::LedgerViews(err) => {
                write!(f, "quorum view ledger views error ({action}): {err}")
            }
            Self::ChainInvariant(err) => {
                write!(f, "quorum view chain invariant error ({action}): {err}")
            }
            Self::Clock(err) => write!(
                f,
                "quorum view clock error [disposition={}] ({action}): {err}",
                err.disposition().name()
            ),
            Self::ClockDeclaration(err) => {
                write!(f, "quorum view clock declaration error ({action}): {err}")
            }
            Self::IdempotencyPrimitives(err) => {
                write!(f, "quorum view idempotency key error ({action}): {err}")
            }
            Self::BackwardClockRegression(detail) => write!(
                f,
                "quorum backward clock regression on {} {} (reference_ms={}, evaluated_ms={}, skew_ms={}, recovery={action})",
                detail.chain.name(),
                detail.operation.name(),
                detail.reference_unix_millis,
                detail.evaluated_unix_millis,
                detail.backward_skew_millis
            ),
            Self::LicenseWindowClampedExpired(detail) => write!(
                f,
                "quorum license window clamped expired on {} {} (valid_until_s={}, evaluated_ms={}, recovery={action})",
                detail.chain.name(),
                detail.operation.name(),
                detail.valid_until_unix_seconds,
                detail.evaluated_unix_millis
            ),
        }
    }
}

impl Error for QuorumViewError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Validation(err) => Some(err.as_ref()),
            Self::Chain(err) => Some(err.as_ref()),
            Self::LedgerViews(err) => Some(err.as_ref()),
            Self::ChainInvariant(err) => Some(err),
            Self::Clock(err) => Some(err.as_ref()),
            Self::ClockDeclaration(err) => Some(err.as_ref()),
            Self::IdempotencyPrimitives(err) => Some(err),
            Self::BackwardClockRegression(_) | Self::LicenseWindowClampedExpired(_) => None,
        }
    }
}
