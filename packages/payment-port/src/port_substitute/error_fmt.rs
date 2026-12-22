//! Secret-free `Display` and `std::error::Error` source delegation implementations for [`super`]'s four error enums.

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    PaymentPortContractViolation, PaymentSubstituteControlError, PaymentSubstituteMemberError,
    PaymentSubstituteSetupError,
};

impl Display for PaymentSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => write!(f, "payment substitute declaration invalid: {err}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code {wire_code}", domain.name())
            }
            Self::ZeroInitialTimestamp => {
                write!(f, "initial virtual chain timestamp must be >= 1")
            }
            Self::InvalidDigestKeyForm { actual_form } => {
                write!(
                    f,
                    "digest key must be 32-byte wrapping_key, got {actual_form}"
                )
            }
            Self::AllZeroDigestKeyMaterial => {
                write!(f, "digest key material must not be all zero")
            }
            Self::UnadmittedInitialBalanceAsset { .. } => {
                write!(
                    f,
                    "initial balance asset_key is absent from admitted payment assets"
                )
            }
            Self::InvalidInitialBalancePrincipal(err) => {
                write!(f, "invalid initial balance principal: {err}")
            }
            Self::MissingChainIdForNamespace { chain_namespace } => {
                write!(
                    f,
                    "missing CAIP-2 chain ID for namespace {}",
                    chain_namespace.name()
                )
            }
            Self::ChainIdNamespaceMismatch {
                map_namespace,
                chain_namespace,
            } => write!(
                f,
                "chain ID namespace {} disagrees with map key {}",
                chain_namespace.name(),
                map_namespace.name()
            ),
            Self::InvertedAmountBounds {
                min_payment_amount,
                max_payment_amount,
            } => write!(
                f,
                "inverted payment amount bounds: min {} > max {}",
                min_payment_amount.minor_units(),
                max_payment_amount.minor_units()
            ),
        }
    }
}

impl Error for PaymentSubstituteSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::InvalidInitialBalancePrincipal(err) => Some(err),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::ZeroInitialTimestamp
            | Self::InvalidDigestKeyForm { .. }
            | Self::AllZeroDigestKeyMaterial
            | Self::UnadmittedInitialBalanceAsset { .. }
            | Self::MissingChainIdForNamespace { .. }
            | Self::ChainIdNamespaceMismatch { .. }
            | Self::InvertedAmountBounds { .. } => None,
        }
    }
}

impl Display for PaymentSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VirtualClockOverflow {
                current_unix_seconds,
                delta_seconds,
            } => write!(
                f,
                "virtual clock overflow adding {delta_seconds}s to {current_unix_seconds}s"
            ),
            Self::UnadmittedBalanceAsset { .. } => {
                write!(
                    f,
                    "balance asset_key is absent from admitted payment assets"
                )
            }
            Self::InvalidBalancePrincipal(err) => {
                write!(f, "invalid balance principal: {err}")
            }
            Self::TargetLockNotFound { .. } => write!(f, "target payment lock not found"),
            Self::InvalidSeededOperation(err) => {
                write!(f, "invalid seeded resumable payment operation: {err}")
            }
            Self::SeededOperationParametersMismatch { operation_kind } => write!(
                f,
                "seeded resumable parameters disagree with operation {}",
                operation_kind.name()
            ),
        }
    }
}

impl Error for PaymentSubstituteControlError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidBalancePrincipal(err) => Some(err),
            Self::InvalidSeededOperation(err) => Some(err),
            Self::VirtualClockOverflow { .. }
            | Self::UnadmittedBalanceAsset { .. }
            | Self::TargetLockNotFound { .. }
            | Self::SeededOperationParametersMismatch { .. } => None,
        }
    }
}

impl Display for PaymentSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SettlementBackendUnavailable { operation_kind } => {
                write!(
                    f,
                    "payment backend unavailable during {}",
                    operation_kind.name()
                )
            }
            Self::AdapterPolicyRefused { operation_kind } => {
                write!(
                    f,
                    "payment adapter policy refused {}",
                    operation_kind.name()
                )
            }
            Self::InFlightSettlementTimeout { operation_kind } => {
                write!(
                    f,
                    "in-flight settlement timed out during {}",
                    operation_kind.name()
                )
            }
            Self::PostSettlementNotificationLost { operation_kind } => write!(
                f,
                "post-settlement notification lost after {}",
                operation_kind.name()
            ),
            Self::FreezeCutoverBlocksOperation { operation_kind } => write!(
                f,
                "B_freeze cutover blocks operation {}",
                operation_kind.name()
            ),
            Self::UnboundPaymentAsset { member_id } => {
                write!(
                    f,
                    "unbound CAIP-19 payment asset for member {}",
                    member_id.name()
                )
            }
            Self::SettlementTierBelowMinimum {
                observed_tier,
                minimum_tier,
            } => write!(
                f,
                "observed settlement tier {} below minimum {}",
                observed_tier.name(),
                minimum_tier.name()
            ),
            Self::SupersededFencingToken {
                presented,
                current_grant,
            } => write!(
                f,
                "fencing token {} superseded by current grant {}",
                presented.sequence(),
                current_grant.sequence()
            ),
            Self::InsufficientBuyerBalance {
                available_minor_units,
                required_minor_units,
            } => write!(
                f,
                "insufficient buyer balance: available {available_minor_units} < required {required_minor_units}"
            ),
            Self::LockAlreadyExists { .. } => write!(f, "payment lock already exists"),
            Self::LockNotFound { .. } => write!(f, "payment lock not found"),
            Self::LockAlreadyTerminal {
                lifecycle_state, ..
            } => write!(
                f,
                "payment lock already terminal in state {}",
                lifecycle_state.name()
            ),
            Self::LockConstraintMismatch {
                mismatched_slot, ..
            } => write!(
                f,
                "payment lock constraint mismatch on slot {}",
                mismatched_slot.name()
            ),
            Self::LockExpired {
                expires_at_unix_seconds,
                observed_at_unix_seconds,
                ..
            } => write!(
                f,
                "payment lock expired at {expires_at_unix_seconds}s (observed {observed_at_unix_seconds}s)"
            ),
            Self::LockNotYetLapsed {
                expires_at_unix_seconds,
                observed_at_unix_seconds,
                ..
            } => write!(
                f,
                "payment lock not yet lapsed at {observed_at_unix_seconds}s (expires {expires_at_unix_seconds}s)"
            ),
            Self::IntentNonceReplayed {
                chain_id,
                intent_nonce,
            } => write!(
                f,
                "intent nonce {} replayed on chain {chain_id}",
                intent_nonce.counter()
            ),
            Self::DeliveryIntervalReplayed {
                old_interval,
                new_interval,
            } => write!(
                f,
                "delivery interval transition {old_interval}->{new_interval} replayed"
            ),
            Self::UnknownLockForResume { operation_kind, .. } => {
                write!(
                    f,
                    "unknown payment lock for ResumeByKey {}",
                    operation_kind.name()
                )
            }
            Self::BalanceOverflow => write!(f, "account balance arithmetic overflowed u128"),
            Self::DigestDerivationFailed(err) => {
                write!(f, "settlement digest derivation failed: {err}")
            }
            Self::OutcomeEnvelopeConstructionFailed(err) => {
                write!(f, "settlement outcome envelope construction failed: {err}")
            }
        }
    }
}

impl Error for PaymentSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DigestDerivationFailed(err) => Some(err),
            Self::OutcomeEnvelopeConstructionFailed(err) => Some(err),
            Self::SettlementBackendUnavailable { .. }
            | Self::AdapterPolicyRefused { .. }
            | Self::InFlightSettlementTimeout { .. }
            | Self::PostSettlementNotificationLost { .. }
            | Self::FreezeCutoverBlocksOperation { .. }
            | Self::UnboundPaymentAsset { .. }
            | Self::SettlementTierBelowMinimum { .. }
            | Self::SupersededFencingToken { .. }
            | Self::InsufficientBuyerBalance { .. }
            | Self::LockAlreadyExists { .. }
            | Self::LockNotFound { .. }
            | Self::LockAlreadyTerminal { .. }
            | Self::LockConstraintMismatch { .. }
            | Self::LockExpired { .. }
            | Self::LockNotYetLapsed { .. }
            | Self::IntentNonceReplayed { .. }
            | Self::DeliveryIntervalReplayed { .. }
            | Self::UnknownLockForResume { .. }
            | Self::BalanceOverflow => None,
        }
    }
}

impl Display for PaymentPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroInitialTimestampConfigured => {
                write!(f, "port contract runner configured zero initial timestamp")
            }
            Self::InvalidIdempotencyWrappingKey { actual_form } => write!(
                f,
                "port contract runner wrapping key must be 32-byte wrapping_key, got {actual_form}"
            ),
            Self::AllZeroIdempotencyWrappingKey => {
                write!(f, "port contract runner wrapping key must not be all zero")
            }
            Self::SubjectPreparation { check, source } => {
                write!(
                    f,
                    "subject preparation failed in {}: {source}",
                    check.name()
                )
            }
            Self::DriverFailure { check, source } => {
                write!(f, "contract driver failed in {}: {source}", check.name())
            }
            Self::BaselineContract(source) => {
                write!(f, "baseline payment contract failed: {source}")
            }
            Self::Composition { check, source } => {
                write!(
                    f,
                    "composition acceptance failed in {}: {source}",
                    check.name()
                )
            }
            Self::UnexpectedPaymentError {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "unexpected payment error in {} ({}): {source}",
                check.name(),
                operation_kind.name()
            ),
            Self::ReconcileFailure { check, source } => {
                write!(f, "reconciliation failed in {}: {source}", check.name())
            }
            Self::IdempotencyStoreSetup { check, source } => {
                write!(
                    f,
                    "idempotency store setup failed in {}: {source}",
                    check.name()
                )
            }
            Self::IdempotencyStore { check, source } => {
                write!(
                    f,
                    "idempotency store call failed in {}: {source}",
                    check.name()
                )
            }
            Self::IdempotencyStoreControl { check, source } => write!(
                f,
                "idempotency store control failed in {}: {source}",
                check.name()
            ),
            Self::ExpectedRefusalMissing {
                check,
                operation_kind,
            } => write!(
                f,
                "expected refusal missing in {} ({})",
                check.name(),
                operation_kind.name()
            ),
            Self::WrongRefusalDisposition {
                check,
                operation_kind,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "wrong refusal disposition in {} ({}): expected {}, got {}",
                check.name(),
                operation_kind.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::MissingUnconsumedInputRecovery {
                check,
                operation_kind,
            } => write!(
                f,
                "missing unconsumed input recovery in {} ({})",
                check.name(),
                operation_kind.name()
            ),
            Self::UnexpectedUnconsumedInputsOnResume {
                check,
                operation_kind,
            } => write!(
                f,
                "unexpected unconsumed inputs on ResumeByKey in {} ({})",
                check.name(),
                operation_kind.name()
            ),
            Self::StateInvariantMismatch {
                check,
                operation_kind,
            } => write!(
                f,
                "state invariant mismatch in {} ({})",
                check.name(),
                operation_kind.name()
            ),
            Self::BalanceInvariantMismatch {
                check,
                expected_minor_units,
                actual_minor_units,
            } => write!(
                f,
                "balance invariant mismatch in {}: expected {expected_minor_units}, got {actual_minor_units}",
                check.name()
            ),
            Self::SnapshotInvariantMismatch {
                check,
                expected_state,
                actual_state,
            } => write!(
                f,
                "lock snapshot invariant mismatch in {}: expected {}, got {}",
                check.name(),
                expected_state.name(),
                actual_state.name()
            ),
            Self::ReconciliationOutcomeMismatch {
                check,
                operation_kind,
            } => write!(
                f,
                "reconciliation outcome mismatch in {} ({})",
                check.name(),
                operation_kind.name()
            ),
        }
    }
}

impl Error for PaymentPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SubjectPreparation { source, .. }
            | Self::DriverFailure { source, .. }
            | Self::UnexpectedPaymentError { source, .. } => Some(source.as_ref()),
            Self::BaselineContract(source) => Some(source.as_ref()),
            Self::Composition { source, .. } => Some(source.as_ref()),
            Self::ReconcileFailure { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreSetup { source, .. } => Some(source),
            Self::IdempotencyStore { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreControl { source, .. } => Some(source),
            Self::ZeroInitialTimestampConfigured
            | Self::InvalidIdempotencyWrappingKey { .. }
            | Self::AllZeroIdempotencyWrappingKey
            | Self::ExpectedRefusalMissing { .. }
            | Self::WrongRefusalDisposition { .. }
            | Self::MissingUnconsumedInputRecovery { .. }
            | Self::UnexpectedUnconsumedInputsOnResume { .. }
            | Self::StateInvariantMismatch { .. }
            | Self::BalanceInvariantMismatch { .. }
            | Self::SnapshotInvariantMismatch { .. }
            | Self::ReconciliationOutcomeMismatch { .. } => None,
        }
    }
}
