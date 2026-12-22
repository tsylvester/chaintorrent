//! Closed-set canonical ordering (`ALL`), spellings (`name`), `Display`, boundary `try_from_name` / `TryFrom<&str>`, secret-free `Debug`, and `std::error::Error::source` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::sync::PoisonError;

use super::interface::{
    PreparedSubmissionPortContractSubject, SubmissionConfirmationMode,
    SubmissionConfirmationModeAdmissionReturn, SubmissionPortContractCheck,
    SubmissionPortContractCheckAdmissionReturn, SubmissionPortContractRunnerDeps,
    SubmissionPortContractViolation, SubmissionPortSubstitute, SubmissionSubstituteControlError,
    SubmissionSubstituteDomain, SubmissionSubstituteDomainAdmissionReturn,
    SubmissionSubstituteMemberError, SubmissionSubstituteSetupError, SubmissionSubstituteState,
    SubmissionSubstituteStateAdmissionReturn,
};

impl SubmissionSubstituteDomain {
    /// All closed [`SubmissionSubstituteDomain`] variants in strictly ascending derived [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::ServiceState,
        Self::ConfirmationMode,
        Self::ContractCheck,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ServiceState => "service_state",
            Self::ConfirmationMode => "confirmation_mode",
            Self::ContractCheck => "contract_check",
        }
    }

    /// Admits an exact canonical lowercase snake-case spelling fail-closed.
    pub fn try_from_name(name: &str) -> SubmissionSubstituteDomainAdmissionReturn {
        match name {
            "domain" => Ok(Self::Domain),
            "service_state" => Ok(Self::ServiceState),
            "confirmation_mode" => Ok(Self::ConfirmationMode),
            "contract_check" => Ok(Self::ContractCheck),
            _ => Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
                domain: Self::Domain,
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionSubstituteDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionSubstituteDomain {
    type Error = SubmissionSubstituteSetupError;

    fn try_from(value: &str) -> SubmissionSubstituteDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionSubstituteState {
    /// All closed [`SubmissionSubstituteState`] variants in strictly ascending derived [`Ord`] order.
    pub const ALL: [Self; 7] = [
        Self::Healthy,
        Self::PreEffectUnavailable,
        Self::PreEffectPolicyRejected,
        Self::DeadlineElapsedBeforeEffect,
        Self::AmbiguousBroadcastInFlight,
        Self::SponsorPoolDepleted,
        Self::SettledPostEffectRevert,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this service state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PreEffectUnavailable => "pre_effect_unavailable",
            Self::PreEffectPolicyRejected => "pre_effect_policy_rejected",
            Self::DeadlineElapsedBeforeEffect => "deadline_elapsed_before_effect",
            Self::AmbiguousBroadcastInFlight => "ambiguous_broadcast_in_flight",
            Self::SponsorPoolDepleted => "sponsor_pool_depleted",
            Self::SettledPostEffectRevert => "settled_post_effect_revert",
        }
    }

    /// Admits an exact canonical lowercase snake-case spelling fail-closed.
    pub fn try_from_name(name: &str) -> SubmissionSubstituteStateAdmissionReturn {
        match name {
            "healthy" => Ok(Self::Healthy),
            "pre_effect_unavailable" => Ok(Self::PreEffectUnavailable),
            "pre_effect_policy_rejected" => Ok(Self::PreEffectPolicyRejected),
            "deadline_elapsed_before_effect" => Ok(Self::DeadlineElapsedBeforeEffect),
            "ambiguous_broadcast_in_flight" => Ok(Self::AmbiguousBroadcastInFlight),
            "sponsor_pool_depleted" => Ok(Self::SponsorPoolDepleted),
            "settled_post_effect_revert" => Ok(Self::SettledPostEffectRevert),
            _ => Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
                domain: SubmissionSubstituteDomain::ServiceState,
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionSubstituteState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionSubstituteState {
    type Error = SubmissionSubstituteSetupError;

    fn try_from(value: &str) -> SubmissionSubstituteStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionConfirmationMode {
    /// All closed [`SubmissionConfirmationMode`] variants in strictly ascending derived [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::ImmediateAtRequestedTier, Self::PendingUntilAdvanced];

    /// Returns the distinct canonical lowercase snake-case spelling of this confirmation mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ImmediateAtRequestedTier => "immediate_at_requested_tier",
            Self::PendingUntilAdvanced => "pending_until_advanced",
        }
    }

    /// Admits an exact canonical lowercase snake-case spelling fail-closed.
    pub fn try_from_name(name: &str) -> SubmissionConfirmationModeAdmissionReturn {
        match name {
            "immediate_at_requested_tier" => Ok(Self::ImmediateAtRequestedTier),
            "pending_until_advanced" => Ok(Self::PendingUntilAdvanced),
            _ => Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
                domain: SubmissionSubstituteDomain::ConfirmationMode,
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionConfirmationMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionConfirmationMode {
    type Error = SubmissionSubstituteSetupError;

    fn try_from(value: &str) -> SubmissionConfirmationModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SubmissionPortContractCheck {
    /// All closed [`SubmissionPortContractCheck`] variants in strictly ascending derived [`Ord`] order.
    pub const ALL: [Self; 8] = [
        Self::ProducerAndConsumerBaseline,
        Self::ExplicitNonceReplayAndSignatureInvariance,
        Self::NonzeroPaidSelfFundedIsolation,
        Self::SponsorshipBudgetAndQuotaExhaustion,
        Self::ZeroRttRejectingTlsProfileEnforcement,
        Self::StagedChainConfirmationAndReceiptQuery,
        Self::ProvisionalCompensableLifecycle,
        Self::LapsedLeaseStoreReconciliation,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling of this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerBaseline => "producer_and_consumer_baseline",
            Self::ExplicitNonceReplayAndSignatureInvariance => {
                "explicit_nonce_replay_and_signature_invariance"
            }
            Self::NonzeroPaidSelfFundedIsolation => "nonzero_paid_self_funded_isolation",
            Self::SponsorshipBudgetAndQuotaExhaustion => "sponsorship_budget_and_quota_exhaustion",
            Self::ZeroRttRejectingTlsProfileEnforcement => {
                "zero_rtt_rejecting_tls_profile_enforcement"
            }
            Self::StagedChainConfirmationAndReceiptQuery => {
                "staged_chain_confirmation_and_receipt_query"
            }
            Self::ProvisionalCompensableLifecycle => "provisional_compensable_lifecycle",
            Self::LapsedLeaseStoreReconciliation => "lapsed_lease_store_reconciliation",
        }
    }

    /// Admits an exact canonical lowercase snake-case spelling fail-closed.
    pub fn try_from_name(name: &str) -> SubmissionPortContractCheckAdmissionReturn {
        match name {
            "producer_and_consumer_baseline" => Ok(Self::ProducerAndConsumerBaseline),
            "explicit_nonce_replay_and_signature_invariance" => {
                Ok(Self::ExplicitNonceReplayAndSignatureInvariance)
            }
            "nonzero_paid_self_funded_isolation" => Ok(Self::NonzeroPaidSelfFundedIsolation),
            "sponsorship_budget_and_quota_exhaustion" => {
                Ok(Self::SponsorshipBudgetAndQuotaExhaustion)
            }
            "zero_rtt_rejecting_tls_profile_enforcement" => {
                Ok(Self::ZeroRttRejectingTlsProfileEnforcement)
            }
            "staged_chain_confirmation_and_receipt_query" => {
                Ok(Self::StagedChainConfirmationAndReceiptQuery)
            }
            "provisional_compensable_lifecycle" => Ok(Self::ProvisionalCompensableLifecycle),
            "lapsed_lease_store_reconciliation" => Ok(Self::LapsedLeaseStoreReconciliation),
            _ => Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
                domain: SubmissionSubstituteDomain::ContractCheck,
                unrecognized_name: name.to_owned(),
            }),
        }
    }
}

impl Display for SubmissionPortContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SubmissionPortContractCheck {
    type Error = SubmissionSubstituteSetupError;

    fn try_from(value: &str) -> SubmissionPortContractCheckAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for SubmissionSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling: {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::ZeroInitialTimestamp => {
                f.write_str("submission port substitute requires a nonzero initial_unix_millis")
            }
            Self::SelfFundedForbidsSponsorBudget { actual_units } => write!(
                f,
                "self_funded submission substitute forbids nonzero sponsor budget: {actual_units}"
            ),
            Self::SponsorBudgetExceedsMaximum {
                actual_units,
                max_units,
            } => write!(
                f,
                "sponsor budget {actual_units} exceeds maximum allowed {max_units}"
            ),
            Self::SponsorCostOutOfBounds {
                funding_mode,
                actual_units,
                min_units,
                max_units,
            } => write!(
                f,
                "per-submission sponsor cost {actual_units} for {} lies outside {min_units}..={max_units}",
                funding_mode.name()
            ),
        }
    }
}

impl Error for SubmissionSubstituteSetupError {}

impl Display for SubmissionSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VirtualClockOverflow {
                current_unix_millis,
                delta_millis,
            } => write!(
                f,
                "virtual clock advance overflowed u64: {current_unix_millis} + {delta_millis}"
            ),
            Self::UnknownSubmissionKey => {
                f.write_str("submission deduplication key is not registered in substitute")
            }
            Self::ConfirmationTierNotSupported { tier } => write!(
                f,
                "confirmation tier {} is not supported by declaration",
                tier.name()
            ),
            Self::ConfirmationTierRegression {
                current_tier,
                requested_tier,
            } => write!(
                f,
                "confirmation tier {} cannot regress below observed tier {}",
                requested_tier.name(),
                current_tier.name()
            ),
            Self::RecordAlreadyObservedRefusal => {
                f.write_str("submission key already holds an immutable observed refusal")
            }
            Self::RecordAlreadyPositiveReceipt => f.write_str(
                "submission key already holds a confirmed positive receipt and cannot record an observed refusal",
            ),
            Self::ObservationPrecedesSubmission {
                submitted_at_unix_millis,
                observed_at_unix_millis,
            } => write!(
                f,
                "observed refusal timestamp {observed_at_unix_millis} precedes submission timestamp {submitted_at_unix_millis}"
            ),
            Self::SelfFundedForbidsSponsorBudget { actual_units } => write!(
                f,
                "self_funded submission substitute forbids nonzero sponsor budget update: {actual_units}"
            ),
            Self::SponsorBudgetExceedsMaximum {
                actual_units,
                max_units,
            } => write!(
                f,
                "sponsor budget update {actual_units} exceeds maximum allowed {max_units}"
            ),
        }
    }
}

impl Error for SubmissionSubstituteControlError {}

impl Display for SubmissionSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TransportUnavailable { operation_kind } => write!(
                f,
                "submission substitute transport unavailable for {}",
                operation_kind.name()
            ),
            Self::PolicyRejected { operation_kind } => write!(
                f,
                "submission substitute policy rejected {}",
                operation_kind.name()
            ),
            Self::DeadlineElapsedBeforeBroadcast {
                operation_kind,
                deadline_millis,
            } => write!(
                f,
                "submission substitute deadline {deadline_millis}ms elapsed before broadcast for {}",
                operation_kind.name()
            ),
            Self::BroadcastOutcomeAmbiguous { operation_kind } => write!(
                f,
                "submission substitute broadcast outcome ambiguous for {}",
                operation_kind.name()
            ),
            Self::OnChainExecutionReverted { operation_kind } => write!(
                f,
                "submission substitute on-chain execution reverted for {}",
                operation_kind.name()
            ),
            Self::IntentNonceReplayRefused {
                intent_nonce,
                same_deduplication_key,
            } => write!(
                f,
                "explicit intent nonce {} already consumed (same_deduplication_key={same_deduplication_key})",
                intent_nonce.counter()
            ),
            Self::StaleIntentNonceRefused {
                presented_nonce,
                highest_consumed_nonce,
            } => write!(
                f,
                "stale intent nonce {} refused below or equal to consumed floor {}",
                presented_nonce.counter(),
                highest_consumed_nonce.counter()
            ),
            Self::ProvisionalTransitionConflict {
                existing_status,
                requested_operation,
            } => write!(
                f,
                "provisional transition {} conflicts with existing status {}",
                requested_operation.name(),
                existing_status.name()
            ),
            Self::ClockArithmeticOverflow {
                current_unix_millis,
                delta_millis,
            } => write!(
                f,
                "submission substitute clock arithmetic overflow: {current_unix_millis} + {delta_millis}"
            ),
            Self::ConfirmationControlRejected { target_tier } => write!(
                f,
                "submission substitute confirmation control rejected target tier {}",
                target_tier.name()
            ),
        }
    }
}

impl Error for SubmissionSubstituteMemberError {}

impl Display for SubmissionPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCaseCount {
                actual_cases,
                min_cases,
                max_cases,
            } => write!(
                f,
                "port contract proptest_cases {actual_cases} outside {min_cases}..={max_cases}"
            ),
            Self::ZeroInitialTimestampConfigured => {
                f.write_str("port contract requires nonzero initial_unix_millis")
            }
            Self::MissingTargetChainId { namespace } => write!(
                f,
                "port contract payload omitted target_chain_id for namespace {}",
                namespace.name()
            ),
            Self::TargetChainNamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "port contract target_chain_id namespace {} disagreed with key {}",
                actual_namespace.name(),
                expected_namespace.name()
            ),
            Self::BaselineCallContract(source) => {
                write!(f, "baseline call contract failed: {source}")
            }
            Self::SubjectPreparation { check, source } => write!(
                f,
                "port contract subject preparation failed in {}: {source}",
                check.name()
            ),
            Self::DriverOperationFailed { check, source } => write!(
                f,
                "port contract driver operation failed in {}: {source}",
                check.name()
            ),
            Self::UnexpectedPortError {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "unexpected port error in {} during {}: {source}",
                check.name(),
                operation_kind.name()
            ),
            Self::ReconciliationFailed { check, source } => {
                write!(f, "reconciliation failed in {}: {source}", check.name())
            }
            Self::IdempotencyStoreFailed { check, source } => {
                write!(f, "idempotency store failed in {}: {source}", check.name())
            }
            Self::DeclarationFailed { check, source } => {
                write!(
                    f,
                    "declaration validation failed in {}: {source}",
                    check.name()
                )
            }
            Self::ExpectedRefusalMissing {
                check,
                operation_kind,
            } => write!(
                f,
                "expected refusal missing in {} for {}",
                check.name(),
                operation_kind.name()
            ),
            Self::RefusalDispositionMismatch {
                check,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "refusal disposition mismatch in {}: expected {}, got {}",
                check.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::SingleUseRecoveryMismatch {
                check,
                operation_kind,
            } => write!(
                f,
                "single-use signed intent recovery mismatch in {} for {}",
                check.name(),
                operation_kind.name()
            ),
            Self::StateInvariantMismatch {
                check,
                operation_kind,
            } => write!(
                f,
                "state invariant mismatch in {} for {}",
                check.name(),
                operation_kind.name()
            ),
        }
    }
}

impl Error for SubmissionPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BaselineCallContract(source) => Some(source.as_ref()),
            Self::SubjectPreparation { source, .. }
            | Self::DriverOperationFailed { source, .. }
            | Self::UnexpectedPortError { source, .. } => Some(source.as_ref()),
            Self::ReconciliationFailed { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreFailed { source, .. } => Some(source.as_ref()),
            Self::DeclarationFailed { source, .. } => Some(source.as_ref()),
            Self::InvalidCaseCount { .. }
            | Self::ZeroInitialTimestampConfigured
            | Self::MissingTargetChainId { .. }
            | Self::TargetChainNamespaceMismatch { .. }
            | Self::ExpectedRefusalMissing { .. }
            | Self::RefusalDispositionMismatch { .. }
            | Self::SingleUseRecoveryMismatch { .. }
            | Self::StateInvariantMismatch { .. } => None,
        }
    }
}

impl Debug for SubmissionPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = self
            .shared_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("SubmissionPortSubstitute")
            .field("declaration", &self.declaration)
            .field("active_state", &guard.active_state.name())
            .field("confirmation_mode", &guard.confirmation_mode.name())
            .field("current_unix_millis", &guard.current_unix_millis.get())
            .field(
                "remaining_sponsor_budget_units",
                &guard.remaining_sponsor_budget_units,
            )
            .field("submission_count", &guard.submissions.len())
            .finish()
    }
}

impl Debug for PreparedSubmissionPortContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSubmissionPortContractSubject")
            .field("declaration", &self.declaration)
            .field("current_unix_millis", &self.current_unix_millis)
            .finish_non_exhaustive()
    }
}

impl Debug for SubmissionPortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionPortContractRunnerDeps")
            .finish_non_exhaustive()
    }
}
