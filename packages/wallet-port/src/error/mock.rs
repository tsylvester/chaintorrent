//! Reusable `test-support` synthetic member error and owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::WalletIdentifier;

use super::interface::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, PostCustodyMemberWalletErrorParams,
    PostCustodyWalletDisposition, RecoverableMemberWalletErrorParams, RecoverableWalletDisposition,
    ReplayedWalletDisposition, ReplayedWalletFailureErrorParams, ValidatedWalletErrorCause,
    ValidatedWalletErrorParams, WalletDisposition, WalletError, WalletErrorCause,
    WalletErrorConstructorParams, WalletErrorInvariantError,
    WalletErrorInvariantErrorConstructorParams, WalletErrorParts, WalletErrorValidationReason,
    WalletFailedCapability, WalletRecoveryAction,
};

const DEFAULT_SAMPLE_MEMBER_DIAGNOSTIC_CODE: u16 = 1_001;

/// Synthetic member error proving opaque member-source boxing and reference downcasting without concrete-package dependencies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleWalletMemberError {
    /// External wallet member identifier owning the synthetic error.
    pub member_id: WalletIdentifier,
    /// Deterministic diagnostic code distinguishing sample error instances.
    pub diagnostic_code: u16,
}

impl Display for SampleWalletMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample wallet member error (member={}, code={})",
            self.member_id.name(),
            self.diagnostic_code
        )
    }
}

impl std::error::Error for SampleWalletMemberError {}

/// Optional field overrides for [`build_sample_wallet_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleWalletMemberErrorOverrides {
    /// Optional replacement [`WalletIdentifier`].
    pub member_id: Option<WalletIdentifier>,
    /// Optional replacement diagnostic code.
    pub diagnostic_code: Option<u16>,
}

/// Builds a deterministic [`SampleWalletMemberError`] with documented defaults and field overrides.
#[must_use]
pub fn build_sample_wallet_member_error(
    overrides: SampleWalletMemberErrorOverrides,
) -> SampleWalletMemberError {
    SampleWalletMemberError {
        member_id: overrides.member_id.unwrap_or(WalletIdentifier::Eip1193),
        diagnostic_code: overrides
            .diagnostic_code
            .unwrap_or(DEFAULT_SAMPLE_MEMBER_DIAGNOSTIC_CODE),
    }
}

/// Optional field overrides for [`build_wallet_error_constructor_params`] and [`build_wallet_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WalletErrorConstructorParamsOverrides {
    /// Optional replacement [`WalletDisposition`].
    pub disposition: Option<WalletDisposition>,
    /// Optional replacement [`WalletFailedCapability`].
    pub failed_capability: Option<WalletFailedCapability>,
    /// Optional replacement `Option<WalletIdentifier>` (`Some(None)` clears, `Some(Some(id))` populates).
    pub member_id: Option<Option<WalletIdentifier>>,
    /// Optional replacement [`WalletRecoveryAction`].
    pub recovery_action: Option<WalletRecoveryAction>,
    /// Optional replacement [`WalletErrorCause`].
    pub cause: Option<WalletErrorCause>,
    /// Optional replacement `Option<SingleUseWrapper>` (`Some(None)` clears, `Some(Some(ticket))` populates).
    pub unconsumed_presence_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`WalletErrorConstructorParams`] defaulting to a recoverable pre-effect [`SampleWalletMemberError`] without a presence ticket.
#[must_use]
pub fn build_wallet_error_constructor_params(
    overrides: WalletErrorConstructorParamsOverrides,
) -> WalletErrorConstructorParams {
    WalletErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(WalletDisposition::PreEffectFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(WalletFailedCapability::ExplicitNonceIntentSigning),
        member_id: overrides
            .member_id
            .unwrap_or(Some(WalletIdentifier::Eip1193)),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(WalletRecoveryAction::RetryPromptOrSelectLocalCustody),
        cause: overrides.cause.unwrap_or_else(|| {
            WalletErrorCause::MemberSource(Box::new(build_sample_wallet_member_error(
                SampleWalletMemberErrorOverrides::default(),
            )))
        }),
        unconsumed_presence_ticket: overrides.unconsumed_presence_ticket.unwrap_or(None),
    }
}

/// Builds a validated [`WalletError`] via [`WalletError::try_new`].
#[must_use]
pub fn build_wallet_error(overrides: WalletErrorConstructorParamsOverrides) -> WalletError {
    WalletError::try_new(build_wallet_error_constructor_params(overrides))
        .expect("built WalletErrorConstructorParams satisfy disposition and replay invariants")
}

/// Optional field overrides for [`build_validated_wallet_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ValidatedWalletErrorParamsOverrides {
    /// Optional replacement [`WalletFailedCapability`].
    pub failed_capability: Option<WalletFailedCapability>,
    /// Optional replacement `Option<WalletIdentifier>`.
    pub member_id: Option<Option<WalletIdentifier>>,
    /// Optional replacement [`WalletRecoveryAction`].
    pub recovery_action: Option<WalletRecoveryAction>,
    /// Optional replacement [`ValidatedWalletErrorCause`].
    pub cause: Option<ValidatedWalletErrorCause>,
}

/// Builds valid [`ValidatedWalletErrorParams`] defaulting to `RecoverableMemberSource`.
#[must_use]
pub fn build_validated_wallet_error_params(
    overrides: ValidatedWalletErrorParamsOverrides,
) -> ValidatedWalletErrorParams {
    ValidatedWalletErrorParams {
        failed_capability: overrides
            .failed_capability
            .unwrap_or(WalletFailedCapability::ExplicitNonceIntentSigning),
        member_id: overrides
            .member_id
            .unwrap_or(Some(WalletIdentifier::Eip1193)),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(WalletRecoveryAction::RetryPromptOrSelectLocalCustody),
        cause: overrides.cause.unwrap_or_else(|| {
            ValidatedWalletErrorCause::RecoverableMemberSource {
                disposition: RecoverableWalletDisposition::PreEffectFailure,
                source: Box::new(build_sample_wallet_member_error(
                    SampleWalletMemberErrorOverrides::default(),
                )),
                unconsumed_presence_ticket: None,
            }
        }),
    }
}

/// Optional field overrides for [`build_live_wallet_refusal_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LiveWalletRefusalErrorParamsOverrides {
    /// Optional replacement [`RecoverableWalletDisposition`].
    pub disposition: Option<RecoverableWalletDisposition>,
    /// Optional replacement [`WalletFailedCapability`].
    pub failed_capability: Option<WalletFailedCapability>,
    /// Optional replacement `Option<WalletIdentifier>`.
    pub member_id: Option<Option<WalletIdentifier>>,
    /// Optional replacement [`WalletRecoveryAction`].
    pub recovery_action: Option<WalletRecoveryAction>,
    /// Optional replacement [`LiveWalletRefusalDetail`].
    pub detail: Option<LiveWalletRefusalDetail>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`LiveWalletRefusalErrorParams`] defaulting to a live lease-conflict value refusal.
#[must_use]
pub fn build_live_wallet_refusal_error_params(
    overrides: LiveWalletRefusalErrorParamsOverrides,
) -> LiveWalletRefusalErrorParams {
    LiveWalletRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(RecoverableWalletDisposition::ValueRefusal),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(WalletFailedCapability::ReceiptAndIsolationGate),
        member_id: overrides
            .member_id
            .unwrap_or(Some(WalletIdentifier::Eip1193)),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(WalletRecoveryAction::CorrectRequestOrAccessScope),
        detail: overrides
            .detail
            .unwrap_or(LiveWalletRefusalDetail::LiveLeaseConflict),
        unconsumed_presence_ticket: overrides.unconsumed_presence_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_replayed_wallet_failure_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayedWalletFailureErrorParamsOverrides {
    /// Optional replacement [`ReplayedWalletDisposition`].
    pub disposition: Option<ReplayedWalletDisposition>,
    /// Optional replacement [`WalletFailedCapability`].
    pub failed_capability: Option<WalletFailedCapability>,
    /// Optional replacement `Option<WalletIdentifier>`.
    pub member_id: Option<Option<WalletIdentifier>>,
    /// Optional replacement [`WalletRecoveryAction`].
    pub recovery_action: Option<WalletRecoveryAction>,
    /// Optional replacement boxed [`ObservedSettlementOutcome`].
    pub outcome: Option<Box<ObservedSettlementOutcome>>,
}

/// Builds valid [`ReplayedWalletFailureErrorParams`] defaulting to a settled post-effect replayed outcome.
#[must_use]
pub fn build_replayed_wallet_failure_error_params(
    overrides: ReplayedWalletFailureErrorParamsOverrides,
) -> ReplayedWalletFailureErrorParams {
    ReplayedWalletFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ReplayedWalletDisposition::SettledPostEffect),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(WalletFailedCapability::ExplicitNonceIntentSigning),
        member_id: overrides
            .member_id
            .unwrap_or(Some(WalletIdentifier::WalletConnect)),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(WalletRecoveryAction::InspectTransportOrReconcileKey),
        outcome: overrides.outcome.unwrap_or_else(|| {
            Box::new(build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_wallet_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WalletErrorPartsOverrides {
    /// Optional replacement [`WalletDisposition`].
    pub disposition: Option<WalletDisposition>,
    /// Optional replacement [`WalletFailedCapability`].
    pub failed_capability: Option<WalletFailedCapability>,
    /// Optional replacement `Option<WalletIdentifier>`.
    pub member_id: Option<Option<WalletIdentifier>>,
    /// Optional replacement [`WalletRecoveryAction`].
    pub recovery_action: Option<WalletRecoveryAction>,
    /// Optional replacement [`WalletErrorCause`].
    pub cause: Option<WalletErrorCause>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`WalletErrorParts`] aligned with [`build_wallet_error_constructor_params`].
#[must_use]
pub fn build_wallet_error_parts(overrides: WalletErrorPartsOverrides) -> WalletErrorParts {
    WalletErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(WalletDisposition::PreEffectFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(WalletFailedCapability::ExplicitNonceIntentSigning),
        member_id: overrides
            .member_id
            .unwrap_or(Some(WalletIdentifier::Eip1193)),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(WalletRecoveryAction::RetryPromptOrSelectLocalCustody),
        cause: overrides.cause.unwrap_or_else(|| {
            WalletErrorCause::MemberSource(Box::new(build_sample_wallet_member_error(
                SampleWalletMemberErrorOverrides::default(),
            )))
        }),
        unconsumed_presence_ticket: overrides.unconsumed_presence_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_wallet_error_invariant_error_constructor_params`] and [`build_wallet_error_invariant_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WalletErrorInvariantErrorConstructorParamsOverrides {
    /// Optional replacement [`WalletErrorValidationReason`].
    pub reason: Option<WalletErrorValidationReason>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`WalletErrorInvariantErrorConstructorParams`] defaulting to `SingleUseTicketForbiddenOnReplayedFailure` without a ticket.
#[must_use]
pub fn build_wallet_error_invariant_error_constructor_params(
    overrides: WalletErrorInvariantErrorConstructorParamsOverrides,
) -> WalletErrorInvariantErrorConstructorParams {
    WalletErrorInvariantErrorConstructorParams {
        reason: overrides
            .reason
            .unwrap_or(WalletErrorValidationReason::SingleUseTicketForbiddenOnReplayedFailure),
        unconsumed_presence_ticket: overrides.unconsumed_presence_ticket.unwrap_or(None),
    }
}

/// Builds a [`WalletErrorInvariantError`] via [`WalletErrorInvariantError::new`].
#[must_use]
pub fn build_wallet_error_invariant_error(
    overrides: WalletErrorInvariantErrorConstructorParamsOverrides,
) -> WalletErrorInvariantError {
    WalletErrorInvariantError::new(build_wallet_error_invariant_error_constructor_params(
        overrides,
    ))
}

/// Parameter-free field overrides for [`build_recoverable_member_wallet_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoverableMemberWalletErrorParamsOverrides {
    /// Optional replacement [`RecoverableWalletDisposition`].
    pub disposition: Option<RecoverableWalletDisposition>,
    /// Optional replacement [`WalletFailedCapability`].
    pub failed_capability: Option<WalletFailedCapability>,
    /// Optional replacement [`WalletIdentifier`].
    pub member_id: Option<WalletIdentifier>,
    /// Optional replacement [`WalletRecoveryAction`].
    pub recovery_action: Option<WalletRecoveryAction>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds [`RecoverableMemberWalletErrorParams`] from a handed typed member error `source` ahead of non-generic `overrides`.
#[must_use]
pub fn build_recoverable_member_wallet_error_params<E>(
    source: E,
    overrides: RecoverableMemberWalletErrorParamsOverrides,
) -> RecoverableMemberWalletErrorParams<E> {
    RecoverableMemberWalletErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(RecoverableWalletDisposition::PreEffectFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(WalletFailedCapability::ExplicitNonceIntentSigning),
        member_id: overrides.member_id.unwrap_or(WalletIdentifier::Eip1193),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(WalletRecoveryAction::RetryPromptOrSelectLocalCustody),
        source,
        unconsumed_presence_ticket: overrides.unconsumed_presence_ticket.unwrap_or(None),
    }
}

/// Parameter-free field overrides for [`build_post_custody_member_wallet_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PostCustodyMemberWalletErrorParamsOverrides {
    /// Optional replacement [`PostCustodyWalletDisposition`].
    pub disposition: Option<PostCustodyWalletDisposition>,
    /// Optional replacement [`WalletFailedCapability`].
    pub failed_capability: Option<WalletFailedCapability>,
    /// Optional replacement [`WalletIdentifier`].
    pub member_id: Option<WalletIdentifier>,
    /// Optional replacement [`WalletRecoveryAction`].
    pub recovery_action: Option<WalletRecoveryAction>,
}

/// Builds [`PostCustodyMemberWalletErrorParams`] from a handed typed member error `source` ahead of non-generic `overrides`.
#[must_use]
pub fn build_post_custody_member_wallet_error_params<E>(
    source: E,
    overrides: PostCustodyMemberWalletErrorParamsOverrides,
) -> PostCustodyMemberWalletErrorParams<E> {
    PostCustodyMemberWalletErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodyWalletDisposition::AmbiguousInFlight),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(WalletFailedCapability::ExplicitNonceIntentSigning),
        member_id: overrides
            .member_id
            .unwrap_or(WalletIdentifier::WalletConnect),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(WalletRecoveryAction::InspectTransportOrReconcileKey),
        source,
    }
}
