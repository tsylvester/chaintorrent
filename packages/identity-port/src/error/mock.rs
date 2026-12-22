//! Reusable `test-support` stub member error and owned-object `Overrides` and `build_*` builders for [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{IdentityCapabilityLayer, IdentityOperationKind, IdentitySlotIdentifier};

use super::interface::{
    BoxedIdentityMemberError, IdentityError, IdentityNonRecoverableDisposition,
    IdentityNonRecoverableMemberSourceErrorParams, IdentityNonRecoverableRefusalErrorParams,
    IdentityRecoverableDisposition, IdentityRecoverableMemberSourceErrorParams,
    IdentityRecoverableRefusalDetail, IdentityRecoverableRefusalErrorParams,
    IdentityRecoveryAction, IdentityReplayedFailureDisposition, IdentityReplayedFailureErrorParams,
};

const DEFAULT_STUB_MEMBER_ERROR_REASON: &str = "stub identity member diagnostic";

/// Concrete-independent synthetic member error proving opaque member-source boxing and reference downcasting without concrete-package dependencies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubIdentityMemberError {
    /// Secret-free deterministic diagnostic reason distinguishing synthetic error instances.
    pub reason: String,
}

impl Display for StubIdentityMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "stub identity member error: {}", self.reason)
    }
}

impl std::error::Error for StubIdentityMemberError {}

/// Optional field overrides for [`build_stub_identity_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StubIdentityMemberErrorOverrides {
    /// Optional replacement secret-free diagnostic reason.
    pub reason: Option<String>,
}

/// Builds a valid deterministic [`StubIdentityMemberError`] with documented defaults and field overrides.
#[must_use]
pub fn build_stub_identity_member_error(
    overrides: StubIdentityMemberErrorOverrides,
) -> StubIdentityMemberError {
    StubIdentityMemberError {
        reason: overrides
            .reason
            .unwrap_or_else(|| DEFAULT_STUB_MEMBER_ERROR_REASON.to_owned()),
    }
}

/// Optional field overrides for [`build_identity_recoverable_member_source_error_params`] and [`build_identity_member_source_error`].
#[derive(Debug, Default)]
pub struct IdentityRecoverableMemberSourceErrorParamsOverrides {
    /// Optional replacement [`IdentityRecoverableDisposition`].
    pub disposition: Option<IdentityRecoverableDisposition>,
    /// Optional replacement [`IdentityOperationKind`].
    pub operation: Option<IdentityOperationKind>,
    /// Optional replacement [`IdentityCapabilityLayer`].
    pub capability_layer: Option<IdentityCapabilityLayer>,
    /// Optional replacement [`IdentityRecoveryAction`].
    pub recovery_action: Option<IdentityRecoveryAction>,
    /// Optional replacement uniquely owned opaque member error source.
    pub member_source: Option<BoxedIdentityMemberError>,
    /// Optional replacement moved unconsumed [`SingleUseWrapper`] inputs.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds valid [`IdentityRecoverableMemberSourceErrorParams`] composing [`build_stub_identity_member_error`] and [`build_single_use_wrapper`].
#[must_use]
pub fn build_identity_recoverable_member_source_error_params(
    overrides: IdentityRecoverableMemberSourceErrorParamsOverrides,
) -> IdentityRecoverableMemberSourceErrorParams {
    IdentityRecoverableMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdentityRecoverableDisposition::PreEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(IdentityOperationKind::BindPublisherAuthority),
        capability_layer: overrides
            .capability_layer
            .unwrap_or(IdentityCapabilityLayer::PostQuantumAnchor),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IdentityRecoveryAction::InspectMemberDiagnostic),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_stub_identity_member_error(
                StubIdentityMemberErrorOverrides::default(),
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_identity_non_recoverable_member_source_error_params`].
#[derive(Debug, Default)]
pub struct IdentityNonRecoverableMemberSourceErrorParamsOverrides {
    /// Optional replacement [`IdentityNonRecoverableDisposition`].
    pub disposition: Option<IdentityNonRecoverableDisposition>,
    /// Optional replacement [`IdentityOperationKind`].
    pub operation: Option<IdentityOperationKind>,
    /// Optional replacement [`IdentityCapabilityLayer`].
    pub capability_layer: Option<IdentityCapabilityLayer>,
    /// Optional replacement [`IdentityRecoveryAction`].
    pub recovery_action: Option<IdentityRecoveryAction>,
    /// Optional replacement uniquely owned opaque member error source.
    pub member_source: Option<BoxedIdentityMemberError>,
}

/// Builds valid [`IdentityNonRecoverableMemberSourceErrorParams`] composing [`build_stub_identity_member_error`].
#[must_use]
pub fn build_identity_non_recoverable_member_source_error_params(
    overrides: IdentityNonRecoverableMemberSourceErrorParamsOverrides,
) -> IdentityNonRecoverableMemberSourceErrorParams {
    IdentityNonRecoverableMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdentityNonRecoverableDisposition::SettledPostEffect),
        operation: overrides
            .operation
            .unwrap_or(IdentityOperationKind::VerifyDidAnchor),
        capability_layer: overrides
            .capability_layer
            .unwrap_or(IdentityCapabilityLayer::PostQuantumAnchor),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IdentityRecoveryAction::InspectMemberDiagnostic),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_stub_identity_member_error(
                StubIdentityMemberErrorOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_identity_recoverable_refusal_error_params`] and [`build_identity_error`].
#[derive(Debug, Default)]
pub struct IdentityRecoverableRefusalErrorParamsOverrides {
    /// Optional replacement [`IdentityRecoverableDisposition`].
    pub disposition: Option<IdentityRecoverableDisposition>,
    /// Optional replacement [`IdentityOperationKind`].
    pub operation: Option<IdentityOperationKind>,
    /// Optional replacement [`IdentityCapabilityLayer`].
    pub capability_layer: Option<IdentityCapabilityLayer>,
    /// Optional replacement [`IdentityRecoveryAction`].
    pub recovery_action: Option<IdentityRecoveryAction>,
    /// Optional replacement [`IdentityRecoverableRefusalDetail`].
    pub detail: Option<IdentityRecoverableRefusalDetail>,
    /// Optional replacement moved unconsumed [`SingleUseWrapper`] inputs.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds valid [`IdentityRecoverableRefusalErrorParams`] composing [`build_single_use_wrapper`].
#[must_use]
pub fn build_identity_recoverable_refusal_error_params(
    overrides: IdentityRecoverableRefusalErrorParamsOverrides,
) -> IdentityRecoverableRefusalErrorParams {
    IdentityRecoverableRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdentityRecoverableDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(IdentityOperationKind::BindPublisherAuthority),
        capability_layer: overrides
            .capability_layer
            .unwrap_or(IdentityCapabilityLayer::PrincipalAccount),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IdentityRecoveryAction::ProvideAcceptedSlotForm),
        detail: overrides
            .detail
            .unwrap_or(IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::Principal,
            }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_identity_non_recoverable_refusal_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityNonRecoverableRefusalErrorParamsOverrides {
    /// Optional replacement [`IdentityNonRecoverableDisposition`].
    pub disposition: Option<IdentityNonRecoverableDisposition>,
    /// Optional replacement [`IdentityOperationKind`].
    pub operation: Option<IdentityOperationKind>,
    /// Optional replacement [`IdentityCapabilityLayer`].
    pub capability_layer: Option<IdentityCapabilityLayer>,
    /// Optional replacement [`IdentityRecoveryAction`].
    pub recovery_action: Option<IdentityRecoveryAction>,
    /// Optional replacement [`IdentityRecoverableRefusalDetail`].
    pub detail: Option<IdentityRecoverableRefusalDetail>,
}

/// Builds valid [`IdentityNonRecoverableRefusalErrorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_identity_non_recoverable_refusal_error_params(
    overrides: IdentityNonRecoverableRefusalErrorParamsOverrides,
) -> IdentityNonRecoverableRefusalErrorParams {
    IdentityNonRecoverableRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdentityNonRecoverableDisposition::AmbiguousInFlight),
        operation: overrides
            .operation
            .unwrap_or(IdentityOperationKind::CommitZeroMaintainerEscrow),
        capability_layer: overrides
            .capability_layer
            .unwrap_or(IdentityCapabilityLayer::KeyCustody),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IdentityRecoveryAction::RetryWithFreshIdempotencyKey),
        detail: overrides
            .detail
            .unwrap_or(IdentityRecoverableRefusalDetail::LiveLeaseConflict),
    }
}

/// Optional field overrides for [`build_identity_replayed_failure_error_params`] and [`build_identity_replayed_failure_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityReplayedFailureErrorParamsOverrides {
    /// Optional replacement [`IdentityReplayedFailureDisposition`].
    pub disposition: Option<IdentityReplayedFailureDisposition>,
    /// Optional replacement [`IdentityOperationKind`].
    pub operation: Option<IdentityOperationKind>,
    /// Optional replacement [`IdentityCapabilityLayer`].
    pub capability_layer: Option<IdentityCapabilityLayer>,
    /// Optional replacement [`IdentityRecoveryAction`].
    pub recovery_action: Option<IdentityRecoveryAction>,
    /// Optional replacement settled [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`IdentityReplayedFailureErrorParams`] composing [`build_observed_settlement_outcome`].
#[must_use]
pub fn build_identity_replayed_failure_error_params(
    overrides: IdentityReplayedFailureErrorParamsOverrides,
) -> IdentityReplayedFailureErrorParams {
    IdentityReplayedFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdentityReplayedFailureDisposition::SettledPostEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(IdentityOperationKind::ConstructDidAnchor),
        capability_layer: overrides
            .capability_layer
            .unwrap_or(IdentityCapabilityLayer::PostQuantumAnchor),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IdentityRecoveryAction::RetryWithFreshIdempotencyKey),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a valid recoverable refusal [`IdentityError`] via [`IdentityError::from_recoverable_refusal`].
#[must_use]
pub fn build_identity_error(
    overrides: IdentityRecoverableRefusalErrorParamsOverrides,
) -> IdentityError {
    IdentityError::from_recoverable_refusal(build_identity_recoverable_refusal_error_params(
        overrides,
    ))
}

/// Builds a valid recoverable opaque member-source [`IdentityError`] via [`IdentityError::from_recoverable_member_source`].
#[must_use]
pub fn build_identity_member_source_error(
    overrides: IdentityRecoverableMemberSourceErrorParamsOverrides,
) -> IdentityError {
    IdentityError::from_recoverable_member_source(
        build_identity_recoverable_member_source_error_params(overrides),
    )
}

/// Builds a valid settled replayed-failure [`IdentityError`] via [`IdentityError::from_replayed_failure`].
#[must_use]
pub fn build_identity_replayed_failure_error(
    overrides: IdentityReplayedFailureErrorParamsOverrides,
) -> IdentityError {
    IdentityError::from_replayed_failure(build_identity_replayed_failure_error_params(overrides))
}
