//! Reusable `test-support` builders (`*Overrides` and `build_*`) for [`super`] owned error structures and parameter structs.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, build_execution_stage_idempotency_key,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, build_single_use_wrapper};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsInputSlot, PlatformPathsSlot, StoreRootKind,
};

use super::interface::{
    MemberSourceErrorParams, NonRecoveryPlatformPathsDisposition,
    NonReplayPlatformPathsRefusalDetail, OpaqueMemberError, PlatformPathsDisposition,
    PlatformPathsError, PlatformPathsErrorCause, PlatformPathsErrorConstructionError,
    PlatformPathsErrorConstructorParams, PlatformPathsErrorInvalidRecoveryReason,
    PlatformPathsFailedCapability, PlatformPathsFailureContext, PlatformPathsRecoveryAction,
    PlatformPathsRefusalDetail, PreEffectMemberSourceRecoveryParams,
    PreEffectPlatformPathsDisposition, PreEffectRefusalRecoveryParams, RefusalDetailErrorParams,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DefaultMockMemberError;

impl std::fmt::Display for DefaultMockMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("mock platform-paths member error")
    }
}

impl std::error::Error for DefaultMockMemberError {}

fn default_opaque_member_error() -> OpaqueMemberError {
    Box::new(DefaultMockMemberError)
}

/// Optional field overrides for [`build_platform_paths_failure_context`].
///
/// Optional context fields are wrapped in `Option<Option<...>>` so callers can leave defaults
/// unchanged (`None`), clear them (`Some(None)`), or replace them (`Some(Some(value))`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsFailureContextOverrides {
    /// Optional replacement for `execution_key`.
    pub execution_key: Option<Option<ExecutionStageIdempotencyKey>>,
    /// Optional replacement for `member`.
    pub member: Option<Option<PlatformPathsIdentifier>>,
    /// Optional replacement for `principal_form`.
    pub principal_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional replacement for `store_root`.
    pub store_root: Option<Option<StoreRootKind>>,
    /// Optional replacement for `failed_capability`.
    pub failed_capability: Option<PlatformPathsFailedCapability>,
    /// Optional replacement for `recovery_action`.
    pub recovery_action: Option<PlatformPathsRecoveryAction>,
}

/// Builds a valid [`PlatformPathsFailureContext`] with documented defaults and field overrides.
#[must_use]
pub fn build_platform_paths_failure_context(
    overrides: PlatformPathsFailureContextOverrides,
) -> PlatformPathsFailureContext {
    PlatformPathsFailureContext {
        execution_key: overrides
            .execution_key
            .unwrap_or_else(|| Some(build_execution_stage_idempotency_key(Default::default()))),
        member: overrides
            .member
            .unwrap_or(Some(PlatformPathsIdentifier::Linux)),
        principal_form: overrides
            .principal_form
            .unwrap_or(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
        store_root: overrides.store_root.unwrap_or(Some(StoreRootKind::Config)),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair),
    }
}

/// Optional field overrides for [`build_member_source_error_params`].
#[derive(Debug, Default)]
pub struct MemberSourceErrorParamsOverrides {
    /// Optional replacement [`PlatformPathsDisposition`].
    pub disposition: Option<PlatformPathsDisposition>,
    /// Optional replacement [`PlatformPathsFailureContext`].
    pub context: Option<PlatformPathsFailureContext>,
    /// Optional replacement uniquely owned [`OpaqueMemberError`].
    pub source: Option<OpaqueMemberError>,
}

/// Builds a valid [`MemberSourceErrorParams`] defaulting to `PreEffectFailure` and a mock opaque member error.
#[must_use]
pub fn build_member_source_error_params(
    overrides: MemberSourceErrorParamsOverrides,
) -> MemberSourceErrorParams {
    MemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PlatformPathsDisposition::PreEffectFailure),
        context: overrides
            .context
            .unwrap_or_else(|| build_platform_paths_failure_context(Default::default())),
        source: overrides.source.unwrap_or_else(default_opaque_member_error),
    }
}

/// Optional field overrides for [`build_pre_effect_member_source_recovery_params`].
#[derive(Debug, Default)]
pub struct PreEffectMemberSourceRecoveryParamsOverrides {
    /// Optional replacement [`PreEffectPlatformPathsDisposition`].
    pub disposition: Option<PreEffectPlatformPathsDisposition>,
    /// Optional replacement [`PlatformPathsFailureContext`].
    pub context: Option<PlatformPathsFailureContext>,
    /// Optional replacement uniquely owned [`OpaqueMemberError`].
    pub source: Option<OpaqueMemberError>,
    /// Optional replacement unconsumed move-only [`SingleUseWrapper`] vector.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`PreEffectMemberSourceRecoveryParams`] carrying one default unconsumed single-use wrapper.
#[must_use]
pub fn build_pre_effect_member_source_recovery_params(
    overrides: PreEffectMemberSourceRecoveryParamsOverrides,
) -> PreEffectMemberSourceRecoveryParams {
    PreEffectMemberSourceRecoveryParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectPlatformPathsDisposition::PreEffectFailure),
        context: overrides
            .context
            .unwrap_or_else(|| build_platform_paths_failure_context(Default::default())),
        source: overrides.source.unwrap_or_else(default_opaque_member_error),
        unconsumed_single_use_inputs: overrides
            .unconsumed_single_use_inputs
            .unwrap_or_else(|| vec![build_single_use_wrapper(Default::default())]),
    }
}

/// Optional field overrides for [`build_refusal_detail_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RefusalDetailErrorParamsOverrides {
    /// Optional replacement [`PlatformPathsDisposition`].
    pub disposition: Option<PlatformPathsDisposition>,
    /// Optional replacement [`PlatformPathsFailureContext`].
    pub context: Option<PlatformPathsFailureContext>,
    /// Optional replacement [`PlatformPathsRefusalDetail`].
    pub detail: Option<PlatformPathsRefusalDetail>,
}

/// Builds a valid [`RefusalDetailErrorParams`] defaulting to `ValueRefusal` and `ReceiptFormRefusal`.
#[must_use]
pub fn build_refusal_detail_error_params(
    overrides: RefusalDetailErrorParamsOverrides,
) -> RefusalDetailErrorParams {
    RefusalDetailErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PlatformPathsDisposition::ValueRefusal),
        context: overrides
            .context
            .unwrap_or_else(|| build_platform_paths_failure_context(Default::default())),
        detail: overrides
            .detail
            .unwrap_or(PlatformPathsRefusalDetail::ReceiptFormRefusal {
                expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            }),
    }
}

/// Optional field overrides for [`build_pre_effect_refusal_recovery_params`].
#[derive(Debug, Default)]
pub struct PreEffectRefusalRecoveryParamsOverrides {
    /// Optional replacement [`PreEffectPlatformPathsDisposition`].
    pub disposition: Option<PreEffectPlatformPathsDisposition>,
    /// Optional replacement [`PlatformPathsFailureContext`].
    pub context: Option<PlatformPathsFailureContext>,
    /// Optional replacement [`NonReplayPlatformPathsRefusalDetail`].
    pub detail: Option<NonReplayPlatformPathsRefusalDetail>,
    /// Optional replacement unconsumed move-only [`SingleUseWrapper`] vector.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`PreEffectRefusalRecoveryParams`] carrying one default unconsumed single-use wrapper.
#[must_use]
pub fn build_pre_effect_refusal_recovery_params(
    overrides: PreEffectRefusalRecoveryParamsOverrides,
) -> PreEffectRefusalRecoveryParams {
    PreEffectRefusalRecoveryParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectPlatformPathsDisposition::ValueRefusal),
        context: overrides
            .context
            .unwrap_or_else(|| build_platform_paths_failure_context(Default::default())),
        detail: overrides.detail.unwrap_or(
            NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
                expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            },
        ),
        unconsumed_single_use_inputs: overrides
            .unconsumed_single_use_inputs
            .unwrap_or_else(|| vec![build_single_use_wrapper(Default::default())]),
    }
}

/// Optional field overrides for [`build_platform_paths_error_constructor_params`] and [`build_platform_paths_error`].
#[derive(Debug, Default)]
pub struct PlatformPathsErrorConstructorParamsOverrides {
    /// Optional replacement [`PlatformPathsDisposition`].
    pub disposition: Option<PlatformPathsDisposition>,
    /// Optional replacement [`PlatformPathsFailureContext`].
    pub context: Option<PlatformPathsFailureContext>,
    /// Optional replacement [`PlatformPathsErrorCause`].
    pub cause: Option<PlatformPathsErrorCause>,
    /// Optional replacement unconsumed move-only [`SingleUseWrapper`] vector.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`PlatformPathsErrorConstructorParams`] defaulting to `PreEffectFailure`, a mock opaque member source, and zero single-use inputs.
#[must_use]
pub fn build_platform_paths_error_constructor_params(
    overrides: PlatformPathsErrorConstructorParamsOverrides,
) -> PlatformPathsErrorConstructorParams {
    PlatformPathsErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PlatformPathsDisposition::PreEffectFailure),
        context: overrides
            .context
            .unwrap_or_else(|| build_platform_paths_failure_context(Default::default())),
        cause: overrides.cause.unwrap_or_else(|| {
            PlatformPathsErrorCause::MemberSource(default_opaque_member_error())
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a validated [`PlatformPathsError`] via [`PlatformPathsError::try_new`].
#[must_use]
pub fn build_platform_paths_error(
    overrides: PlatformPathsErrorConstructorParamsOverrides,
) -> PlatformPathsError {
    PlatformPathsError::try_new(build_platform_paths_error_constructor_params(overrides))
        .expect("built PlatformPathsErrorConstructorParams satisfy pre-effect non-replay recovery invariants")
}

/// Optional field overrides for [`build_platform_paths_error_construction_error`].
#[derive(Debug, Default)]
pub struct PlatformPathsErrorConstructionErrorOverrides {
    /// Optional replacement [`PlatformPathsErrorInvalidRecoveryReason`].
    pub reason: Option<PlatformPathsErrorInvalidRecoveryReason>,
    /// Optional replacement non-empty unconsumed [`SingleUseWrapper`] vector.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a validated [`PlatformPathsErrorConstructionError`] by driving [`PlatformPathsError::try_new`] with the matching disallowed recovery combination.
#[must_use]
pub fn build_platform_paths_error_construction_error(
    overrides: PlatformPathsErrorConstructionErrorOverrides,
) -> PlatformPathsErrorConstructionError {
    let reason = overrides.reason.unwrap_or(
        PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
            disposition: NonRecoveryPlatformPathsDisposition::SettledPostEffect,
        },
    );
    let unconsumed_single_use_inputs = overrides
        .unconsumed_single_use_inputs
        .unwrap_or_else(|| vec![build_single_use_wrapper(Default::default())]);
    let params = match reason {
        PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition { disposition } => {
            build_platform_paths_error_constructor_params(
                PlatformPathsErrorConstructorParamsOverrides {
                    disposition: Some(disposition.into_disposition()),
                    unconsumed_single_use_inputs: Some(unconsumed_single_use_inputs),
                    ..Default::default()
                },
            )
        }
        PlatformPathsErrorInvalidRecoveryReason::ReplayedFailureCarry => {
            build_platform_paths_error_constructor_params(
                PlatformPathsErrorConstructorParamsOverrides {
                    disposition: Some(PlatformPathsDisposition::ValueRefusal),
                    cause: Some(PlatformPathsErrorCause::RefusalDetail(
                        PlatformPathsRefusalDetail::ReplayedFailure {
                            outcome: build_observed_settlement_outcome(Default::default()),
                        },
                    )),
                    unconsumed_single_use_inputs: Some(unconsumed_single_use_inputs),
                    ..Default::default()
                },
            )
        }
    };
    PlatformPathsError::try_new(params).expect_err(
        "built PlatformPathsErrorConstructionErrorOverrides trigger a disallowed recovery refusal",
    )
}
