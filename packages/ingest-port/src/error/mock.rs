//! Reusable `test-support` builders (`*Overrides` and `build_*`) and [`SyntheticIngestMemberError`] trait implementations for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{IngestIdentifier, IngestInputSlot, IngestOperationKind};

use super::interface::{
    DecomposedIngestError, IngestDisposition, IngestError, IngestErrorCauseInput,
    IngestErrorConstructionError, IngestErrorConstructorParams, IngestErrorValidationError,
    IngestFailedCapability, IngestRecoveryAction, IngestRefusalDetail,
    NonRecoverableIngestRefusalDetail, NonRecoverableRefusalIngestErrorParams,
    PostCustodyIngestDisposition, PostCustodyMemberIngestErrorParams, PreEffectIngestDisposition,
    PreEffectMemberIngestErrorParams, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams, SyntheticIngestMemberError,
};

const DEFAULT_SOURCE_ID: IngestIdentifier = IngestIdentifier::Npm;
const DEFAULT_OPERATION_KIND: IngestOperationKind = IngestOperationKind::FetchUpstreamTarball;
const DEFAULT_SYNTHETIC_DETAIL_CODE: u16 = 4_001;

impl Display for SyntheticIngestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "synthetic ingest member error (operation={}, detail_code={})",
            self.failed_operation.name(),
            self.detail_code
        )
    }
}

impl Error for SyntheticIngestMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

/// Optional field overrides for [`build_synthetic_ingest_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyntheticIngestMemberErrorOverrides {
    /// Optional replacement [`IngestOperationKind`].
    pub failed_operation: Option<IngestOperationKind>,
    /// Optional replacement deterministic numeric detail code.
    pub detail_code: Option<u16>,
}

/// Builds a valid [`SyntheticIngestMemberError`] with deterministic secret-free defaults.
#[must_use]
pub fn build_synthetic_ingest_member_error(
    overrides: SyntheticIngestMemberErrorOverrides,
) -> SyntheticIngestMemberError {
    SyntheticIngestMemberError {
        failed_operation: overrides.failed_operation.unwrap_or(DEFAULT_OPERATION_KIND),
        detail_code: overrides
            .detail_code
            .unwrap_or(DEFAULT_SYNTHETIC_DETAIL_CODE),
    }
}

/// Optional field overrides for [`build_ingest_error_constructor_params`] and [`build_ingest_error`].
#[derive(Debug, Default)]
pub struct IngestErrorConstructorParamsOverrides {
    /// Optional replacement [`IngestIdentifier`].
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement [`IngestOperationKind`].
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`IngestDisposition`].
    pub disposition: Option<IngestDisposition>,
    /// Optional replacement [`IngestFailedCapability`].
    pub failed_capability: Option<IngestFailedCapability>,
    /// Optional replacement [`IngestRecoveryAction`].
    pub recovery_action: Option<IngestRecoveryAction>,
    /// Optional replacement [`IngestErrorCauseInput`].
    pub cause: Option<IngestErrorCauseInput>,
    /// Optional replacement `BTreeMap<IngestInputSlot, SingleUseWrapper>`.
    pub unconsumed_single_use_inputs: Option<BTreeMap<IngestInputSlot, SingleUseWrapper>>,
}

/// Builds valid [`IngestErrorConstructorParams`] aligned with canonical refusal-detail projections by default.
#[must_use]
pub fn build_ingest_error_constructor_params(
    overrides: IngestErrorConstructorParamsOverrides,
) -> IngestErrorConstructorParams {
    let source_id = overrides.source_id.unwrap_or(DEFAULT_SOURCE_ID);
    let operation_kind = overrides.operation_kind.unwrap_or(DEFAULT_OPERATION_KIND);
    let cause = overrides
        .cause
        .unwrap_or_else(|| match overrides.disposition {
            None | Some(IngestDisposition::ValueRefusal) => {
                IngestErrorCauseInput::RefusalDetail(IngestRefusalDetail::UpstreamPackageNotFound {
                    source_id,
                })
            }
            Some(
                IngestDisposition::PreEffectFailure
                | IngestDisposition::SettledPostEffectFailure
                | IngestDisposition::AmbiguousInFlightFailure,
            ) => IngestErrorCauseInput::MemberSource(Box::new(
                build_synthetic_ingest_member_error(SyntheticIngestMemberErrorOverrides {
                    failed_operation: Some(operation_kind),
                    detail_code: None,
                }),
            )),
        });
    let (default_disposition, default_capability, default_recovery) = match &cause {
        IngestErrorCauseInput::MemberSource(_) => (
            IngestDisposition::PreEffectFailure,
            IngestFailedCapability::UpstreamTransport,
            IngestRecoveryAction::FallbackToSwarmGrantOrCache,
        ),
        IngestErrorCauseInput::RefusalDetail(detail) => (
            detail.canonical_disposition(),
            detail.failed_capability(),
            detail.recovery_action(),
        ),
    };
    IngestErrorConstructorParams {
        source_id,
        operation_kind,
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        disposition: overrides.disposition.unwrap_or(default_disposition),
        failed_capability: overrides.failed_capability.unwrap_or(default_capability),
        recovery_action: overrides.recovery_action.unwrap_or(default_recovery),
        cause,
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a validated [`IngestError`] via [`IngestError::try_new`] from [`build_ingest_error_constructor_params`].
#[must_use]
pub fn build_ingest_error(overrides: IngestErrorConstructorParamsOverrides) -> IngestError {
    IngestError::try_new(build_ingest_error_constructor_params(overrides))
        .expect("built IngestErrorConstructorParams satisfy IngestError invariants")
}

/// Optional field overrides for [`build_pre_effect_member_ingest_error_params`] and [`build_pre_effect_member_ingest_error`].
#[derive(Debug, Default)]
pub struct PreEffectMemberIngestErrorParamsOverrides {
    /// Optional replacement [`IngestIdentifier`].
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement [`IngestOperationKind`].
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`PreEffectIngestDisposition`].
    pub disposition: Option<PreEffectIngestDisposition>,
    /// Optional replacement [`IngestFailedCapability`].
    pub failed_capability: Option<IngestFailedCapability>,
    /// Optional replacement [`IngestRecoveryAction`].
    pub recovery_action: Option<IngestRecoveryAction>,
    /// Optional replacement opaque thread-safe member error source.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
    /// Optional replacement `BTreeMap<IngestInputSlot, SingleUseWrapper>`.
    pub unconsumed_single_use_inputs: Option<BTreeMap<IngestInputSlot, SingleUseWrapper>>,
}

/// Builds valid [`PreEffectMemberIngestErrorParams`] defaulting to `PreEffectFailure` with [`SyntheticIngestMemberError`].
#[must_use]
pub fn build_pre_effect_member_ingest_error_params(
    overrides: PreEffectMemberIngestErrorParamsOverrides,
) -> PreEffectMemberIngestErrorParams {
    let operation_kind = overrides.operation_kind.unwrap_or(DEFAULT_OPERATION_KIND);
    PreEffectMemberIngestErrorParams {
        source_id: overrides.source_id.unwrap_or(DEFAULT_SOURCE_ID),
        operation_kind,
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectIngestDisposition::PreEffectFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(IngestFailedCapability::UpstreamTransport),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IngestRecoveryAction::FallbackToSwarmGrantOrCache),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_synthetic_ingest_member_error(
                SyntheticIngestMemberErrorOverrides {
                    failed_operation: Some(operation_kind),
                    detail_code: None,
                },
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds an [`IngestError`] via [`IngestError::from_pre_effect_member_source`].
#[must_use]
pub fn build_pre_effect_member_ingest_error(
    overrides: PreEffectMemberIngestErrorParamsOverrides,
) -> IngestError {
    IngestError::from_pre_effect_member_source(build_pre_effect_member_ingest_error_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_post_custody_member_ingest_error_params`] and [`build_post_custody_member_ingest_error`].
#[derive(Debug, Default)]
pub struct PostCustodyMemberIngestErrorParamsOverrides {
    /// Optional replacement [`IngestIdentifier`].
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement [`IngestOperationKind`].
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`PostCustodyIngestDisposition`].
    pub disposition: Option<PostCustodyIngestDisposition>,
    /// Optional replacement [`IngestFailedCapability`].
    pub failed_capability: Option<IngestFailedCapability>,
    /// Optional replacement [`IngestRecoveryAction`].
    pub recovery_action: Option<IngestRecoveryAction>,
    /// Optional replacement opaque thread-safe member error source.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

/// Builds valid [`PostCustodyMemberIngestErrorParams`] defaulting to `AmbiguousInFlightFailure` with [`SyntheticIngestMemberError`].
#[must_use]
pub fn build_post_custody_member_ingest_error_params(
    overrides: PostCustodyMemberIngestErrorParamsOverrides,
) -> PostCustodyMemberIngestErrorParams {
    let operation_kind = overrides.operation_kind.unwrap_or(DEFAULT_OPERATION_KIND);
    PostCustodyMemberIngestErrorParams {
        source_id: overrides.source_id.unwrap_or(DEFAULT_SOURCE_ID),
        operation_kind,
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodyIngestDisposition::AmbiguousInFlightFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(IngestFailedCapability::FamilyDispatch),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IngestRecoveryAction::ReconcileOrEscalateInFlightKey),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_synthetic_ingest_member_error(
                SyntheticIngestMemberErrorOverrides {
                    failed_operation: Some(operation_kind),
                    detail_code: None,
                },
            ))
        }),
    }
}

/// Builds an [`IngestError`] via [`IngestError::from_post_custody_member_source`].
#[must_use]
pub fn build_post_custody_member_ingest_error(
    overrides: PostCustodyMemberIngestErrorParamsOverrides,
) -> IngestError {
    IngestError::from_post_custody_member_source(build_post_custody_member_ingest_error_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_recoverable_refusal_ingest_error_params`] and [`build_recoverable_refusal_ingest_error`].
#[derive(Debug, Default)]
pub struct RecoverableRefusalIngestErrorParamsOverrides {
    /// Optional replacement [`IngestIdentifier`].
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement [`IngestOperationKind`].
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`RecoverableIngestRefusalDetail`].
    pub detail: Option<RecoverableIngestRefusalDetail>,
    /// Optional replacement `BTreeMap<IngestInputSlot, SingleUseWrapper>`.
    pub unconsumed_single_use_inputs: Option<BTreeMap<IngestInputSlot, SingleUseWrapper>>,
}

/// Builds valid [`RecoverableRefusalIngestErrorParams`] defaulting to `UpstreamPackageNotFound`.
#[must_use]
pub fn build_recoverable_refusal_ingest_error_params(
    overrides: RecoverableRefusalIngestErrorParamsOverrides,
) -> RecoverableRefusalIngestErrorParams {
    let source_id = overrides.source_id.unwrap_or(DEFAULT_SOURCE_ID);
    RecoverableRefusalIngestErrorParams {
        source_id,
        operation_kind: overrides.operation_kind.unwrap_or(DEFAULT_OPERATION_KIND),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        detail: overrides
            .detail
            .unwrap_or(RecoverableIngestRefusalDetail::UpstreamPackageNotFound { source_id }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds an [`IngestError`] via [`IngestError::from_recoverable_refusal`].
#[must_use]
pub fn build_recoverable_refusal_ingest_error(
    overrides: RecoverableRefusalIngestErrorParamsOverrides,
) -> IngestError {
    IngestError::from_recoverable_refusal(build_recoverable_refusal_ingest_error_params(overrides))
}

/// Optional field overrides for [`build_non_recoverable_refusal_ingest_error_params`] and [`build_non_recoverable_refusal_ingest_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NonRecoverableRefusalIngestErrorParamsOverrides {
    /// Optional replacement [`IngestIdentifier`].
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement [`IngestOperationKind`].
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`NonRecoverableIngestRefusalDetail`].
    pub detail: Option<NonRecoverableIngestRefusalDetail>,
}

/// Builds valid [`NonRecoverableRefusalIngestErrorParams`] defaulting to `ReplayedFailure`.
#[must_use]
pub fn build_non_recoverable_refusal_ingest_error_params(
    overrides: NonRecoverableRefusalIngestErrorParamsOverrides,
) -> NonRecoverableRefusalIngestErrorParams {
    NonRecoverableRefusalIngestErrorParams {
        source_id: overrides.source_id.unwrap_or(DEFAULT_SOURCE_ID),
        operation_kind: overrides.operation_kind.unwrap_or(DEFAULT_OPERATION_KIND),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        detail: overrides.detail.unwrap_or_else(|| {
            NonRecoverableIngestRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
            }
        }),
    }
}

/// Builds an [`IngestError`] via [`IngestError::from_non_recoverable_refusal`].
#[must_use]
pub fn build_non_recoverable_refusal_ingest_error(
    overrides: NonRecoverableRefusalIngestErrorParamsOverrides,
) -> IngestError {
    IngestError::from_non_recoverable_refusal(build_non_recoverable_refusal_ingest_error_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_ingest_error_construction_error`].
#[derive(Debug, Default)]
pub struct IngestErrorConstructionErrorOverrides {
    /// Optional replacement [`IngestErrorValidationError`].
    pub reason: Option<IngestErrorValidationError>,
    /// Optional replacement `BTreeMap<IngestInputSlot, SingleUseWrapper>`.
    pub unconsumed_single_use_inputs: Option<BTreeMap<IngestInputSlot, SingleUseWrapper>>,
}

/// Builds a valid [`IngestErrorConstructionError`] carrying rejected move-only single-use inputs.
#[must_use]
pub fn build_ingest_error_construction_error(
    overrides: IngestErrorConstructionErrorOverrides,
) -> IngestErrorConstructionError {
    let unconsumed_single_use_inputs =
        overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )])
        });
    let slot_count = unconsumed_single_use_inputs.len();
    let reason = overrides.reason.unwrap_or(
        IngestErrorValidationError::SingleUseInputsForbiddenForDisposition {
            disposition: IngestDisposition::SettledPostEffectFailure,
            slot_count,
        },
    );
    IngestErrorConstructionError {
        reason,
        unconsumed_single_use_inputs,
    }
}

/// Optional field overrides for [`build_decomposed_ingest_error`].
#[derive(Debug, Default)]
pub struct DecomposedIngestErrorOverrides {
    /// Optional replacement [`IngestIdentifier`].
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement [`IngestOperationKind`].
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`IngestDisposition`].
    pub disposition: Option<IngestDisposition>,
    /// Optional replacement [`IngestFailedCapability`].
    pub failed_capability: Option<IngestFailedCapability>,
    /// Optional replacement [`IngestRecoveryAction`].
    pub recovery_action: Option<IngestRecoveryAction>,
    /// Optional replacement [`IngestErrorCauseInput`].
    pub cause: Option<IngestErrorCauseInput>,
    /// Optional replacement `BTreeMap<IngestInputSlot, SingleUseWrapper>`.
    pub unconsumed_single_use_inputs: Option<BTreeMap<IngestInputSlot, SingleUseWrapper>>,
}

/// Builds a valid [`DecomposedIngestError`] aligned with canonical refusal-detail projections by default.
#[must_use]
pub fn build_decomposed_ingest_error(
    overrides: DecomposedIngestErrorOverrides,
) -> DecomposedIngestError {
    let params = build_ingest_error_constructor_params(IngestErrorConstructorParamsOverrides {
        source_id: overrides.source_id,
        operation_kind: overrides.operation_kind,
        stage_idempotency_key: overrides.stage_idempotency_key,
        disposition: overrides.disposition,
        failed_capability: overrides.failed_capability,
        recovery_action: overrides.recovery_action,
        cause: overrides.cause,
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs,
    });
    DecomposedIngestError {
        source_id: params.source_id,
        operation_kind: params.operation_kind,
        stage_idempotency_key: params.stage_idempotency_key,
        disposition: params.disposition,
        failed_capability: params.failed_capability,
        recovery_action: params.recovery_action,
        cause: params.cause,
        unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
    }
}
