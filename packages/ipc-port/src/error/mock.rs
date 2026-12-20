//! Reusable `test-support` `Option`-override builders for [`super`] owned error structures, constructor parameters, decomposed parts, [`super::IpcError`], and [`super::SampleIpcMemberError`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};

use crate::declaration::{
    IpcControlPrincipalConstructorParamsOverrides, IpcControlPrincipalProduct, IpcIdentifier,
    IpcSlotIdentifier, SingleUsePresenceNonce, build_ipc_control_principal_product,
};

use super::interface::{
    IpcDisposition, IpcError, IpcErrorCause, IpcErrorCauseParams, IpcErrorConstructionError,
    IpcErrorConstructionErrorParams, IpcErrorConstructorParams, IpcErrorParts,
    IpcErrorValidationReason, IpcLiveRefusalDetail, IpcPostCustodyDisposition,
    IpcPreEffectDisposition, IpcRefusalDetail, IpcSettledFailureDisposition, IpcUnconsumedInputs,
    OpaqueIpcMemberError, PostCustodyMemberSourceErrorParams, PostCustodyRefusalErrorParams,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
    SampleIpcMemberError,
};

const DEFAULT_SAMPLE_MEMBER_DETAIL_CODE: u16 = 5_101;
const DEFAULT_MEMBER_ID: IpcIdentifier = IpcIdentifier::UnixSocket;
const DEFAULT_REFUSAL_SLOT: IpcSlotIdentifier = IpcSlotIdentifier::InboundFrame;

/// Optional field overrides for [`build_sample_ipc_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SampleIpcMemberErrorOverrides {
    /// Optional replacement [`IpcIdentifier`].
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement deterministic numeric detail code.
    pub detail_code: Option<u16>,
}

/// Builds a valid [`SampleIpcMemberError`] with deterministic defaults.
#[must_use]
pub fn build_sample_ipc_member_error(
    overrides: SampleIpcMemberErrorOverrides,
) -> SampleIpcMemberError {
    SampleIpcMemberError {
        member_id: overrides.member_id.unwrap_or(DEFAULT_MEMBER_ID),
        detail_code: overrides
            .detail_code
            .unwrap_or(DEFAULT_SAMPLE_MEMBER_DETAIL_CODE),
    }
}

/// Optional field overrides for [`build_ipc_unconsumed_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcUnconsumedInputsOverrides {
    /// Optional replacement `Option<IpcControlPrincipalProduct>`.
    pub control_principal: Option<Option<IpcControlPrincipalProduct>>,
    /// Optional replacement `Option<SingleUsePresenceNonce>`.
    pub presence_nonce: Option<Option<SingleUsePresenceNonce>>,
}

/// Builds a valid [`IpcUnconsumedInputs`] container defaulting to empty (`None`, `None`).
#[must_use]
pub fn build_ipc_unconsumed_inputs(overrides: IpcUnconsumedInputsOverrides) -> IpcUnconsumedInputs {
    IpcUnconsumedInputs {
        control_principal: overrides.control_principal.unwrap_or(None),
        presence_nonce: overrides.presence_nonce.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_ipc_error_constructor_params`] and [`build_ipc_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcErrorConstructorParamsOverrides {
    /// Optional replacement [`IpcDisposition`].
    pub disposition: Option<IpcDisposition>,
    /// Optional replacement [`IpcErrorCauseParams`].
    pub cause: Option<IpcErrorCauseParams>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`IpcErrorConstructorParams`] defaulting to `ValueRefusal` over `ReceiptFormRefusal { expected_slot: InboundFrame }` with empty unconsumed inputs.
#[must_use]
pub fn build_ipc_error_constructor_params(
    overrides: IpcErrorConstructorParamsOverrides,
) -> IpcErrorConstructorParams {
    IpcErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IpcDisposition::ValueRefusal),
        cause: overrides
            .cause
            .unwrap_or(IpcErrorCauseParams::RefusalDetail {
                member_id: Some(DEFAULT_MEMBER_ID),
                detail: IpcRefusalDetail::ReceiptFormRefusal {
                    expected_slot: DEFAULT_REFUSAL_SLOT,
                },
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a valid [`IpcError`] via [`IpcError::try_new`] from [`build_ipc_error_constructor_params`].
#[must_use]
pub fn build_ipc_error(overrides: IpcErrorConstructorParamsOverrides) -> IpcError {
    IpcError::try_new(build_ipc_error_constructor_params(overrides))
        .expect("built IpcErrorConstructorParams satisfy IpcError invariants")
}

/// Optional field overrides for [`build_ipc_error_construction_error_params`] and [`build_ipc_error_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcErrorConstructionErrorParamsOverrides {
    /// Optional replacement [`IpcErrorValidationReason`].
    pub reason: Option<IpcErrorValidationReason>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`IpcErrorConstructionErrorParams`] defaulting to post-custody refusal carrying a control-principal product.
#[must_use]
pub fn build_ipc_error_construction_error_params(
    overrides: IpcErrorConstructionErrorParamsOverrides,
) -> IpcErrorConstructionErrorParams {
    IpcErrorConstructionErrorParams {
        reason: overrides.reason.unwrap_or(
            IpcErrorValidationReason::UnconsumedInputsForbiddenForPostCustodyDisposition {
                disposition: IpcDisposition::SettledPostEffectFailure,
            },
        ),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(None),
            })
        }),
    }
}

/// Builds a valid [`IpcErrorConstructionError`] via [`IpcErrorConstructionError::new`].
#[must_use]
pub fn build_ipc_error_construction_error(
    overrides: IpcErrorConstructionErrorParamsOverrides,
) -> IpcErrorConstructionError {
    IpcErrorConstructionError::new(build_ipc_error_construction_error_params(overrides))
}

/// Optional field overrides for [`build_ipc_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpcErrorPartsOverrides {
    /// Optional replacement [`IpcDisposition`].
    pub disposition: Option<IpcDisposition>,
    /// Optional replacement `Option<IpcIdentifier>`.
    pub member_id: Option<Option<IpcIdentifier>>,
    /// Optional replacement [`IpcErrorCause`].
    pub cause: Option<IpcErrorCause>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`IpcErrorParts`] aligned with [`build_ipc_error_constructor_params`] defaults.
#[must_use]
pub fn build_ipc_error_parts(overrides: IpcErrorPartsOverrides) -> IpcErrorParts {
    IpcErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(IpcDisposition::ValueRefusal),
        member_id: overrides.member_id.unwrap_or(Some(DEFAULT_MEMBER_ID)),
        cause: overrides.cause.unwrap_or(IpcErrorCause::RefusalDetail(
            IpcRefusalDetail::ReceiptFormRefusal {
                expected_slot: DEFAULT_REFUSAL_SLOT,
            },
        )),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_pre_effect_member_source_error_params`] and [`build_pre_effect_member_source_ipc_error`].
#[derive(Debug, Default)]
pub struct PreEffectMemberSourceErrorParamsOverrides {
    /// Optional replacement [`IpcPreEffectDisposition`].
    pub disposition: Option<IpcPreEffectDisposition>,
    /// Optional replacement [`IpcIdentifier`].
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement boxed opaque member error source.
    pub source: Option<OpaqueIpcMemberError>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`PreEffectMemberSourceErrorParams`] defaulting to `PreEffectFailure` with [`SampleIpcMemberError`].
#[must_use]
pub fn build_pre_effect_member_source_error_params(
    overrides: PreEffectMemberSourceErrorParamsOverrides,
) -> PreEffectMemberSourceErrorParams {
    let member_id = overrides.member_id.unwrap_or(DEFAULT_MEMBER_ID);
    PreEffectMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IpcPreEffectDisposition::PreEffectFailure),
        member_id,
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_ipc_member_error(
                SampleIpcMemberErrorOverrides {
                    member_id: Some(member_id),
                    ..Default::default()
                },
            ))
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds an [`IpcError`] via [`IpcError::from_pre_effect_member_source`].
#[must_use]
pub fn build_pre_effect_member_source_ipc_error(
    overrides: PreEffectMemberSourceErrorParamsOverrides,
) -> IpcError {
    IpcError::from_pre_effect_member_source(build_pre_effect_member_source_error_params(overrides))
}

/// Optional field overrides for [`build_post_custody_member_source_error_params`] and [`build_post_custody_member_source_ipc_error`].
#[derive(Debug, Default)]
pub struct PostCustodyMemberSourceErrorParamsOverrides {
    /// Optional replacement [`IpcPostCustodyDisposition`].
    pub disposition: Option<IpcPostCustodyDisposition>,
    /// Optional replacement [`IpcIdentifier`].
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement boxed opaque member error source.
    pub source: Option<OpaqueIpcMemberError>,
}

/// Builds valid [`PostCustodyMemberSourceErrorParams`] defaulting to `AmbiguousInFlight` with [`SampleIpcMemberError`].
#[must_use]
pub fn build_post_custody_member_source_error_params(
    overrides: PostCustodyMemberSourceErrorParamsOverrides,
) -> PostCustodyMemberSourceErrorParams {
    let member_id = overrides.member_id.unwrap_or(DEFAULT_MEMBER_ID);
    PostCustodyMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IpcPostCustodyDisposition::AmbiguousInFlight),
        member_id,
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_ipc_member_error(
                SampleIpcMemberErrorOverrides {
                    member_id: Some(member_id),
                    ..Default::default()
                },
            ))
        }),
    }
}

/// Builds an [`IpcError`] via [`IpcError::from_post_custody_member_source`].
#[must_use]
pub fn build_post_custody_member_source_ipc_error(
    overrides: PostCustodyMemberSourceErrorParamsOverrides,
) -> IpcError {
    IpcError::from_post_custody_member_source(build_post_custody_member_source_error_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_pre_effect_refusal_error_params`] and [`build_pre_effect_refusal_ipc_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreEffectRefusalErrorParamsOverrides {
    /// Optional replacement [`IpcPreEffectDisposition`].
    pub disposition: Option<IpcPreEffectDisposition>,
    /// Optional replacement `Option<IpcIdentifier>`.
    pub member_id: Option<Option<IpcIdentifier>>,
    /// Optional replacement [`IpcLiveRefusalDetail`].
    pub refusal_detail: Option<IpcLiveRefusalDetail>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`PreEffectRefusalErrorParams`] defaulting to `ValueRefusal` over `ReceiptFormRefusal { expected_slot: InboundFrame }`.
#[must_use]
pub fn build_pre_effect_refusal_error_params(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> PreEffectRefusalErrorParams {
    PreEffectRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IpcPreEffectDisposition::ValueRefusal),
        member_id: overrides.member_id.unwrap_or(Some(DEFAULT_MEMBER_ID)),
        refusal_detail: overrides.refusal_detail.unwrap_or(
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: DEFAULT_REFUSAL_SLOT,
            },
        ),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds an [`IpcError`] via [`IpcError::from_pre_effect_refusal`].
#[must_use]
pub fn build_pre_effect_refusal_ipc_error(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> IpcError {
    IpcError::from_pre_effect_refusal(build_pre_effect_refusal_error_params(overrides))
}

/// Optional field overrides for [`build_post_custody_refusal_error_params`] and [`build_post_custody_refusal_ipc_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PostCustodyRefusalErrorParamsOverrides {
    /// Optional replacement [`IpcPostCustodyDisposition`].
    pub disposition: Option<IpcPostCustodyDisposition>,
    /// Optional replacement `Option<IpcIdentifier>`.
    pub member_id: Option<Option<IpcIdentifier>>,
    /// Optional replacement [`IpcLiveRefusalDetail`].
    pub refusal_detail: Option<IpcLiveRefusalDetail>,
}

/// Builds valid [`PostCustodyRefusalErrorParams`] defaulting to `SettledPostEffect` over `AlreadyClaimedSingleUseOutput`.
#[must_use]
pub fn build_post_custody_refusal_error_params(
    overrides: PostCustodyRefusalErrorParamsOverrides,
) -> PostCustodyRefusalErrorParams {
    PostCustodyRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IpcPostCustodyDisposition::SettledPostEffect),
        member_id: overrides.member_id.unwrap_or(Some(DEFAULT_MEMBER_ID)),
        refusal_detail: overrides
            .refusal_detail
            .unwrap_or(IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput),
    }
}

/// Builds an [`IpcError`] via [`IpcError::from_post_custody_refusal`].
#[must_use]
pub fn build_post_custody_refusal_ipc_error(
    overrides: PostCustodyRefusalErrorParamsOverrides,
) -> IpcError {
    IpcError::from_post_custody_refusal(build_post_custody_refusal_error_params(overrides))
}

/// Optional field overrides for [`build_replayed_failure_error_params`] and [`build_replayed_failure_ipc_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayedFailureErrorParamsOverrides {
    /// Optional replacement [`IpcSettledFailureDisposition`].
    pub disposition: Option<IpcSettledFailureDisposition>,
    /// Optional replacement `Option<IpcIdentifier>`.
    pub member_id: Option<Option<IpcIdentifier>>,
    /// Optional replacement data-only [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`ReplayedFailureErrorParams`] defaulting to `SettledPostEffect` with [`build_observed_settlement_outcome`].
#[must_use]
pub fn build_replayed_failure_error_params(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> ReplayedFailureErrorParams {
    ReplayedFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IpcSettledFailureDisposition::SettledPostEffect),
        member_id: overrides.member_id.unwrap_or(Some(DEFAULT_MEMBER_ID)),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds an [`IpcError`] via [`IpcError::from_replayed_failure`].
#[must_use]
pub fn build_replayed_failure_ipc_error(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> IpcError {
    IpcError::from_replayed_failure(build_replayed_failure_error_params(overrides))
}
