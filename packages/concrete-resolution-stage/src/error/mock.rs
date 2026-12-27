//! Owned-object `<Type>Overrides`, `build_<type>` builders, and standalone function mocks for [`super`].

use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageOperationKind, ResolutionStageUnconsumedSingleUseInputs,
};
use resolution_stage_port::error::{
    ResolutionStageError, ResolutionStageErrorBuildReturn,
    ResolutionStageMemberErrorParamsOverrides, ResolutionStageRefusalErrorParamsOverrides,
    SourceExhaustionReportParamsOverrides, build_resolution_stage_member_error,
    build_resolution_stage_refusal_error, build_source_exhaustion_report,
};

use super::interface::{
    BoundedProjectionReturn, BoundedResolutionStageErrorProjection, HedgedResolutionError,
    HedgedResolutionProtocolRefusal, ProjectProtocolRefusalParams,
    ProjectResolutionStageErrorParams,
};

/// Field-level overrides for [`build_project_resolution_stage_error_params`].
#[derive(Default)]
pub struct ProjectResolutionStageErrorParamsOverrides {
    /// Override for [`ProjectResolutionStageErrorParams::error`].
    pub error: Option<HedgedResolutionError>,
    /// Override for [`ProjectResolutionStageErrorParams::operating_mode`].
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Override for [`ProjectResolutionStageErrorParams::operation_kind`].
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Override for [`ProjectResolutionStageErrorParams::unconsumed_single_use_inputs`].
    pub unconsumed_single_use_inputs: Option<ResolutionStageUnconsumedSingleUseInputs>,
}

/// Builds valid move-only [`ProjectResolutionStageErrorParams`] defaulting to a `DefaultHedged` `SourceExhausted` protocol refusal with empty single-use inputs.
#[must_use]
pub fn build_project_resolution_stage_error_params(
    overrides: ProjectResolutionStageErrorParamsOverrides,
) -> ProjectResolutionStageErrorParams {
    ProjectResolutionStageErrorParams {
        error:
            overrides.error.unwrap_or_else(|| {
                HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(
                        build_source_exhaustion_report(
                            SourceExhaustionReportParamsOverrides::default(),
                        ),
                    )),
                ))
            }),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(ResolutionOperatingMode::DefaultHedged),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::ResolvePackage),
        unconsumed_single_use_inputs: overrides
            .unconsumed_single_use_inputs
            .unwrap_or_else(ResolutionStageUnconsumedSingleUseInputs::empty),
    }
}

/// Field-level overrides for [`build_project_protocol_refusal_params`].
#[derive(Default)]
pub struct ProjectProtocolRefusalParamsOverrides {
    /// Override for [`ProjectProtocolRefusalParams::refusal`].
    pub refusal: Option<HedgedResolutionProtocolRefusal>,
    /// Override for [`ProjectProtocolRefusalParams::operating_mode`].
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Override for [`ProjectProtocolRefusalParams::operation_kind`].
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Override for [`ProjectProtocolRefusalParams::unconsumed_single_use_inputs`].
    pub unconsumed_single_use_inputs: Option<ResolutionStageUnconsumedSingleUseInputs>,
}

/// Builds valid move-only [`ProjectProtocolRefusalParams`] defaulting to a `DefaultHedged` `SourceExhausted` protocol refusal with empty single-use inputs.
#[must_use]
pub fn build_project_protocol_refusal_params(
    overrides: ProjectProtocolRefusalParamsOverrides,
) -> ProjectProtocolRefusalParams {
    ProjectProtocolRefusalParams {
        refusal: overrides.refusal.unwrap_or_else(|| {
            HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(
                build_source_exhaustion_report(SourceExhaustionReportParamsOverrides::default()),
            ))
        }),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(ResolutionOperatingMode::DefaultHedged),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::ResolvePackage),
        unconsumed_single_use_inputs: overrides
            .unconsumed_single_use_inputs
            .unwrap_or_else(ResolutionStageUnconsumedSingleUseInputs::empty),
    }
}

/// Field-level overrides for [`build_bounded_resolution_stage_error_projection`].
#[derive(Default)]
pub struct BoundedResolutionStageErrorProjectionOverrides {
    /// Override for [`BoundedResolutionStageErrorProjection::stage_error`].
    pub stage_error: Option<ResolutionStageError>,
    /// Override for [`BoundedResolutionStageErrorProjection::overflow_single_use_inputs`].
    pub overflow_single_use_inputs: Option<ResolutionStageUnconsumedSingleUseInputs>,
}

/// Builds a valid move-only [`BoundedResolutionStageErrorProjection`] defaulting to a member-sourced `ResolutionStageError` with empty overflow inputs.
#[must_use]
pub fn build_bounded_resolution_stage_error_projection(
    overrides: BoundedResolutionStageErrorProjectionOverrides,
) -> BoundedResolutionStageErrorProjection {
    BoundedResolutionStageErrorProjection {
        stage_error:
            overrides.stage_error.unwrap_or_else(|| {
                let member_error = HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(
                        build_source_exhaustion_report(
                            SourceExhaustionReportParamsOverrides::default(),
                        ),
                    )),
                ));
                build_resolution_stage_member_error(
                    Box::new(member_error),
                    ResolutionStageMemberErrorParamsOverrides::default(),
                )
            }),
        overflow_single_use_inputs: overrides
            .overflow_single_use_inputs
            .unwrap_or_else(ResolutionStageUnconsumedSingleUseInputs::empty),
    }
}

/// Standalone function mock matching [`super::ProjectIntoResolutionStageErrorFn`].
pub fn mock_project_into_resolution_stage_error(
    _params: ProjectResolutionStageErrorParams,
) -> ResolutionStageErrorBuildReturn {
    Ok(build_resolution_stage_refusal_error(
        ResolutionStageRefusalErrorParamsOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::ProjectIntoResolutionStageErrorWithBatchFallbackFn`].
pub fn mock_project_into_resolution_stage_error_with_batch_fallback(
    _params: ProjectResolutionStageErrorParams,
) -> BoundedProjectionReturn {
    Ok(build_bounded_resolution_stage_error_projection(
        BoundedResolutionStageErrorProjectionOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::ProjectProtocolRefusalIntoStageErrorFn`].
pub fn mock_project_protocol_refusal_into_stage_error(
    _params: ProjectProtocolRefusalParams,
) -> ResolutionStageErrorBuildReturn {
    Ok(build_resolution_stage_refusal_error(
        ResolutionStageRefusalErrorParamsOverrides::default(),
    ))
}
