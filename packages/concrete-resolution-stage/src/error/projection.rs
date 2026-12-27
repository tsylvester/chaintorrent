//! Secret-free `Debug`/`Display`, test-support `PartialEq`/`Eq`, and standalone `ResolutionStageError` projection functions for [`super`].

use std::fmt::{Debug, Display, Formatter};

use resolution_stage_port::declaration::{
    ResolutionStageUnconsumedSingleUseInputs, ResolutionStageUnconsumedSingleUseInputsParams,
};
use resolution_stage_port::error::{
    ResolutionStageError, ResolutionStageErrorBuildReturn, ResolutionStageMemberErrorParams,
    ResolutionStageRefusalErrorParams,
};

use super::interface::{
    BoundedProjectionReturn, BoundedResolutionStageErrorProjection,
    MAX_SINGLE_USE_RECOVERY_BATCH_SIZE, ProjectProtocolRefusalParams,
    ProjectResolutionStageErrorParams,
};

impl Debug for ProjectResolutionStageErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectResolutionStageErrorParams")
            .field("error", &self.error)
            .field("operating_mode", &self.operating_mode)
            .field("operation_kind", &self.operation_kind)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl Display for ProjectResolutionStageErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ProjectResolutionStageErrorParams(mode={}, operation={}, error={}, single_use={})",
            self.operating_mode.name(),
            self.operation_kind.name(),
            self.error,
            self.unconsumed_single_use_inputs
        )
    }
}

impl Debug for ProjectProtocolRefusalParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectProtocolRefusalParams")
            .field("refusal", &self.refusal)
            .field("operating_mode", &self.operating_mode)
            .field("operation_kind", &self.operation_kind)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl Display for ProjectProtocolRefusalParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ProjectProtocolRefusalParams(mode={}, operation={}, refusal={}, single_use={})",
            self.operating_mode.name(),
            self.operation_kind.name(),
            self.refusal,
            self.unconsumed_single_use_inputs
        )
    }
}

impl Debug for BoundedResolutionStageErrorProjection {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedResolutionStageErrorProjection")
            .field("stage_error", &self.stage_error)
            .field(
                "overflow_single_use_inputs",
                &self.overflow_single_use_inputs,
            )
            .finish()
    }
}

impl Display for BoundedResolutionStageErrorProjection {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "BoundedResolutionStageErrorProjection(stage_error={}, overflow={})",
            self.stage_error, self.overflow_single_use_inputs
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for BoundedResolutionStageErrorProjection {
    fn eq(&self, other: &Self) -> bool {
        self.stage_error == other.stage_error
            && self.overflow_single_use_inputs == other.overflow_single_use_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for BoundedResolutionStageErrorProjection {}

/// Projects a confined [`super::HedgedResolutionError`] into a uniquely owned family-level [`ResolutionStageError`] carrying the opaque member source unchanged and returning unconsumed single-use inputs by move (`PR-10`, `LC-12`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-13, XA-04, BRANCH-PROJECT-MEMBER-ERROR-SUCCEEDS
/// // Contract: project_into_resolution_stage_error projects a pre-effect HedgedResolutionError into ResolutionStageError preserving typed HedgedResolutionError downcasting.
/// // Arrange: a ProjectResolutionStageErrorParams wrapping ResolutionStageDeclarationError::EmptyHealthProbeComponents with empty single-use inputs.
/// // Act: call project_into_resolution_stage_error and downcast the opaque member source.
/// // Assert: projection succeeds with ValueRefusal disposition, ReceiptValidation capability, and Some(&HedgedResolutionError).
/// use concrete_resolution_stage::error::{
///     HedgedResolutionError, ProjectResolutionStageErrorParams,
///     project_into_resolution_stage_error,
/// };
/// use resolution_stage_port::declaration::{
///     ResolutionOperatingMode, ResolutionStageDeclarationError, ResolutionStageOperationKind,
///     ResolutionStageUnconsumedSingleUseInputs,
/// };
/// use resolution_stage_port::error::{ResolutionFailedCapability, ResolutionStageDisposition};
///
/// // Arrange
/// let params = ProjectResolutionStageErrorParams {
///     error: HedgedResolutionError::from(
///         ResolutionStageDeclarationError::EmptyHealthProbeComponents,
///     ),
///     operating_mode: ResolutionOperatingMode::DefaultHedged,
///     operation_kind: ResolutionStageOperationKind::EvaluateIndependenceHealth,
///     unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
/// };
///
/// // Act
/// let stage_error = project_into_resolution_stage_error(params)?;
/// let downcast_ok = stage_error
///     .downcast_member_source::<HedgedResolutionError>()
///     .is_some();
///
/// // Assert
/// assert_eq!(
///     stage_error.disposition(),
///     ResolutionStageDisposition::ValueRefusal
/// );
/// assert_eq!(
///     stage_error.failed_capability(),
///     ResolutionFailedCapability::ReceiptValidation
/// );
/// assert!(downcast_ok);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn project_into_resolution_stage_error(
    params: ProjectResolutionStageErrorParams,
) -> ResolutionStageErrorBuildReturn {
    let disposition = params.error.disposition();
    let failed_capability = params.error.failed_capability();
    let recovery_action = params.error.recovery_action();
    ResolutionStageError::try_from_member_source(ResolutionStageMemberErrorParams {
        disposition,
        operating_mode: params.operating_mode,
        operation_kind: params.operation_kind,
        failed_capability,
        recovery_action,
        source: Box::new(params.error),
        unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
    })
}

/// Projects a confined [`super::HedgedResolutionError`] into [`BoundedResolutionStageErrorProjection`], splitting any oversized (`> 256`) pre-effect single-use input bucket into `overflow_single_use_inputs` by move while refusing post-custody single-use attachment (`PR-10`, `LC-12`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-10, LC-12, XA-04, BRANCH-PROJECT-FALLBACK-WITHIN-BATCH-CEILING
/// // Contract: project_into_resolution_stage_error_with_batch_fallback passes within-ceiling pre-effect inputs into stage_error with an empty overflow carrier.
/// // Arrange: a ProjectResolutionStageErrorParams wrapping ResolutionStageDeclarationError::CacheOnlyConsentViolation with empty single-use inputs.
/// // Act: call project_into_resolution_stage_error_with_batch_fallback.
/// // Assert: returns Ok with ValueRefusal stage_error and empty overflow_single_use_inputs.
/// use concrete_resolution_stage::error::{
///     HedgedResolutionError, ProjectResolutionStageErrorParams,
///     project_into_resolution_stage_error_with_batch_fallback,
/// };
/// use resolution_stage_port::declaration::{
///     ResolutionOperatingMode, ResolutionStageDeclarationError, ResolutionStageOperationKind,
///     ResolutionStageUnconsumedSingleUseInputs,
/// };
/// use resolution_stage_port::error::ResolutionStageDisposition;
///
/// // Arrange
/// let params = ProjectResolutionStageErrorParams {
///     error: HedgedResolutionError::from(
///         ResolutionStageDeclarationError::CacheOnlyConsentViolation,
///     ),
///     operating_mode: ResolutionOperatingMode::CacheOnly,
///     operation_kind: ResolutionStageOperationKind::ResolvePackage,
///     unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
/// };
///
/// // Act
/// let projection = project_into_resolution_stage_error_with_batch_fallback(params)?;
///
/// // Assert
/// assert_eq!(
///     projection.stage_error.disposition(),
///     ResolutionStageDisposition::ValueRefusal
/// );
/// assert!(projection.overflow_single_use_inputs.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn project_into_resolution_stage_error_with_batch_fallback(
    params: ProjectResolutionStageErrorParams,
) -> BoundedProjectionReturn {
    let permits_recovery = params.error.disposition().permits_single_use_recovery();
    if !permits_recovery && !params.unconsumed_single_use_inputs.is_empty() {
        return match project_into_resolution_stage_error(params) {
            Ok(stage_error) => Ok(BoundedResolutionStageErrorProjection {
                stage_error,
                overflow_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            }),
            Err(build_err) => Err(build_err),
        };
    }

    let signed_count = params.unconsumed_single_use_inputs.signed_intent_count();
    let extra_count = params.unconsumed_single_use_inputs.extra_single_use_count();
    if signed_count <= MAX_SINGLE_USE_RECOVERY_BATCH_SIZE
        && extra_count <= MAX_SINGLE_USE_RECOVERY_BATCH_SIZE
    {
        let stage_error = project_into_resolution_stage_error(params)?;
        return Ok(BoundedResolutionStageErrorProjection {
            stage_error,
            overflow_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        });
    }

    let mut parts = params.unconsumed_single_use_inputs.into_parts();
    let overflow_signed_intents = if parts.signed_intents.len() > MAX_SINGLE_USE_RECOVERY_BATCH_SIZE
    {
        parts
            .signed_intents
            .split_off(MAX_SINGLE_USE_RECOVERY_BATCH_SIZE)
    } else {
        Vec::new()
    };
    let overflow_extra_single_use =
        if parts.extra_single_use.len() > MAX_SINGLE_USE_RECOVERY_BATCH_SIZE {
            parts
                .extra_single_use
                .split_off(MAX_SINGLE_USE_RECOVERY_BATCH_SIZE)
        } else {
            Vec::new()
        };

    let primary_inputs = ResolutionStageUnconsumedSingleUseInputs::from_parts(
        ResolutionStageUnconsumedSingleUseInputsParams {
            signed_intents: parts.signed_intents,
            extra_single_use: parts.extra_single_use,
        },
    );
    let overflow_single_use_inputs = ResolutionStageUnconsumedSingleUseInputs::from_parts(
        ResolutionStageUnconsumedSingleUseInputsParams {
            signed_intents: overflow_signed_intents,
            extra_single_use: overflow_extra_single_use,
        },
    );
    let stage_error = project_into_resolution_stage_error(ProjectResolutionStageErrorParams {
        error: params.error,
        operating_mode: params.operating_mode,
        operation_kind: params.operation_kind,
        unconsumed_single_use_inputs: primary_inputs,
    })?;
    Ok(BoundedResolutionStageErrorProjection {
        stage_error,
        overflow_single_use_inputs,
    })
}

/// Projects a [`super::HedgedResolutionProtocolRefusal`] directly into a family-level [`ResolutionStageError`] carrying its mapped [`resolution_stage_port::error::ResolutionStageRefusalDetail`] and moved unconsumed single-use inputs (`PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-20, XA-04, BRANCH-PROJECT-PROTOCOL-REFUSAL-SUCCEEDS
/// // Contract: project_protocol_refusal_into_stage_error converts a HedgedResolutionProtocolRefusal into a family-level ResolutionStageError carrying its mapped ResolutionStageRefusalDetail.
/// // Arrange: a ProjectProtocolRefusalParams for CacheOnlyModeViolation on EnqueueGrantRequestBatch with empty single-use inputs.
/// // Act: invoke project_protocol_refusal_into_stage_error.
/// // Assert: returns Ok with ValueRefusal disposition, CacheOnlyIsolation capability, and CacheOnlyModeViolation refusal detail.
/// use concrete_resolution_stage::error::{
///     HedgedResolutionProtocolRefusal, ProjectProtocolRefusalParams,
///     project_protocol_refusal_into_stage_error,
/// };
/// use resolution_stage_port::declaration::{
///     ResolutionOperatingMode, ResolutionStageOperationKind,
///     ResolutionStageUnconsumedSingleUseInputs,
/// };
/// use resolution_stage_port::error::{
///     DefaultHedgedOnlyOperation, ResolutionFailedCapability, ResolutionStageDisposition,
///     ResolutionStageRefusalDetail,
/// };
///
/// // Arrange
/// let params = ProjectProtocolRefusalParams {
///     refusal: HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
///         forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
///     },
///     operating_mode: ResolutionOperatingMode::CacheOnly,
///     operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
///     unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
/// };
///
/// // Act
/// let stage_error = project_protocol_refusal_into_stage_error(params)?;
///
/// // Assert
/// assert_eq!(
///     stage_error.disposition(),
///     ResolutionStageDisposition::ValueRefusal
/// );
/// assert_eq!(
///     stage_error.failed_capability(),
///     ResolutionFailedCapability::CacheOnlyIsolation
/// );
/// assert_eq!(
///     stage_error.refusal_detail(),
///     Some(&ResolutionStageRefusalDetail::CacheOnlyModeViolation {
///         forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn project_protocol_refusal_into_stage_error(
    params: ProjectProtocolRefusalParams,
) -> ResolutionStageErrorBuildReturn {
    let disposition = params.refusal.disposition();
    let failed_capability = params.refusal.failed_capability();
    let recovery_action = params.refusal.recovery_action();
    let detail = params.refusal.into_family_refusal_detail();
    ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
        disposition,
        operating_mode: params.operating_mode,
        operation_kind: params.operation_kind,
        failed_capability,
        recovery_action,
        detail,
        unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
    })
}
