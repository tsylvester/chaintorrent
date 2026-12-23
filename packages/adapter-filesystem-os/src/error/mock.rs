//! Reusable `test-support` owned-object builders (`*Overrides` and `build_*`) for [`super`].

use filesystem_port::declaration::{FilesystemHolderScope, FilesystemOperationKind};
use filesystem_port::error::{
    FilesystemPreCustodyDisposition, FilesystemRecoveredInputs, FilesystemStageErrorContext,
    FilesystemStageErrorContextOverrides, build_filesystem_recovered_inputs,
    build_filesystem_stage_error_context,
};

use super::interface::{
    OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER, OsFilesystemError, OsFilesystemErrorDecomposedParts,
    OsFilesystemErrorNewParams, OsFilesystemErrorWrapParams, OsFilesystemFailureDetail,
    OsFilesystemPhase, OsFilesystemTypedDisposition, OsIoFailureKind, OsIoFailureParams,
};

/// Optional field overrides for [`build_os_io_failure_params`] (omitting the handed `&std::io::Error` borrow).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsIoFailureParamsOverrides {
    /// Optional replacement [`OsFilesystemPhase`].
    pub phase: Option<OsFilesystemPhase>,
}

/// Builds a valid [`OsIoFailureParams`] taking the handed `&'a std::io::Error` ahead of `overrides`.
#[must_use]
pub const fn build_os_io_failure_params(
    io_error: &std::io::Error,
    overrides: OsIoFailureParamsOverrides,
) -> OsIoFailureParams<'_> {
    let phase = match overrides.phase {
        Some(value) => value,
        None => OsFilesystemPhase::StagingWrite,
    };
    OsIoFailureParams { phase, io_error }
}

/// Optional field overrides for [`build_os_filesystem_error_new_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemErrorNewParamsOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`FilesystemOperationKind`].
    pub operation_kind: Option<FilesystemOperationKind>,
    /// Optional replacement [`OsFilesystemTypedDisposition`].
    pub typed_disposition: Option<OsFilesystemTypedDisposition>,
    /// Optional replacement [`OsFilesystemFailureDetail`].
    pub detail: Option<OsFilesystemFailureDetail>,
}

/// Builds a valid [`OsFilesystemErrorNewParams`] for infallible [`OsFilesystemError::new`] construction.
#[must_use]
pub fn build_os_filesystem_error_new_params(
    overrides: OsFilesystemErrorNewParamsOverrides,
) -> OsFilesystemErrorNewParams {
    OsFilesystemErrorNewParams {
        holder_scope: overrides
            .holder_scope
            .unwrap_or(FilesystemHolderScope::ConfigurationStore),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(FilesystemOperationKind::AtomicTempThenRenameWrite),
        typed_disposition: overrides.typed_disposition.unwrap_or(
            OsFilesystemTypedDisposition::PreCustody {
                disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                optional_recovered_inputs: None,
            },
        ),
        detail: overrides
            .detail
            .unwrap_or(OsFilesystemFailureDetail::IoOperation {
                phase: OsFilesystemPhase::StagingWrite,
                io_kind: OsIoFailureKind::PermissionDenied,
                optional_raw_os_error: None,
            }),
    }
}

/// Optional field overrides for [`build_os_filesystem_error_wrap_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemErrorWrapParamsOverrides {
    /// Optional replacement [`FilesystemStageErrorContext`].
    pub stage_context: Option<FilesystemStageErrorContext>,
}

/// Builds a valid [`OsFilesystemErrorWrapParams`] defaulting `stage_context` through [`build_filesystem_stage_error_context`] with [`OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER`].
#[must_use]
pub fn build_os_filesystem_error_wrap_params(
    overrides: OsFilesystemErrorWrapParamsOverrides,
) -> OsFilesystemErrorWrapParams {
    OsFilesystemErrorWrapParams {
        stage_context: overrides.stage_context.unwrap_or_else(|| {
            build_filesystem_stage_error_context(FilesystemStageErrorContextOverrides {
                optional_member_identifier: Some(Some(OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER)),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_os_filesystem_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemErrorOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`FilesystemOperationKind`].
    pub operation_kind: Option<FilesystemOperationKind>,
    /// Optional replacement [`OsFilesystemTypedDisposition`].
    pub typed_disposition: Option<OsFilesystemTypedDisposition>,
    /// Optional replacement [`OsFilesystemFailureDetail`].
    pub detail: Option<OsFilesystemFailureDetail>,
}

/// Builds a valid [`OsFilesystemError`] via [`OsFilesystemError::new`].
#[must_use]
pub fn build_os_filesystem_error(overrides: OsFilesystemErrorOverrides) -> OsFilesystemError {
    OsFilesystemError::new(build_os_filesystem_error_new_params(
        OsFilesystemErrorNewParamsOverrides {
            holder_scope: overrides.holder_scope,
            operation_kind: overrides.operation_kind,
            typed_disposition: overrides.typed_disposition,
            detail: overrides.detail,
        },
    ))
}

/// Optional field overrides for [`build_os_filesystem_error_decomposed_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemErrorDecomposedPartsOverrides {
    /// Optional replacement outer [`OsFilesystemError`] (normalized via [`OsFilesystemError::into_parts`] so `error_without_recovered_inputs` carries zero recovered inputs).
    pub error_without_recovered_inputs: Option<OsFilesystemError>,
    /// Optional replacement extracted `optional_recovered_inputs`.
    pub optional_recovered_inputs: Option<Option<FilesystemRecoveredInputs>>,
}

/// Builds a valid [`OsFilesystemErrorDecomposedParts`] pairing a recovered-input-free [`OsFilesystemError`] with optional extracted [`FilesystemRecoveredInputs`].
#[must_use]
pub fn build_os_filesystem_error_decomposed_parts(
    overrides: OsFilesystemErrorDecomposedPartsOverrides,
) -> OsFilesystemErrorDecomposedParts {
    let error_without_recovered_inputs = overrides
        .error_without_recovered_inputs
        .unwrap_or_else(|| build_os_filesystem_error(OsFilesystemErrorOverrides::default()))
        .into_parts()
        .error_without_recovered_inputs;
    let optional_recovered_inputs = overrides
        .optional_recovered_inputs
        .unwrap_or_else(|| Some(build_filesystem_recovered_inputs(Default::default())));
    OsFilesystemErrorDecomposedParts {
        error_without_recovered_inputs,
        optional_recovered_inputs,
    }
}
