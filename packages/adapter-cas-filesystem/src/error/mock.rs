//! Reusable `test-support` builders (`<Type>Overrides` and `build_<type>`) for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::{
    CasOperationKind, CasPrimaryIrreversibleOperationKind, CasReadOnlyOperationKind,
};
use cas_port::error::{
    CasDisposition, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPreEffectDisposition,
};

use super::interface::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasErrorConstructorError, FilesystemCasErrorConstructorParams,
    FilesystemCasErrorInvariantViolation, FilesystemCasErrorRecoverySplit,
    FilesystemCasPostCustodyErrorParams, FilesystemCasPreEffectErrorParams,
};

/// Optional field overrides for [`build_filesystem_cas_pre_effect_error_params`].
#[derive(Debug, Default)]
pub struct FilesystemCasPreEffectErrorParamsOverrides {
    /// Optional replacement pre-effect disposition.
    pub disposition: Option<CasPreEffectDisposition>,
    /// Optional replacement CAS operation kind.
    pub operation: Option<CasOperationKind>,
    /// Optional replacement member error cause.
    pub cause: Option<FilesystemCasErrorCause>,
    /// Optional replacement unconsumed single-use ticket.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`FilesystemCasPreEffectErrorParams`] defaulting to `ValueRefusal` on `CommitArtifact` with `BoundaryFailure { kind: SymlinkDetected }`.
#[must_use]
pub fn build_filesystem_cas_pre_effect_error_params(
    overrides: FilesystemCasPreEffectErrorParamsOverrides,
) -> FilesystemCasPreEffectErrorParams {
    FilesystemCasPreEffectErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPreEffectDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(CasOperationKind::CommitArtifact),
        cause: overrides
            .cause
            .unwrap_or(FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::SymlinkDetected,
            }),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_filesystem_cas_post_custody_error_params`].
#[derive(Debug, Default)]
pub struct FilesystemCasPostCustodyErrorParamsOverrides {
    /// Optional replacement post-custody disposition.
    pub disposition: Option<CasPostCustodyDisposition>,
    /// Optional replacement mutating operation target.
    pub operation: Option<CasIrreversibleOperationTarget>,
    /// Optional replacement member error cause.
    pub cause: Option<FilesystemCasErrorCause>,
}

/// Builds a valid [`FilesystemCasPostCustodyErrorParams`] defaulting to `SettledPostEffectFailure` on `Primary(CommitArtifact)` with `BoundaryFailure { kind: CallDeadlineExpired }`.
#[must_use]
pub fn build_filesystem_cas_post_custody_error_params(
    overrides: FilesystemCasPostCustodyErrorParamsOverrides,
) -> FilesystemCasPostCustodyErrorParams {
    FilesystemCasPostCustodyErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPostCustodyDisposition::SettledPostEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            )),
        cause: overrides
            .cause
            .unwrap_or(FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
            }),
    }
}

/// Optional field overrides for [`build_filesystem_cas_error_constructor_params`].
#[derive(Debug, Default)]
pub struct FilesystemCasErrorConstructorParamsOverrides {
    /// Optional replacement CAS failure disposition.
    pub disposition: Option<CasDisposition>,
    /// Optional replacement CAS operation kind.
    pub operation: Option<CasOperationKind>,
    /// Optional replacement member error cause.
    pub cause: Option<FilesystemCasErrorCause>,
    /// Optional replacement unconsumed single-use ticket.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`FilesystemCasErrorConstructorParams`] defaulting to `ValueRefusal` on `CommitArtifact` with `BoundaryFailure { kind: SymlinkDetected }`.
#[must_use]
pub fn build_filesystem_cas_error_constructor_params(
    overrides: FilesystemCasErrorConstructorParamsOverrides,
) -> FilesystemCasErrorConstructorParams {
    FilesystemCasErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(CasOperationKind::CommitArtifact),
        cause: overrides
            .cause
            .unwrap_or(FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::SymlinkDetected,
            }),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_filesystem_cas_error`].
#[derive(Debug, Default)]
pub struct FilesystemCasErrorOverrides {
    /// Optional replacement pre-effect disposition.
    pub disposition: Option<CasPreEffectDisposition>,
    /// Optional replacement CAS operation kind.
    pub operation: Option<CasOperationKind>,
    /// Optional replacement member error cause.
    pub cause: Option<FilesystemCasErrorCause>,
    /// Optional replacement unconsumed single-use ticket.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`FilesystemCasError`] via [`FilesystemCasError::from_pre_effect`].
#[must_use]
pub fn build_filesystem_cas_error(overrides: FilesystemCasErrorOverrides) -> FilesystemCasError {
    FilesystemCasError::from_pre_effect(build_filesystem_cas_pre_effect_error_params(
        FilesystemCasPreEffectErrorParamsOverrides {
            disposition: overrides.disposition,
            operation: overrides.operation,
            cause: overrides.cause,
            unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket,
        },
    ))
}

/// Optional field overrides for [`build_filesystem_cas_error_recovery_split`].
#[derive(Debug, Default)]
pub struct FilesystemCasErrorRecoverySplitOverrides {
    /// Optional replacement ticket-free [`FilesystemCasError`].
    pub error: Option<FilesystemCasError>,
    /// Optional replacement moved unconsumed [`SingleUseWrapper`].
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`FilesystemCasErrorRecoverySplit`] with a ticket-free default error and optional moved ticket.
#[must_use]
pub fn build_filesystem_cas_error_recovery_split(
    overrides: FilesystemCasErrorRecoverySplitOverrides,
) -> FilesystemCasErrorRecoverySplit {
    FilesystemCasErrorRecoverySplit {
        error: overrides
            .error
            .unwrap_or_else(|| build_filesystem_cas_error(FilesystemCasErrorOverrides::default())),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_filesystem_cas_error_constructor_error`].
#[derive(Debug, Default)]
pub struct FilesystemCasErrorConstructorErrorOverrides {
    /// Optional replacement invariant-violation reason.
    pub reason: Option<FilesystemCasErrorInvariantViolation>,
    /// Optional replacement preserved unconsumed [`SingleUseWrapper`].
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`FilesystemCasErrorConstructorError`] with deterministic defaults.
#[must_use]
pub fn build_filesystem_cas_error_constructor_error(
    overrides: FilesystemCasErrorConstructorErrorOverrides,
) -> FilesystemCasErrorConstructorError {
    FilesystemCasErrorConstructorError {
        reason: overrides.reason.unwrap_or(
            FilesystemCasErrorInvariantViolation::PostCustodyOnReadOnlyOperation {
                disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
                operation: CasReadOnlyOperationKind::ServeHit,
            },
        ),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}
