//! `test-support` builders for [`super`], composing `build_hashing_error`, `build_clock_error`,
//! `build_transport_object_error_scope`, and `build_transport_resumable_window_progress` without
//! panicking.

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, build_hashing_error,
};
use transport_port::declaration::TransportOperationKind;
use transport_port::error::{
    TransportDisposition, TransportInterruptionReason, TransportNetworkOperationKind,
    TransportObjectErrorScope, TransportResumableWindowProgress,
    TransportResumableWindowProgressConstructorParamsOverrides, build_transport_object_error_scope,
    build_transport_resumable_window_progress,
};

use crate::declaration::RqbitTransportDeclarationError;

use super::interface::{
    RqbitClockErrorParams, RqbitDeclarationErrorParams, RqbitEngineDiagnosticSummary,
    RqbitEngineFaultKind, RqbitEngineFaultParams, RqbitHashingErrorParams, RqbitRecoveryAction,
    RqbitTransferInterruptionParams, RqbitTransportError, RqbitTransportErrorCause,
    RqbitTransportErrorConstructorParams, RqbitVerificationDefectKind,
    RqbitVerificationDefectParams,
};

const DEFAULT_ENGINE_SUMMARY: &str = "session_unavailable";

/// Optional field overrides for [`build_rqbit_engine_diagnostic_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RqbitEngineDiagnosticSummaryOverrides {
    /// Optional replacement trimmed diagnostic summary text.
    pub summary: Option<String>,
}

/// Builds a valid [`RqbitEngineDiagnosticSummary`] with a non-empty bounded default summary.
#[must_use]
pub fn build_rqbit_engine_diagnostic_summary(
    overrides: RqbitEngineDiagnosticSummaryOverrides,
) -> RqbitEngineDiagnosticSummary {
    RqbitEngineDiagnosticSummary {
        summary: overrides
            .summary
            .unwrap_or_else(|| String::from(DEFAULT_ENGINE_SUMMARY)),
    }
}

/// Optional field overrides for [`build_rqbit_declaration_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RqbitDeclarationErrorParamsOverrides {
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`RqbitTransportDeclarationError`].
    pub error: Option<RqbitTransportDeclarationError>,
}

/// Builds valid [`RqbitDeclarationErrorParams`] defaulting to `HolderScopeWidening`.
#[must_use]
pub fn build_rqbit_declaration_error_params(
    overrides: RqbitDeclarationErrorParamsOverrides,
) -> RqbitDeclarationErrorParams {
    RqbitDeclarationErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::TranslateRootToLocator)),
        error: overrides
            .error
            .unwrap_or(RqbitTransportDeclarationError::HolderScopeWidening),
    }
}

/// Optional field overrides for [`build_rqbit_hashing_error_params`].
#[derive(Debug, Default)]
pub struct RqbitHashingErrorParamsOverrides {
    /// Optional replacement `Option<TransportOperationKind>`.
    pub transport_operation: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`HashingOperationKind`].
    pub hashing_operation: Option<HashingOperationKind>,
    /// Optional replacement [`HashingError`].
    pub source: Option<HashingError>,
}

/// Builds valid [`RqbitHashingErrorParams`] composing [`build_hashing_error`].
#[must_use]
pub fn build_rqbit_hashing_error_params(
    overrides: RqbitHashingErrorParamsOverrides,
) -> RqbitHashingErrorParams {
    RqbitHashingErrorParams {
        transport_operation: overrides
            .transport_operation
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        hashing_operation: overrides
            .hashing_operation
            .unwrap_or(HashingOperationKind::VerifySliceProof),
        source: overrides.source.unwrap_or_else(|| {
            build_hashing_error(HashingErrorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_rqbit_clock_error_params`].
#[derive(Debug, Default)]
pub struct RqbitClockErrorParamsOverrides {
    /// Optional replacement `Option<TransportOperationKind>`.
    pub transport_operation: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`ClockOperationKind`].
    pub clock_operation: Option<ClockOperationKind>,
    /// Optional replacement [`ClockError`].
    pub source: Option<ClockError>,
}

/// Builds valid [`RqbitClockErrorParams`] composing [`build_clock_error`].
#[must_use]
pub fn build_rqbit_clock_error_params(
    overrides: RqbitClockErrorParamsOverrides,
) -> RqbitClockErrorParams {
    RqbitClockErrorParams {
        transport_operation: overrides
            .transport_operation
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        clock_operation: overrides
            .clock_operation
            .unwrap_or(ClockOperationKind::RetryBackoffWait),
        source: overrides
            .source
            .unwrap_or_else(|| build_clock_error(ClockErrorConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_rqbit_verification_defect_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RqbitVerificationDefectParamsOverrides {
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`RqbitVerificationDefectKind`].
    pub defect: Option<RqbitVerificationDefectKind>,
    /// Optional replacement [`TransportObjectErrorScope`].
    pub object_scope: Option<TransportObjectErrorScope>,
    /// Optional replacement `Option<u64>` offending piece index.
    pub offending_piece_index: Option<Option<u64>>,
}

/// Builds valid [`RqbitVerificationDefectParams`] composing [`build_transport_object_error_scope`].
#[must_use]
pub fn build_rqbit_verification_defect_params(
    overrides: RqbitVerificationDefectParamsOverrides,
) -> RqbitVerificationDefectParams {
    RqbitVerificationDefectParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        defect: overrides
            .defect
            .unwrap_or(RqbitVerificationDefectKind::MerkleProofMismatch),
        object_scope: overrides
            .object_scope
            .unwrap_or_else(build_transport_object_error_scope),
        offending_piece_index: overrides.offending_piece_index.unwrap_or(Some(0_u64)),
    }
}

/// Optional field overrides for [`build_rqbit_engine_fault_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RqbitEngineFaultParamsOverrides {
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`RqbitEngineFaultKind`].
    pub fault: Option<RqbitEngineFaultKind>,
    /// Optional replacement [`RqbitEngineDiagnosticSummary`].
    pub summary: Option<RqbitEngineDiagnosticSummary>,
}

/// Builds valid [`RqbitEngineFaultParams`] defaulting to `SessionUnavailable`.
#[must_use]
pub fn build_rqbit_engine_fault_params(
    overrides: RqbitEngineFaultParamsOverrides,
) -> RqbitEngineFaultParams {
    RqbitEngineFaultParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        fault: overrides
            .fault
            .unwrap_or(RqbitEngineFaultKind::SessionUnavailable),
        summary: overrides.summary.unwrap_or_else(|| {
            build_rqbit_engine_diagnostic_summary(RqbitEngineDiagnosticSummaryOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_rqbit_transfer_interruption_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RqbitTransferInterruptionParamsOverrides {
    /// Optional replacement [`TransportNetworkOperationKind`].
    pub network_operation: Option<TransportNetworkOperationKind>,
    /// Optional replacement [`TransportObjectErrorScope`].
    pub object_scope: Option<TransportObjectErrorScope>,
    /// Optional replacement [`TransportInterruptionReason`].
    pub reason: Option<TransportInterruptionReason>,
    /// Optional replacement [`TransportResumableWindowProgress`].
    pub progress: Option<TransportResumableWindowProgress>,
}

/// Builds valid [`RqbitTransferInterruptionParams`] composing
/// [`build_transport_object_error_scope`] and [`build_transport_resumable_window_progress`].
#[must_use]
pub fn build_rqbit_transfer_interruption_params(
    overrides: RqbitTransferInterruptionParamsOverrides,
) -> RqbitTransferInterruptionParams {
    RqbitTransferInterruptionParams {
        network_operation: overrides
            .network_operation
            .unwrap_or(TransportNetworkOperationKind::AcquireVerifiedPieces),
        object_scope: overrides
            .object_scope
            .unwrap_or_else(build_transport_object_error_scope),
        reason: overrides
            .reason
            .unwrap_or(TransportInterruptionReason::PeerDisconnected),
        progress: overrides.progress.unwrap_or_else(|| {
            build_transport_resumable_window_progress(
                TransportResumableWindowProgressConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_rqbit_transport_error_constructor_params`].
#[derive(Debug, Default)]
pub struct RqbitTransportErrorConstructorParamsOverrides {
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`TransportDisposition`].
    pub disposition: Option<TransportDisposition>,
    /// Optional replacement [`RqbitRecoveryAction`].
    pub recovery_action: Option<RqbitRecoveryAction>,
    /// Optional replacement [`RqbitTransportErrorCause`].
    pub cause: Option<RqbitTransportErrorCause>,
}

/// Builds valid [`RqbitTransportErrorConstructorParams`] defaulting to an `Engine` fault cause.
#[must_use]
pub fn build_rqbit_transport_error_constructor_params(
    overrides: RqbitTransportErrorConstructorParamsOverrides,
) -> RqbitTransportErrorConstructorParams {
    RqbitTransportErrorConstructorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(TransportOperationKind::AcquireVerifiedPieces)),
        disposition: overrides
            .disposition
            .unwrap_or(TransportDisposition::PreEffectFailure),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(RqbitRecoveryAction::RestartTransportSession),
        cause: overrides
            .cause
            .unwrap_or_else(|| RqbitTransportErrorCause::Engine {
                fault: RqbitEngineFaultKind::SessionUnavailable,
                summary: build_rqbit_engine_diagnostic_summary(
                    RqbitEngineDiagnosticSummaryOverrides::default(),
                ),
            }),
    }
}

/// Optional field overrides for [`build_rqbit_transport_error`].
#[derive(Debug, Default)]
pub struct RqbitTransportErrorOverrides {
    /// Optional replacement `Option<TransportOperationKind>`.
    pub operation_kind: Option<Option<TransportOperationKind>>,
    /// Optional replacement [`TransportDisposition`].
    pub disposition: Option<TransportDisposition>,
    /// Optional replacement [`RqbitRecoveryAction`].
    pub recovery_action: Option<RqbitRecoveryAction>,
    /// Optional replacement [`RqbitTransportErrorCause`].
    pub cause: Option<RqbitTransportErrorCause>,
}

/// Builds a valid [`RqbitTransportError`] directly without panicking.
#[must_use]
pub fn build_rqbit_transport_error(overrides: RqbitTransportErrorOverrides) -> RqbitTransportError {
    let params = build_rqbit_transport_error_constructor_params(
        RqbitTransportErrorConstructorParamsOverrides {
            operation_kind: overrides.operation_kind,
            disposition: overrides.disposition,
            recovery_action: overrides.recovery_action,
            cause: overrides.cause,
        },
    );
    RqbitTransportError {
        operation_kind: params.operation_kind,
        disposition: params.disposition,
        recovery_action: params.recovery_action,
        cause: params.cause,
    }
}
