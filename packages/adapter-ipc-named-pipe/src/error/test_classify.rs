//! Unit tests covering deterministic `XA-04` and `XA-09@v2` classifications for [`super`].

use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use ipc_port::declaration::{IpcDeclarationError, IpcFrameDirection, IpcSupplyChainThreatKind};
use ipc_port::error::{IpcFailedCapability, IpcPreEffectDisposition, IpcRecoveryAction};

use crate::declaration::NamedPipeIpcDeclarationError;

use super::{
    NamedPipeInnerEntropyErrorParamsOverrides, NamedPipeIpcErrorCause,
    NamedPipeIpcErrorConstructorParamsOverrides, NamedPipeOperationKind,
    build_named_pipe_inner_entropy_error, build_named_pipe_ipc_error,
};

/// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-CLASSIFY-WIN32-PIPE-IO-AND-DEADLINE, BRANCH-CLASSIFY-DACL-REMOTE-AND-TOKEN-FILE, BRANCH-CLASSIFY-FIRST-INSTANCE-SQUATTING, BRANCH-CLASSIFY-FRAME-BOUNDARY-AND-DECLARATION
/// Contract: every non-entropy NamedPipeIpcErrorCause variant maps deterministically to its pre_effect_disposition, failed_capability, recovery_action, and countered_threat.
/// Arrange: table of all 8 non-entropy NamedPipeIpcErrorCause variants paired with their expected classification tuple.
/// Act: compute (pre_effect_disposition, failed_capability, recovery_action, countered_threat) for every variant.
/// Assert: every classification tuple matches the specification verbatim.
#[test]
fn non_entropy_causes_classify_deterministically() {
    // Arrange
    let cases = [
        (
            build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::Win32PipeIo {
                    operation: NamedPipeOperationKind::ClosePipeInstance,
                    win32_error_code: Some(6),
                }),
                unconsumed_inputs: None,
            }),
            (
                IpcPreEffectDisposition::PreEffectFailure,
                IpcFailedCapability::LocalIpcAdapterExecution,
                IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
                None,
            ),
        ),
        (
            build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::PipeDeadlineExceeded {
                    operation: NamedPipeOperationKind::ReadFrame,
                    deadline_millis: 2_500,
                }),
                unconsumed_inputs: None,
            }),
            (
                IpcPreEffectDisposition::PreEffectFailure,
                IpcFailedCapability::LocalIpcAdapterExecution,
                IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
                None,
            ),
        ),
        (
            build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::PipeAccessDeniedOrDaclViolation {
                    operation: NamedPipeOperationKind::VerifyClientAcl,
                    win32_error_code: Some(5),
                }),
                unconsumed_inputs: None,
            }),
            (
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::ControlPrincipalAuthentication,
                IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal,
                Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
            ),
        ),
        (
            build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::RemoteClientRejected {
                    operation: NamedPipeOperationKind::ConnectClient,
                    win32_error_code: Some(5),
                }),
                unconsumed_inputs: None,
            }),
            (
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::ControlPrincipalAuthentication,
                IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal,
                Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
            ),
        ),
        (
            build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(
                    NamedPipeIpcErrorCause::TokenFileAccessOrPermissionViolation {
                        win32_error_code: Some(5),
                    },
                ),
                unconsumed_inputs: None,
            }),
            (
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::ControlPrincipalAuthentication,
                IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal,
                Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
            ),
        ),
        (
            build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::FirstInstanceSquattingDetected {
                    win32_error_code: Some(183),
                }),
                unconsumed_inputs: None,
            }),
            (
                IpcPreEffectDisposition::PreEffectFailure,
                IpcFailedCapability::LocalIpcAdapterExecution,
                IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
                Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
            ),
        ),
        (
            build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::FrameEncodingOrBoundaryViolation {
                    direction: IpcFrameDirection::Outbound,
                    detail: IpcDeclarationError::EmptyFrame,
                }),
                unconsumed_inputs: None,
            }),
            (
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::FrameBoundaryValidation,
                IpcRecoveryAction::SendValidBoundedIpcFrame,
                Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
            ),
        ),
        (
            build_named_pipe_ipc_error(NamedPipeIpcErrorConstructorParamsOverrides {
                cause: Some(NamedPipeIpcErrorCause::DeclarationFailure(
                    NamedPipeIpcDeclarationError::PresenceNonceLengthOutOfRange {
                        declared_bytes: 8,
                        min_bytes: 32,
                        max_bytes: 64,
                    },
                )),
                unconsumed_inputs: None,
            }),
            (
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::FrameBoundaryValidation,
                IpcRecoveryAction::SendValidBoundedIpcFrame,
                Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
            ),
        ),
    ];

    // Act
    let actual: Vec<(
        IpcPreEffectDisposition,
        IpcFailedCapability,
        IpcRecoveryAction,
        Option<IpcSupplyChainThreatKind>,
    )> = cases
        .iter()
        .map(|(err, _)| {
            (
                err.pre_effect_disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.countered_threat(),
            )
        })
        .collect();

    // Assert
    for (idx, (_, expected)) in cases.iter().enumerate() {
        assert_eq!(actual[idx], *expected);
    }
} // non_entropy_causes_classify_deterministically

/// Covers: XA-02@v2, XA-04, BRANCH-CLASSIFY-INNER-ENTROPY
/// Contract: InnerEntropyFailure maps EntropyDisposition::ValueRefusal to IpcPreEffectDisposition::ValueRefusal and all other EntropyDisposition variants to PreEffectFailure under InteractivePresenceConfirmation with None threat attribution.
/// Arrange: four InnerEntropyFailure errors covering all four EntropyDisposition variants.
/// Act: evaluate pre_effect_disposition, failed_capability, recovery_action, and countered_threat on each.
/// Assert: ValueRefusal maps to ValueRefusal, the other three map to PreEffectFailure, and capability/recovery/threat match InteractivePresenceConfirmation/ConfirmOnDaemonOwnedPresenceSurface/None.
#[test]
fn inner_entropy_failure_maps_all_entropy_dispositions() {
    // Arrange
    let cases = [
        (
            EntropyDisposition::ValueRefusal,
            IpcPreEffectDisposition::ValueRefusal,
        ),
        (
            EntropyDisposition::PreEffectFailure,
            IpcPreEffectDisposition::PreEffectFailure,
        ),
        (
            EntropyDisposition::SettledPostEffectFailure,
            IpcPreEffectDisposition::PreEffectFailure,
        ),
        (
            EntropyDisposition::AmbiguousInFlightFailure,
            IpcPreEffectDisposition::PreEffectFailure,
        ),
    ];

    // Act
    let results: Vec<(
        IpcPreEffectDisposition,
        IpcFailedCapability,
        IpcRecoveryAction,
        Option<IpcSupplyChainThreatKind>,
    )> = cases
        .iter()
        .map(|(entropy_disposition, _)| {
            let source = build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(*entropy_disposition),
                cause: None,
            });
            let err = build_named_pipe_inner_entropy_error(
                source,
                NamedPipeInnerEntropyErrorParamsOverrides::default(),
            );
            (
                err.pre_effect_disposition(),
                err.failed_capability(),
                err.recovery_action(),
                err.countered_threat(),
            )
        })
        .collect();

    // Assert
    for (idx, (_, expected_disp)) in cases.iter().enumerate() {
        assert_eq!(
            results[idx],
            (
                *expected_disp,
                IpcFailedCapability::InteractivePresenceConfirmation,
                IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface,
                None,
            )
        );
    }
} // inner_entropy_failure_maps_all_entropy_dispositions
