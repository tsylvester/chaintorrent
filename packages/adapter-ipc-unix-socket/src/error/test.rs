//! Unit tests for [`super::UnixSocketIpcErrorCause`] classification branches in [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcFrameDirection, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcSupplyChainThreatKind,
};
use ipc_port::error::{
    IpcFailedCapability, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcRecoveryAction,
};

use super::{
    UnixSocketIpcCauseKind, UnixSocketIpcErrorCause, UnixSocketOperation, UnixSocketOsFailureKind,
    UnixSocketResourceCeiling,
};

// Covers: XA-02@v2, XA-04, XA-09@v2, BRANCH-CAUSE-OS-TRANSPORT-AUTH-REFUSAL
// Contract: OsTransport with PermissionOrOwnershipViolation, PeerCredentialsRejected, or TokenFileVerificationFailed classifies as ValueRefusal under ControlPrincipalAuthentication countering LocalPrivilegeEscalation.
// Arrange: build OsTransport causes for all three control-principal/POSIX isolation refusal kinds.
// Act: evaluate cause_kind(), pre_effect_disposition(), failed_capability(), recovery_action(), and countered_threat() on each cause.
// Assert: every auth-refusal cause yields OsTransport, ValueRefusal, ControlPrincipalAuthentication, AuthenticateAsInstallingControlPrincipal, and Some(LocalPrivilegeEscalation).
#[test]
fn os_transport_auth_refusals_classify_as_control_principal_value_refusal() {
    // Arrange
    let auth_kinds = [
        (
            UnixSocketOperation::RuntimeDirectorySetup,
            UnixSocketOsFailureKind::PermissionOrOwnershipViolation,
        ),
        (
            UnixSocketOperation::PeerCredentialVerification,
            UnixSocketOsFailureKind::PeerCredentialsRejected,
        ),
        (
            UnixSocketOperation::PeerCredentialVerification,
            UnixSocketOsFailureKind::TokenFileVerificationFailed,
        ),
    ];

    // Act
    let results: Vec<_> = auth_kinds
        .into_iter()
        .map(|(operation, failure_kind)| {
            let cause = UnixSocketIpcErrorCause::OsTransport {
                operation,
                failure_kind,
                deadline_millis: None,
            };
            (
                cause.cause_kind(),
                cause.pre_effect_disposition(),
                cause.failed_capability(),
                cause.recovery_action(),
                cause.countered_threat(),
            )
        })
        .collect();

    // Assert
    for classification in results {
        assert_eq!(
            classification,
            (
                UnixSocketIpcCauseKind::OsTransport,
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::ControlPrincipalAuthentication,
                IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal,
                Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation),
            )
        );
    }
}

// Covers: XA-04, BRANCH-CAUSE-OS-TRANSPORT-EXECUTION-FAILURE
// Contract: OsTransport with EndpointUnavailable, ConnectionClosedUnexpectedly, SocketIoFailed, CallDeadlineExceeded, or TransportClosed classifies as PreEffectFailure under LocalIpcAdapterExecution with None threat attribution.
// Arrange: build OsTransport causes for all five local transport/deadline execution failure kinds.
// Act: evaluate cause_kind(), pre_effect_disposition(), failed_capability(), recovery_action(), and countered_threat() on each cause.
// Assert: every execution failure yields OsTransport, PreEffectFailure, LocalIpcAdapterExecution, VerifyLocalDaemonEndpointAndRetry, and None.
#[test]
fn os_transport_execution_failures_classify_as_pre_effect_adapter_execution() {
    // Arrange
    let exec_cases = [
        (
            UnixSocketOperation::SocketConnect,
            UnixSocketOsFailureKind::EndpointUnavailable,
            None,
        ),
        (
            UnixSocketOperation::FrameExchange,
            UnixSocketOsFailureKind::ConnectionClosedUnexpectedly,
            None,
        ),
        (
            UnixSocketOperation::SocketBindAndListen,
            UnixSocketOsFailureKind::SocketIoFailed,
            None,
        ),
        (
            UnixSocketOperation::FrameExchange,
            UnixSocketOsFailureKind::CallDeadlineExceeded,
            Some(5_000_u64),
        ),
        (
            UnixSocketOperation::FrameExchange,
            UnixSocketOsFailureKind::TransportClosed,
            None,
        ),
    ];

    // Act
    let results: Vec<_> = exec_cases
        .into_iter()
        .map(|(operation, failure_kind, deadline_millis)| {
            let cause = UnixSocketIpcErrorCause::OsTransport {
                operation,
                failure_kind,
                deadline_millis,
            };
            (
                cause.cause_kind(),
                cause.pre_effect_disposition(),
                cause.failed_capability(),
                cause.recovery_action(),
                cause.countered_threat(),
            )
        })
        .collect();

    // Assert
    for classification in results {
        assert_eq!(
            classification,
            (
                UnixSocketIpcCauseKind::OsTransport,
                IpcPreEffectDisposition::PreEffectFailure,
                IpcFailedCapability::LocalIpcAdapterExecution,
                IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
                None,
            )
        );
    }
}

// Covers: XA-01@v2, XA-04, XA-09@v2, BRANCH-CAUSE-PRE-PARSE-FRAME-BOUND-EXCEEDED
// Contract: PreParseFrameBoundExceeded classifies as ValueRefusal under FrameBoundaryValidation countering UntrustedFrameAbuse across both Inbound and Outbound directions.
// Arrange: construct PreParseFrameBoundExceeded causes for Inbound and Outbound directions.
// Act: query cause_kind(), pre_effect_disposition(), failed_capability(), recovery_action(), and countered_threat().
// Assert: both directions return PreParseFrameBoundExceeded, ValueRefusal, FrameBoundaryValidation, SendValidBoundedIpcFrame, and Some(UntrustedFrameAbuse).
#[test]
fn pre_parse_frame_bound_exceeded_classifies_as_frame_boundary_refusal() {
    // Arrange
    let causes = [
        UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Inbound,
            declared_frame_bytes: 8_192,
            max_bound_bytes: 4_096,
        },
        UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Outbound,
            declared_frame_bytes: 16_384,
            max_bound_bytes: 4_096,
        },
    ];

    // Act
    let results: Vec<_> = causes
        .iter()
        .map(|cause| {
            (
                cause.cause_kind(),
                cause.pre_effect_disposition(),
                cause.failed_capability(),
                cause.recovery_action(),
                cause.countered_threat(),
            )
        })
        .collect();

    // Assert
    for classification in results {
        assert_eq!(
            classification,
            (
                UnixSocketIpcCauseKind::PreParseFrameBoundExceeded,
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::FrameBoundaryValidation,
                IpcRecoveryAction::SendValidBoundedIpcFrame,
                Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
            )
        );
    }
}

// Covers: XA-01@v2, XA-04, XA-09@v2, BRANCH-CAUSE-RESOURCE-CEILING-FRAME-OR-CONNECTION
// Contract: ResourceCeilingReached for InboundQueueDepth or ConcurrentConnections classifies as ValueRefusal under FrameBoundaryValidation countering UntrustedFrameAbuse.
// Arrange: construct ResourceCeilingReached causes for InboundQueueDepth and ConcurrentConnections.
// Act: evaluate all five classification accessors on both causes.
// Assert: both yield ResourceCeilingReached, ValueRefusal, FrameBoundaryValidation, SendValidBoundedIpcFrame, and Some(UntrustedFrameAbuse).
#[test]
fn resource_ceiling_frame_or_connection_classifies_as_frame_boundary_refusal() {
    // Arrange
    let causes = [
        UnixSocketIpcErrorCause::ResourceCeilingReached {
            ceiling_kind: UnixSocketResourceCeiling::InboundQueueDepth,
            limit: 64,
        },
        UnixSocketIpcErrorCause::ResourceCeilingReached {
            ceiling_kind: UnixSocketResourceCeiling::ConcurrentConnections,
            limit: 16,
        },
    ];

    // Act
    let results: Vec<_> = causes
        .iter()
        .map(|cause| {
            (
                cause.cause_kind(),
                cause.pre_effect_disposition(),
                cause.failed_capability(),
                cause.recovery_action(),
                cause.countered_threat(),
            )
        })
        .collect();

    // Assert
    for classification in results {
        assert_eq!(
            classification,
            (
                UnixSocketIpcCauseKind::ResourceCeilingReached,
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::FrameBoundaryValidation,
                IpcRecoveryAction::SendValidBoundedIpcFrame,
                Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
            )
        );
    }
}

// Covers: XA-02@v2, XA-04, XA-09@v2, BRANCH-CAUSE-RESOURCE-CEILING-PENDING-PRESENCE
// Contract: ResourceCeilingReached for PendingPresenceNonces classifies as ValueRefusal under InteractivePresenceConfirmation countering SameUserProcessEscalation.
// Arrange: construct ResourceCeilingReached with PendingPresenceNonces ceiling.
// Act: evaluate all five classification accessors.
// Assert: yields ResourceCeilingReached, ValueRefusal, InteractivePresenceConfirmation, ConfirmOnDaemonOwnedPresenceSurface, and Some(SameUserProcessEscalation).
#[test]
fn resource_ceiling_pending_presence_classifies_as_interactive_presence_refusal() {
    // Arrange
    let cause = UnixSocketIpcErrorCause::ResourceCeilingReached {
        ceiling_kind: UnixSocketResourceCeiling::PendingPresenceNonces,
        limit: 8,
    };

    // Act
    let classification = (
        cause.cause_kind(),
        cause.pre_effect_disposition(),
        cause.failed_capability(),
        cause.recovery_action(),
        cause.countered_threat(),
    );

    // Assert
    assert_eq!(
        classification,
        (
            UnixSocketIpcCauseKind::ResourceCeilingReached,
            IpcPreEffectDisposition::ValueRefusal,
            IpcFailedCapability::InteractivePresenceConfirmation,
            IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface,
            Some(IpcSupplyChainThreatKind::SameUserProcessEscalation),
        )
    );
}

// Covers: XA-02@v2, XA-04, XA-09@v2, BRANCH-CAUSE-PRESENCE-DENIED-ACTIVE
// Contract: PresenceConfirmationDenied with expired == false classifies as ValueRefusal under InteractivePresenceConfirmation countering SameUserProcessEscalation.
// Arrange: construct PresenceConfirmationDenied with expired == false (both absent surface and DaemonDesktopDialog).
// Act: evaluate all five classification accessors on both causes.
// Assert: both yield PresenceConfirmationDenied, ValueRefusal, InteractivePresenceConfirmation, ConfirmOnDaemonOwnedPresenceSurface, and Some(SameUserProcessEscalation).
#[test]
fn presence_confirmation_denied_active_counters_same_user_escalation() {
    // Arrange
    let causes = [
        UnixSocketIpcErrorCause::PresenceConfirmationDenied {
            operation: IpcOperationIdentifier::IdentityCreate,
            surface: None,
            expired: false,
        },
        UnixSocketIpcErrorCause::PresenceConfirmationDenied {
            operation: IpcOperationIdentifier::IdentityCreate,
            surface: Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
            expired: false,
        },
    ];

    // Act
    let results: Vec<_> = causes
        .iter()
        .map(|cause| {
            (
                cause.cause_kind(),
                cause.pre_effect_disposition(),
                cause.failed_capability(),
                cause.recovery_action(),
                cause.countered_threat(),
            )
        })
        .collect();

    // Assert
    for classification in results {
        assert_eq!(
            classification,
            (
                UnixSocketIpcCauseKind::PresenceConfirmationDenied,
                IpcPreEffectDisposition::ValueRefusal,
                IpcFailedCapability::InteractivePresenceConfirmation,
                IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface,
                Some(IpcSupplyChainThreatKind::SameUserProcessEscalation),
            )
        );
    }
}

// Covers: XA-02@v2, XA-04, XA-09@v2, BRANCH-CAUSE-PRESENCE-DENIED-EXPIRED
// Contract: PresenceConfirmationDenied with expired == true classifies as ValueRefusal under InteractivePresenceConfirmation countering PresenceReplayOrForgery.
// Arrange: construct PresenceConfirmationDenied with expired == true on PlatformNativePrompt.
// Act: evaluate all five classification accessors.
// Assert: yields PresenceConfirmationDenied, ValueRefusal, InteractivePresenceConfirmation, ConfirmOnDaemonOwnedPresenceSurface, and Some(PresenceReplayOrForgery).
#[test]
fn presence_confirmation_denied_expired_counters_presence_replay_or_forgery() {
    // Arrange
    let cause = UnixSocketIpcErrorCause::PresenceConfirmationDenied {
        operation: IpcOperationIdentifier::IdentityCreate,
        surface: Some(IpcPresenceConfirmationSurface::PlatformNativePrompt),
        expired: true,
    };

    // Act
    let classification = (
        cause.cause_kind(),
        cause.pre_effect_disposition(),
        cause.failed_capability(),
        cause.recovery_action(),
        cause.countered_threat(),
    );

    // Assert
    assert_eq!(
        classification,
        (
            UnixSocketIpcCauseKind::PresenceConfirmationDenied,
            IpcPreEffectDisposition::ValueRefusal,
            IpcFailedCapability::InteractivePresenceConfirmation,
            IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface,
            Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery),
        )
    );
}

// Covers: XA-02@v2, XA-04, BRANCH-CAUSE-INNER-ENTROPY-VALUE-REFUSAL
// Contract: InnerEntropy whose source has EntropyDisposition::ValueRefusal preserves IpcPreEffectDisposition::ValueRefusal under InteractivePresenceConfirmation with VerifyLocalDaemonEndpointAndRetry and None threat.
// Arrange: construct InnerEntropy wrapping a ValueRefusal EntropyError.
// Act: evaluate all five classification accessors.
// Assert: yields InnerEntropy, ValueRefusal, InteractivePresenceConfirmation, VerifyLocalDaemonEndpointAndRetry, and None.
#[test]
fn inner_entropy_value_refusal_preserves_value_refusal_disposition() {
    // Arrange
    let source = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::ValueRefusal),
        ..Default::default()
    });
    let cause = UnixSocketIpcErrorCause::InnerEntropy {
        inner_member_id: EntropyIdentifier::Os,
        source,
    };

    // Act
    let classification = (
        cause.cause_kind(),
        cause.pre_effect_disposition(),
        cause.failed_capability(),
        cause.recovery_action(),
        cause.countered_threat(),
    );

    // Assert
    assert_eq!(
        classification,
        (
            UnixSocketIpcCauseKind::InnerEntropy,
            IpcPreEffectDisposition::ValueRefusal,
            IpcFailedCapability::InteractivePresenceConfirmation,
            IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
            None,
        )
    );
}

// Covers: XA-02@v2, XA-04, BRANCH-CAUSE-INNER-ENTROPY-PRE-EFFECT
// Contract: InnerEntropy whose source has PreEffectFailure, SettledPostEffectFailure, or AmbiguousInFlightFailure narrows to IpcPreEffectDisposition::PreEffectFailure under InteractivePresenceConfirmation with VerifyLocalDaemonEndpointAndRetry and None threat.
// Arrange: construct InnerEntropy causes for PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
// Act: evaluate all five classification accessors on each cause.
// Assert: every non-refusal inner EntropyError narrows to PreEffectFailure with InteractivePresenceConfirmation, VerifyLocalDaemonEndpointAndRetry, and None.
#[test]
fn inner_entropy_non_refusal_dispositions_narrow_to_pre_effect_failure() {
    // Arrange
    let dispositions = [
        EntropyDisposition::PreEffectFailure,
        EntropyDisposition::SettledPostEffectFailure,
        EntropyDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let results: Vec<_> = dispositions
        .into_iter()
        .map(|disp| {
            let source = build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(disp),
                ..Default::default()
            });
            let cause = UnixSocketIpcErrorCause::InnerEntropy {
                inner_member_id: EntropyIdentifier::Os,
                source,
            };
            (
                cause.cause_kind(),
                cause.pre_effect_disposition(),
                cause.failed_capability(),
                cause.recovery_action(),
                cause.countered_threat(),
            )
        })
        .collect();

    // Assert
    for classification in results {
        assert_eq!(
            classification,
            (
                UnixSocketIpcCauseKind::InnerEntropy,
                IpcPreEffectDisposition::PreEffectFailure,
                IpcFailedCapability::InteractivePresenceConfirmation,
                IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
                None,
            )
        );
    }
}

// Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-CAUSE-BOUNDARY-DECLARATION
// Contract: BoundaryDeclaration classifies as ValueRefusal and delegates failed_capability, recovery_action, and countered_threat identically to IpcLiveRefusalDetail::BoundaryDeclaration in ipc_port::error.
// Arrange: representative IpcDeclarationError variants spanning frame-boundary, control-principal, caller-isolation, presence, and idempotency categories.
// Act: compare UnixSocketIpcErrorCause::BoundaryDeclaration classifications against IpcLiveRefusalDetail::BoundaryDeclaration.
// Assert: cause_kind is BoundaryDeclaration, pre_effect_disposition is ValueRefusal, and every capability, recovery, and threat matches ipc_port::error verbatim.
#[test]
fn boundary_declaration_cause_delegates_classifications_to_ipc_port_error() {
    // Arrange
    let samples = [
        IpcDeclarationError::EmptyEncodedBytes,
        IpcDeclarationError::MissingAuthTokenForTokenFile,
        IpcDeclarationError::OperationExceedsAuthorityTier {
            operation: IpcOperationIdentifier::IdentityCreate,
            required_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            actual_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        },
        IpcDeclarationError::ConsentTraceNotRecorded,
        IpcDeclarationError::ZeroCorrelationId,
    ];

    // Act
    let comparisons: Vec<_> = samples
        .into_iter()
        .map(|decl_err| {
            let expected_live = IpcLiveRefusalDetail::BoundaryDeclaration(decl_err.clone());
            let cause = UnixSocketIpcErrorCause::BoundaryDeclaration(decl_err);
            (
                (
                    cause.cause_kind(),
                    cause.pre_effect_disposition(),
                    cause.failed_capability(),
                    cause.recovery_action(),
                    cause.countered_threat(),
                ),
                (
                    UnixSocketIpcCauseKind::BoundaryDeclaration,
                    IpcPreEffectDisposition::ValueRefusal,
                    expected_live.failed_capability(),
                    expected_live.recovery_action(),
                    expected_live.countered_threat(),
                ),
            )
        })
        .collect();

    // Assert
    for (actual, expected) in comparisons {
        assert_eq!(actual, expected);
    }
}

// Covers: XA-01@v2, XA-04, XA-09@v2, BRANCH-CAUSE-IDEMPOTENCY-PRIMITIVE
// Contract: IdempotencyPrimitive classifies as ValueRefusal under IdempotencyAndSingleUseCustody with ReconcileOrIssueFreshIdempotencyKey countering UntrustedFrameAbuse.
// Arrange: construct UnixSocketIpcErrorCause::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroCorrelationId).
// Act: evaluate all five classification accessors.
// Assert: yields IdempotencyPrimitive, ValueRefusal, IdempotencyAndSingleUseCustody, ReconcileOrIssueFreshIdempotencyKey, and Some(UntrustedFrameAbuse).
#[test]
fn idempotency_primitive_cause_classifies_as_idempotency_value_refusal() {
    // Arrange
    let cause =
        UnixSocketIpcErrorCause::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroCorrelationId);

    // Act
    let classification = (
        cause.cause_kind(),
        cause.pre_effect_disposition(),
        cause.failed_capability(),
        cause.recovery_action(),
        cause.countered_threat(),
    );

    // Assert
    assert_eq!(
        classification,
        (
            UnixSocketIpcCauseKind::IdempotencyPrimitive,
            IpcPreEffectDisposition::ValueRefusal,
            IpcFailedCapability::IdempotencyAndSingleUseCustody,
            IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey,
            Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
        )
    );
}
