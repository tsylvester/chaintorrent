//! Classification, secret-free `Display`/`Debug` formatting, and test equality for [`super::UnixSocketIpcErrorCause`].

use std::fmt::{Debug, Display, Formatter, Result as FmtResult};

use entropy_port::error::EntropyDisposition;
use ipc_port::declaration::IpcSupplyChainThreatKind;
use ipc_port::error::{
    IpcFailedCapability, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcRecoveryAction,
};

use super::interface::{
    UnixSocketIpcCauseKind, UnixSocketIpcErrorCause, UnixSocketOsFailureKind,
    UnixSocketResourceCeiling,
};

impl UnixSocketIpcErrorCause {
    /// Closed discriminant identifying the cause arm of `self`.
    #[must_use]
    pub const fn cause_kind(&self) -> UnixSocketIpcCauseKind {
        match self {
            Self::OsTransport { .. } => UnixSocketIpcCauseKind::OsTransport,
            Self::PreParseFrameBoundExceeded { .. } => {
                UnixSocketIpcCauseKind::PreParseFrameBoundExceeded
            }
            Self::ResourceCeilingReached { .. } => UnixSocketIpcCauseKind::ResourceCeilingReached,
            Self::PresenceConfirmationDenied { .. } => {
                UnixSocketIpcCauseKind::PresenceConfirmationDenied
            }
            Self::InnerEntropy { .. } => UnixSocketIpcCauseKind::InnerEntropy,
            Self::BoundaryDeclaration(_) => UnixSocketIpcCauseKind::BoundaryDeclaration,
            Self::IdempotencyPrimitive(_) => UnixSocketIpcCauseKind::IdempotencyPrimitive,
        }
    }

    /// Narrowed pre-effect disposition for `self` (`ValueRefusal` or `PreEffectFailure`).
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> IpcPreEffectDisposition {
        match self {
            Self::OsTransport { failure_kind, .. } => match failure_kind {
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation
                | UnixSocketOsFailureKind::PeerCredentialsRejected
                | UnixSocketOsFailureKind::TokenFileVerificationFailed => {
                    IpcPreEffectDisposition::ValueRefusal
                }
                UnixSocketOsFailureKind::EndpointUnavailable
                | UnixSocketOsFailureKind::ConnectionClosedUnexpectedly
                | UnixSocketOsFailureKind::SocketIoFailed
                | UnixSocketOsFailureKind::CallDeadlineExceeded
                | UnixSocketOsFailureKind::TransportClosed => {
                    IpcPreEffectDisposition::PreEffectFailure
                }
            },
            Self::PreParseFrameBoundExceeded { .. }
            | Self::ResourceCeilingReached { .. }
            | Self::PresenceConfirmationDenied { .. }
            | Self::BoundaryDeclaration(_)
            | Self::IdempotencyPrimitive(_) => IpcPreEffectDisposition::ValueRefusal,
            Self::InnerEntropy { source, .. } => match source.disposition() {
                EntropyDisposition::ValueRefusal => IpcPreEffectDisposition::ValueRefusal,
                EntropyDisposition::PreEffectFailure
                | EntropyDisposition::SettledPostEffectFailure
                | EntropyDisposition::AmbiguousInFlightFailure => {
                    IpcPreEffectDisposition::PreEffectFailure
                }
            },
        }
    }

    /// Closed `XA-04` capability identifier attributed to `self`.
    #[must_use]
    pub fn failed_capability(&self) -> IpcFailedCapability {
        match self {
            Self::OsTransport { failure_kind, .. } => match failure_kind {
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation
                | UnixSocketOsFailureKind::PeerCredentialsRejected
                | UnixSocketOsFailureKind::TokenFileVerificationFailed => {
                    IpcFailedCapability::ControlPrincipalAuthentication
                }
                UnixSocketOsFailureKind::EndpointUnavailable
                | UnixSocketOsFailureKind::ConnectionClosedUnexpectedly
                | UnixSocketOsFailureKind::SocketIoFailed
                | UnixSocketOsFailureKind::CallDeadlineExceeded
                | UnixSocketOsFailureKind::TransportClosed => {
                    IpcFailedCapability::LocalIpcAdapterExecution
                }
            },
            Self::PreParseFrameBoundExceeded { .. } => IpcFailedCapability::FrameBoundaryValidation,
            Self::ResourceCeilingReached { ceiling_kind, .. } => match ceiling_kind {
                UnixSocketResourceCeiling::InboundQueueDepth
                | UnixSocketResourceCeiling::ConcurrentConnections => {
                    IpcFailedCapability::FrameBoundaryValidation
                }
                UnixSocketResourceCeiling::PendingPresenceNonces => {
                    IpcFailedCapability::InteractivePresenceConfirmation
                }
            },
            Self::PresenceConfirmationDenied { .. } | Self::InnerEntropy { .. } => {
                IpcFailedCapability::InteractivePresenceConfirmation
            }
            Self::BoundaryDeclaration(error) => {
                IpcLiveRefusalDetail::BoundaryDeclaration(error.clone()).failed_capability()
            }
            Self::IdempotencyPrimitive(_) => IpcFailedCapability::IdempotencyAndSingleUseCustody,
        }
    }

    /// Closed `XA-04` safe least-authority recovery guidance attributed to `self`.
    #[must_use]
    pub fn recovery_action(&self) -> IpcRecoveryAction {
        match self {
            Self::OsTransport { failure_kind, .. } => match failure_kind {
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation
                | UnixSocketOsFailureKind::PeerCredentialsRejected
                | UnixSocketOsFailureKind::TokenFileVerificationFailed => {
                    IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal
                }
                UnixSocketOsFailureKind::EndpointUnavailable
                | UnixSocketOsFailureKind::ConnectionClosedUnexpectedly
                | UnixSocketOsFailureKind::SocketIoFailed
                | UnixSocketOsFailureKind::CallDeadlineExceeded
                | UnixSocketOsFailureKind::TransportClosed => {
                    IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry
                }
            },
            Self::PreParseFrameBoundExceeded { .. } => IpcRecoveryAction::SendValidBoundedIpcFrame,
            Self::ResourceCeilingReached { ceiling_kind, .. } => match ceiling_kind {
                UnixSocketResourceCeiling::InboundQueueDepth
                | UnixSocketResourceCeiling::ConcurrentConnections => {
                    IpcRecoveryAction::SendValidBoundedIpcFrame
                }
                UnixSocketResourceCeiling::PendingPresenceNonces => {
                    IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface
                }
            },
            Self::PresenceConfirmationDenied { .. } => {
                IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface
            }
            Self::InnerEntropy { .. } => IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry,
            Self::BoundaryDeclaration(error) => {
                IpcLiveRefusalDetail::BoundaryDeclaration(error.clone()).recovery_action()
            }
            Self::IdempotencyPrimitive(_) => IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey,
        }
    }

    /// Optional `XA-09@v2` developer-machine supply-chain threat countered by `self`.
    #[must_use]
    pub fn countered_threat(&self) -> Option<IpcSupplyChainThreatKind> {
        match self {
            Self::OsTransport { failure_kind, .. } => match failure_kind {
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation
                | UnixSocketOsFailureKind::PeerCredentialsRejected
                | UnixSocketOsFailureKind::TokenFileVerificationFailed => {
                    Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation)
                }
                UnixSocketOsFailureKind::EndpointUnavailable
                | UnixSocketOsFailureKind::ConnectionClosedUnexpectedly
                | UnixSocketOsFailureKind::SocketIoFailed
                | UnixSocketOsFailureKind::CallDeadlineExceeded
                | UnixSocketOsFailureKind::TransportClosed => None,
            },
            Self::PreParseFrameBoundExceeded { .. } => {
                Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)
            }
            Self::ResourceCeilingReached { ceiling_kind, .. } => match ceiling_kind {
                UnixSocketResourceCeiling::InboundQueueDepth
                | UnixSocketResourceCeiling::ConcurrentConnections => {
                    Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)
                }
                UnixSocketResourceCeiling::PendingPresenceNonces => {
                    Some(IpcSupplyChainThreatKind::SameUserProcessEscalation)
                }
            },
            Self::PresenceConfirmationDenied { expired, .. } => {
                if *expired {
                    Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery)
                } else {
                    Some(IpcSupplyChainThreatKind::SameUserProcessEscalation)
                }
            }
            Self::InnerEntropy { .. } => None,
            Self::BoundaryDeclaration(error) => {
                IpcLiveRefusalDetail::BoundaryDeclaration(error.clone()).countered_threat()
            }
            Self::IdempotencyPrimitive(_) => Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse),
        }
    }
}

impl Display for UnixSocketIpcErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::OsTransport {
                operation,
                failure_kind,
                deadline_millis,
            } => match deadline_millis {
                Some(millis) => write!(
                    f,
                    "unix socket {} failed ({}, deadline_millis={})",
                    operation.name(),
                    failure_kind.name(),
                    millis
                ),
                None => write!(
                    f,
                    "unix socket {} failed ({})",
                    operation.name(),
                    failure_kind.name()
                ),
            },
            Self::PreParseFrameBoundExceeded {
                direction,
                declared_frame_bytes,
                max_bound_bytes,
            } => write!(
                f,
                "pre-parse {} frame length {} exceeds max bound {}",
                direction.name(),
                declared_frame_bytes,
                max_bound_bytes
            ),
            Self::ResourceCeilingReached {
                ceiling_kind,
                limit,
            } => write!(
                f,
                "unix socket resource ceiling {} reached (limit={})",
                ceiling_kind.name(),
                limit
            ),
            Self::PresenceConfirmationDenied {
                operation,
                surface,
                expired,
            } => {
                let surface_name = surface.map_or("none", |s| s.name());
                let status = if *expired { "expired" } else { "denied" };
                write!(
                    f,
                    "local presence confirmation {} for operation {} (surface={})",
                    status,
                    operation.name(),
                    surface_name
                )
            }
            Self::InnerEntropy {
                inner_member_id,
                source,
            } => write!(
                f,
                "inner entropy member {} failed: {}",
                inner_member_id.name(),
                source
            ),
            Self::BoundaryDeclaration(error) => write!(f, "boundary declaration refusal: {error}"),
            Self::IdempotencyPrimitive(error) => {
                write!(f, "idempotency primitive refusal: {error}")
            }
        }
    }
}

impl Debug for UnixSocketIpcErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::OsTransport {
                operation,
                failure_kind,
                deadline_millis,
            } => f
                .debug_struct("OsTransport")
                .field("operation", operation)
                .field("failure_kind", failure_kind)
                .field("deadline_millis", deadline_millis)
                .finish(),
            Self::PreParseFrameBoundExceeded {
                direction,
                declared_frame_bytes,
                max_bound_bytes,
            } => f
                .debug_struct("PreParseFrameBoundExceeded")
                .field("direction", direction)
                .field("declared_frame_bytes", declared_frame_bytes)
                .field("max_bound_bytes", max_bound_bytes)
                .finish(),
            Self::ResourceCeilingReached {
                ceiling_kind,
                limit,
            } => f
                .debug_struct("ResourceCeilingReached")
                .field("ceiling_kind", ceiling_kind)
                .field("limit", limit)
                .finish(),
            Self::PresenceConfirmationDenied {
                operation,
                surface,
                expired,
            } => f
                .debug_struct("PresenceConfirmationDenied")
                .field("operation", operation)
                .field("surface", surface)
                .field("expired", expired)
                .finish(),
            Self::InnerEntropy {
                inner_member_id,
                source,
            } => f
                .debug_struct("InnerEntropy")
                .field("inner_member_id", inner_member_id)
                .field("source", source)
                .finish(),
            Self::BoundaryDeclaration(error) => {
                f.debug_tuple("BoundaryDeclaration").field(error).finish()
            }
            Self::IdempotencyPrimitive(error) => {
                f.debug_tuple("IdempotencyPrimitive").field(error).finish()
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for UnixSocketIpcErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::OsTransport {
                    operation: left_op,
                    failure_kind: left_kind,
                    deadline_millis: left_deadline,
                },
                Self::OsTransport {
                    operation: right_op,
                    failure_kind: right_kind,
                    deadline_millis: right_deadline,
                },
            ) => left_op == right_op && left_kind == right_kind && left_deadline == right_deadline,
            (
                Self::PreParseFrameBoundExceeded {
                    direction: left_dir,
                    declared_frame_bytes: left_decl,
                    max_bound_bytes: left_max,
                },
                Self::PreParseFrameBoundExceeded {
                    direction: right_dir,
                    declared_frame_bytes: right_decl,
                    max_bound_bytes: right_max,
                },
            ) => left_dir == right_dir && left_decl == right_decl && left_max == right_max,
            (
                Self::ResourceCeilingReached {
                    ceiling_kind: left_kind,
                    limit: left_limit,
                },
                Self::ResourceCeilingReached {
                    ceiling_kind: right_kind,
                    limit: right_limit,
                },
            ) => left_kind == right_kind && left_limit == right_limit,
            (
                Self::PresenceConfirmationDenied {
                    operation: left_op,
                    surface: left_surface,
                    expired: left_expired,
                },
                Self::PresenceConfirmationDenied {
                    operation: right_op,
                    surface: right_surface,
                    expired: right_expired,
                },
            ) => {
                left_op == right_op
                    && left_surface == right_surface
                    && left_expired == right_expired
            }
            (
                Self::InnerEntropy {
                    inner_member_id: left_id,
                    source: left_source,
                },
                Self::InnerEntropy {
                    inner_member_id: right_id,
                    source: right_source,
                },
            ) => left_id == right_id && left_source == right_source,
            (Self::BoundaryDeclaration(left), Self::BoundaryDeclaration(right)) => left == right,
            (Self::IdempotencyPrimitive(left), Self::IdempotencyPrimitive(right)) => left == right,
            _ => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for UnixSocketIpcErrorCause {}
