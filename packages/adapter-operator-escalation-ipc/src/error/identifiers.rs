//! Implementations of closed error-classification enums and [`super::IpcOperatorEscalationErrorCause`] phase, disposition, and `RO-05` diagnostics projections (`XA-04`, `RO-05`).

use std::io::ErrorKind;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockDisposition;
use idempotency_store_port::error::{IdempotencyStoreCauseKind, IdempotencyStoreDisposition};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalationCompatibilityStatus, OperatorEscalationDeclarationError,
    OperatorRecoveryAction,
};
use operator_escalation_port::error::OperatorEscalationDisposition;

use super::interface::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationErrorCause,
    IpcOperatorEscalationErrorKind, IpcReceiptMismatchKind, IpcSettledOutcomeFaultKind,
    IpcTransportFailureKind, IpcTransportPhase,
};

impl IpcEscalationCallPhase {
    /// All closed [`IpcEscalationCallPhase`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::PreDispatch,
        Self::InFlightDispatch,
        Self::OutcomeSettlement,
        Self::PostSettlement,
        Self::ReplayVerification,
    ];

    /// Returns the total canonical snake-case boundary spelling for this execution phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreDispatch => "pre_dispatch",
            Self::InFlightDispatch => "in_flight_dispatch",
            Self::OutcomeSettlement => "outcome_settlement",
            Self::PostSettlement => "post_settlement",
            Self::ReplayVerification => "replay_verification",
        }
    }

    /// Returns `true` solely when this phase precedes local IPC frame transmission (`PreDispatch`).
    #[must_use]
    pub const fn is_pre_effect(self) -> bool {
        match self {
            Self::PreDispatch => true,
            Self::InFlightDispatch
            | Self::OutcomeSettlement
            | Self::PostSettlement
            | Self::ReplayVerification => false,
        }
    }

    /// Projects this execution phase onto its default concrete-independent [`OperatorEscalationDisposition`].
    #[must_use]
    pub const fn default_disposition(self) -> OperatorEscalationDisposition {
        match self {
            Self::PreDispatch => OperatorEscalationDisposition::PreEffectFailure,
            Self::InFlightDispatch | Self::OutcomeSettlement => {
                OperatorEscalationDisposition::AmbiguousInFlightFailure
            }
            Self::PostSettlement | Self::ReplayVerification => {
                OperatorEscalationDisposition::SettledPostEffectFailure
            }
        }
    }
}

impl IpcTransportPhase {
    /// All closed [`IpcTransportPhase`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ConnectBeforeTransmit, Self::ActiveFrameExchange];

    /// Returns the total canonical snake-case boundary spelling for this transport phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConnectBeforeTransmit => "connect_before_transmit",
            Self::ActiveFrameExchange => "active_frame_exchange",
        }
    }

    /// Projects this transport phase onto its corresponding [`IpcEscalationCallPhase`].
    #[must_use]
    pub const fn to_call_phase(self) -> IpcEscalationCallPhase {
        match self {
            Self::ConnectBeforeTransmit => IpcEscalationCallPhase::PreDispatch,
            Self::ActiveFrameExchange => IpcEscalationCallPhase::InFlightDispatch,
        }
    }
}

impl IpcEscalationClockOperation {
    /// All closed [`IpcEscalationClockOperation`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::WallClock, Self::Monotonic];

    /// Returns the total canonical snake-case boundary spelling for this narrowed clock operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WallClock => "wall_clock_sample",
            Self::Monotonic => "monotonic_sample",
        }
    }

    /// Projects this narrowed read-only clock operation onto [`ClockOperationKind`].
    #[must_use]
    pub const fn to_clock_operation(self) -> ClockOperationKind {
        match self {
            Self::WallClock => ClockOperationKind::WallClockSample,
            Self::Monotonic => ClockOperationKind::MonotonicSample,
        }
    }
}

impl IpcTransportFailureKind {
    /// All closed [`IpcTransportFailureKind`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::EndpointMissing,
        Self::AccessDenied,
        Self::ConnectionRefused,
        Self::PeerDisconnected,
        Self::TruncatedStream,
        Self::ChannelTimeout,
        Self::InterruptedIo,
        Self::PlatformIoFault,
    ];

    /// Returns the total canonical snake-case boundary spelling for this confined transport failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EndpointMissing => "endpoint_missing",
            Self::AccessDenied => "access_denied",
            Self::ConnectionRefused => "connection_refused",
            Self::PeerDisconnected => "peer_disconnected",
            Self::TruncatedStream => "truncated_stream",
            Self::ChannelTimeout => "channel_timeout",
            Self::InterruptedIo => "interrupted_io",
            Self::PlatformIoFault => "platform_io_fault",
        }
    }

    /// Confines an OS [`std::io::ErrorKind`] into a closed secret-free [`IpcTransportFailureKind`].
    #[must_use]
    pub fn from_io_error_kind(kind: ErrorKind) -> Self {
        if kind == ErrorKind::NotFound {
            Self::EndpointMissing
        } else if kind == ErrorKind::PermissionDenied {
            Self::AccessDenied
        } else if kind == ErrorKind::ConnectionRefused {
            Self::ConnectionRefused
        } else if kind == ErrorKind::ConnectionReset
            || kind == ErrorKind::BrokenPipe
            || kind == ErrorKind::ConnectionAborted
            || kind == ErrorKind::NotConnected
        {
            Self::PeerDisconnected
        } else if kind == ErrorKind::UnexpectedEof {
            Self::TruncatedStream
        } else if kind == ErrorKind::TimedOut {
            Self::ChannelTimeout
        } else if kind == ErrorKind::Interrupted || kind == ErrorKind::WouldBlock {
            Self::InterruptedIo
        } else {
            Self::PlatformIoFault
        }
    }
}

impl IpcReceiptMismatchKind {
    /// All closed [`IpcReceiptMismatchKind`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::FormDescriptor,
        Self::IdempotencyKey,
        Self::FencingToken,
        Self::AlertFingerprint,
    ];

    /// Returns the total canonical snake-case boundary spelling for this receipt mismatch kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FormDescriptor => "form_descriptor",
            Self::IdempotencyKey => "idempotency_key",
            Self::FencingToken => "fencing_token",
            Self::AlertFingerprint => "alert_fingerprint",
        }
    }
}

impl IpcSettledOutcomeFaultKind {
    /// All closed [`IpcSettledOutcomeFaultKind`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::MissingReceiptSlot,
        Self::UnexpectedCustodyMode,
        Self::EmptyReceiptPayload,
    ];

    /// Returns the total canonical snake-case boundary spelling for this settled outcome fault kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MissingReceiptSlot => "missing_receipt_slot",
            Self::UnexpectedCustodyMode => "unexpected_custody_mode",
            Self::EmptyReceiptPayload => "empty_receipt_payload",
        }
    }
}

impl IpcOperatorEscalationErrorKind {
    /// All closed [`IpcOperatorEscalationErrorKind`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 14] = [
        Self::IdempotencyStore,
        Self::Clock,
        Self::ProductCodec,
        Self::Transport,
        Self::CallDeadlineElapsed,
        Self::CallCancelled,
        Self::AlertFrameTooLarge,
        Self::ReceiptFrameTooLarge,
        Self::ReceiptIdentityMismatch,
        Self::SettledOutcomeCorrupt,
        Self::SupersededReconcileToken,
        Self::SinkPolicyRejected,
        Self::ObservedRejectionSettled,
        Self::NotificationDeliveryFailed,
    ];

    /// Returns the total canonical snake-case boundary spelling for this adapter error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdempotencyStore => "idempotency_store",
            Self::Clock => "clock",
            Self::ProductCodec => "product_codec",
            Self::Transport => "transport",
            Self::CallDeadlineElapsed => "call_deadline_elapsed",
            Self::CallCancelled => "call_cancelled",
            Self::AlertFrameTooLarge => "alert_frame_too_large",
            Self::ReceiptFrameTooLarge => "receipt_frame_too_large",
            Self::ReceiptIdentityMismatch => "receipt_identity_mismatch",
            Self::SettledOutcomeCorrupt => "settled_outcome_corrupt",
            Self::SupersededReconcileToken => "superseded_reconcile_token",
            Self::SinkPolicyRejected => "sink_policy_rejected",
            Self::ObservedRejectionSettled => "observed_rejection_settled",
            Self::NotificationDeliveryFailed => "notification_delivery_failed",
        }
    }
}

const fn project_store_disposition(
    phase: IpcEscalationCallPhase,
    inner: IdempotencyStoreDisposition,
) -> OperatorEscalationDisposition {
    match (phase, inner) {
        (IpcEscalationCallPhase::PreDispatch, IdempotencyStoreDisposition::ValueRefusal) => {
            OperatorEscalationDisposition::ValueRefusal
        }
        (IpcEscalationCallPhase::PreDispatch, IdempotencyStoreDisposition::PreEffectFailure) => {
            OperatorEscalationDisposition::PreEffectFailure
        }
        (
            IpcEscalationCallPhase::PreDispatch,
            IdempotencyStoreDisposition::SettledPostEffectFailure,
        ) => OperatorEscalationDisposition::SettledPostEffectFailure,
        (
            IpcEscalationCallPhase::PreDispatch,
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
        ) => OperatorEscalationDisposition::AmbiguousInFlightFailure,
        (
            IpcEscalationCallPhase::InFlightDispatch | IpcEscalationCallPhase::OutcomeSettlement,
            IdempotencyStoreDisposition::ValueRefusal
            | IdempotencyStoreDisposition::PreEffectFailure
            | IdempotencyStoreDisposition::SettledPostEffectFailure
            | IdempotencyStoreDisposition::AmbiguousInFlightFailure,
        ) => OperatorEscalationDisposition::AmbiguousInFlightFailure,
        (
            IpcEscalationCallPhase::PostSettlement | IpcEscalationCallPhase::ReplayVerification,
            IdempotencyStoreDisposition::ValueRefusal,
        ) => OperatorEscalationDisposition::ValueRefusal,
        (
            IpcEscalationCallPhase::PostSettlement | IpcEscalationCallPhase::ReplayVerification,
            IdempotencyStoreDisposition::PreEffectFailure
            | IdempotencyStoreDisposition::SettledPostEffectFailure,
        ) => OperatorEscalationDisposition::SettledPostEffectFailure,
        (
            IpcEscalationCallPhase::PostSettlement | IpcEscalationCallPhase::ReplayVerification,
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
        ) => OperatorEscalationDisposition::AmbiguousInFlightFailure,
    }
}

const fn project_clock_disposition(
    phase: IpcEscalationCallPhase,
    inner: ClockDisposition,
) -> OperatorEscalationDisposition {
    match (phase, inner) {
        (IpcEscalationCallPhase::PreDispatch, ClockDisposition::ValueRefusal) => {
            OperatorEscalationDisposition::ValueRefusal
        }
        (IpcEscalationCallPhase::PreDispatch, ClockDisposition::PreEffectFailure) => {
            OperatorEscalationDisposition::PreEffectFailure
        }
        (IpcEscalationCallPhase::PreDispatch, ClockDisposition::SettledPostEffectFailure) => {
            OperatorEscalationDisposition::SettledPostEffectFailure
        }
        (IpcEscalationCallPhase::PreDispatch, ClockDisposition::AmbiguousInFlightFailure) => {
            OperatorEscalationDisposition::AmbiguousInFlightFailure
        }
        (
            IpcEscalationCallPhase::InFlightDispatch | IpcEscalationCallPhase::OutcomeSettlement,
            ClockDisposition::ValueRefusal
            | ClockDisposition::PreEffectFailure
            | ClockDisposition::SettledPostEffectFailure
            | ClockDisposition::AmbiguousInFlightFailure,
        ) => OperatorEscalationDisposition::AmbiguousInFlightFailure,
        (
            IpcEscalationCallPhase::PostSettlement | IpcEscalationCallPhase::ReplayVerification,
            ClockDisposition::ValueRefusal,
        ) => OperatorEscalationDisposition::ValueRefusal,
        (
            IpcEscalationCallPhase::PostSettlement | IpcEscalationCallPhase::ReplayVerification,
            ClockDisposition::PreEffectFailure | ClockDisposition::SettledPostEffectFailure,
        ) => OperatorEscalationDisposition::SettledPostEffectFailure,
        (
            IpcEscalationCallPhase::PostSettlement | IpcEscalationCallPhase::ReplayVerification,
            ClockDisposition::AmbiguousInFlightFailure,
        ) => OperatorEscalationDisposition::AmbiguousInFlightFailure,
    }
}

impl IpcOperatorEscalationErrorCause {
    /// Projects this cause onto its copyable [`IpcOperatorEscalationErrorKind`] discriminator.
    #[must_use]
    pub const fn kind(&self) -> IpcOperatorEscalationErrorKind {
        match self {
            Self::IdempotencyStore { .. } => IpcOperatorEscalationErrorKind::IdempotencyStore,
            Self::Clock { .. } => IpcOperatorEscalationErrorKind::Clock,
            Self::ProductCodec { .. } => IpcOperatorEscalationErrorKind::ProductCodec,
            Self::Transport { .. } => IpcOperatorEscalationErrorKind::Transport,
            Self::CallDeadlineElapsed { .. } => IpcOperatorEscalationErrorKind::CallDeadlineElapsed,
            Self::CallCancelled { .. } => IpcOperatorEscalationErrorKind::CallCancelled,
            Self::AlertFrameTooLarge { .. } => IpcOperatorEscalationErrorKind::AlertFrameTooLarge,
            Self::ReceiptFrameTooLarge { .. } => {
                IpcOperatorEscalationErrorKind::ReceiptFrameTooLarge
            }
            Self::ReceiptIdentityMismatch { .. } => {
                IpcOperatorEscalationErrorKind::ReceiptIdentityMismatch
            }
            Self::SettledOutcomeCorrupt { .. } => {
                IpcOperatorEscalationErrorKind::SettledOutcomeCorrupt
            }
            Self::SupersededReconcileToken { .. } => {
                IpcOperatorEscalationErrorKind::SupersededReconcileToken
            }
            Self::SinkPolicyRejected => IpcOperatorEscalationErrorKind::SinkPolicyRejected,
            Self::ObservedRejectionSettled { .. } => {
                IpcOperatorEscalationErrorKind::ObservedRejectionSettled
            }
            Self::NotificationDeliveryFailed => {
                IpcOperatorEscalationErrorKind::NotificationDeliveryFailed
            }
        }
    }

    /// Resolves the [`IpcEscalationCallPhase`] during which this failure occurred.
    #[must_use]
    pub const fn call_phase(&self) -> IpcEscalationCallPhase {
        match self {
            Self::IdempotencyStore { phase, .. }
            | Self::Clock { phase, .. }
            | Self::ProductCodec { phase, .. }
            | Self::CallDeadlineElapsed { phase, .. }
            | Self::CallCancelled { phase } => *phase,
            Self::Transport { phase, .. } => phase.to_call_phase(),
            Self::AlertFrameTooLarge { .. }
            | Self::SupersededReconcileToken { .. }
            | Self::SinkPolicyRejected => IpcEscalationCallPhase::PreDispatch,
            Self::ReceiptFrameTooLarge { .. } | Self::ReceiptIdentityMismatch { .. } => {
                IpcEscalationCallPhase::InFlightDispatch
            }
            Self::ObservedRejectionSettled { .. } | Self::NotificationDeliveryFailed => {
                IpcEscalationCallPhase::PostSettlement
            }
            Self::SettledOutcomeCorrupt { .. } => IpcEscalationCallPhase::ReplayVerification,
        }
    }

    /// Projects this cause deterministically onto its concrete-independent [`OperatorEscalationDisposition`].
    #[must_use]
    pub fn disposition(&self) -> OperatorEscalationDisposition {
        match self {
            Self::IdempotencyStore { phase, source } => {
                project_store_disposition(*phase, source.disposition())
            }
            Self::Clock { phase, source, .. } => {
                project_clock_disposition(*phase, source.disposition())
            }
            Self::ProductCodec { phase, .. } => match phase {
                IpcEscalationCallPhase::PreDispatch => OperatorEscalationDisposition::ValueRefusal,
                IpcEscalationCallPhase::InFlightDispatch
                | IpcEscalationCallPhase::OutcomeSettlement => {
                    OperatorEscalationDisposition::AmbiguousInFlightFailure
                }
                IpcEscalationCallPhase::PostSettlement
                | IpcEscalationCallPhase::ReplayVerification => {
                    OperatorEscalationDisposition::SettledPostEffectFailure
                }
            },
            Self::Transport { phase, .. } => phase.to_call_phase().default_disposition(),
            Self::CallDeadlineElapsed { phase, .. } | Self::CallCancelled { phase } => {
                phase.default_disposition()
            }
            Self::AlertFrameTooLarge { .. } | Self::SinkPolicyRejected => {
                OperatorEscalationDisposition::ValueRefusal
            }
            Self::SupersededReconcileToken { .. } => {
                OperatorEscalationDisposition::PreEffectFailure
            }
            Self::ReceiptFrameTooLarge { .. } | Self::ReceiptIdentityMismatch { .. } => {
                OperatorEscalationDisposition::AmbiguousInFlightFailure
            }
            Self::SettledOutcomeCorrupt { .. }
            | Self::ObservedRejectionSettled { .. }
            | Self::NotificationDeliveryFailed => {
                OperatorEscalationDisposition::SettledPostEffectFailure
            }
        }
    }

    /// Projects this cause onto its closed `RO-05` [`DegradedDependencyKind`].
    #[must_use]
    pub fn degraded_dependency(&self) -> DegradedDependencyKind {
        match self {
            Self::IdempotencyStore { .. } | Self::SettledOutcomeCorrupt { .. } => {
                DegradedDependencyKind::DurableStore
            }
            Self::Clock { .. } => DegradedDependencyKind::OsServiceManager,
            Self::ProductCodec { phase, .. } => match phase {
                IpcEscalationCallPhase::ReplayVerification => DegradedDependencyKind::DurableStore,
                IpcEscalationCallPhase::PreDispatch
                | IpcEscalationCallPhase::InFlightDispatch
                | IpcEscalationCallPhase::OutcomeSettlement
                | IpcEscalationCallPhase::PostSettlement => DegradedDependencyKind::LocalIpcChannel,
            },
            Self::Transport { .. }
            | Self::CallDeadlineElapsed { .. }
            | Self::CallCancelled { .. }
            | Self::AlertFrameTooLarge { .. }
            | Self::ReceiptFrameTooLarge { .. }
            | Self::ReceiptIdentityMismatch { .. }
            | Self::SupersededReconcileToken { .. }
            | Self::SinkPolicyRejected
            | Self::ObservedRejectionSettled { .. }
            | Self::NotificationDeliveryFailed => DegradedDependencyKind::LocalIpcChannel,
        }
    }

    /// Projects this cause onto its closed `RO-05` [`EscalationCompatibilityStatus`].
    #[must_use]
    pub fn compatibility_status(&self) -> EscalationCompatibilityStatus {
        match self {
            Self::ProductCodec { source, .. } => {
                if let OperatorEscalationDeclarationError::UnsupportedEncodingVersion { .. } =
                    source.as_ref()
                {
                    EscalationCompatibilityStatus::SchemaVersionUnsupported
                } else {
                    EscalationCompatibilityStatus::SuiteAdmitted
                }
            }
            Self::IdempotencyStore { .. }
            | Self::Clock { .. }
            | Self::Transport { .. }
            | Self::CallDeadlineElapsed { .. }
            | Self::CallCancelled { .. }
            | Self::AlertFrameTooLarge { .. }
            | Self::ReceiptFrameTooLarge { .. }
            | Self::ReceiptIdentityMismatch { .. }
            | Self::SettledOutcomeCorrupt { .. }
            | Self::SupersededReconcileToken { .. }
            | Self::SinkPolicyRejected
            | Self::ObservedRejectionSettled { .. }
            | Self::NotificationDeliveryFailed => EscalationCompatibilityStatus::SuiteAdmitted,
        }
    }

    /// Projects this cause onto its closed safe non-bypass [`OperatorRecoveryAction`] (`XA-04`, `RO-05`).
    #[must_use]
    pub fn recovery_action(&self) -> OperatorRecoveryAction {
        match self {
            Self::IdempotencyStore { source, .. } => match source.cause_kind() {
                IdempotencyStoreCauseKind::MemberSource => {
                    OperatorRecoveryAction::InspectStoreRootPermissions
                }
                IdempotencyStoreCauseKind::RefusalDetail => OperatorRecoveryAction::RunGuidedRepair,
            },
            Self::ProductCodec { phase, source } => {
                if let OperatorEscalationDeclarationError::UnsupportedEncodingVersion { .. } =
                    source.as_ref()
                {
                    OperatorRecoveryAction::UpgradeCompatibleRelease
                } else {
                    match phase {
                        IpcEscalationCallPhase::ReplayVerification => {
                            OperatorRecoveryAction::InspectStoreRootPermissions
                        }
                        IpcEscalationCallPhase::PreDispatch
                        | IpcEscalationCallPhase::InFlightDispatch
                        | IpcEscalationCallPhase::OutcomeSettlement
                        | IpcEscalationCallPhase::PostSettlement => {
                            OperatorRecoveryAction::RunGuidedRepair
                        }
                    }
                }
            }
            Self::SettledOutcomeCorrupt { .. } => {
                OperatorRecoveryAction::InspectStoreRootPermissions
            }
            Self::Clock { .. }
            | Self::Transport { .. }
            | Self::CallDeadlineElapsed { .. }
            | Self::CallCancelled { .. }
            | Self::AlertFrameTooLarge { .. }
            | Self::ReceiptFrameTooLarge { .. }
            | Self::ReceiptIdentityMismatch { .. }
            | Self::SupersededReconcileToken { .. }
            | Self::SinkPolicyRejected
            | Self::ObservedRejectionSettled { .. }
            | Self::NotificationDeliveryFailed => OperatorRecoveryAction::RunGuidedRepair,
        }
    }
}
