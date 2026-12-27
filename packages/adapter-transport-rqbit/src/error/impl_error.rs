//! Core [`RqbitTransportErrorCause`], [`RqbitTransportError`], and
//! [`RqbitTransportErrorValidationError`] methods, `into_transport_error` lift, `Display`, and
//! `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt;

use clock_port::error::{ClockDisposition, ClockError};
use hashing_port::error::{HashingDisposition, HashingError};
use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
use transport_port::error::{
    TransportDisposition, TransportError, TransportInterruptionReason,
    TransportMemberSourceErrorParams, TransportResumableWindowProgress,
};

use crate::declaration::RqbitTransportDeclarationError;

use super::interface::{
    RqbitClockErrorParams, RqbitDeclarationErrorParams, RqbitEngineFaultKind,
    RqbitEngineFaultParams, RqbitFailureCategory, RqbitHashingErrorParams, RqbitRecoveryAction,
    RqbitTransferInterruptionParams, RqbitTransportError, RqbitTransportErrorCause,
    RqbitTransportErrorConstructorParams, RqbitTransportErrorTryNewReturn,
    RqbitTransportErrorValidationError, RqbitVerificationDefectParams,
};

impl RqbitTransportErrorCause {
    /// Projects this cause variant onto its canonical [`RqbitFailureCategory`].
    #[must_use]
    pub const fn category(&self) -> RqbitFailureCategory {
        match self {
            Self::Declaration(_) => RqbitFailureCategory::DeclarationRefusal,
            Self::Hashing { .. } => RqbitFailureCategory::HashingFailure,
            Self::Clock { .. } => RqbitFailureCategory::ClockFault,
            Self::Verification { .. } => RqbitFailureCategory::MerkleVerification,
            Self::Engine { .. } => RqbitFailureCategory::EngineOperation,
            Self::Interruption { .. } => RqbitFailureCategory::TransferInterruption,
        }
    }

    /// Returns `true` iff `disposition` is admitted for this non-irreversible adapter cause.
    #[must_use]
    pub const fn admits_disposition(&self, disposition: TransportDisposition) -> bool {
        match (self, disposition) {
            (
                Self::Declaration(_) | Self::Verification { .. },
                TransportDisposition::ValueRefusal,
            )
            | (Self::Interruption { .. }, TransportDisposition::PreEffectFailure)
            | (
                Self::Hashing { .. } | Self::Clock { .. } | Self::Engine { .. },
                TransportDisposition::ValueRefusal | TransportDisposition::PreEffectFailure,
            ) => true,
            (
                Self::Declaration(_) | Self::Verification { .. },
                TransportDisposition::PreEffectFailure
                | TransportDisposition::SettledPostEffectFailure
                | TransportDisposition::AmbiguousInFlightFailure,
            )
            | (
                Self::Interruption { .. },
                TransportDisposition::ValueRefusal
                | TransportDisposition::SettledPostEffectFailure
                | TransportDisposition::AmbiguousInFlightFailure,
            )
            | (
                Self::Hashing { .. } | Self::Clock { .. } | Self::Engine { .. },
                TransportDisposition::SettledPostEffectFailure
                | TransportDisposition::AmbiguousInFlightFailure,
            ) => false,
        }
    }
}

impl RqbitTransportError {
    /// Validates and constructs an [`RqbitTransportError`] at an unvalidated boundary.
    pub fn try_new(
        params: RqbitTransportErrorConstructorParams,
    ) -> RqbitTransportErrorTryNewReturn {
        if !params.cause.admits_disposition(params.disposition) {
            return Err(
                RqbitTransportErrorValidationError::IncompatibleDisposition {
                    category: params.cause.category(),
                    disposition: params.disposition,
                },
            );
        }
        let operation_kind = match &params.cause {
            RqbitTransportErrorCause::Interruption {
                network_operation, ..
            } => {
                let expected = network_operation.into_operation_kind();
                match params.operation_kind {
                    Some(op) if op != expected => {
                        return Err(RqbitTransportErrorValidationError::NonNetworkInterruption {
                            operation_kind: op,
                        });
                    }
                    Some(_) | None => Some(expected),
                }
            }
            RqbitTransportErrorCause::Declaration(_)
            | RqbitTransportErrorCause::Hashing { .. }
            | RqbitTransportErrorCause::Clock { .. }
            | RqbitTransportErrorCause::Verification { .. }
            | RqbitTransportErrorCause::Engine { .. } => params.operation_kind,
        };
        Ok(Self {
            operation_kind,
            disposition: params.disposition,
            recovery_action: params.recovery_action,
            cause: params.cause,
        })
    }

    /// Infallibly wraps a [`RqbitTransportDeclarationError`] unchanged.
    #[must_use]
    pub fn from_declaration_error(params: RqbitDeclarationErrorParams) -> Self {
        Self {
            operation_kind: params.operation_kind,
            disposition: TransportDisposition::ValueRefusal,
            recovery_action: RqbitRecoveryAction::ReconcileDeclaration,
            cause: RqbitTransportErrorCause::Declaration(params.error),
        }
    }

    /// Infallibly wraps an inner [`HashingError`] unchanged.
    #[must_use]
    pub fn from_hashing_error(params: RqbitHashingErrorParams) -> Self {
        let (disposition, recovery_action) = match params.source.disposition() {
            HashingDisposition::ValueRefusal => (
                TransportDisposition::ValueRefusal,
                RqbitRecoveryAction::DiscardUnverifiedPiece,
            ),
            HashingDisposition::PreEffectFailure
            | HashingDisposition::SettledPostEffectFailure
            | HashingDisposition::AmbiguousInFlightFailure => (
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::RestartTransportSession,
            ),
        };
        Self {
            operation_kind: params.transport_operation,
            disposition,
            recovery_action,
            cause: RqbitTransportErrorCause::Hashing {
                operation: params.hashing_operation,
                source: Box::new(params.source),
            },
        }
    }

    /// Infallibly wraps an inner [`ClockError`] unchanged.
    #[must_use]
    pub fn from_clock_error(params: RqbitClockErrorParams) -> Self {
        let disposition = match params.source.disposition() {
            ClockDisposition::ValueRefusal => TransportDisposition::ValueRefusal,
            ClockDisposition::PreEffectFailure
            | ClockDisposition::SettledPostEffectFailure
            | ClockDisposition::AmbiguousInFlightFailure => TransportDisposition::PreEffectFailure,
        };
        Self {
            operation_kind: params.transport_operation,
            disposition,
            recovery_action: RqbitRecoveryAction::InspectClockService,
            cause: RqbitTransportErrorCause::Clock {
                operation: params.clock_operation,
                source: Box::new(params.source),
            },
        }
    }

    /// Infallibly constructs a post-SHA-1 streaming Merkle verification refusal.
    #[must_use]
    pub fn from_verification_defect(params: RqbitVerificationDefectParams) -> Self {
        Self {
            operation_kind: params.operation_kind,
            disposition: TransportDisposition::ValueRefusal,
            recovery_action: RqbitRecoveryAction::DiscardUnverifiedPiece,
            cause: RqbitTransportErrorCause::Verification {
                defect: params.defect,
                object_scope: Box::new(params.object_scope),
                offending_piece_index: params.offending_piece_index,
            },
        }
    }

    /// Infallibly confines a private transport-engine fault behind closed metadata and bounded
    /// summary text.
    #[must_use]
    pub fn from_engine_fault(params: RqbitEngineFaultParams) -> Self {
        let (disposition, recovery_action) = match params.fault {
            RqbitEngineFaultKind::TorrentMetadataInvalid
            | RqbitEngineFaultKind::PeerEncryptionRequired => (
                TransportDisposition::ValueRefusal,
                RqbitRecoveryAction::ReconcileDeclaration,
            ),
            RqbitEngineFaultKind::SessionUnavailable
            | RqbitEngineFaultKind::BindPortRefused
            | RqbitEngineFaultKind::StorageIoBlocked
            | RqbitEngineFaultKind::RuntimeTrapContained => (
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::RestartTransportSession,
            ),
        };
        Self {
            operation_kind: params.operation_kind,
            disposition,
            recovery_action,
            cause: RqbitTransportErrorCause::Engine {
                fault: params.fault,
                summary: params.summary,
            },
        }
    }

    /// Infallibly records a clean resumable network transfer interruption.
    #[must_use]
    pub fn from_transfer_interruption(params: RqbitTransferInterruptionParams) -> Self {
        let recovery_action = match params.reason {
            TransportInterruptionReason::PeerDisconnected
            | TransportInterruptionReason::NoReachableCandidatePeers => {
                RqbitRecoveryAction::RefreshPeerCandidates
            }
            TransportInterruptionReason::CallDeadlineElapsed => {
                RqbitRecoveryAction::ResumeMissingWindow
            }
        };
        Self {
            operation_kind: Some(params.network_operation.into_operation_kind()),
            disposition: TransportDisposition::PreEffectFailure,
            recovery_action,
            cause: RqbitTransportErrorCause::Interruption {
                network_operation: params.network_operation,
                object_scope: Box::new(params.object_scope),
                reason: params.reason,
                progress: params.progress,
            },
        }
    }

    /// Optional transport operation kind active when the failure occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> Option<TransportOperationKind> {
        self.operation_kind
    }

    /// Concrete-independent transport failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> TransportDisposition {
        self.disposition
    }

    /// Canonical [`RqbitFailureCategory`] projected from `self.cause`.
    #[must_use]
    pub const fn category(&self) -> RqbitFailureCategory {
        self.cause.category()
    }

    /// Safe secret-free [`RqbitRecoveryAction`] for callers.
    #[must_use]
    pub const fn recovery_action(&self) -> RqbitRecoveryAction {
        self.recovery_action
    }

    /// Borrows the closed [`RqbitTransportErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &RqbitTransportErrorCause {
        &self.cause
    }

    /// Borrows the intact [`RqbitTransportDeclarationError`] when `cause` is `Declaration`.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&RqbitTransportDeclarationError> {
        match &self.cause {
            RqbitTransportErrorCause::Declaration(err) => Some(err),
            RqbitTransportErrorCause::Hashing { .. }
            | RqbitTransportErrorCause::Clock { .. }
            | RqbitTransportErrorCause::Verification { .. }
            | RqbitTransportErrorCause::Engine { .. }
            | RqbitTransportErrorCause::Interruption { .. } => None,
        }
    }

    /// Borrows the intact inner [`HashingError`] when `cause` is `Hashing`.
    #[must_use]
    pub fn hashing_error(&self) -> Option<&HashingError> {
        match &self.cause {
            RqbitTransportErrorCause::Hashing { source, .. } => Some(source.as_ref()),
            RqbitTransportErrorCause::Declaration(_)
            | RqbitTransportErrorCause::Clock { .. }
            | RqbitTransportErrorCause::Verification { .. }
            | RqbitTransportErrorCause::Engine { .. }
            | RqbitTransportErrorCause::Interruption { .. } => None,
        }
    }

    /// Borrows the intact inner [`ClockError`] when `cause` is `Clock`.
    #[must_use]
    pub fn clock_error(&self) -> Option<&ClockError> {
        match &self.cause {
            RqbitTransportErrorCause::Clock { source, .. } => Some(source.as_ref()),
            RqbitTransportErrorCause::Declaration(_)
            | RqbitTransportErrorCause::Hashing { .. }
            | RqbitTransportErrorCause::Verification { .. }
            | RqbitTransportErrorCause::Engine { .. }
            | RqbitTransportErrorCause::Interruption { .. } => None,
        }
    }

    /// Returns the resumable missing-piece window progress when `cause` is `Interruption`.
    #[must_use]
    pub const fn resumable_progress(&self) -> Option<TransportResumableWindowProgress> {
        match &self.cause {
            RqbitTransportErrorCause::Interruption { progress, .. } => Some(*progress),
            RqbitTransportErrorCause::Declaration(_)
            | RqbitTransportErrorCause::Hashing { .. }
            | RqbitTransportErrorCause::Clock { .. }
            | RqbitTransportErrorCause::Verification { .. }
            | RqbitTransportErrorCause::Engine { .. } => None,
        }
    }

    /// Lifts `self` unchanged into [`TransportError`] (`TransportErrorCause::MemberSource`) under
    /// [`TransportIdentifier::Rqbit`].
    #[must_use]
    pub fn into_transport_error(self) -> TransportError {
        TransportError::from_member_source(TransportMemberSourceErrorParams {
            disposition: self.disposition,
            member_identifier: TransportIdentifier::Rqbit,
            operation_kind: self.operation_kind,
            idempotency_key: None,
            source: Box::new(self),
        })
    }
}

impl fmt::Display for RqbitTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rqbit transport error (category={}, disposition={}, recovery={}",
            self.category().name(),
            self.disposition.name(),
            self.recovery_action.name(),
        )?;
        if let Some(op) = self.operation_kind {
            write!(f, ", operation={}", op.name())?;
        }
        write!(f, "): ")?;
        match &self.cause {
            RqbitTransportErrorCause::Declaration(err) => {
                write!(f, "declaration refusal: {err}")
            }
            RqbitTransportErrorCause::Hashing { operation, source } => {
                write!(
                    f,
                    "inner hashing-port operation {} failed: {source}",
                    operation.name()
                )
            }
            RqbitTransportErrorCause::Clock { operation, source } => {
                write!(
                    f,
                    "inner clock-port operation {} failed: {source}",
                    operation.name()
                )
            }
            RqbitTransportErrorCause::Verification {
                defect,
                object_scope,
                offending_piece_index,
            } => match offending_piece_index {
                Some(piece_index) => write!(
                    f,
                    "streaming merkle verification defect {} on {} piece {}",
                    defect.name(),
                    object_scope.object_kind().name(),
                    piece_index
                ),
                None => write!(
                    f,
                    "streaming merkle verification defect {} on {} empty_object_root_leaf",
                    defect.name(),
                    object_scope.object_kind().name(),
                ),
            },
            RqbitTransportErrorCause::Engine { fault, summary } => {
                write!(f, "engine fault {}: {}", fault.name(), summary.as_str())
            }
            RqbitTransportErrorCause::Interruption {
                network_operation,
                object_scope,
                reason,
                progress,
            } => {
                write!(
                    f,
                    "network operation {} on {} interrupted ({}): verified {}/{} pieces",
                    network_operation.name(),
                    object_scope.object_kind().name(),
                    reason.name(),
                    progress.verified_piece_count(),
                    progress.total_piece_count()
                )
            }
        }
    }
}

impl Error for RqbitTransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            RqbitTransportErrorCause::Declaration(err) => Some(err),
            RqbitTransportErrorCause::Hashing { source, .. } => Some(source.as_ref()),
            RqbitTransportErrorCause::Clock { source, .. } => Some(source.as_ref()),
            RqbitTransportErrorCause::Verification { .. }
            | RqbitTransportErrorCause::Engine { .. }
            | RqbitTransportErrorCause::Interruption { .. } => None,
        }
    }
}

impl fmt::Display for RqbitTransportErrorValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name '{}'",
                domain.name(),
                unrecognized_name
            ),
            Self::InvalidWireCode { domain, wire_code } => {
                write!(f, "invalid {} wire code {}", domain.name(), wire_code)
            }
            Self::BlankEngineMessage => {
                write!(f, "blank engine diagnostic summary refused")
            }
            Self::OversizedDiagnostic {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "engine diagnostic summary of {} bytes exceeds maximum {} bytes",
                actual_bytes, max_bytes
            ),
            Self::NonNetworkInterruption { operation_kind } => write!(
                f,
                "interruption cause incompatible with operation {}",
                operation_kind.name()
            ),
            Self::IncompatibleDisposition {
                category,
                disposition,
            } => write!(
                f,
                "failure category {} does not admit disposition {}",
                category.name(),
                disposition.name()
            ),
        }
    }
}

impl Error for RqbitTransportErrorValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnrecognizedName { .. }
            | Self::InvalidWireCode { .. }
            | Self::BlankEngineMessage
            | Self::OversizedDiagnostic { .. }
            | Self::NonNetworkInterruption { .. }
            | Self::IncompatibleDisposition { .. } => None,
        }
    }
}
