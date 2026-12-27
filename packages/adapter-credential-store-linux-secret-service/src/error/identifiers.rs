//! Canonical closed-set `ALL`, `name`, `tag`, and `error_kind` projections for [`super`].

use super::interface::{
    LinuxSecretServiceBackendFailureKind, LinuxSecretServiceCauseInput,
    LinuxSecretServiceErrorKind, LinuxSecretServicePreEffectCause,
};

impl LinuxSecretServiceErrorKind {
    /// All closed [`LinuxSecretServiceErrorKind`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 5] = [
        Self::HolderPrincipalUnauthorized,
        Self::WrappingKeyWidthRejected,
        Self::SlotLifecycleViolation,
        Self::BackendFailure,
        Self::InnerIdempotencyStore,
    ];

    /// Canonical lowercase snake-case identifier spelling for diagnostics and structured logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderPrincipalUnauthorized => "holder_principal_unauthorized",
            Self::WrappingKeyWidthRejected => "wrapping_key_width_rejected",
            Self::SlotLifecycleViolation => "slot_lifecycle_violation",
            Self::BackendFailure => "backend_failure",
            Self::InnerIdempotencyStore => "inner_idempotency_store",
        }
    }

    /// Distinct nonzero discriminant tag (`1_u8..=5_u8`) so zero-initialized bytes never alias a valid variant.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::HolderPrincipalUnauthorized => 1_u8,
            Self::WrappingKeyWidthRejected => 2_u8,
            Self::SlotLifecycleViolation => 3_u8,
            Self::BackendFailure => 4_u8,
            Self::InnerIdempotencyStore => 5_u8,
        }
    }
}

impl LinuxSecretServiceBackendFailureKind {
    /// All closed [`LinuxSecretServiceBackendFailureKind`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 8] = [
        Self::SessionBusUnavailable,
        Self::CollectionLocked,
        Self::PermissionDenied,
        Self::SlotNotFound,
        Self::SlotStateConflict,
        Self::CorruptedStoredMaterial,
        Self::DeadlineExceeded,
        Self::ProtocolTransportError,
    ];

    /// Canonical lowercase snake-case identifier spelling for diagnostics and structured logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SessionBusUnavailable => "session_bus_unavailable",
            Self::CollectionLocked => "collection_locked",
            Self::PermissionDenied => "permission_denied",
            Self::SlotNotFound => "slot_not_found",
            Self::SlotStateConflict => "slot_state_conflict",
            Self::CorruptedStoredMaterial => "corrupted_stored_material",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::ProtocolTransportError => "protocol_transport_error",
        }
    }

    /// Distinct nonzero discriminant tag (`1_u8..=8_u8`) so zero-initialized bytes never alias a valid variant.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SessionBusUnavailable => 1_u8,
            Self::CollectionLocked => 2_u8,
            Self::PermissionDenied => 3_u8,
            Self::SlotNotFound => 4_u8,
            Self::SlotStateConflict => 5_u8,
            Self::CorruptedStoredMaterial => 6_u8,
            Self::DeadlineExceeded => 7_u8,
            Self::ProtocolTransportError => 8_u8,
        }
    }
}

impl LinuxSecretServicePreEffectCause {
    /// Returns the closed [`LinuxSecretServiceErrorKind`] matching this pre-effect refusal cause.
    #[must_use]
    pub const fn error_kind(self) -> LinuxSecretServiceErrorKind {
        match self {
            Self::HolderPrincipalUnauthorized => {
                LinuxSecretServiceErrorKind::HolderPrincipalUnauthorized
            }
            Self::WrappingKeyWidthRejected { .. } => {
                LinuxSecretServiceErrorKind::WrappingKeyWidthRejected
            }
            Self::SlotLifecycleViolation { .. } => {
                LinuxSecretServiceErrorKind::SlotLifecycleViolation
            }
        }
    }
}

impl LinuxSecretServiceCauseInput {
    /// Returns the closed [`LinuxSecretServiceErrorKind`] matching this boundary cause input.
    #[must_use]
    pub const fn error_kind(&self) -> LinuxSecretServiceErrorKind {
        match self {
            Self::PreEffect(cause) => cause.error_kind(),
            Self::Backend(_) => LinuxSecretServiceErrorKind::BackendFailure,
            Self::InnerIdempotencyStore(_) => LinuxSecretServiceErrorKind::InnerIdempotencyStore,
        }
    }
}
