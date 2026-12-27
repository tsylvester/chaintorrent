//! Canonical closed-set identifier mappings (`ALL`, `name`, `tag`), [`MacosKeychainCause`] projections, and [`PostCustodyMacosKeychainCause`] widening for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use credential_store_port::declaration::WrappingKeySlotId;
use idempotency_store_port::error::IdempotencyStoreError;

use super::interface::{
    MacosKeychainCause, MacosKeychainCauseKind, MacosKeychainOsFailureKind,
    MacosKeychainSlotPreconditionKind, PostCustodyMacosKeychainCause,
};

impl MacosKeychainOsFailureKind {
    /// All closed macOS Keychain OS failure classifications in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 8] = [
        Self::KeychainLocked,
        Self::AccessDenied,
        Self::SlotNotFound,
        Self::DuplicateSlot,
        Self::CorruptItem,
        Self::DeadlineExceeded,
        Self::BackendUnavailable,
        Self::SystemCallFailed,
    ];

    /// Returns the canonical lowercase snake-case spelling for this OS failure classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeychainLocked => "keychain_locked",
            Self::AccessDenied => "access_denied",
            Self::SlotNotFound => "slot_not_found",
            Self::DuplicateSlot => "duplicate_slot",
            Self::CorruptItem => "corrupt_item",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::BackendUnavailable => "backend_unavailable",
            Self::SystemCallFailed => "system_call_failed",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=8_u8`) for this OS failure classification.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::KeychainLocked => 1_u8,
            Self::AccessDenied => 2_u8,
            Self::SlotNotFound => 3_u8,
            Self::DuplicateSlot => 4_u8,
            Self::CorruptItem => 5_u8,
            Self::DeadlineExceeded => 6_u8,
            Self::BackendUnavailable => 7_u8,
            Self::SystemCallFailed => 8_u8,
        }
    }
}

impl MacosKeychainSlotPreconditionKind {
    /// All closed slot precondition failure classifications in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 6] = [
        Self::UnexpectedSlotState,
        Self::MissingPriorActiveSlot,
        Self::MissingActiveReplacementSlot,
        Self::WrappingKeyWidthMismatch,
        Self::MissingSingleUseWrappingKey,
        Self::UnexpectedSingleUseWrappingKey,
    ];

    /// Returns the canonical lowercase snake-case spelling for this slot precondition classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnexpectedSlotState => "unexpected_slot_state",
            Self::MissingPriorActiveSlot => "missing_prior_active_slot",
            Self::MissingActiveReplacementSlot => "missing_active_replacement_slot",
            Self::WrappingKeyWidthMismatch => "wrapping_key_width_mismatch",
            Self::MissingSingleUseWrappingKey => "missing_single_use_wrapping_key",
            Self::UnexpectedSingleUseWrappingKey => "unexpected_single_use_wrapping_key",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=6_u8`) for this slot precondition classification.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::UnexpectedSlotState => 1_u8,
            Self::MissingPriorActiveSlot => 2_u8,
            Self::MissingActiveReplacementSlot => 3_u8,
            Self::WrappingKeyWidthMismatch => 4_u8,
            Self::MissingSingleUseWrappingKey => 5_u8,
            Self::UnexpectedSingleUseWrappingKey => 6_u8,
        }
    }
}

impl MacosKeychainCauseKind {
    /// All closed macOS Keychain cause categories in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 7] = [
        Self::OsKeychain,
        Self::HolderScopeRefused,
        Self::SlotPrecondition,
        Self::IdempotencyStore,
        Self::IdempotencyPrimitive,
        Self::SecretBoundary,
        Self::SingleUseBoundary,
    ];

    /// Returns the canonical lowercase snake-case spelling for this cause category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OsKeychain => "os_keychain",
            Self::HolderScopeRefused => "holder_scope_refused",
            Self::SlotPrecondition => "slot_precondition",
            Self::IdempotencyStore => "idempotency_store",
            Self::IdempotencyPrimitive => "idempotency_primitive",
            Self::SecretBoundary => "secret_boundary",
            Self::SingleUseBoundary => "single_use_boundary",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=7_u8`) for this cause category.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::OsKeychain => 1_u8,
            Self::HolderScopeRefused => 2_u8,
            Self::SlotPrecondition => 3_u8,
            Self::IdempotencyStore => 4_u8,
            Self::IdempotencyPrimitive => 5_u8,
            Self::SecretBoundary => 6_u8,
            Self::SingleUseBoundary => 7_u8,
        }
    }
}

impl MacosKeychainCause {
    /// Returns the closed [`MacosKeychainCauseKind`] classifying this cause arm.
    #[must_use]
    pub const fn cause_kind(&self) -> MacosKeychainCauseKind {
        match self {
            Self::OsKeychain { .. } => MacosKeychainCauseKind::OsKeychain,
            Self::HolderScopeRefused => MacosKeychainCauseKind::HolderScopeRefused,
            Self::SlotPrecondition { .. } => MacosKeychainCauseKind::SlotPrecondition,
            Self::IdempotencyStore(_) => MacosKeychainCauseKind::IdempotencyStore,
            Self::IdempotencyPrimitive(_) => MacosKeychainCauseKind::IdempotencyPrimitive,
            Self::SecretBoundary(_) => MacosKeychainCauseKind::SecretBoundary,
            Self::SingleUseBoundary(_) => MacosKeychainCauseKind::SingleUseBoundary,
        }
    }

    /// Reports whether this cause is admitted on a post-custody or unsettled in-flight disposition (`OsKeychain` and `IdempotencyStore` only).
    #[must_use]
    pub const fn is_admitted_post_custody(&self) -> bool {
        match self {
            Self::OsKeychain { .. } | Self::IdempotencyStore(_) => true,
            Self::HolderScopeRefused
            | Self::SlotPrecondition { .. }
            | Self::IdempotencyPrimitive(_)
            | Self::SecretBoundary(_)
            | Self::SingleUseBoundary(_) => false,
        }
    }

    /// Projects the closed [`MacosKeychainOsFailureKind`] when `self` is [`Self::OsKeychain`].
    #[must_use]
    pub const fn os_failure_kind(&self) -> Option<MacosKeychainOsFailureKind> {
        match self {
            Self::OsKeychain { kind, .. } => Some(*kind),
            Self::HolderScopeRefused
            | Self::SlotPrecondition { .. }
            | Self::IdempotencyStore(_)
            | Self::IdempotencyPrimitive(_)
            | Self::SecretBoundary(_)
            | Self::SingleUseBoundary(_) => None,
        }
    }

    /// Projects the optional non-secret `OSStatus` numeric code when `self` is [`Self::OsKeychain`].
    #[must_use]
    pub const fn os_status_code(&self) -> Option<i32> {
        match self {
            Self::OsKeychain { os_status_code, .. } => *os_status_code,
            Self::HolderScopeRefused
            | Self::SlotPrecondition { .. }
            | Self::IdempotencyStore(_)
            | Self::IdempotencyPrimitive(_)
            | Self::SecretBoundary(_)
            | Self::SingleUseBoundary(_) => None,
        }
    }

    /// Projects the target [`WrappingKeySlotId`] when carried by [`Self::OsKeychain`] or [`Self::SlotPrecondition`].
    #[must_use]
    pub const fn target_slot_id(&self) -> Option<WrappingKeySlotId> {
        match self {
            Self::OsKeychain { target_slot_id, .. } => *target_slot_id,
            Self::SlotPrecondition { target_slot_id, .. } => Some(*target_slot_id),
            Self::HolderScopeRefused
            | Self::IdempotencyStore(_)
            | Self::IdempotencyPrimitive(_)
            | Self::SecretBoundary(_)
            | Self::SingleUseBoundary(_) => None,
        }
    }

    /// Borrows the inner [`IdempotencyStoreError`] when `self` is [`Self::IdempotencyStore`].
    #[must_use]
    pub const fn idempotency_source(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(inner) => Some(&**inner),
            Self::OsKeychain { .. }
            | Self::HolderScopeRefused
            | Self::SlotPrecondition { .. }
            | Self::IdempotencyPrimitive(_)
            | Self::SecretBoundary(_)
            | Self::SingleUseBoundary(_) => None,
        }
    }

    /// Borrows the inner [`IdempotencyPrimitiveError`] when `self` is [`Self::IdempotencyPrimitive`].
    #[must_use]
    pub const fn idempotency_primitive_source(&self) -> Option<&IdempotencyPrimitiveError> {
        match self {
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::OsKeychain { .. }
            | Self::HolderScopeRefused
            | Self::SlotPrecondition { .. }
            | Self::IdempotencyStore(_)
            | Self::SecretBoundary(_)
            | Self::SingleUseBoundary(_) => None,
        }
    }

    /// Borrows the inner [`SecretWrapperError`] when `self` is [`Self::SecretBoundary`].
    #[must_use]
    pub const fn secret_boundary_source(&self) -> Option<&SecretWrapperError> {
        match self {
            Self::SecretBoundary(inner) => Some(inner),
            Self::OsKeychain { .. }
            | Self::HolderScopeRefused
            | Self::SlotPrecondition { .. }
            | Self::IdempotencyStore(_)
            | Self::IdempotencyPrimitive(_)
            | Self::SingleUseBoundary(_) => None,
        }
    }

    /// Borrows the inner [`SingleUseWrapperError`] when `self` is [`Self::SingleUseBoundary`].
    #[must_use]
    pub const fn single_use_boundary_source(&self) -> Option<&SingleUseWrapperError> {
        match self {
            Self::SingleUseBoundary(inner) => Some(inner),
            Self::OsKeychain { .. }
            | Self::HolderScopeRefused
            | Self::SlotPrecondition { .. }
            | Self::IdempotencyStore(_)
            | Self::IdempotencyPrimitive(_)
            | Self::SecretBoundary(_) => None,
        }
    }
}

impl PostCustodyMacosKeychainCause {
    /// Total infallible widening into [`MacosKeychainCause`] with zero runtime checks.
    #[must_use]
    pub fn into_cause(self) -> MacosKeychainCause {
        match self {
            Self::OsKeychain {
                kind,
                os_status_code,
                target_slot_id,
            } => MacosKeychainCause::OsKeychain {
                kind,
                os_status_code,
                target_slot_id,
            },
            Self::IdempotencyStore(inner) => MacosKeychainCause::IdempotencyStore(inner),
        }
    }
}
