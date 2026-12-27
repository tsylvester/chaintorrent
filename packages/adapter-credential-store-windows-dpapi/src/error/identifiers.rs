//! Closed-set `ALL`, canonical `name`, and distinct nonzero `tag` implementations for [`super`].

use credential_store_port::error::CredentialStoreDisposition;
use idempotency_store_port::error::IdempotencyStoreDisposition;

use super::interface::{WindowsDpapiBackendFailureKind, WindowsDpapiErrorCauseKind};

impl WindowsDpapiErrorCauseKind {
    /// All [`WindowsDpapiErrorCauseKind`] variants in strictly ascending `Ord` and nonzero `tag` order.
    pub const ALL: [Self; 2] = [Self::DpapiBackend, Self::IdempotencyStore];

    /// Returns the canonical lowercase snake-case diagnostic spelling for this cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DpapiBackend => "dpapi_backend",
            Self::IdempotencyStore => "idempotency_store",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=2_u8`) for this cause kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::DpapiBackend => 1_u8,
            Self::IdempotencyStore => 2_u8,
        }
    }
}

impl WindowsDpapiBackendFailureKind {
    /// All [`WindowsDpapiBackendFailureKind`] variants in strictly ascending `Ord` and nonzero `tag` order.
    pub const ALL: [Self; 11] = [
        Self::ProtectDataFailed,
        Self::UnprotectDataFailed,
        Self::SlotNotFound,
        Self::SlotAlreadyExists,
        Self::SlotStateConflict,
        Self::HolderPrincipalUnauthorized,
        Self::SlotRecordCorrupted,
        Self::DeadlineExceeded,
        Self::BackendUnavailable,
        Self::StorageIoFailed,
        Self::PostEffectVerificationFailed,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for this backend failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProtectDataFailed => "protect_data_failed",
            Self::UnprotectDataFailed => "unprotect_data_failed",
            Self::SlotNotFound => "slot_not_found",
            Self::SlotAlreadyExists => "slot_already_exists",
            Self::SlotStateConflict => "slot_state_conflict",
            Self::HolderPrincipalUnauthorized => "holder_principal_unauthorized",
            Self::SlotRecordCorrupted => "slot_record_corrupted",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::BackendUnavailable => "backend_unavailable",
            Self::StorageIoFailed => "storage_io_failed",
            Self::PostEffectVerificationFailed => "post_effect_verification_failed",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=11_u8`) for this backend failure kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ProtectDataFailed => 1_u8,
            Self::UnprotectDataFailed => 2_u8,
            Self::SlotNotFound => 3_u8,
            Self::SlotAlreadyExists => 4_u8,
            Self::SlotStateConflict => 5_u8,
            Self::HolderPrincipalUnauthorized => 6_u8,
            Self::SlotRecordCorrupted => 7_u8,
            Self::DeadlineExceeded => 8_u8,
            Self::BackendUnavailable => 9_u8,
            Self::StorageIoFailed => 10_u8,
            Self::PostEffectVerificationFailed => 11_u8,
        }
    }
}

pub(super) const fn map_idempotency_disposition(
    inner: IdempotencyStoreDisposition,
) -> CredentialStoreDisposition {
    match inner {
        IdempotencyStoreDisposition::ValueRefusal => CredentialStoreDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure => {
            CredentialStoreDisposition::PreEffectFailure
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            CredentialStoreDisposition::SettledPostEffectFailure
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            CredentialStoreDisposition::AmbiguousInFlightFailure
        }
    }
}
