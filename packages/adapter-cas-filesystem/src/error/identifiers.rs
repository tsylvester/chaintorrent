//! Closed-set `ALL`, `name`, and `Display` implementations, inner-family disposition mappers, and [`FilesystemCasErrorCause`] projections/formatting for [`super`].

use std::fmt::{Display, Formatter};

use cas_port::error::CasDisposition;
use filesystem_port::error::FilesystemDisposition;
use hashing_port::error::HashingDisposition;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use storage_port::error::StorageDisposition;

use super::interface::{
    FilesystemCasBoundaryFailureKind, FilesystemCasErrorCause, FilesystemCasErrorCauseKind,
};

impl FilesystemCasErrorCauseKind {
    /// All `7` closed [`FilesystemCasErrorCauseKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::Filesystem,
        Self::IdempotencyStore,
        Self::Hashing,
        Self::Storage,
        Self::PortValidation,
        Self::SecretMaterialForbidden,
        Self::BoundaryFailure,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::IdempotencyStore => "idempotency_store",
            Self::Hashing => "hashing",
            Self::Storage => "storage",
            Self::PortValidation => "port_validation",
            Self::SecretMaterialForbidden => "secret_material_forbidden",
            Self::BoundaryFailure => "boundary_failure",
        }
    }
}

impl Display for FilesystemCasErrorCauseKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

impl FilesystemCasBoundaryFailureKind {
    /// All `10` closed [`FilesystemCasBoundaryFailureKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::SymlinkDetected,
        Self::IncompleteStagedStream,
        Self::TarballCeilingExceeded,
        Self::MerkleRootMismatch,
        Self::PlaintextQuotaExhausted,
        Self::NonReauthorizableEvictionBlocked,
        Self::LiveProjectPinViolation,
        Self::LocalArtifactAbsent,
        Self::CallDeadlineExpired,
        Self::ProvisionalCommitNotFinalized,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this boundary failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SymlinkDetected => "symlink_detected",
            Self::IncompleteStagedStream => "incomplete_staged_stream",
            Self::TarballCeilingExceeded => "tarball_ceiling_exceeded",
            Self::MerkleRootMismatch => "merkle_root_mismatch",
            Self::PlaintextQuotaExhausted => "plaintext_quota_exhausted",
            Self::NonReauthorizableEvictionBlocked => "non_reauthorizable_eviction_blocked",
            Self::LiveProjectPinViolation => "live_project_pin_violation",
            Self::LocalArtifactAbsent => "local_artifact_absent",
            Self::CallDeadlineExpired => "call_deadline_expired",
            Self::ProvisionalCommitNotFinalized => "provisional_commit_not_finalized",
        }
    }
}

impl Display for FilesystemCasBoundaryFailureKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Maps a closed [`FilesystemDisposition`] one-to-one onto its [`CasDisposition`] counterpart.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-MAP-FILESYSTEM-DISPOSITION
/// // Contract: map_filesystem_disposition maps every FilesystemDisposition variant one-to-one onto CasDisposition.
/// // Arrange: FilesystemDisposition::PreEffectFailure and FilesystemDisposition::AmbiguousInFlightFailure.
/// // Act: apply map_filesystem_disposition to each variant.
/// // Assert: each variant maps to its identical CasDisposition counterpart.
/// use adapter_cas_filesystem::error::map_filesystem_disposition;
/// use cas_port::error::CasDisposition;
/// use filesystem_port::error::FilesystemDisposition;
///
/// // Arrange
/// let pre = FilesystemDisposition::PreEffectFailure;
/// let ambiguous = FilesystemDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let mapped_pre = map_filesystem_disposition(pre);
/// let mapped_ambiguous = map_filesystem_disposition(ambiguous);
///
/// // Assert
/// assert_eq!(mapped_pre, CasDisposition::PreEffectFailure);
/// assert_eq!(mapped_ambiguous, CasDisposition::AmbiguousInFlightFailure);
/// ```
#[must_use]
pub const fn map_filesystem_disposition(disposition: FilesystemDisposition) -> CasDisposition {
    match disposition {
        FilesystemDisposition::ValueRefusal => CasDisposition::ValueRefusal,
        FilesystemDisposition::PreEffectFailure => CasDisposition::PreEffectFailure,
        FilesystemDisposition::SettledPostEffectFailure => CasDisposition::SettledPostEffectFailure,
        FilesystemDisposition::AmbiguousInFlightFailure => CasDisposition::AmbiguousInFlightFailure,
    }
}

/// Maps a closed [`IdempotencyStoreDisposition`] one-to-one onto its [`CasDisposition`] counterpart.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION
/// // Contract: map_idempotency_store_disposition maps every IdempotencyStoreDisposition variant one-to-one onto CasDisposition.
/// // Arrange: IdempotencyStoreDisposition::ValueRefusal and IdempotencyStoreDisposition::SettledPostEffectFailure.
/// // Act: apply map_idempotency_store_disposition to each variant.
/// // Assert: each variant maps to its identical CasDisposition counterpart.
/// use adapter_cas_filesystem::error::map_idempotency_store_disposition;
/// use cas_port::error::CasDisposition;
/// use idempotency_store_port::error::IdempotencyStoreDisposition;
///
/// // Arrange
/// let refusal = IdempotencyStoreDisposition::ValueRefusal;
/// let settled = IdempotencyStoreDisposition::SettledPostEffectFailure;
///
/// // Act
/// let mapped_refusal = map_idempotency_store_disposition(refusal);
/// let mapped_settled = map_idempotency_store_disposition(settled);
///
/// // Assert
/// assert_eq!(mapped_refusal, CasDisposition::ValueRefusal);
/// assert_eq!(mapped_settled, CasDisposition::SettledPostEffectFailure);
/// ```
#[must_use]
pub const fn map_idempotency_store_disposition(
    disposition: IdempotencyStoreDisposition,
) -> CasDisposition {
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => CasDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure => CasDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            CasDisposition::SettledPostEffectFailure
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            CasDisposition::AmbiguousInFlightFailure
        }
    }
}

/// Maps a closed [`HashingDisposition`] one-to-one onto its [`CasDisposition`] counterpart.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-MAP-HASHING-DISPOSITION
/// // Contract: map_hashing_disposition maps every HashingDisposition variant one-to-one onto CasDisposition.
/// // Arrange: HashingDisposition::ValueRefusal and HashingDisposition::PreEffectFailure.
/// // Act: apply map_hashing_disposition to each variant.
/// // Assert: each variant maps to its identical CasDisposition counterpart.
/// use adapter_cas_filesystem::error::map_hashing_disposition;
/// use cas_port::error::CasDisposition;
/// use hashing_port::error::HashingDisposition;
///
/// // Arrange
/// let refusal = HashingDisposition::ValueRefusal;
/// let pre = HashingDisposition::PreEffectFailure;
///
/// // Act
/// let mapped_refusal = map_hashing_disposition(refusal);
/// let mapped_pre = map_hashing_disposition(pre);
///
/// // Assert
/// assert_eq!(mapped_refusal, CasDisposition::ValueRefusal);
/// assert_eq!(mapped_pre, CasDisposition::PreEffectFailure);
/// ```
#[must_use]
pub const fn map_hashing_disposition(disposition: HashingDisposition) -> CasDisposition {
    match disposition {
        HashingDisposition::ValueRefusal => CasDisposition::ValueRefusal,
        HashingDisposition::PreEffectFailure => CasDisposition::PreEffectFailure,
        HashingDisposition::SettledPostEffectFailure => CasDisposition::SettledPostEffectFailure,
        HashingDisposition::AmbiguousInFlightFailure => CasDisposition::AmbiguousInFlightFailure,
    }
}

/// Maps a closed [`StorageDisposition`] one-to-one onto its [`CasDisposition`] counterpart.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-MAP-STORAGE-DISPOSITION
/// // Contract: map_storage_disposition maps every StorageDisposition variant one-to-one onto CasDisposition.
/// // Arrange: StorageDisposition::SettledPostEffectFailure and StorageDisposition::AmbiguousInFlightFailure.
/// // Act: apply map_storage_disposition to each variant.
/// // Assert: each variant maps to its identical CasDisposition counterpart.
/// use adapter_cas_filesystem::error::map_storage_disposition;
/// use cas_port::error::CasDisposition;
/// use storage_port::error::StorageDisposition;
///
/// // Arrange
/// let settled = StorageDisposition::SettledPostEffectFailure;
/// let ambiguous = StorageDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let mapped_settled = map_storage_disposition(settled);
/// let mapped_ambiguous = map_storage_disposition(ambiguous);
///
/// // Assert
/// assert_eq!(mapped_settled, CasDisposition::SettledPostEffectFailure);
/// assert_eq!(mapped_ambiguous, CasDisposition::AmbiguousInFlightFailure);
/// ```
#[must_use]
pub const fn map_storage_disposition(disposition: StorageDisposition) -> CasDisposition {
    match disposition {
        StorageDisposition::ValueRefusal => CasDisposition::ValueRefusal,
        StorageDisposition::PreEffectFailure => CasDisposition::PreEffectFailure,
        StorageDisposition::SettledPostEffectFailure => CasDisposition::SettledPostEffectFailure,
        StorageDisposition::AmbiguousInFlightFailure => CasDisposition::AmbiguousInFlightFailure,
    }
}

impl FilesystemCasErrorCause {
    /// Projects this cause onto its closed [`FilesystemCasErrorCauseKind`].
    #[must_use]
    pub const fn cause_kind(&self) -> FilesystemCasErrorCauseKind {
        match self {
            Self::Filesystem(_) => FilesystemCasErrorCauseKind::Filesystem,
            Self::IdempotencyStore(_) => FilesystemCasErrorCauseKind::IdempotencyStore,
            Self::Hashing(_) => FilesystemCasErrorCauseKind::Hashing,
            Self::Storage(_) => FilesystemCasErrorCauseKind::Storage,
            Self::PortValidation(_) => FilesystemCasErrorCauseKind::PortValidation,
            Self::SecretMaterialForbidden { .. } => {
                FilesystemCasErrorCauseKind::SecretMaterialForbidden
            }
            Self::BoundaryFailure { .. } => FilesystemCasErrorCauseKind::BoundaryFailure,
        }
    }
}

impl Display for FilesystemCasErrorCause {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Filesystem(err) => {
                write!(formatter, "{}: {err}", self.cause_kind().name())
            }
            Self::IdempotencyStore(err) => {
                write!(formatter, "{}: {err}", self.cause_kind().name())
            }
            Self::Hashing(err) => {
                write!(formatter, "{}: {err}", self.cause_kind().name())
            }
            Self::Storage(err) => {
                write!(formatter, "{}: {err}", self.cause_kind().name())
            }
            Self::PortValidation(err) => {
                write!(formatter, "{}: {err}", self.cause_kind().name())
            }
            Self::SecretMaterialForbidden { secret_form } => {
                write!(
                    formatter,
                    "{}: secret material ({secret_form}) is forbidden in plaintext CAS",
                    self.cause_kind().name()
                )
            }
            Self::BoundaryFailure { kind } => {
                write!(formatter, "{}: {}", self.cause_kind().name(), kind.name())
            }
        }
    }
}
