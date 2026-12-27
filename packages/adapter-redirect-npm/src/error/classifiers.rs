//! Closed-set classifier `ALL` arrays, canonical `name()` spellings, inner disposition projections, and detail category/widening methods for [`super`].

use filesystem_port::error::FilesystemDisposition;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use redirect_port::error::RedirectDisposition;

use super::interface::{
    NpmRedirectErrorDetail, NpmRedirectFailureCategory, NpmRedirectLocalDetail,
    NpmRedirectRecoveryAction, NpmrcSyntaxIssueKind,
};

impl NpmRedirectFailureCategory {
    /// Complete closed set of [`NpmRedirectFailureCategory`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::NpmrcParse,
        Self::NpmrcWrite,
        Self::TargetConfinement,
        Self::ConfigDrift,
        Self::BackupRestore,
        Self::ConsentAndDeclaration,
        Self::InnerFilesystem,
        Self::InnerIdempotencyStore,
    ];

    /// Returns the canonical snake-case diagnostic spelling for this failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NpmrcParse => "npmrc_parse",
            Self::NpmrcWrite => "npmrc_write",
            Self::TargetConfinement => "target_confinement",
            Self::ConfigDrift => "config_drift",
            Self::BackupRestore => "backup_restore",
            Self::ConsentAndDeclaration => "consent_and_declaration",
            Self::InnerFilesystem => "inner_filesystem",
            Self::InnerIdempotencyStore => "inner_idempotency_store",
        }
    }
}

impl NpmRedirectRecoveryAction {
    /// Complete closed set of [`NpmRedirectRecoveryAction`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::InspectAndRepairNpmrc,
        Self::ReconcileConfigDrift,
        Self::VerifyTargetBoundsAndPermissions,
        Self::ReconfirmLocalPresence,
        Self::RetryOrReconcileIdempotentStage,
        Self::EscalatePostEffectInconsistency,
    ];

    /// Returns the canonical snake-case diagnostic spelling for this safe recovery action (`XA-04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InspectAndRepairNpmrc => "inspect_and_repair_npmrc",
            Self::ReconcileConfigDrift => "reconcile_config_drift",
            Self::VerifyTargetBoundsAndPermissions => "verify_target_bounds_and_permissions",
            Self::ReconfirmLocalPresence => "reconfirm_local_presence",
            Self::RetryOrReconcileIdempotentStage => "retry_or_reconcile_idempotent_stage",
            Self::EscalatePostEffectInconsistency => "escalate_post_effect_inconsistency",
        }
    }
}

impl NpmrcSyntaxIssueKind {
    /// Complete closed set of [`NpmrcSyntaxIssueKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::InvalidUtf8,
        Self::FileExceedsMaxBytes,
        Self::MalformedDirectiveLine,
        Self::DuplicateConflictingRegistryKey,
        Self::PassthroughScopeCountExceeded,
        Self::SecretRedactionGuardTriggered,
    ];

    /// Returns the canonical snake-case diagnostic spelling for this `.npmrc` syntax issue.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidUtf8 => "invalid_utf8",
            Self::FileExceedsMaxBytes => "file_exceeds_max_bytes",
            Self::MalformedDirectiveLine => "malformed_directive_line",
            Self::DuplicateConflictingRegistryKey => "duplicate_conflicting_registry_key",
            Self::PassthroughScopeCountExceeded => "passthrough_scope_count_exceeded",
            Self::SecretRedactionGuardTriggered => "secret_redaction_guard_triggered",
        }
    }
}

/// Projects a [`FilesystemDisposition`] from [`filesystem_port::error`] one-to-one onto [`RedirectDisposition`] without downgrading post-custody or ambiguous in-flight states (`SI-07`, `IC-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-MAP-FILESYSTEM-DISPOSITION
/// // Contract: map_filesystem_disposition maps every FilesystemDisposition variant one-to-one onto its identical RedirectDisposition counterpart.
/// // Arrange: FilesystemDisposition::PreEffectFailure and FilesystemDisposition::AmbiguousInFlightFailure.
/// // Act: project both variants via map_filesystem_disposition.
/// // Assert: mapped dispositions equal RedirectDisposition::PreEffectFailure and RedirectDisposition::AmbiguousInFlightFailure.
/// use adapter_redirect_npm::error::map_filesystem_disposition;
/// use filesystem_port::error::FilesystemDisposition;
/// use redirect_port::error::RedirectDisposition;
///
/// // Arrange
/// let pre = FilesystemDisposition::PreEffectFailure;
/// let ambig = FilesystemDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let mapped_pre = map_filesystem_disposition(pre);
/// let mapped_ambig = map_filesystem_disposition(ambig);
///
/// // Assert
/// assert_eq!(mapped_pre, RedirectDisposition::PreEffectFailure);
/// assert_eq!(mapped_ambig, RedirectDisposition::AmbiguousInFlightFailure);
/// ```
#[must_use]
pub const fn map_filesystem_disposition(disposition: FilesystemDisposition) -> RedirectDisposition {
    match disposition {
        FilesystemDisposition::ValueRefusal => RedirectDisposition::ValueRefusal,
        FilesystemDisposition::PreEffectFailure => RedirectDisposition::PreEffectFailure,
        FilesystemDisposition::SettledPostEffectFailure => {
            RedirectDisposition::SettledPostEffectFailure
        }
        FilesystemDisposition::AmbiguousInFlightFailure => {
            RedirectDisposition::AmbiguousInFlightFailure
        }
    }
}

/// Projects an [`IdempotencyStoreDisposition`] from [`idempotency_store_port::error`] one-to-one onto [`RedirectDisposition`] without downgrading post-custody or ambiguous in-flight states (`SI-07`, `IC-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-MAP-IDEMPOTENCY-DISPOSITION
/// // Contract: map_idempotency_store_disposition maps every IdempotencyStoreDisposition variant one-to-one onto its identical RedirectDisposition counterpart.
/// // Arrange: IdempotencyStoreDisposition::ValueRefusal and IdempotencyStoreDisposition::SettledPostEffectFailure.
/// // Act: project both variants via map_idempotency_store_disposition.
/// // Assert: mapped dispositions equal RedirectDisposition::ValueRefusal and RedirectDisposition::SettledPostEffectFailure.
/// use adapter_redirect_npm::error::map_idempotency_store_disposition;
/// use idempotency_store_port::error::IdempotencyStoreDisposition;
/// use redirect_port::error::RedirectDisposition;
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
/// assert_eq!(mapped_refusal, RedirectDisposition::ValueRefusal);
/// assert_eq!(mapped_settled, RedirectDisposition::SettledPostEffectFailure);
/// ```
#[must_use]
pub const fn map_idempotency_store_disposition(
    disposition: IdempotencyStoreDisposition,
) -> RedirectDisposition {
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => RedirectDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure => RedirectDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            RedirectDisposition::SettledPostEffectFailure
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            RedirectDisposition::AmbiguousInFlightFailure
        }
    }
}

impl NpmRedirectLocalDetail {
    /// Projects this adapter-local detail onto its exact [`NpmRedirectFailureCategory`].
    #[must_use]
    pub const fn category(&self) -> NpmRedirectFailureCategory {
        match self {
            Self::NpmrcParseFailed { .. } => NpmRedirectFailureCategory::NpmrcParse,
            Self::NpmrcWriteFailed { .. } => NpmRedirectFailureCategory::NpmrcWrite,
            Self::TargetOutsideConfinedRoot { .. } | Self::SettingsBoundRefused { .. } => {
                NpmRedirectFailureCategory::TargetConfinement
            }
            Self::ConfigDriftDetected { .. } => NpmRedirectFailureCategory::ConfigDrift,
            Self::BackupSnapshotUnavailable { .. } => NpmRedirectFailureCategory::BackupRestore,
            Self::RedirectDeclaration(_) => NpmRedirectFailureCategory::ConsentAndDeclaration,
        }
    }

    /// Infallibly widens this local detail into [`NpmRedirectErrorDetail`] without cloning.
    #[must_use]
    pub fn into_error_detail(self) -> NpmRedirectErrorDetail {
        match self {
            Self::NpmrcParseFailed {
                issue,
                line_number,
                byte_count,
            } => NpmRedirectErrorDetail::NpmrcParseFailed {
                issue,
                line_number,
                byte_count,
            },
            Self::NpmrcWriteFailed { issue } => NpmRedirectErrorDetail::NpmrcWriteFailed { issue },
            Self::TargetOutsideConfinedRoot { target_binding } => {
                NpmRedirectErrorDetail::TargetOutsideConfinedRoot { target_binding }
            }
            Self::SettingsBoundRefused {
                scope,
                target_binding,
                backup_policy,
            } => NpmRedirectErrorDetail::SettingsBoundRefused {
                scope,
                target_binding,
                backup_policy,
            },
            Self::ConfigDriftDetected {
                backup_policy,
                operation,
            } => NpmRedirectErrorDetail::ConfigDriftDetected {
                backup_policy,
                operation,
            },
            Self::BackupSnapshotUnavailable { operation } => {
                NpmRedirectErrorDetail::BackupSnapshotUnavailable { operation }
            }
            Self::RedirectDeclaration(err) => NpmRedirectErrorDetail::RedirectDeclaration(err),
        }
    }
}

impl NpmRedirectErrorDetail {
    /// Projects this full member-error detail onto its exact [`NpmRedirectFailureCategory`].
    #[must_use]
    pub const fn category(&self) -> NpmRedirectFailureCategory {
        match self {
            Self::NpmrcParseFailed { .. } => NpmRedirectFailureCategory::NpmrcParse,
            Self::NpmrcWriteFailed { .. } => NpmRedirectFailureCategory::NpmrcWrite,
            Self::TargetOutsideConfinedRoot { .. } | Self::SettingsBoundRefused { .. } => {
                NpmRedirectFailureCategory::TargetConfinement
            }
            Self::ConfigDriftDetected { .. } => NpmRedirectFailureCategory::ConfigDrift,
            Self::BackupSnapshotUnavailable { .. } => NpmRedirectFailureCategory::BackupRestore,
            Self::RedirectDeclaration(_) | Self::SingleUseNonceCommit { .. } => {
                NpmRedirectFailureCategory::ConsentAndDeclaration
            }
            Self::Filesystem(_) => NpmRedirectFailureCategory::InnerFilesystem,
            Self::IdempotencyStore(_) => NpmRedirectFailureCategory::InnerIdempotencyStore,
        }
    }
}
