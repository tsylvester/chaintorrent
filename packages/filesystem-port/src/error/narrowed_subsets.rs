//! Canonical snake-case `name`, `ALL` slices, `kind` projections, secret-free `Display`, and total widenings for narrowed closed-set subsets and narrowed refusal details in [`super`].

use crate::declaration::{FilesystemHolderScope, FilesystemOperationKind};

use super::identifiers::format_replayed_failure;
use super::interface::{
    FilesystemDisposition, FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemNonAmbiguousDisposition, FilesystemPostCustodyDisposition,
    FilesystemPreCustodyDisposition, FilesystemPreCustodyRefusalDetail, FilesystemRefusalDetail,
    FilesystemRefusalKind, FilesystemSettledRefusalDetail, FilesystemUnindexedHolderScope,
};

impl FilesystemIdentityHolderScope {
    /// Complete ordered slice of all three closed [`FilesystemIdentityHolderScope`] variants in ascending `Ord` and widened [`FilesystemHolderScope`] order.
    pub const ALL: [Self; 3] = [
        Self::Configuration,
        Self::JobAndIdempotency,
        Self::CustodyKeyring,
    ];

    /// Returns the total canonical lowercase snake-case spelling matching its widened [`FilesystemHolderScope::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Configuration => "configuration_store",
            Self::JobAndIdempotency => "job_and_idempotency_store",
            Self::CustodyKeyring => "custody_keyring_store",
        }
    }

    /// Widens this narrowed identity-partitioned holder scope infallibly into [`FilesystemHolderScope`].
    #[must_use]
    pub const fn into_holder_scope(self) -> FilesystemHolderScope {
        match self {
            Self::Configuration => FilesystemHolderScope::ConfigurationStore,
            Self::JobAndIdempotency => FilesystemHolderScope::JobAndIdempotencyStore,
            Self::CustodyKeyring => FilesystemHolderScope::CustodyKeyringStore,
        }
    }
}

impl FilesystemUnindexedHolderScope {
    /// Complete ordered slice of all five closed [`FilesystemUnindexedHolderScope`] variants in ascending `Ord` and widened [`FilesystemHolderScope`] order.
    pub const ALL: [Self; 5] = [
        Self::IpcEndpointDirectory,
        Self::LogsAndMetricsStore,
        Self::TemporaryDirectory,
        Self::ServiceLifecycleStore,
        Self::PackageManagerConfigScope,
    ];

    /// Returns the total canonical lowercase snake-case spelling matching its widened [`FilesystemHolderScope::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IpcEndpointDirectory => "ipc_endpoint_directory",
            Self::LogsAndMetricsStore => "logs_and_metrics_store",
            Self::TemporaryDirectory => "temporary_directory",
            Self::ServiceLifecycleStore => "service_lifecycle_store",
            Self::PackageManagerConfigScope => "package_manager_config_scope",
        }
    }

    /// Widens this narrowed unindexed holder scope infallibly into [`FilesystemHolderScope`].
    #[must_use]
    pub const fn into_holder_scope(self) -> FilesystemHolderScope {
        match self {
            Self::IpcEndpointDirectory => FilesystemHolderScope::IpcEndpointDirectory,
            Self::LogsAndMetricsStore => FilesystemHolderScope::LogsAndMetricsStore,
            Self::TemporaryDirectory => FilesystemHolderScope::TemporaryDirectory,
            Self::ServiceLifecycleStore => FilesystemHolderScope::ServiceLifecycleStore,
            Self::PackageManagerConfigScope => FilesystemHolderScope::PackageManagerConfigScope,
        }
    }
}

impl FilesystemMutatingOperationKind {
    /// Complete ordered slice of all five closed [`FilesystemMutatingOperationKind`] variants in ascending `Ord` and widened [`FilesystemOperationKind`] order.
    pub const ALL: [Self; 5] = [
        Self::EnsureScopedDirectory,
        Self::AtomicTempThenRenameWrite,
        Self::FinalizeProvisionalWrite,
        Self::CompensateProvisionalWrite,
        Self::RemoveScopedEntry,
    ];

    /// Returns the total canonical lowercase snake-case spelling matching its widened [`FilesystemOperationKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EnsureScopedDirectory => "ensure_scoped_directory",
            Self::AtomicTempThenRenameWrite => "atomic_temp_then_rename_write",
            Self::FinalizeProvisionalWrite => "finalize_provisional_write",
            Self::CompensateProvisionalWrite => "compensate_provisional_write",
            Self::RemoveScopedEntry => "remove_scoped_entry",
        }
    }

    /// Widens this narrowed mutating operation kind infallibly into [`FilesystemOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> FilesystemOperationKind {
        match self {
            Self::EnsureScopedDirectory => FilesystemOperationKind::EnsureScopedDirectory,
            Self::AtomicTempThenRenameWrite => FilesystemOperationKind::AtomicTempThenRenameWrite,
            Self::FinalizeProvisionalWrite => FilesystemOperationKind::FinalizeProvisionalWrite,
            Self::CompensateProvisionalWrite => FilesystemOperationKind::CompensateProvisionalWrite,
            Self::RemoveScopedEntry => FilesystemOperationKind::RemoveScopedEntry,
        }
    }
}

impl FilesystemPreCustodyDisposition {
    /// Complete ordered slice of both closed [`FilesystemPreCustodyDisposition`] variants in ascending `Ord` and widened [`FilesystemDisposition`] order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the total canonical lowercase snake-case spelling matching its widened [`FilesystemDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Widens this narrowed pre-custody disposition infallibly into [`FilesystemDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> FilesystemDisposition {
        match self {
            Self::ValueRefusal => FilesystemDisposition::ValueRefusal,
            Self::PreEffectFailure => FilesystemDisposition::PreEffectFailure,
        }
    }
}

impl FilesystemPostCustodyDisposition {
    /// Complete ordered slice of both closed [`FilesystemPostCustodyDisposition`] variants in ascending `Ord` and widened [`FilesystemDisposition`] order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Returns the total canonical lowercase snake-case spelling matching its widened [`FilesystemDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect_failure",
            Self::AmbiguousInFlight => "ambiguous_in_flight_failure",
        }
    }

    /// Widens this narrowed post-custody disposition infallibly into [`FilesystemDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> FilesystemDisposition {
        match self {
            Self::SettledPostEffect => FilesystemDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => FilesystemDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl FilesystemNonAmbiguousDisposition {
    /// Complete ordered slice of all three closed [`FilesystemNonAmbiguousDisposition`] variants in ascending `Ord` and widened [`FilesystemDisposition`] order.
    pub const ALL: [Self; 3] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling matching its widened [`FilesystemDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
        }
    }

    /// Widens this narrowed non-ambiguous disposition infallibly into [`FilesystemDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> FilesystemDisposition {
        match self {
            Self::ValueRefusal => FilesystemDisposition::ValueRefusal,
            Self::PreEffectFailure => FilesystemDisposition::PreEffectFailure,
            Self::SettledPostEffectFailure => FilesystemDisposition::SettledPostEffectFailure,
        }
    }
}

impl FilesystemPreCustodyRefusalDetail {
    /// Projects this narrowed pre-custody refusal detail onto its closed [`FilesystemRefusalKind`] discriminant.
    #[must_use]
    pub const fn kind(self) -> FilesystemRefusalKind {
        match self {
            Self::UnselectedIdentifier { .. } => FilesystemRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict => FilesystemRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => FilesystemRefusalKind::KeyPayloadMismatch,
        }
    }

    /// Widens this narrowed pre-custody refusal detail infallibly into [`FilesystemRefusalDetail`].
    #[must_use]
    pub const fn into_refusal_detail(self) -> FilesystemRefusalDetail {
        match self {
            Self::UnselectedIdentifier { identifier } => {
                FilesystemRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => FilesystemRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => FilesystemRefusalDetail::KeyPayloadMismatch,
        }
    }
}

impl std::fmt::Display for FilesystemPreCustodyRefusalDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{kind_name}(identifier={})", identifier.name())
            }
            Self::LiveLeaseConflict | Self::KeyPayloadMismatch => f.write_str(kind_name),
        }
    }
}

impl FilesystemSettledRefusalDetail {
    /// Projects this narrowed settled refusal detail onto its closed [`FilesystemRefusalKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> FilesystemRefusalKind {
        match self {
            Self::ReplayedFailure { .. } => FilesystemRefusalKind::ReplayedFailure,
            Self::AlreadyClaimedSingleUseOutput => {
                FilesystemRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Widens this narrowed settled refusal detail directly into [`FilesystemRefusalDetail`] with zero runtime validation.
    #[must_use]
    pub fn into_refusal_detail(self) -> FilesystemRefusalDetail {
        match self {
            Self::ReplayedFailure { outcome } => {
                FilesystemRefusalDetail::ReplayedFailure { outcome }
            }
            Self::AlreadyClaimedSingleUseOutput => {
                FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl std::fmt::Display for FilesystemSettledRefusalDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::ReplayedFailure { outcome } => format_replayed_failure(kind_name, outcome, f),
            Self::AlreadyClaimedSingleUseOutput => f.write_str(kind_name),
        }
    }
}
