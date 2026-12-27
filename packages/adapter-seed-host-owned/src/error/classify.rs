//! Canonical closed-set identifier `ALL` and `name()` tables, [`SeedHostDisposition`] projection, and [`OwnedSeedHostRecoveryAction`] classification for [`super`].

use clock_port::error::ClockDisposition;
use filesystem_port::error::FilesystemDisposition;
use hashing_port::error::HashingDisposition;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use seed_host_port::error::SeedHostDisposition;
use storage_port::error::StorageDisposition;
use transport_port::error::TransportDisposition;

use super::interface::{
    OwnedDeadlinePhaseKind, OwnedHoldingPolicyConflictReason, OwnedOutboardFailureReason,
    OwnedPauseReason, OwnedSeedHostError, OwnedSeedHostErrorDetail, OwnedSeedHostFailureKind,
    OwnedSeedHostRecoveryAction,
};

impl OwnedSeedHostFailureKind {
    /// All closed failure-kind variants in strictly ascending declaration and `Ord` order.
    pub const ALL: [Self; 11] = [
        Self::DeclarationInvariant,
        Self::ClockDependency,
        Self::FilesystemDependency,
        Self::IdempotencyStoreDependency,
        Self::StorageDependency,
        Self::TransportDependency,
        Self::HashingDependency,
        Self::LocalOutboardIntegrity,
        Self::HoldingPolicyConflict,
        Self::ScheduleOrPowerPaused,
        Self::CallDeadlineExpired,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclarationInvariant => "declaration_invariant",
            Self::ClockDependency => "clock_dependency",
            Self::FilesystemDependency => "filesystem_dependency",
            Self::IdempotencyStoreDependency => "idempotency_store_dependency",
            Self::StorageDependency => "storage_dependency",
            Self::TransportDependency => "transport_dependency",
            Self::HashingDependency => "hashing_dependency",
            Self::LocalOutboardIntegrity => "local_outboard_integrity",
            Self::HoldingPolicyConflict => "holding_policy_conflict",
            Self::ScheduleOrPowerPaused => "schedule_or_power_paused",
            Self::CallDeadlineExpired => "call_deadline_expired",
        }
    }
}

impl OwnedOutboardFailureReason {
    /// All closed local outboard failure reasons in strictly ascending declaration and `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::MissingOutboardArtifact,
        Self::OutboardLengthMismatch,
        Self::RootDigestMismatch,
        Self::TruncatedCiphertextPayload,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MissingOutboardArtifact => "missing_outboard_artifact",
            Self::OutboardLengthMismatch => "outboard_length_mismatch",
            Self::RootDigestMismatch => "root_digest_mismatch",
            Self::TruncatedCiphertextPayload => "truncated_ciphertext_payload",
        }
    }
}

impl OwnedHoldingPolicyConflictReason {
    /// All closed holding-policy conflict reasons in strictly ascending declaration and `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ObligatedNonEvictable,
        Self::QuotaExhausted,
        Self::InvalidCustodyTransition,
        Self::MissingHoldingRecord,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ObligatedNonEvictable => "obligated_non_evictable",
            Self::QuotaExhausted => "quota_exhausted",
            Self::InvalidCustodyTransition => "invalid_custody_transition",
            Self::MissingHoldingRecord => "missing_holding_record",
        }
    }
}

impl OwnedPauseReason {
    /// All closed schedule, battery, and metered-network pause reasons in strictly ascending declaration and `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::OutsideScheduleWindow,
        Self::OnBatteryPower,
        Self::MeteredNetworkActive,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutsideScheduleWindow => "outside_schedule_window",
            Self::OnBatteryPower => "on_battery_power",
            Self::MeteredNetworkActive => "metered_network_active",
        }
    }
}

impl OwnedSeedHostRecoveryAction {
    /// All closed recovery-action identifiers in strictly ascending declaration and `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::CheckDeclarationOrAuthorityScope,
        Self::RetryWithBoundedBackoff,
        Self::ReconcileInFlightCustody,
        Self::InspectLocalOutboardAndRefetch,
        Self::InspectCiphertextQuotaAndRetention,
        Self::WaitForScheduleOrPowerWindow,
        Self::InspectSettledCustodyState,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CheckDeclarationOrAuthorityScope => "check_declaration_or_authority_scope",
            Self::RetryWithBoundedBackoff => "retry_with_bounded_backoff",
            Self::ReconcileInFlightCustody => "reconcile_in_flight_custody",
            Self::InspectLocalOutboardAndRefetch => "inspect_local_outboard_and_refetch",
            Self::InspectCiphertextQuotaAndRetention => "inspect_ciphertext_quota_and_retention",
            Self::WaitForScheduleOrPowerWindow => "wait_for_schedule_or_power_window",
            Self::InspectSettledCustodyState => "inspect_settled_custody_state",
        }
    }
}

impl OwnedSeedHostError {
    /// Projects `self` onto its concrete-independent [`SeedHostDisposition`].
    #[must_use]
    pub fn disposition(&self) -> SeedHostDisposition {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. } => {
                SeedHostDisposition::ValueRefusal
            }
            OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. } => {
                SeedHostDisposition::PreEffectFailure
            }
            OwnedSeedHostErrorDetail::CallDeadlineExpired { phase_kind, .. } => match phase_kind {
                OwnedDeadlinePhaseKind::PreEffect => SeedHostDisposition::PreEffectFailure,
                OwnedDeadlinePhaseKind::AmbiguousInFlight => {
                    SeedHostDisposition::AmbiguousInFlightFailure
                }
            },
            OwnedSeedHostErrorDetail::ClockDependency { source, .. } => {
                match source.disposition() {
                    ClockDisposition::ValueRefusal => SeedHostDisposition::ValueRefusal,
                    ClockDisposition::PreEffectFailure => SeedHostDisposition::PreEffectFailure,
                    ClockDisposition::SettledPostEffectFailure => {
                        SeedHostDisposition::SettledPostEffectFailure
                    }
                    ClockDisposition::AmbiguousInFlightFailure => {
                        SeedHostDisposition::AmbiguousInFlightFailure
                    }
                }
            }
            OwnedSeedHostErrorDetail::FilesystemDependency { source, .. } => {
                match source.disposition() {
                    FilesystemDisposition::ValueRefusal => SeedHostDisposition::ValueRefusal,
                    FilesystemDisposition::PreEffectFailure => {
                        SeedHostDisposition::PreEffectFailure
                    }
                    FilesystemDisposition::SettledPostEffectFailure => {
                        SeedHostDisposition::SettledPostEffectFailure
                    }
                    FilesystemDisposition::AmbiguousInFlightFailure => {
                        SeedHostDisposition::AmbiguousInFlightFailure
                    }
                }
            }
            OwnedSeedHostErrorDetail::IdempotencyStoreDependency { source, .. } => {
                match source.disposition() {
                    IdempotencyStoreDisposition::ValueRefusal => SeedHostDisposition::ValueRefusal,
                    IdempotencyStoreDisposition::PreEffectFailure => {
                        SeedHostDisposition::PreEffectFailure
                    }
                    IdempotencyStoreDisposition::SettledPostEffectFailure => {
                        SeedHostDisposition::SettledPostEffectFailure
                    }
                    IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                        SeedHostDisposition::AmbiguousInFlightFailure
                    }
                }
            }
            OwnedSeedHostErrorDetail::StorageDependency { source, .. } => {
                match source.disposition() {
                    StorageDisposition::ValueRefusal => SeedHostDisposition::ValueRefusal,
                    StorageDisposition::PreEffectFailure => SeedHostDisposition::PreEffectFailure,
                    StorageDisposition::SettledPostEffectFailure => {
                        SeedHostDisposition::SettledPostEffectFailure
                    }
                    StorageDisposition::AmbiguousInFlightFailure => {
                        SeedHostDisposition::AmbiguousInFlightFailure
                    }
                }
            }
            OwnedSeedHostErrorDetail::TransportDependency { source, .. } => {
                match source.disposition() {
                    TransportDisposition::ValueRefusal => SeedHostDisposition::ValueRefusal,
                    TransportDisposition::PreEffectFailure => SeedHostDisposition::PreEffectFailure,
                    TransportDisposition::SettledPostEffectFailure => {
                        SeedHostDisposition::SettledPostEffectFailure
                    }
                    TransportDisposition::AmbiguousInFlightFailure => {
                        SeedHostDisposition::AmbiguousInFlightFailure
                    }
                }
            }
            OwnedSeedHostErrorDetail::HashingDependency { source, .. } => {
                match source.disposition() {
                    HashingDisposition::ValueRefusal => SeedHostDisposition::ValueRefusal,
                    HashingDisposition::PreEffectFailure => SeedHostDisposition::PreEffectFailure,
                    HashingDisposition::SettledPostEffectFailure => {
                        SeedHostDisposition::SettledPostEffectFailure
                    }
                    HashingDisposition::AmbiguousInFlightFailure => {
                        SeedHostDisposition::AmbiguousInFlightFailure
                    }
                }
            }
        }
    }

    /// Projects `self` onto actionable, secret-free recovery guidance (`XA-04@v4`).
    #[must_use]
    pub fn recovery_action(&self) -> OwnedSeedHostRecoveryAction {
        match self.disposition() {
            SeedHostDisposition::AmbiguousInFlightFailure => {
                OwnedSeedHostRecoveryAction::ReconcileInFlightCustody
            }
            SeedHostDisposition::SettledPostEffectFailure => {
                OwnedSeedHostRecoveryAction::InspectSettledCustodyState
            }
            SeedHostDisposition::ValueRefusal => match &self.repr.detail {
                OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
                | OwnedSeedHostErrorDetail::HashingDependency { .. } => {
                    OwnedSeedHostRecoveryAction::InspectLocalOutboardAndRefetch
                }
                OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. } => {
                    OwnedSeedHostRecoveryAction::InspectCiphertextQuotaAndRetention
                }
                OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
                | OwnedSeedHostErrorDetail::ClockDependency { .. }
                | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
                | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
                | OwnedSeedHostErrorDetail::StorageDependency { .. }
                | OwnedSeedHostErrorDetail::TransportDependency { .. }
                | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
                | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => {
                    OwnedSeedHostRecoveryAction::CheckDeclarationOrAuthorityScope
                }
            },
            SeedHostDisposition::PreEffectFailure => match &self.repr.detail {
                OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. } => {
                    OwnedSeedHostRecoveryAction::WaitForScheduleOrPowerWindow
                }
                OwnedSeedHostErrorDetail::CallDeadlineExpired { .. }
                | OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
                | OwnedSeedHostErrorDetail::ClockDependency { .. }
                | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
                | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
                | OwnedSeedHostErrorDetail::StorageDependency { .. }
                | OwnedSeedHostErrorDetail::TransportDependency { .. }
                | OwnedSeedHostErrorDetail::HashingDependency { .. }
                | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
                | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. } => {
                    OwnedSeedHostRecoveryAction::RetryWithBoundedBackoff
                }
            },
        }
    }
}
