//! Closed boundary-admitted backup-policy identifiers with canonical `Ord`, nonzero `wire_code`, lowercase snake-case `name`, and fail-closed `try_from_name` for [`super`].

use crate::error::BackupPolicyRefusal;

/// Reason a previously `Verified` backup became stale and requires re-backup (`IW-05`, `IW-06`, `LC-01`, `PC-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackupStalenessReason {
    /// Day-1 `ML-DSA-87` post-quantum anchor rotated after the last verified backup (`IW-06`, `LC-01`).
    PqAnchorRotated,
    /// Explicit publisher derivation seed was added after the last verified backup (`PC-01`).
    PublisherSeedAdded,
}

impl BackupStalenessReason {
    /// Closed variant list in strictly ascending derived `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 2] = [Self::PqAnchorRotated, Self::PublisherSeedAdded];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PqAnchorRotated => "pq_anchor_rotated",
            Self::PublisherSeedAdded => "publisher_seed_added",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PqAnchorRotated => 1_u8,
            Self::PublisherSeedAdded => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling or refuses fail-closed.
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal> {
        match name {
            "pq_anchor_rotated" => Ok(Self::PqAnchorRotated),
            "publisher_seed_added" => Ok(Self::PublisherSeedAdded),
            _ => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
        }
    }
}

impl TryFrom<&str> for BackupStalenessReason {
    type Error = BackupPolicyRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

/// Closed unit discriminant for the four deterministic [`super::BackupStatus`] states (`IW-05`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackupStatusKind {
    /// `PCN-CACHE-ONLY-MODE` profile carrying zero identity or recovery UX (`SI-20`).
    NotApplicableCacheOnly,
    /// `FullNetworked` profile lacking a verified principal-bound receipt.
    Unbacked,
    /// `FullNetworked` profile whose last verified backup is stale.
    StaleNeedsRebackup,
    /// `FullNetworked` profile holding a current principal-bound verified receipt.
    Verified,
}

impl BackupStatusKind {
    /// Closed variant list in strictly ascending derived `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::NotApplicableCacheOnly,
        Self::Unbacked,
        Self::StaleNeedsRebackup,
        Self::Verified,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotApplicableCacheOnly => "not_applicable_cache_only",
            Self::Unbacked => "unbacked",
            Self::StaleNeedsRebackup => "stale_needs_rebackup",
            Self::Verified => "verified",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NotApplicableCacheOnly => 1_u8,
            Self::Unbacked => 2_u8,
            Self::StaleNeedsRebackup => 3_u8,
            Self::Verified => 4_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling or refuses fail-closed.
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal> {
        match name {
            "not_applicable_cache_only" => Ok(Self::NotApplicableCacheOnly),
            "unbacked" => Ok(Self::Unbacked),
            "stale_needs_rebackup" => Ok(Self::StaleNeedsRebackup),
            "verified" => Ok(Self::Verified),
            _ => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
        }
    }
}

impl TryFrom<&str> for BackupStatusKind {
    type Error = BackupPolicyRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

/// Closed profile operating mode isolating `SI-20` `PCN-CACHE-ONLY-MODE` from `FullNetworked` custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackupProfileMode {
    /// `PCN-CACHE-ONLY-MODE` carrying zero local identity or recovery UX (`SI-20`).
    CacheOnly,
    /// Full networked profile with local `Root`/`Reader` identity custody.
    FullNetworked,
}

impl BackupProfileMode {
    /// Closed variant list in strictly ascending derived `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 2] = [Self::CacheOnly, Self::FullNetworked];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CacheOnly => "cache_only",
            Self::FullNetworked => "full_networked",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CacheOnly => 1_u8,
            Self::FullNetworked => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling or refuses fail-closed.
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal> {
        match name {
            "cache_only" => Ok(Self::CacheOnly),
            "full_networked" => Ok(Self::FullNetworked),
            _ => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
        }
    }
}

impl TryFrom<&str> for BackupProfileMode {
    type Error = BackupPolicyRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

/// Closed four-tier progressive backup enforcement tier (`IW-05`, `SI-11`, `SI-18`, `SI-19`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProgressiveGateTier {
    /// Tier 0: silent `SI-20` cache-only isolation with zero recovery UX.
    Tier0CacheOnlySilence,
    /// Tier 1: non-blocking installs, First Finder escrow bootstrap, mode switches, and maintenance.
    Tier1NonBlockingReminder,
    /// Tier 2: blocking high-value, `PC-01` publish, `Reader` pairing, and rotation actions requiring `Verified`.
    Tier2BlockingVerified,
    /// Tier 3: destructive `SI-18` explicit identity removal requiring `XA-02` presence and escape hatch.
    Tier3ExplicitRemovalConfirm,
}

impl ProgressiveGateTier {
    /// Closed variant list in strictly ascending derived `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::Tier0CacheOnlySilence,
        Self::Tier1NonBlockingReminder,
        Self::Tier2BlockingVerified,
        Self::Tier3ExplicitRemovalConfirm,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tier0CacheOnlySilence => "tier_0_cache_only_silence",
            Self::Tier1NonBlockingReminder => "tier_1_non_blocking_reminder",
            Self::Tier2BlockingVerified => "tier_2_blocking_verified",
            Self::Tier3ExplicitRemovalConfirm => "tier_3_explicit_removal_confirm",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Tier0CacheOnlySilence => 1_u8,
            Self::Tier1NonBlockingReminder => 2_u8,
            Self::Tier2BlockingVerified => 3_u8,
            Self::Tier3ExplicitRemovalConfirm => 4_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling or refuses fail-closed.
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal> {
        match name {
            "tier_0_cache_only_silence" => Ok(Self::Tier0CacheOnlySilence),
            "tier_1_non_blocking_reminder" => Ok(Self::Tier1NonBlockingReminder),
            "tier_2_blocking_verified" => Ok(Self::Tier2BlockingVerified),
            "tier_3_explicit_removal_confirm" => Ok(Self::Tier3ExplicitRemovalConfirm),
            _ => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
        }
    }
}

impl TryFrom<&str> for ProgressiveGateTier {
    type Error = BackupPolicyRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

/// Closed 14-variant action enum governed by the four-tier progressive backup gate (`IW-05`, `PC-01`, `PC-03`, `RO-02`, `LC-01`, `LC-05`, `SI-18`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProgressiveGateAction {
    /// Tier 0 cache-only operation under `SI-20`.
    CacheOnlyOperation,
    /// Tier 1 default local identity creation (`SI-11`, `SI-19`).
    CreateDefaultLocalIdentity,
    /// Tier 1 free package install (`SI-11`, `SI-19`).
    FreePackageInstall,
    /// Tier 1 free grant batch and prefetch (`SI-19`).
    FreeGrantBatchAndPrefetch,
    /// Tier 1 asynchronous First Finder escrow bootstrap (`SI-19`).
    FirstFinderAsyncEscrowBootstrap,
    /// Tier 1 profile mode switch (`SI-20`).
    ProfileModeSwitch,
    /// Tier 1 voluntary seeding or maintenance.
    VoluntarySeedingOrMaintenance,
    /// Tier 2 explicit package publication requiring `Verified` plus publisher derivation seed (`PC-01`).
    ExplicitPublish,
    /// Tier 2 maintainer escrow claim (`PC-03`).
    MaintainerEscrowClaim,
    /// Tier 2 paid acquisition (`RO-02`).
    PaidAcquisition,
    /// Tier 2 paid secondary resale (`LC-05`).
    PaidSecondaryResale,
    /// Tier 2 `Q17g` `Reader` device pairing (`IW-05`).
    ReaderDevicePairing,
    /// Tier 2 authority or Day-1 `ML-DSA-87` PQ-anchor rotation (`IW-06`, `LC-01`).
    AuthorityOrPqAnchorRotation,
    /// Tier 3 destructive explicit identity removal (`SI-18`, `XA-02`).
    ExplicitIdentityRemoval,
}

impl ProgressiveGateAction {
    /// Closed variant list in strictly ascending derived `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 14] = [
        Self::CacheOnlyOperation,
        Self::CreateDefaultLocalIdentity,
        Self::FreePackageInstall,
        Self::FreeGrantBatchAndPrefetch,
        Self::FirstFinderAsyncEscrowBootstrap,
        Self::ProfileModeSwitch,
        Self::VoluntarySeedingOrMaintenance,
        Self::ExplicitPublish,
        Self::MaintainerEscrowClaim,
        Self::PaidAcquisition,
        Self::PaidSecondaryResale,
        Self::ReaderDevicePairing,
        Self::AuthorityOrPqAnchorRotation,
        Self::ExplicitIdentityRemoval,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CacheOnlyOperation => "cache_only_operation",
            Self::CreateDefaultLocalIdentity => "create_default_local_identity",
            Self::FreePackageInstall => "free_package_install",
            Self::FreeGrantBatchAndPrefetch => "free_grant_batch_and_prefetch",
            Self::FirstFinderAsyncEscrowBootstrap => "first_finder_async_escrow_bootstrap",
            Self::ProfileModeSwitch => "profile_mode_switch",
            Self::VoluntarySeedingOrMaintenance => "voluntary_seeding_or_maintenance",
            Self::ExplicitPublish => "explicit_publish",
            Self::MaintainerEscrowClaim => "maintainer_escrow_claim",
            Self::PaidAcquisition => "paid_acquisition",
            Self::PaidSecondaryResale => "paid_secondary_resale",
            Self::ReaderDevicePairing => "reader_device_pairing",
            Self::AuthorityOrPqAnchorRotation => "authority_or_pq_anchor_rotation",
            Self::ExplicitIdentityRemoval => "explicit_identity_removal",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CacheOnlyOperation => 1_u8,
            Self::CreateDefaultLocalIdentity => 2_u8,
            Self::FreePackageInstall => 3_u8,
            Self::FreeGrantBatchAndPrefetch => 4_u8,
            Self::FirstFinderAsyncEscrowBootstrap => 5_u8,
            Self::ProfileModeSwitch => 6_u8,
            Self::VoluntarySeedingOrMaintenance => 7_u8,
            Self::ExplicitPublish => 8_u8,
            Self::MaintainerEscrowClaim => 9_u8,
            Self::PaidAcquisition => 10_u8,
            Self::PaidSecondaryResale => 11_u8,
            Self::ReaderDevicePairing => 12_u8,
            Self::AuthorityOrPqAnchorRotation => 13_u8,
            Self::ExplicitIdentityRemoval => 14_u8,
        }
    }

    /// Projects this action onto its exact [`ProgressiveGateTier`].
    #[must_use]
    pub const fn tier(self) -> ProgressiveGateTier {
        match self {
            Self::CacheOnlyOperation => ProgressiveGateTier::Tier0CacheOnlySilence,
            Self::CreateDefaultLocalIdentity
            | Self::FreePackageInstall
            | Self::FreeGrantBatchAndPrefetch
            | Self::FirstFinderAsyncEscrowBootstrap
            | Self::ProfileModeSwitch
            | Self::VoluntarySeedingOrMaintenance => ProgressiveGateTier::Tier1NonBlockingReminder,
            Self::ExplicitPublish
            | Self::MaintainerEscrowClaim
            | Self::PaidAcquisition
            | Self::PaidSecondaryResale
            | Self::ReaderDevicePairing
            | Self::AuthorityOrPqAnchorRotation => ProgressiveGateTier::Tier2BlockingVerified,
            Self::ExplicitIdentityRemoval => ProgressiveGateTier::Tier3ExplicitRemovalConfirm,
        }
    }

    /// Returns `true` solely on [`Self::ExplicitPublish`] (`PC-01`).
    #[must_use]
    pub const fn requires_publisher_derivation_seed_in_backup(self) -> bool {
        matches!(self, Self::ExplicitPublish)
    }

    /// Admits a canonical lowercase snake-case spelling or refuses fail-closed.
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal> {
        match name {
            "cache_only_operation" => Ok(Self::CacheOnlyOperation),
            "create_default_local_identity" => Ok(Self::CreateDefaultLocalIdentity),
            "free_package_install" => Ok(Self::FreePackageInstall),
            "free_grant_batch_and_prefetch" => Ok(Self::FreeGrantBatchAndPrefetch),
            "first_finder_async_escrow_bootstrap" => Ok(Self::FirstFinderAsyncEscrowBootstrap),
            "profile_mode_switch" => Ok(Self::ProfileModeSwitch),
            "voluntary_seeding_or_maintenance" => Ok(Self::VoluntarySeedingOrMaintenance),
            "explicit_publish" => Ok(Self::ExplicitPublish),
            "maintainer_escrow_claim" => Ok(Self::MaintainerEscrowClaim),
            "paid_acquisition" => Ok(Self::PaidAcquisition),
            "paid_secondary_resale" => Ok(Self::PaidSecondaryResale),
            "reader_device_pairing" => Ok(Self::ReaderDevicePairing),
            "authority_or_pq_anchor_rotation" => Ok(Self::AuthorityOrPqAnchorRotation),
            "explicit_identity_removal" => Ok(Self::ExplicitIdentityRemoval),
            _ => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
        }
    }
}

impl TryFrom<&str> for ProgressiveGateAction {
    type Error = BackupPolicyRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

pub use super::identifiers_receipt::{
    BackupVerificationReceiptField, BackupVerificationReceiptVersion, FreshProfileOnboardingChoice,
};
