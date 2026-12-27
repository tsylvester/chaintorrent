//! Closed fresh-profile onboarding and `BackupVerificationReceipt` schema/field identifiers for [`super`].

use crate::error::BackupPolicyRefusal;

/// Closed explicit two-branch fresh-profile onboarding choice (`SI-11`, `SI-19`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FreshProfileOnboardingChoice {
    /// Explicitly create a brand-new local `Root` identity without blocking first-run installs.
    CreateNewLocalIdentity,
    /// Explicitly enter the fresh-profile restore flow for an existing identity.
    RestoreExistingIdentity,
}

impl FreshProfileOnboardingChoice {
    /// Closed variant list in strictly ascending derived `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 2] = [Self::CreateNewLocalIdentity, Self::RestoreExistingIdentity];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CreateNewLocalIdentity => "create_new_local_identity",
            Self::RestoreExistingIdentity => "restore_existing_identity",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CreateNewLocalIdentity => 1_u8,
            Self::RestoreExistingIdentity => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling or refuses fail-closed.
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal> {
        match name {
            "create_new_local_identity" => Ok(Self::CreateNewLocalIdentity),
            "restore_existing_identity" => Ok(Self::RestoreExistingIdentity),
            _ => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
        }
    }
}

impl TryFrom<&str> for FreshProfileOnboardingChoice {
    type Error = BackupPolicyRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

/// Closed additive schema version identifier for [`super::BackupVerificationReceipt`] (`ST-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackupVerificationReceiptVersion {
    /// Version `v1` secret-free principal-bound verification receipt.
    V1,
}

impl BackupVerificationReceiptVersion {
    /// Closed variant list in strictly ascending derived `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling or refuses fail-closed.
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal> {
        match name {
            "v1" => Ok(Self::V1),
            _ => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
        }
    }
}

impl TryFrom<&str> for BackupVerificationReceiptVersion {
    type Error = BackupPolicyRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

/// Closed JSON object field identifier for [`super::BackupVerificationReceipt`] `v1` (`ST-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackupVerificationReceiptField {
    /// `"receipt_version"` field.
    ReceiptVersion,
    /// `"principal_id_form"` field.
    PrincipalIdForm,
    /// `"principal_id"` field.
    PrincipalId,
    /// `"pq_anchor_commitment"` field.
    PqAnchorCommitment,
    /// `"bundle_fingerprint"` field.
    BundleFingerprint,
    /// `"kdf_profile"` field.
    KdfProfile,
    /// `"includes_publisher_derivation_seed"` field.
    IncludesPublisherDerivationSeed,
    /// `"verified_at_utc_secs"` field.
    VerifiedAtUtcSecs,
}

impl BackupVerificationReceiptField {
    /// Closed variant list in strictly ascending derived `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 8] = [
        Self::ReceiptVersion,
        Self::PrincipalIdForm,
        Self::PrincipalId,
        Self::PqAnchorCommitment,
        Self::BundleFingerprint,
        Self::KdfProfile,
        Self::IncludesPublisherDerivationSeed,
        Self::VerifiedAtUtcSecs,
    ];

    /// Total canonical lowercase snake-case JSON key spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptVersion => "receipt_version",
            Self::PrincipalIdForm => "principal_id_form",
            Self::PrincipalId => "principal_id",
            Self::PqAnchorCommitment => "pq_anchor_commitment",
            Self::BundleFingerprint => "bundle_fingerprint",
            Self::KdfProfile => "kdf_profile",
            Self::IncludesPublisherDerivationSeed => "includes_publisher_derivation_seed",
            Self::VerifiedAtUtcSecs => "verified_at_utc_secs",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReceiptVersion => 1_u8,
            Self::PrincipalIdForm => 2_u8,
            Self::PrincipalId => 3_u8,
            Self::PqAnchorCommitment => 4_u8,
            Self::BundleFingerprint => 5_u8,
            Self::KdfProfile => 6_u8,
            Self::IncludesPublisherDerivationSeed => 7_u8,
            Self::VerifiedAtUtcSecs => 8_u8,
        }
    }

    /// Admits a canonical lowercase snake-case JSON key spelling or refuses fail-closed.
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on any unrecognized spelling.
    pub fn try_from_name(name: &str) -> Result<Self, BackupPolicyRefusal> {
        match name {
            "receipt_version" => Ok(Self::ReceiptVersion),
            "principal_id_form" => Ok(Self::PrincipalIdForm),
            "principal_id" => Ok(Self::PrincipalId),
            "pq_anchor_commitment" => Ok(Self::PqAnchorCommitment),
            "bundle_fingerprint" => Ok(Self::BundleFingerprint),
            "kdf_profile" => Ok(Self::KdfProfile),
            "includes_publisher_derivation_seed" => Ok(Self::IncludesPublisherDerivationSeed),
            "verified_at_utc_secs" => Ok(Self::VerifiedAtUtcSecs),
            _ => Err(BackupPolicyRefusal::ReceiptStaleOrMissing),
        }
    }
}

impl TryFrom<&str> for BackupVerificationReceiptField {
    type Error = BackupPolicyRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}
