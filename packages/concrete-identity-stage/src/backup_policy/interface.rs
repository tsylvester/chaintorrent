//! Public constants, status/gate sums, receipt and persistence records, collaborator trait, parameter/output types, and return/future aliases for [`super`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use custody_port::call::CustodyCallDeps;
use custody_port::declaration::{
    CustodyIdentifier, CustodyRecoveryMode, CustodyStagePlanParams, DeviceRole,
};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use signature_port::call::SignatureCallDeps;

use crate::error::{BackupPolicyRefusal, IdentityLifecycleError};
use crate::recovery_bundle::{
    AdmittedRecoveryBundle, RecoveryBundleKdfProfile, RecoveryBundleProvenanceStatus,
    RecoveryBundleUnsealReturn, RecoveryUnlockSecret,
};

use super::identifiers::{
    BackupProfileMode, BackupStalenessReason, BackupStatusKind, BackupVerificationReceiptVersion,
    FreshProfileOnboardingChoice, ProgressiveGateAction,
};

/// `4 KiB` pre-parse byte ceiling enclosing flat secret-free `v1` [`BackupVerificationReceipt`] JSON (`ST-04`).
pub const MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES: usize = 4_096;

/// Container nesting ceiling enclosing the flat top-level `v1` receipt JSON object (`ST-04`).
pub const MAX_BACKUP_VERIFICATION_RECEIPT_JSON_DEPTH: usize = 2;

/// Visited JSON key ceiling enclosing all `8` receipt fields (`ST-04`).
pub const MAX_BACKUP_VERIFICATION_RECEIPT_JSON_KEY_COUNT: usize = 16;

/// Non-empty `hashing-port` `DomainSeparated` tag isolating canonical `.ctrecovery.json` bundle fingerprints stored inside [`BackupVerificationReceipt`].
pub const BACKUP_RECEIPT_FINGERPRINT_DOMAIN_TAG: &[u8] = b"CT-BACKUP-RECEIPT-FINGERPRINT-V1";

/// Canonical `ConsentItemIdentifier::RecoveryConfirmation` spelling for `consent_trace` persistence (`ST-04`, `SI-19`).
pub const RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME: &str = "recovery_confirmation";

/// Enforces `SI-11` and `SI-19` non-blocking first-run installation (`false`).
pub const RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL: bool = false;

/// Deterministic four-state backup posture (`IW-05`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackupStatus {
    /// `PCN-CACHE-ONLY-MODE` isolated profile carrying zero recovery UX (`SI-20`).
    NotApplicableCacheOnly,
    /// `FullNetworked` profile lacking a verified principal-bound receipt.
    Unbacked,
    /// `FullNetworked` profile whose last verified backup is stale.
    StaleNeedsRebackup(BackupStalenessReason),
    /// `FullNetworked` profile holding a current verified principal-bound receipt.
    Verified,
}

impl BackupStatus {
    /// Projects this status onto its closed unit [`BackupStatusKind`].
    #[must_use]
    pub const fn kind(self) -> BackupStatusKind {
        match self {
            Self::NotApplicableCacheOnly => BackupStatusKind::NotApplicableCacheOnly,
            Self::Unbacked => BackupStatusKind::Unbacked,
            Self::StaleNeedsRebackup(_) => BackupStatusKind::StaleNeedsRebackup,
            Self::Verified => BackupStatusKind::Verified,
        }
    }

    /// Returns `true` solely when `self` is [`Self::Verified`].
    #[must_use]
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }

    /// Returns `true` solely when `self` is [`Self::NotApplicableCacheOnly`].
    #[must_use]
    pub const fn is_cache_only(self) -> bool {
        matches!(self, Self::NotApplicableCacheOnly)
    }

    /// Returns `Some(reason)` solely on [`Self::StaleNeedsRebackup`].
    #[must_use]
    pub const fn staleness_reason(self) -> Option<BackupStalenessReason> {
        match self {
            Self::StaleNeedsRebackup(reason) => Some(reason),
            Self::NotApplicableCacheOnly | Self::Unbacked | Self::Verified => None,
        }
    }
}

/// Deterministic lifecycle transition event applied to [`BackupStatus`] (`SI-14`, `SI-15`, `SI-18`, `SI-20`, `IW-05`, `IW-06`, `LC-01`, `PC-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackupLifecycleEvent {
    /// Idempotent reinstall, interrupted resume, or default state-preserving uninstall (`SI-14`, `SI-15`, `SI-18`).
    InstallOrReinstallPreserve,
    /// Switch profile into `PCN-CACHE-ONLY-MODE` (`SI-20`).
    SwitchToCacheOnly,
    /// Switch profile into `FullNetworked` mode (`SI-20`).
    SwitchToFullNetworked,
    /// Day-1 `ML-DSA-87` PQ-anchor rotation completed (`IW-06`, `LC-01`).
    PqAnchorRotated,
    /// Explicit publisher derivation seed added (`PC-01`).
    PublisherSeedAdded,
    /// Fresh-profile `Root` restore completed under `recovery_mode` (`IW-05`).
    RestoreCompleted {
        /// Whether recovery preserved existing bindings or performed explicit rotation.
        recovery_mode: CustodyRecoveryMode,
    },
    /// Destructive explicit identity removal completed (`SI-18`).
    ExplicitIdentityRemoved,
}

/// Explicit two-branch fresh-profile onboarding admission outcome (`SI-11`, `SI-19`, `SI-20`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FreshProfileOnboardingDecision {
    /// `CacheOnly` profile proceeds silently with zero identity or recovery UX (`SI-20`).
    CacheOnlySilent,
    /// `FullNetworked` profile creates a new local identity without blocking install (`SI-11`, `SI-19`).
    ProceedCreateNewLocalIdentity {
        /// Always `false` (`RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL`).
        show_backup_prompt_at_install: bool,
    },
    /// `FullNetworked` profile enters fresh-profile identity restoration (`IW-05`).
    ProceedRestoreExistingIdentity,
}

/// Deterministic four-tier progressive gate evaluation outcome (`IW-05`, `SI-11`, `SI-18`, `SI-19`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProgressiveGateDecision {
    /// Admitted silently under `SI-20` cache-only isolation with zero recovery UX.
    AllowSilentCacheOnly,
    /// Admitted without blocking (`SI-11`, `SI-19`) with optional non-blocking reminder.
    AllowNonBlocking {
        /// `true` when backup posture is not yet `Verified`.
        show_non_blocking_reminder: bool,
    },
    /// Admitted under `Verified` backup posture (plus publisher seed coverage on `PC-01`).
    AllowVerified,
    /// Admitted destructive `SI-18` explicit identity removal after `XA-02` presence and escape-hatch confirmation.
    AllowExplicitRemovalConfirmed {
        /// Observed backup posture at removal time.
        backup_status: BackupStatus,
        /// Count of active entitlements disclosed prior to removal.
        entitlement_count: u32,
        /// Confirms one-click backup escape hatch was offered (`true`).
        backup_escape_hatch_offered: bool,
    },
}

/// Constructor parameters for [`BackupVerificationReceipt::try_new`] (`ST-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BackupVerificationReceiptConstructorParams {
    /// Additive receipt schema version (`V1`).
    pub receipt_version: BackupVerificationReceiptVersion,
    /// Bound principal identifier form (`EvmBytes20` or `ProtocolBytes64`).
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Non-zero principal bytes matching `principal_id_form` width (`20` B or `64` B).
    pub principal_id_bytes: Vec<u8>,
    /// Non-zero `64`-byte `ML-DSA-87` PQ-anchor key commitment.
    pub pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte domain-separated `.ctrecovery.json` bundle fingerprint.
    pub bundle_fingerprint: [u8; BYTES64_IDENTIFIER_BYTES],
    /// KDF profile recorded on the verified `.ctrecovery.json` bundle.
    pub kdf_profile: RecoveryBundleKdfProfile,
    /// Whether the verified bundle includes the explicit publisher derivation seed.
    pub includes_publisher_derivation_seed: bool,
    /// Non-zero UTC verification timestamp in Unix seconds.
    pub verified_at_utc_secs: u64,
}

/// Principal-bound, secret-free `v1` backup verification receipt persisted in `ST-04` `Configuration` (`ST-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BackupVerificationReceipt {
    pub(super) receipt_version: BackupVerificationReceiptVersion,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) principal_id_bytes: Vec<u8>,
    pub(super) pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) bundle_fingerprint: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) kdf_profile: RecoveryBundleKdfProfile,
    pub(super) includes_publisher_derivation_seed: bool,
    pub(super) verified_at_utc_secs: u64,
}

/// Secret-free atomic persistence payload handed to `apps/daemon` composition roots for `ST-04` `Configuration` + `consent_trace` (`ST-04`, `SI-19`, `XA-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecoveryConfirmationPersistencePayload {
    /// Validated principal-bound `v1` verification receipt.
    pub receipt: BackupVerificationReceipt,
    /// Canonical UTF-8 JSON encoding of `receipt` (`<= MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES`).
    pub receipt_canonical_json_bytes: Vec<u8>,
    /// Canonical `ConsentItemIdentifier::RecoveryConfirmation` spelling (`"recovery_confirmation"`).
    pub consent_item_name: &'static str,
    /// Non-blocking install flag (`false`).
    pub shown_at_install: bool,
    /// Confirms `XA-02` interactive local presence was verified and committed.
    pub xa02_presence_verified: bool,
}

/// Fixed-arity parameters for [`IRecoveryBundleUnsealer::unseal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoveryBundleUnsealerParams {
    /// Narrowed execution stage idempotency key forwarded to inner KDF calls.
    pub execution_key: ExecutionStageIdempotencyKey,
}

/// Secret-bearing payload for [`IRecoveryBundleUnsealer::unseal`] with form-descriptor-only `Debug` (`CR-07`).
pub struct RecoveryBundleUnsealerPayload<'a> {
    /// Admitted `.ctrecovery.json` `v1` bundle to decrypt.
    pub bundle: &'a AdmittedRecoveryBundle,
    /// Freshly entered passphrase or `256`-bit recovery key.
    pub unlock_secret: &'a RecoveryUnlockSecret,
}

impl fmt::Debug for RecoveryBundleUnsealerPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryBundleUnsealerPayload")
            .field("bundle_version", &self.bundle.header().bundle_version())
            .field(
                "kdf_profile",
                &self.bundle.header().kdf_params().kdf_profile(),
            )
            .field("unlock_secret", &self.unlock_secret)
            .finish()
    }
}

/// Dynamically dispatchable (`Send + Sync`) collaborator unsealing an admitted `.ctrecovery.json` bundle without coupling `backup_policy` directly to `kdf-port`.
pub trait IRecoveryBundleUnsealer: Send + Sync {
    /// Runs KDF, `CMT-4` key-commitment check, and `AES-256-GCM` decryption over `payload`.
    ///
    /// # Errors
    /// Returns [`IdentityLifecycleError`] on KDF, commitment, AEAD, or inner-port failure.
    fn unseal(
        &self,
        params: RecoveryBundleUnsealerParams,
        payload: RecoveryBundleUnsealerPayload<'_>,
    ) -> RecoveryBundleUnsealReturn;
}

/// Narrow injected collaborator bundle invoked across the four phases of [`super::verify_backup_round_trip`].
#[derive(Clone, Copy)]
pub struct RoundTripVerificationDeps<'a> {
    /// Injected `hashing-port` call collaborator for bundle fingerprinting and optional provenance.
    pub hashing: &'a HashingCallDeps,
    /// Injected `signature-port` call collaborator for optional pre-KDF `ML-DSA-87` provenance.
    pub signature: &'a SignatureCallDeps,
    /// Injected `custody-port` call collaborator for `DeviceRole::Root` `ReadCustodiedMaterial`.
    pub custody: &'a CustodyCallDeps,
    /// Injected recovery-bundle unsealer collaborator.
    pub unsealer: &'a dyn IRecoveryBundleUnsealer,
}

/// Move-only (`!Clone`, `!Copy`) parameters for [`super::verify_backup_round_trip`] with form-descriptor-only `Debug` (`IW-05`, `CR-07`, `XA-02`).
pub struct RoundTripVerificationParams<'a> {
    /// Profile operating mode (`CacheOnly` refused fail-closed).
    pub profile_mode: BackupProfileMode,
    /// Device custody role (`DeviceRole::Root` required).
    pub device_role: DeviceRole,
    /// Target `custody-port` member identifier for `ReadCustodiedMaterial`.
    pub custody_identifier: CustodyIdentifier,
    /// Validated `ReadCustodiedMaterial` stage plan parameters for `DeviceRole::Root`.
    pub custody_plan_params: CustodyStagePlanParams,
    /// Target `hashing-port` member identifier for bundle fingerprinting.
    pub hashing_identifier: HashingIdentifier,
    /// Narrowed execution stage idempotency key for inner port calls.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Active local `Root` principal identifier form.
    pub active_principal_form: PrincipalIdFormDescriptor,
    /// Active local `Root` principal bytes.
    pub active_principal_bytes: &'a [u8],
    /// Active local `Root` `64`-byte `ML-DSA-87` PQ-anchor commitment.
    pub active_pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Whether the active `Root` profile holds a publisher derivation seed.
    pub has_active_publisher_derivation_seed: bool,
    /// Re-read `.ctrecovery.json` `v1` UTF-8 JSON bytes from local storage.
    pub re_read_bundle_json_bytes: &'a [u8],
    /// Freshly re-entered unlock secret scrubbed immediately after KDF/unseal (`CR-07`).
    pub freshly_entered_unlock_secret: RecoveryUnlockSecret,
    /// Move-only `XA-02` `PresenceConfirmationNonce` committed on verified receipt emission.
    pub presence_confirmation_nonce: SingleUseWrapper,
    /// Non-zero UTC verification timestamp in Unix seconds.
    pub verified_at_utc_secs: u64,
}

impl fmt::Debug for RoundTripVerificationParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoundTripVerificationParams")
            .field("profile_mode", &self.profile_mode)
            .field("device_role", &self.device_role)
            .field("custody_identifier", &self.custody_identifier)
            .field("custody_plan_params", &self.custody_plan_params)
            .field("hashing_identifier", &self.hashing_identifier)
            .field("execution_key", &self.execution_key)
            .field("active_principal_form", &self.active_principal_form)
            .field(
                "active_principal_byte_length",
                &self.active_principal_bytes.len(),
            )
            .field(
                "has_active_publisher_derivation_seed",
                &self.has_active_publisher_derivation_seed,
            )
            .field(
                "re_read_bundle_json_byte_length",
                &self.re_read_bundle_json_bytes.len(),
            )
            .field(
                "freshly_entered_unlock_secret",
                &self.freshly_entered_unlock_secret,
            )
            .field(
                "presence_confirmation_nonce",
                &self.presence_confirmation_nonce,
            )
            .field("verified_at_utc_secs", &self.verified_at_utc_secs)
            .finish()
    }
}

/// Verified output emitted by [`super::verify_backup_round_trip`] (`IW-05`, `ST-04`, `SI-19`, `XA-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RoundTripVerificationOutput {
    /// Confirmed [`BackupStatus::Verified`] posture.
    pub status: BackupStatus,
    /// Secret-free `ST-04` + `RecoveryConfirmation` persistence payload.
    pub persistence_payload: RecoveryConfirmationPersistencePayload,
    /// Single-use `OutputEmission` commit receipt for the `XA-02` presence nonce.
    pub presence_commit_receipt: SingleUseCommitReceipt,
    /// Pre-KDF `ML-DSA-87` provenance status (`Absent` or `VerifiedMlDsa87`).
    pub provenance_status: RecoveryBundleProvenanceStatus,
}

/// Parameters for [`super::derive_backup_status`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveBackupStatusParams<'a> {
    /// Profile operating mode (`CacheOnly` vs `FullNetworked`).
    pub profile_mode: BackupProfileMode,
    /// Optional persisted `v1` verification receipt from `ST-04` `Configuration`.
    pub persisted_receipt: Option<&'a BackupVerificationReceipt>,
    /// Active local `Root` principal form (`None` if no identity is provisioned).
    pub active_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Active local `Root` principal bytes (`None` if no identity is provisioned).
    pub active_principal_bytes: Option<&'a [u8]>,
    /// Active local `Root` `64`-byte `ML-DSA-87` PQ-anchor commitment (`None` if absent).
    pub active_pq_anchor_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Whether the active local `Root` profile holds a publisher derivation seed.
    pub has_active_publisher_derivation_seed: bool,
}

/// Parameters for [`super::admit_fresh_profile_onboarding_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FreshProfileOnboardingGateParams {
    /// Profile operating mode (`CacheOnly` vs `FullNetworked`).
    pub profile_mode: BackupProfileMode,
    /// Explicit user-selected onboarding branch (`None` refused on `FullNetworked`).
    pub explicit_choice: Option<FreshProfileOnboardingChoice>,
}

/// Parameters for [`super::evaluate_progressive_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateProgressiveGateParams {
    /// Derived deterministic [`BackupStatus`] of the profile.
    pub backup_status: BackupStatus,
    /// Action being evaluated against the four-tier progressive gate.
    pub action: ProgressiveGateAction,
    /// Whether the verified backup receipt covers `publisher_derivation_seed` (`PC-01`).
    pub receipt_includes_publisher_derivation_seed: bool,
    /// Whether `XA-02` interactive local presence was confirmed (`SI-18`).
    pub xa02_presence_confirmed: bool,
    /// Whether the user explicitly confirmed destructive identity removal (`SI-18`).
    pub removal_explicitly_confirmed: bool,
    /// Whether the one-click backup escape hatch was offered (`SI-18`).
    pub backup_escape_hatch_offered: bool,
    /// Active entitlement count disclosed prior to explicit removal (`SI-18`).
    pub entitlement_count: u32,
}

/// Direct two-arm return alias for [`BackupVerificationReceipt::try_new`] and [`BackupVerificationReceipt::parse_and_admit_json`].
pub type BackupVerificationReceiptReturn = Result<BackupVerificationReceipt, BackupPolicyRefusal>;

/// Direct two-arm return alias for [`BackupVerificationReceipt::to_canonical_json_bytes`].
pub type BackupReceiptJsonReturn = Result<Vec<u8>, BackupPolicyRefusal>;

/// Direct two-arm return alias for [`BackupVerificationReceipt::verify_principal_binding`].
pub type BackupPrincipalBindingCheckReturn = Result<(), BackupPolicyRefusal>;

/// Direct two-arm return alias for [`super::admit_fresh_profile_onboarding_gate`].
pub type FreshProfileOnboardingReturn = Result<FreshProfileOnboardingDecision, BackupPolicyRefusal>;

/// Direct two-arm return alias for [`super::evaluate_progressive_gate`].
pub type ProgressiveGateReturn = Result<ProgressiveGateDecision, BackupPolicyRefusal>;

/// Direct two-arm return alias for [`super::verify_backup_round_trip`].
pub type RoundTripVerificationReturn = Result<RoundTripVerificationOutput, IdentityLifecycleError>;

/// Sendable future alias returned by [`super::verify_backup_round_trip`].
pub type RoundTripVerificationFuture<'a> =
    Pin<Box<dyn Future<Output = RoundTripVerificationReturn> + Send + 'a>>;
