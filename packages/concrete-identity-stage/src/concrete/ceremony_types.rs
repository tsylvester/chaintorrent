//! `IW-05` recovery ceremony parameter/output records and direct return aliases for [`super`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use custody_port::declaration::{CustodyStagePlanParams, DeviceRole};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};

use crate::backup_policy::{BackupStatus, ProgressiveGateDecision};
use crate::error::IdentityLifecycleError;
use crate::offline_kit::{
    OfflineKitKind, QrErrorCorrectionLevel, RenderedCompanionSheet, RenderedEncryptedPaperQrKit,
};
use crate::recovery_bundle::{
    RecoveryUnlockSecret, SealRecoveryBundleParams, SealedRecoveryBundleOutput,
};

/// Move-only (`!Clone`, `!Copy`) parameters for [`super::AccountLifecycleStage::export_recovery_kit`] with form-descriptor-only [`fmt::Debug`] (`IW-05@v3`, `E-UX-05`).
pub struct AccountLifecycleRecoveryExportParams<'a> {
    /// Recovery bundle sealing parameters forwarded to `seal_recovery_bundle`.
    pub seal_params: SealRecoveryBundleParams<'a>,
    /// Target offline recovery kit kind (`CompanionSheet` or `EncryptedPaperQr`).
    pub kit_kind: OfflineKitKind,
    /// Target QR error correction level when `kit_kind` is `EncryptedPaperQr`.
    pub qr_ec_level: QrErrorCorrectionLevel,
    /// Optional non-secret physical storage label.
    pub storage_label: Option<&'a str>,
}

impl fmt::Debug for AccountLifecycleRecoveryExportParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountLifecycleRecoveryExportParams")
            .field("kdf_selection", &self.seal_params.kdf_selection)
            .field("kit_kind", &self.kit_kind)
            .field("qr_ec_level", &self.qr_ec_level)
            .field("has_storage_label", &self.storage_label.is_some())
            .finish()
    }
}

/// Secret-free recovery export bundle pairing the sealed `.ctrecovery.json` artifact with its offline recovery kit (`IW-05@v3`, `E-UX-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountLifecycleRecoveryExportOutput {
    /// Sealed `.ctrecovery.json` `v1` bundle and canonical JSON bytes.
    pub sealed_bundle: SealedRecoveryBundleOutput,
    /// Default zero-secret `C-KIT-COMPANION-SHEET` output.
    pub companion_sheet: RenderedCompanionSheet,
    /// Optional `C-KIT-ENCRYPTED-PAPER-QR` output when `OfflineKitKind::EncryptedPaperQr` was requested.
    pub encrypted_paper_qr: Option<RenderedEncryptedPaperQrKit>,
}

/// Direct two-arm return alias for [`super::AccountLifecycleStage::export_recovery_kit`].
pub type AccountLifecycleRecoveryExportReturn =
    Result<AccountLifecycleRecoveryExportOutput, IdentityLifecycleError>;

/// Sendable future alias returned by [`super::AccountLifecycleStage::export_recovery_kit`].
pub type AccountLifecycleRecoveryExportFuture<'a> =
    Pin<Box<dyn Future<Output = AccountLifecycleRecoveryExportReturn> + Send + 'a>>;

/// Move-only (`!Clone`, `!Copy`) parameters for [`super::AccountLifecycleStage::verify_recovery_backup`] with form-descriptor-only [`fmt::Debug`] (`IW-05@v3`, `E-UX-05`).
pub struct AccountLifecycleBackupVerifyParams<'a> {
    /// Calling device custody role (`DeviceRole::Root` required).
    pub device_role: DeviceRole,
    /// Validated `ReadCustodiedMaterial` stage plan parameters for `DeviceRole::Root`.
    pub custody_plan_params: CustodyStagePlanParams,
    /// Narrowed execution stage idempotency key forwarded to inner port calls.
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
    /// Freshly re-entered unlock secret scrubbed immediately after KDF/unseal.
    pub freshly_entered_unlock_secret: RecoveryUnlockSecret,
    /// Move-only `XA-02` `PresenceConfirmationNonce` committed once on verified receipt emission.
    pub presence_confirmation_nonce: SingleUseWrapper,
}

impl fmt::Debug for AccountLifecycleBackupVerifyParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountLifecycleBackupVerifyParams")
            .field("device_role", &self.device_role)
            .field("custody_plan_params", &self.custody_plan_params)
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
            .finish()
    }
}

/// Deterministic backup status and progressive gate decision returned by [`super::AccountLifecycleStage::evaluate_backup_status_and_gate`] (`IW-05@v3`, `E-UX-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountLifecycleBackupStatusOutput {
    /// Derived four-state [`BackupStatus`].
    pub backup_status: BackupStatus,
    /// Evaluated four-tier [`ProgressiveGateDecision`].
    pub gate_decision: ProgressiveGateDecision,
}

/// Direct two-arm return alias for [`super::AccountLifecycleStage::evaluate_backup_status_and_gate`].
pub type AccountLifecycleBackupStatusReturn =
    Result<AccountLifecycleBackupStatusOutput, IdentityLifecycleError>;
