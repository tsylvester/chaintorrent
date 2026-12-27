//! `test-support` builders for receipt, persistence, status, onboarding, and progressive-gate types in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};

use crate::recovery_bundle::{
    AdmittedRecoveryBundle, RecoveryBundleKdfProfile, RecoveryUnlockSecret,
};

use super::identifiers::{
    BackupProfileMode, BackupVerificationReceiptVersion, FreshProfileOnboardingChoice,
    ProgressiveGateAction,
};
use super::interface::{
    BackupStatus, BackupVerificationReceipt, BackupVerificationReceiptConstructorParams,
    DeriveBackupStatusParams, EvaluateProgressiveGateParams, FreshProfileOnboardingGateParams,
    RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME, RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL,
    RecoveryBundleUnsealerParams, RecoveryBundleUnsealerPayload,
    RecoveryConfirmationPersistencePayload,
};

pub use super::mock_round_trip::{
    RoundTripVerificationOutputOverrides, RoundTripVerificationParamsOverrides,
    StubRecoveryBundleUnsealer, build_round_trip_verification_output,
    build_round_trip_verification_params,
};

pub(super) const DEFAULT_EVM_PRINCIPAL_BYTES: [u8; EVM_PRINCIPAL_ID_BYTES] =
    [0x11_u8; EVM_PRINCIPAL_ID_BYTES];
pub(super) const DEFAULT_PQ_ANCHOR_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x22_u8; BYTES64_IDENTIFIER_BYTES];
const DEFAULT_BUNDLE_FINGERPRINT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x33_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_VERIFIED_AT_UTC_SECS: u64 = 1_750_000_000_u64;

/// Optional field overrides for [`build_backup_verification_receipt_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupVerificationReceiptConstructorParamsOverrides {
    /// Optional receipt version.
    pub receipt_version: Option<BackupVerificationReceiptVersion>,
    /// Optional principal identifier form.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional principal identifier bytes.
    pub principal_id_bytes: Option<Vec<u8>>,
    /// Optional `64`-byte `ML-DSA-87` PQ-anchor commitment.
    pub pq_anchor_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional `64`-byte bundle fingerprint.
    pub bundle_fingerprint: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional KDF profile.
    pub kdf_profile: Option<RecoveryBundleKdfProfile>,
    /// Optional publisher derivation seed inclusion flag.
    pub includes_publisher_derivation_seed: Option<bool>,
    /// Optional UTC verification timestamp in seconds.
    pub verified_at_utc_secs: Option<u64>,
}

/// Builds a valid [`BackupVerificationReceiptConstructorParams`] fixture.
#[must_use]
pub fn build_backup_verification_receipt_constructor_params(
    overrides: BackupVerificationReceiptConstructorParamsOverrides,
) -> BackupVerificationReceiptConstructorParams {
    let principal_id_form = overrides
        .principal_id_form
        .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20);
    let default_principal = match principal_id_form {
        PrincipalIdFormDescriptor::EvmBytes20 => DEFAULT_EVM_PRINCIPAL_BYTES.to_vec(),
        PrincipalIdFormDescriptor::ProtocolBytes64 => vec![0x12_u8; BYTES64_IDENTIFIER_BYTES],
    };
    BackupVerificationReceiptConstructorParams {
        receipt_version: overrides
            .receipt_version
            .unwrap_or(BackupVerificationReceiptVersion::V1),
        principal_id_form,
        principal_id_bytes: overrides.principal_id_bytes.unwrap_or(default_principal),
        pq_anchor_commitment: overrides
            .pq_anchor_commitment
            .unwrap_or(DEFAULT_PQ_ANCHOR_COMMITMENT),
        bundle_fingerprint: overrides
            .bundle_fingerprint
            .unwrap_or(DEFAULT_BUNDLE_FINGERPRINT),
        kdf_profile: overrides
            .kdf_profile
            .unwrap_or(RecoveryBundleKdfProfile::Argon2idV0x13),
        includes_publisher_derivation_seed: overrides
            .includes_publisher_derivation_seed
            .unwrap_or(false),
        verified_at_utc_secs: overrides
            .verified_at_utc_secs
            .unwrap_or(DEFAULT_VERIFIED_AT_UTC_SECS),
    }
}

/// Optional field overrides for [`build_backup_verification_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupVerificationReceiptOverrides {
    /// Optional replacement constructor overrides.
    pub params: BackupVerificationReceiptConstructorParamsOverrides,
}

/// Builds a validated [`BackupVerificationReceipt`] fixture.
#[must_use]
pub fn build_backup_verification_receipt(
    overrides: BackupVerificationReceiptOverrides,
) -> BackupVerificationReceipt {
    let params = build_backup_verification_receipt_constructor_params(overrides.params);
    BackupVerificationReceipt::try_new(params).unwrap_or_else(|_| BackupVerificationReceipt {
        receipt_version: BackupVerificationReceiptVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        principal_id_bytes: DEFAULT_EVM_PRINCIPAL_BYTES.to_vec(),
        pq_anchor_commitment: DEFAULT_PQ_ANCHOR_COMMITMENT,
        bundle_fingerprint: DEFAULT_BUNDLE_FINGERPRINT,
        kdf_profile: RecoveryBundleKdfProfile::Argon2idV0x13,
        includes_publisher_derivation_seed: false,
        verified_at_utc_secs: DEFAULT_VERIFIED_AT_UTC_SECS,
    })
}

/// Optional field overrides for [`build_recovery_confirmation_persistence_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryConfirmationPersistencePayloadOverrides {
    /// Optional replacement receipt.
    pub receipt: Option<BackupVerificationReceipt>,
    /// Optional replacement canonical JSON bytes.
    pub receipt_canonical_json_bytes: Option<Vec<u8>>,
    /// Optional replacement consent item name.
    pub consent_item_name: Option<&'static str>,
    /// Optional replacement `shown_at_install` flag.
    pub shown_at_install: Option<bool>,
    /// Optional replacement `xa02_presence_verified` flag.
    pub xa02_presence_verified: Option<bool>,
}

/// Builds a valid [`RecoveryConfirmationPersistencePayload`] fixture.
#[must_use]
pub fn build_recovery_confirmation_persistence_payload(
    overrides: RecoveryConfirmationPersistencePayloadOverrides,
) -> RecoveryConfirmationPersistencePayload {
    let receipt = overrides.receipt.unwrap_or_else(|| {
        build_backup_verification_receipt(BackupVerificationReceiptOverrides::default())
    });
    let receipt_canonical_json_bytes = overrides
        .receipt_canonical_json_bytes
        .unwrap_or_else(|| receipt.to_canonical_json_bytes().unwrap_or_default());
    RecoveryConfirmationPersistencePayload {
        receipt,
        receipt_canonical_json_bytes,
        consent_item_name: overrides
            .consent_item_name
            .unwrap_or(RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME),
        shown_at_install: overrides
            .shown_at_install
            .unwrap_or(RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL),
        xa02_presence_verified: overrides.xa02_presence_verified.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_recovery_bundle_unsealer_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryBundleUnsealerParamsOverrides {
    /// Optional replacement execution stage idempotency key.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
}

/// Builds a valid [`RecoveryBundleUnsealerParams`] fixture.
#[must_use]
pub fn build_recovery_bundle_unsealer_params(
    overrides: RecoveryBundleUnsealerParamsOverrides,
) -> RecoveryBundleUnsealerParams {
    RecoveryBundleUnsealerParams {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides marker for [`build_recovery_bundle_unsealer_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryBundleUnsealerPayloadOverrides {}

/// Builds a [`RecoveryBundleUnsealerPayload`] from handed `bundle` and `unlock_secret` references.
#[must_use]
pub const fn build_recovery_bundle_unsealer_payload<'a>(
    bundle: &'a AdmittedRecoveryBundle,
    unlock_secret: &'a RecoveryUnlockSecret,
    _overrides: RecoveryBundleUnsealerPayloadOverrides,
) -> RecoveryBundleUnsealerPayload<'a> {
    RecoveryBundleUnsealerPayload {
        bundle,
        unlock_secret,
    }
}

/// Optional field overrides for [`build_derive_backup_status_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeriveBackupStatusParamsOverrides<'a> {
    /// Optional replacement profile mode.
    pub profile_mode: Option<BackupProfileMode>,
    /// Optional replacement persisted receipt option.
    pub persisted_receipt: Option<Option<&'a BackupVerificationReceipt>>,
    /// Optional replacement active principal form option.
    pub active_principal_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional replacement active principal bytes option.
    pub active_principal_bytes: Option<Option<&'a [u8]>>,
    /// Optional replacement active PQ-anchor commitment option.
    pub active_pq_anchor_commitment: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement `has_active_publisher_derivation_seed` flag.
    pub has_active_publisher_derivation_seed: Option<bool>,
}

/// Builds a valid [`DeriveBackupStatusParams`] fixture.
#[must_use]
pub fn build_derive_backup_status_params<'a>(
    overrides: DeriveBackupStatusParamsOverrides<'a>,
) -> DeriveBackupStatusParams<'a> {
    DeriveBackupStatusParams {
        profile_mode: overrides
            .profile_mode
            .unwrap_or(BackupProfileMode::FullNetworked),
        persisted_receipt: overrides.persisted_receipt.unwrap_or(None),
        active_principal_form: overrides
            .active_principal_form
            .unwrap_or(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        active_principal_bytes: overrides
            .active_principal_bytes
            .unwrap_or(Some(&DEFAULT_EVM_PRINCIPAL_BYTES)),
        active_pq_anchor_commitment: overrides
            .active_pq_anchor_commitment
            .unwrap_or(Some(DEFAULT_PQ_ANCHOR_COMMITMENT)),
        has_active_publisher_derivation_seed: overrides
            .has_active_publisher_derivation_seed
            .unwrap_or(false),
    }
}

/// Optional field overrides for [`build_fresh_profile_onboarding_gate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FreshProfileOnboardingGateParamsOverrides {
    /// Optional replacement profile mode.
    pub profile_mode: Option<BackupProfileMode>,
    /// Optional replacement explicit onboarding choice.
    pub explicit_choice: Option<Option<FreshProfileOnboardingChoice>>,
}

/// Builds a valid [`FreshProfileOnboardingGateParams`] fixture.
#[must_use]
pub fn build_fresh_profile_onboarding_gate_params(
    overrides: FreshProfileOnboardingGateParamsOverrides,
) -> FreshProfileOnboardingGateParams {
    FreshProfileOnboardingGateParams {
        profile_mode: overrides
            .profile_mode
            .unwrap_or(BackupProfileMode::FullNetworked),
        explicit_choice: overrides
            .explicit_choice
            .unwrap_or(Some(FreshProfileOnboardingChoice::CreateNewLocalIdentity)),
    }
}

/// Optional field overrides for [`build_evaluate_progressive_gate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvaluateProgressiveGateParamsOverrides {
    /// Optional replacement backup status.
    pub backup_status: Option<BackupStatus>,
    /// Optional replacement progressive gate action.
    pub action: Option<ProgressiveGateAction>,
    /// Optional replacement publisher-seed receipt flag.
    pub receipt_includes_publisher_derivation_seed: Option<bool>,
    /// Optional replacement `XA-02` presence confirmation flag.
    pub xa02_presence_confirmed: Option<bool>,
    /// Optional replacement explicit removal confirmation flag.
    pub removal_explicitly_confirmed: Option<bool>,
    /// Optional replacement backup escape hatch flag.
    pub backup_escape_hatch_offered: Option<bool>,
    /// Optional replacement active entitlement count.
    pub entitlement_count: Option<u32>,
}

/// Builds a valid [`EvaluateProgressiveGateParams`] fixture.
#[must_use]
pub fn build_evaluate_progressive_gate_params(
    overrides: EvaluateProgressiveGateParamsOverrides,
) -> EvaluateProgressiveGateParams {
    EvaluateProgressiveGateParams {
        backup_status: overrides.backup_status.unwrap_or(BackupStatus::Verified),
        action: overrides
            .action
            .unwrap_or(ProgressiveGateAction::FreePackageInstall),
        receipt_includes_publisher_derivation_seed: overrides
            .receipt_includes_publisher_derivation_seed
            .unwrap_or(false),
        xa02_presence_confirmed: overrides.xa02_presence_confirmed.unwrap_or(false),
        removal_explicitly_confirmed: overrides.removal_explicitly_confirmed.unwrap_or(false),
        backup_escape_hatch_offered: overrides.backup_escape_hatch_offered.unwrap_or(false),
        entitlement_count: overrides.entitlement_count.unwrap_or(0_u32),
    }
}
