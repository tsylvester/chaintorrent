//! Unit tests covering all five `IW-05` ceremony methods on [`AccountLifecycleStage`] (`export_recovery_kit`, `verify_recovery_backup`, `evaluate_backup_status_and_gate`, `execute_fresh_profile_restore`, and `resume_interrupted_restore`) in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use custody_port::declaration::{
    CustodyOperationKind, CustodyStagePlanParamsOverrides, DeviceRole,
    build_custody_stage_plan_params,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};

use crate::backup_policy::{
    BackupProfileMode, BackupStatus, DeriveBackupStatusParamsOverrides,
    EvaluateProgressiveGateParamsOverrides, ProgressiveGateAction, ProgressiveGateDecision,
    build_backup_verification_receipt, build_derive_backup_status_params,
    build_evaluate_progressive_gate_params,
};
use crate::error::{
    BackupPolicyRefusal, BackupVerificationPhase, IdentityLifecycleError, LifecycleStageRefusal,
    RestoreFsmRefusal,
};
use crate::offline_kit::{OfflineKitKind, QrErrorCorrectionLevel};
use crate::recovery_bundle::{
    RecoveryBundleSealKdfSelection, RecoveryBundleSecretMaterialOverrides, RecoveryUnlockSecret,
    SealRecoveryBundleParamsOverrides, build_recovery_bundle_secret_material,
    build_seal_recovery_bundle_params,
};
use crate::restore_fsm::{
    RestoreCrashResumeParamsOverrides, RestoreCrashResumePayloadOverrides,
    RestoreFsmParamsOverrides, RestoreFsmPayloadOverrides, build_restore_crash_resume_params,
    build_restore_crash_resume_payload, build_restore_fsm_params, build_restore_fsm_payload,
};

use super::test::{block_on_ready, build_real_stage_deps};
use super::{
    AccountLifecycleBackupVerifyParams, AccountLifecycleConstructorParamsOverrides,
    AccountLifecycleDepsOverrides, AccountLifecycleRecoveryExportParams,
    AccountLifecycleRuntimeConfigOverrides, build_account_lifecycle_runtime_config,
    build_account_lifecycle_stage,
};

/// Covers: `IW-05@v3`, `E-UX-05`, `BRANCH-CEREMONY-EXPORT-RECOVERY-KIT`
/// Contract: `export_recovery_kit` refuses `CacheOnly` mode fail-closed and produces both `CompanionSheet` and `EncryptedPaperQr` artifacts in `FullNetworked` mode.
/// Arrange: one `CacheOnly` stage and one `FullNetworked` stage wired with real `CtMerkle` + `Kmac256` + `Os` entropy substitute, plus a `RecoveryKey256` unlock secret.
/// Act: invoke `export_recovery_kit` on `CacheOnly`, then on `FullNetworked` for both `CompanionSheet` and `EncryptedPaperQr`.
/// Assert: `CacheOnly` returns `RestoreFsmRefusal::CacheOnlyModeForbidden`; `CompanionSheet` emits `encrypted_paper_qr: None`; `EncryptedPaperQr` emits `encrypted_paper_qr: Some(_)`.
#[test]
fn export_recovery_kit_enforces_cache_only_and_renders_both_kit_kinds() {
    // Arrange
    let cache_stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        runtime_config: Some(build_account_lifecycle_runtime_config(
            AccountLifecycleRuntimeConfigOverrides {
                profile_mode: Some(BackupProfileMode::CacheOnly),
                ..AccountLifecycleRuntimeConfigOverrides::default()
            },
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let full_stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(
            AccountLifecycleDepsOverrides::default(),
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let unlock = RecoveryUnlockSecret::RecoveryKey256(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32_usize,
            }),
            secret_bytes: Some(vec![0x6B_u8; 32_usize]),
        },
    ));
    let mk_export_params = |kit_kind: OfflineKitKind| AccountLifecycleRecoveryExportParams {
        seal_params: build_seal_recovery_bundle_params(
            &unlock,
            SealRecoveryBundleParamsOverrides {
                kdf_selection: Some(RecoveryBundleSealKdfSelection::RecoveryKeyKmac256),
                ..SealRecoveryBundleParamsOverrides::default()
            },
        ),
        kit_kind,
        qr_ec_level: QrErrorCorrectionLevel::Medium,
        storage_label: Some("Home Safe Binder"),
    };

    // Act
    let cache_err = block_on_ready(cache_stage.export_recovery_kit(
        mk_export_params(OfflineKitKind::CompanionSheet),
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides::default()),
    ))
    .unwrap_err();
    let companion_out = block_on_ready(full_stage.export_recovery_kit(
        mk_export_params(OfflineKitKind::CompanionSheet),
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides::default()),
    ))
    .unwrap_or_else(|err| panic!("companion export failed: {err}"));
    let qr_out = block_on_ready(full_stage.export_recovery_kit(
        mk_export_params(OfflineKitKind::EncryptedPaperQr),
        build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides::default()),
    ))
    .unwrap_or_else(|err| panic!("qr export failed: {err}"));

    // Assert
    assert_eq!(
        cache_err,
        IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::CacheOnlyModeForbidden)
    );
    assert!(companion_out.encrypted_paper_qr.is_none());
    assert!(qr_out.encrypted_paper_qr.is_some());
} // export_recovery_kit_enforces_cache_only_and_renders_both_kit_kinds

/// Covers: `IW-05@v3`, `E-UX-05`, `BRANCH-CEREMONY-VERIFY-BACKUP-AND-STATUS-GATE`
/// Contract: `evaluate_backup_status_and_gate` derives `BackupStatus` and evaluates the four-tier progressive gate, and `verify_recovery_backup` delegates through `KdfRecoveryBundleUnsealer` + synchronous `read_clock`.
/// Arrange: a `FullNetworked` stage, a valid `BackupVerificationReceipt`, status/gate params for `PaidAcquisition`, and a `verify_recovery_backup` request with `DeviceRole::Reader` (which fails pre-check cleanly).
/// Act: call `evaluate_backup_status_and_gate` and `verify_recovery_backup`.
/// Assert: `evaluate_backup_status_and_gate` returns `BackupStatus::Verified` + `ProgressiveGateDecision::AllowVerified`, and `verify_recovery_backup` refuses `DeviceRole::Reader` in `BundleParseAndAdmit`.
#[test]
fn evaluate_backup_status_and_verify_recovery_backup_ceremonies() {
    // Arrange
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(
            AccountLifecycleDepsOverrides::default(),
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let receipt = build_backup_verification_receipt(Default::default());
    let active_principal = [0x11_u8; EVM_PRINCIPAL_ID_BYTES];
    let status_params = build_derive_backup_status_params(DeriveBackupStatusParamsOverrides {
        persisted_receipt: Some(Some(&receipt)),
        active_principal_bytes: Some(Some(&active_principal)),
        ..DeriveBackupStatusParamsOverrides::default()
    });
    let gate_params =
        build_evaluate_progressive_gate_params(EvaluateProgressiveGateParamsOverrides {
            backup_status: Some(BackupStatus::Verified),
            action: Some(ProgressiveGateAction::PaidAcquisition),
            ..EvaluateProgressiveGateParamsOverrides::default()
        });
    let verify_params = AccountLifecycleBackupVerifyParams {
        device_role: DeviceRole::Reader,
        custody_plan_params: build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
            operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
            ..CustodyStagePlanParamsOverrides::default()
        }),
        execution_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        active_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        active_principal_bytes: &active_principal,
        active_pq_anchor_commitment: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
        has_active_publisher_derivation_seed: false,
        re_read_bundle_json_bytes: b"{}",
        freshly_entered_unlock_secret: RecoveryUnlockSecret::RecoveryKey256(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: 32_usize,
                }),
                secret_bytes: Some(vec![0x7C_u8; 32_usize]),
            },
        )),
        presence_confirmation_nonce: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 32_usize,
                }),
                material: None,
            },
        ),
    };

    // Act
    let status_out = stage
        .evaluate_backup_status_and_gate(status_params, gate_params)
        .unwrap_or_else(|err| panic!("status/gate failed: {err}"));
    let verify_err = block_on_ready(stage.verify_recovery_backup(verify_params)).unwrap_err();

    // Assert
    assert_eq!(status_out.backup_status, BackupStatus::Verified);
    assert_eq!(
        status_out.gate_decision,
        ProgressiveGateDecision::AllowVerified
    );
    assert_eq!(
        verify_err,
        IdentityLifecycleError::BackupPolicy(BackupPolicyRefusal::RoundTripVerificationFailed {
            phase: BackupVerificationPhase::BundleParseAndAdmit,
        })
    );
} // evaluate_backup_status_and_verify_recovery_backup_ceremonies

/// Covers: `IW-05@v3`, `XA-03@v4`, `E-UX-05`, `BRANCH-CEREMONY-RESTORE-AND-CRASH-RESUME`
/// Contract: `execute_fresh_profile_restore` delegates to `execute_root_restore_fsm` (refusing `DeviceRole::Reader` fail-closed), and `resume_interrupted_restore` refuses an unconfigured `custody_reconcile` with `LifecycleStageRefusal::MissingInFlightCheckpoint`.
/// Arrange: an `AccountLifecycleStage` with `custody_reconcile: None`, a `RestoreFsmParams` carrying `DeviceRole::Reader`, and a `RestoreCrashResumeParams` + `RestoreCrashResumePayload`.
/// Act: invoke `execute_fresh_profile_restore` and `resume_interrupted_restore`.
/// Assert: `execute_fresh_profile_restore` returns `RestoreFsmRefusal::ReaderRoleForbidden` and `resume_interrupted_restore` returns `LifecycleStageRefusal::MissingInFlightCheckpoint`.
#[test]
fn restore_and_crash_resume_ceremonies_delegate_and_guard_reconciler() {
    // Arrange
    let stage =
        build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides::default());
    let fsm_params = build_restore_fsm_params(
        stage.settings(),
        RestoreFsmParamsOverrides {
            device_role: Some(DeviceRole::Reader),
            ..RestoreFsmParamsOverrides::default()
        },
    );
    let fsm_payload = build_restore_fsm_payload(RestoreFsmPayloadOverrides::default());
    let resume_params =
        build_restore_crash_resume_params(RestoreCrashResumeParamsOverrides::default());
    let resume_payload =
        build_restore_crash_resume_payload(RestoreCrashResumePayloadOverrides::default());

    // Act
    let restore_err =
        block_on_ready(stage.execute_fresh_profile_restore(fsm_params, fsm_payload)).unwrap_err();
    let resume_err =
        block_on_ready(stage.resume_interrupted_restore(resume_params, resume_payload))
            .unwrap_err();

    // Assert
    assert_eq!(
        restore_err,
        IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::ReaderRoleForbidden)
    );
    assert_eq!(
        resume_err,
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    );
} // restore_and_crash_resume_ceremonies_delegate_and_guard_reconciler
