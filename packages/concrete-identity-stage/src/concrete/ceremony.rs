//! [`KdfRecoveryBundleUnsealer`], [`AccountLifecycleStage::try_new`], read-only accessors, and all five `IW-05` recovery ceremony methods for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};
use identity_stage_port::declaration::IdentityStageMemberDeclaration;
use submission_port::call::SubmissionCallDeps;
use submission_port::port::ISubmissionPort;

use crate::backup_policy::{
    BackupProfileMode, DeriveBackupStatusParams, EvaluateProgressiveGateParams,
    IRecoveryBundleUnsealer, RecoveryBundleUnsealerParams, RecoveryBundleUnsealerPayload,
    RoundTripVerificationDeps, RoundTripVerificationFuture, RoundTripVerificationParams,
    derive_backup_status, evaluate_progressive_gate, verify_backup_round_trip,
};
use crate::declaration::account_lifecycle_member_declaration;
use crate::error::{IdentityLifecycleError, LifecycleStageRefusal, RestoreFsmRefusal};
use crate::offline_kit::{
    CompanionSheetRenderParams, EncryptedPaperQrKitRenderParams, OfflineKitHashDeps,
    OfflineKitKind, render_companion_sheet, render_encrypted_paper_qr_kit,
};
use crate::recovery_bundle::{
    RecoveryBundleSealDeps, RecoveryBundleSecretMaterial, RecoveryBundleUnsealDeps,
    RecoveryBundleUnsealReturn, UnsealRecoveryBundleParams, seal_recovery_bundle,
    unseal_recovery_bundle,
};
use crate::restore_fsm::{
    RestoreCrashResumeDeps, RestoreCrashResumeFuture, RestoreCrashResumeParams,
    RestoreCrashResumePayload, RestoreFsmDeps, RestoreFsmFuture, RestoreFsmParams,
    RestoreFsmPayload, execute_root_restore_fsm, resume_interrupted_root_restore,
};
use crate::settings::IdentityStageSettings;

use super::ceremony_types::{
    AccountLifecycleBackupStatusOutput, AccountLifecycleBackupStatusReturn,
    AccountLifecycleBackupVerifyParams, AccountLifecycleRecoveryExportFuture,
    AccountLifecycleRecoveryExportOutput, AccountLifecycleRecoveryExportParams,
};
use super::interface::{
    AccountLifecycleConstructReturn, AccountLifecycleConstructorParams,
    AccountLifecycleRuntimeConfig, AccountLifecycleStage, KdfRecoveryBundleUnsealer,
};
use super::store_helpers::read_wall_clock_unix_millis;

impl IRecoveryBundleUnsealer for KdfRecoveryBundleUnsealer {
    fn unseal(
        &self,
        params: RecoveryBundleUnsealerParams,
        payload: RecoveryBundleUnsealerPayload<'_>,
    ) -> RecoveryBundleUnsealReturn {
        unseal_recovery_bundle(
            &RecoveryBundleUnsealDeps {
                kdf_deps: &self.kdf,
            },
            UnsealRecoveryBundleParams {
                bundle: payload.bundle,
                unlock_secret: payload.unlock_secret,
                stage_key: params.execution_key.into_stage_idempotency_key(),
            },
        )
    }
}

impl AccountLifecycleStage {
    /// Constructs a validated [`AccountLifecycleStage`], verifying `SagaRun` attribution, read-only `clock-port` registration, and `idempotency-store-port` authority and registration (`IW-01@v3`–`IW-07@v3`, `XA-03@v4`, `XA-04`).
    ///
    /// # Errors
    /// Returns [`IdentityLifecycleError`] if run-key scope, clock read plan/member, idempotency-store authority/member, or static member declaration validation fails.
    pub fn try_new(params: AccountLifecycleConstructorParams) -> AccountLifecycleConstructReturn {
        if params.runtime_config.run_key.scope_kind() != IdempotencyScopeKind::SagaRun
            || !params
                .runtime_config
                .clock_read_params
                .plan_params
                .requested_form
                .is_read()
            || !params
                .deps
                .clock
                .members
                .contains_key(&params.runtime_config.clock_read_params.identifier)
        {
            return Err(IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            ));
        }

        let store_plan = &params.runtime_config.idempotency_store_params.plan_params;
        let has_stage_table = store_plan
            .admitted_tables()
            .contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes);
        let ops = store_plan.admitted_operations();
        let has_ops = ops.contains(&IdempotencyStoreOperationKind::AcquireStageLease)
            && ops.contains(&IdempotencyStoreOperationKind::ResumeStageByKey)
            && ops.contains(&IdempotencyStoreOperationKind::SettleStageOutcome);
        let has_store_member = params
            .deps
            .idempotency_store
            .members
            .contains_key(&params.runtime_config.idempotency_store_params.identifier);
        if !has_stage_table || !has_ops || !has_store_member {
            return Err(IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            ));
        }

        let declaration = account_lifecycle_member_declaration()
            .map_err(IdentityLifecycleError::StageDeclaration)?;

        Ok(Self {
            settings: params.settings,
            declaration,
            runtime_config: params.runtime_config,
            deps: params.deps,
        })
    }

    /// Returns the validated [`IdentityStageSettings`] bound to this stage.
    #[must_use]
    pub const fn settings(&self) -> &IdentityStageSettings {
        &self.settings
    }

    /// Returns the static [`IdentityStageMemberDeclaration`] for `IdentityStageIdentifier::AccountLifecycle`.
    #[must_use]
    pub const fn declaration(&self) -> &IdentityStageMemberDeclaration {
        &self.declaration
    }

    /// Returns the post-fold [`AccountLifecycleRuntimeConfig`] bound to this stage.
    #[must_use]
    pub const fn runtime_config(&self) -> &AccountLifecycleRuntimeConfig {
        &self.runtime_config
    }

    /// Seals a `.ctrecovery.json` `v1` recovery bundle and renders the requested split-factor offline recovery kit (`CompanionSheet` or `EncryptedPaperQr`, `IW-05@v3`, `E-UX-05`).
    #[must_use]
    pub fn export_recovery_kit<'a>(
        &'a self,
        params: AccountLifecycleRecoveryExportParams<'a>,
        secrets: RecoveryBundleSecretMaterial,
    ) -> AccountLifecycleRecoveryExportFuture<'a> {
        Box::pin(async move {
            match self.runtime_config.profile_mode {
                BackupProfileMode::CacheOnly => {
                    drop(secrets);
                    return Err(IdentityLifecycleError::RestoreFsm(
                        RestoreFsmRefusal::CacheOnlyModeForbidden,
                    ));
                }
                BackupProfileMode::FullNetworked => {}
            }

            let sealed_bundle = seal_recovery_bundle(
                &RecoveryBundleSealDeps {
                    entropy_deps: &self.deps.entropy,
                    hashing_deps: &self.deps.hashing,
                    kdf_deps: &self.deps.kdf,
                    signature_deps: &self.deps.signature,
                },
                params.seal_params,
                secrets,
            )
            .await?;

            let hash_deps = OfflineKitHashDeps {
                hashing: &self.deps.hashing,
            };
            let companion_sheet = render_companion_sheet(
                &hash_deps,
                CompanionSheetRenderParams {
                    canonical_bundle_json: &sealed_bundle.canonical_json_bytes,
                    storage_label: params.storage_label,
                    forbidden_plaintext_secret: None,
                },
            )?;

            let encrypted_paper_qr = match params.kit_kind {
                OfflineKitKind::CompanionSheet => None,
                OfflineKitKind::EncryptedPaperQr => Some(render_encrypted_paper_qr_kit(
                    &hash_deps,
                    EncryptedPaperQrKitRenderParams {
                        canonical_bundle_json: &sealed_bundle.canonical_json_bytes,
                        ec_level: params.qr_ec_level,
                        storage_label: params.storage_label,
                        forbidden_plaintext_secret: None,
                    },
                )?),
            };

            Ok(AccountLifecycleRecoveryExportOutput {
                sealed_bundle,
                companion_sheet,
                encrypted_paper_qr,
            })
        })
    }

    /// Runs the mandatory four-phase zero-plaintext setup round-trip backup verification using [`KdfRecoveryBundleUnsealer`] and synchronous `clock-port` timestamps (`IW-05@v3`, `E-UX-05`).
    #[must_use]
    pub fn verify_recovery_backup<'a>(
        &'a self,
        params: AccountLifecycleBackupVerifyParams<'a>,
    ) -> RoundTripVerificationFuture<'a> {
        Box::pin(async move {
            let now_millis = read_wall_clock_unix_millis(
                &self.deps.clock,
                self.runtime_config.clock_read_params,
                params.execution_key.into_stage_idempotency_key(),
            )?;
            let verified_at_utc_secs = now_millis.div_euclid(1_000_u64).max(1_u64);
            let unsealer = KdfRecoveryBundleUnsealer {
                kdf: self.deps.kdf.clone(),
            };
            verify_backup_round_trip(
                RoundTripVerificationDeps {
                    hashing: &self.deps.hashing,
                    signature: &self.deps.signature,
                    custody: &self.deps.custody,
                    unsealer: &unsealer,
                },
                RoundTripVerificationParams {
                    profile_mode: self.runtime_config.profile_mode,
                    device_role: params.device_role,
                    custody_identifier: self.runtime_config.custody_identifier,
                    custody_plan_params: params.custody_plan_params,
                    hashing_identifier: self.runtime_config.hashing_identifier,
                    execution_key: params.execution_key,
                    active_principal_form: params.active_principal_form,
                    active_principal_bytes: params.active_principal_bytes,
                    active_pq_anchor_commitment: params.active_pq_anchor_commitment,
                    has_active_publisher_derivation_seed: params
                        .has_active_publisher_derivation_seed,
                    re_read_bundle_json_bytes: params.re_read_bundle_json_bytes,
                    freshly_entered_unlock_secret: params.freshly_entered_unlock_secret,
                    presence_confirmation_nonce: params.presence_confirmation_nonce,
                    verified_at_utc_secs,
                },
            )
            .await
        })
    }

    /// Derives the deterministic four-state [`crate::backup_policy::BackupStatus`] and evaluates the four-tier progressive backup gate (`IW-05@v3`, `E-UX-05`).
    ///
    /// # Errors
    /// Returns [`IdentityLifecycleError::BackupPolicy`] if the progressive gate blocks the requested action.
    pub fn evaluate_backup_status_and_gate(
        &self,
        status_params: DeriveBackupStatusParams<'_>,
        mut gate_params: EvaluateProgressiveGateParams,
    ) -> AccountLifecycleBackupStatusReturn {
        let backup_status = derive_backup_status(status_params);
        gate_params.backup_status = backup_status;
        let gate_decision =
            evaluate_progressive_gate(gate_params).map_err(IdentityLifecycleError::BackupPolicy)?;
        Ok(AccountLifecycleBackupStatusOutput {
            backup_status,
            gate_decision,
        })
    }

    /// Executes the fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore FSM by materializing stack-borrowed [`SubmissionCallDeps`] over `self.deps.submission_members` (`IW-05@v3`, `E-UX-05`).
    #[must_use]
    pub fn execute_fresh_profile_restore<'a>(
        &'a self,
        params: RestoreFsmParams<'a>,
        payload: RestoreFsmPayload,
    ) -> RestoreFsmFuture<'a> {
        Box::pin(async move {
            let members: BTreeMap<_, &dyn ISubmissionPort> = self
                .deps
                .submission_members
                .iter()
                .map(|(id, port)| (*id, port.as_ref()))
                .collect();
            let sub_deps = SubmissionCallDeps { members };
            execute_root_restore_fsm(
                RestoreFsmDeps {
                    hashing: &self.deps.hashing,
                    kdf: &self.deps.kdf,
                    signature: &self.deps.signature,
                    chain_forms: &self.deps.chain_forms,
                    quorum_view: &self.deps.quorum_view,
                    custody: &self.deps.custody,
                    submission: &sub_deps,
                    idempotency_store: &self.deps.idempotency_store,
                },
                params,
                payload,
            )
            .await
        })
    }

    /// Resumes an interrupted `RecoverRootFromHolderSeed` restore lease via [`resume_interrupted_root_restore`], refusing an unwired `custody_reconcile` handle fail-closed (`IW-05@v3`, `XA-03@v4`, `E-UX-05`).
    #[must_use]
    pub fn resume_interrupted_restore<'a>(
        &'a self,
        params: RestoreCrashResumeParams,
        payload: RestoreCrashResumePayload,
    ) -> RestoreCrashResumeFuture<'a> {
        Box::pin(async move {
            let Some(custody_reconcile) = self.deps.custody_reconcile.as_ref() else {
                return Err(IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::MissingInFlightCheckpoint,
                ));
            };
            resume_interrupted_root_restore(
                RestoreCrashResumeDeps { custody_reconcile },
                params,
                payload,
            )
            .await
        })
    }
}
