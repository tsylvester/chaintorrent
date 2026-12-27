//! Fallible construction (`try_new`) and non-consuming projections for [`LaunchdLifecycleAdapter`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::MAX_DIGEST_KEY_BYTE_LENGTH;
use filesystem_port::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, AcceptFilesystemStagePayload,
    accept_filesystem_stage,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, FilesystemEffectDeclaration, FilesystemOperationKind,
    PrincipalPermissionFormDescriptor,
};
use lifecycle_port::declaration::{LifecycleMemberDeclaration, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES};

use crate::declaration::LaunchdLifecycleDeclaration;
use crate::settings::LaunchdLifecycleSettings;

use super::fs_ops::{
    atomic_write_form, build_fs_plan, compensable_finality, named_path_form, resumable_finality,
};
use super::interface::{
    LaunchdAdapterSetupError, LaunchdFilesystemCollaborator, LaunchdLifecycleAdapter,
    LaunchdLifecycleAdapterConstructorParams, LaunchdLifecycleAdapterTryNewReturn,
};
use super::store_ops::verify_idempotency_store_setup;
use super::supervisor::{
    AdapterClock, LaunchctlSupervisor, OsLaunchctlSupervisor, SystemUnixClock,
};

const DEFAULT_PRODUCTION_HOLDER_INSTANCE_ID: u64 = 1_u64;

fn verify_filesystem_setup(
    fs: &LaunchdFilesystemCollaborator,
) -> Result<(), LaunchdAdapterSetupError> {
    if fs.declaration.identifier() != fs.identifier {
        return Err(LaunchdAdapterSetupError::FilesystemIdentifierMismatch {
            expected: fs.identifier,
            actual: fs.declaration.identifier(),
        });
    }
    let resumable =
        resumable_finality().map_err(LaunchdAdapterSetupError::FilesystemComposition)?;
    let compensable =
        compensable_finality().map_err(LaunchdAdapterSetupError::FilesystemComposition)?;
    let create_write = atomic_write_form(
        fs.holder_scope,
        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        fs.max_io_bytes,
    )
    .map_err(LaunchdAdapterSetupError::FilesystemComposition)?;
    let provisional_write = atomic_write_form(
        fs.holder_scope,
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        fs.max_io_bytes,
    )
    .map_err(LaunchdAdapterSetupError::FilesystemComposition)?;

    let checks = [
        (
            FilesystemOperationKind::ReadCommittedEntry,
            None,
            FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            IdempotencyScopeKind::StageExecution,
        ),
        (
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            Some(create_write),
            FilesystemEffectDeclaration::Irreversible(resumable),
            IdempotencyScopeKind::StageExecution,
        ),
        (
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            Some(provisional_write),
            FilesystemEffectDeclaration::Irreversible(compensable),
            IdempotencyScopeKind::StageExecution,
        ),
        (
            FilesystemOperationKind::FinalizeProvisionalWrite,
            None,
            FilesystemEffectDeclaration::Irreversible(resumable),
            IdempotencyScopeKind::SagaFinalizer,
        ),
        (
            FilesystemOperationKind::CompensateProvisionalWrite,
            None,
            FilesystemEffectDeclaration::Irreversible(resumable),
            IdempotencyScopeKind::SagaCompensation,
        ),
        (
            FilesystemOperationKind::RemoveScopedEntry,
            None,
            FilesystemEffectDeclaration::Irreversible(resumable),
            IdempotencyScopeKind::StageExecution,
        ),
    ];

    for (op, write_form, effect, scope) in checks {
        let plan_params = build_fs_plan(fs, op, write_form, effect)
            .map_err(LaunchdAdapterSetupError::FilesystemComposition)?;
        accept_filesystem_stage(
            &AcceptFilesystemStageDeps,
            AcceptFilesystemStageParams {
                declaration: &fs.declaration,
                plan_params,
            },
            AcceptFilesystemStagePayload {
                target_path_form: named_path_form(fs.holder_scope),
                principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                atomic_write_form: write_form,
                secret_payload_form: None,
                single_use_input_form: None,
                merkle_root_form: None,
                principal_id_form: None,
                deployment_id_form: None,
                execution_scope_kind: Some(scope),
            },
        )
        .map_err(LaunchdAdapterSetupError::FilesystemComposition)?;
    }
    Ok(())
}

fn validate_constructor_params(
    params: &LaunchdLifecycleAdapterConstructorParams,
) -> Result<(), LaunchdAdapterSetupError> {
    let actual_scope = params.run_key.scope_kind();
    if actual_scope != IdempotencyScopeKind::SagaRun {
        return Err(LaunchdAdapterSetupError::RunKeyScopeNotSagaRun { actual_scope });
    }
    let digest_key_len = params
        .fingerprint_config
        .digest_key
        .expose_secret_bytes()
        .len();
    if digest_key_len > MAX_DIGEST_KEY_BYTE_LENGTH {
        return Err(
            LaunchdAdapterSetupError::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length: digest_key_len,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        );
    }
    let context_len = params.fingerprint_config.context.len();
    if context_len > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES {
        return Err(LaunchdAdapterSetupError::DigestContextExceedsMaximum {
            actual_byte_length: context_len,
            max_byte_length: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        });
    }
    verify_idempotency_store_setup(&params.idempotency_store)?;
    verify_filesystem_setup(&params.filesystem)?;
    Ok(())
}

impl LaunchdLifecycleAdapter {
    /// Validates `params`, derives [`LaunchdLifecycleDeclaration`], and constructs a sealed [`LaunchdLifecycleAdapter`].
    pub fn try_new(
        params: LaunchdLifecycleAdapterConstructorParams,
    ) -> LaunchdLifecycleAdapterTryNewReturn {
        Self::try_new_internal(
            params,
            DEFAULT_PRODUCTION_HOLDER_INSTANCE_ID,
            Box::new(SystemUnixClock),
            Box::new(OsLaunchctlSupervisor),
        )
    }

    #[cfg(test)]
    pub(super) fn try_new_with_harness(
        params: LaunchdLifecycleAdapterConstructorParams,
        holder_instance_id: u64,
        clock: Box<dyn AdapterClock>,
        supervisor: Box<dyn LaunchctlSupervisor>,
    ) -> LaunchdLifecycleAdapterTryNewReturn {
        Self::try_new_internal(params, holder_instance_id, clock, supervisor)
    }

    fn try_new_internal(
        params: LaunchdLifecycleAdapterConstructorParams,
        holder_instance_id: u64,
        clock: Box<dyn AdapterClock>,
        supervisor: Box<dyn LaunchctlSupervisor>,
    ) -> LaunchdLifecycleAdapterTryNewReturn {
        validate_constructor_params(&params)?;
        let declaration = LaunchdLifecycleDeclaration::from_validated(&params.settings);
        Ok(Self {
            settings: params.settings,
            declaration,
            filesystem: params.filesystem,
            idempotency_store: params.idempotency_store,
            fingerprint_config: params.fingerprint_config,
            run_key: params.run_key,
            holder_instance_id,
            clock,
            supervisor,
            staged_commands: Mutex::new(BTreeMap::new()),
        })
    }

    /// Borrows the validated [`LaunchdLifecycleSettings`] governing this adapter.
    #[must_use]
    pub const fn settings(&self) -> &LaunchdLifecycleSettings {
        &self.settings
    }

    /// Borrows the derived [`LaunchdLifecycleDeclaration`] for this adapter.
    #[must_use]
    pub const fn declaration(&self) -> &LaunchdLifecycleDeclaration {
        &self.declaration
    }

    /// Borrows the underlying `lifecycle-port` [`LifecycleMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &LifecycleMemberDeclaration {
        self.declaration.member_declaration()
    }
}
