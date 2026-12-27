//! Pre-run setup validation, metadata-only `Debug`, `Display`/`Error` diagnostics, and non-consuming accessors for [`ScheduledTaskLifecycleAdapter`] in [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::MAX_DIGEST_KEY_BYTE_LENGTH;
use filesystem_port::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, AcceptFilesystemStagePayload,
    accept_filesystem_stage,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemEffectDeclaration,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStorePlanParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationForm, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use lifecycle_port::declaration::{
    LifecycleMemberDeclaration, MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
    MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
};

use crate::declaration::{
    ScheduledTaskDeclarationDeps, ScheduledTaskDeclarationParams, ScheduledTaskDeclarationPayload,
    declare_scheduled_task_lifecycle,
};
use crate::settings::ScheduledTaskLifecycleSettings;

use super::interface::{
    ScheduledTaskAdapterSetupError, ScheduledTaskLifecycleAdapter,
    ScheduledTaskLifecycleAdapterConstructorParams, ScheduledTaskLifecycleAdapterTryNewReturn,
    ScheduledTaskSupervisorDriver,
};
use super::supervisor::LocalScheduledTaskState;

impl Display for ScheduledTaskAdapterSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FilesystemScopeMismatch { actual_scope } => write!(
                f,
                "scheduled task adapter requires filesystem holder scope {} but received {}",
                FilesystemHolderScope::ServiceLifecycleStore.name(),
                actual_scope.name(),
            ),
            Self::FilesystemComposition(refusal) => write!(
                f,
                "scheduled task adapter filesystem composition refused: {refusal}",
            ),
            Self::UnregisteredIdempotencyStoreMember { identifier } => write!(
                f,
                "scheduled task adapter idempotency store member {} is not registered",
                identifier.name(),
            ),
            Self::IdempotencyStoreComposition(refusal) => write!(
                f,
                "scheduled task adapter idempotency store composition refused: {refusal}",
            ),
            Self::InvalidFingerprintDigestKeyLength {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "scheduled task adapter fingerprint digest key length {actual_byte_length} outside 1..={max_byte_length}",
            ),
            Self::FingerprintContextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "scheduled task adapter fingerprint context length {actual_byte_length} exceeds maximum {max_byte_length}",
            ),
        }
    }
}

impl Error for ScheduledTaskAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FilesystemComposition(refusal) => Some(refusal),
            Self::IdempotencyStoreComposition(refusal) => Some(refusal),
            Self::FilesystemScopeMismatch { .. }
            | Self::UnregisteredIdempotencyStoreMember { .. }
            | Self::InvalidFingerprintDigestKeyLength { .. }
            | Self::FingerprintContextExceedsMaximum { .. } => None,
        }
    }
}

impl Debug for ScheduledTaskLifecycleAdapterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduledTaskLifecycleAdapterConstructorParams")
            .field("settings", &self.settings)
            .field("filesystem_declaration", &self.filesystem_declaration)
            .field("store_call_params", &self.store_call_params)
            .field(
                "fingerprint_secret_form",
                &self.fingerprint_secret.form_descriptor(),
            )
            .field(
                "fingerprint_digest_key_form",
                &self.fingerprint_digest_key.form_descriptor(),
            )
            .field(
                "fingerprint_context_byte_length",
                &self.fingerprint_context.len(),
            )
            .finish()
    }
}

impl Debug for ScheduledTaskLifecycleAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduledTaskLifecycleAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("filesystem_declaration", &self.filesystem_declaration)
            .field("store_call_params", &self.store_call_params)
            .field(
                "fingerprint_secret_form",
                &self.fingerprint_secret.form_descriptor(),
            )
            .field(
                "fingerprint_digest_key_form",
                &self.fingerprint_digest_key.form_descriptor(),
            )
            .field(
                "fingerprint_context_byte_length",
                &self.fingerprint_context.len(),
            )
            .finish()
    }
}

pub(super) fn select_named_relative_path_form(
    declaration: &FilesystemDeclaration,
) -> FilesystemPathFormDescriptor {
    declaration
        .admitted_path_forms()
        .iter()
        .copied()
        .find(|form| {
            matches!(
                form,
                FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                    max_relative_depth,
                } if *max_relative_depth >= 1
            )
        })
        .unwrap_or(FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            max_relative_depth: 1,
        })
}

pub(super) fn select_lock_atomic_write_form(
    declaration: &FilesystemDeclaration,
) -> Option<AtomicWriteFormDescriptor> {
    declaration
        .admitted_atomic_write_forms()
        .iter()
        .copied()
        .find(|form| {
            form.holder_scope() == FilesystemHolderScope::ServiceLifecycleStore
                && form.payload_persistence() == PayloadPersistenceClass::PublicOrAtRestCiphertext
                && form.settled_output_custody() == OutputSlotCustodyMode::PublicMultiUse
                && form.max_payload_bytes() >= 256
        })
}

pub(super) fn select_resumable_finality(
    declaration: &FilesystemDeclaration,
) -> Option<FilesystemFinalityDeclaration> {
    declaration
        .admitted_finality_declarations()
        .iter()
        .copied()
        .find(|decl| decl.finality_mode() == FilesystemFinalityMode::Resumable)
}

fn fallback_atomic_write_form() -> AtomicWriteFormDescriptor {
    match AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 1_024,
    }) {
        Ok(form) => form,
        Err(_) => unreachable!("static fallback ServiceLifecycleStore write form is valid"),
    }
}

fn fallback_resumable_finality() -> FilesystemFinalityDeclaration {
    match FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    }) {
        Ok(decl) => decl,
        Err(_) => unreachable!("static fallback Resumable finality declaration is valid"),
    }
}

fn validate_filesystem_composition(
    declaration: &FilesystemDeclaration,
) -> Result<(), ScheduledTaskAdapterSetupError> {
    if declaration.holder_scope() != FilesystemHolderScope::ServiceLifecycleStore {
        return Err(ScheduledTaskAdapterSetupError::FilesystemScopeMismatch {
            actual_scope: declaration.holder_scope(),
        });
    }
    let deadline_millis = declaration.max_supported_deadline_millis().clamp(1, 5_000);
    let root_form = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        includes_same_volume_staging_dir: true,
    };
    let named_form = select_named_relative_path_form(declaration);
    let write_form =
        select_lock_atomic_write_form(declaration).unwrap_or_else(fallback_atomic_write_form);
    let resumable_finality =
        select_resumable_finality(declaration).unwrap_or_else(fallback_resumable_finality);

    let checks = [
        (
            FilesystemOperationKind::EnsureScopedDirectory,
            root_form,
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            None,
            FilesystemEffectDeclaration::Irreversible(resumable_finality),
            0_u64,
        ),
        (
            FilesystemOperationKind::ReadCommittedEntry,
            named_form,
            PrincipalPermissionFormDescriptor::FileReadWrite,
            None,
            FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            write_form.max_payload_bytes(),
        ),
        (
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            named_form,
            PrincipalPermissionFormDescriptor::FileReadWrite,
            Some(write_form),
            FilesystemEffectDeclaration::Irreversible(resumable_finality),
            write_form.max_payload_bytes(),
        ),
        (
            FilesystemOperationKind::RemoveScopedEntry,
            named_form,
            PrincipalPermissionFormDescriptor::FileReadWrite,
            None,
            FilesystemEffectDeclaration::Irreversible(resumable_finality),
            0_u64,
        ),
    ];

    for (operation_kind, path_form, permission, atomic_write_form, effect_decl, max_io_bytes) in
        checks
    {
        let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: path_form,
            principal_permission_form: permission,
            atomic_write_form,
            single_use_input_form: None,
            merkle_root_form: None,
        })
        .map_err(|err| {
            ScheduledTaskAdapterSetupError::FilesystemComposition(
                filesystem_port::acceptance::FilesystemCompositionRefusal::Declaration(err),
            )
        })?;
        let plan_params =
            FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
                holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                operation_kind,
                expected_input_forms: slots,
                effect_declaration: effect_decl,
                admits_crash_repetition: true,
                max_io_bytes,
                call_deadline_millis: deadline_millis,
            })
            .map_err(|err| {
                ScheduledTaskAdapterSetupError::FilesystemComposition(
                    filesystem_port::acceptance::FilesystemCompositionRefusal::Declaration(err),
                )
            })?;
        accept_filesystem_stage(
            &AcceptFilesystemStageDeps,
            AcceptFilesystemStageParams {
                declaration,
                plan_params,
            },
            AcceptFilesystemStagePayload {
                target_path_form: path_form,
                principal_permission_form: permission,
                atomic_write_form,
                secret_payload_form: None,
                single_use_input_form: None,
                merkle_root_form: None,
                principal_id_form: None,
                deployment_id_form: None,
                execution_scope_kind: Some(IdempotencyScopeKind::StageExecution),
            },
        )
        .map_err(ScheduledTaskAdapterSetupError::FilesystemComposition)?;
    }
    Ok(())
}

fn validate_idempotency_store_composition(
    store_declaration: &IdempotencyStoreDeclaration,
    store_plan_params: &IdempotencyStorePlanParams,
) -> Result<(), ScheduledTaskAdapterSetupError> {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0_u16,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_declaration,
        });
    let required_ops = [
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
            }],
            custody_slots: Vec::new(),
            deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: Vec::new(),
            expected_outcome_form: expected_outcome_form.clone(),
        },
        IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: expected_outcome_form,
            observed_fact_kind: None,
        },
        IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 1_u16,
        },
    ];
    for operation_slots in required_ops {
        let input_form = operation_slots.to_input_form();
        accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            IdempotencyStoreAcceptanceParams {
                declaration: store_declaration.clone(),
                plan_params: store_plan_params.clone(),
            },
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            },
        )
        .map_err(ScheduledTaskAdapterSetupError::IdempotencyStoreComposition)?;
    }
    Ok(())
}

impl ScheduledTaskLifecycleAdapter {
    /// Validates `ServiceLifecycleStore` confinement and required filesystem operations, `idempotency-store-port` registration and stage-lease operations, and `KMAC256` fingerprint bounds before sealing the Windows Task Scheduler adapter.
    pub fn try_new(
        params: ScheduledTaskLifecycleAdapterConstructorParams,
    ) -> ScheduledTaskLifecycleAdapterTryNewReturn {
        validate_filesystem_composition(&params.filesystem_declaration)?;

        let Some(registered_store) = params
            .idempotency_store
            .members
            .get(&params.store_call_params.identifier)
            .filter(|entry| entry.declaration.identifier() == params.store_call_params.identifier)
        else {
            return Err(
                ScheduledTaskAdapterSetupError::UnregisteredIdempotencyStoreMember {
                    identifier: params.store_call_params.identifier,
                },
            );
        };
        validate_idempotency_store_composition(
            &registered_store.declaration,
            &params.store_call_params.plan_params,
        )?;

        let key_len = params.fingerprint_digest_key.expose_secret_bytes().len();
        if key_len == 0 || key_len > MAX_DIGEST_KEY_BYTE_LENGTH {
            return Err(
                ScheduledTaskAdapterSetupError::InvalidFingerprintDigestKeyLength {
                    actual_byte_length: key_len,
                    max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
                },
            );
        }
        let ctx_len = params.fingerprint_context.len();
        if ctx_len > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES {
            return Err(
                ScheduledTaskAdapterSetupError::FingerprintContextExceedsMaximum {
                    actual_byte_length: ctx_len,
                    max_byte_length: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
                },
            );
        }

        let declaration = declare_scheduled_task_lifecycle(
            &ScheduledTaskDeclarationDeps::empty(),
            ScheduledTaskDeclarationParams::empty(),
            ScheduledTaskDeclarationPayload {
                settings: params.settings.clone(),
            },
        );
        let local_state = LocalScheduledTaskState::new(&params.settings);

        Ok(Self {
            settings: params.settings,
            declaration,
            filesystem_declaration: params.filesystem_declaration,
            filesystem_port: params.filesystem_port,
            idempotency_store: params.idempotency_store,
            store_call_params: params.store_call_params,
            fingerprint_secret: params.fingerprint_secret,
            fingerprint_digest_key: params.fingerprint_digest_key,
            fingerprint_context: params.fingerprint_context,
            supervisor: ScheduledTaskSupervisorDriver::Local(Mutex::new(local_state)),
        })
    }

    /// Borrows the admitted [`ScheduledTaskLifecycleSettings`] bound to this adapter.
    #[must_use]
    pub const fn settings(&self) -> &ScheduledTaskLifecycleSettings {
        &self.settings
    }

    /// Borrows the static [`LifecycleMemberDeclaration`] derived at construction.
    #[must_use]
    pub const fn declaration(&self) -> &LifecycleMemberDeclaration {
        &self.declaration
    }

    /// Borrows the confined `ServiceLifecycleStore` [`FilesystemDeclaration`].
    #[must_use]
    pub const fn filesystem_declaration(&self) -> &FilesystemDeclaration {
        &self.filesystem_declaration
    }

    /// Borrows the holder-scoped [`IdempotencyStoreCallParams`].
    #[must_use]
    pub const fn store_call_params(&self) -> &IdempotencyStoreCallParams {
        &self.store_call_params
    }
}
