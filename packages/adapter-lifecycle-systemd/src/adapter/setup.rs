//! Adapter constructor validation (`construct_systemd_lifecycle_adapter`) and `SystemdLifecycleAdapter` accessors for [`super`].

use std::sync::Arc;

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
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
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
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, ServiceDeduplicationForm,
    SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use lifecycle_port::declaration::{
    MAX_LIFECYCLE_COMMAND_ENCODED_BYTES, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
};
use lifecycle_port::port::ILifecyclePort;

use crate::declaration::SystemdLifecycleDeclaration;
use crate::settings::SystemdLifecycleSettings;

use super::interface::{
    ConstructSystemdLifecycleAdapterDeps, ConstructSystemdLifecycleAdapterParams,
    ConstructSystemdLifecycleAdapterPayload, SystemdLifecycleAdapter,
    SystemdLifecycleAdapterReturn, SystemdLifecycleAdapterSetupError,
};
use super::supervisor::{LinuxSystemdSupervisorBackend, SystemdSupervisorBackend};

const REQUIRED_FILESYSTEM_OPERATIONS: [FilesystemOperationKind; 6] = [
    FilesystemOperationKind::EnsureScopedDirectory,
    FilesystemOperationKind::ReadCommittedEntry,
    FilesystemOperationKind::AtomicTempThenRenameWrite,
    FilesystemOperationKind::FinalizeProvisionalWrite,
    FilesystemOperationKind::CompensateProvisionalWrite,
    FilesystemOperationKind::RemoveScopedEntry,
];

const STAGE_TEMPLATE_MAX_RELATIVE_DEPTH: u8 = 4_u8;
const STAGE_TEMPLATE_MAX_IO_BYTES: u64 = 65_536_u64;

/// Validates fingerprint bounds, backing `idempotency-store-port` composition, and `ServiceLifecycleStore` `filesystem-port` capabilities, constructing a [`SystemdLifecycleAdapter`] (`SI-06@v2`, `IC-03@v2`, `XA-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-CONSTRUCT-VALID, BRANCH-ADAPTER-DEBUG-AND-ACCESSORS
/// // Contract: construct_systemd_lifecycle_adapter validates collaborators and seals SystemdLifecycleAdapter with Linux/Systemd declaration and metadata-only Debug.
/// // Arrange: validated test-support deps, params, and payload.
/// // Act: call construct_systemd_lifecycle_adapter and inspect settings(), declaration(), and Debug output.
/// // Assert: returns Ok(SystemdLifecycleAdapter) with Linux/Systemd declaration and secret-free Debug output.
/// use adapter_lifecycle_systemd::adapter::{
///     build_construct_systemd_lifecycle_adapter_deps,
///     build_construct_systemd_lifecycle_adapter_params,
///     build_construct_systemd_lifecycle_adapter_payload, construct_systemd_lifecycle_adapter,
/// };
/// use lifecycle_port::declaration::{LifecycleHostPlatform, LifecycleIdentifier};
///
/// // Arrange
/// let deps = build_construct_systemd_lifecycle_adapter_deps(Default::default());
/// let params = build_construct_systemd_lifecycle_adapter_params(Default::default());
/// let payload = build_construct_systemd_lifecycle_adapter_payload(Default::default());
///
/// // Act
/// let adapter = construct_systemd_lifecycle_adapter(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(adapter.declaration().identifier(), LifecycleIdentifier::Systemd);
/// assert_eq!(adapter.declaration().host_platform(), LifecycleHostPlatform::Linux);
/// assert!(format!("{adapter:?}").contains("SystemdLifecycleAdapter"));
/// # Ok::<(), adapter_lifecycle_systemd::adapter::SystemdLifecycleAdapterSetupError>(())
/// ```
pub fn construct_systemd_lifecycle_adapter(
    deps: &ConstructSystemdLifecycleAdapterDeps,
    params: ConstructSystemdLifecycleAdapterParams,
    payload: ConstructSystemdLifecycleAdapterPayload,
) -> SystemdLifecycleAdapterReturn {
    construct_with_supervisor(
        deps,
        params,
        payload,
        Arc::new(LinuxSystemdSupervisorBackend),
    )
}

pub(super) fn construct_with_supervisor(
    deps: &ConstructSystemdLifecycleAdapterDeps,
    params: ConstructSystemdLifecycleAdapterParams,
    payload: ConstructSystemdLifecycleAdapterPayload,
    supervisor: Arc<dyn SystemdSupervisorBackend>,
) -> SystemdLifecycleAdapterReturn {
    let key_len = payload.fingerprint_digest_key.expose_secret_bytes().len();
    if key_len == 0 {
        return Err(SystemdLifecycleAdapterSetupError::EmptyFingerprintDigestKey);
    }
    if key_len > MAX_DIGEST_KEY_BYTE_LENGTH {
        return Err(
            SystemdLifecycleAdapterSetupError::FingerprintDigestKeyExceedsMaximum {
                actual_bytes: key_len,
                max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        );
    }
    if payload.fingerprint_context.len() > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES {
        return Err(
            SystemdLifecycleAdapterSetupError::FingerprintContextExceedsMaximum {
                actual_bytes: payload.fingerprint_context.len(),
                max_bytes: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
            },
        );
    }

    validate_idempotency_store(deps, &params)?;
    validate_filesystem(
        &params.filesystem_declaration,
        params.filesystem_identifier,
        params.settings.supervisor_deadline_millis(),
    )?;

    let declaration = SystemdLifecycleDeclaration::from_validated(&params.settings);
    Ok(SystemdLifecycleAdapter {
        settings: params.settings,
        declaration,
        idempotency_store: deps.idempotency_store.clone(),
        store_call_params: params.store_call_params,
        filesystem_identifier: params.filesystem_identifier,
        filesystem_declaration: params.filesystem_declaration,
        filesystem_port: Arc::clone(&deps.filesystem_port),
        fingerprint_secret: payload.fingerprint_secret,
        fingerprint_digest_key: payload.fingerprint_digest_key,
        fingerprint_context: payload.fingerprint_context,
        supervisor,
    })
}

fn validate_idempotency_store(
    deps: &ConstructSystemdLifecycleAdapterDeps,
    params: &ConstructSystemdLifecycleAdapterParams,
) -> Result<(), SystemdLifecycleAdapterSetupError> {
    let store_id = params.store_call_params.identifier;
    let Some(registered) = deps.idempotency_store.members.get(&store_id) else {
        return Err(
            SystemdLifecycleAdapterSetupError::UnregisteredIdempotencyStoreMember {
                identifier: store_id,
            },
        );
    };
    if registered.declaration.identifier() != store_id {
        return Err(
            SystemdLifecycleAdapterSetupError::UnregisteredIdempotencyStoreMember {
                identifier: store_id,
            },
        );
    }

    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });
    let required_slots = [
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
            }],
            custody_slots: Vec::new(),
            deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: Vec::new(),
            expected_outcome_form: outcome_form.clone(),
        },
        IdempotencyStoreOperationSlotForms::RenewStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
        },
        IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form,
            observed_fact_kind: None,
        },
        IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 1_u16,
        },
    ];
    let acceptance_params = IdempotencyStoreAcceptanceParams {
        declaration: registered.declaration.clone(),
        plan_params: params.store_call_params.plan_params.clone(),
    };
    for operation_slots in required_slots {
        let input_form = operation_slots.to_input_form();
        accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            acceptance_params.clone(),
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            },
        )
        .map_err(SystemdLifecycleAdapterSetupError::StoreComposition)?;
    }
    Ok(())
}

fn validate_filesystem(
    declaration: &FilesystemDeclaration,
    expected_identifier: filesystem_port::declaration::FilesystemIdentifier,
    deadline_millis: u64,
) -> Result<(), SystemdLifecycleAdapterSetupError> {
    if declaration.identifier() != expected_identifier {
        return Err(
            SystemdLifecycleAdapterSetupError::FilesystemIdentifierMismatch {
                expected: expected_identifier,
                actual: declaration.identifier(),
            },
        );
    }
    if declaration.holder_scope() != FilesystemHolderScope::ServiceLifecycleStore {
        return Err(
            SystemdLifecycleAdapterSetupError::InvalidFilesystemHolderScope {
                expected_scope: FilesystemHolderScope::ServiceLifecycleStore,
                actual_scope: declaration.holder_scope(),
            },
        );
    }
    for op in REQUIRED_FILESYSTEM_OPERATIONS {
        if !declaration.admitted_operations().contains(&op) {
            return Err(
                SystemdLifecycleAdapterSetupError::MissingRequiredFilesystemCapability {
                    operation_kind: op,
                },
            );
        }
    }

    let named_path = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        max_relative_depth: STAGE_TEMPLATE_MAX_RELATIVE_DEPTH,
    };
    let effective_io = STAGE_TEMPLATE_MAX_IO_BYTES.min(declaration.max_supported_io_bytes());
    let effective_deadline = deadline_millis.min(declaration.max_supported_deadline_millis());

    let resumable_finality =
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Resumable,
            compensable_wiring: None,
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
        .map_err(|err| {
            SystemdLifecycleAdapterSetupError::FilesystemComposition(
                filesystem_port::acceptance::FilesystemCompositionRefusal::Declaration(err),
            )
        })?;
    let compensable_wiring =
        CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
            finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
            finalizer_action: CompensableActionKind::RetireProvisionalBackup,
            compensation_scope: IdempotencyScopeKind::SagaCompensation,
            compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
        })
        .map_err(|err| {
            SystemdLifecycleAdapterSetupError::FilesystemComposition(
                filesystem_port::acceptance::FilesystemCompositionRefusal::Declaration(err),
            )
        })?;
    let compensable_finality =
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Compensable,
            compensable_wiring: Some(compensable_wiring),
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
        .map_err(|err| {
            SystemdLifecycleAdapterSetupError::FilesystemComposition(
                filesystem_port::acceptance::FilesystemCompositionRefusal::Declaration(err),
            )
        })?;

    let write_overwrite = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: effective_io,
    })
    .map_err(|err| {
        SystemdLifecycleAdapterSetupError::FilesystemComposition(
            filesystem_port::acceptance::FilesystemCompositionRefusal::Declaration(err),
        )
    })?;
    let write_provisional = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: effective_io,
    })
    .map_err(|err| {
        SystemdLifecycleAdapterSetupError::FilesystemComposition(
            filesystem_port::acceptance::FilesystemCompositionRefusal::Declaration(err),
        )
    })?;

    let stage_templates: [(_, _, _, _, _); 4] = [
        (
            FilesystemOperationKind::ReadCommittedEntry,
            None,
            FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            false,
            IdempotencyScopeKind::StageExecution,
        ),
        (
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            Some(write_overwrite),
            FilesystemEffectDeclaration::Irreversible(resumable_finality),
            true,
            IdempotencyScopeKind::StageExecution,
        ),
        (
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            Some(write_provisional),
            FilesystemEffectDeclaration::Irreversible(compensable_finality),
            true,
            IdempotencyScopeKind::StageExecution,
        ),
        (
            FilesystemOperationKind::RemoveScopedEntry,
            None,
            FilesystemEffectDeclaration::Irreversible(resumable_finality),
            true,
            IdempotencyScopeKind::StageExecution,
        ),
    ];

    for (operation_kind, atomic_write_form, effect_declaration, admits_crash, exec_scope) in
        stage_templates
    {
        let expected_input_forms =
            FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
                target_path_form: named_path,
                principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                atomic_write_form,
                single_use_input_form: None,
                merkle_root_form: None,
            })
            .map_err(|err| {
                SystemdLifecycleAdapterSetupError::FilesystemComposition(
                    filesystem_port::acceptance::FilesystemCompositionRefusal::Declaration(err),
                )
            })?;
        let plan_params =
            FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
                holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                operation_kind,
                expected_input_forms,
                effect_declaration,
                admits_crash_repetition: admits_crash,
                max_io_bytes: effective_io,
                call_deadline_millis: effective_deadline,
            })
            .map_err(|err| {
                SystemdLifecycleAdapterSetupError::FilesystemComposition(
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
                target_path_form: named_path,
                principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                atomic_write_form,
                secret_payload_form: None,
                single_use_input_form: None,
                merkle_root_form: None,
                principal_id_form: None,
                deployment_id_form: None,
                execution_scope_kind: Some(exec_scope),
            },
        )
        .map_err(SystemdLifecycleAdapterSetupError::FilesystemComposition)?;
    }

    Ok(())
}

impl SystemdLifecycleAdapter {
    /// Borrows the validated [`SystemdLifecycleSettings`] governing this adapter.
    #[must_use]
    pub const fn settings(&self) -> &SystemdLifecycleSettings {
        &self.settings
    }

    /// Borrows the settings-narrowed [`SystemdLifecycleDeclaration`] advertised by this adapter.
    #[must_use]
    pub const fn declaration(&self) -> &SystemdLifecycleDeclaration {
        &self.declaration
    }

    /// Consumes this adapter and boxes it as a dynamically dispatchable [`ILifecyclePort`].
    #[must_use]
    pub fn into_boxed_port(self) -> Box<dyn ILifecyclePort> {
        Box::new(self)
    }
}
