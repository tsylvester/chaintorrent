//! Deterministic family acceptance implementation [`accept_filesystem_stage`] for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;

use crate::declaration::{
    FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration, FilesystemFinalityMode,
    FilesystemInputSlot, FilesystemOperationKind, FilesystemOutputFormDescriptor,
    FilesystemPathFormDescriptor, FilesystemPathFormKind, PayloadPersistenceClass,
};

use super::interface::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, AcceptFilesystemStagePayload,
    AcceptFilesystemStageReturn, FilesystemCompositionRefusal,
};

/// Validates least-authority holder-scope confinement (`SI-05`), operation and ceiling admission, path-to-operation and directory-permission postures (`SI-05`, `PR-04`), finality and crash-repetition rules, memory-only secret exclusion, and cross-slot descriptor agreement prior to receipt decoding or single-use commitment.
///
/// # Examples
///
/// ```
/// // Covers: SI-05, PR-04, BRANCH-ACCEPT-STAGE-ADMITTED
/// // Contract: accept_filesystem_stage admits a PlaintextCasStore CtMerkle512_4kV1 atomic write stage whose member declaration, plan parameters, and received slot descriptors agree.
/// // Arrange: construct a PlaintextCasStore FilesystemDeclaration, matching FilesystemStagePlanParams, and aligned AcceptFilesystemStagePayload.
/// // Act: evaluate accept_filesystem_stage.
/// // Assert: returns Ok(FilesystemOutputFormDescriptor) recording PlaintextCasStore, ContentAddressedMerkle, ImmutableReadOnlyFile, and TargetPath/PrincipalPermission/AtomicWritePayload/MerkleCommitmentRoot inheritance slots.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use filesystem_port::acceptance::{
///     AcceptFilesystemStageDeps, AcceptFilesystemStageParams, AcceptFilesystemStagePayload,
///     accept_filesystem_stage,
/// };
/// use filesystem_port::declaration::{
///     AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
///     ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemDeclaration,
///     FilesystemDeclarationParams, FilesystemEffectDeclaration, FilesystemFinalityDeclaration,
///     FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
///     FilesystemIdentifier, FilesystemInputSlot, FilesystemInputSlotForms,
///     FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
///     FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
///     PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
/// };
///
/// // Arrange
/// let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     object_role: MerkleObjectRole::Plaintext,
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     sharding_layout: ContentShardingLayout::TwoPrefixLevels,
/// }
/// .validate()?;
/// let merkle_form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
///     replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
///     payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
///     optional_single_use_input: None,
///     required_merkle_root_form: Some(merkle_form),
///     settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
///     max_payload_bytes: 65_536,
/// })?;
/// let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
///     finality_mode: FilesystemFinalityMode::Resumable,
///     compensable_wiring: None,
///     crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     can_refuse_after_admission: true,
///     refusal_can_follow_effect: false,
/// })?;
/// let declaration = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     admitted_operations: BTreeSet::from([FilesystemOperationKind::AtomicTempThenRenameWrite]),
///     admitted_path_forms: BTreeSet::from([path_form]),
///     admitted_permission_forms: BTreeSet::from([
///         PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
///     ]),
///     admitted_atomic_write_forms: BTreeSet::from([write_form]),
///     admitted_single_use_forms: BTreeSet::new(),
///     admitted_finality_declarations: BTreeSet::from([finality]),
///     max_supported_io_bytes: 1_048_576,
///     max_supported_deadline_millis: 30_000,
/// })?;
/// let input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
///     target_path_form: path_form,
///     principal_permission_form: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
///     atomic_write_form: Some(write_form),
///     single_use_input_form: None,
///     merkle_root_form: Some(merkle_form),
/// })?;
/// let plan_params = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
///     expected_input_forms: input_forms,
///     effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
///     admits_crash_repetition: true,
///     max_io_bytes: 65_536,
///     call_deadline_millis: 5_000,
/// })?;
///
/// // Act
/// let output = accept_filesystem_stage(
///     &AcceptFilesystemStageDeps,
///     AcceptFilesystemStageParams {
///         declaration: &declaration,
///         plan_params,
///     },
///     AcceptFilesystemStagePayload {
///         target_path_form: path_form,
///         principal_permission_form: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
///         atomic_write_form: Some(write_form),
///         secret_payload_form: None,
///         single_use_input_form: None,
///         merkle_root_form: Some(merkle_form),
///         principal_id_form: None,
///         deployment_id_form: None,
///         execution_scope_kind: Some(IdempotencyScopeKind::StageExecution),
///     },
/// )?;
///
/// // Assert
/// assert_eq!(output.holder_scope(), FilesystemHolderScope::PlaintextCasStore);
/// assert_eq!(output.committed_path_form(), path_form);
/// assert_eq!(
///     output.applied_permission_form(),
///     PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
/// );
/// assert_eq!(output.path_inherited_from(), FilesystemInputSlot::TargetPath);
/// assert_eq!(
///     output.permission_inherited_from(),
///     FilesystemInputSlot::PrincipalPermission
/// );
/// assert_eq!(
///     output.payload_bounds_inherited_from(),
///     Some(FilesystemInputSlot::AtomicWritePayload)
/// );
/// assert_eq!(
///     output.merkle_root_inherited_from(),
///     Some(FilesystemInputSlot::MerkleCommitmentRoot)
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_filesystem_stage(
    deps: &AcceptFilesystemStageDeps,
    params: AcceptFilesystemStageParams<'_>,
    payload: AcceptFilesystemStagePayload,
) -> AcceptFilesystemStageReturn {
    let declared_scope = params.declaration.holder_scope();
    let requested_scope = params.plan_params.holder_scope();
    if requested_scope != declared_scope {
        return Err(FilesystemCompositionRefusal::HolderScopeMismatch {
            declared_scope,
            requested_scope,
        });
    }

    let operation_kind = params.plan_params.operation_kind();
    if !params
        .declaration
        .admitted_operations()
        .contains(&operation_kind)
    {
        return Err(FilesystemCompositionRefusal::OperationNotAdmitted {
            member: params.declaration.identifier(),
            holder_scope: declared_scope,
            requested_operation: operation_kind,
        });
    }

    let requested_max_io_bytes = params.plan_params.max_io_bytes();
    let member_max_supported_io_bytes = params.declaration.max_supported_io_bytes();
    if requested_max_io_bytes > member_max_supported_io_bytes {
        return Err(FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
            requested_max_io_bytes,
            member_max_supported_io_bytes,
        });
    }

    let requested_deadline_millis = params.plan_params.call_deadline_millis();
    let member_max_supported_deadline_millis = params.declaration.max_supported_deadline_millis();
    if requested_deadline_millis > member_max_supported_deadline_millis {
        return Err(FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
            requested_deadline_millis,
            member_max_supported_deadline_millis,
        });
    }

    let expected_slots = params.plan_params.expected_input_forms();
    let expected_path_form = expected_slots.target_path_form();
    let path_form_kind = expected_path_form.kind();
    match (operation_kind, path_form_kind) {
        (
            FilesystemOperationKind::EnsureScopedDirectory
            | FilesystemOperationKind::ReadCommittedEntry
            | FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemPathFormKind::SameVolumeStagingTemp,
        )
        | (
            FilesystemOperationKind::FinalizeProvisionalWrite
            | FilesystemOperationKind::CompensateProvisionalWrite
            | FilesystemOperationKind::RemoveScopedEntry,
            FilesystemPathFormKind::RootDirectory,
        ) => {
            return Err(
                FilesystemCompositionRefusal::IncompatiblePathFormForOperation {
                    operation_kind,
                    path_form_kind,
                },
            );
        }
        (
            FilesystemOperationKind::EnsureScopedDirectory
            | FilesystemOperationKind::ReadCommittedEntry
            | FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemPathFormKind::RootDirectory
            | FilesystemPathFormKind::NamedRelativeEntry
            | FilesystemPathFormKind::IdentityPartitioned
            | FilesystemPathFormKind::ContentAddressedMerkle,
        )
        | (
            FilesystemOperationKind::FinalizeProvisionalWrite
            | FilesystemOperationKind::CompensateProvisionalWrite
            | FilesystemOperationKind::RemoveScopedEntry,
            FilesystemPathFormKind::NamedRelativeEntry
            | FilesystemPathFormKind::IdentityPartitioned
            | FilesystemPathFormKind::ContentAddressedMerkle
            | FilesystemPathFormKind::SameVolumeStagingTemp,
        ) => {}
    }

    let expected_permission_form = expected_slots.principal_permission_form();
    if operation_kind == FilesystemOperationKind::EnsureScopedDirectory
        && !expected_permission_form.is_directory_posture()
    {
        return Err(
            FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission {
                actual_permission: expected_permission_form,
            },
        );
    }

    if !params
        .declaration
        .admitted_path_forms()
        .contains(&expected_path_form)
    {
        return Err(FilesystemCompositionRefusal::PathFormNotAdmitted {
            target_path_form: expected_path_form,
        });
    }

    if !params
        .declaration
        .admitted_permission_forms()
        .contains(&expected_permission_form)
    {
        return Err(FilesystemCompositionRefusal::PermissionFormNotAdmitted {
            permission_form: expected_permission_form,
        });
    }

    let expected_atomic_write_form = expected_slots.atomic_write_form();
    if let Some(write_form) = expected_atomic_write_form
        && !params
            .declaration
            .admitted_atomic_write_forms()
            .contains(&write_form)
    {
        return Err(FilesystemCompositionRefusal::AtomicWriteFormNotAdmitted {
            atomic_write_form: write_form,
        });
    }

    let expected_single_use_form = expected_slots.single_use_input_form();
    if let Some(single_use_form) = expected_single_use_form
        && !params
            .declaration
            .admitted_single_use_forms()
            .contains(&single_use_form)
    {
        return Err(FilesystemCompositionRefusal::SingleUseFormNotAdmitted { single_use_form });
    }

    match params.plan_params.effect_declaration() {
        FilesystemEffectDeclaration::ReadOnly { .. } => {}
        FilesystemEffectDeclaration::Irreversible(finality) => {
            if !params
                .declaration
                .admitted_finality_declarations()
                .contains(&finality)
            {
                return Err(FilesystemCompositionRefusal::FinalityNotAdmitted { finality });
            }
            match (operation_kind, finality.finality_mode()) {
                (
                    FilesystemOperationKind::FinalizeProvisionalWrite
                    | FilesystemOperationKind::CompensateProvisionalWrite,
                    FilesystemFinalityMode::Compensable,
                ) => {
                    return Err(
                        FilesystemCompositionRefusal::NestedCompensableFinalityOnSagaLeg {
                            operation_kind,
                        },
                    );
                }
                (
                    FilesystemOperationKind::FinalizeProvisionalWrite
                    | FilesystemOperationKind::CompensateProvisionalWrite,
                    FilesystemFinalityMode::Resumable,
                )
                | (
                    FilesystemOperationKind::EnsureScopedDirectory
                    | FilesystemOperationKind::ReadCommittedEntry
                    | FilesystemOperationKind::AtomicTempThenRenameWrite
                    | FilesystemOperationKind::RemoveScopedEntry,
                    FilesystemFinalityMode::Compensable | FilesystemFinalityMode::Resumable,
                ) => {}
            }
            match finality.crash_repetition_policy() {
                FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey => {}
                FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence => {
                    if !params.plan_params.admits_crash_repetition() {
                        return Err(FilesystemCompositionRefusal::CrashRepetitionNotAdmitted {
                            operation_kind,
                            policy: finality.crash_repetition_policy(),
                        });
                    }
                }
            }
        }
    }

    let validated_target_path_form = payload
        .target_path_form
        .validate()
        .map_err(FilesystemCompositionRefusal::Declaration)?;

    if validated_target_path_form != expected_path_form {
        return Err(FilesystemCompositionRefusal::TargetPathFormMismatch {
            expected: expected_path_form,
            received: validated_target_path_form,
        });
    }

    let expected_principal_id_form = match validated_target_path_form {
        FilesystemPathFormDescriptor::IdentityPartitioned { principal_form, .. } => {
            Some(principal_form)
        }
        FilesystemPathFormDescriptor::RootDirectory { .. }
        | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
        | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => None,
    };
    if payload.principal_id_form != expected_principal_id_form {
        return Err(FilesystemCompositionRefusal::PrincipalIdFormMismatch {
            expected: expected_principal_id_form,
            received: payload.principal_id_form,
        });
    }

    let expected_deployment_id_form = match validated_target_path_form {
        FilesystemPathFormDescriptor::IdentityPartitioned {
            optional_deployment_form,
            ..
        } => optional_deployment_form,
        FilesystemPathFormDescriptor::RootDirectory { .. }
        | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
        | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => None,
    };
    if payload.deployment_id_form != expected_deployment_id_form {
        return Err(FilesystemCompositionRefusal::DeploymentIdFormMismatch {
            expected: expected_deployment_id_form,
            received: payload.deployment_id_form,
        });
    }

    if payload.principal_permission_form != expected_permission_form {
        return Err(
            FilesystemCompositionRefusal::PrincipalPermissionFormMismatch {
                expected: expected_permission_form,
                received: payload.principal_permission_form,
            },
        );
    }

    if let Some(secret_form) = payload.secret_payload_form {
        match secret_form.custody_class() {
            SecretCustodyClass::MemoryOnly => {
                return Err(FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
                    slot: FilesystemInputSlot::AtomicWritePayload,
                    material_kind: secret_form.material_kind(),
                });
            }
            SecretCustodyClass::CustodyProtected => {}
        }
    }
    if let Some(single_use_form) = payload.single_use_input_form
        && single_use_form.custody_class() == Some(SecretCustodyClass::MemoryOnly)
        && let Some(material_kind) = single_use_form.material_kind()
    {
        return Err(FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
            slot: FilesystemInputSlot::SingleUseToken,
            material_kind,
        });
    }

    if payload.atomic_write_form != expected_atomic_write_form {
        return Err(FilesystemCompositionRefusal::AtomicWriteFormMismatch {
            expected: expected_atomic_write_form,
            received: payload.atomic_write_form,
        });
    }

    let expected_secret_payload_form = match expected_atomic_write_form {
        Some(write_form) => match write_form.payload_persistence() {
            PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => Some(secret_form),
            PayloadPersistenceClass::PublicOrAtRestCiphertext => None,
        },
        None => None,
    };
    if payload.secret_payload_form != expected_secret_payload_form {
        return Err(FilesystemCompositionRefusal::SecretPayloadFormMismatch {
            expected: expected_secret_payload_form,
            received: payload.secret_payload_form,
        });
    }

    if payload.single_use_input_form != expected_single_use_form {
        return Err(FilesystemCompositionRefusal::SingleUseFormMismatch {
            expected: expected_single_use_form,
            received: payload.single_use_input_form,
        });
    }

    if let (Some(deployment_form), Some(single_use_form)) =
        (payload.deployment_id_form, payload.single_use_input_form)
        && single_use_form.public_material_kind() == Some(PublicSingleUseMaterialKind::DeploymentId)
        && deployment_form.single_use_form_descriptor() != single_use_form
    {
        return Err(
            FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement {
                deployment_form,
                single_use_form,
            },
        );
    }

    let expected_merkle_root_form = expected_slots.merkle_root_form();
    if payload.merkle_root_form != expected_merkle_root_form {
        return Err(FilesystemCompositionRefusal::MerkleRootFormMismatch {
            expected: expected_merkle_root_form,
            received: payload.merkle_root_form,
        });
    }

    if let Some(execution_scope) = payload.execution_scope_kind {
        let scope_valid = match (operation_kind, execution_scope) {
            (
                FilesystemOperationKind::EnsureScopedDirectory
                | FilesystemOperationKind::ReadCommittedEntry
                | FilesystemOperationKind::AtomicTempThenRenameWrite
                | FilesystemOperationKind::FinalizeProvisionalWrite
                | FilesystemOperationKind::CompensateProvisionalWrite
                | FilesystemOperationKind::RemoveScopedEntry,
                IdempotencyScopeKind::SagaRun,
            )
            | (
                FilesystemOperationKind::FinalizeProvisionalWrite,
                IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaCompensation,
            )
            | (
                FilesystemOperationKind::CompensateProvisionalWrite,
                IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaFinalizer,
            )
            | (
                FilesystemOperationKind::EnsureScopedDirectory
                | FilesystemOperationKind::ReadCommittedEntry
                | FilesystemOperationKind::AtomicTempThenRenameWrite
                | FilesystemOperationKind::RemoveScopedEntry,
                IdempotencyScopeKind::SagaFinalizer | IdempotencyScopeKind::SagaCompensation,
            ) => false,
            (
                FilesystemOperationKind::FinalizeProvisionalWrite,
                IdempotencyScopeKind::SagaFinalizer,
            )
            | (
                FilesystemOperationKind::CompensateProvisionalWrite,
                IdempotencyScopeKind::SagaCompensation,
            )
            | (
                FilesystemOperationKind::EnsureScopedDirectory
                | FilesystemOperationKind::ReadCommittedEntry
                | FilesystemOperationKind::AtomicTempThenRenameWrite
                | FilesystemOperationKind::RemoveScopedEntry,
                IdempotencyScopeKind::StageExecution | IdempotencyScopeKind::InnerFamilyCall,
            ) => true,
        };
        if !scope_valid {
            return Err(
                FilesystemCompositionRefusal::InvalidExecutionScopeForOperation {
                    operation_kind,
                    execution_scope,
                },
            );
        }
        match validated_target_path_form {
            FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                scope_kind: path_scope,
                ..
            } => {
                if path_scope != execution_scope {
                    return Err(FilesystemCompositionRefusal::StagingTempScopeMismatch {
                        path_scope,
                        execution_scope,
                    });
                }
            }
            FilesystemPathFormDescriptor::RootDirectory { .. }
            | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
            | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
            | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. } => {}
        }
    }

    let AcceptFilesystemStageDeps = *deps;
    Ok(FilesystemOutputFormDescriptor::from_admitted_stage(
        &params.plan_params,
    ))
}
