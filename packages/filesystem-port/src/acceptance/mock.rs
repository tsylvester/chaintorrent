//! Reusable `test-support` builders (`*Overrides` and `build_*`) and standalone function mock [`mock_accept_filesystem_stage`] for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleObjectRole, MerkleRootForm};

use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemDeclaration, FilesystemEffectDeclaration,
    FilesystemFinalityMode, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemPathFormDescriptor, FilesystemPathFormKind,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
    FilesystemStagePlanParamsOverrides, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
    build_filesystem_output_form_descriptor, build_filesystem_stage_plan_params,
};

use super::interface::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, AcceptFilesystemStagePayload,
    AcceptFilesystemStageReturn,
};

/// Optional field overrides for [`build_accept_filesystem_stage_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptFilesystemStageDepsOverrides;

/// Builds a valid [`AcceptFilesystemStageDeps`] instance.
#[must_use]
pub const fn build_accept_filesystem_stage_deps(
    _overrides: AcceptFilesystemStageDepsOverrides,
) -> AcceptFilesystemStageDeps {
    AcceptFilesystemStageDeps
}

const DEFAULT_STAGE_IO_BYTES: u64 = 65_536;
const DEFAULT_STAGE_DEADLINE_MILLIS: u64 = 5_000;

const fn aligned_merkle_for_non_write_path(
    path_form: FilesystemPathFormDescriptor,
) -> Option<MerkleRootForm> {
    match path_form {
        FilesystemPathFormDescriptor::ContentAddressedMerkle {
            object_role,
            commitment_scheme,
            ..
        } => match object_role {
            MerkleObjectRole::Plaintext => Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            MerkleObjectRole::Ciphertext => Some(MerkleRootForm::Ciphertext {
                scheme_id: commitment_scheme,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            MerkleObjectRole::Sidecar => Some(MerkleRootForm::Sidecar {
                scheme_id: commitment_scheme,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            MerkleObjectRole::ClaimSet => Some(MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
        },
        FilesystemPathFormDescriptor::RootDirectory { .. }
        | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
        | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => None,
    }
}

const fn is_path_kind_compatible_with_operation(
    operation_kind: FilesystemOperationKind,
    path_form_kind: FilesystemPathFormKind,
) -> bool {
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
        ) => false,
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
        ) => true,
    }
}

const fn is_saga_leg_operation(operation_kind: FilesystemOperationKind) -> bool {
    match operation_kind {
        FilesystemOperationKind::FinalizeProvisionalWrite
        | FilesystemOperationKind::CompensateProvisionalWrite => true,
        FilesystemOperationKind::EnsureScopedDirectory
        | FilesystemOperationKind::ReadCommittedEntry
        | FilesystemOperationKind::AtomicTempThenRenameWrite
        | FilesystemOperationKind::RemoveScopedEntry => false,
    }
}

fn is_plan_admitted_by_declaration(
    declaration: &FilesystemDeclaration,
    plan: &FilesystemStagePlanParams,
) -> bool {
    let slots = plan.expected_input_forms();
    plan.holder_scope() == declaration.holder_scope()
        && declaration
            .admitted_operations()
            .contains(&plan.operation_kind())
        && plan.max_io_bytes() <= declaration.max_supported_io_bytes()
        && plan.call_deadline_millis() <= declaration.max_supported_deadline_millis()
        && is_path_kind_compatible_with_operation(
            plan.operation_kind(),
            slots.target_path_form().kind(),
        )
        && (plan.operation_kind() != FilesystemOperationKind::EnsureScopedDirectory
            || slots.principal_permission_form().is_directory_posture())
        && declaration
            .admitted_path_forms()
            .contains(&slots.target_path_form())
        && declaration
            .admitted_permission_forms()
            .contains(&slots.principal_permission_form())
        && slots
            .atomic_write_form()
            .is_none_or(|w| declaration.admitted_atomic_write_forms().contains(&w))
        && slots
            .single_use_input_form()
            .is_none_or(|su| declaration.admitted_single_use_forms().contains(&su))
        && plan.effect_declaration().finality().is_none_or(|f| {
            declaration.admitted_finality_declarations().contains(&f)
                && !(is_saga_leg_operation(plan.operation_kind())
                    && f.finality_mode() == FilesystemFinalityMode::Compensable)
        })
}

fn aligned_plan_params_for_declaration(
    declaration: &FilesystemDeclaration,
) -> FilesystemStagePlanParams {
    let holder_scope = declaration.holder_scope();
    let preferred_op = if declaration
        .admitted_operations()
        .contains(&FilesystemOperationKind::AtomicTempThenRenameWrite)
    {
        FilesystemOperationKind::AtomicTempThenRenameWrite
    } else {
        declaration
            .admitted_operations()
            .iter()
            .next()
            .copied()
            .unwrap_or(FilesystemOperationKind::ReadCommittedEntry)
    };
    let io_bytes = DEFAULT_STAGE_IO_BYTES.min(declaration.max_supported_io_bytes());
    let deadline_millis =
        DEFAULT_STAGE_DEADLINE_MILLIS.min(declaration.max_supported_deadline_millis());
    let base = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(holder_scope),
        operation_kind: Some(preferred_op),
        max_io_bytes: Some(io_bytes),
        call_deadline_millis: Some(deadline_millis),
        ..Default::default()
    });
    if is_plan_admitted_by_declaration(declaration, &base) {
        return base;
    }

    for &operation_kind in declaration.admitted_operations() {
        for &path_form in declaration.admitted_path_forms() {
            if !is_path_kind_compatible_with_operation(operation_kind, path_form.kind()) {
                continue;
            }
            for &perm_form in declaration.admitted_permission_forms() {
                if operation_kind == FilesystemOperationKind::EnsureScopedDirectory
                    && !perm_form.is_directory_posture()
                {
                    continue;
                }
                if operation_kind == FilesystemOperationKind::AtomicTempThenRenameWrite {
                    for &write_form in declaration.admitted_atomic_write_forms() {
                        if write_form.optional_single_use_input().is_some_and(|su| {
                            !declaration.admitted_single_use_forms().contains(&su)
                        }) {
                            continue;
                        }
                        let Ok(slots) =
                            FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
                                target_path_form: path_form,
                                principal_permission_form: perm_form,
                                atomic_write_form: Some(write_form),
                                single_use_input_form: write_form.optional_single_use_input(),
                                merkle_root_form: write_form.required_merkle_root_form(),
                            })
                        else {
                            continue;
                        };
                        for &finality in declaration.admitted_finality_declarations() {
                            if let Ok(plan) = FilesystemStagePlanParams::try_new(
                                FilesystemStagePlanParamsConstructorParams {
                                    holder_scope,
                                    operation_kind,
                                    expected_input_forms: slots,
                                    effect_declaration: FilesystemEffectDeclaration::Irreversible(
                                        finality,
                                    ),
                                    admits_crash_repetition: true,
                                    max_io_bytes: write_form.max_payload_bytes(),
                                    call_deadline_millis: deadline_millis,
                                },
                            ) {
                                return plan;
                            }
                        }
                    }
                } else {
                    let Ok(slots) =
                        FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
                            target_path_form: path_form,
                            principal_permission_form: perm_form,
                            atomic_write_form: None,
                            single_use_input_form: None,
                            merkle_root_form: aligned_merkle_for_non_write_path(path_form),
                        })
                    else {
                        continue;
                    };
                    if operation_kind.is_irreversible_mutation() {
                        for &finality in declaration.admitted_finality_declarations() {
                            if is_saga_leg_operation(operation_kind)
                                && finality.finality_mode() == FilesystemFinalityMode::Compensable
                            {
                                continue;
                            }
                            if let Ok(plan) = FilesystemStagePlanParams::try_new(
                                FilesystemStagePlanParamsConstructorParams {
                                    holder_scope,
                                    operation_kind,
                                    expected_input_forms: slots,
                                    effect_declaration: FilesystemEffectDeclaration::Irreversible(
                                        finality,
                                    ),
                                    admits_crash_repetition: true,
                                    max_io_bytes: io_bytes,
                                    call_deadline_millis: deadline_millis,
                                },
                            ) {
                                return plan;
                            }
                        }
                    } else if let Ok(plan) = FilesystemStagePlanParams::try_new(
                        FilesystemStagePlanParamsConstructorParams {
                            holder_scope,
                            operation_kind,
                            expected_input_forms: slots,
                            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                                can_refuse_after_admission: true,
                            },
                            admits_crash_repetition: true,
                            max_io_bytes: io_bytes,
                            call_deadline_millis: deadline_millis,
                        },
                    ) {
                        return plan;
                    }
                }
            }
        }
    }
    base
}

/// Optional field overrides for [`build_accept_filesystem_stage_params`] (handed `declaration` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptFilesystemStageParamsOverrides {
    /// Optional replacement [`FilesystemStagePlanParams`].
    pub plan_params: Option<FilesystemStagePlanParams>,
}

/// Builds a valid [`AcceptFilesystemStageParams`] borrowing the handed [`FilesystemDeclaration`] and aligning default stage plan parameters with it.
#[must_use]
pub fn build_accept_filesystem_stage_params<'a>(
    declaration: &'a FilesystemDeclaration,
    overrides: AcceptFilesystemStageParamsOverrides,
) -> AcceptFilesystemStageParams<'a> {
    AcceptFilesystemStageParams {
        declaration,
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| aligned_plan_params_for_declaration(declaration)),
    }
}

/// Optional field overrides for [`build_accept_filesystem_stage_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptFilesystemStagePayloadOverrides {
    /// Optional replacement `target_path_form`.
    pub target_path_form: Option<FilesystemPathFormDescriptor>,
    /// Optional replacement `principal_permission_form`.
    pub principal_permission_form: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `atomic_write_form`.
    pub atomic_write_form: Option<Option<AtomicWriteFormDescriptor>>,
    /// Optional replacement `secret_payload_form`.
    pub secret_payload_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement `single_use_input_form`.
    pub single_use_input_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `merkle_root_form`.
    pub merkle_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional replacement `deployment_id_form`.
    pub deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement `execution_scope_kind`.
    pub execution_scope_kind: Option<Option<IdempotencyScopeKind>>,
}

/// Builds a valid [`AcceptFilesystemStagePayload`] matching the default [`FilesystemStagePlanParams`] and applying per-field overrides.
#[must_use]
pub fn build_accept_filesystem_stage_payload(
    overrides: AcceptFilesystemStagePayloadOverrides,
) -> AcceptFilesystemStagePayload {
    let default_slots =
        build_filesystem_stage_plan_params(Default::default()).expected_input_forms();
    let target_path_form = overrides
        .target_path_form
        .unwrap_or_else(|| default_slots.target_path_form());
    let atomic_write_form = overrides
        .atomic_write_form
        .unwrap_or_else(|| default_slots.atomic_write_form());
    let principal_permission_form = overrides.principal_permission_form.unwrap_or_else(|| {
        if overrides.atomic_write_form.is_some() {
            match (target_path_form, atomic_write_form) {
                (FilesystemPathFormDescriptor::RootDirectory { .. }, Some(_) | None) => {
                    PrincipalPermissionFormDescriptor::DirectoryExclusive
                }
                (
                    FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                    | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                    | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
                    | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. },
                    Some(write_form),
                ) => write_form.target_permission(),
                (
                    FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                    | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                    | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
                    | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. },
                    None,
                ) => default_slots.principal_permission_form(),
            }
        } else {
            default_slots.principal_permission_form()
        }
    });
    let secret_payload_form =
        overrides
            .secret_payload_form
            .unwrap_or_else(|| match atomic_write_form {
                Some(write_form) => match write_form.payload_persistence() {
                    PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => {
                        Some(secret_form)
                    }
                    PayloadPersistenceClass::PublicOrAtRestCiphertext => None,
                },
                None => None,
            });
    let single_use_input_form = overrides.single_use_input_form.unwrap_or_else(|| {
        if overrides.atomic_write_form.is_some() {
            atomic_write_form.and_then(|w| w.optional_single_use_input())
        } else {
            default_slots.single_use_input_form()
        }
    });
    let merkle_root_form = overrides.merkle_root_form.unwrap_or_else(|| {
        if overrides.atomic_write_form.is_some() {
            match atomic_write_form {
                Some(write_form) => write_form.required_merkle_root_form(),
                None => aligned_merkle_for_non_write_path(target_path_form),
            }
        } else {
            default_slots.merkle_root_form()
        }
    });
    let principal_id_form = overrides
        .principal_id_form
        .unwrap_or(match target_path_form {
            FilesystemPathFormDescriptor::IdentityPartitioned { principal_form, .. } => {
                Some(principal_form)
            }
            FilesystemPathFormDescriptor::RootDirectory { .. }
            | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
            | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
            | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => None,
        });
    let deployment_id_form = overrides
        .deployment_id_form
        .unwrap_or(match target_path_form {
            FilesystemPathFormDescriptor::IdentityPartitioned {
                optional_deployment_form,
                ..
            } => optional_deployment_form,
            FilesystemPathFormDescriptor::RootDirectory { .. }
            | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
            | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
            | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => None,
        });
    let execution_scope_kind = overrides.execution_scope_kind.unwrap_or(None);

    AcceptFilesystemStagePayload {
        target_path_form,
        principal_permission_form,
        atomic_write_form,
        secret_payload_form,
        single_use_input_form,
        merkle_root_form,
        principal_id_form,
        deployment_id_form,
        execution_scope_kind,
    }
}

/// Standalone function mock matching [`super::AcceptFilesystemStageFn`] with zero extra parameters.
pub fn mock_accept_filesystem_stage(
    _deps: &AcceptFilesystemStageDeps,
    _params: AcceptFilesystemStageParams<'_>,
    _payload: AcceptFilesystemStagePayload,
) -> AcceptFilesystemStageReturn {
    Ok(build_filesystem_output_form_descriptor(Default::default()))
}
