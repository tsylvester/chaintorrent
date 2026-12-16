//! Reusable `test-support` builders for [`super::FilesystemOutputFormDescriptor`], [`super::FilesystemStagePlanParams`], [`super::DerivePlanFingerprintParams`], and [`super::FilesystemDeclaration`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, DerivePlanFingerprintParams,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemEffectDeclaration, FilesystemFinalityDeclaration, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlotForms, FilesystemOperationKind,
    FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, PrincipalPermissionFormDescriptor,
};
use super::mock::{
    AtomicWriteFormDescriptorOverrides, DEFAULT_ATOMIC_WRITE_MAX_BYTES,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_HOLDER_SCOPE, FilesystemFinalityDeclarationOverrides,
    build_atomic_write_form_descriptor, build_filesystem_finality_declaration,
    default_path_form_for_scope,
};
use super::mock_slots::{FilesystemInputSlotFormsOverrides, build_filesystem_input_slot_forms};

/// Optional field overrides for [`build_filesystem_stage_plan_params_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`FilesystemOperationKind`].
    pub operation_kind: Option<FilesystemOperationKind>,
    /// Optional replacement [`FilesystemInputSlotForms`].
    pub expected_input_forms: Option<FilesystemInputSlotForms>,
    /// Optional replacement [`FilesystemEffectDeclaration`].
    pub effect_declaration: Option<FilesystemEffectDeclaration>,
    /// Optional replacement `admits_crash_repetition`.
    pub admits_crash_repetition: Option<bool>,
    /// Optional replacement `max_io_bytes`.
    pub max_io_bytes: Option<u64>,
    /// Optional replacement `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid [`FilesystemStagePlanParamsConstructorParams`] with operation- and scope-aligned defaults.
#[must_use]
pub fn build_filesystem_stage_plan_params_constructor_params(
    overrides: FilesystemStagePlanParamsConstructorParamsOverrides,
) -> FilesystemStagePlanParamsConstructorParams {
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(FilesystemOperationKind::AtomicTempThenRenameWrite);
    let default_scope = overrides
        .expected_input_forms
        .map_or(DEFAULT_HOLDER_SCOPE, |forms| {
            forms.target_path_form().holder_scope()
        });
    let holder_scope = overrides.holder_scope.unwrap_or(default_scope);
    let default_effect = if operation_kind.is_irreversible_mutation() {
        let mode = match operation_kind {
            FilesystemOperationKind::AtomicTempThenRenameWrite => {
                FilesystemFinalityMode::Compensable
            }
            FilesystemOperationKind::EnsureScopedDirectory
            | FilesystemOperationKind::FinalizeProvisionalWrite
            | FilesystemOperationKind::CompensateProvisionalWrite
            | FilesystemOperationKind::RemoveScopedEntry
            | FilesystemOperationKind::ReadCommittedEntry => FilesystemFinalityMode::Resumable,
        };
        FilesystemEffectDeclaration::Irreversible(build_filesystem_finality_declaration(
            FilesystemFinalityDeclarationOverrides {
                finality_mode: Some(mode),
                ..Default::default()
            },
        ))
    } else {
        FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        }
    };
    let effect_declaration = overrides.effect_declaration.unwrap_or(default_effect);
    let expected_input_forms =
        overrides
            .expected_input_forms
            .unwrap_or_else(|| match operation_kind {
                FilesystemOperationKind::AtomicTempThenRenameWrite => {
                    let replacement = match effect_declaration.finality() {
                        Some(f) if f.finality_mode() == FilesystemFinalityMode::Compensable => {
                            AtomicTargetReplacementPolicy::ProvisionalBackupSwap
                        }
                        Some(_) | None => AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                    };
                    let write_form =
                        build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
                            holder_scope: Some(holder_scope),
                            replacement_policy: Some(replacement),
                            max_payload_bytes: overrides
                                .max_io_bytes
                                .filter(|&b| (1..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES).contains(&b)),
                            ..Default::default()
                        });
                    build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(default_path_form_for_scope(holder_scope)),
                        principal_permission_form: Some(write_form.target_permission()),
                        atomic_write_form: Some(Some(write_form)),
                        single_use_input_form: Some(write_form.optional_single_use_input()),
                        merkle_root_form: Some(write_form.required_merkle_root_form()),
                    })
                }
                FilesystemOperationKind::EnsureScopedDirectory => {
                    build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(FilesystemPathFormDescriptor::RootDirectory {
                            holder_scope,
                            includes_same_volume_staging_dir: true,
                        }),
                        principal_permission_form: Some(
                            PrincipalPermissionFormDescriptor::DirectoryExclusive,
                        ),
                        atomic_write_form: Some(None),
                        single_use_input_form: Some(None),
                        merkle_root_form: Some(None),
                    })
                }
                FilesystemOperationKind::ReadCommittedEntry
                | FilesystemOperationKind::FinalizeProvisionalWrite
                | FilesystemOperationKind::CompensateProvisionalWrite
                | FilesystemOperationKind::RemoveScopedEntry => {
                    build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(default_path_form_for_scope(holder_scope)),
                        principal_permission_form: Some(
                            PrincipalPermissionFormDescriptor::FileReadWrite,
                        ),
                        atomic_write_form: Some(None),
                        single_use_input_form: Some(None),
                        merkle_root_form: None,
                    })
                }
            });
    let default_io_bytes = expected_input_forms
        .atomic_write_form()
        .map_or(DEFAULT_ATOMIC_WRITE_MAX_BYTES, |w| w.max_payload_bytes());
    FilesystemStagePlanParamsConstructorParams {
        holder_scope,
        operation_kind,
        expected_input_forms,
        effect_declaration,
        admits_crash_repetition: overrides.admits_crash_repetition.unwrap_or(true),
        max_io_bytes: overrides.max_io_bytes.unwrap_or(default_io_bytes),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_filesystem_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemStagePlanParamsOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`FilesystemOperationKind`].
    pub operation_kind: Option<FilesystemOperationKind>,
    /// Optional replacement [`FilesystemInputSlotForms`].
    pub expected_input_forms: Option<FilesystemInputSlotForms>,
    /// Optional replacement [`FilesystemEffectDeclaration`].
    pub effect_declaration: Option<FilesystemEffectDeclaration>,
    /// Optional replacement `admits_crash_repetition`.
    pub admits_crash_repetition: Option<bool>,
    /// Optional replacement `max_io_bytes`.
    pub max_io_bytes: Option<u64>,
    /// Optional replacement `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid [`FilesystemStagePlanParams`] via [`FilesystemStagePlanParams::try_new`].
#[must_use]
pub fn build_filesystem_stage_plan_params(
    overrides: FilesystemStagePlanParamsOverrides,
) -> FilesystemStagePlanParams {
    FilesystemStagePlanParams::try_new(build_filesystem_stage_plan_params_constructor_params(
        FilesystemStagePlanParamsConstructorParamsOverrides {
            holder_scope: overrides.holder_scope,
            operation_kind: overrides.operation_kind,
            expected_input_forms: overrides.expected_input_forms,
            effect_declaration: overrides.effect_declaration,
            admits_crash_repetition: overrides.admits_crash_repetition,
            max_io_bytes: overrides.max_io_bytes,
            call_deadline_millis: overrides.call_deadline_millis,
        },
    ))
    .expect("built FilesystemStagePlanParamsConstructorParams satisfy stage plan invariants")
}

/// Optional field overrides for [`build_filesystem_output_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemOutputFormDescriptorOverrides {
    /// Optional replacement [`FilesystemStagePlanParams`] from which the output form is derived.
    pub plan_params: Option<FilesystemStagePlanParams>,
}

/// Builds a valid [`FilesystemOutputFormDescriptor`] via [`FilesystemOutputFormDescriptor::from_admitted_stage`].
#[must_use]
pub fn build_filesystem_output_form_descriptor(
    overrides: FilesystemOutputFormDescriptorOverrides,
) -> FilesystemOutputFormDescriptor {
    let plan_params = overrides
        .plan_params
        .unwrap_or_else(|| build_filesystem_stage_plan_params(Default::default()));
    FilesystemOutputFormDescriptor::from_admitted_stage(&plan_params)
}

/// Optional field overrides for [`build_derive_plan_fingerprint_params`] (all three borrowed slices taken as handed leading parameters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DerivePlanFingerprintParamsOverrides;

/// Builds a [`DerivePlanFingerprintParams`] borrowing handed `digest_key`, `public_context`, and `secret_digests`.
#[must_use]
pub fn build_derive_plan_fingerprint_params<'a>(
    digest_key: &'a [u8],
    public_context: &'a [u8],
    secret_digests: &'a [KeyedDigest],
    _overrides: DerivePlanFingerprintParamsOverrides,
) -> DerivePlanFingerprintParams<'a> {
    DerivePlanFingerprintParams {
        digest_key,
        public_context,
        secret_digests,
    }
}

/// Optional field overrides for [`build_filesystem_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemDeclarationParamsOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement `admitted_operations`.
    pub admitted_operations: Option<BTreeSet<FilesystemOperationKind>>,
    /// Optional replacement `admitted_path_forms`.
    pub admitted_path_forms: Option<BTreeSet<FilesystemPathFormDescriptor>>,
    /// Optional replacement `admitted_permission_forms`.
    pub admitted_permission_forms: Option<BTreeSet<PrincipalPermissionFormDescriptor>>,
    /// Optional replacement `admitted_atomic_write_forms`.
    pub admitted_atomic_write_forms: Option<BTreeSet<AtomicWriteFormDescriptor>>,
    /// Optional replacement `admitted_single_use_forms`.
    pub admitted_single_use_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
    /// Optional replacement `admitted_finality_declarations`.
    pub admitted_finality_declarations: Option<BTreeSet<FilesystemFinalityDeclaration>>,
    /// Optional replacement `max_supported_io_bytes`.
    pub max_supported_io_bytes: Option<u64>,
    /// Optional replacement `max_supported_deadline_millis`.
    pub max_supported_deadline_millis: Option<u64>,
}

/// Builds a valid [`FilesystemDeclarationParams`] confined to `holder_scope` and admitting default stage plans.
#[must_use]
pub fn build_filesystem_declaration_params(
    overrides: FilesystemDeclarationParamsOverrides,
) -> FilesystemDeclarationParams {
    let holder_scope = overrides.holder_scope.unwrap_or(DEFAULT_HOLDER_SCOPE);
    let admitted_operations = overrides
        .admitted_operations
        .unwrap_or_else(|| FilesystemOperationKind::ALL.into_iter().collect());
    let admitted_path_forms = overrides.admitted_path_forms.unwrap_or_else(|| {
        BTreeSet::from([
            FilesystemPathFormDescriptor::RootDirectory {
                holder_scope,
                includes_same_volume_staging_dir: true,
            },
            default_path_form_for_scope(holder_scope),
        ])
    });
    let admitted_permission_forms = overrides.admitted_permission_forms.unwrap_or_else(|| {
        PrincipalPermissionFormDescriptor::ALL
            .into_iter()
            .filter(|perm| perm.is_admitted_for_holder_scope(holder_scope))
            .collect()
    });
    let max_supported_io_bytes = overrides
        .max_supported_io_bytes
        .unwrap_or(MAX_ATOMIC_WRITE_PAYLOAD_BYTES);
    let default_write_ceiling = DEFAULT_ATOMIC_WRITE_MAX_BYTES
        .min(max_supported_io_bytes)
        .max(1);
    let admitted_atomic_write_forms = overrides.admitted_atomic_write_forms.unwrap_or_else(|| {
        if admitted_operations.contains(&FilesystemOperationKind::AtomicTempThenRenameWrite) {
            BTreeSet::from([
                build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
                    holder_scope: Some(holder_scope),
                    replacement_policy: Some(AtomicTargetReplacementPolicy::ProvisionalBackupSwap),
                    max_payload_bytes: Some(default_write_ceiling),
                    ..Default::default()
                }),
                build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
                    holder_scope: Some(holder_scope),
                    replacement_policy: Some(
                        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                    ),
                    max_payload_bytes: Some(default_write_ceiling),
                    ..Default::default()
                }),
            ])
        } else {
            BTreeSet::new()
        }
    });
    let admitted_single_use_forms = overrides.admitted_single_use_forms.unwrap_or_default();
    let admitted_finality_declarations =
        overrides.admitted_finality_declarations.unwrap_or_else(|| {
            if admitted_operations
                .iter()
                .copied()
                .any(FilesystemOperationKind::is_irreversible_mutation)
            {
                BTreeSet::from([
                    build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
                        finality_mode: Some(FilesystemFinalityMode::Compensable),
                        crash_repetition_policy: Some(
                            FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
                        ),
                        ..Default::default()
                    }),
                    build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
                        finality_mode: Some(FilesystemFinalityMode::Resumable),
                        crash_repetition_policy: Some(
                            FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
                        ),
                        ..Default::default()
                    }),
                    build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
                        finality_mode: Some(FilesystemFinalityMode::Resumable),
                        crash_repetition_policy: Some(
                            FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
                        ),
                        ..Default::default()
                    }),
                ])
            } else {
                BTreeSet::new()
            }
        });
    FilesystemDeclarationParams {
        identifier: overrides.identifier.unwrap_or(FilesystemIdentifier::Os),
        holder_scope,
        admitted_operations,
        admitted_path_forms,
        admitted_permission_forms,
        admitted_atomic_write_forms,
        admitted_single_use_forms,
        admitted_finality_declarations,
        max_supported_io_bytes,
        max_supported_deadline_millis: overrides
            .max_supported_deadline_millis
            .unwrap_or(MAX_FILESYSTEM_CALL_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_filesystem_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemDeclarationOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement `admitted_operations`.
    pub admitted_operations: Option<BTreeSet<FilesystemOperationKind>>,
    /// Optional replacement `admitted_path_forms`.
    pub admitted_path_forms: Option<BTreeSet<FilesystemPathFormDescriptor>>,
    /// Optional replacement `admitted_permission_forms`.
    pub admitted_permission_forms: Option<BTreeSet<PrincipalPermissionFormDescriptor>>,
    /// Optional replacement `admitted_atomic_write_forms`.
    pub admitted_atomic_write_forms: Option<BTreeSet<AtomicWriteFormDescriptor>>,
    /// Optional replacement `admitted_single_use_forms`.
    pub admitted_single_use_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
    /// Optional replacement `admitted_finality_declarations`.
    pub admitted_finality_declarations: Option<BTreeSet<FilesystemFinalityDeclaration>>,
    /// Optional replacement `max_supported_io_bytes`.
    pub max_supported_io_bytes: Option<u64>,
    /// Optional replacement `max_supported_deadline_millis`.
    pub max_supported_deadline_millis: Option<u64>,
}

/// Builds a valid [`FilesystemDeclaration`] via [`FilesystemDeclaration::try_new`].
#[must_use]
pub fn build_filesystem_declaration(
    overrides: FilesystemDeclarationOverrides,
) -> FilesystemDeclaration {
    FilesystemDeclaration::try_new(build_filesystem_declaration_params(
        FilesystemDeclarationParamsOverrides {
            identifier: overrides.identifier,
            holder_scope: overrides.holder_scope,
            admitted_operations: overrides.admitted_operations,
            admitted_path_forms: overrides.admitted_path_forms,
            admitted_permission_forms: overrides.admitted_permission_forms,
            admitted_atomic_write_forms: overrides.admitted_atomic_write_forms,
            admitted_single_use_forms: overrides.admitted_single_use_forms,
            admitted_finality_declarations: overrides.admitted_finality_declarations,
            max_supported_io_bytes: overrides.max_supported_io_bytes,
            max_supported_deadline_millis: overrides.max_supported_deadline_millis,
        },
    ))
    .expect("built FilesystemDeclarationParams satisfy single-scope declaration invariants")
}
