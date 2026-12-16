//! Computed stage output form inheritance projection and single-scope [`super::FilesystemDeclaration`] validation for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::{
    AtomicWriteFormDescriptor, FilesystemDeclaration, FilesystemDeclarationError,
    FilesystemDeclarationParams, FilesystemDeclarationReturn, FilesystemEffectDeclaration,
    FilesystemFinalityDeclaration, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemInputSlot, FilesystemOperationKind, FilesystemOutputFormDescriptor,
    FilesystemPathFormDescriptor, FilesystemStagePlanParams, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_DECLARED_ATOMIC_WRITE_FORMS, MAX_DECLARED_FILESYSTEM_PATH_FORMS,
    MAX_DECLARED_FINALITY_MODES, MAX_DECLARED_SINGLE_USE_FORMS,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, PrincipalPermissionFormDescriptor,
};

impl FilesystemOutputFormDescriptor {
    /// Projects deterministic stage output forms and [`FilesystemInputSlot`] inheritance provenance from validated `&FilesystemStagePlanParams`.
    #[must_use]
    pub const fn from_admitted_stage(plan_params: &FilesystemStagePlanParams) -> Self {
        let slots = plan_params.expected_input_forms();
        Self {
            operation_kind: plan_params.operation_kind(),
            holder_scope: plan_params.holder_scope(),
            committed_path_form: slots.target_path_form(),
            applied_permission_form: slots.principal_permission_form(),
            max_output_bytes: plan_params.max_io_bytes(),
            verified_merkle_root_form: slots.merkle_root_form(),
            effect_declaration: plan_params.effect_declaration(),
            path_inherited_from: FilesystemInputSlot::TargetPath,
            permission_inherited_from: FilesystemInputSlot::PrincipalPermission,
            payload_bounds_inherited_from: if slots.atomic_write_form().is_some() {
                Some(FilesystemInputSlot::AtomicWritePayload)
            } else {
                None
            },
            single_use_custody_inherited_from: if slots.single_use_input_form().is_some() {
                Some(FilesystemInputSlot::SingleUseToken)
            } else {
                None
            },
            merkle_root_inherited_from: if slots.merkle_root_form().is_some() {
                Some(FilesystemInputSlot::MerkleCommitmentRoot)
            } else {
                None
            },
        }
    }

    /// Returns the admitted [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        self.operation_kind
    }

    /// Returns the confined [`FilesystemHolderScope`].
    #[must_use]
    pub const fn holder_scope(&self) -> FilesystemHolderScope {
        self.holder_scope
    }

    /// Returns the committed or targeted [`FilesystemPathFormDescriptor`].
    #[must_use]
    pub const fn committed_path_form(&self) -> FilesystemPathFormDescriptor {
        self.committed_path_form
    }

    /// Returns the applied [`PrincipalPermissionFormDescriptor`].
    #[must_use]
    pub const fn applied_permission_form(&self) -> PrincipalPermissionFormDescriptor {
        self.applied_permission_form
    }

    /// Returns the maximum output or staged byte ceiling.
    #[must_use]
    pub const fn max_output_bytes(&self) -> u64 {
        self.max_output_bytes
    }

    /// Returns the optional verified [`MerkleRootForm`].
    #[must_use]
    pub const fn verified_merkle_root_form(&self) -> Option<MerkleRootForm> {
        self.verified_merkle_root_form
    }

    /// Returns the stage's [`FilesystemEffectDeclaration`].
    #[must_use]
    pub const fn effect_declaration(&self) -> FilesystemEffectDeclaration {
        self.effect_declaration
    }

    /// Returns the [`FilesystemInputSlot`] from which `committed_path_form` is inherited ([`FilesystemInputSlot::TargetPath`]).
    #[must_use]
    pub const fn path_inherited_from(&self) -> FilesystemInputSlot {
        self.path_inherited_from
    }

    /// Returns the [`FilesystemInputSlot`] from which `applied_permission_form` is inherited ([`FilesystemInputSlot::PrincipalPermission`]).
    #[must_use]
    pub const fn permission_inherited_from(&self) -> FilesystemInputSlot {
        self.permission_inherited_from
    }

    /// Returns `Some(AtomicWritePayload)` when write payload bounds were inherited from `atomic_write_form`, or `None` otherwise.
    #[must_use]
    pub const fn payload_bounds_inherited_from(&self) -> Option<FilesystemInputSlot> {
        self.payload_bounds_inherited_from
    }

    /// Returns `Some(SingleUseToken)` when single-use custody rules were inherited from `single_use_input_form`, or `None` otherwise.
    #[must_use]
    pub const fn single_use_custody_inherited_from(&self) -> Option<FilesystemInputSlot> {
        self.single_use_custody_inherited_from
    }

    /// Returns `Some(MerkleCommitmentRoot)` when root verification was inherited from `merkle_root_form`, or `None` otherwise.
    #[must_use]
    pub const fn merkle_root_inherited_from(&self) -> Option<FilesystemInputSlot> {
        self.merkle_root_inherited_from
    }
}

impl FilesystemDeclaration {
    /// Validates non-empty bounded `BTreeSet` admission sets, single least-authority `holder_scope` confinement, member byte/deadline ceilings, non-`MemoryOnly` single-use forms, and finality presence on irreversible operations.
    pub fn try_new(params: FilesystemDeclarationParams) -> FilesystemDeclarationReturn {
        if params.admitted_operations.is_empty() {
            return Err(FilesystemDeclarationError::EmptyAdmittedOperations);
        }
        if params.admitted_path_forms.is_empty() {
            return Err(FilesystemDeclarationError::EmptyAdmittedPathForms);
        }
        if params.admitted_path_forms.len() > MAX_DECLARED_FILESYSTEM_PATH_FORMS {
            return Err(FilesystemDeclarationError::AdmittedPathFormsExceedMaximum {
                actual_count: params.admitted_path_forms.len(),
                max_count: MAX_DECLARED_FILESYSTEM_PATH_FORMS,
            });
        }
        for &path_form in &params.admitted_path_forms {
            let validated = path_form.validate()?;
            if validated.holder_scope() != params.holder_scope {
                return Err(
                    FilesystemDeclarationError::DeclarationPathFormScopeMismatch {
                        declaration_scope: params.holder_scope,
                        path_form_scope: validated.holder_scope(),
                    },
                );
            }
        }
        if params.admitted_permission_forms.is_empty() {
            return Err(FilesystemDeclarationError::EmptyAdmittedPermissionForms);
        }
        for &permission_form in &params.admitted_permission_forms {
            if !permission_form.is_admitted_for_holder_scope(params.holder_scope) {
                return Err(
                    FilesystemDeclarationError::PermissionDisallowedForHolderScope {
                        holder_scope: params.holder_scope,
                        permission_form,
                    },
                );
            }
        }
        if params.max_supported_io_bytes < MIN_ATOMIC_WRITE_MAX_BYTES
            || params.max_supported_io_bytes > MAX_ATOMIC_WRITE_PAYLOAD_BYTES
        {
            return Err(FilesystemDeclarationError::MaxIoBytesOutOfBounds {
                actual_bytes: params.max_supported_io_bytes,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            });
        }
        if params.max_supported_deadline_millis < MIN_FILESYSTEM_CALL_DEADLINE_MILLIS
            || params.max_supported_deadline_millis > MAX_FILESYSTEM_CALL_DEADLINE_MILLIS
        {
            return Err(FilesystemDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: params.max_supported_deadline_millis,
                min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            });
        }
        if params.admitted_atomic_write_forms.len() > MAX_DECLARED_ATOMIC_WRITE_FORMS {
            return Err(
                FilesystemDeclarationError::AdmittedAtomicWriteFormsExceedMaximum {
                    actual_count: params.admitted_atomic_write_forms.len(),
                    max_count: MAX_DECLARED_ATOMIC_WRITE_FORMS,
                },
            );
        }
        if params
            .admitted_operations
            .contains(&FilesystemOperationKind::AtomicTempThenRenameWrite)
            && params.admitted_atomic_write_forms.is_empty()
        {
            return Err(FilesystemDeclarationError::MissingAdmittedAtomicWriteForms);
        }
        for &write_form in &params.admitted_atomic_write_forms {
            if write_form.holder_scope() != params.holder_scope {
                return Err(
                    FilesystemDeclarationError::DeclarationAtomicWriteScopeMismatch {
                        declaration_scope: params.holder_scope,
                        write_form_scope: write_form.holder_scope(),
                    },
                );
            }
            if write_form.max_payload_bytes() > params.max_supported_io_bytes {
                return Err(FilesystemDeclarationError::MaxIoBytesOutOfBounds {
                    actual_bytes: write_form.max_payload_bytes(),
                    max_bytes: params.max_supported_io_bytes,
                });
            }
        }
        if params.admitted_single_use_forms.len() > MAX_DECLARED_SINGLE_USE_FORMS {
            return Err(
                FilesystemDeclarationError::AdmittedSingleUseFormsExceedMaximum {
                    actual_count: params.admitted_single_use_forms.len(),
                    max_count: MAX_DECLARED_SINGLE_USE_FORMS,
                },
            );
        }
        for &single_use_form in &params.admitted_single_use_forms {
            if let Some(secret_form) = single_use_form.secret_form()
                && secret_form.custody_class() == SecretCustodyClass::MemoryOnly
            {
                return Err(
                    FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
                        material_kind: secret_form.material_kind(),
                    },
                );
            }
        }
        if params.admitted_finality_declarations.len() > MAX_DECLARED_FINALITY_MODES {
            return Err(
                FilesystemDeclarationError::AdmittedFinalityDeclarationsExceedMaximum {
                    actual_count: params.admitted_finality_declarations.len(),
                    max_count: MAX_DECLARED_FINALITY_MODES,
                },
            );
        }
        if params
            .admitted_operations
            .iter()
            .copied()
            .any(FilesystemOperationKind::is_irreversible_mutation)
            && params.admitted_finality_declarations.is_empty()
        {
            return Err(FilesystemDeclarationError::MissingAdmittedFinalityDeclarations);
        }
        Ok(Self {
            identifier: params.identifier,
            holder_scope: params.holder_scope,
            admitted_operations: params.admitted_operations,
            admitted_path_forms: params.admitted_path_forms,
            admitted_permission_forms: params.admitted_permission_forms,
            admitted_atomic_write_forms: params.admitted_atomic_write_forms,
            admitted_single_use_forms: params.admitted_single_use_forms,
            admitted_finality_declarations: params.admitted_finality_declarations,
            max_supported_io_bytes: params.max_supported_io_bytes,
            max_supported_deadline_millis: params.max_supported_deadline_millis,
        })
    }

    /// Returns the closed [`FilesystemIdentifier`] of this member declaration.
    #[must_use]
    pub const fn identifier(&self) -> FilesystemIdentifier {
        self.identifier
    }

    /// Returns the single least-authority [`FilesystemHolderScope`] confining this member.
    #[must_use]
    pub const fn holder_scope(&self) -> FilesystemHolderScope {
        self.holder_scope
    }

    /// Borrows the ordered set of admitted [`FilesystemOperationKind`]s.
    #[must_use]
    pub const fn admitted_operations(&self) -> &BTreeSet<FilesystemOperationKind> {
        &self.admitted_operations
    }

    /// Borrows the ordered set of admitted [`FilesystemPathFormDescriptor`]s.
    #[must_use]
    pub const fn admitted_path_forms(&self) -> &BTreeSet<FilesystemPathFormDescriptor> {
        &self.admitted_path_forms
    }

    /// Borrows the ordered set of admitted [`PrincipalPermissionFormDescriptor`]s.
    #[must_use]
    pub const fn admitted_permission_forms(&self) -> &BTreeSet<PrincipalPermissionFormDescriptor> {
        &self.admitted_permission_forms
    }

    /// Borrows the ordered set of admitted [`AtomicWriteFormDescriptor`]s.
    #[must_use]
    pub const fn admitted_atomic_write_forms(&self) -> &BTreeSet<AtomicWriteFormDescriptor> {
        &self.admitted_atomic_write_forms
    }

    /// Borrows the ordered set of admitted [`SingleUseFormDescriptor`]s.
    #[must_use]
    pub const fn admitted_single_use_forms(&self) -> &BTreeSet<SingleUseFormDescriptor> {
        &self.admitted_single_use_forms
    }

    /// Borrows the ordered set of admitted [`FilesystemFinalityDeclaration`]s.
    #[must_use]
    pub const fn admitted_finality_declarations(&self) -> &BTreeSet<FilesystemFinalityDeclaration> {
        &self.admitted_finality_declarations
    }

    /// Returns the member's maximum supported I/O byte ceiling.
    #[must_use]
    pub const fn max_supported_io_bytes(&self) -> u64 {
        self.max_supported_io_bytes
    }

    /// Returns the member's maximum supported call deadline in milliseconds.
    #[must_use]
    pub const fn max_supported_deadline_millis(&self) -> u64 {
        self.max_supported_deadline_millis
    }
}
