//! Fixed least-authority inner `clock-port` and `filesystem-port` selection constructors, accessors, and upstream declaration verifiers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
    ClockDeclarationReturn, ClockIdentifier, ClockRequestForm,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemFinalityMode, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, FilesystemPathFormDescriptor, PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;

use crate::settings::{MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS};

use super::interface::{
    REDB_INNER_CLOCK_REQUEST_FORMS_COUNT, REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
    REDB_INNER_FILESYSTEM_OPERATIONS_COUNT, REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT,
    REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT, REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
    RedbCanonicalInnerClockParams, RedbDeclarationError, RedbInnerClockSelection,
    RedbInnerClockSelectionConstructorParams, RedbInnerClockSelectionReturn, RedbInnerFamilyKind,
    RedbInnerFilesystemSelection, RedbInnerFilesystemSelectionConstructorParams,
    RedbInnerFilesystemSelectionReturn, RedbInnerSelectionVerificationReturn,
    RedbScopedInnerFilesystemParams, RedbStaticInnerFilesystemParams,
};

const CANONICAL_CLOCK_FORMS: [ClockRequestForm; REDB_INNER_CLOCK_REQUEST_FORMS_COUNT] = [
    ClockRequestForm::WallClockSample,
    ClockRequestForm::MonotonicSample,
];

const CANONICAL_FILESYSTEM_OPERATIONS: [FilesystemOperationKind;
    REDB_INNER_FILESYSTEM_OPERATIONS_COUNT] = [
    FilesystemOperationKind::EnsureScopedDirectory,
    FilesystemOperationKind::ReadCommittedEntry,
    FilesystemOperationKind::AtomicTempThenRenameWrite,
    FilesystemOperationKind::RemoveScopedEntry,
];

const CANONICAL_FILESYSTEM_PATH_FORMS: [FilesystemPathFormDescriptor;
    REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT] = [
    FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        includes_same_volume_staging_dir: true,
    },
    FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
    },
    FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        scope_kind: IdempotencyScopeKind::StageExecution,
    },
    FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        scope_kind: IdempotencyScopeKind::InnerFamilyCall,
    },
    FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        scope_kind: IdempotencyScopeKind::SagaCompensation,
    },
    FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        scope_kind: IdempotencyScopeKind::SagaFinalizer,
    },
];

const CANONICAL_FILESYSTEM_PERMISSIONS: [PrincipalPermissionFormDescriptor;
    REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT] = [
    PrincipalPermissionFormDescriptor::DirectoryExclusive,
    PrincipalPermissionFormDescriptor::FileReadWrite,
];

impl RedbInnerClockSelection {
    /// Infallibly constructs the canonical read-only `OsClock` inner selection with zero runtime check.
    #[must_use]
    pub fn from_canonical(params: RedbCanonicalInnerClockParams) -> Self {
        let RedbCanonicalInnerClockParams {} = params;
        Self {
            identifier: ClockIdentifier::OsClock,
            required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            required_request_forms: BTreeSet::from(CANONICAL_CLOCK_FORMS),
        }
    }

    /// Validates and constructs an inner `clock-port` selection enforcing exact read-only `OsClock` confinement.
    pub fn try_new(
        params: RedbInnerClockSelectionConstructorParams,
    ) -> RedbInnerClockSelectionReturn {
        if params.identifier != ClockIdentifier::OsClock {
            return Err(RedbDeclarationError::UnexpectedInnerClockIdentifier {
                actual_identifier: params.identifier,
            });
        }
        if params.required_authority_scope != ClockAuthorityScope::WallAndMonotonicReadOnly {
            return Err(RedbDeclarationError::InvalidInnerClockAuthorityScope {
                expected_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                actual_scope: params.required_authority_scope,
            });
        }
        let canonical = BTreeSet::from(CANONICAL_CLOCK_FORMS);
        for form in &canonical {
            if !params.required_request_forms.contains(form) {
                return Err(RedbDeclarationError::MissingInnerClockRequestForm {
                    missing_form: *form,
                });
            }
        }
        for form in &params.required_request_forms {
            if !canonical.contains(form) {
                return Err(RedbDeclarationError::UnexpectedInnerClockRequestForm {
                    unexpected_form: *form,
                });
            }
        }
        Ok(Self {
            identifier: params.identifier,
            required_authority_scope: params.required_authority_scope,
            required_request_forms: params.required_request_forms,
        })
    }

    /// Returns the selected inner [`ClockIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> ClockIdentifier {
        self.identifier
    }

    /// Returns the required least-authority [`ClockAuthorityScope`].
    #[must_use]
    pub const fn required_authority_scope(&self) -> ClockAuthorityScope {
        self.required_authority_scope
    }

    /// Borrows the exact required [`ClockRequestForm`] set.
    #[must_use]
    pub const fn required_request_forms(&self) -> &BTreeSet<ClockRequestForm> {
        &self.required_request_forms
    }

    /// Constructs the expected upstream [`ClockDeclaration`] with `can_raise_post_admission_refusal_or_failure: true`.
    pub fn expected_clock_declaration(&self) -> ClockDeclarationReturn {
        ClockDeclaration::try_new(ClockDeclarationConstructorParams {
            identifier: self.identifier,
            granted_authority_scope: self.required_authority_scope,
            accepted_request_forms: self.required_request_forms.clone(),
            can_raise_post_admission_refusal_or_failure: true,
        })
    }

    /// Verifies that a candidate upstream [`ClockDeclaration`] satisfies this adapter's clock requirements.
    pub fn verify_clock_declaration(
        &self,
        candidate: &ClockDeclaration,
    ) -> RedbInnerSelectionVerificationReturn {
        if candidate.identifier() != self.identifier {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::Clock.name(),
                actual_identifier = candidate.identifier().name(),
                "inner clock declaration identifier mismatch"
            );
            return Err(RedbDeclarationError::UnexpectedInnerClockIdentifier {
                actual_identifier: candidate.identifier(),
            });
        }
        if !candidate
            .granted_authority_scope()
            .permits_scope(self.required_authority_scope)
        {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::Clock.name(),
                expected_scope = self.required_authority_scope.name(),
                actual_scope = candidate.granted_authority_scope().name(),
                "inner clock declaration authority scope insufficient"
            );
            return Err(RedbDeclarationError::InvalidInnerClockAuthorityScope {
                expected_scope: self.required_authority_scope,
                actual_scope: candidate.granted_authority_scope(),
            });
        }
        for form in &self.required_request_forms {
            if !candidate.accepts_request_form(*form) {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    inner_family = RedbInnerFamilyKind::Clock.name(),
                    "inner clock declaration omitted required request form"
                );
                return Err(RedbDeclarationError::MissingInnerClockRequestForm {
                    missing_form: *form,
                });
            }
        }
        Ok(())
    }
}

impl RedbInnerFilesystemSelection {
    fn from_validated_deadline(call_deadline_ceiling_millis: u64) -> Self {
        Self {
            identifier: FilesystemIdentifier::Os,
            required_holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            required_operations: BTreeSet::from(CANONICAL_FILESYSTEM_OPERATIONS),
            required_path_forms: BTreeSet::from(CANONICAL_FILESYSTEM_PATH_FORMS),
            required_permission_forms: BTreeSet::from(CANONICAL_FILESYSTEM_PERMISSIONS),
            required_finality_modes: BTreeSet::from([FilesystemFinalityMode::Resumable]),
            max_required_io_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
            call_deadline_ceiling_millis,
        }
    }

    /// Infallibly constructs the static-ceiling `JobAndIdempotencyStore` inner selection using [`MAX_CALL_DEADLINE_MILLIS`].
    #[must_use]
    pub fn from_static_ceiling(params: RedbStaticInnerFilesystemParams) -> Self {
        let RedbStaticInnerFilesystemParams {} = params;
        Self::from_validated_deadline(MAX_CALL_DEADLINE_MILLIS)
    }

    /// Infallibly constructs a holder-scoped `JobAndIdempotencyStore` inner selection bound to `params.settings.call_deadline_millis()`.
    #[must_use]
    pub fn from_settings(params: RedbScopedInnerFilesystemParams<'_>) -> Self {
        Self::from_validated_deadline(params.settings.call_deadline_millis())
    }

    /// Validates and constructs an inner `filesystem-port` selection enforcing strict `JobAndIdempotencyStore` least-authority confinement.
    pub fn try_new(
        params: RedbInnerFilesystemSelectionConstructorParams,
    ) -> RedbInnerFilesystemSelectionReturn {
        if params.identifier != FilesystemIdentifier::Os {
            return Err(RedbDeclarationError::UnexpectedInnerFilesystemIdentifier {
                actual_identifier: params.identifier,
            });
        }
        if params.required_holder_scope != FilesystemHolderScope::JobAndIdempotencyStore {
            return Err(RedbDeclarationError::InvalidInnerFilesystemHolderScope {
                expected_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                actual_scope: params.required_holder_scope,
            });
        }
        let canonical_ops = BTreeSet::from(CANONICAL_FILESYSTEM_OPERATIONS);
        for op in &canonical_ops {
            if !params.required_operations.contains(op) {
                return Err(RedbDeclarationError::MissingInnerFilesystemOperation {
                    missing_operation: *op,
                });
            }
        }
        for op in &params.required_operations {
            if !canonical_ops.contains(op) {
                return Err(RedbDeclarationError::UnexpectedInnerFilesystemOperation {
                    unexpected_operation: *op,
                });
            }
        }
        let canonical_paths = BTreeSet::from(CANONICAL_FILESYSTEM_PATH_FORMS);
        for path_form in &canonical_paths {
            if !params.required_path_forms.contains(path_form) {
                return Err(RedbDeclarationError::MissingInnerFilesystemPathForm {
                    missing_path_form: *path_form,
                });
            }
        }
        for path_form in &params.required_path_forms {
            if !canonical_paths.contains(path_form) {
                return Err(RedbDeclarationError::UnexpectedInnerFilesystemPathForm {
                    unexpected_path_form: *path_form,
                });
            }
        }
        let canonical_perms = BTreeSet::from(CANONICAL_FILESYSTEM_PERMISSIONS);
        for perm in &canonical_perms {
            if !params.required_permission_forms.contains(perm) {
                return Err(RedbDeclarationError::MissingInnerFilesystemPermissionForm {
                    missing_permission: *perm,
                });
            }
        }
        for perm in &params.required_permission_forms {
            if !canonical_perms.contains(perm) {
                return Err(
                    RedbDeclarationError::UnexpectedInnerFilesystemPermissionForm {
                        unexpected_permission: *perm,
                    },
                );
            }
        }
        let canonical_finality = BTreeSet::from([FilesystemFinalityMode::Resumable]);
        if params.required_finality_modes != canonical_finality {
            return Err(RedbDeclarationError::InvalidInnerFilesystemFinalitySet);
        }
        if params.max_required_io_bytes != REDB_INNER_FILESYSTEM_MAX_IO_BYTES {
            return Err(RedbDeclarationError::InnerFilesystemIoCeilingMismatch {
                expected_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
                actual_bytes: params.max_required_io_bytes,
            });
        }
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_ceiling_millis)
        {
            return Err(RedbDeclarationError::CallDeadlineOutOfBounds {
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
                actual_millis: params.call_deadline_ceiling_millis,
            });
        }
        Ok(Self {
            identifier: params.identifier,
            required_holder_scope: params.required_holder_scope,
            required_operations: params.required_operations,
            required_path_forms: params.required_path_forms,
            required_permission_forms: params.required_permission_forms,
            required_finality_modes: params.required_finality_modes,
            max_required_io_bytes: params.max_required_io_bytes,
            call_deadline_ceiling_millis: params.call_deadline_ceiling_millis,
        })
    }

    /// Returns the selected inner [`FilesystemIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> FilesystemIdentifier {
        self.identifier
    }

    /// Returns the required least-authority [`FilesystemHolderScope`].
    #[must_use]
    pub const fn required_holder_scope(&self) -> FilesystemHolderScope {
        self.required_holder_scope
    }

    /// Borrows the exact required [`FilesystemOperationKind`] set.
    #[must_use]
    pub const fn required_operations(&self) -> &BTreeSet<FilesystemOperationKind> {
        &self.required_operations
    }

    /// Borrows the exact required [`FilesystemPathFormDescriptor`] set.
    #[must_use]
    pub const fn required_path_forms(&self) -> &BTreeSet<FilesystemPathFormDescriptor> {
        &self.required_path_forms
    }

    /// Borrows the exact required [`PrincipalPermissionFormDescriptor`] set.
    #[must_use]
    pub const fn required_permission_forms(&self) -> &BTreeSet<PrincipalPermissionFormDescriptor> {
        &self.required_permission_forms
    }

    /// Borrows the exact required [`FilesystemFinalityMode`] set.
    #[must_use]
    pub const fn required_finality_modes(&self) -> &BTreeSet<FilesystemFinalityMode> {
        &self.required_finality_modes
    }

    /// Returns the fixed required inner I/O byte ceiling.
    #[must_use]
    pub const fn max_required_io_bytes(&self) -> u64 {
        self.max_required_io_bytes
    }

    /// Returns the required operational call deadline ceiling in milliseconds.
    #[must_use]
    pub const fn call_deadline_ceiling_millis(&self) -> u64 {
        self.call_deadline_ceiling_millis
    }

    /// Verifies that a candidate upstream [`FilesystemDeclaration`] satisfies every path, permission, finality, I/O, and deadline requirement.
    pub fn verify_filesystem_declaration(
        &self,
        candidate: &FilesystemDeclaration,
    ) -> RedbInnerSelectionVerificationReturn {
        if candidate.identifier() != self.identifier {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::Filesystem.name(),
                actual_identifier = candidate.identifier().name(),
                "inner filesystem declaration identifier mismatch"
            );
            return Err(RedbDeclarationError::UnexpectedInnerFilesystemIdentifier {
                actual_identifier: candidate.identifier(),
            });
        }
        if candidate.holder_scope() != self.required_holder_scope {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::Filesystem.name(),
                expected_scope = self.required_holder_scope.name(),
                actual_scope = candidate.holder_scope().name(),
                "inner filesystem declaration holder scope mismatch"
            );
            return Err(RedbDeclarationError::InvalidInnerFilesystemHolderScope {
                expected_scope: self.required_holder_scope,
                actual_scope: candidate.holder_scope(),
            });
        }
        for op in &self.required_operations {
            if !candidate.admitted_operations().contains(op) {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    inner_family = RedbInnerFamilyKind::Filesystem.name(),
                    missing_operation = op.name(),
                    "inner filesystem declaration omitted required operation"
                );
                return Err(RedbDeclarationError::MissingInnerFilesystemOperation {
                    missing_operation: *op,
                });
            }
        }
        for path_form in &self.required_path_forms {
            if !candidate.admitted_path_forms().contains(path_form) {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    inner_family = RedbInnerFamilyKind::Filesystem.name(),
                    "inner filesystem declaration omitted required path form"
                );
                return Err(RedbDeclarationError::MissingInnerFilesystemPathForm {
                    missing_path_form: *path_form,
                });
            }
        }
        for perm in &self.required_permission_forms {
            if !candidate.admitted_permission_forms().contains(perm) {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    inner_family = RedbInnerFamilyKind::Filesystem.name(),
                    missing_permission = perm.name(),
                    "inner filesystem declaration omitted required permission form"
                );
                return Err(RedbDeclarationError::MissingInnerFilesystemPermissionForm {
                    missing_permission: *perm,
                });
            }
        }
        for mode in &self.required_finality_modes {
            let admitted = candidate
                .admitted_finality_declarations()
                .iter()
                .any(|decl| decl.finality_mode() == *mode);
            if !admitted {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    inner_family = RedbInnerFamilyKind::Filesystem.name(),
                    "inner filesystem declaration omitted required resumable finality mode"
                );
                return Err(RedbDeclarationError::InvalidInnerFilesystemFinalitySet);
            }
        }
        if candidate.max_supported_io_bytes() < self.max_required_io_bytes {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::Filesystem.name(),
                required_bytes = self.max_required_io_bytes,
                supported_bytes = candidate.max_supported_io_bytes(),
                "inner filesystem declaration I/O byte capacity insufficient"
            );
            return Err(RedbDeclarationError::InnerFilesystemCapacityInsufficient {
                required_bytes: self.max_required_io_bytes,
                supported_bytes: candidate.max_supported_io_bytes(),
            });
        }
        if candidate.max_supported_deadline_millis() < self.call_deadline_ceiling_millis {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::Filesystem.name(),
                required_millis = self.call_deadline_ceiling_millis,
                supported_millis = candidate.max_supported_deadline_millis(),
                "inner filesystem declaration call deadline ceiling insufficient"
            );
            return Err(RedbDeclarationError::InnerFilesystemDeadlineInsufficient {
                required_millis: self.call_deadline_ceiling_millis,
                supported_millis: candidate.max_supported_deadline_millis(),
            });
        }
        Ok(())
    }
}
