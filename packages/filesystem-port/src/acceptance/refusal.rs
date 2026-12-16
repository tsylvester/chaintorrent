//! Canonical offending-slot projection, secret-free `std::fmt::Display`, and `std::error::Error` implementations for [`super::FilesystemCompositionRefusal`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemFinalityDeclaration, FilesystemInputSlot,
    FilesystemPathFormDescriptor, PayloadPersistenceClass,
};

use super::interface::FilesystemCompositionRefusal;

impl FilesystemCompositionRefusal {
    /// Projects every slot-attributable composition refusal onto its owning [`FilesystemInputSlot`], returning `None` on member-wide or stage-wide refusals.
    #[must_use]
    pub const fn offending_slot(&self) -> Option<FilesystemInputSlot> {
        match self {
            Self::Declaration(_)
            | Self::IncompatiblePathFormForOperation { .. }
            | Self::PathFormNotAdmitted { .. }
            | Self::TargetPathFormMismatch { .. }
            | Self::PrincipalIdFormMismatch { .. }
            | Self::DeploymentIdFormMismatch { .. }
            | Self::StagingTempScopeMismatch { .. } => Some(FilesystemInputSlot::TargetPath),
            Self::DirectoryOperationRequiresDirectoryPermission { .. }
            | Self::PermissionFormNotAdmitted { .. }
            | Self::PrincipalPermissionFormMismatch { .. } => {
                Some(FilesystemInputSlot::PrincipalPermission)
            }
            Self::AtomicWriteFormNotAdmitted { .. }
            | Self::AtomicWriteFormMismatch { .. }
            | Self::SecretPayloadFormMismatch { .. } => {
                Some(FilesystemInputSlot::AtomicWritePayload)
            }
            Self::SingleUseFormNotAdmitted { .. }
            | Self::SingleUseFormMismatch { .. }
            | Self::SingleUseDeploymentFormDisagreement { .. } => {
                Some(FilesystemInputSlot::SingleUseToken)
            }
            Self::MerkleRootFormMismatch { .. } => Some(FilesystemInputSlot::MerkleCommitmentRoot),
            Self::MemoryOnlySecretPersistence { slot, .. } => Some(*slot),
            Self::HolderScopeMismatch { .. }
            | Self::OperationNotAdmitted { .. }
            | Self::IoBytesExceedMemberCeiling { .. }
            | Self::DeadlineExceedsMemberCeiling { .. }
            | Self::FinalityNotAdmitted { .. }
            | Self::NestedCompensableFinalityOnSagaLeg { .. }
            | Self::CrashRepetitionNotAdmitted { .. }
            | Self::InvalidExecutionScopeForOperation { .. } => None,
        }
    }
}

fn fmt_merkle_root_form(form: MerkleRootForm, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let role_name = form.role().name();
    let codec_name = form.codec_kind().name();
    match (form.disclosure_mode(), form.scheme_id()) {
        (Some(disclosure), Some(scheme)) => {
            write!(
                f,
                "{role_name}:{}:{}:{codec_name}",
                disclosure.name(),
                scheme.name()
            )
        }
        (Some(disclosure), None) => {
            write!(f, "{role_name}:{}:none:{codec_name}", disclosure.name())
        }
        (None, Some(scheme)) => write!(f, "{role_name}:{}:{codec_name}", scheme.name()),
        (None, None) => write!(f, "{role_name}:none:{codec_name}"),
    }
}

fn fmt_optional_merkle_root_form(
    form: Option<MerkleRootForm>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match form {
        Some(inner) => fmt_merkle_root_form(inner, f),
        None => f.write_str("none"),
    }
}

fn fmt_optional_single_use_form(
    form: Option<SingleUseFormDescriptor>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match form {
        Some(inner) => write!(f, "{inner}"),
        None => f.write_str("none"),
    }
}

fn fmt_optional_secret_form(
    form: Option<SecretFormDescriptor>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match form {
        Some(inner) => write!(f, "{inner}"),
        None => f.write_str("none"),
    }
}

fn fmt_optional_principal_id_form(
    form: Option<PrincipalIdFormDescriptor>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match form {
        Some(inner) => f.write_str(inner.name()),
        None => f.write_str("none"),
    }
}

fn fmt_optional_deployment_id_form(
    form: Option<DeploymentIdFormDescriptor>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match form {
        Some(inner) => f.write_str(inner.name()),
        None => f.write_str("none"),
    }
}

fn fmt_path_form(
    path_form: FilesystemPathFormDescriptor,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    let kind_name = path_form.kind().name();
    let scope_name = path_form.holder_scope().name();
    match path_form {
        FilesystemPathFormDescriptor::RootDirectory {
            includes_same_volume_staging_dir,
            ..
        } => write!(
            f,
            "{kind_name}({scope_name}, staging_dir={includes_same_volume_staging_dir})"
        ),
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            max_relative_depth, ..
        } => write!(
            f,
            "{kind_name}({scope_name}, max_depth={max_relative_depth})"
        ),
        FilesystemPathFormDescriptor::IdentityPartitioned {
            principal_form,
            optional_deployment_form,
            max_relative_depth,
            ..
        } => {
            write!(f, "{kind_name}({scope_name}, {}, ", principal_form.name())?;
            fmt_optional_deployment_id_form(optional_deployment_form, f)?;
            write!(f, ", max_depth={max_relative_depth})")
        }
        FilesystemPathFormDescriptor::ContentAddressedMerkle {
            object_role,
            commitment_scheme,
            sharding_layout,
            ..
        } => write!(
            f,
            "{kind_name}({scope_name}, {}, {}, {})",
            object_role.name(),
            commitment_scheme.name(),
            sharding_layout.name()
        ),
        FilesystemPathFormDescriptor::SameVolumeStagingTemp { scope_kind, .. } => {
            write!(f, "{kind_name}({scope_name}, {})", scope_kind.name())
        }
    }
}

fn fmt_atomic_write_form(
    write_form: AtomicWriteFormDescriptor,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "atomic_write({}, {}, {}, ",
        write_form.holder_scope().name(),
        write_form.target_permission().name(),
        write_form.replacement_policy().name(),
    )?;
    match write_form.payload_persistence() {
        PayloadPersistenceClass::PublicOrAtRestCiphertext => {
            f.write_str("public_or_at_rest_ciphertext")?;
        }
        PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => {
            write!(f, "custody_protected_secret:{secret_form}")?;
        }
    }
    f.write_str(", single_use=")?;
    fmt_optional_single_use_form(write_form.optional_single_use_input(), f)?;
    f.write_str(", merkle=")?;
    fmt_optional_merkle_root_form(write_form.required_merkle_root_form(), f)?;
    write!(
        f,
        ", custody={}, max_bytes={})",
        write_form.settled_output_custody().name(),
        write_form.max_payload_bytes()
    )
}

fn fmt_optional_atomic_write_form(
    write_form: Option<AtomicWriteFormDescriptor>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match write_form {
        Some(inner) => fmt_atomic_write_form(inner, f),
        None => f.write_str("none"),
    }
}

fn fmt_finality_declaration(
    finality: FilesystemFinalityDeclaration,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "finality({}, {}, {}, can_refuse={}, refusal_follows_effect={})",
        finality.finality_mode().name(),
        finality.crash_repetition_policy().name(),
        finality.outcome_record_version().name(),
        finality.can_refuse_after_admission(),
        finality.refusal_can_follow_effect(),
    )
}

impl std::fmt::Display for FilesystemCompositionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HolderScopeMismatch {
                declared_scope,
                requested_scope,
            } => write!(
                f,
                "stage holder scope {} disagrees with member declared holder scope {}",
                requested_scope.name(),
                declared_scope.name()
            ),
            Self::OperationNotAdmitted {
                member,
                holder_scope,
                requested_operation,
            } => write!(
                f,
                "filesystem member {} ({}) does not admit operation {}",
                member.name(),
                holder_scope.name(),
                requested_operation.name()
            ),
            Self::IoBytesExceedMemberCeiling {
                requested_max_io_bytes,
                member_max_supported_io_bytes,
            } => write!(
                f,
                "stage max_io_bytes {requested_max_io_bytes} exceeds member ceiling {member_max_supported_io_bytes}"
            ),
            Self::DeadlineExceedsMemberCeiling {
                requested_deadline_millis,
                member_max_supported_deadline_millis,
            } => write!(
                f,
                "stage call_deadline_millis {requested_deadline_millis}ms exceeds member ceiling {member_max_supported_deadline_millis}ms"
            ),
            Self::IncompatiblePathFormForOperation {
                operation_kind,
                path_form_kind,
            } => write!(
                f,
                "filesystem operation {} is incompatible with path form kind {}",
                operation_kind.name(),
                path_form_kind.name()
            ),
            Self::DirectoryOperationRequiresDirectoryPermission { actual_permission } => write!(
                f,
                "ensure_scoped_directory requires directory_exclusive permission posture, got {}",
                actual_permission.name()
            ),
            Self::PathFormNotAdmitted { target_path_form } => {
                f.write_str("target path form not admitted by member declaration: ")?;
                fmt_path_form(*target_path_form, f)
            }
            Self::PermissionFormNotAdmitted { permission_form } => write!(
                f,
                "principal permission form {} is not admitted by member declaration",
                permission_form.name()
            ),
            Self::AtomicWriteFormNotAdmitted { atomic_write_form } => {
                f.write_str("atomic write form not admitted by member declaration: ")?;
                fmt_atomic_write_form(*atomic_write_form, f)
            }
            Self::SingleUseFormNotAdmitted { single_use_form } => write!(
                f,
                "single-use form {single_use_form} is not admitted by member declaration"
            ),
            Self::FinalityNotAdmitted { finality } => {
                f.write_str("finality declaration not admitted by member declaration: ")?;
                fmt_finality_declaration(*finality, f)
            }
            Self::NestedCompensableFinalityOnSagaLeg { operation_kind } => write!(
                f,
                "saga leg operation {} requires resumable finality rather than nested compensable finality",
                operation_kind.name()
            ),
            Self::CrashRepetitionNotAdmitted {
                operation_kind,
                policy,
            } => write!(
                f,
                "operation {} crash-repetition policy {} requires plan admits_crash_repetition",
                operation_kind.name(),
                policy.name()
            ),
            Self::Declaration(inner) => write!(f, "invalid target path form descriptor: {inner}"),
            Self::TargetPathFormMismatch { expected, received } => {
                f.write_str("received target path form ")?;
                fmt_path_form(*received, f)?;
                f.write_str(" disagrees with expected ")?;
                fmt_path_form(*expected, f)
            }
            Self::PrincipalIdFormMismatch { expected, received } => {
                f.write_str("received principal identifier form ")?;
                fmt_optional_principal_id_form(*received, f)?;
                f.write_str(" disagrees with expected ")?;
                fmt_optional_principal_id_form(*expected, f)
            }
            Self::DeploymentIdFormMismatch { expected, received } => {
                f.write_str("received deployment identifier form ")?;
                fmt_optional_deployment_id_form(*received, f)?;
                f.write_str(" disagrees with expected ")?;
                fmt_optional_deployment_id_form(*expected, f)
            }
            Self::PrincipalPermissionFormMismatch { expected, received } => write!(
                f,
                "received principal permission form {} disagrees with expected {}",
                received.name(),
                expected.name()
            ),
            Self::MemoryOnlySecretPersistence {
                slot,
                material_kind,
            } => write!(
                f,
                "memory-only secret material {} refused on filesystem slot {}",
                material_kind.name(),
                slot.name()
            ),
            Self::AtomicWriteFormMismatch { expected, received } => {
                f.write_str("received atomic write form ")?;
                fmt_optional_atomic_write_form(*received, f)?;
                f.write_str(" disagrees with expected ")?;
                fmt_optional_atomic_write_form(*expected, f)
            }
            Self::SecretPayloadFormMismatch { expected, received } => {
                f.write_str("received secret payload form ")?;
                fmt_optional_secret_form(*received, f)?;
                f.write_str(" disagrees with expected ")?;
                fmt_optional_secret_form(*expected, f)
            }
            Self::SingleUseFormMismatch { expected, received } => {
                f.write_str("received single-use form ")?;
                fmt_optional_single_use_form(*received, f)?;
                f.write_str(" disagrees with expected ")?;
                fmt_optional_single_use_form(*expected, f)
            }
            Self::SingleUseDeploymentFormDisagreement {
                deployment_form,
                single_use_form,
            } => write!(
                f,
                "single-use deployment token {single_use_form} disagrees with deployment form {}",
                deployment_form.name()
            ),
            Self::MerkleRootFormMismatch { expected, received } => {
                f.write_str("received Merkle root form ")?;
                fmt_optional_merkle_root_form(*received, f)?;
                f.write_str(" disagrees with expected ")?;
                fmt_optional_merkle_root_form(*expected, f)
            }
            Self::InvalidExecutionScopeForOperation {
                operation_kind,
                execution_scope,
            } => write!(
                f,
                "execution scope {} is invalid for filesystem operation {}",
                execution_scope.name(),
                operation_kind.name()
            ),
            Self::StagingTempScopeMismatch {
                path_scope,
                execution_scope,
            } => write!(
                f,
                "staging temp path scope {} disagrees with execution scope {}",
                path_scope.name(),
                execution_scope.name()
            ),
        }
    }
}

impl std::error::Error for FilesystemCompositionRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::HolderScopeMismatch { .. }
            | Self::OperationNotAdmitted { .. }
            | Self::IoBytesExceedMemberCeiling { .. }
            | Self::DeadlineExceedsMemberCeiling { .. }
            | Self::IncompatiblePathFormForOperation { .. }
            | Self::DirectoryOperationRequiresDirectoryPermission { .. }
            | Self::PathFormNotAdmitted { .. }
            | Self::PermissionFormNotAdmitted { .. }
            | Self::AtomicWriteFormNotAdmitted { .. }
            | Self::SingleUseFormNotAdmitted { .. }
            | Self::FinalityNotAdmitted { .. }
            | Self::NestedCompensableFinalityOnSagaLeg { .. }
            | Self::CrashRepetitionNotAdmitted { .. }
            | Self::TargetPathFormMismatch { .. }
            | Self::PrincipalIdFormMismatch { .. }
            | Self::DeploymentIdFormMismatch { .. }
            | Self::PrincipalPermissionFormMismatch { .. }
            | Self::MemoryOnlySecretPersistence { .. }
            | Self::AtomicWriteFormMismatch { .. }
            | Self::SecretPayloadFormMismatch { .. }
            | Self::SingleUseFormMismatch { .. }
            | Self::SingleUseDeploymentFormDisagreement { .. }
            | Self::MerkleRootFormMismatch { .. }
            | Self::InvalidExecutionScopeForOperation { .. }
            | Self::StagingTempScopeMismatch { .. } => None,
        }
    }
}
