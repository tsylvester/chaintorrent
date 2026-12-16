//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::FilesystemDeclarationError`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::{FilesystemDeclarationError, MIN_RELATIVE_PATH_DEPTH};

/// Formats a [`MerkleRootForm`] using canonical identifier `name()` spellings alone.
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

/// Formats `Option<MerkleRootForm>` using canonical identifier spellings.
fn fmt_optional_merkle_root_form(
    form: Option<MerkleRootForm>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match form {
        Some(inner) => fmt_merkle_root_form(inner, f),
        None => f.write_str("none"),
    }
}

/// Formats `Option<SingleUseFormDescriptor>` using its secret-free `Display` implementation.
fn fmt_optional_single_use_form(
    form: Option<SingleUseFormDescriptor>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match form {
        Some(inner) => write!(f, "{inner}"),
        None => f.write_str("none"),
    }
}

impl std::fmt::Display for FilesystemDeclarationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyPrimitive(inner) => {
                write!(f, "idempotency primitive error: {inner}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} wire code: {wire_code}",
                domain.name()
            ),
            Self::PathDepthBelowMinimum { actual_depth } => write!(
                f,
                "relative path depth {actual_depth} is below minimum {MIN_RELATIVE_PATH_DEPTH}"
            ),
            Self::PathDepthExceedsMaximum {
                actual_depth,
                max_depth,
            } => write!(
                f,
                "relative path depth {actual_depth} exceeds maximum {max_depth}"
            ),
            Self::IdentityPartitionDisallowedForScope { holder_scope } => write!(
                f,
                "identity-partitioned path form is disallowed on holder scope {}",
                holder_scope.name()
            ),
            Self::PlaintextCasRequiresCtMerkle512TwoLevel {
                holder_scope,
                object_role,
                commitment_scheme,
                sharding_layout,
            } => write!(
                f,
                "plaintext CAS path requires (plaintext_cas_store, plaintext, ct_merkle_512_4k_v1, two_prefix_levels), got ({}, {}, {}, {})",
                holder_scope.name(),
                object_role.name(),
                commitment_scheme.name(),
                sharding_layout.name()
            ),
            Self::InvalidCiphertextStoreMerklePathForm {
                object_role,
                sharding_layout,
            } => write!(
                f,
                "ciphertext store Merkle path requires ciphertext or sidecar role under single_prefix_tier, got ({}, {})",
                object_role.name(),
                sharding_layout.name()
            ),
            Self::ContentAddressingDisallowedForScope { holder_scope } => write!(
                f,
                "content-addressed Merkle path form is disallowed on holder scope {}",
                holder_scope.name()
            ),
            Self::SagaRunScopeInvalidForStagingTemp => f.write_str(
                "saga_run scope is disallowed on filesystem staging temporary descriptors",
            ),
            Self::DirectoryPermissionInvalidForAtomicFileWrite => f.write_str(
                "directory_exclusive permission posture is invalid for atomic file writes",
            ),
            Self::PermissionDisallowedForHolderScope {
                holder_scope,
                permission_form,
            } => write!(
                f,
                "principal permission form {} is disallowed on holder scope {}",
                permission_form.name(),
                holder_scope.name()
            ),
            Self::AtomicWriteMaxBytesOutOfBounds {
                actual_max_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "atomic write max_payload_bytes {actual_max_bytes} lies outside {min_bytes}..={max_bytes}"
            ),
            Self::MemoryOnlySecretPersistenceRefused { material_kind } => write!(
                f,
                "memory-only secret material kind {} cannot be persisted on filesystem",
                material_kind.name()
            ),
            Self::CustodySecretEnvelopeDisallowedForScope { holder_scope } => write!(
                f,
                "custody-protected secret envelope persistence is disallowed on holder scope {}",
                holder_scope.name()
            ),
            Self::SingleUseByteLengthExceedsMaxPayload {
                declared_byte_length,
                max_payload_bytes,
            } => write!(
                f,
                "single-use declared byte length {declared_byte_length} exceeds atomic write max_payload_bytes {max_payload_bytes}"
            ),
            Self::OutputCustodyDisagreesWithPersistence {
                settled_output_custody,
            } => write!(
                f,
                "settled output custody mode {} disagrees with single-use or secret persistence posture",
                settled_output_custody.name()
            ),
            Self::MissingRequiredMerkleRootForm { holder_scope } => write!(
                f,
                "holder scope {} requires a verified Merkle root form descriptor",
                holder_scope.name()
            ),
            Self::InvalidPlaintextCasMerkleRootForm { actual_form } => {
                f.write_str("plaintext_cas_store requires plaintext ct_merkle_512_4k_v1 Merkle root form, got ")?;
                fmt_merkle_root_form(*actual_form, f)
            }
            Self::InvalidCiphertextStoreMerkleRootForm { actual_form } => {
                f.write_str("ciphertext_store requires ciphertext or sidecar Merkle root form, got ")?;
                fmt_merkle_root_form(*actual_form, f)
            }
            Self::UnexpectedMerkleRootFormForNonContentScope {
                holder_scope,
                unexpected_form,
            } => {
                write!(
                    f,
                    "non-content-addressed holder scope {} forbids Merkle root form ",
                    holder_scope.name()
                )?;
                fmt_merkle_root_form(*unexpected_form, f)
            }
            Self::InvalidCompensableFinalizerWiring { scope, action } => write!(
                f,
                "compensable finalizer leg requires (saga_finalizer, retire_provisional_backup), got ({}, {})",
                scope.name(),
                action.name()
            ),
            Self::InvalidCompensableCompensationWiring { scope, action } => write!(
                f,
                "compensable rollback leg requires (saga_compensation, restore_snapshot_or_remove_target), got ({}, {})",
                scope.name(),
                action.name()
            ),
            Self::RefusalAfterEffectWithoutPostAdmissionRefusal => f.write_str(
                "refusal_can_follow_effect cannot be true when can_refuse_after_admission is false",
            ),
            Self::CompensableFinalityMissingWiring => f.write_str(
                "compensable finality declaration requires a paired CompensableWiringDescriptor",
            ),
            Self::ResumableFinalityCarriesCompensableWiring => f.write_str(
                "resumable finality declaration cannot carry a CompensableWiringDescriptor",
            ),
            Self::ResumableFinalityCannotRefuseAfterEffect => f.write_str(
                "resumable finality declaration cannot raise a refusal after performing its effect",
            ),
            Self::RootDirectoryRequiresDirectoryExclusivePermission { actual_permission } => {
                write!(
                    f,
                    "root_directory path form requires directory_exclusive permission, got {}",
                    actual_permission.name()
                )
            }
            Self::InputSlotScopeMismatch {
                path_scope,
                write_scope,
            } => write!(
                f,
                "target path holder scope {} disagrees with atomic write holder scope {}",
                path_scope.name(),
                write_scope.name()
            ),
            Self::AtomicWriteSlotPermissionMismatch {
                slot_permission,
                write_permission,
            } => write!(
                f,
                "principal permission slot {} disagrees with atomic write target permission {}",
                slot_permission.name(),
                write_permission.name()
            ),
            Self::AtomicWriteSlotSingleUseMismatch {
                slot_single_use,
                write_single_use,
            } => {
                f.write_str("single-use slot ")?;
                fmt_optional_single_use_form(*slot_single_use, f)?;
                f.write_str(" disagrees with atomic write single-use form ")?;
                fmt_optional_single_use_form(*write_single_use, f)
            }
            Self::AtomicWriteSlotMerkleRootMismatch {
                slot_merkle_root_form,
                expected_merkle_root_form,
            } => {
                f.write_str("Merkle commitment root slot ")?;
                fmt_optional_merkle_root_form(*slot_merkle_root_form, f)?;
                f.write_str(" disagrees with expected Merkle root form ")?;
                fmt_optional_merkle_root_form(*expected_merkle_root_form, f)
            }
            Self::PlanHolderScopeMismatch {
                plan_scope,
                slot_scope,
            } => write!(
                f,
                "stage plan holder scope {} disagrees with input slot target path scope {}",
                plan_scope.name(),
                slot_scope.name()
            ),
            Self::ReadOnlyOperationCarriesIrreversibleFinality => f.write_str(
                "read_committed_entry operation cannot carry irreversible finality",
            ),
            Self::MutatingOperationRequiresIrreversibleFinality { operation_kind } => write!(
                f,
                "mutating filesystem operation {} requires an irreversible finality declaration",
                operation_kind.name()
            ),
            Self::AtomicWriteOperationMissingWriteForm => f.write_str(
                "atomic_temp_then_rename_write stage requires an AtomicWriteFormDescriptor",
            ),
            Self::NonWriteOperationCarriesAtomicWriteForm { operation_kind } => write!(
                f,
                "non-write filesystem operation {} cannot carry an AtomicWriteFormDescriptor",
                operation_kind.name()
            ),
            Self::CompensableWriteRequiresProvisionalBackupSwap => f.write_str(
                "compensable atomic_temp_then_rename_write stage requires provisional_backup_swap replacement policy",
            ),
            Self::MaxIoBytesOutOfBounds {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "filesystem max I/O bytes {actual_bytes} is out of bounds for ceiling {max_bytes}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "filesystem call deadline {actual_millis}ms lies outside {min_millis}..={max_millis}ms"
            ),
            Self::FingerprintContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "plan fingerprint public context byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::FingerprintTranscriptOverflow => {
                f.write_str("plan fingerprint transcript byte sizing overflowed")
            }
            Self::EmptyAdmittedOperations => {
                f.write_str("filesystem declaration admitted_operations must not be empty")
            }
            Self::EmptyAdmittedPathForms => {
                f.write_str("filesystem declaration admitted_path_forms must not be empty")
            }
            Self::AdmittedPathFormsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "filesystem declaration admitted_path_forms count {actual_count} exceeds maximum {max_count}"
            ),
            Self::DeclarationPathFormScopeMismatch {
                declaration_scope,
                path_form_scope,
            } => write!(
                f,
                "declared path form scope {} disagrees with member holder scope {}",
                path_form_scope.name(),
                declaration_scope.name()
            ),
            Self::EmptyAdmittedPermissionForms => {
                f.write_str("filesystem declaration admitted_permission_forms must not be empty")
            }
            Self::AdmittedAtomicWriteFormsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "filesystem declaration admitted_atomic_write_forms count {actual_count} exceeds maximum {max_count}"
            ),
            Self::MissingAdmittedAtomicWriteForms => f.write_str(
                "filesystem declaration admitting atomic_temp_then_rename_write requires at least one AtomicWriteFormDescriptor",
            ),
            Self::DeclarationAtomicWriteScopeMismatch {
                declaration_scope,
                write_form_scope,
            } => write!(
                f,
                "declared atomic write form scope {} disagrees with member holder scope {}",
                write_form_scope.name(),
                declaration_scope.name()
            ),
            Self::AdmittedSingleUseFormsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "filesystem declaration admitted_single_use_forms count {actual_count} exceeds maximum {max_count}"
            ),
            Self::AdmittedFinalityDeclarationsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "filesystem declaration admitted_finality_declarations count {actual_count} exceeds maximum {max_count}"
            ),
            Self::MissingAdmittedFinalityDeclarations => f.write_str(
                "filesystem declaration admitting irreversible operations requires at least one FilesystemFinalityDeclaration",
            ),
        }
    }
}

impl std::error::Error for FilesystemDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::PathDepthBelowMinimum { .. }
            | Self::PathDepthExceedsMaximum { .. }
            | Self::IdentityPartitionDisallowedForScope { .. }
            | Self::PlaintextCasRequiresCtMerkle512TwoLevel { .. }
            | Self::InvalidCiphertextStoreMerklePathForm { .. }
            | Self::ContentAddressingDisallowedForScope { .. }
            | Self::SagaRunScopeInvalidForStagingTemp
            | Self::DirectoryPermissionInvalidForAtomicFileWrite
            | Self::PermissionDisallowedForHolderScope { .. }
            | Self::AtomicWriteMaxBytesOutOfBounds { .. }
            | Self::MemoryOnlySecretPersistenceRefused { .. }
            | Self::CustodySecretEnvelopeDisallowedForScope { .. }
            | Self::SingleUseByteLengthExceedsMaxPayload { .. }
            | Self::OutputCustodyDisagreesWithPersistence { .. }
            | Self::MissingRequiredMerkleRootForm { .. }
            | Self::InvalidPlaintextCasMerkleRootForm { .. }
            | Self::InvalidCiphertextStoreMerkleRootForm { .. }
            | Self::UnexpectedMerkleRootFormForNonContentScope { .. }
            | Self::InvalidCompensableFinalizerWiring { .. }
            | Self::InvalidCompensableCompensationWiring { .. }
            | Self::RefusalAfterEffectWithoutPostAdmissionRefusal
            | Self::CompensableFinalityMissingWiring
            | Self::ResumableFinalityCarriesCompensableWiring
            | Self::ResumableFinalityCannotRefuseAfterEffect
            | Self::RootDirectoryRequiresDirectoryExclusivePermission { .. }
            | Self::InputSlotScopeMismatch { .. }
            | Self::AtomicWriteSlotPermissionMismatch { .. }
            | Self::AtomicWriteSlotSingleUseMismatch { .. }
            | Self::AtomicWriteSlotMerkleRootMismatch { .. }
            | Self::PlanHolderScopeMismatch { .. }
            | Self::ReadOnlyOperationCarriesIrreversibleFinality
            | Self::MutatingOperationRequiresIrreversibleFinality { .. }
            | Self::AtomicWriteOperationMissingWriteForm
            | Self::NonWriteOperationCarriesAtomicWriteForm { .. }
            | Self::CompensableWriteRequiresProvisionalBackupSwap
            | Self::MaxIoBytesOutOfBounds { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::FingerprintContextExceedsMaximum { .. }
            | Self::FingerprintTranscriptOverflow
            | Self::EmptyAdmittedOperations
            | Self::EmptyAdmittedPathForms
            | Self::AdmittedPathFormsExceedMaximum { .. }
            | Self::DeclarationPathFormScopeMismatch { .. }
            | Self::EmptyAdmittedPermissionForms
            | Self::AdmittedAtomicWriteFormsExceedMaximum { .. }
            | Self::MissingAdmittedAtomicWriteForms
            | Self::DeclarationAtomicWriteScopeMismatch { .. }
            | Self::AdmittedSingleUseFormsExceedMaximum { .. }
            | Self::AdmittedFinalityDeclarationsExceedMaximum { .. }
            | Self::MissingAdmittedFinalityDeclarations => None,
        }
    }
}
