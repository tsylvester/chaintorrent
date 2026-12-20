//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::PlatformPathsDeclarationError`].

use super::interface_descriptors::PlatformPathsDeclarationError;

impl std::fmt::Display for PlatformPathsDeclarationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => write!(
                f,
                "unrecognized platform-paths {} identifier spelling",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized platform-paths {} wire code: {wire_code}",
                domain.name()
            ),
            Self::PathBytesOutOfBounds {
                max_path_bytes,
                min_allowed,
                max_allowed,
            } => write!(
                f,
                "store-root path byte ceiling {max_path_bytes} lies outside [{min_allowed}, {max_allowed}]"
            ),
            Self::MissingStoreRootDescriptor { missing_root } => write!(
                f,
                "output forms omit required ST-02 store-root descriptor {}",
                missing_root.name()
            ),
            Self::StoreRootDescriptorKindMismatch { slot, actual_kind } => write!(
                f,
                "output forms map store-root slot {} to mismatched descriptor kind {}",
                slot.name(),
                actual_kind.name()
            ),
            Self::InconsistentStoreRootSlotSpec { slot } => write!(
                f,
                "output forms assign an inconsistent slot specification to store-root slot {}",
                slot.name()
            ),
            Self::IncompleteOutputFieldInheritance => f.write_str(
                "output forms carry an incomplete or altered output-field inheritance set",
            ),
            Self::DeadlineMillisOutOfBounds {
                deadline_millis,
                min_allowed,
                max_allowed,
            } => write!(
                f,
                "discovery deadline {deadline_millis} ms lies outside [{min_allowed}, {max_allowed}]"
            ),
            Self::RetryAttemptsExceedMaximum {
                max_retry_attempts,
                max_allowed,
            } => write!(
                f,
                "discovery retry attempts {max_retry_attempts} exceed maximum {max_allowed}"
            ),
            Self::RetryConfigInconsistentWithZeroAttempts => f.write_str(
                "retry configuration must use 0 ms backoff and empty transient failures when max_retry_attempts is 0",
            ),
            Self::RetryBackoffMillisOutOfBounds {
                retry_base_backoff_millis,
                min_allowed,
                max_allowed,
            } => write!(
                f,
                "retry base backoff {retry_base_backoff_millis} ms lies outside [{min_allowed}, {max_allowed}]"
            ),
            Self::EmptyRetryableTransientFailures => f.write_str(
                "retry-enabled discovery call bounds require at least one retryable transient failure class",
            ),
            Self::EmptyAcceptedPrincipalForms => f.write_str(
                "platform-paths member declaration requires at least one accepted principal form",
            ),
            Self::EmptySupportedArchitectures => f.write_str(
                "platform-paths member declaration requires at least one supported host architecture",
            ),
            Self::EmptySupportedPermissionScopes => f.write_str(
                "platform-paths member declaration requires at least one supported principal permission scope",
            ),
            Self::IncompleteRequiredSlotRelations { missing_relation } => write!(
                f,
                "platform-paths member declaration omits required slot relation {}",
                missing_relation.name()
            ),
            Self::EmptyAdmittedExecutionScopes => f.write_str(
                "platform-paths member declaration requires at least one admitted execution idempotency scope",
            ),
            Self::NonCrashSafeReadOnlyDeclaration => f.write_str(
                "read-only platform-paths member declaration must declare crash_repetition_safe = true",
            ),
            Self::PostAdmissionRefusalMustBeDeclared => f.write_str(
                "host-boundary platform-paths member declaration must declare post-admission refusal (can_raise_post_admission_refusal = true)",
            ),
            Self::PostEffectRefusalImpossibleForReadOnlyPort => f.write_str(
                "read-only platform-paths member declaration cannot declare post-effect refusal (can_refuse_after_own_effect = false)",
            ),
            Self::InnerFamilySelectionForbiddenOnLeafAdapter => f.write_str(
                "leaf platform-paths member declaration must declare has_inner_family_selections = false",
            ),
        }
    }
}

impl std::error::Error for PlatformPathsDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}
