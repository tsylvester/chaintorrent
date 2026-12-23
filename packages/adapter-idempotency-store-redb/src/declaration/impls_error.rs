//! [`RedbDeclarationError`] upstream conversions, secret-free [`std::fmt::Display`], and [`std::error::Error`] source delegation for [`super`].

use std::fmt;

use at_rest_cipher_port::declaration::AtRestCipherDeclarationError;
use clock_port::declaration::ClockDeclarationError;
use filesystem_port::declaration::FilesystemDeclarationError;
use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;

use super::interface::RedbDeclarationError;

impl From<IdempotencyStoreDeclarationError> for RedbDeclarationError {
    fn from(source: IdempotencyStoreDeclarationError) -> Self {
        Self::IdempotencyStore(source)
    }
}

impl From<ClockDeclarationError> for RedbDeclarationError {
    fn from(source: ClockDeclarationError) -> Self {
        Self::Clock(source)
    }
}

impl From<FilesystemDeclarationError> for RedbDeclarationError {
    fn from(source: FilesystemDeclarationError) -> Self {
        Self::Filesystem(source)
    }
}

impl From<AtRestCipherDeclarationError> for RedbDeclarationError {
    fn from(source: AtRestCipherDeclarationError) -> Self {
        Self::AtRestCipher(source)
    }
}

impl fmt::Display for RedbDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdempotencyStore(inner) => {
                write!(f, "redb idempotency store port declaration error: {inner}")
            }
            Self::Clock(inner) => write!(f, "redb inner clock port declaration error: {inner}"),
            Self::Filesystem(inner) => {
                write!(f, "redb inner filesystem port declaration error: {inner}")
            }
            Self::AtRestCipher(inner) => {
                write!(
                    f,
                    "redb inner at-rest cipher port declaration error: {inner}"
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized redb declaration identifier `{unrecognized_name}` for domain `{}`",
                domain.name()
            ),
            Self::UnexpectedMemberIdentifier { actual_identifier } => write!(
                f,
                "unexpected idempotency store member identifier `{}` for redb declaration",
                actual_identifier.name()
            ),
            Self::UnsupportedRecordVersionSet => write!(
                f,
                "redb declaration must support all retained settlement outcome record versions"
            ),
            Self::MemberSlotOrStageCeilingMismatch => write!(
                f,
                "redb member declaration slot or saga-stage ceiling does not match adapter limits"
            ),
            Self::PostAdmissionFailureFlagRequired => write!(
                f,
                "redb member declaration must advertise can_raise_post_admission_failure = true"
            ),
            Self::IrreversibleEffectFlagRequired => write!(
                f,
                "redb declaration must advertise performs_irreversible_side_effect = true"
            ),
            Self::PostEffectRefusalForbidden => write!(
                f,
                "redb declaration forbids can_refuse_after_irreversible_effect = true"
            ),
            Self::ScopePlanParamsMismatch { scope_kind } => write!(
                f,
                "holder_plan_params presence disagrees with declaration scope `{}`",
                scope_kind.name()
            ),
            Self::StaticCapabilitySetNarrowed => write!(
                f,
                "static_full_capability declaration must not narrow tables, operations, bounds, scan batch, or call deadline"
            ),
            Self::HolderCapabilitySetMismatch => write!(
                f,
                "holder_scoped member declaration capabilities disagree with holder_plan_params"
            ),
            Self::CallDeadlineOutOfBounds {
                min_millis,
                max_millis,
                actual_millis,
            } => write!(
                f,
                "redb declaration call_deadline_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::InnerDeadlineMismatch {
                declaration_deadline_millis,
                filesystem_deadline_millis,
            } => write!(
                f,
                "redb declaration call deadline {declaration_deadline_millis} ms disagrees with inner filesystem ceiling {filesystem_deadline_millis} ms"
            ),
            Self::UnexpectedInnerClockIdentifier { actual_identifier } => write!(
                f,
                "unexpected inner clock member identifier `{}` for redb declaration",
                actual_identifier.name()
            ),
            Self::InvalidInnerClockAuthorityScope {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "inner clock authority scope `{}` does not satisfy required `{}`",
                actual_scope.name(),
                expected_scope.name()
            ),
            Self::MissingInnerClockRequestForm { missing_form } => write!(
                f,
                "inner clock selection or declaration is missing required form {missing_form:?}"
            ),
            Self::UnexpectedInnerClockRequestForm { unexpected_form } => write!(
                f,
                "inner clock selection includes unrequested form {unexpected_form:?}"
            ),
            Self::UnexpectedInnerFilesystemIdentifier { actual_identifier } => write!(
                f,
                "unexpected inner filesystem member identifier `{}` for redb declaration",
                actual_identifier.name()
            ),
            Self::InvalidInnerFilesystemHolderScope {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "inner filesystem holder scope `{}` disagrees with required `{}`",
                actual_scope.name(),
                expected_scope.name()
            ),
            Self::MissingInnerFilesystemOperation { missing_operation } => write!(
                f,
                "inner filesystem selection or declaration is missing required operation `{}`",
                missing_operation.name()
            ),
            Self::UnexpectedInnerFilesystemOperation {
                unexpected_operation,
            } => write!(
                f,
                "inner filesystem selection includes unrequested operation `{}`",
                unexpected_operation.name()
            ),
            Self::MissingInnerFilesystemPathForm { missing_path_form } => write!(
                f,
                "inner filesystem selection or declaration is missing required path form {missing_path_form:?}"
            ),
            Self::UnexpectedInnerFilesystemPathForm {
                unexpected_path_form,
            } => write!(
                f,
                "inner filesystem selection includes unrequested path form {unexpected_path_form:?}"
            ),
            Self::MissingInnerFilesystemPermissionForm { missing_permission } => write!(
                f,
                "inner filesystem selection or declaration is missing required permission `{}`",
                missing_permission.name()
            ),
            Self::UnexpectedInnerFilesystemPermissionForm {
                unexpected_permission,
            } => write!(
                f,
                "inner filesystem selection includes unrequested permission `{}`",
                unexpected_permission.name()
            ),
            Self::InvalidInnerFilesystemFinalitySet => write!(
                f,
                "inner filesystem finality set does not satisfy required resumable finality"
            ),
            Self::InnerFilesystemIoCeilingMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "inner filesystem max_required_io_bytes {actual_bytes} disagrees with expected {expected_bytes}"
            ),
            Self::InnerFilesystemCapacityInsufficient {
                required_bytes,
                supported_bytes,
            } => write!(
                f,
                "inner filesystem max_supported_io_bytes {supported_bytes} is below required {required_bytes}"
            ),
            Self::InnerFilesystemDeadlineInsufficient {
                required_millis,
                supported_millis,
            } => write!(
                f,
                "inner filesystem max_supported_deadline_millis {supported_millis} is below required {required_millis}"
            ),
            Self::UnexpectedInnerAtRestIdentifier { actual_identifier } => write!(
                f,
                "unexpected inner at-rest cipher member identifier `{}` for redb declaration",
                actual_identifier.name()
            ),
            Self::InvalidInnerAtRestSuite {
                expected_suite,
                actual_suite,
            } => write!(
                f,
                "inner at-rest cipher suite `{}` disagrees with required `{}`",
                actual_suite.name(),
                expected_suite.name()
            ),
            Self::MissingInnerAtRestOperation { missing_operation } => write!(
                f,
                "inner at-rest cipher selection is missing required operation `{}`",
                missing_operation.name()
            ),
            Self::DisallowedInnerAtRestPurpose { disallowed_purpose } => write!(
                f,
                "inner at-rest cipher selection includes disallowed custody purpose `{}`",
                disallowed_purpose.name()
            ),
            Self::MissingInnerAtRestPurpose { missing_purpose } => write!(
                f,
                "inner at-rest cipher selection is missing required custody purpose `{}`",
                missing_purpose.name()
            ),
            Self::DisallowedInnerAtRestContextForm { disallowed_form } => write!(
                f,
                "inner at-rest cipher selection includes disallowed context form `{}`",
                disallowed_form.name()
            ),
            Self::MissingInnerAtRestContextForm { missing_form } => write!(
                f,
                "inner at-rest cipher selection or declaration is missing required context form `{}`",
                missing_form.name()
            ),
            Self::MemoryOnlyAtRestTargetForbidden { target_kind } => write!(
                f,
                "memory-only plaintext target `{}` is forbidden for durable at-rest custody",
                target_kind.name()
            ),
            Self::DisallowedInnerAtRestTargetKind { disallowed_target } => write!(
                f,
                "inner at-rest cipher selection includes disallowed plaintext target `{}`",
                disallowed_target.name()
            ),
            Self::MissingInnerAtRestTargetKind { missing_target } => write!(
                f,
                "inner at-rest cipher selection or declaration is missing required plaintext target `{}`",
                missing_target.name()
            ),
            Self::InnerAtRestPlaintextCeilingInsufficient {
                required_bytes,
                supported_bytes,
            } => write!(
                f,
                "inner at-rest cipher plaintext ceiling {supported_bytes} does not satisfy required {required_bytes}"
            ),
            Self::NamespaceNarrowingMismatch => write!(
                f,
                "holder-scoped redb declaration cannot be narrowed across a different namespace"
            ),
            Self::TableScopeWideningRefused { disallowed_table } => write!(
                f,
                "narrowing refused table scope widening to `{}`",
                disallowed_table.name()
            ),
            Self::OperationScopeWideningRefused {
                disallowed_operation,
            } => write!(
                f,
                "narrowing refused operation scope widening to `{}`",
                disallowed_operation.name()
            ),
            Self::LeaseBoundsWideningRefused {
                parent_min_millis,
                parent_max_millis,
                requested_min_millis,
                requested_max_millis,
            } => write!(
                f,
                "narrowing refused lease bounds widening from {parent_min_millis}..={parent_max_millis} to {requested_min_millis}..={requested_max_millis}"
            ),
            Self::RetentionBoundsWideningRefused {
                parent_min_millis,
                parent_max_millis,
                requested_min_millis,
                requested_max_millis,
            } => write!(
                f,
                "narrowing refused retention bounds widening from {parent_min_millis}..={parent_max_millis} to {requested_min_millis}..={requested_max_millis}"
            ),
            Self::ScanBatchWideningRefused {
                parent_max_records,
                requested_max_records,
            } => write!(
                f,
                "narrowing refused scan batch ceiling widening from {parent_max_records} to {requested_max_records}"
            ),
            Self::CallDeadlineWideningRefused {
                parent_deadline_millis,
                requested_deadline_millis,
            } => write!(
                f,
                "narrowing refused call deadline widening from {parent_deadline_millis} ms to {requested_deadline_millis} ms"
            ),
        }
    }
}

impl std::error::Error for RedbDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IdempotencyStore(inner) => Some(inner),
            Self::Clock(inner) => Some(inner),
            Self::Filesystem(inner) => Some(inner),
            Self::AtRestCipher(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnexpectedMemberIdentifier { .. }
            | Self::UnsupportedRecordVersionSet
            | Self::MemberSlotOrStageCeilingMismatch
            | Self::PostAdmissionFailureFlagRequired
            | Self::IrreversibleEffectFlagRequired
            | Self::PostEffectRefusalForbidden
            | Self::ScopePlanParamsMismatch { .. }
            | Self::StaticCapabilitySetNarrowed
            | Self::HolderCapabilitySetMismatch
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::InnerDeadlineMismatch { .. }
            | Self::UnexpectedInnerClockIdentifier { .. }
            | Self::InvalidInnerClockAuthorityScope { .. }
            | Self::MissingInnerClockRequestForm { .. }
            | Self::UnexpectedInnerClockRequestForm { .. }
            | Self::UnexpectedInnerFilesystemIdentifier { .. }
            | Self::InvalidInnerFilesystemHolderScope { .. }
            | Self::MissingInnerFilesystemOperation { .. }
            | Self::UnexpectedInnerFilesystemOperation { .. }
            | Self::MissingInnerFilesystemPathForm { .. }
            | Self::UnexpectedInnerFilesystemPathForm { .. }
            | Self::MissingInnerFilesystemPermissionForm { .. }
            | Self::UnexpectedInnerFilesystemPermissionForm { .. }
            | Self::InvalidInnerFilesystemFinalitySet
            | Self::InnerFilesystemIoCeilingMismatch { .. }
            | Self::InnerFilesystemCapacityInsufficient { .. }
            | Self::InnerFilesystemDeadlineInsufficient { .. }
            | Self::UnexpectedInnerAtRestIdentifier { .. }
            | Self::InvalidInnerAtRestSuite { .. }
            | Self::MissingInnerAtRestOperation { .. }
            | Self::DisallowedInnerAtRestPurpose { .. }
            | Self::MissingInnerAtRestPurpose { .. }
            | Self::DisallowedInnerAtRestContextForm { .. }
            | Self::MissingInnerAtRestContextForm { .. }
            | Self::MemoryOnlyAtRestTargetForbidden { .. }
            | Self::DisallowedInnerAtRestTargetKind { .. }
            | Self::MissingInnerAtRestTargetKind { .. }
            | Self::InnerAtRestPlaintextCeilingInsufficient { .. }
            | Self::NamespaceNarrowingMismatch
            | Self::TableScopeWideningRefused { .. }
            | Self::OperationScopeWideningRefused { .. }
            | Self::LeaseBoundsWideningRefused { .. }
            | Self::RetentionBoundsWideningRefused { .. }
            | Self::ScanBatchWideningRefused { .. }
            | Self::CallDeadlineWideningRefused { .. } => None,
        }
    }
}
