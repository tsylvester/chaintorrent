//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for all [`super`] error surfaces.

use std::fmt::{Display, Formatter};

use super::interface::{
    FilesystemPortContractViolation, FilesystemSubstituteControlError,
    FilesystemSubstituteSetupError, SubstituteFilesystemMemberError,
};

impl Display for FilesystemSubstituteSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidIntegrityKeyForm { actual_form } => write!(
                f,
                "filesystem substitute integrity key requires 32-byte wrapping_key, got {actual_form}"
            ),
            Self::AllZeroIntegrityKeyMaterial => {
                f.write_str("filesystem substitute integrity key must not be all-zero bytes")
            }
        }
    }
}

impl std::error::Error for FilesystemSubstituteSetupError {}

impl Display for FilesystemSubstituteControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} identifier wire code: {wire_code}",
                domain.name()
            ),
            Self::ScopeChangeForbidden {
                confined_scope,
                requested_scope,
            } => write!(
                f,
                "holder scope change forbidden: handle is confined to {}, requested {}",
                confined_scope.name(),
                requested_scope.name()
            ),
        }
    }
}

impl std::error::Error for FilesystemSubstituteControlError {}

impl Display for SubstituteFilesystemMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StorageVolumeUnavailable { operation_kind } => write!(
                f,
                "virtual filesystem storage volume unavailable during {}",
                operation_kind.name()
            ),
            Self::PrincipalPermissionDenied {
                holder_scope,
                operation_kind,
            } => write!(
                f,
                "principal permission denied on {} during {}",
                holder_scope.name(),
                operation_kind.name()
            ),
            Self::CallDeadlineElapsedBeforeEffect {
                operation_kind,
                deadline_millis,
            } => write!(
                f,
                "call deadline ({deadline_millis}ms) elapsed before effect during {}",
                operation_kind.name()
            ),
            Self::InterruptedAfterStagingBeforeRename { staging_key } => write!(
                f,
                "crash after complete staging before rename for {}",
                staging_key.staging_temp_file_name()
            ),
            Self::InterruptedDuringPartialStagingWrite { staging_key } => write!(
                f,
                "crash during partial staging write for {}",
                staging_key.staging_temp_file_name()
            ),
            Self::UnconfirmedMutationAfterCommit { operation_kind } => write!(
                f,
                "ambiguous crash after commit before confirmation during {}",
                operation_kind.name()
            ),
            Self::PostCommitParentSyncFailed { operation_kind } => write!(
                f,
                "post-commit parent directory sync failed during {}",
                operation_kind.name()
            ),
            Self::ReadOnlyStageDisallowsKeyResume { operation_kind } => write!(
                f,
                "read-only stage {} disallows ResumeByKey invocation",
                operation_kind.name()
            ),
            Self::WritePayloadExceedsStageCeiling {
                actual_bytes,
                declared_write_max_bytes,
                stage_max_io_bytes,
            } => write!(
                f,
                "write payload ({actual_bytes}B) exceeds write ceiling ({declared_write_max_bytes}B) or stage ceiling ({stage_max_io_bytes}B)"
            ),
            Self::ResumeExpectedBytesExceedStageCeiling {
                expected_bytes,
                declared_write_max_bytes,
                stage_max_io_bytes,
            } => write!(
                f,
                "resume expected bytes ({expected_bytes}B) exceed write ceiling ({declared_write_max_bytes}B) or stage ceiling ({stage_max_io_bytes}B)"
            ),
            Self::SingleUseDeploymentValueDisagreement => f.write_str(
                "decoded SingleUseDeploymentId bytes disagreed with IdentityPartitioned target deployment_id",
            ),
            Self::ContentAddressedMerkleRootDisagreement => f.write_str(
                "decoded MerkleRootProduct root disagreed with ContentAddressedMerkle target path",
            ),
            Self::ForeignPrincipalOwnershipRefused { holder_scope } => write!(
                f,
                "foreign principal ownership refused on {}",
                holder_scope.name()
            ),
            Self::OverPermissiveEntryRefused { holder_scope } => write!(
                f,
                "over-permissive shared access entry refused on {}",
                holder_scope.name()
            ),
            Self::SymbolicLinkOrReparsePointRefused { holder_scope } => write!(
                f,
                "symbolic link or reparse point refused on {}",
                holder_scope.name()
            ),
            Self::EntryKindConflict { expected, actual } => write!(
                f,
                "filesystem entry kind conflict: expected {}, found {}",
                expected.name(),
                actual.name()
            ),
            Self::PermissionPostureMismatch { expected, actual } => write!(
                f,
                "principal permission posture mismatch: expected {}, found {}",
                expected.name(),
                actual.name()
            ),
            Self::MissingCommittedEntry { holder_scope } => write!(
                f,
                "committed filesystem entry missing on {}",
                holder_scope.name()
            ),
            Self::CustodySecretRequiresExpectedSecretForm => f.write_str(
                "custody-protected secret file requires matching optional_expected_secret_form on read",
            ),
            Self::SecretFormDisagreementOnRead {
                expected_form,
                actual_form,
            } => write!(
                f,
                "secret form disagreement on read: expected {expected_form}, found {actual_form}"
            ),
            Self::ImmutableTargetAlreadyOccupied { holder_scope } => write!(
                f,
                "immutable CreateOrIdempotentMatch target already occupied with divergent state on {}",
                holder_scope.name()
            ),
            Self::CorruptedOrMismatchedStagedTemp { staging_key } => write!(
                f,
                "staged temp artifact {} is corrupted or disagrees with resume expectations",
                staging_key.staging_temp_file_name()
            ),
            Self::CorruptedCommittedEntryIntegrity { holder_scope } => write!(
                f,
                "committed regular file failed KMAC256 content-integrity verification on {}",
                holder_scope.name()
            ),
            Self::TargetStateDisagreesOnResume { holder_scope } => write!(
                f,
                "committed target disagreed with ResumeByKey expectations on {}",
                holder_scope.name()
            ),
            Self::MissingStagedTempAndCommittedTargetOnResume { staging_key } => write!(
                f,
                "neither staged temp {} nor committed target existed on ResumeByKey",
                staging_key.staging_temp_file_name()
            ),
            Self::MissingProvisionalBackupForRestore {
                provisional_staging_key,
            } => write!(
                f,
                "provisional backup {} missing for RestoreProvisionalBackup rollback",
                provisional_staging_key.provisional_backup_file_name()
            ),
            Self::NonEmptyDirectoryRemovalRefused { holder_scope } => write!(
                f,
                "non-empty directory removal refused on {}",
                holder_scope.name()
            ),
            Self::SingleUseTokenCommitFailed => {
                f.write_str("single-use token commit transition failed")
            }
            Self::FixtureScopeChangeForbidden {
                confined_scope,
                requested_scope,
            } => write!(
                f,
                "fixture controller scope change forbidden: confined to {}, requested {}",
                confined_scope.name(),
                requested_scope.name()
            ),
            Self::FixtureStagingPermissionDisallowed {
                holder_scope,
                permission,
            } => write!(
                f,
                "fixture staging permission {} disallowed on {}",
                permission.name(),
                holder_scope.name()
            ),
            Self::FixtureCustodySecretDisallowedForScope { holder_scope } => write!(
                f,
                "fixture custody-protected secret disallowed on {}",
                holder_scope.name()
            ),
            Self::FixturePayloadBytesExceedMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "fixture payload bytes ({actual_bytes}B) exceed maximum ({max_bytes}B)"
            ),
            Self::FixtureStagingTargetUnsupportedForCorruption { holder_scope } => write!(
                f,
                "fixture corruption unsupported on SameVolumeStagingTemp path in {}",
                holder_scope.name()
            ),
            Self::FixtureTargetAbsentForCorruption { holder_scope } => write!(
                f,
                "fixture corruption target absent on {}",
                holder_scope.name()
            ),
        }
    }
}

impl std::error::Error for SubstituteFilesystemMemberError {}

impl Display for FilesystemPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SampleCaseCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "port contract sample_case_count ({actual_count}) out of bounds [{min_count}, {max_count}]"
            ),
            Self::ZeroInitialTimestampConfigured => {
                f.write_str("port contract initial_unix_millis must be nonzero")
            }
            Self::ProducerBaselineContract(err) => {
                write!(f, "producer baseline contract violation: {err}")
            }
            Self::ConsumerBaselineContract(err) => {
                write!(f, "consumer baseline contract violation: {err}")
            }
            Self::SubjectPreparation { check, source } => write!(
                f,
                "subject preparation failed during {}: {source}",
                check.name()
            ),
            Self::FixtureControl { check, source } => {
                write!(
                    f,
                    "fixture control failed during {}: {source}",
                    check.name()
                )
            }
            Self::IdempotencyStoreSetup { check, source } => write!(
                f,
                "idempotency store substitute setup failed during {}: {source}",
                check.name()
            ),
            Self::IdempotencyStoreControl { check, source } => write!(
                f,
                "idempotency store substitute control failed during {}: {source}",
                check.name()
            ),
            Self::IdempotencyStoreCall { check, source } => write!(
                f,
                "idempotency store call failed during {}: {source}",
                check.name()
            ),
            Self::ReconcileCall { check, source } => write!(
                f,
                "reconcile_filesystem_stage failed during {}: {source}",
                check.name()
            ),
            Self::UnexpectedFilesystemError {
                check,
                operation_kind,
                source,
            } => write!(
                f,
                "unexpected filesystem error during {} ({}): {source}",
                check.name(),
                operation_kind.name()
            ),
            Self::ExpectedRefusalMissing {
                check,
                operation_kind,
            } => write!(
                f,
                "expected refusal succeeded during {} ({})",
                check.name(),
                operation_kind.name()
            ),
            Self::FailureDispositionMismatch {
                check,
                operation_kind,
                expected,
                actual,
            } => write!(
                f,
                "failure disposition mismatch during {} ({}): expected {}, got {}",
                check.name(),
                operation_kind.name(),
                expected.name(),
                actual.name()
            ),
            Self::SingleUseRecoveryViolation {
                check,
                operation_kind,
            } => write!(
                f,
                "single-use or custody-secret recovery violation during {} ({})",
                check.name(),
                operation_kind.name()
            ),
            Self::StateOrStagingInvariantMismatch {
                check,
                operation_kind,
            } => write!(
                f,
                "state or staging invariant mismatch during {} ({})",
                check.name(),
                operation_kind.name()
            ),
        }
    }
}

impl std::error::Error for FilesystemPortContractViolation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ProducerBaselineContract(inner) => Some(inner.as_ref()),
            Self::ConsumerBaselineContract(inner) => Some(inner.as_ref()),
            Self::SubjectPreparation { source, .. }
            | Self::FixtureControl { source, .. }
            | Self::UnexpectedFilesystemError { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreSetup { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreControl { source, .. } => Some(source.as_ref()),
            Self::IdempotencyStoreCall { source, .. } => Some(source.as_ref()),
            Self::ReconcileCall { source, .. } => Some(source.as_ref()),
            Self::SampleCaseCountOutOfBounds { .. }
            | Self::ZeroInitialTimestampConfigured
            | Self::ExpectedRefusalMissing { .. }
            | Self::FailureDispositionMismatch { .. }
            | Self::SingleUseRecoveryViolation { .. }
            | Self::StateOrStagingInvariantMismatch { .. } => None,
        }
    }
}
