//! Content-integrity and partial-staging constants, closed wire-coded substitute/harness identifiers, secret-free error surfaces, and named two-arm return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};

use crate::call::{FilesystemConsumerContractError, FilesystemProducerContractError};
use crate::declaration::{
    FilesystemHolderScope, FilesystemOperationKind, PrincipalPermissionFormDescriptor,
    StagingTempKeyDescriptor,
};
use crate::error::{FilesystemDisposition, FilesystemError};
use crate::port::FilesystemEntryKind;
use crate::reconcile::FilesystemReconcileError;

use super::interface_contract::{FilesystemPortContractReport, FilesystemSubstituteSubjectFactory};
use super::interface_substitute::{
    FilesystemPortSubstitute, SubstituteEntryAnomalyCleared, SubstituteEntryAnomalySeeded,
};

/// Fixed `256`-bit `SecretFormDescriptor::WrappingKey` byte width (`32`) required by [`FilesystemPortSubstitute`] and [`FilesystemSubstituteSubjectFactory`].
pub const SUBSTITUTE_INTEGRITY_KEY_BYTES: usize = 32;

/// Non-empty `47`-byte `NIST SP 800-185` `KMAC256` customization tag isolating per-file `64`-byte [`boundary_wrappers::secret_wrapper::KeyedDigest`] content-integrity tags.
pub const SUBSTITUTE_CONTENT_INTEGRITY_CUSTOMIZATION: &[u8] =
    b"chaintorrent.filesystem-substitute.integrity.v1";

/// Deterministic truncated partial-staging byte width (`1`) written to `{holder_root}/tmp/<staging_key>.tmp` under [`FilesystemSubstituteState::CrashAfterPartialStagingWrite`].
pub const SUBSTITUTE_PARTIAL_STAGING_TRUNCATED_BYTES: usize = 1;

/// Closed identifier naming every closed-set identifier domain in [`super`] for typed boundary refusals.
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ORDER
/// // Contract: FilesystemSubstituteDomain orders strictly in ascending ALL and wire_code order and round-trips canonical snake-case names and nonzero wire codes.
/// // Arrange: FilesystemSubstituteDomain::ALL collected from reverse order.
/// // Act: sort via BTreeSet and round-trip every variant through try_from_name and try_from_wire_code.
/// // Assert: BTreeSet order reproduces ALL with strictly ascending nonzero wire codes 1..=6 and exact round-trip identity.
/// use std::collections::BTreeSet;
/// use filesystem_port::port_substitute::{
///     FilesystemSubstituteControlError, FilesystemSubstituteDomain,
/// };
///
/// // Arrange
/// let mut reversed = FilesystemSubstituteDomain::ALL.to_vec();
/// reversed.reverse();
///
/// // Act
/// let ordered: Vec<FilesystemSubstituteDomain> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), FilesystemSubstituteDomain::ALL.as_slice());
/// for (idx, domain) in ordered.iter().copied().enumerate() {
///     let expected_code = u8::try_from(idx + 1).expect("domain count fits u8");
///     assert_eq!(domain.wire_code(), expected_code);
///     assert_eq!(FilesystemSubstituteDomain::try_from_name(domain.name())?, domain);
///     assert_eq!(FilesystemSubstituteDomain::try_from_wire_code(domain.wire_code())?, domain);
/// }
/// Ok::<(), FilesystemSubstituteControlError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemSubstituteDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Explicit outer-edge service state set (`"service_state"`, wire code `2_u8`).
    ServiceState,
    /// Seeded per-entry security anomaly set (`"entry_anomaly"`, wire code `3_u8`).
    EntryAnomaly,
    /// Staging artifact presence kind set (`"staging_presence"`, wire code `4_u8`).
    StagingPresence,
    /// Portable contract backing-store corruption kind set (`"corruption_kind"`, wire code `5_u8`).
    CorruptionKind,
    /// Port-contract verification check set (`"contract_check"`, wire code `6_u8`).
    ContractCheck,
}

/// Two-arm boundary admission return alias for [`FilesystemSubstituteDomain`].
pub type FilesystemSubstituteDomainSubstituteAdmissionReturn =
    Result<FilesystemSubstituteDomain, FilesystemSubstituteControlError>;

/// Closed explicit outer-edge refusal, deadline, and crash-window states for [`FilesystemPortSubstitute`] without adding mock variants to [`crate::declaration::FilesystemIdentifier`].
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ORDER
/// // Contract: FilesystemSubstituteState orders all eight states in strictly ascending ALL and wire_code order (1..=8) with round-tripping snake-case spellings.
/// // Arrange: FilesystemSubstituteState::ALL reversed.
/// // Act: sort through BTreeSet and round-trip endpoints via try_from_name and try_from_wire_code.
/// // Assert: BTreeSet order matches ALL, Healthy is wire code 1, and SettledPostCommitSyncFailure is wire code 8.
/// use std::collections::BTreeSet;
/// use filesystem_port::port_substitute::{
///     FilesystemSubstituteControlError, FilesystemSubstituteState,
/// };
///
/// // Arrange
/// let mut reversed = FilesystemSubstituteState::ALL.to_vec();
/// reversed.reverse();
///
/// // Act
/// let ordered: Vec<FilesystemSubstituteState> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), FilesystemSubstituteState::ALL.as_slice());
/// assert_eq!(ordered[0].name(), "healthy");
/// assert_eq!(ordered[0].wire_code(), 1_u8);
/// assert_eq!(ordered[7].name(), "settled_post_commit_sync_failure");
/// assert_eq!(ordered[7].wire_code(), 8_u8);
/// assert_eq!(FilesystemSubstituteState::try_from_name("healthy")?, FilesystemSubstituteState::Healthy);
/// assert_eq!(
///     FilesystemSubstituteState::try_from_wire_code(8_u8)?,
///     FilesystemSubstituteState::SettledPostCommitSyncFailure
/// );
/// Ok::<(), FilesystemSubstituteControlError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemSubstituteState {
    /// Normal deterministic stateful in-memory filesystem execution (`"healthy"`, wire code `1_u8`).
    Healthy,
    /// Outer-edge storage unavailability prior to any staging or target mutation (`"pre_effect_io_unavailable"`, wire code `2_u8`).
    PreEffectIoUnavailable,
    /// Outer-edge OS principal or directory ACL refusal prior to any mutation (`SI-05`, `"pre_effect_principal_access_denied"`, wire code `3_u8`).
    PreEffectPrincipalAccessDenied,
    /// Process-boundary `call_deadline_millis` expiry prior to any mutation or single-use commitment (`"deadline_elapsed_before_effect"`, wire code `4_u8`).
    DeadlineElapsedBeforeEffect,
    /// Complete verified `.tmp` staging written on `Fresh` `AtomicTempThenRenameWrite` while aborting before atomic rename (`PR-04`, `"crash_after_staging_before_rename"`, wire code `5_u8`).
    CrashAfterStagingBeforeRename,
    /// Incomplete corrupted partial `.tmp` artifact written on `Fresh` `AtomicTempThenRenameWrite` without touching committed target (`PR-04`, `"crash_after_partial_staging_write"`, wire code `6_u8`).
    CrashAfterPartialStagingWrite,
    /// Commits the requested disk mutation in memory before dropping the completion response (`"ambiguous_crash_after_rename_before_confirmation"`, wire code `7_u8`).
    AmbiguousCrashAfterRenameBeforeConfirmation,
    /// Commits the requested disk mutation before raising an observed post-effect parent-sync failure (`"settled_post_commit_sync_failure"`, wire code `8_u8`).
    SettledPostCommitSyncFailure,
}

/// Two-arm boundary admission return alias for [`FilesystemSubstituteState`].
pub type FilesystemSubstituteStateSubstituteAdmissionReturn =
    Result<FilesystemSubstituteState, FilesystemSubstituteControlError>;

/// Closed per-path `SI-05` principal-ownership, widened-permission, and symlink/reparse-point faults refused fail-closed before reading or mutating target entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemSubstituteEntryAnomaly {
    /// Entry owned by a foreign OS principal (`"foreign_principal_owned"`, wire code `1_u8`).
    ForeignPrincipalOwned,
    /// Entry carrying widened group/world or shared write/read permissions beyond intended principal (`"over_permissive_shared_access"`, wire code `2_u8`).
    OverPermissiveSharedAccess,
    /// Entry or traversed ancestor is a symbolic link or NTFS reparse point (`"symbolic_link_or_reparse_point"`, wire code `3_u8`).
    SymbolicLinkOrReparsePoint,
}

/// Two-arm boundary admission return alias for [`FilesystemSubstituteEntryAnomaly`].
pub type FilesystemSubstituteEntryAnomalySubstituteAdmissionReturn =
    Result<FilesystemSubstituteEntryAnomaly, FilesystemSubstituteControlError>;

/// Closed presence discriminant for `{holder_root}/tmp/` `.tmp` and `.bak` staging inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContractStagingPresenceKind {
    /// Staging artifact is absent from `{holder_root}/tmp/` (`"absent"`, wire code `1_u8`).
    Absent,
    /// Staging artifact is present in `{holder_root}/tmp/` (`"present"`, wire code `2_u8`).
    Present,
}

/// Two-arm boundary admission return alias for [`ContractStagingPresenceKind`].
pub type ContractStagingPresenceKindSubstituteAdmissionReturn =
    Result<ContractStagingPresenceKind, FilesystemSubstituteControlError>;

/// Secret-free `{holder_root}/tmp/` `.tmp` or `.bak` staging artifact observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContractStagingArtifactObservation {
    /// Staging artifact does not exist.
    Absent,
    /// Staging artifact exists with `byte_length` bytes.
    Present {
        /// Exact observed staging artifact byte length.
        byte_length: u64,
    },
}

/// Portable backing-store corruption kind executable identically in memory and on unprivileged local OS temporary directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemContractCorruptionKind {
    /// Truncate or inflate committed regular-file bytes without updating content-integrity metadata (`PR-04`, `"truncate_or_inflate_committed_bytes"`, wire code `1_u8`).
    TruncateOrInflateCommittedBytes,
    /// Widen target entry permissions beyond the intended principal (`SI-05`, `"widen_permissions_beyond_principal"`, wire code `2_u8`).
    WidenPermissionsBeyondPrincipal,
}

/// Two-arm boundary admission return alias for [`FilesystemContractCorruptionKind`].
pub type FilesystemContractCorruptionKindSubstituteAdmissionReturn =
    Result<FilesystemContractCorruptionKind, FilesystemSubstituteControlError>;

/// Closed identifier enumerating all ten port-contract verification checks executed by [`super::run_filesystem_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemPortContractCheck {
    /// Delegated `crate::call` producer and consumer baseline contract conformance (`"producer_and_consumer_baseline_conformance"`, wire code `1_u8`).
    ProducerAndConsumerBaselineConformance,
    /// Holder-scoped store isolation and confined-handle refusal enforcement (`"holder_scope_isolation_and_confinement"`, wire code `2_u8`).
    HolderScopeIsolationAndConfinement,
    /// Principal-permission posture verification and widened-access refusal (`"principal_permission_posture_and_widened_access_refusal"`, wire code `3_u8`).
    PrincipalPermissionPostureAndWidenedAccessRefusal,
    /// `PlaintextCasStore` `CT-MERKLE-512-4K-V1` atomic temp-then-rename commit and `ImmutableReadOnlyFile` seal (`"plaintext_cas_merkle_commit_and_immutable_seal"`, wire code `4_u8`).
    PlaintextCasMerkleCommitAndImmutableSeal,
    /// `CiphertextStore` single-tier sharding and commitment-scheme isolation (`"ciphertext_single_tier_sharding_and_scheme_isolation"`, wire code `5_u8`).
    CiphertextSingleTierShardingAndSchemeIsolation,
    /// `CustodyProtectedSecret` persistence and `MemoryOnly` exclusion (`"custody_protected_secret_persistence_and_memory_only_exclusion"`, wire code `6_u8`).
    CustodyProtectedSecretPersistenceAndMemoryOnlyExclusion,
    /// `ProvisionalBackupSwap` `.bak` finalization and rollback compensation (`"provisional_backup_swap_finalization_and_rollback"`, wire code `7_u8`).
    ProvisionalBackupSwapFinalizationAndRollback,
    /// Crash-staged `.tmp` promotion via `reconcile_filesystem_stage` (`"crash_staged_temp_promotion_via_reconcile"`, wire code `8_u8`).
    CrashStagedTempPromotionViaReconcile,
    /// Crash-after-rename target convergence and orphaned-`.tmp` cleanup (`"crash_after_rename_convergence_and_orphaned_temp_cleanup"`, wire code `9_u8`).
    CrashAfterRenameConvergenceAndOrphanedTempCleanup,
    /// Partial corrupted `.tmp` rejection and `SettledNoEffect` single-use custody release (`"partial_corrupted_staging_rejection_and_no_effect_custody_release"`, wire code `10_u8`).
    PartialCorruptedStagingRejectionAndNoEffectCustodyRelease,
}

/// Two-arm boundary admission return alias for [`FilesystemPortContractCheck`].
pub type FilesystemPortContractCheckSubstituteAdmissionReturn =
    Result<FilesystemPortContractCheck, FilesystemSubstituteControlError>;

/// Uniquely owned secret-free setup validation error returned by [`FilesystemPortSubstitute::try_new`] and [`FilesystemSubstituteSubjectFactory::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilesystemSubstituteSetupError {
    /// Integrity key did not carry `SecretFormDescriptor::WrappingKey { declared_byte_length: 32 }`.
    InvalidIntegrityKeyForm {
        /// Actual [`SecretFormDescriptor`] carried by the rejected integrity key.
        actual_form: SecretFormDescriptor,
    },
    /// `32`-byte `WrappingKey` carried degenerate all-zero secret bytes.
    AllZeroIntegrityKeyMaterial,
}

/// Direct two-arm construction return alias for [`FilesystemPortSubstitute::try_new`].
pub type FilesystemPortSubstituteTryNewReturn =
    Result<FilesystemPortSubstitute, FilesystemSubstituteSetupError>;

/// Direct two-arm construction return alias for [`FilesystemSubstituteSubjectFactory::try_new`].
pub type FilesystemSubstituteSubjectFactoryTryNewReturn =
    Result<FilesystemSubstituteSubjectFactory, FilesystemSubstituteSetupError>;

/// Uniquely owned secret-free boundary identifier and control validation error returned by closed identifier admissions and handle control methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesystemSubstituteControlError {
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain rejecting `unrecognized_name`.
        domain: FilesystemSubstituteDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire code (`0_u8` or out of range) matched no closed variant code in `domain`.
    UnknownWireCode {
        /// Identifier domain rejecting `wire_code`.
        domain: FilesystemSubstituteDomain,
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Attempted lateral re-scoping or widening outside the handle's confined [`FilesystemHolderScope`] (`SI-05`).
    ScopeChangeForbidden {
        /// Existing confining [`FilesystemHolderScope`].
        confined_scope: FilesystemHolderScope,
        /// Distinct requested [`FilesystemHolderScope`] rejected to enforce least authority.
        requested_scope: FilesystemHolderScope,
    },
}

/// Direct two-arm return alias for [`FilesystemPortSubstitute::derive_same_scope_handle`].
pub type DeriveSameScopeHandleReturn =
    Result<FilesystemPortSubstitute, FilesystemSubstituteControlError>;

/// Direct two-arm return alias for [`FilesystemPortSubstitute::seed_entry_anomaly`].
pub type SeedSubstituteEntryAnomalyReturn =
    Result<SubstituteEntryAnomalySeeded, FilesystemSubstituteControlError>;

/// Direct two-arm return alias for [`FilesystemPortSubstitute::clear_entry_anomaly`].
pub type ClearSubstituteEntryAnomalyReturn =
    Result<SubstituteEntryAnomalyCleared, FilesystemSubstituteControlError>;

/// Uniquely owned secret-free member error boxed as [`crate::error::BoxedFilesystemMemberError`] inside [`crate::error::FilesystemErrorCause::MemberSource`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubstituteFilesystemMemberError {
    /// Outer-edge virtual storage volume unavailability prior to any mutation.
    StorageVolumeUnavailable {
        /// Rejected operation kind.
        operation_kind: FilesystemOperationKind,
    },
    /// Outer-edge OS principal or directory ACL refusal prior to any mutation (`SI-05`).
    PrincipalPermissionDenied {
        /// Confined holder scope refusing access.
        holder_scope: FilesystemHolderScope,
        /// Rejected operation kind.
        operation_kind: FilesystemOperationKind,
    },
    /// Process-boundary `call_deadline_millis` expiry prior to any mutation or single-use commitment.
    CallDeadlineElapsedBeforeEffect {
        /// Rejected operation kind.
        operation_kind: FilesystemOperationKind,
        /// Declared call deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Simulated crash after complete verified `.tmp` staging before atomic rename (`PR-04`).
    InterruptedAfterStagingBeforeRename {
        /// Lease-fenced staging key written under `{holder_root}/tmp/`.
        staging_key: StagingTempKeyDescriptor,
    },
    /// Simulated crash after partial truncated `.tmp` staging write (`PR-04`).
    InterruptedDuringPartialStagingWrite {
        /// Lease-fenced staging key written partially under `{holder_root}/tmp/`.
        staging_key: StagingTempKeyDescriptor,
    },
    /// Simulated crash dropping completion confirmation after committing a disk mutation.
    UnconfirmedMutationAfterCommit {
        /// Mutating operation kind whose confirmation was lost.
        operation_kind: FilesystemOperationKind,
    },
    /// Simulated observed post-commit parent-directory sync failure after mutation settled.
    PostCommitParentSyncFailed {
        /// Mutating operation kind observing post-commit sync failure.
        operation_kind: FilesystemOperationKind,
    },
    /// `ResumeByKey` envelope presented on a read-only `ReadCommittedEntry` stage plan.
    ReadOnlyStageDisallowsKeyResume {
        /// Read-only operation kind refusing key-resume execution.
        operation_kind: FilesystemOperationKind,
    },
    /// `Fresh` atomic write payload exceeded either `write_form.max_payload_bytes()` or `plan_params.max_io_bytes()`.
    WritePayloadExceedsStageCeiling {
        /// Actual write payload byte length.
        actual_bytes: u64,
        /// Declared `write_form.max_payload_bytes()` ceiling.
        declared_write_max_bytes: u64,
        /// Declared `plan_params.max_io_bytes()` ceiling.
        stage_max_io_bytes: u64,
    },
    /// `ResumeByKey` `optional_expected_byte_length` exceeded either `write_form.max_payload_bytes()` or `plan_params.max_io_bytes()`.
    ResumeExpectedBytesExceedStageCeiling {
        /// Expected staged/committed byte length presented on resume.
        expected_bytes: u64,
        /// Declared `write_form.max_payload_bytes()` ceiling.
        declared_write_max_bytes: u64,
        /// Declared `plan_params.max_io_bytes()` ceiling.
        stage_max_io_bytes: u64,
    },
    /// Decoded `SingleUseDeploymentId` bytes disagreed with `IdentityPartitioned` `optional_deployment_id` bytes.
    SingleUseDeploymentValueDisagreement,
    /// Decoded `MerkleRootProduct` root disagreed with `ContentAddressedMerkle` target path `merkle_root` (`PR-04`).
    ContentAddressedMerkleRootDisagreement,
    /// Traversed or target entry carried `ForeignPrincipalOwned` anomaly (`SI-05`).
    ForeignPrincipalOwnershipRefused {
        /// Confined holder scope where foreign ownership was observed.
        holder_scope: FilesystemHolderScope,
    },
    /// Traversed or target entry carried `OverPermissiveSharedAccess` anomaly (`SI-05`).
    OverPermissiveEntryRefused {
        /// Confined holder scope where widened permissions were observed.
        holder_scope: FilesystemHolderScope,
    },
    /// Traversed or target entry carried `SymbolicLinkOrReparsePoint` anomaly (`SI-05`, `PR-04`).
    SymbolicLinkOrReparsePointRefused {
        /// Confined holder scope where symlink or reparse point was observed.
        holder_scope: FilesystemHolderScope,
    },
    /// Existing entry or traversed ancestor had an incompatible [`FilesystemEntryKind`].
    EntryKindConflict {
        /// Expected entry kind (`Directory` or `RegularFile`).
        expected: FilesystemEntryKind,
        /// Actual observed entry kind.
        actual: FilesystemEntryKind,
    },
    /// Existing entry's principal-permission posture disagreed with expected posture (`SI-05`).
    PermissionPostureMismatch {
        /// Expected intended-principal permission posture.
        expected: PrincipalPermissionFormDescriptor,
        /// Actual observed entry permission posture.
        actual: PrincipalPermissionFormDescriptor,
    },
    /// Committed entry was absent on `ReadCommittedEntry` under `RefuseWhenMissing`.
    MissingCommittedEntry {
        /// Confined holder scope where target entry was absent.
        holder_scope: FilesystemHolderScope,
    },
    /// Committed `CustodyProtectedSecret` regular file was read with `optional_expected_secret_form: None`.
    CustodySecretRequiresExpectedSecretForm,
    /// Committed `CustodyProtectedSecret` regular file disagreed with `optional_expected_secret_form`.
    SecretFormDisagreementOnRead {
        /// Expected [`SecretFormDescriptor`] supplied on read.
        expected_form: SecretFormDescriptor,
        /// Actual [`SecretFormDescriptor`] carried by the stored file.
        actual_form: SecretFormDescriptor,
    },
    /// `CreateOrIdempotentMatch` target already existed with divergent content, permission, or Merkle root (`PR-04`).
    ImmutableTargetAlreadyOccupied {
        /// Confined holder scope holding the immutable target.
        holder_scope: FilesystemHolderScope,
    },
    /// Staged `.tmp` artifact was partial/corrupted, oversized, or disagreed with persistence form or Merkle root (`PR-04`).
    CorruptedOrMismatchedStagedTemp {
        /// Staging key of the corrupted or mismatched `.tmp` artifact.
        staging_key: StagingTempKeyDescriptor,
    },
    /// Committed regular file failed `KMAC256` content-integrity digest verification (`PR-04`).
    CorruptedCommittedEntryIntegrity {
        /// Confined holder scope holding the corrupted committed file.
        holder_scope: FilesystemHolderScope,
    },
    /// Committed target disagreed with `ResumeByKey` expectations when `.tmp` was absent.
    TargetStateDisagreesOnResume {
        /// Confined holder scope holding the divergent committed target.
        holder_scope: FilesystemHolderScope,
    },
    /// Neither `{holder_root}/tmp/<staging_key>.tmp` nor committed target existed on `ResumeByKey` `AtomicWrite`.
    MissingStagedTempAndCommittedTargetOnResume {
        /// Prior staging key absent from `{holder_root}/tmp/`.
        staging_key: StagingTempKeyDescriptor,
    },
    /// `{holder_root}/tmp/<provisional_staging_key>.bak` was absent on `RestoreProvisionalBackup` rollback.
    MissingProvisionalBackupForRestore {
        /// Provisional staging key whose `.bak` snapshot was missing.
        provisional_staging_key: StagingTempKeyDescriptor,
    },
    /// Attempted to remove a committed directory that still contains child entries.
    NonEmptyDirectoryRemovalRefused {
        /// Confined holder scope containing the non-empty directory.
        holder_scope: FilesystemHolderScope,
    },
    /// Consuming `SingleUseWrapper::commit` or `SingleUseDeploymentId::commit` failed unexpectedly.
    SingleUseTokenCommitFailed,
    /// Fixture controller refused cross-scope target corruption outside `confined_scope`.
    FixtureScopeChangeForbidden {
        /// Confining holder scope of the fixture controller.
        confined_scope: FilesystemHolderScope,
        /// Distinct requested holder scope.
        requested_scope: FilesystemHolderScope,
    },
    /// Fixture controller refused directory or unadmitted permission posture on staged file seeding.
    FixtureStagingPermissionDisallowed {
        /// Confining holder scope of the fixture controller.
        holder_scope: FilesystemHolderScope,
        /// Disallowed permission posture.
        permission: PrincipalPermissionFormDescriptor,
    },
    /// Fixture controller refused `CustodyProtectedSecret` staging on a scope disallowing custody secrets.
    FixtureCustodySecretDisallowedForScope {
        /// Confining holder scope disallowing custody secrets.
        holder_scope: FilesystemHolderScope,
    },
    /// Fixture controller refused payload or corruption byte length exceeding `MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
    FixturePayloadBytesExceedMaximum {
        /// Rejected byte length.
        actual_bytes: u64,
        /// Inclusive maximum (`MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
        max_bytes: u64,
    },
    /// Fixture controller refused `corrupt_target_or_permission` against a `SameVolumeStagingTemp` path.
    FixtureStagingTargetUnsupportedForCorruption {
        /// Confining holder scope.
        holder_scope: FilesystemHolderScope,
    },
    /// Fixture controller refused `corrupt_target_or_permission` against an absent committed entry.
    FixtureTargetAbsentForCorruption {
        /// Confining holder scope where target was absent.
        holder_scope: FilesystemHolderScope,
    },
}

/// Move-only secret-free port-contract violation preserving collaborator errors via [`std::error::Error::source`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug, PartialEq, Eq)]
pub enum FilesystemPortContractViolation {
    /// `params.sample_case_count` lay outside `MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES..=MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES`.
    SampleCaseCountOutOfBounds {
        /// Rejected sample case count.
        actual_count: u32,
        /// Inclusive minimum sample case count (`1`).
        min_count: u32,
        /// Inclusive maximum sample case count (`256`).
        max_count: u32,
    },
    /// `params.initial_unix_millis` was `0_u64` (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestampConfigured,
    /// Delegated `crate::call::run_filesystem_producer_contract` failed during `ProducerAndConsumerBaselineConformance`.
    ProducerBaselineContract(Box<FilesystemProducerContractError>),
    /// Delegated `crate::call::run_filesystem_consumer_contract` failed during `ProducerAndConsumerBaselineConformance`.
    ConsumerBaselineContract(Box<FilesystemConsumerContractError>),
    /// `deps.subject_factory.prepare_contract_subject` failed during `check`.
    SubjectPreparation {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Underlying [`FilesystemError`] preserved intact.
        source: Box<FilesystemError>,
    },
    /// An `IFilesystemPortContractFixtureController` call failed during `check`.
    FixtureControl {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Underlying [`FilesystemError`] preserved intact.
        source: Box<FilesystemError>,
    },
    /// `IdempotencyStorePortSubstitute::try_new` failed during `check`.
    IdempotencyStoreSetup {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Underlying [`IdempotencyStoreSubstituteSetupError`] preserved intact.
        source: Box<IdempotencyStoreSubstituteSetupError>,
    },
    /// `IdempotencyStorePortSubstitute::advance_virtual_clock` failed during `check`.
    IdempotencyStoreControl {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Underlying [`IdempotencyStoreSubstituteControlError`] preserved intact.
        source: Box<IdempotencyStoreSubstituteControlError>,
    },
    /// An expected-valid `call_idempotency_store` step failed during `check`.
    IdempotencyStoreCall {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Underlying [`IdempotencyStoreError`] preserved intact.
        source: Box<IdempotencyStoreError>,
    },
    /// An expected-valid `reconcile_filesystem_stage` step failed during `check`.
    ReconcileCall {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Underlying [`FilesystemReconcileError`] preserved intact.
        source: Box<FilesystemReconcileError>,
    },
    /// An expected-valid `call_filesystem` or `IFilesystemPort::invoke` call returned `Err(source)`.
    UnexpectedFilesystemError {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Operation kind executed when the unexpected error occurred.
        operation_kind: FilesystemOperationKind,
        /// Underlying [`FilesystemError`] preserved intact.
        source: Box<FilesystemError>,
    },
    /// An expected refusal succeeded instead of returning `Err(FilesystemError)`.
    ExpectedRefusalMissing {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Operation kind that unexpectedly succeeded.
        operation_kind: FilesystemOperationKind,
    },
    /// An observed refusal returned a [`FilesystemDisposition`] differing from `expected`.
    FailureDispositionMismatch {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Operation kind whose refusal disposition diverged.
        operation_kind: FilesystemOperationKind,
        /// Expected [`FilesystemDisposition`].
        expected: FilesystemDisposition,
        /// Actual [`FilesystemDisposition`] observed.
        actual: FilesystemDisposition,
    },
    /// Pre-custody or `SettledNoEffect` single-use or custody-secret move recovery was absent or mismatched.
    SingleUseRecoveryViolation {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Operation kind exhibiting the recovery violation.
        operation_kind: FilesystemOperationKind,
    },
    /// Committed-entry, `{holder_root}/tmp/` `.tmp`/`.bak` presence, `ImmutableReadOnlyFile` seal, `ProvisionalBackupSwap` rollback, or `reconcile_filesystem_stage` settlement invariant failed.
    StateOrStagingInvariantMismatch {
        /// Active contract check phase.
        check: FilesystemPortContractCheck,
        /// Operation kind exhibiting the state or staging invariant mismatch.
        operation_kind: FilesystemOperationKind,
    },
}

/// Direct two-arm return alias for [`super::run_filesystem_port_contract`].
pub type FilesystemPortContractRunnerReturn =
    Result<FilesystemPortContractReport, FilesystemPortContractViolation>;

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalSubstituteIdentifierAdmissionReturn<T> =
    Result<T, FilesystemSubstituteControlError>;

/// Internal two-arm return alias for non-zero `32`-byte `WrappingKey` integrity-key setup validation.
pub(super) type InternalIntegrityKeyValidationReturn = Result<(), FilesystemSubstituteSetupError>;
