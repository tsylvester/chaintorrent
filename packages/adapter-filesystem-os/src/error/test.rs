//! Unit tests covering closed-set identifiers and canonical ordering for [`super`].

use std::collections::BTreeSet;
use std::fmt::Debug;

use super::interface::{
    OsFilesystemErrorAdmissionError, OsFilesystemErrorDomain, OsFilesystemFailureKind,
    OsFilesystemPhase, OsIoFailureKind, OsPermissionViolationKind,
};

fn assert_identifier_table<T>(
    domain: OsFilesystemErrorDomain,
    all: &[T],
    expected: &[(T, &'static str, u8)],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, OsFilesystemErrorAdmissionError>,
    from_wire: fn(u8) -> Result<T, OsFilesystemErrorAdmissionError>,
) where
    T: Copy
        + Ord
        + Debug
        + TryFrom<&'static str, Error = OsFilesystemErrorAdmissionError>
        + TryFrom<u8, Error = OsFilesystemErrorAdmissionError>,
{
    assert_eq!(all.len(), expected.len());
    let mut unique_names = BTreeSet::new();
    let mut unique_codes = BTreeSet::new();
    for (index, &(variant, expected_name, expected_code)) in expected.iter().enumerate() {
        assert_eq!(all[index], variant);
        assert_eq!(name_fn(variant), expected_name);
        assert_eq!(wire_fn(variant), expected_code);
        assert!(unique_names.insert(expected_name));
        assert!(unique_codes.insert(expected_code));
        assert_eq!(from_name(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(from_wire(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    assert_eq!(
        from_name("unrecognized_identifier"),
        Err(OsFilesystemErrorAdmissionError::UnrecognizedName {
            domain,
            unrecognized_name: String::from("unrecognized_identifier"),
        })
    );
    assert_eq!(
        T::try_from(""),
        Err(OsFilesystemErrorAdmissionError::UnrecognizedName {
            domain,
            unrecognized_name: String::new(),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(OsFilesystemErrorAdmissionError::InvalidWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    let out_of_range = u8::try_from(expected.len()).map_or(u8::MAX, |len| len.saturating_add(1_u8));
    assert_eq!(
        T::try_from(out_of_range),
        Err(OsFilesystemErrorAdmissionError::InvalidWireCode {
            domain,
            wire_code: out_of_range,
        })
    );
}

fn assert_strictly_ascending_order<T: Copy + Ord + Debug>(all: &[T], wire_fn: fn(T) -> u8) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_fn(pair[0]) < wire_fn(pair[1]));
    }
    let set: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed error identifier exposes canonical snake-case names and nonzero wire codes 1..=N, round-trips try_from_name/try_from_wire_code/TryFrom, and refuses unknown names, 0, and out-of-range codes.
/// Arrange: complete expected variant tables for OsFilesystemErrorDomain, OsFilesystemPhase, OsIoFailureKind, OsPermissionViolationKind, and OsFilesystemFailureKind.
/// Act: evaluate ALL, name, wire_code, try_from_name, try_from_wire_code, TryFrom<&str>, and TryFrom<u8> across valid and invalid inputs.
/// Assert: every variant matches its exact spelling and code, round-trips cleanly, and rejects unknown names, 0_u8, and N+1 with typed OsFilesystemErrorAdmissionError variants.
#[test]
fn closed_error_identifiers_round_trip_names_and_wire_codes_and_refuse_invalid_boundaries() {
    // Arrange
    let domains = [
        (OsFilesystemErrorDomain::Domain, "domain", 1_u8),
        (OsFilesystemErrorDomain::Phase, "phase", 2_u8),
        (
            OsFilesystemErrorDomain::IoFailureKind,
            "io_failure_kind",
            3_u8,
        ),
        (
            OsFilesystemErrorDomain::PermissionViolationKind,
            "permission_violation_kind",
            4_u8,
        ),
        (OsFilesystemErrorDomain::FailureKind, "failure_kind", 5_u8),
    ];
    let phases = [
        (OsFilesystemPhase::PathResolution, "path_resolution", 1_u8),
        (
            OsFilesystemPhase::DirectoryCreation,
            "directory_creation",
            2_u8,
        ),
        (
            OsFilesystemPhase::PermissionVerification,
            "permission_verification",
            3_u8,
        ),
        (OsFilesystemPhase::EntryRead, "entry_read", 4_u8),
        (OsFilesystemPhase::StagingWrite, "staging_write", 5_u8),
        (OsFilesystemPhase::StagingSync, "staging_sync", 6_u8),
        (
            OsFilesystemPhase::ProvisionalBackup,
            "provisional_backup",
            7_u8,
        ),
        (OsFilesystemPhase::AtomicRename, "atomic_rename", 8_u8),
        (
            OsFilesystemPhase::ParentDirectorySync,
            "parent_directory_sync",
            9_u8,
        ),
        (
            OsFilesystemPhase::BackupRetirement,
            "backup_retirement",
            10_u8,
        ),
        (
            OsFilesystemPhase::ProvisionalRollback,
            "provisional_rollback",
            11_u8,
        ),
        (OsFilesystemPhase::EntryRemoval, "entry_removal", 12_u8),
        (
            OsFilesystemPhase::DeadlineEnforcement,
            "deadline_enforcement",
            13_u8,
        ),
    ];
    let io_kinds = [
        (OsIoFailureKind::NotFound, "not_found", 1_u8),
        (OsIoFailureKind::PermissionDenied, "permission_denied", 2_u8),
        (OsIoFailureKind::AlreadyExists, "already_exists", 3_u8),
        (OsIoFailureKind::InvalidInput, "invalid_input", 4_u8),
        (OsIoFailureKind::InvalidData, "invalid_data", 5_u8),
        (OsIoFailureKind::TimedOut, "timed_out", 6_u8),
        (OsIoFailureKind::Interrupted, "interrupted", 7_u8),
        (OsIoFailureKind::WouldBlock, "would_block", 8_u8),
        (OsIoFailureKind::WriteZero, "write_zero", 9_u8),
        (OsIoFailureKind::UnexpectedEof, "unexpected_eof", 10_u8),
        (OsIoFailureKind::StorageFull, "storage_full", 11_u8),
        (
            OsIoFailureKind::ReadOnlyFilesystem,
            "read_only_filesystem",
            12_u8,
        ),
        (OsIoFailureKind::NotADirectory, "not_a_directory", 13_u8),
        (OsIoFailureKind::IsADirectory, "is_a_directory", 14_u8),
        (
            OsIoFailureKind::DirectoryNotEmpty,
            "directory_not_empty",
            15_u8,
        ),
        (OsIoFailureKind::CrossesDevices, "crosses_devices", 16_u8),
        (OsIoFailureKind::InvalidFilename, "invalid_filename", 17_u8),
        (OsIoFailureKind::Unsupported, "unsupported", 18_u8),
        (OsIoFailureKind::Other, "other", 19_u8),
    ];
    let violations = [
        (
            OsPermissionViolationKind::ForeignPrincipalOwner,
            "foreign_principal_owner",
            1_u8,
        ),
        (
            OsPermissionViolationKind::OverPermissiveAccessMode,
            "over_permissive_access_mode",
            2_u8,
        ),
        (
            OsPermissionViolationKind::ImmutableWriteSealMissing,
            "immutable_write_seal_missing",
            3_u8,
        ),
        (
            OsPermissionViolationKind::AclEnforcementUnsupported,
            "acl_enforcement_unsupported",
            4_u8,
        ),
        (
            OsPermissionViolationKind::PermissionApplicationDenied,
            "permission_application_denied",
            5_u8,
        ),
    ];
    let failure_kinds = [
        (OsFilesystemFailureKind::IoOperation, "io_operation", 1_u8),
        (
            OsFilesystemFailureKind::PermissionPosture,
            "permission_posture",
            2_u8,
        ),
        (
            OsFilesystemFailureKind::SymlinkOrReparsePoint,
            "symlink_or_reparse_point",
            3_u8,
        ),
        (
            OsFilesystemFailureKind::UnexpectedEntryKind,
            "unexpected_entry_kind",
            4_u8,
        ),
        (
            OsFilesystemFailureKind::RootConfinementEscape,
            "root_confinement_escape",
            5_u8,
        ),
        (
            OsFilesystemFailureKind::CrossVolumeStagingMove,
            "cross_volume_staging_move",
            6_u8,
        ),
        (
            OsFilesystemFailureKind::HolderScopeMismatch,
            "holder_scope_mismatch",
            7_u8,
        ),
        (
            OsFilesystemFailureKind::WritePayloadExceedsMaxIo,
            "write_payload_exceeds_max_io",
            8_u8,
        ),
        (
            OsFilesystemFailureKind::ReadEntryExceedsMaxIo,
            "read_entry_exceeds_max_io",
            9_u8,
        ),
        (
            OsFilesystemFailureKind::MerkleCommitmentMismatch,
            "merkle_commitment_mismatch",
            10_u8,
        ),
        (
            OsFilesystemFailureKind::MissingTargetEntry,
            "missing_target_entry",
            11_u8,
        ),
        (
            OsFilesystemFailureKind::IdempotentTargetContentMismatch,
            "idempotent_target_content_mismatch",
            12_u8,
        ),
        (
            OsFilesystemFailureKind::MissingProvisionalBackup,
            "missing_provisional_backup",
            13_u8,
        ),
        (
            OsFilesystemFailureKind::MissingStagingArtifact,
            "missing_staging_artifact",
            14_u8,
        ),
        (
            OsFilesystemFailureKind::ResumeByteLengthMismatch,
            "resume_byte_length_mismatch",
            15_u8,
        ),
        (
            OsFilesystemFailureKind::CallDeadlineExceeded,
            "call_deadline_exceeded",
            16_u8,
        ),
        (
            OsFilesystemFailureKind::BlockingTaskJoin,
            "blocking_task_join",
            17_u8,
        ),
        (OsFilesystemFailureKind::Declaration, "declaration", 18_u8),
        (OsFilesystemFailureKind::Port, "port", 19_u8),
        (
            OsFilesystemFailureKind::SecretWrapper,
            "secret_wrapper",
            20_u8,
        ),
        (
            OsFilesystemFailureKind::SingleUseWrapper,
            "single_use_wrapper",
            21_u8,
        ),
        (
            OsFilesystemFailureKind::IdempotencyPrimitive,
            "idempotency_primitive",
            22_u8,
        ),
    ];

    // Act & Assert
    assert_identifier_table(
        OsFilesystemErrorDomain::Domain,
        &OsFilesystemErrorDomain::ALL,
        &domains,
        OsFilesystemErrorDomain::name,
        OsFilesystemErrorDomain::wire_code,
        OsFilesystemErrorDomain::try_from_name,
        OsFilesystemErrorDomain::try_from_wire_code,
    );
    assert_identifier_table(
        OsFilesystemErrorDomain::Phase,
        &OsFilesystemPhase::ALL,
        &phases,
        OsFilesystemPhase::name,
        OsFilesystemPhase::wire_code,
        OsFilesystemPhase::try_from_name,
        OsFilesystemPhase::try_from_wire_code,
    );
    assert_identifier_table(
        OsFilesystemErrorDomain::IoFailureKind,
        &OsIoFailureKind::ALL,
        &io_kinds,
        OsIoFailureKind::name,
        OsIoFailureKind::wire_code,
        OsIoFailureKind::try_from_name,
        OsIoFailureKind::try_from_wire_code,
    );
    assert_identifier_table(
        OsFilesystemErrorDomain::PermissionViolationKind,
        &OsPermissionViolationKind::ALL,
        &violations,
        OsPermissionViolationKind::name,
        OsPermissionViolationKind::wire_code,
        OsPermissionViolationKind::try_from_name,
        OsPermissionViolationKind::try_from_wire_code,
    );
    assert_identifier_table(
        OsFilesystemErrorDomain::FailureKind,
        &OsFilesystemFailureKind::ALL,
        &failure_kinds,
        OsFilesystemFailureKind::name,
        OsFilesystemFailureKind::wire_code,
        OsFilesystemFailureKind::try_from_name,
        OsFilesystemFailureKind::try_from_wire_code,
    );
} // closed_error_identifiers_round_trip_names_and_wire_codes_and_refuse_invalid_boundaries

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks every variant in declaration order matching ALL, ascending wire_code, and BTreeSet iteration.
/// Arrange: ALL slices of all five closed error identifier enums.
/// Act: compare adjacent ALL pairs, compare wire_code values, and collect reversed slices into BTreeSet.
/// Assert: every adjacent pair is strictly ascending in Ord and wire_code, and BTreeSet traversal reproduces ALL identically.
#[test]
fn closed_error_identifiers_order_strictly_ascending_across_all_and_btreeset() {
    // Arrange
    let domains = OsFilesystemErrorDomain::ALL;
    let phases = OsFilesystemPhase::ALL;
    let io_kinds = OsIoFailureKind::ALL;
    let violations = OsPermissionViolationKind::ALL;
    let failure_kinds = OsFilesystemFailureKind::ALL;

    // Act & Assert
    assert_strictly_ascending_order(&domains, OsFilesystemErrorDomain::wire_code);
    assert_strictly_ascending_order(&phases, OsFilesystemPhase::wire_code);
    assert_strictly_ascending_order(&io_kinds, OsIoFailureKind::wire_code);
    assert_strictly_ascending_order(&violations, OsPermissionViolationKind::wire_code);
    assert_strictly_ascending_order(&failure_kinds, OsFilesystemFailureKind::wire_code);
} // closed_error_identifiers_order_strictly_ascending_across_all_and_btreeset
