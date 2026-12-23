//! Unit tests covering OS I/O confinement, [`super::OsFilesystemFailureDetail`] kind projection, upstream source preservation, and secret-free formatting for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use filesystem_port::declaration::{
    FilesystemDeclarationDomain, FilesystemDeclarationError, FilesystemHolderScope,
    FilesystemPathFormKind, PrincipalPermissionFormDescriptor,
};
use filesystem_port::port::{
    CompensableRollbackMode, FilesystemEntryKind, FilesystemPortDomain, FilesystemPortError,
    StagingArtifactRole,
};

use super::interface::{
    OsFilesystemErrorAdmissionError, OsFilesystemErrorDomain, OsFilesystemFailureDetail,
    OsFilesystemFailureKind, OsFilesystemPhase, OsIoFailureKind, OsPermissionViolationKind,
};
use super::mock::{OsIoFailureParamsOverrides, build_os_io_failure_params};

const LOCAL_FAILURE_DETAILS: [(OsFilesystemFailureDetail, OsFilesystemFailureKind, &str); 17] = [
    (
        OsFilesystemFailureDetail::IoOperation {
            phase: OsFilesystemPhase::StagingWrite,
            io_kind: OsIoFailureKind::PermissionDenied,
            optional_raw_os_error: Some(13),
        },
        OsFilesystemFailureKind::IoOperation,
        "raw_os_error=13",
    ),
    (
        OsFilesystemFailureDetail::PermissionPosture {
            permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
            violation: OsPermissionViolationKind::ForeignPrincipalOwner,
        },
        OsFilesystemFailureKind::PermissionPosture,
        "foreign_principal_owner",
    ),
    (
        OsFilesystemFailureDetail::SymlinkOrReparsePoint {
            path_form_kind: FilesystemPathFormKind::NamedRelativeEntry,
            phase: OsFilesystemPhase::PathResolution,
        },
        OsFilesystemFailureKind::SymlinkOrReparsePoint,
        "path_resolution",
    ),
    (
        OsFilesystemFailureDetail::UnexpectedEntryKind {
            expected_kind: FilesystemEntryKind::RegularFile,
            phase: OsFilesystemPhase::EntryRead,
        },
        OsFilesystemFailureKind::UnexpectedEntryKind,
        "regular_file",
    ),
    (
        OsFilesystemFailureDetail::RootConfinementEscape {
            path_form_kind: FilesystemPathFormKind::IdentityPartitioned,
            phase: OsFilesystemPhase::PathResolution,
        },
        OsFilesystemFailureKind::RootConfinementEscape,
        "identity_partitioned",
    ),
    (
        OsFilesystemFailureDetail::CrossVolumeStagingMove {
            phase: OsFilesystemPhase::AtomicRename,
        },
        OsFilesystemFailureKind::CrossVolumeStagingMove,
        "atomic_rename",
    ),
    (
        OsFilesystemFailureDetail::HolderScopeMismatch {
            adapter_scope: FilesystemHolderScope::PlaintextCasStore,
            requested_scope: FilesystemHolderScope::CiphertextStore,
        },
        OsFilesystemFailureKind::HolderScopeMismatch,
        "ciphertext_store",
    ),
    (
        OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
            actual_bytes: 8_192,
            max_io_bytes: 4_096,
        },
        OsFilesystemFailureKind::WritePayloadExceedsMaxIo,
        "actual_bytes=8192",
    ),
    (
        OsFilesystemFailureDetail::ReadEntryExceedsMaxIo {
            actual_bytes: 16_384,
            max_io_bytes: 4_096,
        },
        OsFilesystemFailureKind::ReadEntryExceedsMaxIo,
        "actual_bytes=16384",
    ),
    (
        OsFilesystemFailureDetail::MerkleCommitmentMismatch {
            path_form_kind: FilesystemPathFormKind::ContentAddressedMerkle,
        },
        OsFilesystemFailureKind::MerkleCommitmentMismatch,
        "content_addressed_merkle",
    ),
    (
        OsFilesystemFailureDetail::MissingTargetEntry {
            path_form_kind: FilesystemPathFormKind::NamedRelativeEntry,
        },
        OsFilesystemFailureKind::MissingTargetEntry,
        "named_relative_entry",
    ),
    (
        OsFilesystemFailureDetail::IdempotentTargetContentMismatch {
            path_form_kind: FilesystemPathFormKind::ContentAddressedMerkle,
        },
        OsFilesystemFailureKind::IdempotentTargetContentMismatch,
        "content_addressed_merkle",
    ),
    (
        OsFilesystemFailureDetail::MissingProvisionalBackup {
            rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
        },
        OsFilesystemFailureKind::MissingProvisionalBackup,
        "restore_provisional_backup",
    ),
    (
        OsFilesystemFailureDetail::MissingStagingArtifact {
            artifact_role: StagingArtifactRole::StagingTemp,
        },
        OsFilesystemFailureKind::MissingStagingArtifact,
        "staging_temp",
    ),
    (
        OsFilesystemFailureDetail::ResumeByteLengthMismatch {
            expected_bytes: 512,
            actual_bytes: 256,
        },
        OsFilesystemFailureKind::ResumeByteLengthMismatch,
        "expected_bytes=512",
    ),
    (
        OsFilesystemFailureDetail::CallDeadlineExceeded {
            deadline_millis: 30_000,
            phase: OsFilesystemPhase::DeadlineEnforcement,
        },
        OsFilesystemFailureKind::CallDeadlineExceeded,
        "deadline_millis=30000",
    ),
    (
        OsFilesystemFailureDetail::BlockingTaskJoin {
            phase: OsFilesystemPhase::ParentDirectorySync,
        },
        OsFilesystemFailureKind::BlockingTaskJoin,
        "parent_directory_sync",
    ),
];

/// Covers: SI-05@v2, PR-04@v2, BRANCH-IO-KIND-KNOWN-CLASSIFICATION
/// Contract: all 18 named std::io::ErrorKind categories confine to their exact closed OsIoFailureKind variants.
/// Arrange: 18 (std::io::ErrorKind, expected OsIoFailureKind) pairs covering every named category.
/// Act: invoke OsIoFailureKind::from_io_error_kind on each std::io::ErrorKind.
/// Assert: each result equals its paired closed OsIoFailureKind variant.
#[test]
fn from_io_error_kind_maps_all_eighteen_named_categories() {
    // Arrange
    let table = [
        (std::io::ErrorKind::NotFound, OsIoFailureKind::NotFound),
        (
            std::io::ErrorKind::PermissionDenied,
            OsIoFailureKind::PermissionDenied,
        ),
        (
            std::io::ErrorKind::AlreadyExists,
            OsIoFailureKind::AlreadyExists,
        ),
        (
            std::io::ErrorKind::InvalidInput,
            OsIoFailureKind::InvalidInput,
        ),
        (
            std::io::ErrorKind::InvalidData,
            OsIoFailureKind::InvalidData,
        ),
        (std::io::ErrorKind::TimedOut, OsIoFailureKind::TimedOut),
        (
            std::io::ErrorKind::Interrupted,
            OsIoFailureKind::Interrupted,
        ),
        (std::io::ErrorKind::WouldBlock, OsIoFailureKind::WouldBlock),
        (std::io::ErrorKind::WriteZero, OsIoFailureKind::WriteZero),
        (
            std::io::ErrorKind::UnexpectedEof,
            OsIoFailureKind::UnexpectedEof,
        ),
        (
            std::io::ErrorKind::StorageFull,
            OsIoFailureKind::StorageFull,
        ),
        (
            std::io::ErrorKind::ReadOnlyFilesystem,
            OsIoFailureKind::ReadOnlyFilesystem,
        ),
        (
            std::io::ErrorKind::NotADirectory,
            OsIoFailureKind::NotADirectory,
        ),
        (
            std::io::ErrorKind::IsADirectory,
            OsIoFailureKind::IsADirectory,
        ),
        (
            std::io::ErrorKind::DirectoryNotEmpty,
            OsIoFailureKind::DirectoryNotEmpty,
        ),
        (
            std::io::ErrorKind::CrossesDevices,
            OsIoFailureKind::CrossesDevices,
        ),
        (
            std::io::ErrorKind::InvalidFilename,
            OsIoFailureKind::InvalidFilename,
        ),
        (
            std::io::ErrorKind::Unsupported,
            OsIoFailureKind::Unsupported,
        ),
    ];

    // Act
    let mapped: Vec<OsIoFailureKind> = table
        .iter()
        .map(|&(io_kind, _)| OsIoFailureKind::from_io_error_kind(io_kind))
        .collect();

    // Assert
    for (index, &(_, expected)) in table.iter().enumerate() {
        assert_eq!(mapped[index], expected);
    }
} // from_io_error_kind_maps_all_eighteen_named_categories

/// Covers: SI-05@v2, PR-04@v2, BRANCH-IO-KIND-OTHER-FALLBACK
/// Contract: std::io::ErrorKind::Other and unclassified ErrorKind variants fall back to OsIoFailureKind::Other.
/// Arrange: Other, BrokenPipe, ConnectionRefused, and AddrInUse ErrorKind values.
/// Act: call OsIoFailureKind::from_io_error_kind on each variant.
/// Assert: every call returns OsIoFailureKind::Other.
#[test]
fn from_io_error_kind_falls_back_to_other_for_other_and_unclassified_kinds() {
    // Arrange
    let fallback_kinds = [
        std::io::ErrorKind::Other,
        std::io::ErrorKind::BrokenPipe,
        std::io::ErrorKind::ConnectionRefused,
        std::io::ErrorKind::AddrInUse,
    ];

    // Act
    let results: Vec<OsIoFailureKind> = fallback_kinds
        .into_iter()
        .map(OsIoFailureKind::from_io_error_kind)
        .collect();

    // Assert
    for mapped in results {
        assert_eq!(mapped, OsIoFailureKind::Other);
    }
} // from_io_error_kind_falls_back_to_other_for_other_and_unclassified_kinds

/// Covers: SI-05@v2, PR-04@v2, BRANCH-DETAIL-FROM-IO-ERROR
/// Contract: OsFilesystemFailureDetail::from_io_error confines kind and raw_os_error while dropping std::io::Error and OS path text.
/// Arrange: a custom std::io::Error carrying raw path text "/var/holder/secret.key" and a raw OS error from_raw_os_error(2), both wrapped via build_os_io_failure_params.
/// Act: invoke OsFilesystemFailureDetail::from_io_error on both OsIoFailureParams values.
/// Assert: custom error yields optional_raw_os_error: None without retaining path text, and raw OS error preserves Some(2) and OsIoFailureKind::NotFound.
#[test]
fn failure_detail_from_io_error_confines_kind_and_raw_os_code_without_leaking_message() {
    // Arrange
    let custom_error =
        std::io::Error::new(std::io::ErrorKind::StorageFull, "/var/holder/secret.key");
    let custom_params = build_os_io_failure_params(
        &custom_error,
        OsIoFailureParamsOverrides {
            phase: Some(OsFilesystemPhase::StagingSync),
        },
    );
    let raw_os_error = std::io::Error::from_raw_os_error(2);
    let raw_params = build_os_io_failure_params(
        &raw_os_error,
        OsIoFailureParamsOverrides {
            phase: Some(OsFilesystemPhase::AtomicRename),
        },
    );

    // Act
    let custom_detail = OsFilesystemFailureDetail::from_io_error(custom_params);
    let raw_detail = OsFilesystemFailureDetail::from_io_error(raw_params);
    let rendered_custom = custom_detail.to_string();

    // Assert
    assert_eq!(
        custom_detail,
        OsFilesystemFailureDetail::IoOperation {
            phase: OsFilesystemPhase::StagingSync,
            io_kind: OsIoFailureKind::StorageFull,
            optional_raw_os_error: None,
        }
    );
    assert!(!rendered_custom.contains("/var/holder/secret.key"));
    assert_eq!(
        raw_detail,
        OsFilesystemFailureDetail::IoOperation {
            phase: OsFilesystemPhase::AtomicRename,
            io_kind: OsIoFailureKind::NotFound,
            optional_raw_os_error: Some(2),
        }
    );
} // failure_detail_from_io_error_confines_kind_and_raw_os_code_without_leaking_message

/// Covers: SI-05@v2, PR-04@v2, BRANCH-DETAIL-KIND-PROJECTION, BRANCH-DETAIL-SOURCE-ERROR-LOCAL
/// Contract: all 17 adapter-local OsFilesystemFailureDetail variants project their exact OsFilesystemFailureKind and return None from source_error.
/// Arrange: representative values of all 17 adapter-local and 5 upstream OsFilesystemFailureDetail variants paired with expected OsFilesystemFailureKind.
/// Act: evaluate kind() and source_error().is_none() across all 17 adapter-local variants and kind() across all 5 upstream variants.
/// Assert: kind() matches each expected OsFilesystemFailureKind, source_error() is None on all 17 local variants, and all 22 OsFilesystemFailureKind variants are bijectively covered.
#[test]
fn failure_detail_local_variants_project_exact_kinds_and_return_none_source() {
    // Arrange
    let upstream_pairs = [
        (
            OsFilesystemFailureDetail::Declaration(
                FilesystemDeclarationError::UnknownIdentifierName {
                    domain: FilesystemDeclarationDomain::HolderScope,
                    unrecognized_name: String::from("bad_scope"),
                },
            ),
            OsFilesystemFailureKind::Declaration,
        ),
        (
            OsFilesystemFailureDetail::Port(FilesystemPortError::UnknownIdentifierName {
                domain: FilesystemPortDomain::EntryKind,
                unrecognized_name: String::from("bad_entry"),
            }),
            OsFilesystemFailureKind::Port,
        ),
        (
            OsFilesystemFailureDetail::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            OsFilesystemFailureKind::SecretWrapper,
        ),
        (
            OsFilesystemFailureDetail::SingleUseWrapper(
                SingleUseWrapperError::ZeroDeclaredByteLength,
            ),
            OsFilesystemFailureKind::SingleUseWrapper,
        ),
        (
            OsFilesystemFailureDetail::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroFencingToken,
            ),
            OsFilesystemFailureKind::IdempotencyPrimitive,
        ),
    ];

    // Act
    let local_results: Vec<(OsFilesystemFailureKind, OsFilesystemFailureKind, bool)> =
        LOCAL_FAILURE_DETAILS
            .iter()
            .map(|(detail, expected_kind, _)| {
                (
                    detail.kind(),
                    *expected_kind,
                    detail.source_error().is_none(),
                )
            })
            .collect();
    let upstream_results: Vec<(OsFilesystemFailureKind, OsFilesystemFailureKind)> = upstream_pairs
        .iter()
        .map(|(detail, expected_kind)| (detail.kind(), *expected_kind))
        .collect();
    let seen_kinds: BTreeSet<OsFilesystemFailureKind> = local_results
        .iter()
        .map(|&(actual, _, _)| actual)
        .chain(upstream_results.iter().map(|&(actual, _)| actual))
        .collect();

    // Assert
    assert_eq!(local_results.len(), 17);
    assert_eq!(upstream_results.len(), 5);
    for (actual, expected, source_is_none) in local_results {
        assert_eq!(actual, expected);
        assert!(source_is_none);
    }
    for (actual, expected) in upstream_results {
        assert_eq!(actual, expected);
    }
    let all_kinds: BTreeSet<OsFilesystemFailureKind> =
        OsFilesystemFailureKind::ALL.into_iter().collect();
    assert_eq!(seen_kinds, all_kinds);
} // failure_detail_local_variants_project_exact_kinds_and_return_none_source

/// Covers: SI-05@v2, PR-04@v2, BRANCH-DETAIL-SOURCE-ERROR-UPSTREAM
/// Contract: all 5 upstream OsFilesystemFailureDetail variants expose their carried typed error intact via source_error().
/// Arrange: Declaration, Port, SecretWrapper, SingleUseWrapper, and IdempotencyPrimitive detail variants.
/// Act: call source_error() on each variant and downcast by shared reference to the concrete upstream error type.
/// Assert: each downcast succeeds and equals the exact carried upstream error value.
#[test]
fn failure_detail_upstream_variants_preserve_typed_source_errors_intact() {
    // Arrange
    let decl_inner = FilesystemDeclarationError::UnknownIdentifierName {
        domain: FilesystemDeclarationDomain::HolderScope,
        unrecognized_name: String::from("bad_scope"),
    };
    let port_inner = FilesystemPortError::UnknownIdentifierName {
        domain: FilesystemPortDomain::EntryKind,
        unrecognized_name: String::from("bad_entry"),
    };
    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let single_use_inner = SingleUseWrapperError::ZeroDeclaredByteLength;
    let idempotency_inner = IdempotencyPrimitiveError::ZeroFencingToken;

    let decl_detail = OsFilesystemFailureDetail::Declaration(decl_inner.clone());
    let port_detail = OsFilesystemFailureDetail::Port(port_inner.clone());
    let secret_detail = OsFilesystemFailureDetail::SecretWrapper(secret_inner);
    let single_use_detail = OsFilesystemFailureDetail::SingleUseWrapper(single_use_inner);
    let idempotency_detail = OsFilesystemFailureDetail::IdempotencyPrimitive(idempotency_inner);

    // Act
    let decl_source = decl_detail
        .source_error()
        .and_then(|err| err.downcast_ref::<FilesystemDeclarationError>());
    let port_source = port_detail
        .source_error()
        .and_then(|err| err.downcast_ref::<FilesystemPortError>());
    let secret_source = secret_detail
        .source_error()
        .and_then(|err| err.downcast_ref::<SecretWrapperError>());
    let single_use_source = single_use_detail
        .source_error()
        .and_then(|err| err.downcast_ref::<SingleUseWrapperError>());
    let idempotency_source = idempotency_detail
        .source_error()
        .and_then(|err| err.downcast_ref::<IdempotencyPrimitiveError>());

    // Assert
    assert_eq!(decl_source, Some(&decl_inner));
    assert_eq!(port_source, Some(&port_inner));
    assert_eq!(secret_source, Some(&secret_inner));
    assert_eq!(single_use_source, Some(&single_use_inner));
    assert_eq!(idempotency_source, Some(&idempotency_inner));
} // failure_detail_upstream_variants_preserve_typed_source_errors_intact

/// Covers: SI-05@v2, PR-04@v2, BRANCH-DETAIL-AND-ADMISSION-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display on every OsFilesystemFailureDetail and OsFilesystemErrorAdmissionError renders non-empty secret-free diagnostics naming closed-set spellings and variant fields, and OsFilesystemErrorAdmissionError::source returns None.
/// Arrange: all 22 OsFilesystemFailureDetail variants (plus IoOperation with optional_raw_os_error: None) paired with expected field tokens and both OsFilesystemErrorAdmissionError variants.
/// Act: format each value via Display and inspect std::error::Error::source on OsFilesystemErrorAdmissionError.
/// Assert: every Display string is non-empty and includes its failure kind spelling and variant-specific field or upstream text, and OsFilesystemErrorAdmissionError::source returns None on both variants.
#[test]
fn failure_detail_and_admission_error_display_secret_free_and_admission_source_is_none() {
    // Arrange
    let io_none_detail = OsFilesystemFailureDetail::IoOperation {
        phase: OsFilesystemPhase::DirectoryCreation,
        io_kind: OsIoFailureKind::AlreadyExists,
        optional_raw_os_error: None,
    };
    let upstream_details = [
        (
            OsFilesystemFailureDetail::Declaration(
                FilesystemDeclarationError::UnknownIdentifierName {
                    domain: FilesystemDeclarationDomain::HolderScope,
                    unrecognized_name: String::from("bad_scope"),
                },
            ),
            OsFilesystemFailureKind::Declaration,
            "bad_scope",
        ),
        (
            OsFilesystemFailureDetail::Port(FilesystemPortError::UnknownIdentifierName {
                domain: FilesystemPortDomain::EntryKind,
                unrecognized_name: String::from("bad_entry"),
            }),
            OsFilesystemFailureKind::Port,
            "bad_entry",
        ),
        (
            OsFilesystemFailureDetail::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            OsFilesystemFailureKind::SecretWrapper,
            "keyed digest key must not be empty",
        ),
        (
            OsFilesystemFailureDetail::SingleUseWrapper(
                SingleUseWrapperError::ZeroDeclaredByteLength,
            ),
            OsFilesystemFailureKind::SingleUseWrapper,
            "single-use public form descriptor declared byte length",
        ),
        (
            OsFilesystemFailureDetail::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroFencingToken,
            ),
            OsFilesystemFailureKind::IdempotencyPrimitive,
            "fencing token sequence",
        ),
    ];

    let unrecognized = OsFilesystemErrorAdmissionError::UnrecognizedName {
        domain: OsFilesystemErrorDomain::Phase,
        unrecognized_name: String::from("not_a_phase"),
    };
    let invalid_code = OsFilesystemErrorAdmissionError::InvalidWireCode {
        domain: OsFilesystemErrorDomain::IoFailureKind,
        wire_code: 99_u8,
    };

    // Act
    let mut detail_outputs: Vec<(OsFilesystemFailureKind, &str, String)> = LOCAL_FAILURE_DETAILS
        .iter()
        .map(|(detail, kind, expected_token)| (*kind, *expected_token, detail.to_string()))
        .collect();
    detail_outputs.push((
        OsFilesystemFailureKind::IoOperation,
        "raw_os_error=none",
        io_none_detail.to_string(),
    ));
    detail_outputs.extend(
        upstream_details
            .iter()
            .map(|(detail, kind, expected_token)| (*kind, *expected_token, detail.to_string())),
    );
    let unrecognized_text = unrecognized.to_string();
    let invalid_code_text = invalid_code.to_string();

    // Assert
    for (kind, expected_token, text) in &detail_outputs {
        assert!(!text.is_empty());
        assert!(
            text.contains(kind.name()),
            "expected Display {text:?} to include failure kind {}",
            kind.name()
        );
        assert!(
            text.contains(expected_token),
            "expected Display {text:?} to include variant token {expected_token:?}"
        );
    }
    assert!(unrecognized_text.contains("phase"));
    assert!(unrecognized_text.contains("not_a_phase"));
    assert!(unrecognized.source().is_none());
    assert!(invalid_code_text.contains("io_failure_kind"));
    assert!(invalid_code_text.contains("99"));
    assert!(invalid_code.source().is_none());
} // failure_detail_and_admission_error_display_secret_free_and_admission_source_is_none
