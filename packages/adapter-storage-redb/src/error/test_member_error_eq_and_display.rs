//! Unit tests for unconditional outer `PartialEq`/`Eq` and secret-free `Display`/`Debug`
//! formatting on [`RedbStorageError`] in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use filesystem_port::declaration::FilesystemDeclarationError;
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemRecoveredInputsOverrides, SyntheticFilesystemMemberErrorOverrides,
    build_filesystem_error, build_filesystem_recovered_inputs,
    build_synthetic_filesystem_member_error,
};
use storage_port::declaration::{
    StorageCheckpointOperationKind, StorageDeclarationError, StorageIdentifier,
    StorageRootIdentifier, StorageTableId,
};

use crate::declaration::RedbStorageDeclarationError;

use super::{
    RedbCommitPhase, RedbEngineFailureKind, RedbEngineFailureStage, RedbStorageError,
    RedbTableInvariantViolation,
};

/// Covers: XA-04@v4, BRANCH-MEMBER-ERROR-EQUALITY
/// Contract: RedbStorageError PartialEq/Eq compares variant discriminants and outer fields unconditionally, returning true on matching variants and outer fields (including Filesystem outer equality) and false on field or variant mismatches.
/// Arrange: matching and mismatched pairs across Engine, TableInvariant, and Filesystem variants (with distinct opaque SyntheticFilesystemMemberError labels sharing the same outer FilesystemDisposition and stage context).
/// Act: evaluate == and != across equal pairs, field-mismatch pairs, and cross-variant pairs.
/// Assert: matching pairs compare equal, field-mismatch and cross-variant pairs compare unequal, and Filesystem matches on outer boundary equality.
#[test]
fn member_error_equality_matches_outer_fields_and_rejects_mismatches() {
    // Arrange
    let engine_a = RedbStorageError::Engine {
        store_root: StorageRootIdentifier::JobStore,
        stage: RedbEngineFailureStage::TableAccess,
        kind: RedbEngineFailureKind::OutOfSpace,
        phase: RedbCommitPhase::PreDurableWrite,
    };
    let engine_b = RedbStorageError::Engine {
        store_root: StorageRootIdentifier::JobStore,
        stage: RedbEngineFailureStage::TableAccess,
        kind: RedbEngineFailureKind::OutOfSpace,
        phase: RedbCommitPhase::PreDurableWrite,
    };
    let engine_diff_kind = RedbStorageError::Engine {
        store_root: StorageRootIdentifier::JobStore,
        stage: RedbEngineFailureStage::TableAccess,
        kind: RedbEngineFailureKind::SchemaMismatch,
        phase: RedbCommitPhase::PreDurableWrite,
    };
    let table_err = RedbStorageError::TableInvariant {
        table_id: StorageTableId::Jobs,
        violation: RedbTableInvariantViolation::CompareAndSwapConflict,
    };
    let fs_a =
        RedbStorageError::Filesystem(Box::new(build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::PreEffectFailure),
            cause: Some(FilesystemErrorCause::MemberSource(Box::new(
                build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
                    label: Some("member-a".to_owned()),
                    code: Some(1),
                }),
            ))),
            ..FilesystemErrorOverrides::default()
        })));
    let fs_b =
        RedbStorageError::Filesystem(Box::new(build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::PreEffectFailure),
            cause: Some(FilesystemErrorCause::MemberSource(Box::new(
                build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
                    label: Some("member-b".to_owned()),
                    code: Some(2),
                }),
            ))),
            ..FilesystemErrorOverrides::default()
        })));
    let fs_diff_disp =
        RedbStorageError::Filesystem(Box::new(build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::SettledPostEffectFailure),
            ..FilesystemErrorOverrides::default()
        })));

    // Act
    let same_engine = engine_a == engine_b;
    let diff_engine = engine_a == engine_diff_kind;
    let cross_variant = engine_a == table_err;
    let same_fs_outer = fs_a == fs_b;
    let diff_fs_disp = fs_a == fs_diff_disp;

    // Assert
    assert!(same_engine);
    assert!(!diff_engine);
    assert!(!cross_variant);
    assert!(same_fs_outer);
    assert!(!diff_fs_disp);
} // member_error_equality_matches_outer_fields_and_rejects_mismatches

/// Covers: XA-03@v2, XA-04@v4, BRANCH-MEMBER-ERROR-DISPLAY-SECRET-FREE
/// Contract: all nine RedbStorageError variants render secret-free Display and Debug text prefixed by "redb" with canonical closed identifier spellings and zero raw secret bytes.
/// Arrange: all nine RedbStorageError variants, with Filesystem carrying a SecretWrapper containing marker bytes "SUPER_SECRET_KEY_BYTES_99" inside pre-custody recovered inputs.
/// Act: format all nine variants through Display and Debug.
/// Assert: every Display string starts with "redb", includes each variant's closed identifier spellings and deadline_millis where applicable, and neither Display nor Debug contains the raw secret marker bytes.
#[test]
fn member_error_display_and_debug_are_prefixed_and_secret_free() {
    // Arrange
    let secret_marker = "SUPER_SECRET_KEY_BYTES_99";
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: secret_marker.len(),
        },
        secret_bytes: secret_marker.as_bytes().to_vec(),
    })
    .expect("secret length matches declared_byte_length");
    let fs_with_secret = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(Vec::new()),
                single_use_deployment_ids: Some(Vec::new()),
                optional_custody_secret_payload: Some(Some(secret)),
            },
        ))),
        ..FilesystemErrorOverrides::default()
    });
    let cases: [(&str, RedbStorageError); 9] = [
        (
            "declaration",
            RedbStorageError::Declaration(Box::new(
                RedbStorageDeclarationError::DatabasePathNarrowingMismatch,
            )),
        ),
        (
            "storage_declaration",
            RedbStorageError::StorageDeclaration(Box::new(
                StorageDeclarationError::InvalidStorageDeclaration,
            )),
        ),
        (
            "filesystem_declaration",
            RedbStorageError::FilesystemDeclaration(Box::new(
                FilesystemDeclarationError::DirectoryPermissionInvalidForAtomicFileWrite,
            )),
        ),
        (
            "filesystem",
            RedbStorageError::Filesystem(Box::new(fs_with_secret)),
        ),
        (
            "plaintext_cas",
            RedbStorageError::StoreRootOutOfScope {
                store_root: StorageRootIdentifier::PlaintextCas,
            },
        ),
        (
            "value_encoding_malformed",
            RedbStorageError::TableInvariant {
                table_id: StorageTableId::CasIndex,
                violation: RedbTableInvariantViolation::ValueEncodingMalformed,
            },
        ),
        (
            "rollback_to_checkpoint",
            RedbStorageError::CheckpointPrecondition {
                store_root: StorageRootIdentifier::JobStore,
                operation_kind: StorageCheckpointOperationKind::RollbackToCheckpoint,
            },
        ),
        (
            "7500",
            RedbStorageError::CallDeadlineExceeded {
                store_root: StorageRootIdentifier::OwnedCiphertext,
                phase: RedbCommitPhase::InFlightCommit,
                deadline_millis: 7_500,
            },
        ),
        (
            "upgrade_required",
            RedbStorageError::Engine {
                store_root: StorageRootIdentifier::Configuration,
                stage: RedbEngineFailureStage::Compaction,
                kind: RedbEngineFailureKind::UpgradeRequired,
                phase: RedbCommitPhase::PostSettlement,
            },
        ),
    ];

    // Act
    let rendered: Vec<(&str, String, String)> = cases
        .iter()
        .map(|(expected_token, err)| (*expected_token, err.to_string(), format!("{err:?}")))
        .collect();

    // Assert
    let member_prefix = StorageIdentifier::Redb.name();
    for (expected_token, display_text, debug_text) in rendered {
        assert!(display_text.starts_with(member_prefix));
        assert!(display_text.contains(expected_token));
        assert!(!display_text.contains(secret_marker));
        assert!(!debug_text.contains(secret_marker));
    }
} // member_error_display_and_debug_are_prefixed_and_secret_free
