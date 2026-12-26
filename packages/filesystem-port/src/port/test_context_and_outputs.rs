//! Unit tests for [`super::FilesystemPortCallPayload::validate_execution_context`] and [`super::FilesystemReadEntry`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::build_single_use_wrapper;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    build_merkle_root, build_merkle_root_product,
};

use crate::declaration::{
    FilesystemOperationKind, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PrincipalPermissionFormDescriptor,
    StagingTempKeyParams,
};

use super::{
    FilesystemEntryKind, FilesystemFreshInputOverrides, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemPortCallPayloadOverrides,
    FilesystemPortError, FilesystemReadContent, FilesystemReadEntry,
    FilesystemReadEntryParamsOverrides, FilesystemSingleUseToken, build_filesystem_fresh_input,
    build_filesystem_port_call_payload, build_filesystem_read_entry_params,
};

/// Covers: SI-05@v3, BRANCH-PAYLOAD-CONTEXT-SAGA-RUN-SCOPE-REFUSED, BRANCH-PAYLOAD-CONTEXT-OPERATION-ENVELOPE-MISMATCH, BRANCH-PAYLOAD-CONTEXT-READ-ONLY-CARRIES-FENCING-TOKEN, BRANCH-PAYLOAD-CONTEXT-MUTATION-MISSING-FENCING-TOKEN, BRANCH-PAYLOAD-CONTEXT-VALID-READ-OR-MUTATION-STAGING-KEY
/// Contract: FilesystemPortCallPayload::validate_execution_context refuses SagaRun keys, envelope operation mismatches, fencing tokens on ReadCommittedEntry, and missing fencing tokens on mutating stages, while returning Ok(None) on valid reads and Ok(Some(StagingTempKeyDescriptor)) on valid mutations and preserving single-use recovery.
/// Arrange: payloads covering SagaRun key, mismatched operation, fenced read, unfenced mutation, valid unfenced read, and valid fenced mutation carrying a SingleUseWrapper.
/// Act: evaluate validate_execution_context on all six payloads and extract recovered inputs from the fenced mutation payload.
/// Assert: each invalid payload returns its exact FilesystemPortError variant, valid read returns Ok(None), valid mutation returns Ok(Some(expected_staging_key)), and into_recovered_inputs recovers the SingleUseWrapper.
#[test]
fn payload_validates_execution_context_derives_staging_key_and_recovers_inputs() {
    // Arrange
    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let saga_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(saga_run_key),
        ..Default::default()
    });
    let mismatch_payload = build_filesystem_port_call_payload(Default::default());

    let read_fresh = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        directive: Some(FilesystemFreshOperationDirective::ReadEntry {
            missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
            optional_expected_secret_form: None,
        }),
        optional_write_payload: Some(None),
        ..Default::default()
    });
    let fenced_read_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            optional_fencing_token: Some(Some(build_fencing_token(Default::default()))),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(read_fresh)),
            ..Default::default()
        });
    let unfenced_mutation_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            optional_fencing_token: Some(None),
            ..Default::default()
        });

    let valid_read_fresh = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        directive: Some(FilesystemFreshOperationDirective::ReadEntry {
            missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
            optional_expected_secret_form: None,
        }),
        optional_write_payload: Some(None),
        ..Default::default()
    });
    let valid_read_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            envelope: Some(FilesystemInvocationEnvelope::Fresh(valid_read_fresh)),
            ..Default::default()
        });

    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let expected_staging_key =
        crate::declaration::StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
            idempotency_key: &key,
            fencing_token: token,
        })
        .expect("non-SagaRun lease grant derives staging key");
    let expected_mut_wrapper = build_single_use_wrapper(Default::default());
    let valid_mut_fresh = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
            build_single_use_wrapper(Default::default()),
        ))),
        ..Default::default()
    });
    let valid_mut_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(valid_mut_fresh)),
            ..Default::default()
        });

    // Act
    let saga_res =
        saga_payload.validate_execution_context(FilesystemOperationKind::AtomicTempThenRenameWrite);
    let mismatch_res =
        mismatch_payload.validate_execution_context(FilesystemOperationKind::RemoveScopedEntry);
    let fenced_read_res =
        fenced_read_payload.validate_execution_context(FilesystemOperationKind::ReadCommittedEntry);
    let unfenced_mut_res = unfenced_mutation_payload
        .validate_execution_context(FilesystemOperationKind::AtomicTempThenRenameWrite);
    let valid_read_res =
        valid_read_payload.validate_execution_context(FilesystemOperationKind::ReadCommittedEntry);
    let valid_mut_res = valid_mut_payload
        .validate_execution_context(FilesystemOperationKind::AtomicTempThenRenameWrite);
    let recovered = valid_mut_payload.into_recovered_inputs();

    // Assert
    assert_eq!(saga_res, Err(FilesystemPortError::SagaRunScopeDisallowed));
    assert_eq!(
        mismatch_res,
        Err(FilesystemPortError::EnvelopeOperationMismatch {
            expected_operation: FilesystemOperationKind::RemoveScopedEntry,
            actual_operation: FilesystemOperationKind::AtomicTempThenRenameWrite,
        })
    );
    assert_eq!(
        fenced_read_res,
        Err(FilesystemPortError::ReadOnlyOperationCarriesFencingToken)
    );
    assert_eq!(
        unfenced_mut_res,
        Err(FilesystemPortError::MutatingOperationRequiresFencingToken {
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        })
    );
    assert_eq!(valid_read_res, Ok(None));
    assert_eq!(valid_mut_res, Ok(Some(expected_staging_key)));
    let recovered_parts = recovered.expect("single-use token recovered").into_parts();
    assert_eq!(
        recovered_parts.single_use_wrappers,
        vec![expected_mut_wrapper]
    );
} // payload_validates_execution_context_derives_staging_key_and_recovers_inputs

/// Covers: SI-05@v3, PR-04@v3, BRANCH-READ-ENTRY-DIRECTORY-INVARIANTS-VIOLATION, BRANCH-READ-ENTRY-REGULAR-FILE-PERMISSION-OR-LENGTH-MISMATCH, BRANCH-READ-ENTRY-VALID
/// Contract: FilesystemReadEntry::try_new enforces directory permission/zero-byte/metadata-only/no-Merkle-root rules and regular-file non-directory-permission, content-presence, byte-ceiling, byte-length-agreement, and non-MemoryOnly secret custody invariants.
/// Arrange: four malformed Directory entries, five malformed RegularFile entries, and valid Directory, public RegularFile, and CustodyProtectedSecret RegularFile entries.
/// Act: evaluate FilesystemReadEntry::try_new across all invalid and valid parameter combinations.
/// Assert: each invalid parameter set returns its exact FilesystemPortError variant and valid entries expose exact accessors.
#[test]
fn read_entry_enforces_directory_and_regular_file_permission_length_and_custody_invariants() {
    // Arrange
    let root_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: Some(MerkleRootView::PlaintextPublic {
            root: build_merkle_root(Default::default()),
        }),
    });
    let memory_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 8,
        }),
        secret_bytes: Some(vec![0x11_u8; 8]),
    });
    let custody_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 8,
        }),
        secret_bytes: Some(vec![0x22_u8; 8]),
    });

    // Act
    let dir_wrong_perm = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            entry_kind: Some(FilesystemEntryKind::Directory),
            observed_permission: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
            ..Default::default()
        },
    ));
    let dir_nonzero_bytes = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            entry_kind: Some(FilesystemEntryKind::Directory),
            byte_length: Some(1),
            ..Default::default()
        },
    ));
    let dir_with_payload = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            entry_kind: Some(FilesystemEntryKind::Directory),
            byte_length: Some(0),
            content: Some(FilesystemReadContent::PublicOrAtRestCiphertext(Vec::new())),
            ..Default::default()
        },
    ));
    let dir_with_merkle = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            entry_kind: Some(FilesystemEntryKind::Directory),
            optional_verified_merkle_root: Some(Some(root_product.clone())),
            ..Default::default()
        },
    ));

    let file_dir_perm = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            observed_permission: Some(PrincipalPermissionFormDescriptor::DirectoryExclusive),
            ..Default::default()
        },
    ));
    let file_missing_content = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            content: Some(FilesystemReadContent::DirectoryMetadataOnly),
            ..Default::default()
        },
    ));
    let file_exceeds_max = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            byte_length: Some(MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1)),
            ..Default::default()
        },
    ));
    let file_len_mismatch = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            byte_length: Some(10),
            content: Some(FilesystemReadContent::PublicOrAtRestCiphertext(vec![
                1, 2, 3,
            ])),
            ..Default::default()
        },
    ));
    let file_memory_secret = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            content: Some(FilesystemReadContent::CustodyProtectedSecret(memory_secret)),
            ..Default::default()
        },
    ));

    let valid_dir = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            entry_kind: Some(FilesystemEntryKind::Directory),
            ..Default::default()
        },
    ))
    .expect("valid directory read entry");
    let valid_public_file = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            content: Some(FilesystemReadContent::PublicOrAtRestCiphertext(vec![
                10, 20, 30, 40,
            ])),
            ..Default::default()
        },
    ))
    .expect("valid public regular-file read entry");
    let valid_secret_file = FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            observed_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
            content: Some(FilesystemReadContent::CustodyProtectedSecret(
                custody_secret.clone(),
            )),
            optional_verified_merkle_root: Some(Some(root_product.clone())),
            ..Default::default()
        },
    ))
    .expect("valid custody-secret file read entry");

    // Assert
    assert_eq!(
        dir_wrong_perm,
        Err(FilesystemPortError::InvalidDirectoryReadEntry)
    );
    assert_eq!(
        dir_nonzero_bytes,
        Err(FilesystemPortError::InvalidDirectoryReadEntry)
    );
    assert_eq!(
        dir_with_payload,
        Err(FilesystemPortError::InvalidDirectoryReadEntry)
    );
    assert_eq!(
        dir_with_merkle,
        Err(FilesystemPortError::InvalidDirectoryReadEntry)
    );
    assert_eq!(
        file_dir_perm,
        Err(FilesystemPortError::DirectoryPermissionOnRegularFileRead {
            actual_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        })
    );
    assert_eq!(
        file_missing_content,
        Err(FilesystemPortError::RegularFileReadMissingContent)
    );
    assert_eq!(
        file_exceeds_max,
        Err(FilesystemPortError::ReadEntryBytesExceedMaximum {
            actual_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1),
            max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        })
    );
    assert_eq!(
        file_len_mismatch,
        Err(FilesystemPortError::ReadEntryByteLengthMismatch {
            declared_bytes: 10,
            actual_content_bytes: 3,
        })
    );
    assert_eq!(
        file_memory_secret,
        Err(FilesystemPortError::MemoryOnlyReadSecretFormRefused {
            material_kind: SecretMaterialKind::DecryptedCredential,
        })
    );
    assert_eq!(valid_dir.entry_kind(), FilesystemEntryKind::Directory);
    assert_eq!(
        valid_dir.observed_permission(),
        PrincipalPermissionFormDescriptor::DirectoryExclusive
    );
    assert_eq!(valid_dir.byte_length(), 0);
    assert_eq!(
        valid_dir.content(),
        &FilesystemReadContent::DirectoryMetadataOnly
    );
    assert_eq!(valid_dir.optional_verified_merkle_root(), None);
    assert_eq!(
        valid_public_file.entry_kind(),
        FilesystemEntryKind::RegularFile
    );
    assert_eq!(
        valid_public_file.observed_permission(),
        PrincipalPermissionFormDescriptor::FileReadWrite
    );
    assert_eq!(valid_public_file.byte_length(), 4);
    assert_eq!(
        valid_public_file.content(),
        &FilesystemReadContent::PublicOrAtRestCiphertext(vec![10, 20, 30, 40])
    );
    assert_eq!(valid_public_file.optional_verified_merkle_root(), None);
    assert_eq!(
        valid_secret_file.observed_permission(),
        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
    );
    assert_eq!(
        valid_secret_file.optional_verified_merkle_root(),
        Some(&root_product)
    );
    assert_eq!(
        valid_secret_file.content(),
        &FilesystemReadContent::CustodyProtectedSecret(custody_secret)
    );
} // read_entry_enforces_directory_and_regular_file_permission_length_and_custody_invariants
