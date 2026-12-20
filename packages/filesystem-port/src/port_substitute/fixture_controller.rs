//! [`IFilesystemPortContractFixtureController`] implementation on [`FilesystemPortSubstitute`] for staging seeding, staging inspection, and portable target/permission corruption.

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::declaration::{FilesystemOperationKind, MAX_ATOMIC_WRITE_PAYLOAD_BYTES};
use crate::error::{
    BoxedFilesystemMemberError, FilesystemError, FilesystemErrorNewParams,
    FilesystemNonEmptyStageRecovery, FilesystemPreCustodyDisposition, FilesystemRecoveredInputs,
    FilesystemStageRecoveredInputsParams, FilesystemTypedFailure,
};
use crate::port::{
    FilesystemEntryKind, FilesystemTargetPath, FilesystemTargetPathSpec, FilesystemWriteContent,
    StagingArtifactRole,
};

use super::interface::{
    ContractStagingArtifactObservation, ContractStagingArtifactSeeded, ContractTargetCorrupted,
    CorruptContractTargetFuture, CorruptContractTargetParams, CorruptContractTargetPayload,
    FilesystemContractCorruptionKind, FilesystemPortSubstitute, FilesystemSubstituteEntryAnomaly,
    IFilesystemPortContractFixtureController, InspectContractStagingArtifactFuture,
    InspectContractStagingArtifactParams, InspectContractStagingArtifactPayload,
    SeedContractStagingArtifactFuture, SeedContractStagingArtifactParams,
    SeedContractStagingArtifactPayload, SubstituteFilesystemMemberError,
};
use super::interface_substitute::{
    ScopeVirtualTree, StoredCommittedEntry, StoredFilePayload, StoredStagingArtifact,
    VirtualAnomalyKey,
};
use super::virtual_tree::{
    build_stage_error_context_infallible, canonical_committed_segments,
    compute_content_integrity_digest, scrub_stored_payload, stored_payload_byte_len,
};

fn fixture_value_refusal(
    substitute: &FilesystemPortSubstitute,
    operation_kind: FilesystemOperationKind,
    optional_target_path: Option<&FilesystemTargetPath>,
    source: BoxedFilesystemMemberError,
    optional_secret_recovery: Option<SecretWrapper>,
) -> FilesystemError {
    let stage_context = build_stage_error_context_infallible(
        substitute.declaration.holder_scope(),
        operation_kind,
        Some(substitute.declaration.identifier()),
        optional_target_path,
        None,
        None,
    );
    let optional_recovered_inputs = optional_secret_recovery.map(|secret| {
        FilesystemRecoveredInputs::from_stage_inputs(FilesystemStageRecoveredInputsParams {
            recovery: FilesystemNonEmptyStageRecovery::CustodySecret {
                custody_secret_payload: secret,
            },
        })
    });
    FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::PreCustodyMember {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            source,
            optional_recovered_inputs,
        },
    })
}

impl IFilesystemPortContractFixtureController for FilesystemPortSubstitute {
    fn seed_staging_artifact<'a>(
        &'a self,
        params: SeedContractStagingArtifactParams,
        payload: SeedContractStagingArtifactPayload,
    ) -> SeedContractStagingArtifactFuture<'a> {
        let confined_scope = self.declaration.holder_scope();
        let operation_kind = FilesystemOperationKind::AtomicTempThenRenameWrite;

        let recover_secret = |content: FilesystemWriteContent| match content {
            FilesystemWriteContent::CustodyProtectedSecret(secret) => Some(secret),
            FilesystemWriteContent::PublicOrAtRestCiphertext(_) => None,
        };

        if params.applied_permission.is_directory_posture()
            || !params
                .applied_permission
                .is_admitted_for_holder_scope(confined_scope)
        {
            let err = fixture_value_refusal(
                self,
                operation_kind,
                None,
                Box::new(
                    SubstituteFilesystemMemberError::FixtureStagingPermissionDisallowed {
                        holder_scope: confined_scope,
                        permission: params.applied_permission,
                    },
                ),
                recover_secret(payload.content),
            );
            return Box::pin(std::future::ready(Err(err)));
        }

        let (stored_payload, byte_length) = match payload.content {
            FilesystemWriteContent::CustodyProtectedSecret(secret) => {
                if !confined_scope.allows_custody_protected_secret_envelope() {
                    let err = fixture_value_refusal(
                        self,
                        operation_kind,
                        None,
                        Box::new(
                            SubstituteFilesystemMemberError::FixtureCustodySecretDisallowedForScope {
                                holder_scope: confined_scope,
                            },
                        ),
                        Some(secret),
                    );
                    return Box::pin(std::future::ready(Err(err)));
                }
                if let Err(secret_err) = secret.expose_for_custody() {
                    let err = fixture_value_refusal(
                        self,
                        operation_kind,
                        None,
                        Box::new(secret_err),
                        Some(secret),
                    );
                    return Box::pin(std::future::ready(Err(err)));
                }
                let declared_len = secret.form_descriptor().declared_byte_length();
                let Ok(len_u64) = u64::try_from(declared_len) else {
                    let err = fixture_value_refusal(
                        self,
                        operation_kind,
                        None,
                        Box::new(
                            SubstituteFilesystemMemberError::FixturePayloadBytesExceedMaximum {
                                actual_bytes: u64::MAX,
                                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                            },
                        ),
                        Some(secret),
                    );
                    return Box::pin(std::future::ready(Err(err)));
                };
                if len_u64 > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
                    let err = fixture_value_refusal(
                        self,
                        operation_kind,
                        None,
                        Box::new(
                            SubstituteFilesystemMemberError::FixturePayloadBytesExceedMaximum {
                                actual_bytes: len_u64,
                                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                            },
                        ),
                        Some(secret),
                    );
                    return Box::pin(std::future::ready(Err(err)));
                }
                (StoredFilePayload::CustodyProtectedSecret(secret), len_u64)
            }
            FilesystemWriteContent::PublicOrAtRestCiphertext(bytes) => {
                let Ok(len_u64) = u64::try_from(bytes.len()) else {
                    let err = fixture_value_refusal(
                        self,
                        operation_kind,
                        None,
                        Box::new(
                            SubstituteFilesystemMemberError::FixturePayloadBytesExceedMaximum {
                                actual_bytes: u64::MAX,
                                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                            },
                        ),
                        None,
                    );
                    return Box::pin(std::future::ready(Err(err)));
                };
                if len_u64 > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
                    let err = fixture_value_refusal(
                        self,
                        operation_kind,
                        None,
                        Box::new(
                            SubstituteFilesystemMemberError::FixturePayloadBytesExceedMaximum {
                                actual_bytes: len_u64,
                                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                            },
                        ),
                        None,
                    );
                    return Box::pin(std::future::ready(Err(err)));
                }
                (StoredFilePayload::PublicOrAtRestCiphertext(bytes), len_u64)
            }
        };

        let integrity_digest =
            compute_content_integrity_digest(&self.integrity_key, &stored_payload);
        let artifact = StoredStagingArtifact {
            permission: params.applied_permission,
            payload: stored_payload,
            optional_merkle_root: payload.optional_merkle_root,
            integrity_digest,
            corrupted_partial: false,
        };

        let mut guard = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tree = guard
            .scopes
            .entry(confined_scope)
            .or_insert_with(ScopeVirtualTree::empty);
        tree.root_directory_created = true;
        tree.staging_directory_created = true;
        match params.artifact_role {
            StagingArtifactRole::StagingTemp => {
                let name = params.staging_key.staging_temp_file_name().to_owned();
                if let Some(mut prior) = tree.staging_temps.insert(name, artifact) {
                    scrub_stored_payload(&mut prior.payload);
                }
            }
            StagingArtifactRole::ProvisionalBackup => {
                let name = params.staging_key.provisional_backup_file_name().to_owned();
                if let Some(mut prior) = tree.provisional_backups.insert(name, artifact) {
                    scrub_stored_payload(&mut prior.payload);
                }
            }
        }
        drop(guard);

        Box::pin(std::future::ready(Ok(ContractStagingArtifactSeeded {
            holder_scope: confined_scope,
            byte_length,
        })))
    }

    fn inspect_staging_artifact<'a>(
        &'a self,
        params: InspectContractStagingArtifactParams,
        _payload: InspectContractStagingArtifactPayload,
    ) -> InspectContractStagingArtifactFuture<'a> {
        let confined_scope = self.declaration.holder_scope();
        let guard = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let observation = match guard.scopes.get(&confined_scope) {
            None => ContractStagingArtifactObservation::Absent,
            Some(tree) => {
                let found = match params.artifact_role {
                    StagingArtifactRole::StagingTemp => tree
                        .staging_temps
                        .get(params.staging_key.staging_temp_file_name()),
                    StagingArtifactRole::ProvisionalBackup => tree
                        .provisional_backups
                        .get(params.staging_key.provisional_backup_file_name()),
                };
                match found {
                    None => ContractStagingArtifactObservation::Absent,
                    Some(artifact) => ContractStagingArtifactObservation::Present {
                        byte_length: stored_payload_byte_len(&artifact.payload),
                    },
                }
            }
        };
        drop(guard);
        Box::pin(std::future::ready(Ok(observation)))
    }

    fn corrupt_target_or_permission<'a>(
        &'a self,
        params: CorruptContractTargetParams,
        payload: CorruptContractTargetPayload,
    ) -> CorruptContractTargetFuture<'a> {
        let confined_scope = self.declaration.holder_scope();
        let requested_scope = payload.target_path.holder_scope();
        let operation_kind = FilesystemOperationKind::ReadCommittedEntry;

        if requested_scope != confined_scope {
            let err = fixture_value_refusal(
                self,
                operation_kind,
                None,
                Box::new(
                    SubstituteFilesystemMemberError::FixtureScopeChangeForbidden {
                        confined_scope,
                        requested_scope,
                    },
                ),
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        }

        if params.target_byte_length > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
            let err = fixture_value_refusal(
                self,
                operation_kind,
                Some(&payload.target_path),
                Box::new(
                    SubstituteFilesystemMemberError::FixturePayloadBytesExceedMaximum {
                        actual_bytes: params.target_byte_length,
                        max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                    },
                ),
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        }

        if matches!(
            payload.target_path.spec(),
            FilesystemTargetPathSpec::SameVolumeStagingTemp { .. }
        ) {
            let err = fixture_value_refusal(
                self,
                operation_kind,
                Some(&payload.target_path),
                Box::new(
                    SubstituteFilesystemMemberError::FixtureStagingTargetUnsupportedForCorruption {
                        holder_scope: confined_scope,
                    },
                ),
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        }

        let Some(segments) = canonical_committed_segments(&payload.target_path) else {
            let err = fixture_value_refusal(
                self,
                operation_kind,
                Some(&payload.target_path),
                Box::new(
                    SubstituteFilesystemMemberError::FixtureStagingTargetUnsupportedForCorruption {
                        holder_scope: confined_scope,
                    },
                ),
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        };

        let mut guard = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(tree) = guard.scopes.get_mut(&confined_scope) else {
            drop(guard);
            let err = fixture_value_refusal(
                self,
                operation_kind,
                Some(&payload.target_path),
                Box::new(
                    SubstituteFilesystemMemberError::FixtureTargetAbsentForCorruption {
                        holder_scope: confined_scope,
                    },
                ),
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        };

        let is_root = segments.is_empty();
        if is_root {
            if !tree.root_directory_created {
                drop(guard);
                let err = fixture_value_refusal(
                    self,
                    operation_kind,
                    Some(&payload.target_path),
                    Box::new(
                        SubstituteFilesystemMemberError::FixtureTargetAbsentForCorruption {
                            holder_scope: confined_scope,
                        },
                    ),
                    None,
                );
                return Box::pin(std::future::ready(Err(err)));
            }
            match params.corruption_kind {
                FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes => {
                    drop(guard);
                    let err = fixture_value_refusal(
                        self,
                        operation_kind,
                        Some(&payload.target_path),
                        Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                            expected: FilesystemEntryKind::RegularFile,
                            actual: FilesystemEntryKind::Directory,
                        }),
                        None,
                    );
                    return Box::pin(std::future::ready(Err(err)));
                }
                FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal => {
                    tree.seeded_anomalies.insert(
                        VirtualAnomalyKey::Committed(Vec::new()),
                        FilesystemSubstituteEntryAnomaly::OverPermissiveSharedAccess,
                    );
                    drop(guard);
                    return Box::pin(std::future::ready(Ok(ContractTargetCorrupted {
                        holder_scope: confined_scope,
                        corruption_kind: params.corruption_kind,
                    })));
                }
            }
        }

        let Some(entry) = tree.committed_entries.get_mut(&segments) else {
            drop(guard);
            let err = fixture_value_refusal(
                self,
                operation_kind,
                Some(&payload.target_path),
                Box::new(
                    SubstituteFilesystemMemberError::FixtureTargetAbsentForCorruption {
                        holder_scope: confined_scope,
                    },
                ),
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        };

        match params.corruption_kind {
            FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes => match entry {
                StoredCommittedEntry::Directory { .. } => {
                    drop(guard);
                    let err = fixture_value_refusal(
                        self,
                        operation_kind,
                        Some(&payload.target_path),
                        Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                            expected: FilesystemEntryKind::RegularFile,
                            actual: FilesystemEntryKind::Directory,
                        }),
                        None,
                    );
                    Box::pin(std::future::ready(Err(err)))
                }
                StoredCommittedEntry::RegularFile(file) => {
                    let Ok(target_len) = usize::try_from(params.target_byte_length) else {
                        drop(guard);
                        let err = fixture_value_refusal(
                            self,
                            operation_kind,
                            Some(&payload.target_path),
                            Box::new(
                                SubstituteFilesystemMemberError::FixturePayloadBytesExceedMaximum {
                                    actual_bytes: params.target_byte_length,
                                    max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                                },
                            ),
                            None,
                        );
                        return Box::pin(std::future::ready(Err(err)));
                    };
                    // Drop and zeroize any SecretWrapper before replacing with a non-secret corrupted buffer (`PR-04`).
                    let mut corrupted_bytes = match &mut file.payload {
                        StoredFilePayload::PublicOrAtRestCiphertext(bytes) => {
                            let mut next = bytes.clone();
                            next.resize(target_len, 0xCC_u8);
                            if next == *bytes {
                                if let Some(first) = next.first_mut() {
                                    *first ^= 0xFF_u8;
                                } else {
                                    next.push(0xCC_u8);
                                }
                            }
                            next
                        }
                        StoredFilePayload::CustodyProtectedSecret(_) => vec![0xCC_u8; target_len],
                    };
                    scrub_stored_payload(&mut file.payload);
                    if target_len == 0 && corrupted_bytes.len() == 1 {
                        corrupted_bytes.clear();
                    }
                    file.payload = StoredFilePayload::PublicOrAtRestCiphertext(corrupted_bytes);
                    file.corrupted_integrity = true;
                    drop(guard);
                    Box::pin(std::future::ready(Ok(ContractTargetCorrupted {
                        holder_scope: confined_scope,
                        corruption_kind: params.corruption_kind,
                    })))
                }
            },
            FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal => {
                tree.seeded_anomalies.insert(
                    VirtualAnomalyKey::Committed(segments),
                    FilesystemSubstituteEntryAnomaly::OverPermissiveSharedAccess,
                );
                drop(guard);
                Box::pin(std::future::ready(Ok(ContractTargetCorrupted {
                    holder_scope: confined_scope,
                    corruption_kind: params.corruption_kind,
                })))
            }
        }
    }
}
