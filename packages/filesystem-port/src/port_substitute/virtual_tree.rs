//! Virtual filesystem path projection, ancestor and anomaly validation, `KMAC256` content-integrity digests, zeroization scrubbing, infallible stage-context construction, and direct `tracing` telemetry helpers for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams, SecretWrapperReturn,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::merkle_commitment::{MerkleRoot, MerkleRootNarrowing, MerkleRootView};

use crate::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    PrincipalPermissionFormDescriptor,
};
use crate::error::{
    FilesystemError, FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemStageErrorContext, FilesystemStageErrorContextNewParams,
    FilesystemStageOperationContext, FilesystemStageScopeContext, FilesystemUnindexedHolderScope,
};
use crate::port::{
    FilesystemEntryKind, FilesystemTargetPath, FilesystemTargetPathSpec, StagingArtifactRole,
};

use super::interface::{
    FilesystemSubstituteEntryAnomaly, SUBSTITUTE_CONTENT_INTEGRITY_CUSTOMIZATION,
    SubstituteFilesystemMemberError,
};
use super::interface_substitute::{
    CommittedPathSegments, ScopeVirtualTree, StoredCommittedEntry, StoredFilePayload,
    VirtualAnomalyKey,
};

const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4_u8);
        let lo = usize::from(byte & 0x0F_u8);
        if let Some(&hi_ch) = HEX_LOWER.get(hi) {
            out.push(char::from(hi_ch));
        }
        if let Some(&lo_ch) = HEX_LOWER.get(lo) {
            out.push(char::from(lo_ch));
        }
    }
    out
}

impl ScopeVirtualTree {
    pub(super) const fn empty() -> Self {
        Self {
            root_directory_created: false,
            staging_directory_created: false,
            committed_entries: BTreeMap::new(),
            staging_temps: BTreeMap::new(),
            provisional_backups: BTreeMap::new(),
            seeded_anomalies: BTreeMap::new(),
        }
    }
}

pub(super) fn scrub_bytes(bytes: &mut Vec<u8>) {
    bytes.fill(0_u8);
    bytes.clear();
}

pub(super) fn scrub_stored_payload(payload: &mut StoredFilePayload) {
    match payload {
        StoredFilePayload::PublicOrAtRestCiphertext(bytes) => scrub_bytes(bytes),
        StoredFilePayload::CustodyProtectedSecret(_) => {}
    }
}

pub(super) fn stored_payload_byte_len(payload: &StoredFilePayload) -> u64 {
    match payload {
        StoredFilePayload::PublicOrAtRestCiphertext(bytes) => {
            u64::try_from(bytes.len()).unwrap_or(u64::MAX)
        }
        StoredFilePayload::CustodyProtectedSecret(secret) => {
            u64::try_from(secret.form_descriptor().declared_byte_length()).unwrap_or(u64::MAX)
        }
    }
}

pub(super) fn compute_content_integrity_digest(
    integrity_key: &SecretWrapper,
    payload: &StoredFilePayload,
) -> KeyedDigest {
    let key_bytes = integrity_key.expose_secret_bytes();
    match payload {
        StoredFilePayload::CustodyProtectedSecret(secret) => secret
            .keyed_digest(KeyedDigestParams {
                digest_key: key_bytes,
                customization: SUBSTITUTE_CONTENT_INTEGRITY_CUSTOMIZATION,
                context: b"custody_secret_file",
            })
            .unwrap_or(KeyedDigest { bytes: [0_u8; 64] }),
        StoredFilePayload::PublicOrAtRestCiphertext(bytes) => {
            // Stream public/ciphertext bytes through an ephemeral Wrapper or length-chunked digest
            // without exposing integrity_key outside SecretWrapper::keyed_digest.
            let mut acc = [0_u8; 64];
            let len_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes();
            let mut header_ctx = Vec::with_capacity(24);
            header_ctx.extend_from_slice(b"public_file:");
            header_ctx.extend_from_slice(&len_bytes);
            if let Ok(initial) = integrity_key.keyed_digest(KeyedDigestParams {
                digest_key: key_bytes,
                customization: SUBSTITUTE_CONTENT_INTEGRITY_CUSTOMIZATION,
                context: &header_ctx,
            }) {
                acc = initial.bytes;
            }
            for (chunk_idx, chunk) in bytes.chunks(32_768).enumerate() {
                let mut ctx = Vec::with_capacity(chunk.len().saturating_add(72));
                ctx.extend_from_slice(&acc);
                ctx.extend_from_slice(&u64::try_from(chunk_idx).unwrap_or(0_u64).to_le_bytes());
                ctx.extend_from_slice(chunk);
                if let Ok(next) = integrity_key.keyed_digest(KeyedDigestParams {
                    digest_key: key_bytes,
                    customization: SUBSTITUTE_CONTENT_INTEGRITY_CUSTOMIZATION,
                    context: &ctx,
                }) {
                    acc = next.bytes;
                }
            }
            KeyedDigest { bytes: acc }
        }
    }
}

pub(super) fn canonical_committed_segments(
    target_path: &FilesystemTargetPath,
) -> Option<CommittedPathSegments> {
    match target_path.spec() {
        FilesystemTargetPathSpec::RootDirectory { .. } => Some(Vec::new()),
        FilesystemTargetPathSpec::NamedRelativeEntry { relative_path, .. } => {
            let mut segments = Vec::with_capacity(relative_path.segments().len().saturating_add(1));
            segments.push("rel".to_owned());
            segments.extend(relative_path.segments().iter().cloned());
            Some(segments)
        }
        FilesystemTargetPathSpec::IdentityPartitioned {
            principal_id,
            optional_deployment_id,
            relative_path,
            ..
        } => {
            let principal_seg = match principal_id.decode_receipt(PrincipalIdReceiptParams {
                accepted_form: principal_id.form_descriptor(),
            }) {
                Ok(PrincipalIdView::EvmBytes20(view)) => {
                    format!("p20-{}", encode_hex_bytes(&view.bytes))
                }
                Ok(PrincipalIdView::ProtocolBytes64(view)) => {
                    format!("p64-{}", encode_hex_bytes(&view.bytes))
                }
                Err(_) => format!("p-raw-{}", principal_id.form_descriptor().name()),
            };
            let dep_seg = match optional_deployment_id {
                None => "nodep".to_owned(),
                Some(dep_id) => match dep_id.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep_id.form_descriptor(),
                }) {
                    Ok(view) => format!("dep-{}", encode_hex_bytes(&view.bytes)),
                    Err(_) => format!("dep-raw-{}", dep_id.form_descriptor().name()),
                },
            };
            let mut segments = Vec::with_capacity(relative_path.segments().len().saturating_add(3));
            segments.push("identities".to_owned());
            segments.push(principal_seg);
            segments.push(dep_seg);
            segments.extend(relative_path.segments().iter().cloned());
            Some(segments)
        }
        FilesystemTargetPathSpec::ContentAddressedMerkle {
            object_role,
            sharding_layout,
            artifact_kind,
            merkle_root,
            ..
        } => {
            let shard = sharding_layout.derive_merkle_shard_path(merkle_root);
            let mut segments = Vec::with_capacity(7);
            segments.push("cas".to_owned());
            segments.push(merkle_root.scheme_id().name().to_owned());
            segments.push(object_role.name().to_owned());
            segments.push(shard.first_prefix_str().to_owned());
            if let Some(second) = shard.second_prefix_str() {
                segments.push(second.to_owned());
            }
            segments.push(shard.root_hex().to_owned());
            segments.push(artifact_kind.name().to_owned());
            Some(segments)
        }
        FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => None,
    }
}

pub(super) fn canonical_anomaly_key(target_path: &FilesystemTargetPath) -> VirtualAnomalyKey {
    match target_path.spec() {
        FilesystemTargetPathSpec::SameVolumeStagingTemp {
            staging_key,
            artifact_role,
            ..
        } => {
            let file_name = match artifact_role {
                StagingArtifactRole::StagingTemp => staging_key.staging_temp_file_name(),
                StagingArtifactRole::ProvisionalBackup => {
                    staging_key.provisional_backup_file_name()
                }
            };
            VirtualAnomalyKey::StagingArtifact(file_name.to_owned())
        }
        FilesystemTargetPathSpec::RootDirectory { .. }
        | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
        | FilesystemTargetPathSpec::IdentityPartitioned { .. }
        | FilesystemTargetPathSpec::ContentAddressedMerkle { .. } => VirtualAnomalyKey::Committed(
            canonical_committed_segments(target_path).unwrap_or_default(),
        ),
    }
}

pub(super) fn anomaly_to_member_error(
    holder_scope: FilesystemHolderScope,
    anomaly: FilesystemSubstituteEntryAnomaly,
) -> SubstituteFilesystemMemberError {
    match anomaly {
        FilesystemSubstituteEntryAnomaly::ForeignPrincipalOwned => {
            SubstituteFilesystemMemberError::ForeignPrincipalOwnershipRefused { holder_scope }
        }
        FilesystemSubstituteEntryAnomaly::OverPermissiveSharedAccess => {
            SubstituteFilesystemMemberError::OverPermissiveEntryRefused { holder_scope }
        }
        FilesystemSubstituteEntryAnomaly::SymbolicLinkOrReparsePoint => {
            SubstituteFilesystemMemberError::SymbolicLinkOrReparsePointRefused { holder_scope }
        }
    }
}

pub(super) fn check_anomalies_and_ancestors(
    tree: &ScopeVirtualTree,
    holder_scope: FilesystemHolderScope,
    target_path: &FilesystemTargetPath,
    touches_staging_dir: bool,
    optional_staging_artifact_name: Option<&str>,
) -> Option<SubstituteFilesystemMemberError> {
    if let Some(&root_anomaly) = tree
        .seeded_anomalies
        .get(&VirtualAnomalyKey::Committed(Vec::new()))
    {
        return Some(anomaly_to_member_error(holder_scope, root_anomaly));
    }
    if touches_staging_dir {
        if let Some(&staging_anomaly) = tree.seeded_anomalies.get(&VirtualAnomalyKey::StagingDir) {
            return Some(anomaly_to_member_error(holder_scope, staging_anomaly));
        }
        if let Some(name) = optional_staging_artifact_name
            && let Some(&artifact_anomaly) = tree
                .seeded_anomalies
                .get(&VirtualAnomalyKey::StagingArtifact(name.to_owned()))
        {
            return Some(anomaly_to_member_error(holder_scope, artifact_anomaly));
        }
    }

    if let Some(segments) = canonical_committed_segments(target_path) {
        let len = segments.len();
        for prefix_len in 1..=len {
            let prefix = segments[..prefix_len].to_vec();
            if let Some(&anomaly) = tree
                .seeded_anomalies
                .get(&VirtualAnomalyKey::Committed(prefix.clone()))
            {
                return Some(anomaly_to_member_error(holder_scope, anomaly));
            }
            if prefix_len < len
                && let Some(StoredCommittedEntry::RegularFile(_)) =
                    tree.committed_entries.get(&prefix)
            {
                return Some(SubstituteFilesystemMemberError::EntryKindConflict {
                    expected: FilesystemEntryKind::Directory,
                    actual: FilesystemEntryKind::RegularFile,
                });
            }
        }
    } else if let VirtualAnomalyKey::StagingArtifact(name) = canonical_anomaly_key(target_path) {
        if let Some(&staging_anomaly) = tree.seeded_anomalies.get(&VirtualAnomalyKey::StagingDir) {
            return Some(anomaly_to_member_error(holder_scope, staging_anomaly));
        }
        if let Some(&artifact_anomaly) = tree
            .seeded_anomalies
            .get(&VirtualAnomalyKey::StagingArtifact(name))
        {
            return Some(anomaly_to_member_error(holder_scope, artifact_anomaly));
        }
    }
    None
}

pub(super) fn ensure_ancestor_directories(tree: &mut ScopeVirtualTree, segments: &[String]) {
    tree.root_directory_created = true;
    if segments.len() <= 1 {
        return;
    }
    for prefix_len in 1..segments.len() {
        let prefix = segments[..prefix_len].to_vec();
        tree.committed_entries
            .entry(prefix)
            .or_insert(StoredCommittedEntry::Directory {
                permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
            });
    }
}

pub(super) fn extract_merkle_root_from_view(view: MerkleRootView) -> Option<MerkleRoot> {
    match view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => Some(root),
        MerkleRootView::PlaintextAbsent => None,
    }
}

pub(super) fn wrap_bytes_as_secret(
    secret_form: SecretFormDescriptor,
    bytes: Vec<u8>,
) -> SecretWrapperReturn {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: bytes,
    })
}

const fn try_narrow_mutating_op(
    op: FilesystemOperationKind,
) -> Option<FilesystemMutatingOperationKind> {
    match op {
        FilesystemOperationKind::ReadCommittedEntry => None,
        FilesystemOperationKind::EnsureScopedDirectory => {
            Some(FilesystemMutatingOperationKind::EnsureScopedDirectory)
        }
        FilesystemOperationKind::AtomicTempThenRenameWrite => {
            Some(FilesystemMutatingOperationKind::AtomicTempThenRenameWrite)
        }
        FilesystemOperationKind::FinalizeProvisionalWrite => {
            Some(FilesystemMutatingOperationKind::FinalizeProvisionalWrite)
        }
        FilesystemOperationKind::CompensateProvisionalWrite => {
            Some(FilesystemMutatingOperationKind::CompensateProvisionalWrite)
        }
        FilesystemOperationKind::RemoveScopedEntry => {
            Some(FilesystemMutatingOperationKind::RemoveScopedEntry)
        }
    }
}

pub(super) fn build_stage_error_context_infallible(
    holder_scope: FilesystemHolderScope,
    operation_kind: FilesystemOperationKind,
    optional_member_identifier: Option<FilesystemIdentifier>,
    optional_target_path: Option<&FilesystemTargetPath>,
    optional_idempotency_key: Option<StageIdempotencyKey>,
    optional_fencing_token: Option<FencingToken>,
) -> FilesystemStageErrorContext {
    let scope = match holder_scope {
        FilesystemHolderScope::ConfigurationStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::Configuration,
                optional_principal_id: optional_target_path
                    .and_then(FilesystemTargetPath::optional_principal_id)
                    .cloned(),
            }
        }
        FilesystemHolderScope::JobAndIdempotencyStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::JobAndIdempotency,
                optional_principal_id: optional_target_path
                    .and_then(FilesystemTargetPath::optional_principal_id)
                    .cloned(),
            }
        }
        FilesystemHolderScope::CustodyKeyringStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::CustodyKeyring,
                optional_principal_id: optional_target_path
                    .and_then(FilesystemTargetPath::optional_principal_id)
                    .cloned(),
            }
        }
        FilesystemHolderScope::PlaintextCasStore => {
            let optional_merkle_root = optional_target_path
                .and_then(FilesystemTargetPath::optional_merkle_root)
                .and_then(|root| match root.into_narrowing() {
                    MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Some(ct_root),
                    MerkleRootNarrowing::Blake3Bao1k(_) => None,
                });
            FilesystemStageScopeContext::PlaintextCas {
                optional_merkle_root,
            }
        }
        FilesystemHolderScope::CiphertextStore => FilesystemStageScopeContext::Ciphertext {
            optional_merkle_root: optional_target_path
                .and_then(FilesystemTargetPath::optional_merkle_root),
        },
        FilesystemHolderScope::IpcEndpointDirectory => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::IpcEndpointDirectory,
        },
        FilesystemHolderScope::LogsAndMetricsStore => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::LogsAndMetricsStore,
        },
        FilesystemHolderScope::TemporaryDirectory => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::TemporaryDirectory,
        },
        FilesystemHolderScope::ServiceLifecycleStore => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::ServiceLifecycleStore,
        },
        FilesystemHolderScope::PackageManagerConfigScope => {
            FilesystemStageScopeContext::Unindexed {
                holder_scope: FilesystemUnindexedHolderScope::PackageManagerConfigScope,
            }
        }
    };

    let narrowed_exec_key = optional_idempotency_key.and_then(|key| match key.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(exec_key) => Some(exec_key),
        StageIdempotencyKeyNarrowing::SagaRun(_) => None,
    });

    let operation = match (try_narrow_mutating_op(operation_kind), narrowed_exec_key) {
        (None, opt_exec_key) => FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: opt_exec_key,
        },
        (Some(mut_op), None) => FilesystemStageOperationContext::UnkeyedMutation {
            operation_kind: mut_op,
        },
        (Some(mut_op), Some(exec_key)) => FilesystemStageOperationContext::KeyedMutation {
            operation_kind: mut_op,
            idempotency_key: exec_key,
            optional_fencing_token,
        },
    };

    FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope,
        operation,
        optional_member_identifier,
    })
}

pub(super) fn emit_setting_event(setting: &'static str, actual_value: u64, declared_limit: u64) {
    tracing::warn!(
        setting = setting,
        actual_value = actual_value,
        declared_limit = declared_limit,
        "filesystem substitute setting threshold reached"
    );
}

pub(super) fn emit_error_outcome_event(error: &FilesystemError) {
    let refusal_kind_name = error.refusal_kind().map_or("none", |k| k.name());
    tracing::warn!(
        outcome = "err",
        duration_millis = 0_u64,
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_kind = refusal_kind_name,
        has_recovered_inputs = error.has_recovered_inputs(),
        "filesystem substitute invocation failed"
    );
}

pub(super) fn emit_ok_outcome_event(
    operation_kind: FilesystemOperationKind,
    applied_permission: PrincipalPermissionFormDescriptor,
) {
    tracing::info!(
        outcome = "ok",
        duration_millis = 0_u64,
        operation_kind = operation_kind.name(),
        applied_permission = applied_permission.name(),
        "filesystem substitute invocation succeeded"
    );
}
