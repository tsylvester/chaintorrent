//! Per-asset independence (`PR-12`) lookup and persistence helpers for [`super::health`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use cas_port::call::call_cas;
use cas_port::error::{CasError, CasRefusalDetail};
use cas_port::port::CasOutput;
use custody_port::call::call_custody;
use custody_port::error::CustodyDisposition;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, DecodeMerkleRootParams, MerkleRootView,
};
use resolution_stage_port::declaration::{IndependencePendingReason, ResolutionOperatingMode};
use seed_host_port::call::call_seed_host;
use seed_host_port::declaration::SeedHostOutputPayload;
use storage_port::call::call_storage;
use storage_port::declaration::{
    DecodeStorageTransactionResponseParams, StorageSchemaVersion, StorageTableRecordView,
    StorageTableSchemaForm, StorageTransactionResponseView,
};
use storage_port::port::StorageOutput;

use crate::error::HedgedResolutionError;

use super::interface::{
    CacheOnlyHealthDeps, GrantAndPrefetchRemoteDeps, LocalHealthCallConfig,
    RemoteGrantAndPrefetchCallConfig,
};
use super::payloads_local::{
    StorageMetadataWriteSpec, build_cas_serve_payload, build_storage_bytes64_read_payload,
    build_storage_metadata_write_payload,
};
use super::payloads_remote::{build_custody_read_payload, build_seed_host_inspect_payload};

pub(super) async fn persist_health_and_independence(
    local_deps: &CacheOnlyHealthDeps<'_>,
    local_config: &LocalHealthCallConfig,
    probe_root: CtMerkle512Root,
    now_ms: u64,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    project_independent: bool,
) -> Result<(), HedgedResolutionError> {
    let (health_write_params, health_write_payload) =
        build_storage_metadata_write_payload(StorageMetadataWriteSpec {
            table_schema: StorageTableSchemaForm::Health {
                schema_version: StorageSchemaVersion::V1,
            },
            key_bytes: probe_root.to_bytes(),
            updated_at_unix_millis: now_ms,
            canonical_data_bytes: b"HEALTH_ACTIVE_READY".to_vec(),
            storage_write_params: &local_config.storage_write_params,
            idempotency_key: stage_key,
            input_fingerprint,
            fencing_token: None,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
        })?;
    let _ = call_storage(
        local_deps.storage_deps,
        health_write_params,
        health_write_payload,
    )
    .await
    .map_err(|err| HedgedResolutionError::Storage(Box::new(err)))?;

    let (indep_write_params, indep_write_payload) =
        build_storage_metadata_write_payload(StorageMetadataWriteSpec {
            table_schema: StorageTableSchemaForm::Independence {
                schema_version: StorageSchemaVersion::V1,
            },
            key_bytes: probe_root.to_bytes(),
            updated_at_unix_millis: now_ms,
            canonical_data_bytes: if project_independent {
                b"PROJECT_INDEPENDENT".to_vec()
            } else {
                b"PROJECT_PENDING".to_vec()
            },
            storage_write_params: &local_config.storage_write_params,
            idempotency_key: stage_key,
            input_fingerprint,
            fencing_token: None,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
        })?;
    let _ = call_storage(
        local_deps.storage_deps,
        indep_write_params,
        indep_write_payload,
    )
    .await
    .map_err(|err| HedgedResolutionError::Storage(Box::new(err)))?;
    Ok(())
}

pub(super) async fn check_cas_plaintext_held(
    local_deps: &CacheOnlyHealthDeps<'_>,
    local_config: &LocalHealthCallConfig,
    asset_root: CtMerkle512Root,
    stage_key: StageIdempotencyKey,
) -> Result<bool, HedgedResolutionError> {
    let payload = build_cas_serve_payload(
        asset_root,
        stage_key,
        ResolutionOperatingMode::DefaultHedged,
    )?;
    match call_cas(local_deps.cas_deps, local_config.cas_serve_params, payload).await {
        Ok(CasOutput::ServeHit(hit)) => Ok(hit.served_tarball.verified_root == asset_root),
        Ok(
            CasOutput::CommitArtifact(_)
            | CasOutput::FinalizeCommit(_)
            | CasOutput::CompensateCommit(_)
            | CasOutput::PinProject(_)
            | CasOutput::UnpinProject(_)
            | CasOutput::EnforceQuotaEviction(_)
            | CasOutput::InspectCachePolicy(_),
        ) => Ok(false),
        Err(cas_err) if is_cas_not_found(&cas_err) => Ok(false),
        Err(cas_err) => Err(HedgedResolutionError::Cas(Box::new(cas_err))),
    }
}

fn is_cas_not_found(err: &CasError) -> bool {
    matches!(
        err.refusal_detail(),
        Some(CasRefusalDetail::ArtifactNotFound { target_root: _ })
    )
}

pub(super) async fn fetch_seed_host_archive_roots(
    remote_deps: GrantAndPrefetchRemoteDeps<'_>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    stage_key: StageIdempotencyKey,
) -> Result<BTreeSet<CtMerkle512Root>, HedgedResolutionError> {
    let payload = build_seed_host_inspect_payload(stage_key)?;
    let out = call_seed_host(
        remote_deps.seed_host_deps,
        remote_config.seed_host_inspect_params,
        payload,
    )
    .await
    .map_err(|err| HedgedResolutionError::SeedHost(Box::new(err)))?;
    let mut roots = BTreeSet::new();
    if let SeedHostOutputPayload::ArchiveSnapshot { holdings, .. } = out.payload() {
        for holding in holdings {
            if let Ok(decoded) = holding
                .object_root()
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: holding.object_root().form(),
                })
            {
                let raw = match decoded.view {
                    MerkleRootView::Ciphertext { root, .. }
                    | MerkleRootView::Sidecar { root, .. }
                    | MerkleRootView::PlaintextPublic { root }
                    | MerkleRootView::PlaintextKeyed { root, .. }
                    | MerkleRootView::ClaimSet { root } => Some(root.to_bytes()),
                    MerkleRootView::PlaintextAbsent => None,
                };
                if let Some(bytes) = raw
                    && let Ok(ct_root) =
                        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes })
                {
                    let _ = roots.insert(ct_root);
                }
            }
        }
    }
    Ok(roots)
}

pub(super) async fn check_custody_credential_held(
    remote_deps: GrantAndPrefetchRemoteDeps<'_>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    stage_key: StageIdempotencyKey,
) -> Result<bool, HedgedResolutionError> {
    let payload = build_custody_read_payload(PrincipalIdFormDescriptor::EvmBytes20, stage_key);
    match call_custody(
        remote_deps.custody_deps,
        remote_config.custody_read_params,
        payload,
    )
    .await
    {
        Ok(_) => Ok(true),
        Err(err) if err.disposition() == CustodyDisposition::PreEffectFailure => Ok(false),
        Err(err) => Err(HedgedResolutionError::Custody(Box::new(err))),
    }
}

pub(super) async fn read_storage_independence_and_requests(
    local_deps: &CacheOnlyHealthDeps<'_>,
    local_config: &LocalHealthCallConfig,
    asset_root: CtMerkle512Root,
    stage_key: StageIdempotencyKey,
) -> Result<(bool, BTreeSet<IndependencePendingReason>), HedgedResolutionError> {
    let (indep_params, indep_payload) = build_storage_bytes64_read_payload(
        StorageTableSchemaForm::Independence {
            schema_version: StorageSchemaVersion::V1,
        },
        asset_root.to_bytes(),
        &local_config.storage_read_params,
        stage_key,
        ResolutionOperatingMode::DefaultHedged,
    )?;
    let indep_out = call_storage(local_deps.storage_deps, indep_params, indep_payload)
        .await
        .map_err(|err| HedgedResolutionError::Storage(Box::new(err)))?;
    let mut set_matched = false;
    let mut pending_reasons = BTreeSet::new();
    if let Some(bytes) = extract_first_metadata_bytes(&indep_out) {
        if bytes == b"SET_MATCHED" {
            set_matched = true;
        } else if bytes == b"PRICED_NOTICE_ONLY" {
            let _ = pending_reasons.insert(IndependencePendingReason::PricedNoticeOnly);
        }
    }

    let (req_params, req_payload) = build_storage_bytes64_read_payload(
        StorageTableSchemaForm::Requests {
            schema_version: StorageSchemaVersion::V1,
        },
        asset_root.to_bytes(),
        &local_config.storage_read_params,
        stage_key,
        ResolutionOperatingMode::DefaultHedged,
    )?;
    let req_out = call_storage(local_deps.storage_deps, req_params, req_payload)
        .await
        .map_err(|err| HedgedResolutionError::Storage(Box::new(err)))?;
    if let Some(bytes) = extract_first_metadata_bytes(&req_out)
        && bytes == b"GRANT_REQUEST_QUEUED"
    {
        let _ = pending_reasons.insert(IndependencePendingReason::KeyRegistrationPending);
    }

    Ok((set_matched, pending_reasons))
}

fn extract_first_metadata_bytes(out: &StorageOutput) -> Option<Vec<u8>> {
    let StorageOutput::Transaction(resp) = out else {
        return None;
    };
    let decoded = resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: resp.form(),
            expected_request_form: None,
        })
        .ok()?
        .view;
    let StorageTransactionResponseView::SnapshotRecords { records } = decoded else {
        return None;
    };
    for entry in records {
        if let StorageTableRecordView::TransactionalMetadata(meta) = entry.record {
            return Some(meta.canonical_data_bytes);
        }
    }
    None
}
