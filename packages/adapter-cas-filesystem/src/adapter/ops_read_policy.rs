//! Synchronous accounting, quota/LRU eviction planning, `EnforceQuotaEviction`, and `InspectCachePolicy` executors for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::{
    CasEvictionFormDescriptor, CasEvictionWarningKind, CasIndependentCiphertextGuarantee,
    CasOperationKind, CasQuotaFormDescriptor, CasStagePlanParams, CasZeroSymlinkGuarantee,
};
use cas_port::error::{CasError, CasTicketEligibleRefusalDetail};
use cas_port::port::{
    CasCachePolicyReport, CasCommitVisibility, CasEnforceQuotaEvictionInput,
    CasEnforceQuotaEvictionOutput, CasEvictionWarningRecord, CasInspectCachePolicyOutput,
    CasOutput, MAX_CAS_EVICTION_WARNING_RECORDS,
};
use filesystem_port::port::ContentAddressedArtifactKind;
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;

use super::inner_fs_storage::invoke_fs_remove_artifact;
use super::inner_storage::{StorageMutateCasIndexParams, invoke_storage_mutate_cas_index};
use super::interface::{
    AdapterAccountingState, FILESYSTEM_CAS_TRACING_TARGET, FilesystemCasAdapter,
};
use super::validation::emit_pre_effect_refusal;

/// Locks the strictly synchronous accounting mutex, recovering from poison without panicking.
pub(super) fn lock_accounting(
    adapter: &FilesystemCasAdapter,
) -> std::sync::MutexGuard<'_, AdapterAccountingState> {
    adapter
        .accounting
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Builds a validated [`CasCachePolicyReport`] from the current synchronous accounting snapshot (`PR-05`).
pub(super) fn project_cache_policy_report(
    state: &AdapterAccountingState,
    plan_params: CasStagePlanParams,
) -> CasCachePolicyReport {
    let mut retained_artifact_count = 0_u64;
    let mut retained_plaintext_bytes = 0_u64;
    let mut pinned_artifact_count = 0_u64;
    let mut pinned_plaintext_bytes = 0_u64;
    let mut unpinned_evictable_bytes = 0_u64;
    let mut active_project_pin_count = 0_u64;
    let mut cross_project_shared_artifact_count = 0_u64;

    for record in state.artifacts.values() {
        if record.visibility != CasCommitVisibility::ServeableFinalized {
            continue;
        }
        retained_artifact_count = retained_artifact_count.saturating_add(1);
        retained_plaintext_bytes =
            retained_plaintext_bytes.saturating_add(record.tarball_byte_length);
        if record.resolving_projects.is_empty() {
            unpinned_evictable_bytes =
                unpinned_evictable_bytes.saturating_add(record.tarball_byte_length);
        } else {
            pinned_artifact_count = pinned_artifact_count.saturating_add(1);
            pinned_plaintext_bytes =
                pinned_plaintext_bytes.saturating_add(record.tarball_byte_length);
            active_project_pin_count = active_project_pin_count
                .saturating_add(u64::try_from(record.resolving_projects.len()).unwrap_or(u64::MAX));
        }
        if record.historical_projects.len() >= 2 {
            cross_project_shared_artifact_count =
                cross_project_shared_artifact_count.saturating_add(1);
        }
    }

    let available_quota_headroom_bytes = match plan_params.quota_form {
        CasQuotaFormDescriptor::UnboundedRetention => None,
        CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => Some(
            max_retained_bytes
                .get()
                .saturating_sub(retained_plaintext_bytes),
        ),
    };
    let exposes_eviction_warnings = matches!(
        plan_params.eviction_form,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning
    );
    let eviction_warnings = if exposes_eviction_warnings {
        state.eviction_warnings.clone()
    } else {
        Vec::new()
    };

    CasCachePolicyReport {
        quota_form: plan_params.quota_form,
        eviction_form: plan_params.eviction_form,
        symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
        ciphertext_isolation: CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
        exposes_eviction_warnings,
        retained_artifact_count,
        retained_plaintext_bytes,
        available_quota_headroom_bytes,
        pinned_artifact_count,
        pinned_plaintext_bytes,
        unpinned_evictable_bytes,
        active_project_pin_count,
        evicted_artifact_count: state.evicted_artifact_count,
        evicted_plaintext_bytes: state.evicted_plaintext_bytes,
        hit_count: state.hit_count,
        miss_count: state.miss_count,
        cross_project_shared_artifact_count,
        cross_project_reuse_count: state.cross_project_reuse_count,
        eviction_warnings,
    }
}

/// Candidate artifact selected for LRU eviction.
pub(super) struct EvictionCandidate {
    pub(super) verified_root: CtMerkle512Root,
    pub(super) tarball_byte_length: u64,
    pub(super) requires_non_reauthorizable_warning: bool,
}

/// Computes the deterministic LRU eviction list required to fit `required_bytes` under `plan_params` (`PR-05`).
pub(super) fn plan_lru_evictions(
    state: &AdapterAccountingState,
    operation: CasOperationKind,
    plan_params: CasStagePlanParams,
    required_bytes: u64,
) -> Result<Vec<EvictionCandidate>, Box<CasTicketEligibleRefusalDetail>> {
    let CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } = plan_params.quota_form else {
        return Ok(Vec::new());
    };
    let quota_limit = max_retained_bytes.get();
    let mut retained_bytes = 0_u64;
    let mut pinned_bytes = 0_u64;
    let mut unpinned: Vec<(u64, CtMerkle512Root, u64, bool)> = Vec::new();
    for record in state.artifacts.values() {
        if record.visibility != CasCommitVisibility::ServeableFinalized {
            continue;
        }
        retained_bytes = retained_bytes.saturating_add(record.tarball_byte_length);
        if record.resolving_projects.is_empty() {
            unpinned.push((
                record.last_used_sequence,
                record.verified_root,
                record.tarball_byte_length,
                record.requires_non_reauthorizable_warning,
            ));
        } else {
            pinned_bytes = pinned_bytes.saturating_add(record.tarball_byte_length);
        }
    }

    let projected_total = retained_bytes.saturating_add(required_bytes);
    if projected_total <= quota_limit {
        return Ok(Vec::new());
    }
    let bytes_to_free = projected_total.saturating_sub(quota_limit);
    let total_unpinned_bytes: u64 = unpinned
        .iter()
        .fold(0_u64, |acc, entry| acc.saturating_add(entry.2));

    match plan_params.eviction_form {
        CasEvictionFormDescriptor::RefuseOnQuotaExceeded => {
            tracing::warn!(
                target: FILESYSTEM_CAS_TRACING_TARGET,
                member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                operation = operation.name(),
                setting = "max_retained_bytes",
                "cas plaintext quota exceeded under refuse policy",
            );
            Err(Box::new(CasTicketEligibleRefusalDetail::QuotaExceeded {
                quota_ceiling: max_retained_bytes,
                pinned_bytes,
                required_bytes,
                available_evictable_bytes: total_unpinned_bytes,
            }))
        }
        CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly => {
            unpinned.sort_by_key(|entry| (entry.0, entry.1));
            let mut freed = 0_u64;
            let mut selected = Vec::new();
            let mut blocked_non_reauth: Option<CtMerkle512Root> = None;
            for (_, root, bytes, non_reauth) in &unpinned {
                if *non_reauth {
                    if blocked_non_reauth.is_none() {
                        blocked_non_reauth = Some(*root);
                    }
                    continue;
                }
                selected.push(EvictionCandidate {
                    verified_root: *root,
                    tarball_byte_length: *bytes,
                    requires_non_reauthorizable_warning: false,
                });
                freed = freed.saturating_add(*bytes);
                if freed >= bytes_to_free {
                    return Ok(selected);
                }
            }
            if let Some(candidate_root) = blocked_non_reauth {
                tracing::warn!(
                    target: FILESYSTEM_CAS_TRACING_TARGET,
                    member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                    operation = operation.name(),
                    setting = "max_retained_bytes",
                    "cas non-reauthorizable eviction refused",
                );
                return Err(Box::new(
                    CasTicketEligibleRefusalDetail::NonReauthorizableEvictionRefused {
                        candidate_root,
                        warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
                    },
                ));
            }
            tracing::warn!(
                target: FILESYSTEM_CAS_TRACING_TARGET,
                member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                operation = operation.name(),
                setting = "max_retained_bytes",
                "cas plaintext quota exhausted by pinned entries",
            );
            Err(Box::new(CasTicketEligibleRefusalDetail::QuotaExceeded {
                quota_ceiling: max_retained_bytes,
                pinned_bytes,
                required_bytes,
                available_evictable_bytes: freed,
            }))
        }
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning => {
            if total_unpinned_bytes < bytes_to_free {
                tracing::warn!(
                    target: FILESYSTEM_CAS_TRACING_TARGET,
                    member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                    operation = operation.name(),
                    setting = "max_retained_bytes",
                    "cas plaintext quota exhausted by pinned entries",
                );
                return Err(Box::new(CasTicketEligibleRefusalDetail::QuotaExceeded {
                    quota_ceiling: max_retained_bytes,
                    pinned_bytes,
                    required_bytes,
                    available_evictable_bytes: total_unpinned_bytes,
                }));
            }
            unpinned.sort_by_key(|entry| (entry.0, entry.1));
            let mut freed = 0_u64;
            let mut selected = Vec::new();
            for (_, root, bytes, non_reauth) in unpinned {
                selected.push(EvictionCandidate {
                    verified_root: root,
                    tarball_byte_length: bytes,
                    requires_non_reauthorizable_warning: non_reauth,
                });
                freed = freed.saturating_add(bytes);
                if freed >= bytes_to_free {
                    break;
                }
            }
            Ok(selected)
        }
    }
}

/// Removes evicted unpinned finalized plaintext artifacts via `call_filesystem` and `call_storage` (`PR-05`).
pub(super) async fn execute_evictions(
    adapter: &FilesystemCasAdapter,
    operation: CasOperationKind,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    candidates: Vec<EvictionCandidate>,
) -> Result<(), Box<CasError>> {
    for (idx, candidate) in candidates.into_iter().enumerate() {
        let salt = u8::try_from(idx.saturating_add(10)).unwrap_or(250);
        invoke_fs_remove_artifact(
            adapter,
            operation,
            stage_key,
            fencing_token,
            candidate.verified_root,
            ContentAddressedArtifactKind::PrimaryArtifact,
        )
        .await?;
        invoke_fs_remove_artifact(
            adapter,
            operation,
            stage_key,
            fencing_token,
            candidate.verified_root,
            ContentAddressedArtifactKind::MerkleOutboard,
        )
        .await?;
        let _ = invoke_storage_mutate_cas_index(
            adapter,
            StorageMutateCasIndexParams {
                operation,
                base_stage_key: stage_key,
                sub_op_salt: salt,
                verified_root: candidate.verified_root,
                upsert_record: None,
                post_custody: true,
                ticket: None,
            },
        )
        .await?;
        let mut state = lock_accounting(adapter);
        state.artifacts.remove(&candidate.verified_root);
        state.evicted_artifact_count = state.evicted_artifact_count.saturating_add(1);
        state.evicted_plaintext_bytes = state
            .evicted_plaintext_bytes
            .saturating_add(candidate.tarball_byte_length);
        if candidate.requires_non_reauthorizable_warning
            && state.eviction_warnings.len() < MAX_CAS_EVICTION_WARNING_RECORDS
        {
            state.eviction_warnings.push(CasEvictionWarningRecord {
                evicted_root: candidate.verified_root,
                evicted_bytes: candidate.tarball_byte_length,
                warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
            });
        }
    }
    Ok(())
}

/// Executes `EnforceQuotaEviction` (`PR-05`).
pub(super) async fn execute_enforce_quota_eviction(
    adapter: &FilesystemCasAdapter,
    plan_params: CasStagePlanParams,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    input: CasEnforceQuotaEvictionInput,
    ticket: Option<SingleUseWrapper>,
) -> Result<CasOutput, Box<CasError>> {
    let candidates = {
        let state = lock_accounting(adapter);
        plan_lru_evictions(
            &state,
            CasOperationKind::EnforceQuotaEviction,
            plan_params,
            input.required_headroom_bytes,
        )
    }
    .map_err(|detail| {
        emit_pre_effect_refusal(CasOperationKind::EnforceQuotaEviction, *detail, ticket)
    })?;

    execute_evictions(
        adapter,
        CasOperationKind::EnforceQuotaEviction,
        stage_key,
        fencing_token,
        candidates,
    )
    .await?;

    let cache_policy_report = {
        let state = lock_accounting(adapter);
        project_cache_policy_report(&state, plan_params)
    };
    Ok(CasOutput::EnforceQuotaEviction(
        CasEnforceQuotaEvictionOutput {
            cache_policy_report,
            settled_fencing_token: fencing_token,
        },
    ))
}

/// Executes read-only `InspectCachePolicy` (`PR-05`).
pub(super) fn execute_inspect_cache_policy(
    adapter: &FilesystemCasAdapter,
    plan_params: CasStagePlanParams,
) -> CasOutput {
    let cache_policy_report = {
        let state = lock_accounting(adapter);
        project_cache_policy_report(&state, plan_params)
    };
    tracing::info!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = CasOperationKind::InspectCachePolicy.name(),
        disposition = "ok",
        "cas cache policy inspected",
    );
    CasOutput::InspectCachePolicy(CasInspectCachePolicyOutput {
        cache_policy_report,
    })
}
