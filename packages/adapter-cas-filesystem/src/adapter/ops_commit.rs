//! Per-operation executors for `CommitArtifact`, `FinalizeCommit`, and `CompensateCommit` in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::{
    CasFinalityMode, CasOperationKind, CasStagePlanParams, CasTarballByteLimit,
    CasTarballByteLimitConstructorParams,
};
use cas_port::error::{CasError, CasTicketEligibleRefusalDetail};
use cas_port::port::{
    CasCommitArtifactInput, CasCommitArtifactOutput, CasCommitVisibility, CasCommittedArtifact,
    CasCompensateCommitOutput, CasCompensationOutcomeKind, CasFinalizeCommitInput,
    CasFinalizeCommitOutput, CasOutput,
};
use filesystem_port::port::ContentAddressedArtifactKind;
use protocol_products::merkle_commitment::CtMerkle512Root;
use storage_port::declaration::CasIndexRecordView;

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;

use super::inner_calls::{
    invoke_hashing_commit_merkle, invoke_hashing_verify_slice, lift_hashing_error,
};
use super::inner_fs_storage::{
    FsAtomicWriteParams, invoke_fs_atomic_write, invoke_fs_compensate_provisional,
    invoke_fs_finalize_provisional,
};
use super::inner_storage::{StorageMutateCasIndexParams, invoke_storage_mutate_cas_index};
use super::interface::{
    FILESYSTEM_CAS_TRACING_TARGET, FilesystemCasAdapter, TrackedArtifactRecord,
};
use super::ops_read_policy::{
    execute_evictions, lock_accounting, plan_lru_evictions, project_cache_policy_report,
};
use super::validation::{
    DecodedFreshCommit, DecodedTargetRoot, decode_plaintext_root, emit_pre_effect_refusal,
};

fn effective_tarball_ceiling(
    adapter: &FilesystemCasAdapter,
    plan_params: CasStagePlanParams,
) -> CasTarballByteLimit {
    let settings_limit = adapter.settings.max_tarball_byte_limit().get();
    let effective_bytes = match plan_params.declared_tarball_byte_ceiling {
        Some(declared) => settings_limit.min(declared),
        None => settings_limit,
    };
    CasTarballByteLimit::try_new(CasTarballByteLimitConstructorParams {
        max_tarball_bytes: effective_bytes,
    })
    .unwrap_or_else(|_| adapter.settings.max_tarball_byte_limit())
}

/// Executes `CommitArtifact` with `CT-MERKLE-512-4K-V1` verification, quota/eviction enforcement, bounded semaphore admission, and atomic temp-then-rename write (`PR-04`, `PR-05`).
pub(super) async fn execute_commit_artifact(
    adapter: &FilesystemCasAdapter,
    plan_params: CasStagePlanParams,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    input: CasCommitArtifactInput,
    decoded: DecodedFreshCommit,
    ticket: Option<SingleUseWrapper>,
) -> Result<CasOutput, Box<CasError>> {
    let ceiling = effective_tarball_ceiling(adapter, plan_params);
    if decoded.outboard_total_bytes > ceiling.get() {
        tracing::warn!(
            target: FILESYSTEM_CAS_TRACING_TARGET,
            member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
            operation = CasOperationKind::CommitArtifact.name(),
            setting = "max_tarball_bytes",
            "cas tarball byte length exceeds configured ceiling",
        );
        return Err(emit_pre_effect_refusal(
            CasOperationKind::CommitArtifact,
            CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                actual_bytes: decoded.outboard_total_bytes,
                max_tarball_bytes: ceiling,
            },
            ticket,
        ));
    }

    let mut assembled_bytes: Vec<u8> = Vec::new();
    let mut slice_boundaries: Vec<(u64, usize)> = Vec::with_capacity(decoded.slices.len());
    let mut expected_offset = 0_u64;
    for slice in &decoded.slices {
        if slice.total_byte_length != decoded.outboard_total_bytes
            || slice.slice_start != expected_offset
        {
            return Err(emit_pre_effect_refusal(
                CasOperationKind::CommitArtifact,
                CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                    declared_total_bytes: decoded.outboard_total_bytes,
                    received_bytes: expected_offset,
                },
                ticket,
            ));
        }
        let slice_len_u64 = u64::try_from(slice.slice_bytes.len()).unwrap_or(u64::MAX);
        let Some(next_offset) = expected_offset.checked_add(slice_len_u64) else {
            return Err(emit_pre_effect_refusal(
                CasOperationKind::CommitArtifact,
                CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                    declared_total_bytes: decoded.outboard_total_bytes,
                    received_bytes: expected_offset,
                },
                ticket,
            ));
        };
        slice_boundaries.push((slice.slice_start, slice.slice_bytes.len()));
        assembled_bytes.extend_from_slice(&slice.slice_bytes);
        expected_offset = next_offset;
    }

    if expected_offset != decoded.outboard_total_bytes {
        return Err(emit_pre_effect_refusal(
            CasOperationKind::CommitArtifact,
            CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                declared_total_bytes: decoded.outboard_total_bytes,
                received_bytes: expected_offset,
            },
            ticket,
        ));
    }

    let expected_merkle_root = decoded.verified_root.into_merkle_root();
    let declared_root_disagreement = decoded.outboard_root != expected_merkle_root
        || decoded
            .slices
            .iter()
            .any(|slice| slice.root != expected_merkle_root);

    let (computed_root_prod, _) = invoke_hashing_commit_merkle(
        adapter,
        CasOperationKind::CommitArtifact,
        stage_key,
        decoded.root_form.codec_kind(),
        assembled_bytes.clone(),
        false,
    )
    .map_err(|err| lift_hashing_error(CasOperationKind::CommitArtifact, err, None))?;
    let computed_root = decode_plaintext_root(&computed_root_prod)
        .map(|d| d.verified_root)
        .unwrap_or(decoded.verified_root);

    if declared_root_disagreement || computed_root != decoded.verified_root {
        return Err(emit_pre_effect_refusal(
            CasOperationKind::CommitArtifact,
            CasTicketEligibleRefusalDetail::MerkleRootMismatch {
                expected_root: decoded.verified_root,
                computed_root,
            },
            ticket,
        ));
    }

    for slice_product in &input.tarball_slices {
        if let Err(hash_err) = invoke_hashing_verify_slice(
            adapter,
            stage_key,
            input.target_root.clone(),
            slice_product.clone(),
        ) {
            if hash_err.disposition() == hashing_port::error::HashingDisposition::ValueRefusal {
                return Err(emit_pre_effect_refusal(
                    CasOperationKind::CommitArtifact,
                    CasTicketEligibleRefusalDetail::MerkleRootMismatch {
                        expected_root: decoded.verified_root,
                        computed_root,
                    },
                    ticket,
                ));
            }
            return Err(lift_hashing_error(
                CasOperationKind::CommitArtifact,
                hash_err,
                ticket,
            ));
        }
    }

    let compensable = plan_params.requested_finality == Some(CasFinalityMode::Compensable);
    let deduplicated_existing = {
        let state = lock_accounting(adapter);
        state
            .artifacts
            .get(&decoded.verified_root)
            .is_some_and(|rec| rec.visibility == CasCommitVisibility::ServeableFinalized)
    };

    let eviction_candidates = if deduplicated_existing || compensable {
        Vec::new()
    } else {
        let planned = {
            let state = lock_accounting(adapter);
            plan_lru_evictions(
                &state,
                CasOperationKind::CommitArtifact,
                plan_params,
                decoded.outboard_total_bytes,
            )
        };
        match planned {
            Ok(candidates) => candidates,
            Err(detail) => {
                return Err(emit_pre_effect_refusal(
                    CasOperationKind::CommitArtifact,
                    *detail,
                    ticket,
                ));
            }
        }
    };

    let permit = match adapter.staging_semaphore.try_acquire() {
        Ok(permit) => permit,
        Err(_) => {
            tracing::warn!(
                target: FILESYSTEM_CAS_TRACING_TARGET,
                member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                operation = CasOperationKind::CommitArtifact.name(),
                setting = "max_concurrent_commits",
                "cas concurrent staging commit ceiling reached",
            );
            adapter
                .staging_semaphore
                .acquire()
                .await
                .unwrap_or_else(|_| unreachable!())
        }
    };

    let (provisional_staging_key, ticket) = invoke_fs_atomic_write(
        adapter,
        FsAtomicWriteParams {
            stage_key,
            fencing_token,
            verified_root: decoded.verified_root,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            bytes: assembled_bytes,
            compensable,
            ticket,
        },
    )
    .await?;

    let (_, _ticket) = invoke_fs_atomic_write(
        adapter,
        FsAtomicWriteParams {
            stage_key,
            fencing_token,
            verified_root: decoded.verified_root,
            artifact_kind: ContentAddressedArtifactKind::MerkleOutboard,
            bytes: decoded.outboard_bytes,
            compensable,
            ticket,
        },
    )
    .await?;

    drop(permit);

    if !eviction_candidates.is_empty() {
        execute_evictions(
            adapter,
            CasOperationKind::CommitArtifact,
            stage_key,
            fencing_token,
            eviction_candidates,
        )
        .await?;
    }

    let visibility = if compensable {
        CasCommitVisibility::ProvisionalAwaitingFinalizer
    } else {
        CasCommitVisibility::ServeableFinalized
    };

    let (active_pin_count, cache_policy_report) = {
        let mut state = lock_accounting(adapter);
        state.lru_clock = state.lru_clock.saturating_add(1);
        let lru = state.lru_clock;
        let mut reused_across_projects = false;
        let active_pins = if let Some(existing) = state.artifacts.get_mut(&decoded.verified_root) {
            if !compensable {
                existing.visibility = CasCommitVisibility::ServeableFinalized;
            }
            existing.last_used_sequence = lru;
            if let Some(pin_id) = input.pin_slot.project_pin_id {
                existing.resolving_projects.insert(pin_id);
                let had_prior = !existing.historical_projects.is_empty();
                if existing.historical_projects.insert(pin_id) && had_prior {
                    reused_across_projects = true;
                }
            }
            u64::try_from(existing.resolving_projects.len()).unwrap_or(u64::MAX)
        } else {
            let mut resolving_projects = BTreeSet::new();
            let mut historical_projects = BTreeSet::new();
            if let Some(pin_id) = input.pin_slot.project_pin_id {
                resolving_projects.insert(pin_id);
                historical_projects.insert(pin_id);
            }
            let pin_count = u64::try_from(resolving_projects.len()).unwrap_or(u64::MAX);
            state.artifacts.insert(
                decoded.verified_root,
                TrackedArtifactRecord {
                    verified_root: decoded.verified_root,
                    tarball_byte_length: decoded.outboard_total_bytes,
                    visibility,
                    requires_non_reauthorizable_warning: decoded
                        .requires_non_reauthorizable_warning,
                    resolving_projects,
                    historical_projects,
                    last_used_sequence: lru,
                    provisional_staging_key,
                    slice_boundaries,
                },
            );
            pin_count
        };
        if reused_across_projects {
            state.cross_project_reuse_count = state.cross_project_reuse_count.saturating_add(1);
        }
        let report = project_cache_policy_report(&state, plan_params);
        (active_pins, report)
    };

    let _ = invoke_storage_mutate_cas_index(
        adapter,
        StorageMutateCasIndexParams {
            operation: CasOperationKind::CommitArtifact,
            base_stage_key: stage_key,
            sub_op_salt: 3,
            verified_root: decoded.verified_root,
            upsert_record: Some(CasIndexRecordView {
                tarball_byte_length: decoded.outboard_total_bytes,
                integrity_digest: *decoded.verified_root.as_bytes(),
                resolving_project_count: u32::try_from(active_pin_count).unwrap_or(u32::MAX),
                pinned_by_live_project: active_pin_count > 0,
                last_used_unix_millis: stage_key.issued_at_unix_millis().max(1),
            }),
            post_custody: true,
            ticket: None,
        },
    )
    .await?;

    Ok(CasOutput::CommitArtifact(CasCommitArtifactOutput {
        committed_artifact: CasCommittedArtifact {
            committed_root: input.target_root,
            verified_root: decoded.verified_root,
            root_form: decoded.root_form,
            tarball_byte_length: decoded.outboard_total_bytes,
            commit_visibility: visibility,
            deduplicated_existing,
            active_pin_count,
        },
        cache_policy_report,
        settled_fencing_token: fencing_token,
    }))
}

/// Executes `FinalizeCommit` promoting a provisional commit to `ServeableFinalized` (`PR-04`).
pub(super) async fn execute_finalize_commit(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    decoded_root: DecodedTargetRoot,
    input: CasFinalizeCommitInput,
    ticket: Option<SingleUseWrapper>,
) -> Result<CasOutput, Box<CasError>> {
    let lookup = {
        let state = lock_accounting(adapter);
        state.artifacts.get(&decoded_root.verified_root).map(|rec| {
            (
                rec.visibility,
                rec.tarball_byte_length,
                rec.provisional_staging_key.clone(),
                u64::try_from(rec.resolving_projects.len()).unwrap_or(u64::MAX),
            )
        })
    };

    let Some((visibility, tarball_byte_length, staging_key_opt, active_pin_count)) = lookup else {
        return Err(emit_pre_effect_refusal(
            CasOperationKind::FinalizeCommit,
            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                target_root: decoded_root.verified_root,
            },
            ticket,
        ));
    };

    if visibility == CasCommitVisibility::ProvisionalAwaitingFinalizer {
        if let Some(provisional_key) = staging_key_opt {
            invoke_fs_finalize_provisional(
                adapter,
                stage_key,
                fencing_token,
                decoded_root.verified_root,
                ContentAddressedArtifactKind::PrimaryArtifact,
                provisional_key.clone(),
            )
            .await?;
            invoke_fs_finalize_provisional(
                adapter,
                stage_key,
                fencing_token,
                decoded_root.verified_root,
                ContentAddressedArtifactKind::MerkleOutboard,
                provisional_key,
            )
            .await?;
        }
        {
            let mut state = lock_accounting(adapter);
            if let Some(rec) = state.artifacts.get_mut(&decoded_root.verified_root) {
                rec.visibility = CasCommitVisibility::ServeableFinalized;
                rec.provisional_staging_key = None;
            }
        }
        let _ = invoke_storage_mutate_cas_index(
            adapter,
            StorageMutateCasIndexParams {
                operation: CasOperationKind::FinalizeCommit,
                base_stage_key: stage_key,
                sub_op_salt: 4,
                verified_root: decoded_root.verified_root,
                upsert_record: Some(CasIndexRecordView {
                    tarball_byte_length,
                    integrity_digest: *decoded_root.verified_root.as_bytes(),
                    resolving_project_count: u32::try_from(active_pin_count).unwrap_or(u32::MAX),
                    pinned_by_live_project: active_pin_count > 0,
                    last_used_unix_millis: stage_key.issued_at_unix_millis().max(1),
                }),
                post_custody: true,
                ticket: None,
            },
        )
        .await?;
    }

    Ok(CasOutput::FinalizeCommit(CasFinalizeCommitOutput {
        committed_artifact: CasCommittedArtifact {
            committed_root: input.target_root,
            verified_root: decoded_root.verified_root,
            root_form: decoded_root.root_form,
            tarball_byte_length,
            commit_visibility: CasCommitVisibility::ServeableFinalized,
            deduplicated_existing: visibility == CasCommitVisibility::ServeableFinalized,
            active_pin_count,
        },
        settled_fencing_token: fencing_token,
    }))
}

/// Executes `CompensateCommit` rolling back a provisional commit or classifying idempotent absence (`PR-04`).
pub(super) async fn execute_compensate_commit(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    verified_root: CtMerkle512Root,
) -> Result<CasOutput, Box<CasError>> {
    let provisional_key_opt = {
        let state = lock_accounting(adapter);
        state
            .artifacts
            .get(&verified_root)
            .filter(|rec| rec.visibility == CasCommitVisibility::ProvisionalAwaitingFinalizer)
            .map(|rec| rec.provisional_staging_key.clone())
    };

    let disposition = match provisional_key_opt {
        Some(staging_key_opt) => {
            if let Some(provisional_key) = staging_key_opt {
                invoke_fs_compensate_provisional(
                    adapter,
                    stage_key,
                    fencing_token,
                    verified_root,
                    ContentAddressedArtifactKind::PrimaryArtifact,
                    provisional_key.clone(),
                )
                .await?;
                invoke_fs_compensate_provisional(
                    adapter,
                    stage_key,
                    fencing_token,
                    verified_root,
                    ContentAddressedArtifactKind::MerkleOutboard,
                    provisional_key,
                )
                .await?;
            }
            let _ = invoke_storage_mutate_cas_index(
                adapter,
                StorageMutateCasIndexParams {
                    operation: CasOperationKind::CompensateCommit,
                    base_stage_key: stage_key,
                    sub_op_salt: 5,
                    verified_root,
                    upsert_record: None,
                    post_custody: true,
                    ticket: None,
                },
            )
            .await?;
            {
                let mut state = lock_accounting(adapter);
                state.artifacts.remove(&verified_root);
            }
            CasCompensationOutcomeKind::ProvisionalRemoved
        }
        None => CasCompensationOutcomeKind::AlreadyAbsentOrCompensated,
    };

    Ok(CasOutput::CompensateCommit(CasCompensateCommitOutput {
        compensated_root: verified_root,
        disposition,
        settled_fencing_token: fencing_token,
    }))
}
