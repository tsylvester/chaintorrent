//! Per-operation executors for `ServeHit`, `PinProject`, and `UnpinProject` in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::{
    CasLocalHitBoundaryGuarantee, CasOperationKind, CasPinFormDescriptor, CasZeroSymlinkGuarantee,
};
use cas_port::error::{CasError, CasTicketEligibleRefusalDetail};
use cas_port::port::{
    CasCommitVisibility, CasOutput, CasPinProjectInput, CasPinProjectOutput, CasServeHitOutput,
    CasServedTarball, CasUnpinProjectInput, CasUnpinProjectOutput,
};
use filesystem_port::port::ContentAddressedArtifactKind;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleOutboardForm,
    MerkleOutboardProduct, MerkleOutboardProductConstructorParams, MerkleOutboardView,
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
    PlaintextRootDisclosureMode,
};
use storage_port::declaration::CasIndexRecordView;

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;

use super::inner_calls::{invoke_hashing_extract_slice, lift_hashing_error};
use super::inner_fs_storage::invoke_fs_read_artifact;
use super::inner_storage::{
    StorageMutateCasIndexParams, invoke_storage_get_cas_index, invoke_storage_mutate_cas_index,
};
use super::interface::{FILESYSTEM_CAS_TRACING_TARGET, FilesystemCasAdapter};
use super::ops_read_policy::lock_accounting;
use super::validation::{DecodedTargetRoot, emit_pre_effect_refusal};

/// Executes read-only zero-network `ServeHit` (`PR-04`, `PR-06`).
pub(super) async fn execute_serve_hit(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    decoded_root: DecodedTargetRoot,
    ticket: Option<SingleUseWrapper>,
) -> Result<CasOutput, Box<CasError>> {
    let _index_row = invoke_storage_get_cas_index(
        adapter,
        CasOperationKind::ServeHit,
        stage_key,
        decoded_root.verified_root,
    )
    .await?;

    let (is_finalized, slice_boundaries) = {
        let state = lock_accounting(adapter);
        match state.artifacts.get(&decoded_root.verified_root) {
            Some(rec) if rec.visibility == CasCommitVisibility::ServeableFinalized => {
                (true, rec.slice_boundaries.clone())
            }
            _ => (false, Vec::new()),
        }
    };

    if !is_finalized {
        {
            let mut state = lock_accounting(adapter);
            state.miss_count = state.miss_count.saturating_add(1);
        }
        return Err(emit_pre_effect_refusal(
            CasOperationKind::ServeHit,
            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                target_root: decoded_root.verified_root,
            },
            ticket,
        ));
    }

    let tarball_opt = invoke_fs_read_artifact(
        adapter,
        stage_key,
        decoded_root.verified_root,
        ContentAddressedArtifactKind::PrimaryArtifact,
    )
    .await?;
    let outboard_opt = invoke_fs_read_artifact(
        adapter,
        stage_key,
        decoded_root.verified_root,
        ContentAddressedArtifactKind::MerkleOutboard,
    )
    .await?;

    let (Some(tarball_bytes), Some(outboard_bytes)) = (tarball_opt, outboard_opt) else {
        {
            let mut state = lock_accounting(adapter);
            state.miss_count = state.miss_count.saturating_add(1);
        }
        return Err(emit_pre_effect_refusal(
            CasOperationKind::ServeHit,
            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                target_root: decoded_root.verified_root,
            },
            ticket,
        ));
    };

    let codec_kind: MerkleCodecKind = decoded_root.root_form.codec_kind();
    let total_byte_length = u64::try_from(tarball_bytes.len()).unwrap_or(u64::MAX);
    let committed_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic {
            root: decoded_root.verified_root.into_merkle_root(),
        },
    })
    .unwrap_or_else(|_| unreachable!());

    let tarball_outboard = MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
        form: MerkleOutboardForm::PlaintextPublic { codec_kind },
        view: MerkleOutboardView {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            root: decoded_root.verified_root.into_merkle_root(),
            total_byte_length,
            outboard_bytes,
        },
    })
    .map_err(|_| {
        emit_pre_effect_refusal(
            CasOperationKind::ServeHit,
            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                target_root: decoded_root.verified_root,
            },
            None,
        )
    })?;

    let mut tarball_slices = Vec::new();
    let boundaries: Vec<(u64, usize)> = if slice_boundaries.is_empty() {
        if tarball_bytes.is_empty() {
            vec![(0_u64, 0_usize)]
        } else {
            let mut chunks = Vec::new();
            let mut offset = 0_usize;
            while offset < tarball_bytes.len() {
                let len = tarball_bytes
                    .len()
                    .saturating_sub(offset)
                    .min(MAX_VERIFIED_SLICE_BYTES);
                chunks.push((u64::try_from(offset).unwrap_or(0), len));
                offset = offset.saturating_add(len);
            }
            chunks
        }
    } else {
        slice_boundaries
    };

    for (start, len) in boundaries {
        let len_u32 = u32::try_from(len).unwrap_or(u32::MAX);
        let slice_prod = invoke_hashing_extract_slice(
            adapter,
            stage_key,
            tarball_bytes.clone(),
            tarball_outboard.clone(),
            start,
            len_u32,
        )
        .map_err(|err| lift_hashing_error(CasOperationKind::ServeHit, err, None))?;
        tarball_slices.push(slice_prod);
    }

    let served_tarball = CasServedTarball {
        committed_root,
        verified_root: decoded_root.verified_root,
        root_form: decoded_root.root_form,
        tarball_outboard,
        tarball_slices,
        tarball_byte_length: total_byte_length,
        hit_access_boundary: CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
        symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
    };
    served_tarball.validate_receipt().map_err(|_| {
        emit_pre_effect_refusal(
            CasOperationKind::ServeHit,
            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                target_root: decoded_root.verified_root,
            },
            None,
        )
    })?;

    {
        let mut state = lock_accounting(adapter);
        state.hit_count = state.hit_count.saturating_add(1);
        state.lru_clock = state.lru_clock.saturating_add(1);
        let lru = state.lru_clock;
        if let Some(rec) = state.artifacts.get_mut(&decoded_root.verified_root) {
            rec.last_used_sequence = lru;
        }
    }

    tracing::info!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = CasOperationKind::ServeHit.name(),
        disposition = "ok",
        "cas local hit served zero-network",
    );
    Ok(CasOutput::ServeHit(CasServeHitOutput { served_tarball }))
}

/// Executes `PinProject` (`PR-05`).
pub(super) async fn execute_pin_project(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    decoded_root: DecodedTargetRoot,
    input: CasPinProjectInput,
    ticket: Option<SingleUseWrapper>,
) -> Result<CasOutput, Box<CasError>> {
    let Some(project_pin_id) = input.pin_slot.project_pin_id else {
        return Err(emit_pre_effect_refusal(
            CasOperationKind::PinProject,
            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                target_root: decoded_root.verified_root,
            },
            ticket,
        ));
    };

    let pin_limit = adapter.settings.pin_cardinality_limit().get();
    let (resolving_projects, tarball_byte_length): (BTreeSet<_>, u64) = {
        let mut state = lock_accounting(adapter);
        let Some(rec) = state.artifacts.get_mut(&decoded_root.verified_root) else {
            return Err(emit_pre_effect_refusal(
                CasOperationKind::PinProject,
                CasTicketEligibleRefusalDetail::ArtifactNotFound {
                    target_root: decoded_root.verified_root,
                },
                ticket,
            ));
        };
        if rec.visibility != CasCommitVisibility::ServeableFinalized {
            return Err(emit_pre_effect_refusal(
                CasOperationKind::PinProject,
                CasTicketEligibleRefusalDetail::ArtifactNotFound {
                    target_root: decoded_root.verified_root,
                },
                ticket,
            ));
        }
        let already_pinned = rec.resolving_projects.contains(&project_pin_id);
        let current_count = u32::try_from(rec.resolving_projects.len()).unwrap_or(u32::MAX);
        if !already_pinned && current_count >= pin_limit {
            tracing::warn!(
                target: FILESYSTEM_CAS_TRACING_TARGET,
                member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                operation = CasOperationKind::PinProject.name(),
                setting = "max_pinned_projects_per_root",
                "cas pin cardinality ceiling reached",
            );
            return Err(emit_pre_effect_refusal(
                CasOperationKind::PinProject,
                CasTicketEligibleRefusalDetail::LiveProjectPinConflict {
                    target_root: decoded_root.verified_root,
                    project_pin_id,
                    pin_form: CasPinFormDescriptor::LiveProjectPinned,
                },
                ticket,
            ));
        }
        rec.resolving_projects.insert(project_pin_id);
        let had_existing_projects = !rec.historical_projects.is_empty();
        let newly_recorded = rec.historical_projects.insert(project_pin_id);
        let snapshot = rec.resolving_projects.clone();
        let byte_len = rec.tarball_byte_length;
        if had_existing_projects && newly_recorded {
            state.cross_project_reuse_count = state.cross_project_reuse_count.saturating_add(1);
        }
        (snapshot, byte_len)
    };

    let _ = invoke_storage_mutate_cas_index(
        adapter,
        StorageMutateCasIndexParams {
            operation: CasOperationKind::PinProject,
            base_stage_key: stage_key,
            sub_op_salt: 1,
            verified_root: decoded_root.verified_root,
            upsert_record: Some(CasIndexRecordView {
                tarball_byte_length,
                integrity_digest: *decoded_root.verified_root.as_bytes(),
                resolving_project_count: u32::try_from(resolving_projects.len())
                    .unwrap_or(u32::MAX),
                pinned_by_live_project: !resolving_projects.is_empty(),
                last_used_unix_millis: stage_key.issued_at_unix_millis().max(1),
            }),
            post_custody: true,
            ticket: None,
        },
    )
    .await?;

    Ok(CasOutput::PinProject(CasPinProjectOutput {
        committed_root: input.target_root,
        verified_root: decoded_root.verified_root,
        root_form: decoded_root.root_form,
        project_pin_id,
        resolving_projects,
        settled_fencing_token: fencing_token,
    }))
}

/// Executes `UnpinProject` (`PR-05`).
pub(super) async fn execute_unpin_project(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    decoded_root: DecodedTargetRoot,
    input: CasUnpinProjectInput,
    ticket: Option<SingleUseWrapper>,
) -> Result<CasOutput, Box<CasError>> {
    let Some(project_pin_id) = input.pin_slot.project_pin_id else {
        return Err(emit_pre_effect_refusal(
            CasOperationKind::UnpinProject,
            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                target_root: decoded_root.verified_root,
            },
            ticket,
        ));
    };

    let (resolving_projects, tarball_byte_length) = {
        let mut state = lock_accounting(adapter);
        let Some(rec) = state.artifacts.get_mut(&decoded_root.verified_root) else {
            return Err(emit_pre_effect_refusal(
                CasOperationKind::UnpinProject,
                CasTicketEligibleRefusalDetail::ArtifactNotFound {
                    target_root: decoded_root.verified_root,
                },
                ticket,
            ));
        };
        if rec.visibility != CasCommitVisibility::ServeableFinalized {
            return Err(emit_pre_effect_refusal(
                CasOperationKind::UnpinProject,
                CasTicketEligibleRefusalDetail::ArtifactNotFound {
                    target_root: decoded_root.verified_root,
                },
                ticket,
            ));
        }
        rec.resolving_projects.remove(&project_pin_id);
        (rec.resolving_projects.clone(), rec.tarball_byte_length)
    };

    let _ = invoke_storage_mutate_cas_index(
        adapter,
        StorageMutateCasIndexParams {
            operation: CasOperationKind::UnpinProject,
            base_stage_key: stage_key,
            sub_op_salt: 2,
            verified_root: decoded_root.verified_root,
            upsert_record: Some(CasIndexRecordView {
                tarball_byte_length,
                integrity_digest: *decoded_root.verified_root.as_bytes(),
                resolving_project_count: u32::try_from(resolving_projects.len())
                    .unwrap_or(u32::MAX),
                pinned_by_live_project: !resolving_projects.is_empty(),
                last_used_unix_millis: stage_key.issued_at_unix_millis().max(1),
            }),
            post_custody: true,
            ticket: None,
        },
    )
    .await?;

    Ok(CasOutput::UnpinProject(CasUnpinProjectOutput {
        committed_root: input.target_root,
        verified_root: decoded_root.verified_root,
        root_form: decoded_root.root_form,
        project_pin_id,
        resolving_projects,
        settled_fencing_token: fencing_token,
    }))
}
