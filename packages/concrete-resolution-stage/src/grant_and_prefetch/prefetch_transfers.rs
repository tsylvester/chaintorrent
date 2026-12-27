//! Bounded concurrent transport transfer, `CiphertextIndex` persistence, and `SET_MATCH` mismatch helpers for [`super::prefetch`].

use std::future::poll_fn;
use std::task::Poll;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use clock_port::call::read_clock;
use clock_port::declaration::ClockTimestampView;
use discovery_port::call::call_discovery;
use idempotency_store_port::call::{IdempotencyStoreCallParams, call_idempotency_store};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot,
    MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{SwarmLocatorKind, SwarmLocatorProduct};
use resolution_stage_port::declaration::{ResolutionOperatingMode, ResolutionStageInputForm};
use resolution_stage_port::error::{SetMatchMismatchReport, SetMatchMismatchReportParams};
use storage_port::call::{StorageCallParams, call_storage};
use transport_port::call::{
    TransportCallDeps, TransportCallFuture, TransportCallParams, call_transport,
};
use transport_port::error::TransportDisposition;

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::interface::{
    GrantAndPrefetchDeps, GrantAndPrefetchRemoteDeps, LocalHealthCallConfig,
    RemoteGrantAndPrefetchCallConfig,
};
use super::payloads_local::{
    CiphertextIndexWriteSpec, build_clock_payload, build_storage_ciphertext_index_write_payload,
    mode_mismatch_err,
};
use super::payloads_remote::{
    build_discovery_payload, build_settle_outcome_payload, build_transport_acquire_payload,
    derive_idempotency_call_params,
};

pub(super) async fn run_discovery_and_bounded_transfers<'a>(
    remote_deps: GrantAndPrefetchRemoteDeps<'a>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    asset_root: CtMerkle512Root,
    deployment_id: &DeploymentId,
    stage_key: StageIdempotencyKey,
    max_concurrency: usize,
    total_transfers: usize,
) -> Result<(), HedgedResolutionError> {
    let disc_payload = build_discovery_payload(
        asset_root,
        Some(deployment_id.clone()),
        &remote_config.discovery_params,
        stage_key,
    )?;
    let _ = call_discovery(
        remote_deps.discovery_deps,
        remote_config.discovery_params.clone(),
        disc_payload,
    )
    .await
    .map_err(|err| HedgedResolutionError::Discovery(Box::new(err)))?;

    run_bounded_transport_transfers(
        remote_deps.transport_deps,
        remote_config.transport_acquire_params,
        asset_root,
        stage_key,
        max_concurrency.max(1_usize),
        total_transfers.max(1_usize),
    )
    .await
}

/// Polls at most `max_concurrency` concurrent `call_transport` futures via lock-free `std::future::poll_fn`, dropping remaining in-flight futures immediately on first error or cancellation.
async fn run_bounded_transport_transfers<'a>(
    transport_deps: &'a TransportCallDeps,
    transport_params: TransportCallParams,
    asset_root: CtMerkle512Root,
    stage_key: StageIdempotencyKey,
    max_concurrency: usize,
    total_transfers: usize,
) -> Result<(), HedgedResolutionError> {
    let mut payloads = Vec::with_capacity(total_transfers);
    for _ in 0..total_transfers {
        payloads.push(build_transport_acquire_payload(
            asset_root,
            &transport_params,
            stage_key,
        )?);
    }
    let mut pending_payloads = payloads.into_iter();
    let mut in_flight: Vec<Option<TransportCallFuture<'a>>> =
        (0..max_concurrency).map(|_| None).collect();

    for slot in &mut in_flight {
        if let Some(payload) = pending_payloads.next() {
            *slot = Some(call_transport(transport_deps, transport_params, payload));
        }
    }

    poll_fn(move |cx| {
        let mut any_active = false;
        for slot in &mut in_flight {
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(_)) => {
                        *slot = None;
                        if let Some(next_payload) = pending_payloads.next() {
                            *slot = Some(call_transport(
                                transport_deps,
                                transport_params,
                                next_payload,
                            ));
                            any_active = true;
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        for clear_slot in &mut in_flight {
                            *clear_slot = None;
                        }
                        return Poll::Ready(Err(HedgedResolutionError::Transport(Box::new(err))));
                    }
                    Poll::Pending => {
                        any_active = true;
                    }
                }
            }
        }
        if any_active {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    })
    .await
}

pub(super) struct PersistPrefetchSpec<'a> {
    pub(super) deps: &'a GrantAndPrefetchDeps<'a>,
    pub(super) remote_deps: GrantAndPrefetchRemoteDeps<'a>,
    pub(super) storage_write_params: &'a StorageCallParams,
    pub(super) idempotency_params: &'a IdempotencyStoreCallParams,
    pub(super) input_form: ResolutionStageInputForm,
    pub(super) asset_root: CtMerkle512Root,
    pub(super) deployment_id: DeploymentId,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) fencing_token: FencingToken,
    pub(super) now_ms: u64,
}

pub(super) async fn persist_ciphertext_index_and_settle(
    spec: PersistPrefetchSpec<'_>,
) -> Result<(), HedgedResolutionError> {
    let (scheme_id, locator_kind) = match spec.input_form {
        ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme,
            locator_kind,
            ..
        } => (commitment_scheme, locator_kind),
        ResolutionStageInputForm::ResolvePackageCacheOnly { .. }
        | ResolutionStageInputForm::ResolvePackageHedged { .. }
        | ResolutionStageInputForm::SynthesizeOutagePackument { .. }
        | ResolutionStageInputForm::EnqueueGrantRequestBatch { .. }
        | ResolutionStageInputForm::EvaluateIndependenceHealth { .. } => (
            CommitmentSchemeId::CtMerkle512_4kV1,
            SwarmLocatorKind::BitTorrentV1,
        ),
    };
    let ciphertext_root = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => spec.asset_root.into_merkle_root(),
        CommitmentSchemeId::Blake3Bao1k => {
            let mut b = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            b[..32].copy_from_slice(&spec.asset_root.to_bytes()[..32]);
            MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                bytes: b,
            })
            .map_err(|_| mode_mismatch_err(ResolutionOperatingMode::DefaultHedged))?
        }
    };
    let (write_params, write_payload) =
        build_storage_ciphertext_index_write_payload(CiphertextIndexWriteSpec {
            scheme_id,
            locator_kind,
            ciphertext_root,
            deployment_id: spec.deployment_id,
            parameter_set_digest: spec.parameter_set_digest,
            locators: spec.locators,
            storage_write_params: spec.storage_write_params,
            idempotency_key: spec.stage_key,
            input_fingerprint: spec.input_fingerprint,
            fencing_token: spec.fencing_token,
        })?;
    let _ = call_storage(
        spec.deps.local_deps.storage_deps,
        write_params,
        write_payload,
    )
    .await
    .map_err(|err| HedgedResolutionError::Storage(Box::new(err)))?;

    let settle_params = derive_idempotency_call_params(
        spec.idempotency_params,
        IdempotencyStoreOperationKind::SettleStageOutcome,
    );
    let settle_payload = build_settle_outcome_payload(
        spec.idempotency_params,
        spec.stage_key,
        spec.fencing_token,
        spec.input_fingerprint,
        spec.now_ms,
        b"PREFETCH_PINNED_AND_SEEDING".to_vec(),
    )?;
    let _ = call_idempotency_store(
        spec.remote_deps.idempotency_store_deps,
        settle_params,
        settle_payload,
    )
    .await
    .map_err(|err| HedgedResolutionError::IdempotencyStore(Box::new(err)))?;
    Ok(())
}

pub(super) fn is_refetch_miss_or_transport_failure(err: &HedgedResolutionError) -> bool {
    match err {
        HedgedResolutionError::Transport(t_err) => matches!(
            t_err.disposition(),
            TransportDisposition::PreEffectFailure | TransportDisposition::ValueRefusal
        ),
        HedgedResolutionError::Discovery(_) => true,
        HedgedResolutionError::Cas(_)
        | HedgedResolutionError::Ingest(_)
        | HedgedResolutionError::ConsumptionStage(_)
        | HedgedResolutionError::Chain(_)
        | HedgedResolutionError::QuorumView(_)
        | HedgedResolutionError::Submission(_)
        | HedgedResolutionError::SeedHost(_)
        | HedgedResolutionError::Custody(_)
        | HedgedResolutionError::Storage(_)
        | HedgedResolutionError::Clock(_)
        | HedgedResolutionError::IdempotencyStore(_)
        | HedgedResolutionError::Hashing(_)
        | HedgedResolutionError::ChainForms(_)
        | HedgedResolutionError::Declaration(_)
        | HedgedResolutionError::Acceptance(_)
        | HedgedResolutionError::StageDeclaration(_)
        | HedgedResolutionError::StageErrorValidation(_)
        | HedgedResolutionError::ProtocolRefusal(_) => false,
    }
}

pub(super) fn build_set_match_mismatch_error(
    asset_root: CtMerkle512Root,
    held_deployment_id: DeploymentId,
    held_parameter_set: ParameterSetDigest,
    granted_parameter_set: ParameterSetDigest,
) -> HedgedResolutionError {
    match SetMatchMismatchReport::try_new(SetMatchMismatchReportParams {
        asset_root,
        held_deployment_id,
        held_parameter_set,
        granted_parameter_set,
    }) {
        Ok(report) => HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::SetMatchMismatch(Box::new(report)),
        )),
        Err(err) => HedgedResolutionError::StageErrorValidation(Box::new(err)),
    }
}

pub(super) async fn read_now_unix_millis(
    deps: &GrantAndPrefetchDeps<'_>,
    local_config: &LocalHealthCallConfig,
    stage_key: StageIdempotencyKey,
) -> Result<u64, HedgedResolutionError> {
    let clock_payload = build_clock_payload(
        &local_config.clock_read_params,
        stage_key,
        0_u32,
        ResolutionOperatingMode::DefaultHedged,
    )?;
    let ts_product = read_clock(
        deps.local_deps.clock_deps,
        local_config.clock_read_params,
        clock_payload,
    )
    .map_err(|err| HedgedResolutionError::Clock(Box::new(err)))?;
    let view = ts_product
        .decode_receipt(ts_product.form())
        .map_err(|_| mode_mismatch_err(ResolutionOperatingMode::DefaultHedged))?;
    let millis = match view {
        ClockTimestampView::WallClock { unix_millis } => unix_millis,
        ClockTimestampView::Monotonic { monotonic_millis } => monotonic_millis,
        ClockTimestampView::FreshnessEvaluated {
            evaluated_unix_millis,
            ..
        } => evaluated_unix_millis,
        ClockTimestampView::RetryWindowCompleted {
            completed_monotonic_millis,
            ..
        } => completed_monotonic_millis,
    };
    Ok(millis.max(1_u64))
}
