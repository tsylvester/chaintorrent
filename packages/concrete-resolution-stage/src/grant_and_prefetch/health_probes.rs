//! Lock-free deadline-bounded active end-to-end health probe helpers (`SI-13`, `SI-20`) for [`super::health`].

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use cas_port::call::call_cas;
use cas_port::error::CasDisposition;
use cas_port::port::CasOutput;
use chain_port::quorum_view::{QuorumViewError, read_quorum_view};
use clock_port::call::{CallClockDeps, CallClockParams, read_clock, wait_clock_retry};
use clock_port::declaration::ClockTimestampView;
use custody_port::call::call_custody;
use custody_port::error::CustodyDisposition;
use discovery_port::call::call_discovery;
use discovery_port::error::DiscoveryDisposition;
use idempotency_store_port::call::call_idempotency_store;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use ingest_port::call::call_ingest;
use ingest_port::error::IngestDisposition;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::declaration::{HealthProbeComponent, ResolutionOperatingMode};
use resolution_stage_port::error::UnreadyHealthProbeStatus;
use seed_host_port::call::call_seed_host;
use seed_host_port::error::SeedHostDisposition;
use transport_port::call::call_transport;
use transport_port::error::TransportDisposition;

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::interface::{
    CacheOnlyHealthDeps, GrantAndPrefetchRemoteDeps, LocalHealthCallConfig,
    RemoteGrantAndPrefetchCallConfig,
};
use super::payloads_local::{
    build_cas_inspect_payload, build_clock_payload, build_ingest_probe_payload, mode_mismatch_err,
};
use super::payloads_remote::{
    build_custody_read_payload, build_discovery_payload, build_list_lapsed_probe_payload,
    build_quorum_view_payload, build_seed_host_inspect_payload, build_transport_acquire_payload,
    derive_idempotency_call_params,
};

/// Closed outcome of a single active health-probe invocation.
pub(super) enum ProbeOutcome {
    Ready,
    Nonfunctional,
    Fatal(HedgedResolutionError),
}

/// Races an active probe future against `wait_clock_retry` using lock-free `std::future::poll_fn`, dropping the unfinished probe cleanly on deadline expiry or cancellation.
pub(super) async fn run_bounded_probe<'a, F>(
    clock_deps: &'a CallClockDeps,
    clock_wait_params: &CallClockParams,
    component: HealthProbeComponent,
    stage_key: StageIdempotencyKey,
    operating_mode: ResolutionOperatingMode,
    probe_future: F,
) -> Result<(), HedgedResolutionError>
where
    F: Future<Output = ProbeOutcome> + Send + 'a,
{
    let wait_payload = build_clock_payload(clock_wait_params, stage_key, 0_u32, operating_mode)?;
    let mut probe_opt: Option<Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>>> =
        Some(Box::pin(probe_future));
    let mut timer_opt = Some(wait_clock_retry(
        clock_deps,
        *clock_wait_params,
        wait_payload,
    ));

    poll_fn(move |cx| {
        if let Some(probe) = probe_opt.as_mut()
            && let Poll::Ready(outcome) = probe.as_mut().poll(cx)
        {
            probe_opt = None;
            timer_opt = None;
            return match outcome {
                ProbeOutcome::Ready => Poll::Ready(Ok(())),
                ProbeOutcome::Nonfunctional => {
                    Poll::Ready(Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                        HedgedResolutionProtocolRefusal::HealthProbeUnready {
                            component,
                            status: UnreadyHealthProbeStatus::EndpointNonfunctional,
                        },
                    ))))
                }
                ProbeOutcome::Fatal(err) => Poll::Ready(Err(err)),
            };
        }
        if let Some(timer) = timer_opt.as_mut()
            && let Poll::Ready(res) = timer.as_mut().poll(cx)
        {
            probe_opt = None;
            timer_opt = None;
            return match res {
                Ok(_) => Poll::Ready(Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::HealthProbeUnready {
                        component,
                        status: UnreadyHealthProbeStatus::ProbeDeadlineExceeded,
                    },
                )))),
                Err(clock_err) => {
                    Poll::Ready(Err(HedgedResolutionError::Clock(Box::new(clock_err))))
                }
            };
        }
        Poll::Pending
    })
    .await
}

pub(super) async fn probe_plaintext_cas(
    local_deps: &CacheOnlyHealthDeps<'_>,
    local_config: &LocalHealthCallConfig,
    stage_key: StageIdempotencyKey,
) -> ProbeOutcome {
    let payload = build_cas_inspect_payload(stage_key);
    match call_cas(
        local_deps.cas_deps,
        local_config.cas_inspect_params,
        payload,
    )
    .await
    {
        Ok(CasOutput::InspectCachePolicy(_)) => ProbeOutcome::Ready,
        Ok(
            CasOutput::CommitArtifact(_)
            | CasOutput::FinalizeCommit(_)
            | CasOutput::CompensateCommit(_)
            | CasOutput::ServeHit(_)
            | CasOutput::PinProject(_)
            | CasOutput::UnpinProject(_)
            | CasOutput::EnforceQuotaEviction(_),
        ) => ProbeOutcome::Nonfunctional,
        Err(cas_err) => match cas_err.disposition() {
            CasDisposition::PreEffectFailure => ProbeOutcome::Nonfunctional,
            CasDisposition::ValueRefusal
            | CasDisposition::SettledPostEffectFailure
            | CasDisposition::AmbiguousInFlightFailure => {
                ProbeOutcome::Fatal(HedgedResolutionError::Cas(Box::new(cas_err)))
            }
        },
    }
}

pub(super) async fn probe_ingest_endpoint(
    local_deps: &CacheOnlyHealthDeps<'_>,
    local_config: &LocalHealthCallConfig,
    stage_key: StageIdempotencyKey,
    operating_mode: ResolutionOperatingMode,
) -> ProbeOutcome {
    let payload = match build_ingest_probe_payload(
        &local_config.ingest_probe_params,
        stage_key,
        operating_mode,
    ) {
        Ok(p) => p,
        Err(err) => return ProbeOutcome::Fatal(err),
    };
    match call_ingest(
        local_deps.ingest_deps,
        local_config.ingest_probe_params,
        payload,
    )
    .await
    {
        Ok(_) => ProbeOutcome::Ready,
        Err(ingest_err) => match ingest_err.disposition() {
            IngestDisposition::PreEffectFailure => ProbeOutcome::Nonfunctional,
            IngestDisposition::ValueRefusal
            | IngestDisposition::SettledPostEffectFailure
            | IngestDisposition::AmbiguousInFlightFailure => {
                ProbeOutcome::Fatal(HedgedResolutionError::Ingest(Box::new(ingest_err)))
            }
        },
    }
}

pub(super) async fn probe_ledger_quorum(
    remote_deps: GrantAndPrefetchRemoteDeps<'_>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
) -> ProbeOutcome {
    let payload = match build_quorum_view_payload(
        &remote_config.chain_quorum_params,
        stage_key,
        input_fingerprint,
    ) {
        Ok(p) => p,
        Err(err) => return ProbeOutcome::Fatal(err),
    };
    match read_quorum_view(
        remote_deps.quorum_view_deps,
        remote_config.chain_quorum_params.clone(),
        payload,
    )
    .await
    {
        Ok(_) => ProbeOutcome::Ready,
        Err(qv_err) => match &qv_err {
            QuorumViewError::Chain(chain_err) => match chain_err.disposition() {
                chain_port::error::ChainDisposition::PreEffectFailure => {
                    ProbeOutcome::Nonfunctional
                }
                chain_port::error::ChainDisposition::ValueRefusal
                    if matches!(
                        chain_err.refusal_detail(),
                        Some(chain_port::error::ChainRefusalDetail::QuorumVerification(_))
                    ) =>
                {
                    ProbeOutcome::Nonfunctional
                }
                chain_port::error::ChainDisposition::ValueRefusal
                | chain_port::error::ChainDisposition::SettledPostEffectFailure
                | chain_port::error::ChainDisposition::AmbiguousInFlightFailure => {
                    ProbeOutcome::Fatal(HedgedResolutionError::QuorumView(Box::new(qv_err)))
                }
            },
            QuorumViewError::Validation(_)
            | QuorumViewError::LedgerViews(_)
            | QuorumViewError::ChainInvariant(_)
            | QuorumViewError::BackwardClockRegression { .. }
            | QuorumViewError::LicenseWindowClampedExpired { .. } => ProbeOutcome::Nonfunctional,
            QuorumViewError::Clock(_)
            | QuorumViewError::ClockDeclaration(_)
            | QuorumViewError::IdempotencyPrimitives(_) => {
                ProbeOutcome::Fatal(HedgedResolutionError::QuorumView(Box::new(qv_err)))
            }
        },
    }
}

pub(super) async fn probe_swarm_transport(
    remote_deps: GrantAndPrefetchRemoteDeps<'_>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    probe_root: CtMerkle512Root,
    stage_key: StageIdempotencyKey,
) -> ProbeOutcome {
    let disc_payload =
        match build_discovery_payload(probe_root, None, &remote_config.discovery_params, stage_key)
        {
            Ok(p) => p,
            Err(err) => return ProbeOutcome::Fatal(err),
        };
    if let Err(disc_err) = call_discovery(
        remote_deps.discovery_deps,
        remote_config.discovery_params.clone(),
        disc_payload,
    )
    .await
    {
        return match disc_err.disposition() {
            DiscoveryDisposition::PreEffectFailure => ProbeOutcome::Nonfunctional,
            DiscoveryDisposition::ValueRefusal
            | DiscoveryDisposition::SettledPostEffectFailure
            | DiscoveryDisposition::AmbiguousInFlightFailure => {
                ProbeOutcome::Fatal(HedgedResolutionError::Discovery(Box::new(disc_err)))
            }
        };
    }

    let trans_payload = match build_transport_acquire_payload(
        probe_root,
        &remote_config.transport_acquire_params,
        stage_key,
    ) {
        Ok(p) => p,
        Err(err) => return ProbeOutcome::Fatal(err),
    };
    match call_transport(
        remote_deps.transport_deps,
        remote_config.transport_acquire_params,
        trans_payload,
    )
    .await
    {
        Ok(_) => ProbeOutcome::Ready,
        Err(trans_err) => match trans_err.disposition() {
            TransportDisposition::PreEffectFailure => ProbeOutcome::Nonfunctional,
            TransportDisposition::ValueRefusal
            | TransportDisposition::SettledPostEffectFailure
            | TransportDisposition::AmbiguousInFlightFailure => {
                ProbeOutcome::Fatal(HedgedResolutionError::Transport(Box::new(trans_err)))
            }
        },
    }
}

pub(super) async fn probe_seed_host(
    remote_deps: GrantAndPrefetchRemoteDeps<'_>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    stage_key: StageIdempotencyKey,
) -> ProbeOutcome {
    let payload = match build_seed_host_inspect_payload(stage_key) {
        Ok(p) => p,
        Err(err) => return ProbeOutcome::Fatal(err),
    };
    match call_seed_host(
        remote_deps.seed_host_deps,
        remote_config.seed_host_inspect_params,
        payload,
    )
    .await
    {
        Ok(_) => ProbeOutcome::Ready,
        Err(sh_err) => match sh_err.disposition() {
            SeedHostDisposition::PreEffectFailure => ProbeOutcome::Nonfunctional,
            SeedHostDisposition::ValueRefusal
            | SeedHostDisposition::SettledPostEffectFailure
            | SeedHostDisposition::AmbiguousInFlightFailure => {
                ProbeOutcome::Fatal(HedgedResolutionError::SeedHost(Box::new(sh_err)))
            }
        },
    }
}

pub(super) async fn probe_key_custody(
    remote_deps: GrantAndPrefetchRemoteDeps<'_>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    stage_key: StageIdempotencyKey,
) -> ProbeOutcome {
    let payload = build_custody_read_payload(PrincipalIdFormDescriptor::EvmBytes20, stage_key);
    match call_custody(
        remote_deps.custody_deps,
        remote_config.custody_read_params,
        payload,
    )
    .await
    {
        Ok(_) => ProbeOutcome::Ready,
        Err(custody_err) => match custody_err.disposition() {
            CustodyDisposition::PreEffectFailure => ProbeOutcome::Nonfunctional,
            CustodyDisposition::ValueRefusal
            | CustodyDisposition::SettledPostEffectFailure
            | CustodyDisposition::AmbiguousInFlightFailure => {
                ProbeOutcome::Fatal(HedgedResolutionError::Custody(Box::new(custody_err)))
            }
        },
    }
}

pub(super) async fn probe_idempotency_store(
    remote_deps: GrantAndPrefetchRemoteDeps<'_>,
    remote_config: &RemoteGrantAndPrefetchCallConfig,
    stage_key: StageIdempotencyKey,
    now_ms: u64,
) -> ProbeOutcome {
    let params = derive_idempotency_call_params(
        &remote_config.idempotency_store_params,
        IdempotencyStoreOperationKind::ListLapsedRecords,
    );
    let payload = match build_list_lapsed_probe_payload(stage_key, now_ms) {
        Ok(p) => p,
        Err(err) => return ProbeOutcome::Fatal(err),
    };
    match call_idempotency_store(remote_deps.idempotency_store_deps, params, payload).await {
        Ok(_) => ProbeOutcome::Ready,
        Err(store_err) => match store_err.disposition() {
            IdempotencyStoreDisposition::PreEffectFailure => ProbeOutcome::Nonfunctional,
            IdempotencyStoreDisposition::ValueRefusal
            | IdempotencyStoreDisposition::SettledPostEffectFailure
            | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                ProbeOutcome::Fatal(HedgedResolutionError::IdempotencyStore(Box::new(store_err)))
            }
        },
    }
}

pub(super) async fn read_now_unix_millis(
    clock_deps: &CallClockDeps,
    clock_read_params: &CallClockParams,
    stage_key: StageIdempotencyKey,
    operating_mode: ResolutionOperatingMode,
) -> Result<u64, HedgedResolutionError> {
    let payload = build_clock_payload(clock_read_params, stage_key, 0_u32, operating_mode)?;
    let ts_product = read_clock(clock_deps, *clock_read_params, payload)
        .map_err(|err| HedgedResolutionError::Clock(Box::new(err)))?;
    let view = ts_product
        .decode_receipt(ts_product.form())
        .map_err(|_| mode_mismatch_err(operating_mode))?;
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
