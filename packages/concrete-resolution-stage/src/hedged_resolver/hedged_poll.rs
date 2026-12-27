//! Lock-free `std::future::poll_fn` five-stage hedged `PR-03` runner driven by cancel-safe `wait_clock_retry` timers from [`clock_port::call`].

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use clock_port::call::{CallClockFuture, wait_clock_retry};
use protocol_products::deployment_identity::DeploymentId;
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionPathReason, ResolutionSourceStage,
};
use resolution_stage_port::error::{
    CiphertextSourceStage, SourceExhaustionReport, SourceExhaustionReportParams,
};

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::Settings;

use super::hedged_stages::{
    HedgedStageContext, StageAttemptReturn, attempt_bounded_wait_grant, attempt_local_ciphertext,
    attempt_local_plaintext_cas, attempt_swarm_ciphertext,
};
use super::hedged_stages_decrypt::attempt_ingest_non_blocking;
use super::interface::{
    CacheOnlyResolverDeps, HedgedResolverRemoteDeps, LocalResolutionCallConfig,
    RemoteResolutionCallConfig, ResolvePackageReturn, SourceAttemptOutcome,
};
use super::validation::build_clock_wait_payload;

type StageFuture<'a> = Pin<Box<dyn Future<Output = StageAttemptReturn> + Send + 'a>>;

const STAGE_LOCAL_CAS: usize = 0;
const STAGE_LOCAL_CIPHERTEXT: usize = 1;
const STAGE_SWARM_CIPHERTEXT: usize = 2;
const STAGE_INGEST: usize = 3;
const STAGE_BOUNDED_WAIT: usize = 4;
const STAGE_COUNT: usize = 5;

struct HedgedRunnerState<'a> {
    local_deps: CacheOnlyResolverDeps<'a>,
    remote_deps: HedgedResolverRemoteDeps<'a>,
    settings: &'a Settings,
    local_config: LocalResolutionCallConfig,
    remote_config: RemoteResolutionCallConfig,
    ctx: HedgedStageContext,
    active: [Option<StageFuture<'a>>; STAGE_COUNT],
    launched: [bool; STAGE_COUNT],
    hedge_timer: Option<CallClockFuture<'a>>,
    hedge_timer_attempt: u8,
    observed_dead_root: Option<DeploymentId>,
    observed_auth_refusal: Option<CiphertextSourceStage>,
    observed_ledger_known: bool,
    observed_fatal_err: Option<HedgedResolutionError>,
}

impl<'a> HedgedRunnerState<'a> {
    fn new(
        local_deps: CacheOnlyResolverDeps<'a>,
        remote_deps: HedgedResolverRemoteDeps<'a>,
        settings: &'a Settings,
        local_config: LocalResolutionCallConfig,
        remote_config: RemoteResolutionCallConfig,
        ctx: HedgedStageContext,
    ) -> Self {
        let mut state = Self {
            local_deps,
            remote_deps,
            settings,
            local_config,
            remote_config,
            ctx,
            active: [None, None, None, None, None],
            launched: [false; STAGE_COUNT],
            hedge_timer: None,
            hedge_timer_attempt: 0_u8,
            observed_dead_root: None,
            observed_auth_refusal: None,
            observed_ledger_known: false,
            observed_fatal_err: None,
        };
        state.launch_stage(STAGE_LOCAL_CAS);
        state
    }

    fn clear_all_in_flight(&mut self) {
        for slot in &mut self.active {
            *slot = None;
        }
        self.hedge_timer = None;
    }

    fn any_active(&self) -> bool {
        self.active.iter().any(Option::is_some)
    }

    fn next_unlaunched_stage(&self) -> Option<usize> {
        for idx in 0..STAGE_COUNT {
            if self.launched[idx] {
                continue;
            }
            if idx == STAGE_INGEST && !self.ctx.ingest_available {
                continue;
            }
            if idx == STAGE_BOUNDED_WAIT && self.ctx.ingest_available {
                continue;
            }
            if idx == STAGE_BOUNDED_WAIT && self.any_active() {
                return None;
            }
            return Some(idx);
        }
        None
    }

    fn launch_stage(&mut self, idx: usize) {
        self.launched[idx] = true;
        let fut: StageFuture<'a> = match idx {
            STAGE_LOCAL_CAS => Box::pin(attempt_local_plaintext_cas(
                self.local_deps,
                self.local_config.clone(),
                self.ctx.clone(),
            )),
            STAGE_LOCAL_CIPHERTEXT => Box::pin(attempt_local_ciphertext(
                self.local_deps,
                self.remote_deps,
                self.local_config.clone(),
                self.remote_config.clone(),
                self.ctx.clone(),
            )),
            STAGE_SWARM_CIPHERTEXT => Box::pin(attempt_swarm_ciphertext(
                self.local_deps,
                self.remote_deps,
                self.local_config.clone(),
                self.remote_config.clone(),
                self.ctx.clone(),
            )),
            STAGE_INGEST => {
                let reason = if self.observed_dead_root.is_some() {
                    ResolutionPathReason::IngestServedAfterDeadDeploymentRoot
                } else if self.active[STAGE_LOCAL_CIPHERTEXT].is_some()
                    || self.active[STAGE_SWARM_CIPHERTEXT].is_some()
                {
                    ResolutionPathReason::IngestWonHedgeRace
                } else if self.observed_ledger_known {
                    ResolutionPathReason::IngestServedUnheldAsset
                } else {
                    ResolutionPathReason::IngestServedAbsentAsset
                };
                Box::pin(attempt_ingest_non_blocking(
                    self.local_deps,
                    self.settings,
                    self.local_config.clone(),
                    self.ctx.clone(),
                    reason,
                    self.observed_dead_root.clone(),
                ))
            }
            _ => Box::pin(attempt_bounded_wait_grant(
                self.local_deps,
                self.remote_deps,
                self.local_config.clone(),
                self.remote_config.clone(),
                self.ctx.clone(),
            )),
        };
        self.active[idx] = Some(fut);
    }

    fn arm_hedge_timer(&mut self) -> Result<(), HedgedResolutionError> {
        if self.hedge_timer.is_some() {
            return Ok(());
        }
        let Some(next_idx) = self.next_unlaunched_stage() else {
            return Ok(());
        };
        if next_idx == STAGE_BOUNDED_WAIT {
            return Ok(());
        }
        let attempt = self.hedge_timer_attempt;
        self.hedge_timer_attempt = self.hedge_timer_attempt.saturating_add(1_u8);
        let payload = build_clock_wait_payload(
            &self.local_config.clock_wait_params,
            self.ctx.idempotency_key,
            attempt,
        )?;
        self.hedge_timer = Some(wait_clock_retry(
            self.local_deps.clock_deps,
            self.local_config.clock_wait_params,
            payload,
        ));
        Ok(())
    }

    fn finalize_terminal_error(&mut self) -> HedgedResolutionError {
        if let Some(deployment_id) = self.observed_dead_root.take() {
            return HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::DeadDeploymentRootDetected {
                    asset_root: self.ctx.target_asset_root,
                    deployment_id,
                },
            ));
        }
        if let Some(source_stage) = self.observed_auth_refusal {
            return HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::CiphertextAuthorizationRequired {
                    asset_root: self.ctx.target_asset_root,
                    source_stage,
                },
            ));
        }
        if let Some(err) = self.observed_fatal_err.take() {
            return err;
        }
        match SourceExhaustionReport::try_new(SourceExhaustionReportParams {
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            last_attempted_stage: ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant,
            hedge_delay_millis: self.settings.hedge_delay_millis(),
            bounded_grant_wait_millis: Some(self.settings.bounded_grant_wait_millis()),
            request_left_pending: true,
            acquisition_running: true,
        }) {
            Ok(report) => HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(report)),
            )),
            Err(err) => HedgedResolutionError::StageErrorValidation(Box::new(err)),
        }
    }
}

/// Executes the lock-free five-stage hedged `DefaultHedged` resolution loop via `std::future::poll_fn`.
pub(super) async fn execute_default_hedged_resolve<'a>(
    local_deps: CacheOnlyResolverDeps<'a>,
    remote_deps: HedgedResolverRemoteDeps<'a>,
    settings: &'a Settings,
    local_config: LocalResolutionCallConfig,
    remote_config: RemoteResolutionCallConfig,
    ctx: HedgedStageContext,
) -> ResolvePackageReturn {
    let mut runner = HedgedRunnerState::new(
        local_deps,
        remote_deps,
        settings,
        local_config,
        remote_config,
        ctx,
    );

    poll_fn(move |cx| {
        loop {
            let mut progressed = false;

            for idx in 0..STAGE_COUNT {
                let polled = match runner.active[idx].as_mut() {
                    Some(fut) => fut.as_mut().poll(cx),
                    None => continue,
                };
                if let Poll::Ready(result) = polled {
                    runner.active[idx] = None;
                    progressed = true;

                    match result {
                        Ok(SourceAttemptOutcome::VerifiedPlaintext(output)) => {
                            runner.clear_all_in_flight();
                            return Poll::Ready(Ok(output));
                        }
                        Ok(SourceAttemptOutcome::DeadDeploymentRootObserved { deployment_id }) => {
                            if runner.observed_dead_root.is_none() {
                                runner.observed_dead_root = Some(deployment_id);
                            }
                        }
                        Ok(SourceAttemptOutcome::NotHeldOrAbsent {
                            asset_known_on_ledger,
                        }) => {
                            if asset_known_on_ledger {
                                runner.observed_ledger_known = true;
                            }
                        }
                        Ok(SourceAttemptOutcome::UnavailableOrTimedOut) => {}
                        Ok(SourceAttemptOutcome::AuthorizationRefused { source_stage }) => {
                            if runner.observed_auth_refusal.is_none() {
                                runner.observed_auth_refusal = Some(source_stage);
                            }
                        }
                        Err(err) => {
                            let is_immediate_terminal = idx == STAGE_LOCAL_CAS
                                && matches!(err, HedgedResolutionError::ProtocolRefusal(_));
                            if is_immediate_terminal {
                                runner.clear_all_in_flight();
                                return Poll::Ready(Err(err));
                            }
                            if runner.observed_fatal_err.is_none() {
                                runner.observed_fatal_err = Some(err);
                            }
                        }
                    }
                }
            }

            if !runner.any_active() {
                if let Some(next_idx) = runner.next_unlaunched_stage() {
                    runner.hedge_timer = None;
                    runner.launch_stage(next_idx);
                    continue;
                }
                runner.clear_all_in_flight();
                return Poll::Ready(Err(runner.finalize_terminal_error()));
            }

            if let Err(err) = runner.arm_hedge_timer() {
                runner.clear_all_in_flight();
                return Poll::Ready(Err(err));
            }

            if let Some(timer) = runner.hedge_timer.as_mut()
                && let Poll::Ready(timer_result) = timer.as_mut().poll(cx)
            {
                runner.hedge_timer = None;
                match timer_result {
                    Ok(_) => {
                        if let Some(next_idx) = runner.next_unlaunched_stage() {
                            runner.launch_stage(next_idx);
                            progressed = true;
                        }
                    }
                    Err(clock_err) => {
                        runner.clear_all_in_flight();
                        return Poll::Ready(Err(HedgedResolutionError::from(clock_err)));
                    }
                }
            }

            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await
}
