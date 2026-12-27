//! Unit tests covering all six branches of [`super::evaluate_independence_health`] (`PR-12`, `SI-13`, `SI-20`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use resolution_stage_port::declaration::{
    ActiveHealthProbeStatus, AssetIndependenceState, EvaluateIndependenceHealthInputOverrides,
    HealthProbeComponent, IndependencePendingReason, ResolutionOperatingMode,
    ResolutionStageDeclarationError, ResolutionStageFinalityMode, ResolutionStageInputForm,
    ResolutionStageOperationKind, build_evaluate_independence_health_input,
};
use resolution_stage_port::error::UnreadyHealthProbeStatus;

use crate::declaration::{PlanParametersFromSettingsParams, build_plan_parameters_from_settings};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::test_harness_grant::{
    IdempotencyStubBehavior, StubSubmissionPort, SubmissionStubBehavior, make_chain_forms_deps,
    make_idempotency_store_deps, make_submission_deps,
};
use super::test_harness_local::{
    CasStubBehavior, ClockStubBehavior, HashingStubBehavior, IngestStubBehavior,
    StorageStubBehavior, make_cas_deps, make_clock_deps, make_hashing_deps, make_ingest_deps,
    make_storage_deps, root_with_byte, run_future,
};
use super::test_harness_remote::{
    CustodyStubBehavior, SeedHostStubBehavior, TransportStubBehavior, make_custody_deps,
    make_discovery_deps, make_quorum_view_deps, make_seed_host_deps, make_transport_deps,
};
use super::{
    CacheOnlyHealthDepsOverrides, EvaluateIndependenceHealthParamsOverrides,
    EvaluateIndependenceHealthPayloadOverrides, GrantAndPrefetchDepsOverrides,
    GrantAndPrefetchRemoteDepsOverrides, build_cache_only_health_deps,
    build_evaluate_independence_health_params, build_evaluate_independence_health_payload,
    build_grant_and_prefetch_deps, build_grant_and_prefetch_remote_deps,
    evaluate_independence_health,
};

fn build_cache_only_settings() -> crate::settings::Settings {
    build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        automatic_grant_requests_consented: Some(false),
        ciphertext_prefetch_consented: Some(false),
        first_run_doubling_disclosed: Some(false),
        required_health_probe_components: Some(BTreeSet::from([
            HealthProbeComponent::PlaintextCas,
            HealthProbeComponent::IngestEndpoint,
        ])),
        grant_batch: Some(None),
        prefetch: Some(None),
        ..SettingsConstructorParamsOverrides::default()
    })
}

/// Covers: SI-13, SI-20, PR-12, BRANCH-HEALTH-PLAN-FORM-OR-BOUNDS-INVALID, BRANCH-HEALTH-CACHE-ONLY-UNREADY, BRANCH-HEALTH-CACHE-ONLY-READY-SUCCESS, BRANCH-HEALTH-INNER-PORT-ERROR
/// Contract: CacheOnly health probes refuse empty probe sets, fail closed on EndpointNonfunctional and ProbeDeadlineExceeded, propagate fatal ClockError, and emit Ready with SkippedCacheOnlyBypass for remote components when local probes pass.
/// Arrange: CacheOnly settings/plan with local-only deps across empty probes, nonfunctional CAS, timed-out ingest, fatal clock error, and ready local probes.
/// Act: invoke evaluate_independence_health for all five scenarios.
/// Assert: each scenario resolves to its exact expected error or ready CacheOnly output with project_independent == false.
#[test]
fn health_cache_only_bounds_unready_timeout_fatal_and_ready() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x71);
    let settings = build_cache_only_settings();
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::EvaluateIndependenceHealth,
        finality_mode: ResolutionStageFinalityMode::Resumable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("cache health plan: {err}"))?;
    let cache_form = ResolutionStageInputForm::EvaluateIndependenceHealth {
        operating_mode: ResolutionOperatingMode::CacheOnly,
        tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        secret_custody_class: SecretCustodyClass::MemoryOnly,
    };
    let (storage_deps, _st_calls) = make_storage_deps(StorageStubBehavior::NormalEmpty);

    let cas_ok = make_cas_deps(CasStubBehavior::ReadyAndHit(root));
    let cas_bad = make_cas_deps(CasStubBehavior::PreEffectUnready);
    let ingest_ok = make_ingest_deps(IngestStubBehavior::Ready);
    let ingest_hang = make_ingest_deps(IngestStubBehavior::PendingForever);
    let clock_wait_pending = make_clock_deps(ClockStubBehavior::WaitPending);
    let clock_ready = make_clock_deps(ClockStubBehavior::ReadyImmediate);
    let clock_fatal = make_clock_deps(ClockStubBehavior::FatalClockError);

    let deps_ready = build_grant_and_prefetch_deps(
        build_cache_only_health_deps(
            &cas_ok,
            &ingest_ok,
            &storage_deps,
            &clock_wait_pending,
            CacheOnlyHealthDepsOverrides {},
        ),
        GrantAndPrefetchDepsOverrides::default(),
    );
    let deps_cas_bad = build_grant_and_prefetch_deps(
        build_cache_only_health_deps(
            &cas_bad,
            &ingest_ok,
            &storage_deps,
            &clock_wait_pending,
            CacheOnlyHealthDepsOverrides {},
        ),
        GrantAndPrefetchDepsOverrides::default(),
    );
    let deps_ingest_timeout = build_grant_and_prefetch_deps(
        build_cache_only_health_deps(
            &cas_ok,
            &ingest_hang,
            &storage_deps,
            &clock_ready,
            CacheOnlyHealthDepsOverrides {},
        ),
        GrantAndPrefetchDepsOverrides::default(),
    );
    let deps_clock_fatal = build_grant_and_prefetch_deps(
        build_cache_only_health_deps(
            &cas_ok,
            &ingest_ok,
            &storage_deps,
            &clock_fatal,
            CacheOnlyHealthDepsOverrides {},
        ),
        GrantAndPrefetchDepsOverrides::default(),
    );

    // Act
    let empty_probes_res = run_future(evaluate_independence_health(
        &deps_ready,
        build_evaluate_independence_health_params(
            &settings,
            &plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        ),
        build_evaluate_independence_health_payload(EvaluateIndependenceHealthPayloadOverrides {
            input: Some(build_evaluate_independence_health_input(
                EvaluateIndependenceHealthInputOverrides {
                    input_form: Some(cache_form),
                    asset_roots: Some(BTreeSet::from([root])),
                    probe_components: Some(BTreeSet::new()),
                },
            )),
            ..EvaluateIndependenceHealthPayloadOverrides::default()
        }),
    ))?;
    let cas_bad_res = run_future(evaluate_independence_health(
        &deps_cas_bad,
        build_evaluate_independence_health_params(
            &settings,
            &plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        ),
        build_evaluate_independence_health_payload(EvaluateIndependenceHealthPayloadOverrides {
            input: Some(build_evaluate_independence_health_input(
                EvaluateIndependenceHealthInputOverrides {
                    input_form: Some(cache_form),
                    asset_roots: Some(BTreeSet::from([root])),
                    probe_components: Some(BTreeSet::from([
                        HealthProbeComponent::PlaintextCas,
                        HealthProbeComponent::IngestEndpoint,
                    ])),
                },
            )),
            ..EvaluateIndependenceHealthPayloadOverrides::default()
        }),
    ))?;
    let timeout_res = run_future(evaluate_independence_health(
        &deps_ingest_timeout,
        build_evaluate_independence_health_params(
            &settings,
            &plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        ),
        build_evaluate_independence_health_payload(EvaluateIndependenceHealthPayloadOverrides {
            input: Some(build_evaluate_independence_health_input(
                EvaluateIndependenceHealthInputOverrides {
                    input_form: Some(cache_form),
                    asset_roots: Some(BTreeSet::from([root])),
                    probe_components: Some(BTreeSet::from([
                        HealthProbeComponent::PlaintextCas,
                        HealthProbeComponent::IngestEndpoint,
                    ])),
                },
            )),
            ..EvaluateIndependenceHealthPayloadOverrides::default()
        }),
    ))?;
    let fatal_res = run_future(evaluate_independence_health(
        &deps_clock_fatal,
        build_evaluate_independence_health_params(
            &settings,
            &plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        ),
        build_evaluate_independence_health_payload(EvaluateIndependenceHealthPayloadOverrides {
            input: Some(build_evaluate_independence_health_input(
                EvaluateIndependenceHealthInputOverrides {
                    input_form: Some(cache_form),
                    asset_roots: Some(BTreeSet::from([root])),
                    probe_components: Some(BTreeSet::from([HealthProbeComponent::PlaintextCas])),
                },
            )),
            ..EvaluateIndependenceHealthPayloadOverrides::default()
        }),
    ))?;
    let ready_res = run_future(evaluate_independence_health(
        &deps_ready,
        build_evaluate_independence_health_params(
            &settings,
            &plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        ),
        build_evaluate_independence_health_payload(EvaluateIndependenceHealthPayloadOverrides {
            input: Some(build_evaluate_independence_health_input(
                EvaluateIndependenceHealthInputOverrides {
                    input_form: Some(cache_form),
                    asset_roots: Some(BTreeSet::from([root])),
                    probe_components: Some(BTreeSet::from([
                        HealthProbeComponent::PlaintextCas,
                        HealthProbeComponent::IngestEndpoint,
                        HealthProbeComponent::LedgerQuorum,
                    ])),
                },
            )),
            ..EvaluateIndependenceHealthPayloadOverrides::default()
        }),
    ))?;

    // Assert
    assert!(matches!(
        empty_probes_res,
        Err(HedgedResolutionError::StageDeclaration(ref d))
            if matches!(d.as_ref(), ResolutionStageDeclarationError::EmptyHealthProbeComponents)
    ));
    assert!(matches!(
        cas_bad_res,
        Err(HedgedResolutionError::ProtocolRefusal(ref r))
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::HealthProbeUnready {
                    component: HealthProbeComponent::PlaintextCas,
                    status: UnreadyHealthProbeStatus::EndpointNonfunctional
                }
            )
    ));
    assert!(matches!(
        timeout_res,
        Err(HedgedResolutionError::ProtocolRefusal(ref r))
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::HealthProbeUnready {
                    component: HealthProbeComponent::IngestEndpoint,
                    status: UnreadyHealthProbeStatus::ProbeDeadlineExceeded
                }
            )
    ));
    assert!(matches!(fatal_res, Err(HedgedResolutionError::Clock(_))));

    let out = ready_res.map_err(|err| format!("expected CacheOnly ready: {err}"))?;
    assert!(out.overall_ready());
    assert!(!out.project_independent());
    assert_eq!(out.operating_mode(), ResolutionOperatingMode::CacheOnly);
    assert_eq!(
        out.component_probes()
            .get(&HealthProbeComponent::LedgerQuorum),
        Some(&ActiveHealthProbeStatus::SkippedCacheOnlyBypass)
    );
    assert_eq!(out.asset_reports().len(), 1);
    assert_eq!(
        out.asset_reports()[0].state(),
        AssetIndependenceState::CacheOnlyNotApplicable
    );
    Ok(())
} // health_cache_only_bounds_unready_timeout_fatal_and_ready

/// Covers: PR-12, SI-13, BRANCH-HEALTH-DEFAULT-HEDGED-PROBE-UNREADY, BRANCH-HEALTH-DEFAULT-HEDGED-READY-AND-INDEPENDENCE-EVALUATED
/// Contract: DefaultHedged active end-to-end probes fail closed when LedgerQuorum has < 3 endpoints (1-of-3) and evaluate exact per-asset Independent vs Pending verdicts when all seven components pass.
/// Arrange: DefaultHedged deps with (1) unhealthy 1-endpoint quorum, (2) all seven healthy components + full asset holdings (Independent), and (3) all seven healthy components + missing plaintext CAS hit (Pending).
/// Act: invoke evaluate_independence_health across all three configurations.
/// Assert: (1) returns HealthProbeUnready(LedgerQuorum, EndpointNonfunctional); (2) returns project_independent == true; (3) returns project_independent == false with PlaintextNotCached.
#[test]
fn health_default_hedged_probe_unready_and_independence_verdicts() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x77);
    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::EvaluateIndependenceHealth,
        finality_mode: ResolutionStageFinalityMode::Resumable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("hedged health plan: {err}"))?;

    let cas_hit = make_cas_deps(CasStubBehavior::ReadyAndHit(root));
    let cas_miss = make_cas_deps(CasStubBehavior::ReadyButMiss);
    let ingest_ok = make_ingest_deps(IngestStubBehavior::Ready);
    let (storage_matched, _st1) = make_storage_deps(StorageStubBehavior::IndependenceSetMatched);
    let clock_wait_pending = make_clock_deps(ClockStubBehavior::WaitPending);

    let idem_ok = make_idempotency_store_deps(IdempotencyStubBehavior::GrantAndSettle);
    let hash_ok = make_hashing_deps(HashingStubBehavior::CommitOk(root));
    let cf_ok = make_chain_forms_deps()?;
    let qv_unhealthy = make_quorum_view_deps(false)?;
    let qv_healthy = make_quorum_view_deps(true)?;
    let trans_ok = make_transport_deps(TransportStubBehavior::PiecesReady);
    let disc_ok = make_discovery_deps();
    let sh_ok = make_seed_host_deps(SeedHostStubBehavior::ReadyWithRoot(root));
    let cust_ok = make_custody_deps(CustodyStubBehavior::CredentialHeld);
    let sub_port = StubSubmissionPort {
        behavior: SubmissionStubBehavior::AcceptSponsored,
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let sub_ok = make_submission_deps(&sub_port);

    let local_hit = build_cache_only_health_deps(
        &cas_hit,
        &ingest_ok,
        &storage_matched,
        &clock_wait_pending,
        CacheOnlyHealthDepsOverrides {},
    );
    let local_miss = build_cache_only_health_deps(
        &cas_miss,
        &ingest_ok,
        &storage_matched,
        &clock_wait_pending,
        CacheOnlyHealthDepsOverrides {},
    );
    let deps_unhealthy_quorum = build_grant_and_prefetch_deps(
        local_hit,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_ok,
                &hash_ok,
                &cf_ok,
                &qv_unhealthy,
                &trans_ok,
                &disc_ok,
                &sh_ok,
                &cust_ok,
                &sub_ok,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );
    let deps_independent = build_grant_and_prefetch_deps(
        local_hit,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_ok,
                &hash_ok,
                &cf_ok,
                &qv_healthy,
                &trans_ok,
                &disc_ok,
                &sh_ok,
                &cust_ok,
                &sub_ok,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );
    let deps_pending = build_grant_and_prefetch_deps(
        local_miss,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_ok,
                &hash_ok,
                &cf_ok,
                &qv_healthy,
                &trans_ok,
                &disc_ok,
                &sh_ok,
                &cust_ok,
                &sub_ok,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );

    let all_components = BTreeSet::from(HealthProbeComponent::ALL);
    let make_payload = || {
        build_evaluate_independence_health_payload(EvaluateIndependenceHealthPayloadOverrides {
            input: Some(build_evaluate_independence_health_input(
                EvaluateIndependenceHealthInputOverrides {
                    asset_roots: Some(BTreeSet::from([root])),
                    probe_components: Some(all_components.clone()),
                    ..EvaluateIndependenceHealthInputOverrides::default()
                },
            )),
            ..EvaluateIndependenceHealthPayloadOverrides::default()
        })
    };

    // Act
    let unhealthy_res = run_future(evaluate_independence_health(
        &deps_unhealthy_quorum,
        build_evaluate_independence_health_params(
            &settings,
            &plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        ),
        make_payload(),
    ))?;
    let independent_res = run_future(evaluate_independence_health(
        &deps_independent,
        build_evaluate_independence_health_params(
            &settings,
            &plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        ),
        make_payload(),
    ))?;
    let pending_res = run_future(evaluate_independence_health(
        &deps_pending,
        build_evaluate_independence_health_params(
            &settings,
            &plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        ),
        make_payload(),
    ))?;

    // Assert
    assert!(matches!(
        unhealthy_res,
        Err(HedgedResolutionError::ProtocolRefusal(ref r))
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::HealthProbeUnready {
                    component: HealthProbeComponent::LedgerQuorum,
                    status: UnreadyHealthProbeStatus::EndpointNonfunctional
                }
            )
    ));

    let indep_out = independent_res.map_err(|err| format!("expected independent: {err}"))?;
    assert!(indep_out.overall_ready());
    assert!(indep_out.project_independent());
    assert_eq!(indep_out.component_probes().len(), 7);
    assert_eq!(
        indep_out.asset_reports()[0].state(),
        AssetIndependenceState::Independent
    );

    let pending_out = pending_res.map_err(|err| format!("expected pending: {err}"))?;
    assert!(pending_out.overall_ready());
    assert!(!pending_out.project_independent());
    assert_eq!(
        pending_out.asset_reports()[0].state(),
        AssetIndependenceState::Pending
    );
    assert!(
        pending_out.asset_reports()[0]
            .pending_reasons()
            .contains(&IndependencePendingReason::PlaintextNotCached)
    );
    Ok(())
} // health_default_hedged_probe_unready_and_independence_verdicts
