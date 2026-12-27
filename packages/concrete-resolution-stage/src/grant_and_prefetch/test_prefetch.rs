//! Unit tests covering all eight branches of [`super::prefetch_set_match`] (`PR-11`, `SI-20`, `XA-03`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParams,
    SwarmLocatorTargetView, SwarmLocatorView,
};
use resolution_stage_port::declaration::{
    HealthProbeComponent, PrefetchDeferralConstraint, PrefetchSetMatchInputOverrides,
    ResolutionOperatingMode, ResolutionStageFinalityMode, ResolutionStageOperationKind,
    SetMatchStatus, build_prefetch_set_match_input,
};
use resolution_stage_port::error::DefaultHedgedOnlyOperation;

use crate::declaration::{PlanParametersFromSettingsParams, build_plan_parameters_from_settings};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::test_harness_grant::{
    IdempotencyStubBehavior, StubSubmissionPort, SubmissionStubBehavior, make_chain_forms_deps,
    make_idempotency_store_deps, make_submission_deps,
};
use super::test_harness_local::{
    CasStubBehavior, ClockStubBehavior, HashingStubBehavior, IngestStubBehavior,
    StorageStubBehavior, deployment_id_with_byte, make_cas_deps, make_clock_deps,
    make_hashing_deps, make_ingest_deps, make_storage_deps, parameter_set_with_byte,
    root_with_byte, run_future,
};
use super::test_harness_remote::{
    CustodyStubBehavior, SeedHostStubBehavior, TransportStubBehavior, make_custody_deps,
    make_discovery_deps, make_quorum_view_deps, make_seed_host_deps, make_transport_deps,
};
use super::{
    CacheOnlyHealthDepsOverrides, GrantAndPrefetchDepsOverrides,
    GrantAndPrefetchRemoteDepsOverrides, PrefetchSetMatchParamsOverrides,
    PrefetchSetMatchPayloadOverrides, build_cache_only_health_deps, build_grant_and_prefetch_deps,
    build_grant_and_prefetch_remote_deps, build_prefetch_set_match_params,
    build_prefetch_set_match_payload, prefetch_set_match,
};

fn build_prefetch_plan(
    settings: &crate::settings::Settings,
) -> Result<resolution_stage_port::declaration::ResolutionStagePlanParameters, String> {
    build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings,
        operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("prefetch plan: {err}"))
}

/// Covers: SI-20, PR-11, XA-03, BRANCH-PREFETCH-CACHE-ONLY-FORBIDDEN, BRANCH-PREFETCH-PLAN-FORM-LEASE-OR-DEPS-INVALID, BRANCH-PREFETCH-DEFERRED-BY-CONSTRAINT
/// Contract: PrefetchSetMatch refuses CacheOnly mode, refuses missing remote deps, and defers deterministically by lowest-Ord active blocking constraint.
/// Arrange: CacheOnly settings, DefaultHedged settings without remote deps, and DefaultHedged settings with active MeteredNetwork + BatteryPower constraints.
/// Act: invoke prefetch_set_match for each scenario.
/// Assert: CacheOnly returns CacheOnlyModeViolation(PrefetchSetMatch), missing remote deps returns StageDeclaration, and active constraints defer with lowest-Ord MeteredNetwork.
#[test]
fn prefetch_cache_only_invalid_deps_and_constraint_deferral() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x51);
    let cas_deps = make_cas_deps(CasStubBehavior::ReadyAndHit(root));
    let ingest_deps = make_ingest_deps(IngestStubBehavior::Ready);
    let (storage_deps, _st_calls) = make_storage_deps(StorageStubBehavior::NormalEmpty);
    let clock_deps = make_clock_deps(ClockStubBehavior::ReadyImmediate);
    let local_deps = build_cache_only_health_deps(
        &cas_deps,
        &ingest_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyHealthDepsOverrides {},
    );
    let idem_deps = make_idempotency_store_deps(IdempotencyStubBehavior::GrantAndSettle);
    let hash_deps = make_hashing_deps(HashingStubBehavior::CommitOk(root));
    let cf_deps = make_chain_forms_deps()?;
    let qv_deps = make_quorum_view_deps(true)?;
    let trans_deps = make_transport_deps(TransportStubBehavior::PiecesReady);
    let disc_deps = make_discovery_deps();
    let sh_deps = make_seed_host_deps(SeedHostStubBehavior::ReadyWithRoot(root));
    let cust_deps = make_custody_deps(CustodyStubBehavior::CredentialHeld);
    let sub_port = StubSubmissionPort {
        behavior: SubmissionStubBehavior::AcceptSponsored,
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let sub_deps = make_submission_deps(&sub_port);
    let deps_no_remote =
        build_grant_and_prefetch_deps(local_deps, GrantAndPrefetchDepsOverrides::default());
    let deps_full = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_deps,
                &hash_deps,
                &cf_deps,
                &qv_deps,
                &trans_deps,
                &disc_deps,
                &sh_deps,
                &cust_deps,
                &sub_deps,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );

    let cache_settings = build_settings(SettingsConstructorParamsOverrides {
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
    });
    let cache_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &cache_settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Resumable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("cache plan: {err}"))?;
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let hedged_plan = build_prefetch_plan(&hedged_settings)?;

    // Act
    let cache_res = run_future(prefetch_set_match(
        &deps_no_remote,
        build_prefetch_set_match_params(
            &cache_settings,
            &cache_plan,
            PrefetchSetMatchParamsOverrides::default(),
        ),
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides::default()),
    ))?;
    let no_remote_res = run_future(prefetch_set_match(
        &deps_no_remote,
        build_prefetch_set_match_params(
            &hedged_settings,
            &hedged_plan,
            PrefetchSetMatchParamsOverrides::default(),
        ),
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides::default()),
    ))?;
    let deferred_res = run_future(prefetch_set_match(
        &deps_full,
        build_prefetch_set_match_params(
            &hedged_settings,
            &hedged_plan,
            PrefetchSetMatchParamsOverrides::default(),
        ),
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides {
            input: Some(build_prefetch_set_match_input(
                PrefetchSetMatchInputOverrides {
                    asset_root: Some(root),
                    active_constraints: Some(BTreeSet::from([
                        PrefetchDeferralConstraint::BatteryPower,
                        PrefetchDeferralConstraint::MeteredNetwork,
                    ])),
                    ..PrefetchSetMatchInputOverrides::default()
                },
            )),
            ..PrefetchSetMatchPayloadOverrides::default()
        }),
    ))?;

    // Assert
    assert!(matches!(
        cache_res,
        Err(HedgedResolutionError::ProtocolRefusal(ref r))
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
                    forbidden_operation: DefaultHedgedOnlyOperation::PrefetchSetMatch
                }
            )
    ));
    assert!(matches!(
        no_remote_res,
        Err(HedgedResolutionError::StageDeclaration(_))
    ));
    assert!(matches!(
        deferred_res,
        Err(HedgedResolutionError::ProtocolRefusal(ref r))
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::PrefetchDeferred {
                    asset_root,
                    constraint: PrefetchDeferralConstraint::MeteredNetwork
                } if *asset_root == root
            )
    ));
    Ok(())
} // prefetch_cache_only_invalid_deps_and_constraint_deferral

/// Covers: PR-11, XA-03, BRANCH-PREFETCH-LEASE-FENCING-CONFLICT, BRANCH-PREFETCH-SET-MATCH-MISMATCH-REFUSED, BRANCH-PREFETCH-SET-MATCH-REFETCH-AND-PIN-SUCCESS, BRANCH-PREFETCH-PIN-AND-SEED-SUCCESS, BRANCH-PREFETCH-INNER-PORT-OR-LOCATOR-ERROR
/// Contract: PrefetchSetMatch surfaces LeaseFencingConflict on live conflict, refuses SET_MATCH mismatch when replacement locators are absent, refetches & pins matching granted_ps when locators succeed, pins & seeds matched deployments, and refuses missing parameter sets.
/// Arrange: DefaultHedged deps for conflict and healthy runs with matching and mismatched ParameterSetDigests.
/// Act: invoke prefetch_set_match across all five scenarios.
/// Assert: each scenario resolves to its exact expected Ok(PrefetchedSetMatchOutput) or Err(HedgedResolutionError).
#[test]
fn prefetch_lease_conflict_mismatch_refetch_pin_and_locator_error() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x55);
    let dep_id = deployment_id_with_byte(0x56);
    let ps_held = parameter_set_with_byte(0x61);
    let ps_granted = parameter_set_with_byte(0x62);
    let cas_deps = make_cas_deps(CasStubBehavior::ReadyAndHit(root));
    let ingest_deps = make_ingest_deps(IngestStubBehavior::Ready);
    let (storage_deps, _st_calls) = make_storage_deps(StorageStubBehavior::NormalEmpty);
    let clock_deps = make_clock_deps(ClockStubBehavior::ReadyImmediate);
    let local_deps = build_cache_only_health_deps(
        &cas_deps,
        &ingest_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyHealthDepsOverrides {},
    );
    let idem_conflict = make_idempotency_store_deps(IdempotencyStubBehavior::LiveLeaseConflict);
    let idem_ok = make_idempotency_store_deps(IdempotencyStubBehavior::GrantAndSettle);
    let hash_deps = make_hashing_deps(HashingStubBehavior::CommitOk(root));
    let cf_deps = make_chain_forms_deps()?;
    let qv_deps = make_quorum_view_deps(true)?;
    let trans_ok = make_transport_deps(TransportStubBehavior::PiecesReady);
    let disc_deps = make_discovery_deps();
    let sh_deps = make_seed_host_deps(SeedHostStubBehavior::ReadyWithRoot(root));
    let cust_deps = make_custody_deps(CustodyStubBehavior::CredentialHeld);
    let sub_port = StubSubmissionPort {
        behavior: SubmissionStubBehavior::AcceptSponsored,
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let sub_deps = make_submission_deps(&sub_port);

    let deps_conflict = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_conflict,
                &hash_deps,
                &cf_deps,
                &qv_deps,
                &trans_ok,
                &disc_deps,
                &sh_deps,
                &cust_deps,
                &sub_deps,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );
    let deps_ok = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_ok,
                &hash_deps,
                &cf_deps,
                &qv_deps,
                &trans_ok,
                &disc_deps,
                &sh_deps,
                &cust_deps,
                &sub_deps,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );
    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let plan = build_prefetch_plan(&settings)?;
    let btih = [0x55_u8; BTIH_V1_BYTE_LENGTH];
    let magnet_uri = "magnet:?xt=urn:btih:5555555555555555555555555555555555555555".to_owned();
    let ct_locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: dep_id.clone(),
                object_root: root.into_merkle_root(),
            },
            addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri: magnet_uri.clone(),
            }),
        },
    })
    .map_err(|err| format!("ct locator: {err}"))?;
    let sc_locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: dep_id.clone(),
                parameter_set_digest: ps_granted.clone(),
                object_root: root.into_merkle_root(),
            },
            addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri,
            }),
        },
    })
    .map_err(|err| format!("sc locator: {err}"))?;

    // Act
    let conflict_res = run_future(prefetch_set_match(
        &deps_conflict,
        build_prefetch_set_match_params(
            &settings,
            &plan,
            PrefetchSetMatchParamsOverrides::default(),
        ),
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides::default()),
    ))?;
    let mismatch_refused_res = run_future(prefetch_set_match(
        &deps_ok,
        build_prefetch_set_match_params(
            &settings,
            &plan,
            PrefetchSetMatchParamsOverrides::default(),
        ),
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides {
            input: Some(build_prefetch_set_match_input(
                PrefetchSetMatchInputOverrides {
                    asset_root: Some(root),
                    deployment_id: Some(dep_id.clone()),
                    held_parameter_set_digest: Some(Some(ps_held.clone())),
                    granted_parameter_set_digest: Some(Some(ps_granted.clone())),
                    ciphertext_locators: Some(Vec::new()),
                    ..PrefetchSetMatchInputOverrides::default()
                },
            )),
            ..PrefetchSetMatchPayloadOverrides::default()
        }),
    ))?;
    let refetch_ok_res = run_future(prefetch_set_match(
        &deps_ok,
        build_prefetch_set_match_params(
            &settings,
            &plan,
            PrefetchSetMatchParamsOverrides::default(),
        ),
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides {
            input: Some(build_prefetch_set_match_input(
                PrefetchSetMatchInputOverrides {
                    asset_root: Some(root),
                    deployment_id: Some(dep_id.clone()),
                    held_parameter_set_digest: Some(Some(ps_held)),
                    granted_parameter_set_digest: Some(Some(ps_granted.clone())),
                    ciphertext_locators: Some(vec![ct_locator.clone()]),
                    sidecar_locators: Some(vec![sc_locator.clone()]),
                    ..PrefetchSetMatchInputOverrides::default()
                },
            )),
            ..PrefetchSetMatchPayloadOverrides::default()
        }),
    ))?;
    let pin_ok_res = run_future(prefetch_set_match(
        &deps_ok,
        build_prefetch_set_match_params(
            &settings,
            &plan,
            PrefetchSetMatchParamsOverrides::default(),
        ),
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides {
            input: Some(build_prefetch_set_match_input(
                PrefetchSetMatchInputOverrides {
                    asset_root: Some(root),
                    deployment_id: Some(dep_id.clone()),
                    held_parameter_set_digest: Some(Some(ps_granted.clone())),
                    granted_parameter_set_digest: Some(Some(ps_granted.clone())),
                    ciphertext_locators: Some(vec![ct_locator]),
                    sidecar_locators: Some(vec![sc_locator]),
                    ..PrefetchSetMatchInputOverrides::default()
                },
            )),
            ..PrefetchSetMatchPayloadOverrides::default()
        }),
    ))?;
    let missing_ps_res = run_future(prefetch_set_match(
        &deps_ok,
        build_prefetch_set_match_params(
            &settings,
            &plan,
            PrefetchSetMatchParamsOverrides::default(),
        ),
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides {
            input: Some(build_prefetch_set_match_input(
                PrefetchSetMatchInputOverrides {
                    asset_root: Some(root),
                    deployment_id: Some(dep_id),
                    held_parameter_set_digest: Some(None),
                    granted_parameter_set_digest: Some(None),
                    ..PrefetchSetMatchInputOverrides::default()
                },
            )),
            ..PrefetchSetMatchPayloadOverrides::default()
        }),
    ))?;

    // Assert
    assert!(matches!(
        conflict_res,
        Err(HedgedResolutionError::ProtocolRefusal(ref r))
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                    active_fencing_token: Some(_),
                    ..
                }
            )
    ));
    assert!(matches!(
        mismatch_refused_res,
        Err(HedgedResolutionError::ProtocolRefusal(ref r))
            if matches!(r.as_ref(), HedgedResolutionProtocolRefusal::SetMatchMismatch(_))
    ));
    let refetch_out = refetch_ok_res.map_err(|err| format!("refetch ok err: {err}"))?;
    assert_eq!(
        refetch_out.set_match_status(),
        SetMatchStatus::RefetchedMatchingDeployment
    );
    assert!(refetch_out.set_match_status().satisfies_set_match());
    assert!(refetch_out.pinned_and_seeding());
    assert_eq!(refetch_out.held_parameter_set_digest(), &ps_granted);

    let pin_out = pin_ok_res.map_err(|err| format!("pin ok err: {err}"))?;
    assert_eq!(
        pin_out.set_match_status(),
        SetMatchStatus::MatchedHeldDeployment
    );
    assert!(pin_out.pinned_and_seeding());

    assert!(matches!(
        missing_ps_res,
        Err(HedgedResolutionError::StageDeclaration(_))
    ));
    Ok(())
} // prefetch_lease_conflict_mismatch_refetch_pin_and_locator_error
