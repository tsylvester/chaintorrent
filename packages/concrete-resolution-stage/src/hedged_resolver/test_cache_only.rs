//! Unit tests for `concrete-resolution-stage::hedged_resolver` covering all six `SI-20` `CacheOnly` `[LocalPlaintextCas, IngestSource]` zero-remote-traffic branches.

use std::sync::atomic::Ordering;

use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionPathReason, ResolutionSourceStage,
    ResolutionStageFinalityMode, ResolutionStageInputForm, ResolutionStageOperationKind,
    ResolutionStageOutputForm, ResolvePackageInputOverrides, build_resolve_package_input,
};
use resolution_stage_port::error::{SourceExhaustionReport, SourceExhaustionReportParams};

use crate::declaration::{PlanParametersFromSettingsParams, build_plan_parameters_from_settings};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::test_harness::{
    CasStubBehavior, ClockStubBehavior, HashingStubBehavior, IngestStubBehavior,
    StorageStubBehavior, make_cas_deps, make_clock_deps, make_hashing_deps, make_ingest_deps,
    make_storage_deps, root_with_byte, run_future,
};
use super::{
    CacheOnlyResolverDepsOverrides, HedgedResolverDepsOverrides, ResolvePackageParamsOverrides,
    ResolvePackagePayload, ResolvePackagePayloadOverrides, build_cache_only_resolver_deps,
    build_hedged_resolver_deps, build_resolve_package_params, build_resolve_package_payload,
    resolve_package,
};

fn cache_only_payload(
    root: protocol_products::merkle_commitment::CtMerkle512Root,
    ingest_available: bool,
) -> ResolvePackagePayload {
    build_resolve_package_payload(ResolvePackagePayloadOverrides {
        input: Some(build_resolve_package_input(ResolvePackageInputOverrides {
            input_form: Some(ResolutionStageInputForm::ResolvePackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            }),
            expected_asset_root: Some(Some(root)),
            hash_card: Some(None),
            release_set: Some(None),
            requester_principal: Some(None),
            ingest_available: Some(ingest_available),
        })),
        ..ResolvePackagePayloadOverrides::default()
    })
}

/// Covers: PR-06, SI-20, BRANCH-RESOLVE-CACHE-ONLY-PLAINTEXT-CAS-HIT
/// Contract: CacheOnly serves verified CT-MERKLE-512-4K-V1 plaintext immediately from LocalPlaintextCas with zero ingest or remote calls.
/// Arrange: CacheOnly settings, CasStubBehavior::ServeValidHit(root), and remote_deps: None.
/// Act: invoke resolve_package.
/// Assert: returns Ok with ResolvedPackageCacheOnly, LocalPlaintextCas, PlaintextCasHit, decryption_authorized == false, zero background flags, and zero ingest calls.
#[test]
fn cache_only_serves_verified_plaintext_cas_hit_with_zero_remote_or_ingest_calls()
-> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x31_u8);
    let (cas_deps, cas_calls) = make_cas_deps(CasStubBehavior::ServeValidHit(root));
    let (ingest_deps, ingest_calls) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
    let hashing_deps = make_hashing_deps(HashingStubBehavior::CommitRoot(root));
    let (storage_deps, _) = make_storage_deps(StorageStubBehavior::OkTransaction);
    let clock_deps = make_clock_deps(ClockStubBehavior::ImmediateReady);
    let local_deps = build_cache_only_resolver_deps(
        &cas_deps,
        &ingest_deps,
        &hashing_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyResolverDepsOverrides::default(),
    );
    let deps = build_hedged_resolver_deps(local_deps, HedgedResolverDepsOverrides::default());
    let settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("plan failed: {err}"))?;

    // Act
    let outcome = run_future(resolve_package(
        &deps,
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;

    // Assert
    let output = outcome.map_err(|err| format!("expected CAS hit Ok, got {err}"))?;
    assert_eq!(
        output.output_form(),
        ResolutionStageOutputForm::ResolvedPackageCacheOnly {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        }
    );
    assert_eq!(output.asset_root(), root);
    assert_eq!(
        output.chosen_stage(),
        ResolutionSourceStage::LocalPlaintextCas
    );
    assert_eq!(output.path_reason(), ResolutionPathReason::PlaintextCasHit);
    assert!(output.served_without_blocking_background());
    assert!(!output.decryption_authorized());
    assert_eq!(output.marked_deployment_dead(), None);
    assert!(!output.background_grant_request_queued());
    assert!(!output.background_prefetch_queued());
    assert_eq!(cas_calls.load(Ordering::SeqCst), 1);
    assert_eq!(ingest_calls.load(Ordering::SeqCst), 0);
    Ok(())
} // cache_only_serves_verified_plaintext_cas_hit_with_zero_remote_or_ingest_calls

/// Covers: PR-06, SI-20, BRANCH-RESOLVE-CACHE-ONLY-CAS-INTEGRITY-MISMATCH
/// Contract: CacheOnly refuses unverified CasServedTarball receipts and mismatched verified_root values fail-closed with PlaintextIntegrityMismatch on LocalPlaintextCas.
/// Arrange: CacheOnly settings with ServeInvalidReceipt(root) and ServeValidHit(other_root).
/// Act: invoke resolve_package on both CAS behaviors.
/// Assert: both return Err(ProtocolRefusal(PlaintextIntegrityMismatch { asset_root: root, source_stage: LocalPlaintextCas })).
#[test]
fn cache_only_refuses_cas_integrity_mismatch_and_invalid_receipt() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x32_u8);
    let wrong_root = root_with_byte(0x77_u8);
    let (invalid_cas, _) = make_cas_deps(CasStubBehavior::ServeInvalidReceipt(root));
    let (wrong_cas, _) = make_cas_deps(CasStubBehavior::ServeValidHit(wrong_root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
    let hashing_deps = make_hashing_deps(HashingStubBehavior::CommitRoot(root));
    let (storage_deps, _) = make_storage_deps(StorageStubBehavior::OkTransaction);
    let clock_deps = make_clock_deps(ClockStubBehavior::ImmediateReady);
    let settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("plan failed: {err}"))?;
    let invalid_deps = build_hedged_resolver_deps(
        build_cache_only_resolver_deps(
            &invalid_cas,
            &ingest_deps,
            &hashing_deps,
            &storage_deps,
            &clock_deps,
            CacheOnlyResolverDepsOverrides::default(),
        ),
        HedgedResolverDepsOverrides::default(),
    );
    let wrong_deps = build_hedged_resolver_deps(
        build_cache_only_resolver_deps(
            &wrong_cas,
            &ingest_deps,
            &hashing_deps,
            &storage_deps,
            &clock_deps,
            CacheOnlyResolverDepsOverrides::default(),
        ),
        HedgedResolverDepsOverrides::default(),
    );

    // Act
    let invalid_res = run_future(resolve_package(
        &invalid_deps,
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;
    let wrong_res = run_future(resolve_package(
        &wrong_deps,
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;

    // Assert
    let expected = Err(HedgedResolutionError::ProtocolRefusal(Box::new(
        HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
            asset_root: root,
            source_stage: ResolutionSourceStage::LocalPlaintextCas,
        },
    )));
    assert_eq!(invalid_res, expected);
    assert_eq!(wrong_res, expected);
    Ok(())
} // cache_only_refuses_cas_integrity_mismatch_and_invalid_receipt

/// Covers: PR-08, SI-20, BRANCH-RESOLVE-CACHE-ONLY-INGEST-FALLBACK-SUCCESS
/// Contract: On LocalPlaintextCas miss in CacheOnly mode, resolve_package fetches upstream tarball via call_ingest, verifies CT-MERKLE-512-4K-V1 root via call_hashing, commits via call_cas, and serves with CacheOnlyUpstreamFallback.
/// Arrange: CacheOnly settings, MissThenCommitOk(root), ServeTarball(root), CommitRoot(root), and ingest_available == true.
/// Act: invoke resolve_package.
/// Assert: returns Ok with IngestSource, CacheOnlyUpstreamFallback, zero background queueing, and 2 CAS calls (ServeHit + CommitArtifact) plus 1 ingest call.
#[test]
fn cache_only_falls_back_to_ingest_and_commits_cas() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x33_u8);
    let (cas_deps, cas_calls) = make_cas_deps(CasStubBehavior::MissThenCommitOk(root));
    let (ingest_deps, ingest_calls) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
    let hashing_deps = make_hashing_deps(HashingStubBehavior::CommitRoot(root));
    let (storage_deps, _) = make_storage_deps(StorageStubBehavior::OkTransaction);
    let clock_deps = make_clock_deps(ClockStubBehavior::ImmediateReady);
    let deps = build_hedged_resolver_deps(
        build_cache_only_resolver_deps(
            &cas_deps,
            &ingest_deps,
            &hashing_deps,
            &storage_deps,
            &clock_deps,
            CacheOnlyResolverDepsOverrides::default(),
        ),
        HedgedResolverDepsOverrides::default(),
    );
    let settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("plan failed: {err}"))?;

    // Act
    let outcome = run_future(resolve_package(
        &deps,
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;

    // Assert
    let output = outcome.map_err(|err| format!("expected CacheOnly ingest Ok, got {err}"))?;
    assert_eq!(output.asset_root(), root);
    assert_eq!(output.chosen_stage(), ResolutionSourceStage::IngestSource);
    assert_eq!(
        output.path_reason(),
        ResolutionPathReason::CacheOnlyUpstreamFallback
    );
    assert!(output.served_without_blocking_background());
    assert!(!output.decryption_authorized());
    assert!(!output.background_grant_request_queued());
    assert!(!output.background_prefetch_queued());
    assert_eq!(cas_calls.load(Ordering::SeqCst), 2);
    assert_eq!(ingest_calls.load(Ordering::SeqCst), 1);
    Ok(())
} // cache_only_falls_back_to_ingest_and_commits_cas

/// Covers: PR-08, SI-20, BRANCH-RESOLVE-CACHE-ONLY-INGEST-INTEGRITY-MISMATCH
/// Contract: CacheOnly refuses committing or serving upstream tarball bytes whose CommitMerkle root disagrees with target_asset_root.
/// Arrange: CacheOnly settings, MissThenCommitOk(root), ServeTarball(root), and HashingStubBehavior::CommitRoot(wrong_root).
/// Act: invoke resolve_package.
/// Assert: returns Err(ProtocolRefusal(PlaintextIntegrityMismatch { asset_root: root, source_stage: IngestSource })) without calling CAS CommitArtifact.
#[test]
fn cache_only_refuses_ingest_integrity_mismatch() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x34_u8);
    let wrong_root = root_with_byte(0x88_u8);
    let (cas_deps, cas_calls) = make_cas_deps(CasStubBehavior::MissThenCommitOk(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
    let hashing_deps = make_hashing_deps(HashingStubBehavior::CommitRoot(wrong_root));
    let (storage_deps, _) = make_storage_deps(StorageStubBehavior::OkTransaction);
    let clock_deps = make_clock_deps(ClockStubBehavior::ImmediateReady);
    let deps = build_hedged_resolver_deps(
        build_cache_only_resolver_deps(
            &cas_deps,
            &ingest_deps,
            &hashing_deps,
            &storage_deps,
            &clock_deps,
            CacheOnlyResolverDepsOverrides::default(),
        ),
        HedgedResolverDepsOverrides::default(),
    );
    let settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("plan failed: {err}"))?;

    // Act
    let result = run_future(resolve_package(
        &deps,
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;

    // Assert
    assert_eq!(
        result,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: root,
                source_stage: ResolutionSourceStage::IngestSource,
            },
        )))
    );
    assert_eq!(cas_calls.load(Ordering::SeqCst), 1);
    Ok(())
} // cache_only_refuses_ingest_integrity_mismatch

/// Covers: PR-03, SI-20, BRANCH-RESOLVE-CACHE-ONLY-SOURCES-EXHAUSTED
/// Contract: CacheOnly stops strictly after [LocalPlaintextCas, IngestSource] and emits SourceExhausted with non-pending cache-only report when ingest is unavailable or returns PreEffectFailure.
/// Arrange: CacheOnly settings with CAS miss and (a) ingest_available == false, (b) IngestStubBehavior::UnavailablePreEffect.
/// Act: invoke resolve_package on both scenarios.
/// Assert: both return Err(ProtocolRefusal(SourceExhausted(report))) with operating_mode CacheOnly, IngestSource, request_left_pending == false, and acquisition_running == false.
#[test]
fn cache_only_reports_sources_exhausted_when_ingest_unavailable() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x35_u8);
    let (cas_deps, _) = make_cas_deps(CasStubBehavior::MissThenCommitOk(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::UnavailablePreEffect);
    let hashing_deps = make_hashing_deps(HashingStubBehavior::CommitRoot(root));
    let (storage_deps, _) = make_storage_deps(StorageStubBehavior::OkTransaction);
    let clock_deps = make_clock_deps(ClockStubBehavior::ImmediateReady);
    let deps = build_hedged_resolver_deps(
        build_cache_only_resolver_deps(
            &cas_deps,
            &ingest_deps,
            &hashing_deps,
            &storage_deps,
            &clock_deps,
            CacheOnlyResolverDepsOverrides::default(),
        ),
        HedgedResolverDepsOverrides::default(),
    );
    let settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("plan failed: {err}"))?;
    let expected_report = SourceExhaustionReport::try_new(SourceExhaustionReportParams {
        operating_mode: ResolutionOperatingMode::CacheOnly,
        last_attempted_stage: ResolutionSourceStage::IngestSource,
        hedge_delay_millis: settings.hedge_delay_millis(),
        bounded_grant_wait_millis: None,
        request_left_pending: false,
        acquisition_running: false,
    })
    .map_err(|err| format!("report build failed: {err}"))?;

    // Act
    let offline_res = run_future(resolve_package(
        &deps,
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, false),
    ))?;
    let unavail_res = run_future(resolve_package(
        &deps,
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;

    // Assert
    let expected = Err(HedgedResolutionError::ProtocolRefusal(Box::new(
        HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(expected_report)),
    )));
    assert_eq!(offline_res, expected);
    assert_eq!(unavail_res, expected);
    Ok(())
} // cache_only_reports_sources_exhausted_when_ingest_unavailable

/// Covers: SI-20, BRANCH-RESOLVE-CACHE-ONLY-INNER-PORT-ERROR
/// Contract: CacheOnly propagates unrecoverable Cas, Hashing, and ValueRefusal Ingest errors unchanged inside HedgedResolutionError.
/// Arrange: CacheOnly settings with FatalServeError CAS, FatalError Hashing, and FatalValueRefusal Ingest.
/// Act: invoke resolve_package on all three failure configurations.
/// Assert: returns Err(HedgedResolutionError::Cas(_)), Err(HedgedResolutionError::Hashing(_)), and Err(HedgedResolutionError::Ingest(_)) respectively.
#[test]
fn cache_only_surfaces_fatal_inner_port_errors_unchanged() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x36_u8);
    let settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("plan failed: {err}"))?;
    let (fatal_cas, _) = make_cas_deps(CasStubBehavior::FatalServeError);
    let (miss_cas, _) = make_cas_deps(CasStubBehavior::MissThenCommitOk(root));
    let (ok_ingest, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
    let (bad_ingest, _) = make_ingest_deps(IngestStubBehavior::FatalValueRefusal);
    let ok_hash = make_hashing_deps(HashingStubBehavior::CommitRoot(root));
    let bad_hash = make_hashing_deps(HashingStubBehavior::FatalError);
    let (storage_deps, _) = make_storage_deps(StorageStubBehavior::OkTransaction);
    let clock_deps = make_clock_deps(ClockStubBehavior::ImmediateReady);

    // Act
    let cas_err = run_future(resolve_package(
        &build_hedged_resolver_deps(
            build_cache_only_resolver_deps(
                &fatal_cas,
                &ok_ingest,
                &ok_hash,
                &storage_deps,
                &clock_deps,
                CacheOnlyResolverDepsOverrides::default(),
            ),
            HedgedResolverDepsOverrides::default(),
        ),
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;
    let hash_err = run_future(resolve_package(
        &build_hedged_resolver_deps(
            build_cache_only_resolver_deps(
                &miss_cas,
                &ok_ingest,
                &bad_hash,
                &storage_deps,
                &clock_deps,
                CacheOnlyResolverDepsOverrides::default(),
            ),
            HedgedResolverDepsOverrides::default(),
        ),
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;
    let ingest_err = run_future(resolve_package(
        &build_hedged_resolver_deps(
            build_cache_only_resolver_deps(
                &miss_cas,
                &bad_ingest,
                &ok_hash,
                &storage_deps,
                &clock_deps,
                CacheOnlyResolverDepsOverrides::default(),
            ),
            HedgedResolverDepsOverrides::default(),
        ),
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        cache_only_payload(root, true),
    ))?;

    // Assert
    assert!(matches!(cas_err, Err(HedgedResolutionError::Cas(_))));
    assert!(matches!(hash_err, Err(HedgedResolutionError::Hashing(_))));
    assert!(matches!(ingest_err, Err(HedgedResolutionError::Ingest(_))));
    Ok(())
} // cache_only_surfaces_fatal_inner_port_errors_unchanged
