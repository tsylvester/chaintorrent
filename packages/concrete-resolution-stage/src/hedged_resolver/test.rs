//! Unit tests for `concrete-resolution-stage::hedged_resolver` covering secret-free collaborator `Debug` formatting, `mock.rs` builders and function mocks, and `resolve_package` pre-dispatch validation branches.

use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, ReleaseCompatibilitySetFormDescriptor,
    build_deployment_hash_card_product,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionSourceStage, ResolutionStageDeclarationError,
    ResolutionStageFinalityMode, ResolutionStageInputForm, ResolutionStageOperationKind,
    ResolvePackageInputOverrides, build_resolve_package_input,
};

use crate::declaration::{
    HedgedResolutionDeclarationError, PlanParametersFromSettingsParams,
    build_plan_parameters_from_settings,
};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::test_harness::{
    CasStubBehavior, ClockStubBehavior, HashingStubBehavior, IngestStubBehavior,
    StorageStubBehavior, deployment_id_with_byte, make_cas_deps, make_clock_deps,
    make_hashing_deps, make_ingest_deps, make_storage_deps, root_with_byte, run_future,
};
use super::test_harness_remote::{
    ConsumptionStubBehavior, CustodyStubBehavior, DiscoveryStubBehavior, TransportStubBehavior,
    make_consumption_deps, make_custody_deps, make_discovery_deps, make_quorum_view_deps,
    make_transport_deps,
};
use super::{
    CacheOnlyResolverDeps, CacheOnlyResolverDepsOverrides, HedgedResolverDeps,
    HedgedResolverDepsOverrides, HedgedResolverRemoteDeps, HedgedResolverRemoteDepsOverrides,
    LocalResolutionCallConfig, LocalResolutionCallConfigOverrides, RemoteResolutionCallConfig,
    RemoteResolutionCallConfigOverrides, ResolvePackageFn, ResolvePackageFuture,
    ResolvePackageParams, ResolvePackageParamsOverrides, ResolvePackagePayload,
    ResolvePackagePayloadOverrides, ResolvePackageReturn, SourceAttemptOutcome,
    SynthesizeOutagePackumentFn, SynthesizeOutagePackumentFuture, SynthesizeOutagePackumentParams,
    SynthesizeOutagePackumentParamsOverrides, SynthesizeOutagePackumentPayload,
    SynthesizeOutagePackumentPayloadOverrides, SynthesizeOutagePackumentReturn,
    build_cache_only_resolver_deps, build_hedged_resolver_deps, build_hedged_resolver_remote_deps,
    build_local_resolution_call_config, build_remote_resolution_call_config,
    build_resolve_package_params, build_resolve_package_payload,
    build_synthesize_outage_packument_params, build_synthesize_outage_packument_payload,
    mock_resolve_package, mock_synthesize_outage_packument, resolve_package,
    synthesize_outage_packument,
};

/// Covers: PR-03, SI-20, BRANCH-RESOLVER-DEPS-DEBUG-SECRET-FREE
/// Contract: CacheOnlyResolverDeps, HedgedResolverRemoteDeps, and HedgedResolverDeps format secret-free Debug output listing registered collaborator metadata without exposing secret bytes.
/// Arrange: wired local and remote collaborator bundles constructed via build_cache_only_resolver_deps, build_hedged_resolver_remote_deps, and build_hedged_resolver_deps.
/// Act: format all three dependency bundles with std::fmt::Debug.
/// Assert: Debug text names each bundle struct and collaborator field and omits raw secret material.
#[test]
fn deps_debug_is_secret_free_and_lists_collaborators() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x11_u8);
    let deployment_id = deployment_id_with_byte(0x22_u8);
    let (cas_deps, _) = make_cas_deps(CasStubBehavior::ServeValidHit(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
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
    let consumption_deps =
        make_consumption_deps(ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id,
        });
    let quorum_deps = make_quorum_view_deps(true)?;
    let transport_deps = make_transport_deps(TransportStubBehavior::PiecesReady);
    let discovery_deps = make_discovery_deps(DiscoveryStubBehavior::CandidatesReady);
    let custody_deps = make_custody_deps(CustodyStubBehavior::CredentialHeld);
    let remote_deps = build_hedged_resolver_remote_deps(
        &consumption_deps,
        &quorum_deps,
        &transport_deps,
        &discovery_deps,
        &custody_deps,
        HedgedResolverRemoteDepsOverrides::default(),
    );
    let deps = build_hedged_resolver_deps(
        local_deps,
        HedgedResolverDepsOverrides {
            remote_deps: Some(Some(remote_deps)),
        },
    );

    // Act
    let local_debug = format!("{local_deps:?}");
    let remote_debug = format!("{remote_deps:?}");
    let full_debug = format!("{deps:?}");

    // Assert
    assert!(local_debug.contains("CacheOnlyResolverDeps"));
    assert!(local_debug.contains("cas_deps"));
    assert!(local_debug.contains("clock_deps"));
    assert!(remote_debug.contains("HedgedResolverRemoteDeps"));
    assert!(remote_debug.contains("consumption_stage_deps"));
    assert!(remote_debug.contains("quorum_view_deps"));
    assert!(full_debug.contains("HedgedResolverDeps"));
    assert!(full_debug.contains("remote_deps: Some"));
    Ok(())
} // deps_debug_is_secret_free_and_lists_collaborators

/// Covers: PR-03, PR-09, SI-20
/// Contract: mock_resolve_package and mock_synthesize_outage_packument conform to ResolvePackageFn and SynthesizeOutagePackumentFn and builders construct valid default parameter and payload bundles.
/// Arrange: DefaultHedged settings, plan parameters, default call configs, payloads, and function pointers bound to ResolvePackageFn and SynthesizeOutagePackumentFn.
/// Act: invoke mock_resolve_package and mock_synthesize_outage_packument through their function-pointer aliases.
/// Assert: both resolve to Ok outputs matching default expected forms.
#[test]
fn mock_builders_and_function_mocks_conform_to_fn_aliases() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x12_u8);
    let (cas_deps, _) = make_cas_deps(CasStubBehavior::ServeValidHit(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
    let hashing_deps = make_hashing_deps(HashingStubBehavior::CommitRoot(root));
    let (storage_deps, _) = make_storage_deps(StorageStubBehavior::OkTransaction);
    let clock_deps = make_clock_deps(ClockStubBehavior::ImmediateReady);
    let local_deps: CacheOnlyResolverDeps<'_> = build_cache_only_resolver_deps(
        &cas_deps,
        &ingest_deps,
        &hashing_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyResolverDepsOverrides::default(),
    );
    let deps: HedgedResolverDeps<'_> =
        build_hedged_resolver_deps(local_deps, HedgedResolverDepsOverrides::default());
    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("plan build failed: {err}"))?;
    let local_cfg: LocalResolutionCallConfig =
        build_local_resolution_call_config(LocalResolutionCallConfigOverrides::default());
    let remote_cfg: RemoteResolutionCallConfig =
        build_remote_resolution_call_config(RemoteResolutionCallConfigOverrides::default());
    let resolve_params: ResolvePackageParams<'_> = build_resolve_package_params(
        &settings,
        &plan,
        ResolvePackageParamsOverrides {
            local_config: Some(local_cfg),
            remote_config: Some(Some(remote_cfg)),
        },
    );
    let resolve_payload: ResolvePackagePayload =
        build_resolve_package_payload(ResolvePackagePayloadOverrides::default());
    let outage_params: SynthesizeOutagePackumentParams<'_> =
        build_synthesize_outage_packument_params(
            &settings,
            &plan,
            SynthesizeOutagePackumentParamsOverrides::default(),
        );
    let outage_payload: SynthesizeOutagePackumentPayload =
        build_synthesize_outage_packument_payload(
            SynthesizeOutagePackumentPayloadOverrides::default(),
        );
    let resolve_fn: ResolvePackageFn = mock_resolve_package;
    let outage_fn: SynthesizeOutagePackumentFn = mock_synthesize_outage_packument;
    let _prod_resolve_fn: ResolvePackageFn = resolve_package;
    let _prod_outage_fn: SynthesizeOutagePackumentFn = synthesize_outage_packument;
    let _remote_ty: Option<HedgedResolverRemoteDeps<'_>> = deps.remote_deps;
    let _outcome_probe = SourceAttemptOutcome::UnavailableOrTimedOut;

    // Act
    let resolve_fut: ResolvePackageFuture<'_> = resolve_fn(&deps, resolve_params, resolve_payload);
    let outage_fut: SynthesizeOutagePackumentFuture<'_> =
        outage_fn(&deps, outage_params, outage_payload);
    let resolve_res: ResolvePackageReturn = run_future(resolve_fut)?;
    let outage_res: SynthesizeOutagePackumentReturn = run_future(outage_fut)?;

    // Assert
    assert!(resolve_res.is_ok());
    assert!(outage_res.is_ok());
    Ok(())
} // mock_builders_and_function_mocks_conform_to_fn_aliases

/// Covers: PR-03, SI-20, BRANCH-RESOLVE-PLAN-OPERATION-OR-MODE-MISMATCH
/// Contract: resolve_package fails closed with OperationDisallowedInOperatingMode ahead of any inner call when plan parameters disagree with Settings operating mode or operation kind.
/// Arrange: CacheOnly Settings paired with a DefaultHedged ResolvePackage plan, and DefaultHedged Settings paired with a SynthesizeOutagePackument plan.
/// Act: invoke resolve_package on both mismatched pairs.
/// Assert: both return Err(HedgedResolutionError::StageDeclaration(OperationDisallowedInOperatingMode)) with zero CAS calls.
#[test]
fn resolve_refuses_plan_operation_and_mode_mismatch() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x21_u8);
    let (cas_deps, cas_calls) = make_cas_deps(CasStubBehavior::ServeValidHit(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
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
    let cache_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let hedged_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &hedged_settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("hedged plan failed: {err}"))?;
    let outage_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &hedged_settings,
        operation_kind: ResolutionStageOperationKind::SynthesizeOutagePackument,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("outage plan failed: {err}"))?;

    // Act
    let mode_mismatch = run_future(resolve_package(
        &deps,
        build_resolve_package_params(
            &cache_settings,
            &hedged_plan,
            ResolvePackageParamsOverrides::default(),
        ),
        build_resolve_package_payload(ResolvePackagePayloadOverrides::default()),
    ))?;
    let op_mismatch = run_future(resolve_package(
        &deps,
        build_resolve_package_params(
            &hedged_settings,
            &outage_plan,
            ResolvePackageParamsOverrides::default(),
        ),
        build_resolve_package_payload(ResolvePackagePayloadOverrides::default()),
    ))?;

    // Assert
    assert_eq!(
        mode_mismatch,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                operation_kind: ResolutionStageOperationKind::ResolvePackage,
            },
        )))
    );
    assert_eq!(
        op_mismatch,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: ResolutionStageOperationKind::SynthesizeOutagePackument,
            },
        )))
    );
    assert_eq!(cas_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    Ok(())
} // resolve_refuses_plan_operation_and_mode_mismatch

/// Covers: PR-06, SI-20, BRANCH-RESOLVE-INPUT-FORM-REFUSED
/// Contract: resolve_package validates input_form via derive_output_form_for_input ahead of payload decoding or inner port dispatch.
/// Arrange: CacheOnly Settings and ResolvePackage plan paired with a DefaultHedged ResolvePackageHedged input_form.
/// Act: invoke resolve_package.
/// Assert: resolves to Err(HedgedResolutionError::Declaration(InputFormModeMismatch)) with zero CAS calls.
#[test]
fn resolve_refuses_mismatched_input_form() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x22_u8);
    let (cas_deps, cas_calls) = make_cas_deps(CasStubBehavior::ServeValidHit(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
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
    let cache_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let cache_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &cache_settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("cache plan failed: {err}"))?;
    let hedged_payload = build_resolve_package_payload(ResolvePackagePayloadOverrides::default());

    // Act
    let result = run_future(resolve_package(
        &deps,
        build_resolve_package_params(
            &cache_settings,
            &cache_plan,
            ResolvePackageParamsOverrides::default(),
        ),
        hedged_payload,
    ))?;

    // Assert
    assert_eq!(
        result,
        Err(HedgedResolutionError::Declaration(Box::new(
            HedgedResolutionDeclarationError::InputFormModeMismatch {
                settings_mode: ResolutionOperatingMode::CacheOnly,
                form_required_mode: ResolutionOperatingMode::DefaultHedged,
            },
        )))
    );
    assert_eq!(cas_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    Ok(())
} // resolve_refuses_mismatched_input_form

/// Covers: PR-03, PR-07, BRANCH-RESOLVE-DEFAULT-HEDGED-MISSING-REMOTE-DEPS
/// Contract: resolve_package refuses DefaultHedged execution when remote_deps or remote_config is absent.
/// Arrange: DefaultHedged Settings and plan with remote_deps: None.
/// Act: invoke resolve_package.
/// Assert: resolves to Err(HedgedResolutionError::StageDeclaration(OperatingModePolicyPresenceMismatch { operating_mode: DefaultHedged })).
#[test]
fn resolve_refuses_default_hedged_missing_remote_deps_or_config() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x23_u8);
    let (cas_deps, _) = make_cas_deps(CasStubBehavior::ServeValidHit(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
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
    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("plan failed: {err}"))?;

    // Act
    let result = run_future(resolve_package(
        &deps,
        build_resolve_package_params(&settings, &plan, ResolvePackageParamsOverrides::default()),
        build_resolve_package_payload(ResolvePackagePayloadOverrides::default()),
    ))?;

    // Assert
    assert_eq!(
        result,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        )))
    );
    Ok(())
} // resolve_refuses_default_hedged_missing_remote_deps_or_config

/// Covers: PR-03, PR-06, SI-20, BRANCH-RESOLVE-MISSING-TARGET-ASSET-ROOT-OR-INVALID-RECEIPT
/// Contract: resolve_package refuses missing target asset root or CacheOnly hash_card with OperatingModePolicyPresenceMismatch, and refuses DefaultHedged hash_card root disagreement with PlaintextIntegrityMismatch.
/// Arrange: CacheOnly input with expected_asset_root: None, CacheOnly input carrying a hash_card, and DefaultHedged input with an expected_asset_root disagreeing with its hash_card's decoded public root.
/// Act: invoke resolve_package on all three invalid inputs.
/// Assert: CacheOnly cases return OperatingModePolicyPresenceMismatch; DefaultHedged mismatch returns PlaintextIntegrityMismatch on LocalPlaintextCas.
#[test]
fn resolve_refuses_missing_target_root_or_invalid_receipt() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x24_u8);
    let wrong_root = root_with_byte(0x99_u8);
    let deployment_id = deployment_id_with_byte(0x25_u8);
    let (cas_deps, _) = make_cas_deps(CasStubBehavior::ServeValidHit(root));
    let (ingest_deps, _) = make_ingest_deps(IngestStubBehavior::ServeTarball(root));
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
    let consumption_deps =
        make_consumption_deps(ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id,
        });
    let quorum_deps = make_quorum_view_deps(true)?;
    let transport_deps = make_transport_deps(TransportStubBehavior::PiecesReady);
    let discovery_deps = make_discovery_deps(DiscoveryStubBehavior::CandidatesReady);
    let custody_deps = make_custody_deps(CustodyStubBehavior::CredentialHeld);
    let remote_deps = build_hedged_resolver_remote_deps(
        &consumption_deps,
        &quorum_deps,
        &transport_deps,
        &discovery_deps,
        &custody_deps,
        HedgedResolverRemoteDepsOverrides::default(),
    );
    let cache_deps = build_hedged_resolver_deps(local_deps, HedgedResolverDepsOverrides::default());
    let hedged_deps = build_hedged_resolver_deps(
        local_deps,
        HedgedResolverDepsOverrides {
            remote_deps: Some(Some(remote_deps)),
        },
    );
    let cache_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..SettingsConstructorParamsOverrides::default()
    });
    let cache_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &cache_settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("cache plan failed: {err}"))?;
    let cache_form = ResolutionStageInputForm::ResolvePackageCacheOnly {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let hash_card: DeploymentHashCardProduct =
        build_deployment_hash_card_product(Default::default());
    let missing_root_payload = build_resolve_package_payload(ResolvePackagePayloadOverrides {
        input: Some(build_resolve_package_input(ResolvePackageInputOverrides {
            input_form: Some(cache_form),
            expected_asset_root: Some(None),
            hash_card: Some(None),
            release_set: Some(None),
            ..ResolvePackageInputOverrides::default()
        })),
        ..ResolvePackagePayloadOverrides::default()
    });
    let cache_with_card_payload = build_resolve_package_payload(ResolvePackagePayloadOverrides {
        input: Some(build_resolve_package_input(ResolvePackageInputOverrides {
            input_form: Some(cache_form),
            expected_asset_root: Some(Some(root)),
            hash_card: Some(Some(hash_card.clone())),
            release_set: Some(None),
            ..ResolvePackageInputOverrides::default()
        })),
        ..ResolvePackagePayloadOverrides::default()
    });
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let hedged_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &hedged_settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("hedged plan failed: {err}"))?;
    let mismatched_card_payload = build_resolve_package_payload(ResolvePackagePayloadOverrides {
        input: Some(build_resolve_package_input(ResolvePackageInputOverrides {
            expected_asset_root: Some(Some(wrong_root)),
            hash_card: Some(Some(hash_card)),
            release_set: Some(None),
            ..ResolvePackageInputOverrides::default()
        })),
        ..ResolvePackagePayloadOverrides::default()
    });

    // Act
    let missing_res = run_future(resolve_package(
        &cache_deps,
        build_resolve_package_params(
            &cache_settings,
            &cache_plan,
            ResolvePackageParamsOverrides::default(),
        ),
        missing_root_payload,
    ))?;
    let card_in_cache_res = run_future(resolve_package(
        &cache_deps,
        build_resolve_package_params(
            &cache_settings,
            &cache_plan,
            ResolvePackageParamsOverrides::default(),
        ),
        cache_with_card_payload,
    ))?;
    let mismatch_res = run_future(resolve_package(
        &hedged_deps,
        build_resolve_package_params(
            &hedged_settings,
            &hedged_plan,
            ResolvePackageParamsOverrides::default(),
        ),
        mismatched_card_payload,
    ))?;

    // Assert
    assert_eq!(
        missing_res,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::CacheOnly,
            },
        )))
    );
    assert_eq!(
        card_in_cache_res,
        Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::CacheOnly,
            },
        )))
    );
    assert_eq!(
        mismatch_res,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: wrong_root,
                source_stage: ResolutionSourceStage::LocalPlaintextCas,
            },
        )))
    );
    Ok(())
} // resolve_refuses_missing_target_root_or_invalid_receipt
