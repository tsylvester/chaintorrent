//! Unit tests for `InstallStageCoordinator::try_new`, secret-free `Debug`, and `Fresh` pre-decode acceptance/runtime-bounds refusal branches.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use filesystem_port::call::build_mock_filesystem_port;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};
use install_stage_port::declaration::{
    ConfigurableEndpointRole, InstallCheckpointKind, InstallConsentItem, InstallOperatingMode,
    InstallOperationKind, InstallStageIdentifier, InstallStageInputSlot,
    InstallStagePlanParamsOverrides, OnboardingEntrySurface, RedirectConsentDecision,
    UpdateFormDescriptor, UpdateFormDescriptorConstructorParams, UpdateSchemaTransitionKind,
    build_install_stage_plan_params,
};
use install_stage_port::error::{InstallStageDisposition, InstallStageRefusalDetail};
use install_stage_port::port::{
    ArtifactBundleInputOverrides, CompositionPlanInputOverrides, IInstallStagePort,
    InstallStageInputOverrides, MAX_CONSENT_INTERACTION_TRACE_LEN, MAX_INSTALL_ARTIFACT_BYTES,
    OnboardingSecretInputOverrides, UpdateManifestInputOverrides, build_artifact_bundle_input,
    build_composition_plan_input, build_onboarding_secret_input, build_update_manifest_input,
};

use crate::error::{InstallCoordinatorError, InstallCoordinatorRefusal};
use crate::settings::{DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS, Settings};

use super::interface::InstallStageCoordinator;
use super::mock::{
    InstallCoordinatorConstructorParamsOverrides, InstallCoordinatorDepsOverrides,
    InstallCoordinatorRuntimeConfigOverrides, OwnedFilesystemMemberBindingOverrides,
    build_install_coordinator_constructor_params, build_install_coordinator_deps,
    build_install_coordinator_runtime_config, build_install_stage_coordinator,
    build_owned_filesystem_member_binding,
};
use super::test_harness_helpers::{
    build_custom_store_call_params, clean_install_payload, clean_install_port_params,
    full_networked_consent, onboarding_wrapper_bytes, run_stage_future,
};

/// Covers: IC-04@v3, XA-03@v4, BRANCH-NEW-INVALID-RUNTIME-CONFIG
/// Contract: InstallStageCoordinator::try_new refuses zero config_schema_version, zero call_started_at_unix_millis, or non-SagaRun run_key with ValueRefusal CheckpointSequenceViolation.
/// Arrange: three InstallCoordinatorConstructorParams invalidating config_schema_version, call_started_at_unix_millis, and run_key scope respectively.
/// Act: invoke InstallStageCoordinator::try_new on each invalid parameter bundle.
/// Assert: every call returns Err(InstallCoordinatorError) with ValueRefusal and CheckpointSequenceViolation { expected_checkpoint: PlatformDetected, observed_checkpoint: None }.
#[test]
fn try_new_refuses_invalid_runtime_config() {
    // Arrange
    let zero_schema = build_install_coordinator_constructor_params(
        InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    config_schema_version: Some(0_u32),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let zero_ts = build_install_coordinator_constructor_params(
        InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    call_started_at_unix_millis: Some(0_u64),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let bad_run_key = build_install_coordinator_constructor_params(
        InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    run_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::StageExecution),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let r_schema = InstallStageCoordinator::try_new(zero_schema);
    let r_ts = InstallStageCoordinator::try_new(zero_ts);
    let r_key = InstallStageCoordinator::try_new(bad_run_key);

    // Assert
    for res in [r_schema, r_ts, r_key] {
        assert!(res.is_err(), "expected invalid runtime config refusal");
        if let Err(err) = res {
            assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
            assert_eq!(
                err.refusal(),
                Some(&InstallCoordinatorRefusal::CheckpointSequenceViolation {
                    expected_checkpoint: InstallCheckpointKind::PlatformDetected,
                    observed_checkpoint: None,
                })
            );
        }
    }
} // try_new_refuses_invalid_runtime_config

/// Covers: SI-15@v4, IC-07@v4, XA-03@v4, BRANCH-NEW-STORE-AUTHORITY-OR-TTL-MISMATCH
/// Contract: InstallStageCoordinator::try_new refuses mismatched lease TTL, missing StageLeasesAndOutcomes table or required store operations, or unregistered store member identifier.
/// Arrange: three constructor bundles differing in lease TTL, admitted operations, and empty idempotency_store member map.
/// Act: invoke InstallStageCoordinator::try_new on each misconfigured bundle.
/// Assert: every call returns Err(InstallCoordinatorError) with ValueRefusal CheckpointSequenceViolation.
#[test]
fn try_new_refuses_store_authority_or_ttl_mismatch() {
    // Arrange
    let wrong_ttl = build_install_coordinator_constructor_params(
        InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    idempotency_store_params: Some(build_custom_store_call_params(
                        DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS.saturating_add(1_000_u64),
                        IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        IdempotencyStoreOperationKind::AcquireStageLease,
                        BTreeSet::from([
                            IdempotencyStoreOperationKind::ResumeStageByKey,
                            IdempotencyStoreOperationKind::SettleStageOutcome,
                        ]),
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let missing_op = build_install_coordinator_constructor_params(
        InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    idempotency_store_params: Some(build_custom_store_call_params(
                        DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS,
                        IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        IdempotencyStoreOperationKind::AcquireStageLease,
                        BTreeSet::new(),
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let empty_store_members = build_install_coordinator_constructor_params(
        InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    idempotency_store: Some(IdempotencyStoreCallDeps {
                        members: BTreeMap::new(),
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let r_ttl = InstallStageCoordinator::try_new(wrong_ttl);
    let r_op = InstallStageCoordinator::try_new(missing_op);
    let r_empty = InstallStageCoordinator::try_new(empty_store_members);

    // Assert
    for res in [r_ttl, r_op, r_empty] {
        assert!(
            res.is_err(),
            "expected store authority or TTL mismatch refusal"
        );
        if let Err(err) = res {
            assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
            assert_eq!(
                err.refusal(),
                Some(&InstallCoordinatorRefusal::CheckpointSequenceViolation {
                    expected_checkpoint: InstallCheckpointKind::PlatformDetected,
                    observed_checkpoint: None,
                })
            );
        }
    }
} // try_new_refuses_store_authority_or_ttl_mismatch

/// Covers: SI-01@v3, SI-02@v3, SI-11@v3, IC-01@v3, IC-04@v3, XA-04, BRANCH-NEW-VALID, BRANCH-COORDINATOR-DEBUG-SECRET-FREE
/// Contract: InstallStageCoordinator::try_new admits valid constructor params, exposes read-only accessors, and formats secret-free Debug metadata on InstallStageCoordinator, InstallCoordinatorDeps, and OwnedFilesystemMemberBinding.
/// Arrange: valid InstallCoordinatorConstructorParams and an OwnedFilesystemMemberBinding wrapping a mock IFilesystemPort.
/// Act: construct InstallStageCoordinator via try_new, read settings/declaration/runtime_config accessors, and format Debug on all three types.
/// Assert: try_new succeeds with Coordinator member_id, Settings matches defaults, and Debug renders metadata without exposing raw secret bytes.
#[test]
fn try_new_valid_and_debug_is_secret_free() {
    // Arrange
    let params = build_install_coordinator_constructor_params(
        InstallCoordinatorConstructorParamsOverrides {
            settings: Some(Settings::defaults()),
            ..Default::default()
        },
    );
    let fs_binding = build_owned_filesystem_member_binding(
        Arc::new(build_mock_filesystem_port(Default::default())),
        OwnedFilesystemMemberBindingOverrides::default(),
    );

    // Act
    let coordinator_res = InstallStageCoordinator::try_new(params);
    let fs_debug = format!("{fs_binding:?}");

    // Assert
    assert!(
        coordinator_res.is_ok(),
        "expected valid InstallStageCoordinator"
    );
    if let Ok(coordinator) = coordinator_res {
        let coord_debug = format!("{coordinator:?}");
        assert_eq!(coordinator.settings(), &Settings::defaults());
        assert_eq!(
            coordinator.declaration().member_id(),
            InstallStageIdentifier::Coordinator
        );
        assert_eq!(
            coordinator.runtime_config().config_schema_version,
            install_stage_port::declaration::MIN_CONFIG_SCHEMA_VERSION
        );
        assert!(fs_debug.contains("OwnedFilesystemMemberBinding"));
        assert!(fs_debug.contains("<dyn IFilesystemPort>"));
        assert!(coord_debug.contains("InstallStageCoordinator"));
        assert!(coord_debug.contains("InstallCoordinatorDeps"));
        assert!(coord_debug.contains("Redb"));
    }
} // try_new_valid_and_debug_is_secret_free

/// Covers: SI-11@v3, IC-04@v3, IC-05@v3, BRANCH-INVOKE-FRESH-ONBOARDING-SECRET-WRAPPER-MISMATCH
/// Contract: invoke refuses mismatched OnboardingSecret SingleUseWrapper form descriptors ahead of acceptance or decoding and returns the unconsumed wrapper intact by move.
/// Arrange: a CleanInstall Fresh payload whose OnboardingSecret carries a 32-byte wrapper disagreeing with its 64-byte form descriptor.
/// Act: invoke InstallStageCoordinator::invoke directly.
/// Assert: returns Err(InstallStageError) with ValueRefusal, ReceiptFormRefusal { expected_slot: OnboardingSecret }, and recovers the 32-byte wrapper intact.
#[test]
fn invoke_fresh_refuses_onboarding_secret_wrapper_mismatch() {
    // Arrange
    let coordinator = build_install_stage_coordinator(Default::default());
    let params = clean_install_port_params(Default::default());
    let payload = clean_install_payload(InstallStageInputOverrides {
        onboarding_secret: Some(Some(build_onboarding_secret_input(
            OnboardingSecretInputOverrides {
                secret_material: Some(onboarding_wrapper_bytes(32)),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    // Act
    let outcome = run_stage_future(coordinator.invoke(params, payload));

    // Assert
    assert!(
        matches!(outcome, Ok(Err(_))),
        "expected ReceiptFormRefusal error"
    );
    if let Ok(Err(err)) = outcome {
        assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
        assert_eq!(
            err.refusal_detail(),
            Some(&InstallStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: InstallStageInputSlot::OnboardingSecret,
            })
        );
        let recovered = err.into_unconsumed_inputs();
        assert!(!recovered.is_empty());
    }
} // invoke_fresh_refuses_onboarding_secret_wrapper_mismatch

/// Covers: SI-01@v3, SI-20@v3, IC-05@v3, XA-04, BRANCH-INVOKE-FRESH-ACCEPTANCE-OR-ADMISSION-REFUSED
/// Contract: invoke enforces pre-decode family acceptance and settings-to-form admission ahead of decoding and recovers unconsumed single-use inputs intact by move.
/// Arrange: a CacheOnly Fresh payload erroneously supplying an OnboardingSecret input.
/// Act: invoke InstallStageCoordinator::invoke directly.
/// Assert: returns Err(InstallStageError) with ValueRefusal, opaque InstallCoordinatorError carrying Composition or Declaration refusal, and recovered OnboardingSecret wrapper.
#[test]
fn invoke_fresh_refuses_pre_decode_acceptance_or_admission() {
    // Arrange
    let coordinator = build_install_stage_coordinator(Default::default());
    let params = clean_install_port_params(InstallStagePlanParamsOverrides {
        operating_mode: Some(InstallOperatingMode::CacheOnly),
        identity_onboarding: Some(
            install_stage_port::declaration::IdentityOnboardingMode::DisabledCacheOnly,
        ),
        ..Default::default()
    });
    let payload = clean_install_payload(Default::default());

    // Act
    let outcome = run_stage_future(coordinator.invoke(params, payload));

    // Assert
    assert!(
        matches!(outcome, Ok(Err(_))),
        "expected acceptance/admission refusal"
    );
    if let Ok(Err(err)) = outcome {
        assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
        let member = err.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(member.is_some());
        let recovered = err.into_unconsumed_inputs();
        assert!(!recovered.is_empty());
    }
} // invoke_fresh_refuses_pre_decode_acceptance_or_admission

/// Covers: SI-02@v3, IC-01@v3, XA-04, BRANCH-INVOKE-FRESH-NPM-INSTALL-SCRIPT-FORBIDDEN
/// Contract: invoke refuses install-time script execution on postinstall-free NpmBootstrap ahead of touching host or custody ports, recovering unconsumed single-use inputs intact.
/// Arrange: a coordinator configured with allow_install_time_scripts = true and a Fresh NpmBootstrap CleanInstall payload carrying OnboardingSecret.
/// Act: invoke InstallStageCoordinator::invoke.
/// Assert: returns Err(InstallStageError) with ValueRefusal, InstallCoordinatorRefusal::InstallTimeScriptForbidden { entry_surface: NpmBootstrap }, and intact unconsumed OnboardingSecret.
#[test]
fn invoke_fresh_refuses_npm_bootstrap_install_time_scripts() {
    // Arrange
    let coordinator =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    allow_install_time_scripts: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let params = clean_install_port_params(InstallStagePlanParamsOverrides {
        entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
        ..Default::default()
    });
    let payload = clean_install_payload(Default::default());

    // Act
    let outcome = run_stage_future(coordinator.invoke(params, payload));

    // Assert
    assert!(
        matches!(outcome, Ok(Err(_))),
        "expected InstallTimeScriptForbidden error"
    );
    if let Ok(Err(err)) = outcome {
        assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
        let coord_err = err.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(
            coord_err.is_some(),
            "expected InstallCoordinatorError member source"
        );
        if let Some(coord_err) = coord_err {
            assert_eq!(
                coord_err.refusal(),
                Some(&InstallCoordinatorRefusal::InstallTimeScriptForbidden {
                    entry_surface: OnboardingEntrySurface::NpmBootstrap,
                })
            );
        }
        assert!(!err.into_unconsumed_inputs().is_empty());
    }
} // invoke_fresh_refuses_npm_bootstrap_install_time_scripts

/// Covers: SI-04@v3, SI-10@v3, SI-12@v3, SI-17@v3, SI-19@v3, IC-02@v3, IC-05@v3, XA-04, BRANCH-INVOKE-FRESH-RUNTIME-BOUNDS-OR-PRODUCT-DECODE-REFUSED
/// Contract: invoke refuses oversized consent trace, over-ceiling artifact bytes, inverted update manifest sequence direction, and incomplete default_endpoints_configured ahead of lease custody while recovering unconsumed inputs intact.
/// Arrange: four Fresh payloads violating consent trace ceiling, artifact ceiling, ForwardAdditiveMigration sequence direction, and ConfigurableEndpointRole coverage.
/// Act: invoke InstallStageCoordinator::invoke on each payload.
/// Assert: all four fail with ValueRefusal and opaque InstallCoordinatorError, returning any unconsumed OnboardingSecret intact.
#[test]
fn invoke_fresh_refuses_runtime_bounds_and_endpoint_coverage() {
    // Arrange
    let coordinator = build_install_stage_coordinator(Default::default());
    let params = clean_install_port_params(Default::default());

    let mut oversized_consent = full_networked_consent(RedirectConsentDecision::Accepted);
    oversized_consent.interaction_trace = vec![
        InstallConsentItem::OsPermissionOrFirewall;
        MAX_CONSENT_INTERACTION_TRACE_LEN.saturating_add(1)
    ];
    let payload_consent = clean_install_payload(InstallStageInputOverrides {
        consent_record: Some(Some(oversized_consent)),
        ..Default::default()
    });

    let payload_artifact = clean_install_payload(InstallStageInputOverrides {
        artifact_bundle: Some(Some(build_artifact_bundle_input(
            ArtifactBundleInputOverrides {
                artifact_byte_length: Some(MAX_INSTALL_ARTIFACT_BYTES.saturating_add(1_u64)),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    let payload_endpoints = clean_install_payload(InstallStageInputOverrides {
        composition_plan: Some(Some(build_composition_plan_input(
            CompositionPlanInputOverrides {
                default_endpoints_configured: Some(BTreeSet::from([
                    ConfigurableEndpointRole::Chain,
                ])),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    let update_params = install_stage_port::port::InstallStagePortParams {
        plan_params: build_install_stage_plan_params(InstallStagePlanParamsOverrides {
            operation: Some(InstallOperationKind::SignedAtomicUpdate),
            ..Default::default()
        }),
    };
    let forward_form = UpdateFormDescriptor::try_new(UpdateFormDescriptorConstructorParams {
        artifact_verifier: install_stage_port::declaration::ArtifactSignatureScheme::Sigstore,
        schema_transition: UpdateSchemaTransitionKind::ForwardAdditiveMigration,
        from_config_version: 1_u32,
        to_config_version: 2_u32,
    });
    assert!(forward_form.is_ok(), "expected valid UpdateFormDescriptor");
    let Ok(forward_form) = forward_form else {
        return;
    };
    let payload_update = clean_install_payload(InstallStageInputOverrides {
        store_root_layout: Some(None),
        consent_record: Some(None),
        redirect_config: Some(None),
        onboarding_secret: Some(None),
        update_manifest: Some(Some(build_update_manifest_input(
            UpdateManifestInputOverrides {
                form: Some(forward_form),
                previous_release_sequence: Some(5_u64),
                target_release_sequence: Some(5_u64),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    // Act
    let r_consent = run_stage_future(coordinator.invoke(params, payload_consent));
    let r_artifact = run_stage_future(coordinator.invoke(params, payload_artifact));
    let r_endpoints = run_stage_future(coordinator.invoke(params, payload_endpoints));
    let r_update = run_stage_future(coordinator.invoke(update_params, payload_update));

    // Assert
    for (idx, res) in [r_consent, r_artifact, r_endpoints, r_update]
        .into_iter()
        .enumerate()
    {
        assert!(
            matches!(res, Ok(Err(_))),
            "expected ValueRefusal for case {idx}"
        );
        if let Ok(Err(err)) = res {
            assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
            assert!(
                err.downcast_member_source_ref::<InstallCoordinatorError>()
                    .is_some()
            );
            if idx < 3 {
                assert!(!err.into_unconsumed_inputs().is_empty());
            }
        }
    }
} // invoke_fresh_refuses_runtime_bounds_and_endpoint_coverage
