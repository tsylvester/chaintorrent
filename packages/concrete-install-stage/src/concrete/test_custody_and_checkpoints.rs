//! Unit tests for `Fresh` at-rest cipher sealing, lease acquisition/replay, host-provisioning errors, `SI-20` `CacheOnly` isolation, `FullNetworked` custody/identity onboarding, fenced settlement, and `Fresh` success.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use at_rest_cipher_port::call::AtRestCipherCallDeps;
use at_rest_cipher_port::declaration::AtRestCipherIdentifier;
use at_rest_cipher_port::error::AtRestCipherError;
use custody_port::call::{CustodyCallDeps, CustodyCallMember, build_custody_call_params};
use custody_port::declaration::{CustodyIdentifier, build_custody_member_declaration};
use custody_port::error::CustodyError;
use idempotency_store_port::error::IdempotencyStoreError;
use identity_port::call::IdentityCallDeps;
use identity_port::declaration::{IdentityIdentifier, build_identity_call_params};
use identity_port::error::IdentityError;
use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallCheckpointKind, InstallOperatingMode, InstallOperationKind,
    InstallStageInnerFamilyKind, InstallStagePlanParamsOverrides, OnboardingEntrySurface,
};
use install_stage_port::error::{InstallStageDisposition, InstallStageRefusalDetail};
use install_stage_port::port::IInstallStagePort;

use crate::error::{InstallCoordinatorError, InstallCoordinatorRefusal};

use super::coordinator::ensure_family_allowed_for_mode;
use super::mock::{
    InstallCoordinatorConstructorParamsOverrides, InstallCoordinatorDepsOverrides,
    InstallCoordinatorRuntimeConfigOverrides, build_install_coordinator_deps,
    build_install_coordinator_runtime_config, build_install_stage_coordinator,
};
use super::test_harness::{
    ConfigurableStorePort, StoreAcquireBehavior, StoreResumeBehavior, StoreSettleBehavior,
    store_deps_with,
};
use super::test_harness_helpers::{
    FailingAtRestCipherPort, FailingCustodyPort, FailingIdentityPort,
    build_test_at_rest_cipher_params, cache_only_payload, clean_install_payload,
    clean_install_port_params, run_stage_future,
};

/// Covers: SI-11@v3, IC-04@v3, XA-03@v4, XA-04, BRANCH-INVOKE-FRESH-AT-REST-CIPHER-SEAL-ERROR
/// Contract: when FullNetworked OnboardingSecret at-rest sealing fails, invoke confines AtRestCipherError unchanged at IdentityAndCustodyInitialized and recovers the unconsumed SingleUseWrapper via split_unconsumed_input.
/// Arrange: a coordinator wired with FailingAtRestCipherPort and Some(at_rest_cipher) params, plus a Fresh CleanInstall payload carrying OnboardingSecret.
/// Act: invoke InstallStageCoordinator::invoke.
/// Assert: returns Err(InstallStageError) with PreEffectFailure, checkpoint IdentityAndCustodyInitialized, downcastable AtRestCipherError, and non-empty recovered OnboardingSecret inputs.
#[test]
fn invoke_fresh_at_rest_cipher_seal_error_confines_and_recovers() {
    // Arrange
    let cipher_port: Arc<dyn at_rest_cipher_port::port::IAtRestCipherPort> =
        Arc::new(FailingAtRestCipherPort);
    let cipher_deps = AtRestCipherCallDeps {
        members: BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, cipher_port)]),
    };
    let coordinator =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    at_rest_cipher: Some(Some(build_test_at_rest_cipher_params())),
                    ..Default::default()
                },
            )),
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    at_rest_cipher: Some(cipher_deps),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let params = clean_install_port_params(Default::default());
    let payload = clean_install_payload(Default::default());

    // Act
    let outcome = run_stage_future(coordinator.invoke(params, payload));

    // Assert
    assert!(
        matches!(outcome, Ok(Err(_))),
        "expected AtRestCipherError confinement"
    );
    if let Ok(Err(err)) = outcome {
        assert_eq!(err.disposition(), InstallStageDisposition::PreEffectFailure);
        assert_eq!(
            err.checkpoint(),
            Some(InstallCheckpointKind::IdentityAndCustodyInitialized)
        );
        let coord_err = err.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(coord_err.is_some(), "expected InstallCoordinatorError");
        if let Some(coord_err) = coord_err {
            assert!(
                coord_err
                    .downcast_inner_error_ref::<AtRestCipherError>()
                    .is_some()
            );
        }
        assert!(!err.into_unconsumed_inputs().is_empty());
    }
} // invoke_fresh_at_rest_cipher_seal_error_confines_and_recovers

/// Covers: SI-14@v3, SI-15@v4, IC-07@v4, XA-03@v4, BRANCH-INVOKE-FRESH-LEASE-ACQUIRE-REFUSED-OR-REPLAYED
/// Contract: AcquireStageLease maps KeyPayloadMismatch, LiveLeaseConflict, ReplayedFailure, generic IdempotencyStoreError (with split_unconsumed_single_use_inputs recovery), and SettledReplay(OutputProducts/ObservedSettlement) accurately.
/// Arrange: coordinators backed by ConfigurableStorePort across all six AcquireStageLease behaviors.
/// Act: invoke CleanInstall Fresh payloads against each configured coordinator.
/// Assert: KeyPayloadMismatch, LiveLeaseConflict, and ReplayedFailure map to exact InstallStageRefusalDetail variants, GenericPreEffectError confines IdempotencyStoreError with recovered single-use input, SettledOutputReplay returns Ok without calling SettleStageOutcome, and SettledObservedFailureReplay returns ReplayedFailure.
#[test]
fn invoke_fresh_lease_acquire_refusals_and_replays() {
    // Arrange
    let params = clean_install_port_params(Default::default());

    let mk_coord = |behavior: StoreAcquireBehavior| {
        let store = Arc::new(ConfigurableStorePort::new(
            behavior,
            StoreSettleBehavior::Succeed,
            StoreResumeBehavior::ReclaimValid,
        ));
        let settle_calls = Arc::clone(&store.settle_calls);
        let coord = build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    idempotency_store: Some(store_deps_with(store)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        (coord, settle_calls)
    };

    let (c_kpm, _) = mk_coord(StoreAcquireBehavior::KeyPayloadMismatch);
    let (c_llc, _) = mk_coord(StoreAcquireBehavior::LiveLeaseConflict);
    let (c_rf, _) = mk_coord(StoreAcquireBehavior::ReplayedFailureError);
    let (c_gen, _) = mk_coord(StoreAcquireBehavior::GenericPreEffectError);
    let (c_ok_replay, ok_settle_calls) = mk_coord(StoreAcquireBehavior::SettledOutputReplay);
    let (c_obs_replay, _) = mk_coord(StoreAcquireBehavior::SettledObservedFailureReplay);

    // Act
    let r_kpm = run_stage_future(c_kpm.invoke(params, clean_install_payload(Default::default())));
    let r_llc = run_stage_future(c_llc.invoke(params, clean_install_payload(Default::default())));
    let r_rf = run_stage_future(c_rf.invoke(params, clean_install_payload(Default::default())));
    let r_gen = run_stage_future(c_gen.invoke(params, clean_install_payload(Default::default())));
    let r_ok_replay =
        run_stage_future(c_ok_replay.invoke(params, clean_install_payload(Default::default())));
    let r_obs_replay =
        run_stage_future(c_obs_replay.invoke(params, clean_install_payload(Default::default())));

    // Assert
    assert!(matches!(r_kpm, Ok(Err(_))), "expected KeyPayloadMismatch");
    if let Ok(Err(e_kpm)) = r_kpm {
        assert_eq!(
            e_kpm.refusal_detail(),
            Some(&InstallStageRefusalDetail::KeyPayloadMismatch)
        );
        assert!(!e_kpm.into_unconsumed_inputs().is_empty());
    }

    assert!(matches!(r_llc, Ok(Err(_))), "expected LiveLeaseConflict");
    if let Ok(Err(e_llc)) = r_llc {
        assert_eq!(
            e_llc.refusal_detail(),
            Some(&InstallStageRefusalDetail::LiveLeaseConflict)
        );
        assert!(!e_llc.into_unconsumed_inputs().is_empty());
    }

    assert!(matches!(r_rf, Ok(Err(_))), "expected ReplayedFailure");
    if let Ok(Err(e_rf)) = r_rf {
        assert!(matches!(
            e_rf.refusal_detail(),
            Some(InstallStageRefusalDetail::ReplayedFailure { .. })
        ));
        assert!(e_rf.into_unconsumed_inputs().is_empty());
    }

    assert!(
        matches!(r_gen, Ok(Err(_))),
        "expected IdempotencyStoreError confinement"
    );
    if let Ok(Err(e_gen)) = r_gen {
        let gen_coord = e_gen.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(gen_coord.is_some(), "expected InstallCoordinatorError");
        if let Some(gen_coord) = gen_coord {
            assert!(
                gen_coord
                    .downcast_inner_error_ref::<IdempotencyStoreError>()
                    .is_some()
            );
        }
        assert!(!e_gen.into_unconsumed_inputs().is_empty());
    }

    assert!(
        matches!(r_ok_replay, Ok(Ok(_))),
        "expected Ok settled replay output"
    );
    if let Ok(Ok(replayed_out)) = r_ok_replay {
        assert_eq!(
            replayed_out.install_receipt.operation,
            InstallOperationKind::CleanInstall
        );
        assert_eq!(ok_settle_calls.load(Ordering::SeqCst), 0);
    }

    assert!(
        matches!(r_obs_replay, Ok(Err(_))),
        "expected ReplayedFailure on ObservedSettlement replay"
    );
    if let Ok(Err(e_obs)) = r_obs_replay {
        assert!(matches!(
            e_obs.refusal_detail(),
            Some(InstallStageRefusalDetail::ReplayedFailure { .. })
        ));
    }
} // invoke_fresh_lease_acquire_refusals_and_replays

/// Covers: SI-07@v3, SI-08@v3, SI-13@v3, IC-06@v3, IC-08@v3, XA-04, BRANCH-INVOKE-CHECKPOINT-HOST-PROVISIONING-ERROR
/// Contract: host-provisioning checkpoint errors (missing redirect backup root and exceeded active health probe deadline) project directly into InstallStageError carrying the exact InstallCoordinatorRefusal and failing checkpoint.
/// Arrange: one coordinator with prior_redirect_backup_root = None and one coordinator with probe_elapsed_millis exceeding active_probe_timeout_millis.
/// Act: invoke CleanInstall on both coordinators.
/// Assert: first fails at RedirectApplied with RedirectBackupMissing, second fails at HealthVerified with HealthNotReady.
#[test]
fn invoke_checkpoint_host_provisioning_errors_project_accurately() {
    // Arrange
    let params = clean_install_port_params(Default::default());
    let no_backup = build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
        runtime_config: Some(build_install_coordinator_runtime_config(
            InstallCoordinatorRuntimeConfigOverrides {
                prior_redirect_backup_root: Some(None),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let slow_probe =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    probe_elapsed_millis: Some(999_999_u64),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let r_backup =
        run_stage_future(no_backup.invoke(params, clean_install_payload(Default::default())));
    let r_probe =
        run_stage_future(slow_probe.invoke(params, clean_install_payload(Default::default())));

    // Assert
    assert!(
        matches!(r_backup, Ok(Err(_))),
        "expected RedirectBackupMissing error"
    );
    if let Ok(Err(e_backup)) = r_backup {
        assert_eq!(
            e_backup.checkpoint(),
            Some(InstallCheckpointKind::RedirectApplied)
        );
        let c_backup = e_backup.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(c_backup.is_some(), "expected InstallCoordinatorError");
        if let Some(c_backup) = c_backup {
            assert!(matches!(
                c_backup.refusal(),
                Some(InstallCoordinatorRefusal::RedirectBackupMissing { .. })
            ));
        }
    }

    assert!(
        matches!(r_probe, Ok(Err(_))),
        "expected HealthNotReady error"
    );
    if let Ok(Err(e_probe)) = r_probe {
        assert_eq!(
            e_probe.checkpoint(),
            Some(InstallCheckpointKind::HealthVerified)
        );
        let c_probe = e_probe.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(c_probe.is_some(), "expected InstallCoordinatorError");
        if let Some(c_probe) = c_probe {
            assert!(matches!(
                c_probe.refusal(),
                Some(InstallCoordinatorRefusal::HealthNotReady { .. })
            ));
        }
    }
} // invoke_checkpoint_host_provisioning_errors_project_accurately

/// Covers: SI-19@v3, SI-20@v3, BRANCH-INVOKE-CACHE-ONLY-ISOLATION-ENFORCED
/// Contract: CacheOnly performs zero custody/identity calls, emits None identity/DID anchors, and ensure_family_allowed_for_mode refuses excluded inner families with CacheOnlyIsolationBreach.
/// Arrange: a coordinator wired with FailingCustodyPort and FailingIdentityPort counters, a CacheOnly CleanInstall invocation, and a direct breach check on InstallStageInnerFamilyKind::Custody.
/// Act: invoke CleanInstall in CacheOnly mode and call ensure_family_allowed_for_mode for Custody under CacheOnly.
/// Assert: CacheOnly succeeds with zero custody/identity calls and None anchors, while the breach check returns CacheOnlyIsolationBreach { attempted_family: Custody }.
#[test]
fn invoke_cache_only_enforces_zero_identity_and_network_isolation() {
    // Arrange
    let custody_calls = Arc::new(AtomicUsize::new(0));
    let identity_calls = Arc::new(AtomicUsize::new(0));
    let custody_deps = CustodyCallDeps {
        members: BTreeMap::from([(
            CustodyIdentifier::Keyring,
            CustodyCallMember {
                declaration: build_custody_member_declaration(Default::default()),
                port: Arc::new(FailingCustodyPort {
                    calls: Arc::clone(&custody_calls),
                }),
            },
        )]),
    };
    let identity_port: Arc<dyn identity_port::port::IIdentityPort> =
        Arc::new(FailingIdentityPort {
            calls: Arc::clone(&identity_calls),
        });
    let identity_deps = IdentityCallDeps {
        members: BTreeMap::from([(IdentityIdentifier::PublisherAuthority, identity_port)]),
    };
    let coordinator =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    custody: Some(Some(build_custody_call_params(Default::default()))),
                    identity: Some(Some(build_identity_call_params(Default::default()))),
                    ..Default::default()
                },
            )),
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    custody: Some(custody_deps),
                    identity: Some(identity_deps),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let params = clean_install_port_params(InstallStagePlanParamsOverrides {
        entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
        operating_mode: Some(InstallOperatingMode::CacheOnly),
        identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
        ..Default::default()
    });

    // Act
    let outcome = run_stage_future(coordinator.invoke(params, cache_only_payload()));
    let breach = ensure_family_allowed_for_mode(
        InstallOperatingMode::CacheOnly,
        InstallStageInnerFamilyKind::Custody,
        InstallOperationKind::CleanInstall,
        InstallCheckpointKind::IdentityAndCustodyInitialized,
    );

    // Assert
    assert!(
        matches!(outcome, Ok(Ok(_))),
        "expected CacheOnly CleanInstall to succeed"
    );
    if let Ok(Ok(output)) = outcome {
        assert_eq!(custody_calls.load(Ordering::SeqCst), 0);
        assert_eq!(identity_calls.load(Ordering::SeqCst), 0);
        assert!(output.install_receipt.identity_anchor_commitment.is_none());
        assert!(output.install_receipt.did_document_anchor.is_none());
    }
    assert!(breach.is_err(), "expected CacheOnlyIsolationBreach");
    if let Err(breach_err) = breach {
        assert_eq!(
            breach_err.refusal(),
            Some(&InstallCoordinatorRefusal::CacheOnlyIsolationBreach {
                attempted_family: InstallStageInnerFamilyKind::Custody,
            })
        );
    }
} // invoke_cache_only_enforces_zero_identity_and_network_isolation

/// Covers: SI-09@v3, SI-10@v3, SI-11@v3, SI-12@v3, IC-04@v3, IC-05@v3, XA-04, BRANCH-INVOKE-FULL-NETWORKED-COMPOSITION-AND-IDENTITY
/// Contract: FullNetworked onboarding dispatches configured call_custody and call_identity when OnboardingSecret is present and confines CustodyError or IdentityError unchanged at IdentityAndCustodyInitialized.
/// Arrange: one coordinator with FailingCustodyPort wired and one with FailingIdentityPort wired.
/// Act: invoke FullNetworked CleanInstall on both coordinators.
/// Assert: first confines CustodyError and second confines IdentityError at IdentityAndCustodyInitialized.
#[test]
fn invoke_full_networked_confines_custody_and_identity_errors() {
    // Arrange
    let params = clean_install_port_params(Default::default());
    let custody_calls = Arc::new(AtomicUsize::new(0));
    let coord_custody =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    custody: Some(Some(build_custody_call_params(Default::default()))),
                    ..Default::default()
                },
            )),
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    custody: Some(CustodyCallDeps {
                        members: BTreeMap::from([(
                            CustodyIdentifier::Keyring,
                            CustodyCallMember {
                                declaration: build_custody_member_declaration(Default::default()),
                                port: Arc::new(FailingCustodyPort {
                                    calls: Arc::clone(&custody_calls),
                                }),
                            },
                        )]),
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let identity_calls = Arc::new(AtomicUsize::new(0));
    let failing_identity_port: Arc<dyn identity_port::port::IIdentityPort> =
        Arc::new(FailingIdentityPort {
            calls: Arc::clone(&identity_calls),
        });
    let coord_identity =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            runtime_config: Some(build_install_coordinator_runtime_config(
                InstallCoordinatorRuntimeConfigOverrides {
                    identity: Some(Some(build_identity_call_params(Default::default()))),
                    ..Default::default()
                },
            )),
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    identity: Some(IdentityCallDeps {
                        members: BTreeMap::from([(
                            IdentityIdentifier::PublisherAuthority,
                            failing_identity_port,
                        )]),
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let r_custody =
        run_stage_future(coord_custody.invoke(params, clean_install_payload(Default::default())));
    let r_identity =
        run_stage_future(coord_identity.invoke(params, clean_install_payload(Default::default())));

    // Assert
    assert!(
        matches!(r_custody, Ok(Err(_))),
        "expected CustodyError confinement"
    );
    if let Ok(Err(e_custody)) = r_custody {
        assert_eq!(
            e_custody.checkpoint(),
            Some(InstallCheckpointKind::IdentityAndCustodyInitialized)
        );
        let c_custody = e_custody.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(c_custody.is_some(), "expected InstallCoordinatorError");
        if let Some(c_custody) = c_custody {
            assert!(
                c_custody
                    .downcast_inner_error_ref::<CustodyError>()
                    .is_some()
            );
        }
    }

    assert!(
        matches!(r_identity, Ok(Err(_))),
        "expected IdentityError confinement"
    );
    if let Ok(Err(e_identity)) = r_identity {
        assert_eq!(
            e_identity.checkpoint(),
            Some(InstallCheckpointKind::IdentityAndCustodyInitialized)
        );
        let c_identity = e_identity.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(c_identity.is_some(), "expected InstallCoordinatorError");
        if let Some(c_identity) = c_identity {
            assert!(
                c_identity
                    .downcast_inner_error_ref::<IdentityError>()
                    .is_some()
            );
        }
    }
} // invoke_full_networked_confines_custody_and_identity_errors

/// Covers: SI-15@v4, IC-07@v4, XA-03@v4, XA-04, BRANCH-INVOKE-SETTLE-STAGE-OUTCOME-ERROR, BRANCH-INVOKE-FRESH-SUCCESS
/// Contract: SettleStageOutcome confines SupersededFencingToken as AmbiguousInFlightFailure with zero unconsumed inputs, treats RecordAlreadySettled under the exact active_fencing_token as idempotent success, and emits conformant InstallStageOutput on Fresh success.
/// Arrange: coordinators backed by SupersededToken and AlreadySettledSameToken store behaviors.
/// Act: invoke CleanInstall Fresh payloads on both coordinators.
/// Assert: SupersededToken fails with AmbiguousInFlightFailure, downcastable IdempotencyStoreError, and empty unconsumed inputs; AlreadySettledSameToken returns Ok(InstallStageOutput) with Ready health report.
#[test]
fn invoke_fresh_settle_error_and_idempotent_already_settled_success() {
    // Arrange
    let params = clean_install_port_params(Default::default());
    let store_superseded = Arc::new(ConfigurableStorePort::new(
        StoreAcquireBehavior::GrantLease,
        StoreSettleBehavior::SupersededToken,
        StoreResumeBehavior::ReclaimValid,
    ));
    let coord_superseded =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    idempotency_store: Some(store_deps_with(store_superseded)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let store_already = Arc::new(ConfigurableStorePort::new(
        StoreAcquireBehavior::GrantLease,
        StoreSettleBehavior::AlreadySettledSameToken,
        StoreResumeBehavior::ReclaimValid,
    ));
    let coord_already =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    idempotency_store: Some(store_deps_with(store_already)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let r_superseded = run_stage_future(
        coord_superseded.invoke(params, clean_install_payload(Default::default())),
    );
    let r_already =
        run_stage_future(coord_already.invoke(params, clean_install_payload(Default::default())));

    // Assert
    assert!(
        matches!(r_superseded, Ok(Err(_))),
        "expected SupersededFencingToken settlement failure"
    );
    if let Ok(Err(e_sup)) = r_superseded {
        assert_eq!(
            e_sup.disposition(),
            InstallStageDisposition::AmbiguousInFlightFailure
        );
        let c_sup = e_sup.downcast_member_source_ref::<InstallCoordinatorError>();
        assert!(c_sup.is_some(), "expected InstallCoordinatorError");
        if let Some(c_sup) = c_sup {
            assert!(
                c_sup
                    .downcast_inner_error_ref::<IdempotencyStoreError>()
                    .is_some()
            );
        }
        assert!(e_sup.into_unconsumed_inputs().is_empty());
    }

    assert!(
        matches!(r_already, Ok(Ok(_))),
        "expected idempotent Ok on RecordAlreadySettled same token"
    );
    if let Ok(Ok(output)) = r_already {
        assert!(output.admits_protected_operations());
        assert!(output.composition_statement_receipt.is_some());
        assert!(output.store_migration_receipt.is_some());
        assert!(output.redirect_backup_receipt.is_some());
    }
} // invoke_fresh_settle_error_and_idempotent_already_settled_success
