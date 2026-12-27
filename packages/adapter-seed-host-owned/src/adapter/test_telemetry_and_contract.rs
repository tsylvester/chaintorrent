//! `#[cfg(test)]` telemetry verification through `telemetry-capture/capture` (`RO-04`, `RO-05@v2`)
//! and full `seed-host-port` producer, consumer, and port-contract runners wired with real
//! `concrete-hashing-ct-merkle` and `concrete-hashing-blake3-bao`.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use concrete_hashing_blake3_bao::concrete::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
};
use concrete_hashing_blake3_bao::settings::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use hashing_port::port::SharedHashingPort;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
use seed_host_port::call::{
    SeedHostConsumerContractPayload, SeedHostContractEntryMode, SeedHostContractRunnerDeps,
    SeedHostContractRunnerParams, SeedHostProducerContractPayload, run_seed_host_consumer_contract,
    run_seed_host_producer_contract,
};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams,
    SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostInput, SeedHostInputConstructorParams, SeedHostInspectArchiveRequest,
    SeedHostInspectArchiveRequestConstructorParams, SeedHostInvocationEnvelope, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOperationPayload, SeedHostPlanParams,
    SeedHostPlanParamsConstructorParams, SeedHostQuotaMode, VoluntaryHoldingPolicy,
};
use seed_host_port::port::{ISeedHostPort, SeedHostPortParams, SeedHostPortPayload};
use seed_host_port::port_substitute::{
    SeedHostPortContractPayload, SeedHostPortContractProfile, SeedHostPortContractRunnerDeps,
    SeedHostPortContractRunnerParams, run_seed_host_port_contract,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::{
    BandwidthLimit, BandwidthLimitConstructorParams, BandwidthLimitMode, IdleCpuLimit,
    IdleCpuLimitConstructorParams, IdleCpuLimitMode, OwnedSeedHostSettingsField,
    OwnedSeedHostSettingsOverrides, build_owned_seed_host_settings,
};

use super::interface::{
    OWNED_SEED_HOST_INNER_CALL_SPAN_NAME, OWNED_SEED_HOST_INVOKE_SPAN_NAME,
    OWNED_SEED_HOST_TELEMETRY_TARGET, OwnedHostEnvironmentState, UpdateEnvironmentStateParams,
    UpdateEnvironmentStatePayload,
};
use super::mock::{
    OwnedSeedHostAdapterConstructorParamsOverrides, OwnedSeedHostContractSubjectFactory,
    OwnedSeedHostContractSubjectFactoryConstructorParams, build_default_digest_secret,
    build_default_store_namespace, build_default_store_timing_policy,
    build_owned_seed_host_adapter,
};
use super::test_invoke::{make_ciphertext_pin_input, make_plan};

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..8_192_usize {
        if let Poll::Ready(val) = future.as_mut().poll(&mut cx) {
            return val;
        }
    }
    panic!("deterministic contract future must complete within 8192 polls");
}

fn build_real_hashing_deps() -> HashingCallDeps {
    let ct_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })
    .expect("ct settings");
    let ct_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(ct_settings),
    })
    .expect("ct declaration");
    let ct_member_decl = ct_decl.member_declaration().clone();
    let ct_port: SharedHashingPort = Arc::new(CtMerkleHashingConcrete::new(
        CtMerkleHashingConcreteConstructorParams {
            settings: ct_settings,
            declaration: ct_decl,
        },
    ));

    let bao_admitted = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )
    .expect("bao settings");
    let bao_built = construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload {
            settings: bao_admitted.settings,
        },
    )
    .expect("bao concrete");

    HashingCallDeps {
        members: BTreeMap::from([
            (
                HashingIdentifier::CtMerkle,
                HashingCallMember {
                    declaration: ct_member_decl,
                    port: ct_port,
                },
            ),
            (HashingIdentifier::Blake3Bao, bao_built.member),
        ]),
    }
}

// Covers: RO-04, RO-05@v2, ST-06, SW-07, BRANCH-INVOKE-POLICY-EVICT-CHALLENGE-OR-ARCHIVE-SUCCESS, BRANCH-INVOKE-SCHEDULE-OR-POWER-PAUSED
// Contract: OwnedSeedHostAdapter emits secret-free tracing spans (outer invoke + child inner port call), setting-named throttle and pause events, and structured ok/err outcome events with disposition/error_kind and zero duration fields.
// Arrange: an OwnedSeedHostAdapter with bounded upload/download bandwidth and idle CPU limits, an InspectArchive Fresh payload, and a PinCustody Fresh payload invoked after switching to battery power.
// Act: arm telemetry-capture on OWNED_SEED_HOST_TELEMETRY_TARGET, invoke InspectArchive on AC power, switch to battery power and invoke PinCustody, disarm, and inspect captured spans and events.
// Assert: outer spans are owned_seed_host_invoke with required identifiers, child spans are owned_seed_host_inner_port_call with parent links, throttle, ok outcome, pause_on_battery setting, and err outcome events exist, and zero duration_* or raw secret bytes appear.
#[test]
fn telemetry_capture_verifies_spans_child_links_throttles_outcome_and_zero_durations() {
    // Arrange
    let settings = build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides {
        upload_bandwidth_limit: Some(
            BandwidthLimit::try_new(BandwidthLimitConstructorParams {
                field: OwnedSeedHostSettingsField::UploadBandwidthLimit,
                mode: BandwidthLimitMode::BoundedBytesPerSec,
                bytes_per_sec: Some(1_048_576),
            })
            .expect("upload limit"),
        ),
        download_bandwidth_limit: Some(
            BandwidthLimit::try_new(BandwidthLimitConstructorParams {
                field: OwnedSeedHostSettingsField::DownloadBandwidthLimit,
                mode: BandwidthLimitMode::BoundedBytesPerSec,
                bytes_per_sec: Some(2_097_152),
            })
            .expect("download limit"),
        ),
        idle_cpu_limit: Some(
            IdleCpuLimit::try_new(IdleCpuLimitConstructorParams {
                mode: IdleCpuLimitMode::BoundedPercent,
                max_percent: Some(25),
            })
            .expect("idle cpu limit"),
        ),
        ..OwnedSeedHostSettingsOverrides::default()
    });
    let adapter = build_owned_seed_host_adapter(OwnedSeedHostAdapterConstructorParamsOverrides {
        settings: Some(settings),
        initial_environment: Some(OwnedHostEnvironmentState {
            on_battery: false,
            metered_network: false,
        }),
        ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
    });
    let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
        mode: SeedHostQuotaMode::Unbounded,
        max_bytes: None,
    })
    .expect("unbounded quota");
    let plan_params = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
        operation: SeedHostOperationKind::InspectArchive,
        object_role: None,
        commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::FieldFrame,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        holding_kind: None,
        voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
        capacity_quota: quota,
        eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
        requested_finality: None,
        admits_crash_repetition: false,
    })
    .expect("inspect plan");
    let input = SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::InspectArchive(
            SeedHostInspectArchiveRequest::try_new(
                SeedHostInspectArchiveRequestConstructorParams {
                    object_role: None,
                    target_root: None,
                    deployment_id: None,
                    holding_kind: None,
                },
            )
            .expect("inspect req"),
        ),
    })
    .expect("inspect input");
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let pin_plan = make_plan(
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(SeedHostHoldingKind::Obligated),
        quota,
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Resumable),
    );
    let (pin_input, _) = make_ciphertext_pin_input(
        0x77_u8,
        4_096,
        SeedHostHoldingKind::Obligated,
        ObjectSeedingDirective::Seed,
        None,
    );
    let pin_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([0x91_u8; 64]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![OWNED_SEED_HOST_TELEMETRY_TARGET.to_owned()],
        max_records: 128,
    });
    let result = poll_ready(adapter.invoke(
        SeedHostPortParams { plan_params },
        SeedHostPortPayload {
            idempotency_key: key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(input),
        },
    ));
    let _ = adapter.update_environment_state(
        UpdateEnvironmentStateParams {
            environment: OwnedHostEnvironmentState {
                on_battery: true,
                metered_network: false,
            },
        },
        UpdateEnvironmentStatePayload {},
    );
    let pause_result = poll_ready(adapter.invoke(
        SeedHostPortParams {
            plan_params: pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: pin_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(pin_input),
        },
    ));
    let capture = guard.finish();

    // Assert
    assert!(result.is_ok());
    assert!(pause_result.is_err());
    let invoke_span = capture
        .spans
        .iter()
        .find(|s| {
            s.name == OWNED_SEED_HOST_INVOKE_SPAN_NAME
                && s.field("operation") == Some("inspect_archive")
        })
        .expect("outer invoke span must be captured");
    assert_eq!(invoke_span.target, OWNED_SEED_HOST_TELEMETRY_TARGET);
    assert_eq!(invoke_span.enter_count, invoke_span.exit_count);
    assert!(invoke_span.field("run_key").is_some());
    assert!(invoke_span.field("stage_id").is_some());
    assert!(invoke_span.field("idempotency_scope").is_some());
    assert_eq!(invoke_span.field("member_id"), Some("owned"));
    assert_eq!(invoke_span.field("operation"), Some("inspect_archive"));
    assert_eq!(invoke_span.field("envelope_kind"), Some("fresh"));

    let child_spans: Vec<_> = capture
        .spans
        .iter()
        .filter(|s| {
            s.name == OWNED_SEED_HOST_INNER_CALL_SPAN_NAME
                && s.parent_span_id == Some(invoke_span.id)
        })
        .collect();
    assert!(!child_spans.is_empty());

    let has_ok_outcome = capture.events.iter().any(|ev| {
        ev.field("outcome") == Some("ok") && ev.field("operation") == Some("inspect_archive")
    });
    assert!(has_ok_outcome);
    let has_pause_setting = capture.events.iter().any(|ev| {
        ev.field("setting") == Some("pause_on_battery")
            && ev.field("pause_reason") == Some("on_battery_power")
    });
    assert!(has_pause_setting);
    let has_err_outcome = capture.events.iter().any(|ev| {
        ev.field("outcome") == Some("err")
            && ev.field("disposition") == Some("pre_effect_failure")
            && ev.field("error_kind") == Some("schedule_or_power_paused")
            && ev.field("recovery_action") == Some("wait_for_schedule_or_power_window")
    });
    assert!(has_err_outcome);

    for setting_name in [
        "upload_bandwidth_limit",
        "download_bandwidth_limit",
        "idle_cpu_limit",
    ] {
        assert!(
            capture
                .events
                .iter()
                .any(|ev| ev.field("setting") == Some(setting_name)),
            "expected throttle event for {setting_name}"
        );
    }

    for span in &capture.spans {
        for (k, v) in &span.fields {
            assert!(!k.contains("duration"));
            assert!(!k.contains("elapsed"));
            assert!(!v.contains("5a5a5a5a"));
        }
    }
    for ev in &capture.events {
        for (k, v) in &ev.fields {
            assert!(!k.contains("duration"));
            assert!(!k.contains("elapsed"));
            assert!(!v.contains("5a5a5a5a"));
        }
    }
}

// Covers: SW-03@v2, SW-05@v2, SW-07, ST-06, PR-05, XA-03@v2, XA-04@v4, XA-10@v3
// Contract: OwnedSeedHostAdapter satisfies run_seed_host_producer_contract, run_seed_host_consumer_contract, and run_seed_host_port_contract across all seven SeedHostPortContractCheck scenarios wired with real concrete-hashing-ct-merkle and concrete-hashing-blake3-bao.
// Arrange: OwnedSeedHostContractSubjectFactory backed by real CtMerkleHashingConcrete and Blake3Bao concrete hashers.
// Act: execute run_seed_host_producer_contract, run_seed_host_consumer_contract, and run_seed_host_port_contract.
// Assert: all three runners return Ok for SeedHostIdentifier::Owned with verified_check_count == 7.
#[test]
fn seed_host_producer_consumer_and_port_contracts_pass_with_real_concrete_hashers() {
    // Arrange
    let factory = Arc::new(OwnedSeedHostContractSubjectFactory::new(
        OwnedSeedHostContractSubjectFactoryConstructorParams {
            settings: build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides {
                pause_on_battery: Some(false),
                pause_on_metered_connection: Some(false),
                ..OwnedSeedHostSettingsOverrides::default()
            }),
            hashing_deps: build_real_hashing_deps(),
            digest_secret: build_default_digest_secret(),
            store_namespace: build_default_store_namespace(),
            store_timing_policy: build_default_store_timing_policy(),
            initial_unix_millis: 1_700_000_000_000_u64,
        },
    ));
    let entry_modes = BTreeSet::from([
        SeedHostContractEntryMode::FamilyCall,
        SeedHostContractEntryMode::DirectPort,
    ]);
    let seed = [0x4D_u8; 32];

    // Act
    let producer_clone = Arc::clone(&factory);
    let producer_harness: seed_host_port::call::SeedHostContractHarnessHandle = producer_clone;
    let producer_report = poll_ready(run_seed_host_producer_contract(
        &SeedHostContractRunnerDeps {
            harness: producer_harness,
        },
        SeedHostContractRunnerParams {
            entry_modes: entry_modes.clone(),
            proptest_cases: 2,
            deterministic_seed: seed,
        },
        SeedHostProducerContractPayload {
            regression_cases: Vec::new(),
        },
    ))
    .expect("producer contract must pass");

    let consumer_clone = Arc::clone(&factory);
    let consumer_harness: seed_host_port::call::SeedHostContractHarnessHandle = consumer_clone;
    let consumer_report = poll_ready(run_seed_host_consumer_contract(
        &SeedHostContractRunnerDeps {
            harness: consumer_harness,
        },
        SeedHostContractRunnerParams {
            entry_modes: entry_modes.clone(),
            proptest_cases: 2,
            deterministic_seed: seed,
        },
        SeedHostConsumerContractPayload {
            regression_cases: Vec::new(),
        },
    ))
    .expect("consumer contract must pass");

    let port_report = poll_ready(run_seed_host_port_contract(
        &SeedHostPortContractRunnerDeps {
            subject_factory: factory,
        },
        SeedHostPortContractRunnerParams {
            entry_modes,
            profile: SeedHostPortContractProfile::DeterministicPackageCheck,
            proptest_cases: 2,
            deterministic_seed: seed,
            initial_unix_millis: 1_700_000_000_000_u64,
        },
        SeedHostPortContractPayload {
            producer_regressions: Vec::new(),
            consumer_regressions: Vec::new(),
        },
    ))
    .expect("port contract must pass across all 7 checks");

    // Assert
    assert_eq!(producer_report.member_id, SeedHostIdentifier::Owned);
    assert!(producer_report.cases_verified > 0);
    assert_eq!(consumer_report.member_id, SeedHostIdentifier::Owned);
    assert!(consumer_report.cases_verified > 0);
    assert_eq!(port_report.member_id, SeedHostIdentifier::Owned);
    assert_eq!(port_report.verified_check_count, 7_u16);
    assert!(port_report.verified_case_count > 0);
}
