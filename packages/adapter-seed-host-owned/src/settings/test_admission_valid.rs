//! Unit and deterministic property tests for policy, operational limits, valid admission, and regression/seeded corpora in [`super`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostDeclarationError, SeedHostDomain, SeedHostEvictionPolicy,
    VoluntaryHoldingPolicy,
};
use serde_json::json;

use super::{
    AdmitOwnedSeedHostSettingsDepsOverrides, AdmitOwnedSeedHostSettingsFn,
    AdmitOwnedSeedHostSettingsParamsOverrides, BandwidthLimitMode, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_PAUSE_ON_BATTERY, DEFAULT_PAUSE_ON_METERED_CONNECTION, IdleCpuLimitMode,
    MAX_CALL_DEADLINE_MILLIS, MAX_IDLE_CPU_PERCENT, MAX_SCHEDULE_WINDOWS,
    MIN_BANDWIDTH_BYTES_PER_SEC, MIN_CALL_DEADLINE_MILLIS, MIN_IDLE_CPU_PERCENT, MINUTES_PER_DAY,
    OwnedSeedHostSettingsDomain, OwnedSeedHostSettingsError, OwnedSeedHostSettingsField,
    OwnedSeedHostSettingsSchemaVersion, ScheduleDayOfWeek, admit_owned_seed_host_settings,
    build_admit_owned_seed_host_settings_deps, build_admit_owned_seed_host_settings_params,
    malformed_owned_seed_host_settings_document_strategy,
    owned_seed_host_settings_document_strategy, owned_seed_host_settings_regression_fixtures,
};

/// Covers: SW-05@v2, ST-06, RO-07, BRANCH-INTAKE-POLICY-OR-DIRECTIVE-REFUSED, BRANCH-INTAKE-BANDWIDTH-OR-CPU-REFUSED, BRANCH-INTAKE-SCHEDULE-OR-PAUSE-REFUSED, BRANCH-INTAKE-CALL-DEADLINE-REFUSED
/// Contract: admit_owned_seed_host_settings refuses malformed policy/directive fields, bandwidth/CPU objects (including missing required nested mode fields), schedule windows (including missing required nested fields, duplicate days, count overflow), pause flags, and out-of-bounds call deadlines.
/// Arrange: documents targeting each policy, bandwidth, CPU, schedule, pause, and call-deadline refusal branch.
/// Act: pass each document to admit_owned_seed_host_settings.
/// Assert: each returns its exact OwnedSeedHostSettingsError variant.
#[test]
fn intake_refuses_invalid_policy_bandwidth_cpu_schedule_pause_and_deadline() {
    // Arrange
    let deps =
        build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
    let params = build_admit_owned_seed_host_settings_params(
        AdmitOwnedSeedHostSettingsParamsOverrides::default(),
    );

    // Act
    let bad_eviction = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "eviction_policy": "evict_obligated"
        }),
    );
    let bad_directive_type = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "default_seeding_directive": false
        }),
    );
    let missing_bw_mode = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "upload_bandwidth_limit": { "bandwidth_bytes_per_sec": 2048 }
        }),
    );
    let unknown_bw_mode = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "download_bandwidth_limit": { "bandwidth_mode": "turbo" }
        }),
    );
    let missing_cpu_mode = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "idle_cpu_limit": { "idle_cpu_max_percent": 50 }
        }),
    );
    let cpu_over_max = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "idle_cpu_limit": { "idle_cpu_mode": "bounded_percent", "idle_cpu_max_percent": 150 }
        }),
    );
    let missing_sched_days = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "schedule_windows": [{
                "schedule_start_minute_utc": 0,
                "schedule_end_minute_utc": 60
            }]
        }),
    );
    let dup_sched_day = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "schedule_windows": [{
                "schedule_days": ["friday", "friday"],
                "schedule_start_minute_utc": 0,
                "schedule_end_minute_utc": 60
            }]
        }),
    );
    let too_many_windows = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "schedule_windows": vec![json!({
                "schedule_days": ["monday"],
                "schedule_start_minute_utc": 0,
                "schedule_end_minute_utc": 60
            }); MAX_SCHEDULE_WINDOWS + 1]
        }),
    );
    let bad_pause = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "pause_on_battery": "yes"
        }),
    );
    let bad_deadline_type = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "call_deadline_millis": "30000"
        }),
    );
    let deadline_too_low = admit_owned_seed_host_settings(
        &deps,
        params,
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "call_deadline_millis": MIN_CALL_DEADLINE_MILLIS - 1
        }),
    );

    // Assert
    assert_eq!(
        bad_eviction,
        Err(OwnedSeedHostSettingsError::Declaration(
            SeedHostDeclarationError::UnknownIdentifierName {
                domain: SeedHostDomain::EvictionPolicy,
                unrecognized_name: String::from("evict_obligated"),
            }
        ))
    );
    assert_eq!(
        bad_directive_type,
        Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::DefaultSeedingDirective,
        })
    );
    assert_eq!(
        missing_bw_mode,
        Err(OwnedSeedHostSettingsError::MissingRequiredField {
            field: OwnedSeedHostSettingsField::BandwidthMode,
        })
    );
    assert_eq!(
        unknown_bw_mode,
        Err(OwnedSeedHostSettingsError::UnknownIdentifierName {
            domain: OwnedSeedHostSettingsDomain::BandwidthLimitMode,
            unrecognized_name: String::from("turbo"),
        })
    );
    assert_eq!(
        missing_cpu_mode,
        Err(OwnedSeedHostSettingsError::MissingRequiredField {
            field: OwnedSeedHostSettingsField::IdleCpuMode,
        })
    );
    assert_eq!(
        cpu_over_max,
        Err(OwnedSeedHostSettingsError::IdleCpuPercentOutOfBounds {
            actual_percent: Some(150),
            min_percent: MIN_IDLE_CPU_PERCENT,
            max_percent: MAX_IDLE_CPU_PERCENT,
        })
    );
    assert_eq!(
        missing_sched_days,
        Err(OwnedSeedHostSettingsError::MissingRequiredField {
            field: OwnedSeedHostSettingsField::ScheduleDays,
        })
    );
    assert_eq!(
        dup_sched_day,
        Err(OwnedSeedHostSettingsError::DuplicateScheduleWindowDay {
            day: ScheduleDayOfWeek::Friday,
        })
    );
    assert_eq!(
        too_many_windows,
        Err(
            OwnedSeedHostSettingsError::ScheduleWindowCountExceedsMaximum {
                actual_count: MAX_SCHEDULE_WINDOWS + 1,
                max_count: MAX_SCHEDULE_WINDOWS,
            }
        )
    );
    assert_eq!(
        bad_pause,
        Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::PauseOnBattery,
        })
    );
    assert_eq!(
        bad_deadline_type,
        Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::CallDeadlineMillis,
        })
    );
    assert_eq!(
        deadline_too_low,
        Err(OwnedSeedHostSettingsError::CallDeadlineOutOfBounds {
            actual_millis: MIN_CALL_DEADLINE_MILLIS - 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
} // intake_refuses_invalid_policy_bandwidth_cpu_schedule_pause_and_deadline

/// Covers: XA-01, SW-05@v2, ST-06, RO-07, BRANCH-INTAKE-ADMIT-VALID-SETTINGS
/// Contract: admit_owned_seed_host_settings matches AdmitOwnedSeedHostSettingsFn, admits minimal documents with declared defaults, admits fully specified narrowed-scope documents, replays persisted regression fixtures, and passes seeded valid/malformed proptest samples.
/// Arrange: a minimal document, a fully populated narrowed-scope document, persisted regression fixtures, and deterministic ChaCha TestRunner over valid and malformed strategies.
/// Act: admit both explicit documents, replay regression fixtures, and sample 32 valid and 32 malformed documents.
/// Assert: explicit documents match expected field values, all regression fixtures and malformed samples return Err, and all valid samples return Ok.
#[test]
fn intake_admits_valid_documents_and_replays_regression_and_seeded_corpora() {
    // Arrange
    let admit_fn: AdmitOwnedSeedHostSettingsFn = admit_owned_seed_host_settings;
    let deps =
        build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
    let params = build_admit_owned_seed_host_settings_params(
        AdmitOwnedSeedHostSettingsParamsOverrides::default(),
    );

    let minimal = json!({
        "schema_version": "v1",
        "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext"
    });
    let full = json!({
        "schema_version": "v1",
        "ciphertext_store_root": "/srv/chaintorrent/ciphertext",
        "authority_scope": {
            "admitted_operations": ["pin_custody", "inspect_archive"],
            "admitted_object_roles": ["ciphertext"],
            "admitted_holding_kinds": ["obligated"],
            "max_capacity_quota": { "quota_mode": "bounded_bytes", "quota_max_bytes": 100000 }
        },
        "capacity_quota": { "quota_mode": "bounded_bytes", "quota_max_bytes": 50000 },
        "eviction_policy": "refuse_over_quota",
        "voluntary_holding_policy": "keep_nothing_beyond_obligation",
        "default_seeding_directive": "do_not_seed",
        "upload_bandwidth_limit": {
            "bandwidth_mode": "bounded_bytes_per_sec",
            "bandwidth_bytes_per_sec": MIN_BANDWIDTH_BYTES_PER_SEC
        },
        "download_bandwidth_limit": { "bandwidth_mode": "unlimited" },
        "idle_cpu_limit": {
            "idle_cpu_mode": "bounded_percent",
            "idle_cpu_max_percent": 40
        },
        "schedule_windows": [{
            "schedule_days": ["saturday", "sunday"],
            "schedule_start_minute_utc": 0,
            "schedule_end_minute_utc": MINUTES_PER_DAY
        }],
        "pause_on_battery": false,
        "pause_on_metered_connection": false,
        "call_deadline_millis": 15000
    });

    // Act
    let admitted_minimal = admit_fn(&deps, params.clone(), minimal)
        .expect("minimal v1 document is valid under unbounded holder scope");
    let admitted_full =
        admit_fn(&deps, params.clone(), full).expect("full narrowed-scope v1 document is valid");

    // Assert
    assert_eq!(
        admitted_minimal.schema_version(),
        OwnedSeedHostSettingsSchemaVersion::V1
    );
    assert_eq!(
        admitted_minimal.eviction_policy(),
        SeedHostEvictionPolicy::EvictVoluntaryLru
    );
    assert_eq!(
        admitted_minimal.voluntary_holding_policy(),
        VoluntaryHoldingPolicy::OwnClosure
    );
    assert_eq!(
        admitted_minimal.default_seeding_directive(),
        ObjectSeedingDirective::Seed
    );
    assert_eq!(
        admitted_minimal.pause_on_battery(),
        DEFAULT_PAUSE_ON_BATTERY
    );
    assert_eq!(
        admitted_minimal.pause_on_metered_connection(),
        DEFAULT_PAUSE_ON_METERED_CONNECTION
    );
    assert_eq!(
        admitted_minimal.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );

    assert_eq!(admitted_full.capacity_quota().max_bytes(), Some(50_000));
    assert_eq!(
        admitted_full.eviction_policy(),
        SeedHostEvictionPolicy::RefuseOverQuota
    );
    assert_eq!(
        admitted_full.voluntary_holding_policy(),
        VoluntaryHoldingPolicy::NothingBeyondObligation
    );
    assert_eq!(
        admitted_full.default_seeding_directive(),
        ObjectSeedingDirective::DoNotSeed
    );
    assert_eq!(
        admitted_full.upload_bandwidth_limit().bytes_per_sec(),
        Some(MIN_BANDWIDTH_BYTES_PER_SEC)
    );
    assert_eq!(
        admitted_full.download_bandwidth_limit().mode(),
        BandwidthLimitMode::Unlimited
    );
    assert_eq!(
        (
            admitted_full.idle_cpu_limit().mode(),
            admitted_full.idle_cpu_limit().max_percent(),
        ),
        (IdleCpuLimitMode::BoundedPercent, Some(40))
    );
    assert_eq!(admitted_full.schedule_windows().len(), 1);
    assert!(!admitted_full.pause_on_battery());
    assert!(!admitted_full.pause_on_metered_connection());
    assert_eq!(admitted_full.call_deadline_millis(), 15_000);

    for fixture in owned_seed_host_settings_regression_fixtures() {
        assert!(admit_fn(&deps, params.clone(), fixture).is_err());
    }

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 32,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5A_u8; 32]),
    );
    let valid_strategy = owned_seed_host_settings_document_strategy();
    let malformed_strategy = malformed_owned_seed_host_settings_document_strategy();
    for _ in 0..32 {
        let valid_doc = valid_strategy
            .new_tree(&mut runner)
            .expect("valid strategy generates tree")
            .current();
        assert!(admit_fn(&deps, params.clone(), valid_doc).is_ok());

        let malformed_doc = malformed_strategy
            .new_tree(&mut runner)
            .expect("malformed strategy generates tree")
            .current();
        assert!(admit_fn(&deps, params.clone(), malformed_doc).is_err());
    }
} // intake_admits_valid_documents_and_replays_regression_and_seeded_corpora
