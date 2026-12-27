//! Deterministic seeded `proptest` valid and shrinking malformed settings-document generators plus persisted regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::collection::{btree_set, vec};
use proptest::prelude::*;
use seed_host_port::declaration::{
    MIN_BOUNDED_QUOTA_BYTES, ObjectSeedingDirective, SeedHostAuthorityScopeOverrides,
    SeedHostCapacityQuotaOverrides, SeedHostEvictionPolicy, SeedHostHoldingKind,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostQuotaMode, VoluntaryHoldingPolicy,
    build_seed_host_authority_scope, build_seed_host_capacity_quota,
};
use serde_json::{Map, Value, json};

use super::interface::{
    BandwidthLimitMode, IdleCpuLimitMode, MAX_BANDWIDTH_BYTES_PER_SEC, MAX_CALL_DEADLINE_MILLIS,
    MAX_IDLE_CPU_PERCENT, MAX_SCHEDULE_WINDOWS, MAX_SETTINGS_ARRAY_LEN, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_STRING_BYTES, MIN_BANDWIDTH_BYTES_PER_SEC, MIN_CALL_DEADLINE_MILLIS,
    MIN_IDLE_CPU_PERCENT, MINUTES_PER_DAY, OwnedSeedHostSettingsField,
    OwnedSeedHostSettingsSchemaVersion, ScheduleDayOfWeek,
};
use super::mock::{
    BandwidthLimitOverrides, CiphertextStoreRootOverrides, IdleCpuLimitOverrides,
    OwnedSeedHostSettingsDocumentOverrides, SeedingScheduleWindowOverrides, build_bandwidth_limit,
    build_ciphertext_store_root, build_idle_cpu_limit, build_owned_seed_host_settings_document,
    build_seeding_schedule_window,
};

fn arb_bandwidth_limit(field: OwnedSeedHostSettingsField) -> BoxedStrategy<super::BandwidthLimit> {
    prop_oneof![
        Just(build_bandwidth_limit(BandwidthLimitOverrides {
            field: Some(field),
            mode: Some(BandwidthLimitMode::Unlimited),
            bytes_per_sec: Some(None),
        })),
        prop_oneof![
            Just(MIN_BANDWIDTH_BYTES_PER_SEC),
            Just(MAX_BANDWIDTH_BYTES_PER_SEC),
            MIN_BANDWIDTH_BYTES_PER_SEC..=MAX_BANDWIDTH_BYTES_PER_SEC,
        ]
        .prop_map(move |rate| {
            build_bandwidth_limit(BandwidthLimitOverrides {
                field: Some(field),
                mode: Some(BandwidthLimitMode::BoundedBytesPerSec),
                bytes_per_sec: Some(Some(rate)),
            })
        }),
    ]
    .boxed()
}

fn arb_idle_cpu_limit() -> BoxedStrategy<super::IdleCpuLimit> {
    prop_oneof![
        Just(build_idle_cpu_limit(IdleCpuLimitOverrides {
            mode: Some(IdleCpuLimitMode::Unlimited),
            max_percent: Some(None),
        })),
        prop_oneof![
            Just(MIN_IDLE_CPU_PERCENT),
            Just(MAX_IDLE_CPU_PERCENT),
            MIN_IDLE_CPU_PERCENT..=MAX_IDLE_CPU_PERCENT,
        ]
        .prop_map(|pct| {
            build_idle_cpu_limit(IdleCpuLimitOverrides {
                mode: Some(IdleCpuLimitMode::BoundedPercent),
                max_percent: Some(Some(pct)),
            })
        }),
    ]
    .boxed()
}

fn arb_schedule_window() -> BoxedStrategy<super::SeedingScheduleWindow> {
    let day_strategy = prop::sample::select(ScheduleDayOfWeek::ALL.to_vec());
    let range_strategy = (0_u16..MINUTES_PER_DAY).prop_flat_map(|start| {
        let end_min = start.saturating_add(1);
        (Just(start), end_min..=MINUTES_PER_DAY)
    });
    (btree_set(day_strategy, 1..=7), range_strategy)
        .prop_map(|(days, (start_minute_utc, end_minute_utc))| {
            build_seeding_schedule_window(SeedingScheduleWindowOverrides {
                days: Some(days),
                start_minute_utc: Some(start_minute_utc),
                end_minute_utc: Some(end_minute_utc),
            })
        })
        .boxed()
}

fn arb_store_root() -> BoxedStrategy<super::CiphertextStoreRoot> {
    prop::sample::select(vec![
        String::from("/var/lib/chaintorrent/ciphertext"),
        String::from("/srv/seed-host/store_a"),
        String::from("C:/chaintorrent/ciphertext-store"),
        String::from("relative/sub.dir/ciphertext"),
    ])
    .prop_map(|path| build_ciphertext_store_root(CiphertextStoreRootOverrides { path: Some(path) }))
    .boxed()
}

/// Multi-sample deterministic seeded valid settings-document strategy covering every closed identifier variant, declared operational bound, and interior range.
pub fn owned_seed_host_settings_document_strategy() -> BoxedStrategy<Value> {
    let quota_strategy = prop_oneof![
        Just(None),
        Just(Some(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::Unbounded),
                max_bytes: Some(None),
            },
        ))),
        prop_oneof![
            Just(MIN_BOUNDED_QUOTA_BYTES),
            MIN_BOUNDED_QUOTA_BYTES..=10_000_000_000_u64,
        ]
        .prop_map(|bytes| {
            Some(build_seed_host_capacity_quota(
                SeedHostCapacityQuotaOverrides {
                    mode: Some(SeedHostQuotaMode::BoundedBytes),
                    max_bytes: Some(Some(bytes)),
                },
            ))
        }),
    ];
    let eviction_strategy =
        prop::option::of(prop::sample::select(SeedHostEvictionPolicy::ALL.to_vec()));
    let voluntary_strategy =
        prop::option::of(prop::sample::select(VoluntaryHoldingPolicy::ALL.to_vec()));
    let directive_strategy =
        prop::option::of(prop::sample::select(ObjectSeedingDirective::ALL.to_vec()));
    let deadline_strategy = prop::option::of(prop_oneof![
        Just(MIN_CALL_DEADLINE_MILLIS),
        Just(MAX_CALL_DEADLINE_MILLIS),
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
    ]);
    let include_scope_strategy = any::<bool>();

    (
        (
            arb_store_root(),
            include_scope_strategy,
            quota_strategy,
            eviction_strategy,
            voluntary_strategy,
            directive_strategy,
        ),
        (
            prop::option::of(arb_bandwidth_limit(
                OwnedSeedHostSettingsField::UploadBandwidthLimit,
            )),
            prop::option::of(arb_bandwidth_limit(
                OwnedSeedHostSettingsField::DownloadBandwidthLimit,
            )),
            prop::option::of(arb_idle_cpu_limit()),
            prop::option::of(vec(arb_schedule_window(), 0..=4)),
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
            deadline_strategy,
        ),
    )
        .prop_map(
            |(
                (
                    store_root,
                    include_scope,
                    capacity_quota,
                    eviction_policy,
                    voluntary_holding_policy,
                    default_seeding_directive,
                ),
                (
                    upload_bandwidth_limit,
                    download_bandwidth_limit,
                    idle_cpu_limit,
                    schedule_windows,
                    pause_on_battery,
                    pause_on_metered_connection,
                    call_deadline_millis,
                ),
            )| {
                let authority_scope = if include_scope {
                    Some(build_seed_host_authority_scope(
                        SeedHostAuthorityScopeOverrides {
                            admitted_operations: Some(BTreeSet::from(SeedHostOperationKind::ALL)),
                            admitted_object_roles: Some(BTreeSet::from(SeedHostObjectRole::ALL)),
                            admitted_holding_kinds: Some(BTreeSet::from(SeedHostHoldingKind::ALL)),
                            max_capacity_quota: Some(build_seed_host_capacity_quota(
                                SeedHostCapacityQuotaOverrides {
                                    mode: Some(SeedHostQuotaMode::Unbounded),
                                    max_bytes: Some(None),
                                },
                            )),
                            ..SeedHostAuthorityScopeOverrides::default()
                        },
                    ))
                } else {
                    None
                };
                build_owned_seed_host_settings_document(OwnedSeedHostSettingsDocumentOverrides {
                    schema_version: Some(OwnedSeedHostSettingsSchemaVersion::V1),
                    authority_scope: Some(authority_scope),
                    ciphertext_store_root: Some(store_root),
                    capacity_quota: Some(capacity_quota),
                    eviction_policy: Some(eviction_policy),
                    voluntary_holding_policy: Some(voluntary_holding_policy),
                    default_seeding_directive: Some(default_seeding_directive),
                    upload_bandwidth_limit: Some(upload_bandwidth_limit),
                    download_bandwidth_limit: Some(download_bandwidth_limit),
                    idle_cpu_limit: Some(idle_cpu_limit),
                    schedule_windows: Some(schedule_windows),
                    pause_on_battery: Some(pause_on_battery),
                    pause_on_metered_connection: Some(pause_on_metered_connection),
                    call_deadline_millis: Some(call_deadline_millis),
                })
            },
        )
        .boxed()
}

fn build_over_depth_document(extra_depth: usize) -> Value {
    let target_depth = MAX_SETTINGS_JSON_DEPTH
        .saturating_add(1)
        .saturating_add(extra_depth);
    let mut current = Value::Null;
    for _ in 0..target_depth {
        let mut obj = Map::new();
        obj.insert(String::from("n"), current);
        current = Value::Object(obj);
    }
    current
}

fn build_over_node_count_document() -> Value {
    let mut root = Map::new();
    let mut outer = Vec::new();
    let per_chunk = 32_usize;
    let chunks = 10_usize;
    for _ in 0..chunks {
        outer.push(Value::Array(vec![Value::Bool(true); per_chunk]));
    }
    root.insert(String::from("nodes"), Value::Array(outer));
    Value::Object(root)
}

/// Shrinking malformed-settings-document generator emitting depth/node/string/array ceiling violations, unknown keys, wrong types, out-of-bounds limits, invalid schedule ranges, and scope-widening documents.
pub fn malformed_owned_seed_host_settings_document_strategy() -> BoxedStrategy<Value> {
    prop_oneof![
        // Depth ceiling violation
        (0_usize..=4_usize).prop_map(build_over_depth_document),
        // Node count ceiling violation
        Just(build_over_node_count_document()),
        // String byte ceiling violation
        (1_usize..=16_usize).prop_map(|extra| {
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "a".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(extra)),
            })
        }),
        // Array length ceiling violation
        (1_usize..=4_usize).prop_map(|extra| {
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "schedule_windows": vec![Value::Null; MAX_SETTINGS_ARRAY_LEN.saturating_add(extra)],
            })
        }),
        // Non-object root
        prop::sample::select(vec![Value::Null, json!(true), json!(42), json!("v1"), json!([])]),
        // Unknown root key (including ST-08 bypass key)
        prop::sample::select(vec![
            String::from("unknown_flag"),
            String::from("disable_merkle_verification"),
            String::from("quota_mode"),
        ])
        .prop_map(|bad_key| {
            let mut obj = Map::new();
            obj.insert(String::from("schema_version"), json!("v1"));
            obj.insert(String::from("ciphertext_store_root"), json!("/var/lib/chaintorrent/ciphertext"));
            obj.insert(bad_key, json!(true));
            Value::Object(obj)
        }),
        // Missing or wrong schema_version / ciphertext_store_root
        prop::sample::select(vec![
            json!({ "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext" }),
            json!({ "schema_version": "v999", "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext" }),
            json!({ "schema_version": "v1" }),
            json!({ "schema_version": "v1", "ciphertext_store_root": "/var/lib/../escape" }),
            json!({ "schema_version": "v1", "ciphertext_store_root": " leading-space" }),
        ]),
        // Out-of-bounds bandwidth, CPU, or call deadline
        (0_u64..MIN_BANDWIDTH_BYTES_PER_SEC).prop_map(|low_rate| {
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "upload_bandwidth_limit": {
                    "bandwidth_mode": "bounded_bytes_per_sec",
                    "bandwidth_bytes_per_sec": low_rate,
                }
            })
        }),
        (101_u8..=255_u8).prop_map(|high_cpu| {
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "idle_cpu_limit": {
                    "idle_cpu_mode": "bounded_percent",
                    "idle_cpu_max_percent": high_cpu,
                }
            })
        }),
        (0_u64..MIN_CALL_DEADLINE_MILLIS).prop_map(|low_deadline| {
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "call_deadline_millis": low_deadline,
            })
        }),
        // Invalid schedule window range or count
        (0_u16..=MINUTES_PER_DAY).prop_map(|minute| {
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "schedule_windows": [{
                    "schedule_days": ["monday"],
                    "schedule_start_minute_utc": minute,
                    "schedule_end_minute_utc": minute,
                }]
            })
        }),
        Just(json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
            "schedule_windows": vec![json!({
                "schedule_days": ["monday"],
                "schedule_start_minute_utc": 0,
                "schedule_end_minute_utc": 60,
            }); MAX_SCHEDULE_WINDOWS.saturating_add(1)],
        })),
        // Missing required nested fields on all 3 nested-object families
        prop::sample::select(vec![
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "capacity_quota": {}
            }),
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "upload_bandwidth_limit": {}
            }),
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "idle_cpu_limit": {}
            }),
            json!({
                "schema_version": "v1",
                "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
                "schedule_windows": [{ "schedule_start_minute_utc": 0, "schedule_end_minute_utc": 60 }]
            }),
        ]),
    ]
    .boxed()
}

/// Persisted regression fixtures replayed ahead of seeded samples in unit tests and fuzz targets.
#[must_use]
pub fn owned_seed_host_settings_regression_fixtures() -> Vec<Value> {
    vec![
        build_over_depth_document(0),
        build_over_node_count_document(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
            "authority_scope": {
                "admitted_operations": ["pin_custody", "pin_custody"],
                "admitted_object_roles": ["ciphertext"],
                "admitted_holding_kinds": ["obligated"],
                "max_capacity_quota": { "quota_mode": "unbounded" }
            }
        }),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
            "schedule_windows": [{
                "schedule_days": ["monday", "monday"],
                "schedule_start_minute_utc": 0,
                "schedule_end_minute_utc": 60
            }]
        }),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
            "idle_cpu_limit": {
                "idle_cpu_mode": "bounded_percent",
                "idle_cpu_max_percent": 256
            }
        }),
    ]
}
