//! Deterministic seeded `proptest` valid and shrinking malformed settings JSON generators and fuzz seed corpus builder for [`super`].

#![allow(clippy::expect_used)]

use discovery_port::declaration::{
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    DEFAULT_BOOTSTRAP_ENDPOINTS, DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_QUERY_FAN_OUT,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_UDP_BIND_PORT, DhtDiscoverySettingField, DhtDiscoverySettingsSchemaVersion,
    DhtUdpBindScope, MAX_BOOTSTRAP_NODES, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS,
    MAX_MAX_RETRY_ATTEMPTS, MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS,
    MAX_SETTINGS_STRING_BYTES, MAX_UDP_BIND_PORT, MAX_UDP_DATAGRAM_BYTES, MIN_BOOTSTRAP_NODES,
    MIN_CALL_DEADLINE_MILLIS, MIN_EXPLICIT_UDP_BIND_PORT, MIN_MAX_CONCURRENT_LOOKUPS,
    MIN_MAX_RETRY_ATTEMPTS, MIN_QUERY_FAN_OUT, MIN_RETRY_BACKOFF_CEILING_MILLIS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_UDP_DATAGRAM_BYTES,
};
use super::mock::persisted_dht_discovery_settings_regression_cases;

const PERSISTED_REGRESSION_DIRECTORY: &str = "proptest-regressions";
const FUZZ_CORPUS_SEED: u64 = 0xD470_5E77_F022_0029;
const FUZZ_CORPUS_GENERATED_SAMPLES: usize = 16;

/// Returns the `proptest` runner configuration enabling persisted regression-fixture replay before new seeded cases.
#[must_use]
pub fn settings_proptest_config(source_file: &'static str) -> Config {
    Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            PERSISTED_REGRESSION_DIRECTORY,
        ))),
        source_file: Some(source_file),
        ..Config::default()
    }
}

fn arb_valid_bootstrap_endpoint() -> BoxedStrategy<String> {
    let dns_endpoint = ("[a-z]{2,8}", "[a-z]{2,5}", 1_u16..=65_535_u16)
        .prop_map(|(sub, tld, port)| format!("{sub}.dht.{tld}:{port}"));
    let ipv4_endpoint = (1_u8..=223_u8, 0_u8..=255_u8, 1_u16..=65_535_u16)
        .prop_map(|(a, b, port)| format!("{a}.0.2.{b}:{port}"));
    let ipv6_endpoint = (1_u16..=65_535_u16).prop_map(|port| format!("[2001:db8::1]:{port}"));
    prop_oneof![
        Just(DEFAULT_BOOTSTRAP_ENDPOINTS[0].to_owned()),
        Just(DEFAULT_BOOTSTRAP_ENDPOINTS[1].to_owned()),
        dns_endpoint,
        ipv4_endpoint,
        ipv6_endpoint,
    ]
    .boxed()
}

fn arb_valid_udp_bind_port() -> BoxedStrategy<Option<u16>> {
    prop_oneof![
        Just(None),
        Just(Some(DEFAULT_UDP_BIND_PORT)),
        Just(Some(MIN_EXPLICIT_UDP_BIND_PORT)),
        Just(Some(MAX_UDP_BIND_PORT)),
        (MIN_EXPLICIT_UDP_BIND_PORT..=MAX_UDP_BIND_PORT).prop_map(Some),
    ]
    .boxed()
}

fn arb_valid_backoff_pair() -> BoxedStrategy<(Option<u64>, Option<u64>)> {
    let explicit_pair = (MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
        .prop_flat_map(|initial| {
            let min_ceiling = initial.max(MIN_RETRY_BACKOFF_CEILING_MILLIS);
            (min_ceiling..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
                .prop_map(move |ceiling| (Some(initial), Some(ceiling)))
        });
    prop_oneof![
        Just((None, None)),
        Just((Some(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS), None)),
        Just((None, Some(DEFAULT_RETRY_BACKOFF_CEILING_MILLIS))),
        explicit_pair,
    ]
    .boxed()
}

/// Deterministic seeded `proptest` generator emitting valid untrusted [`serde_json::Value`] settings documents across omitted defaults and explicit in-bounds values.
pub fn arb_valid_dht_discovery_settings_json() -> BoxedStrategy<serde_json::Value> {
    let head = (
        proptest::option::of(Just(DhtDiscoverySettingsSchemaVersion::V1.name())),
        proptest::option::of(collection::vec(
            arb_valid_bootstrap_endpoint(),
            MIN_BOOTSTRAP_NODES..=MAX_BOOTSTRAP_NODES,
        )),
        proptest::option::of(MIN_QUERY_FAN_OUT..=MAX_QUERY_FAN_OUT),
        proptest::option::of(MIN_MAX_CONCURRENT_LOOKUPS..=MAX_MAX_CONCURRENT_LOOKUPS),
        proptest::option::of(MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT),
        proptest::option::of(sample::select(DhtUdpBindScope::ALL.to_vec())),
    );
    let tail = (
        arb_valid_udp_bind_port(),
        proptest::option::of(MIN_UDP_DATAGRAM_BYTES..=MAX_UDP_DATAGRAM_BYTES),
        proptest::option::of(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS),
        arb_valid_backoff_pair(),
        proptest::option::of(MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS),
    );
    (head, tail)
        .prop_map(
            |(
                (version, nodes, fan_out, lookups, candidates, bind_scope),
                (bind_port, datagram, deadline, (initial_backoff, ceiling_backoff), retries),
            )| {
                let mut map = serde_json::Map::new();
                if let Some(v) = version {
                    map.insert(
                        DhtDiscoverySettingField::SchemaVersion.name().to_owned(),
                        serde_json::Value::String(v.to_owned()),
                    );
                }
                if let Some(list) = nodes {
                    map.insert(
                        DhtDiscoverySettingField::BootstrapNodes.name().to_owned(),
                        serde_json::Value::Array(
                            list.into_iter().map(serde_json::Value::String).collect(),
                        ),
                    );
                }
                if let Some(val) = fan_out {
                    map.insert(
                        DhtDiscoverySettingField::QueryFanOut.name().to_owned(),
                        serde_json::Value::Number(u64::from(val).into()),
                    );
                }
                if let Some(val) = lookups {
                    map.insert(
                        DhtDiscoverySettingField::MaxConcurrentLookups
                            .name()
                            .to_owned(),
                        serde_json::Value::Number(u64::from(val).into()),
                    );
                }
                if let Some(val) = candidates {
                    map.insert(
                        DhtDiscoverySettingField::MaxCandidatesPerQuery
                            .name()
                            .to_owned(),
                        serde_json::Value::Number(val.into()),
                    );
                }
                if let Some(scope) = bind_scope {
                    map.insert(
                        DhtDiscoverySettingField::UdpBindScope.name().to_owned(),
                        serde_json::Value::String(scope.name().to_owned()),
                    );
                }
                if let Some(port) = bind_port {
                    map.insert(
                        DhtDiscoverySettingField::UdpBindPort.name().to_owned(),
                        serde_json::Value::Number(u64::from(port).into()),
                    );
                }
                if let Some(bytes) = datagram {
                    map.insert(
                        DhtDiscoverySettingField::MaxUdpDatagramBytes
                            .name()
                            .to_owned(),
                        serde_json::Value::Number(u64::from(bytes).into()),
                    );
                }
                if let Some(ms) = deadline {
                    map.insert(
                        DhtDiscoverySettingField::CallDeadlineMillis
                            .name()
                            .to_owned(),
                        serde_json::Value::Number(ms.into()),
                    );
                }
                if let Some(ms) = initial_backoff {
                    map.insert(
                        DhtDiscoverySettingField::RetryInitialBackoffMillis
                            .name()
                            .to_owned(),
                        serde_json::Value::Number(ms.into()),
                    );
                }
                if let Some(ms) = ceiling_backoff {
                    map.insert(
                        DhtDiscoverySettingField::RetryBackoffCeilingMillis
                            .name()
                            .to_owned(),
                        serde_json::Value::Number(ms.into()),
                    );
                }
                if let Some(attempts) = retries {
                    map.insert(
                        DhtDiscoverySettingField::MaxRetryAttempts.name().to_owned(),
                        serde_json::Value::Number(u64::from(attempts).into()),
                    );
                }
                serde_json::Value::Object(map)
            },
        )
        .boxed()
}

fn arb_malformed_document_envelope() -> BoxedStrategy<serde_json::Value> {
    let oversized = (0_usize..=32_usize).prop_map(|extra| {
        let padding = "x".repeat(MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(extra));
        serde_json::json!({ "schema_version": padding })
    });
    let non_object = prop_oneof![
        Just(serde_json::Value::Null),
        Just(serde_json::Value::Bool(false)),
        Just(serde_json::Value::Number(7_u64.into())),
        Just(serde_json::Value::String("not-an-object".to_owned())),
        Just(serde_json::json!(["v1"])),
    ];
    let too_many_keys = (1_usize..=4_usize).prop_map(|extra| {
        let mut map = serde_json::Map::new();
        let total = MAX_SETTINGS_DOCUMENT_KEYS.saturating_add(extra);
        for idx in 0..total {
            map.insert(format!("k_{idx:02}"), serde_json::json!(idx));
        }
        serde_json::Value::Object(map)
    });
    let unknown_key = prop_oneof![
        Just("unknown_key".to_owned()),
        Just("SCHEMA_VERSION".to_owned()),
        "[a-z]{3,6}_unknown".prop_map(|key| key),
    ]
    .prop_map(|key| {
        let mut map = serde_json::Map::new();
        map.insert(key, serde_json::json!(1));
        serde_json::Value::Object(map)
    });
    prop_oneof![oversized, non_object, too_many_keys, unknown_key].boxed()
}

fn arb_malformed_field_types_and_identifiers() -> BoxedStrategy<serde_json::Value> {
    let oversized_str = "z".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(1));
    prop_oneof![
        Just(serde_json::json!({ "schema_version": 1 })),
        Just(serde_json::json!({ "schema_version": oversized_str.clone() })),
        Just(serde_json::json!({ "schema_version": "v2" })),
        Just(serde_json::json!({ "udp_bind_scope": true })),
        Just(serde_json::json!({ "udp_bind_scope": oversized_str })),
        Just(serde_json::json!({ "udp_bind_scope": "all_interfaces" })),
        Just(serde_json::json!({ "bootstrap_nodes": "router.bittorrent.com:6881" })),
        Just(serde_json::json!({ "bootstrap_nodes": [6881] })),
        Just(serde_json::json!({ "query_fan_out": "3" })),
        Just(serde_json::json!({ "max_concurrent_lookups": -1 })),
        Just(serde_json::json!({ "max_candidates_per_query": 1.5 })),
        Just(serde_json::json!({ "udp_bind_port": "6881" })),
        Just(serde_json::json!({ "max_udp_datagram_bytes": false })),
        Just(serde_json::json!({ "call_deadline_millis": -100 })),
        Just(serde_json::json!({ "retry_initial_backoff_millis": "250" })),
        Just(serde_json::json!({ "retry_backoff_ceiling_millis": null })),
        Just(serde_json::json!({ "max_retry_attempts": -1 })),
    ]
    .boxed()
}

fn arb_malformed_bootstrap_nodes() -> BoxedStrategy<serde_json::Value> {
    let too_many = (1_usize..=4_usize).prop_map(|extra| {
        let count = MAX_BOOTSTRAP_NODES.saturating_add(extra);
        let list: Vec<String> = (0..count)
            .map(|idx| format!("n{idx}.dht.example:6881"))
            .collect();
        serde_json::json!({ "bootstrap_nodes": list })
    });
    let oversized_endpoint = format!("{}:6881", "a".repeat(MAX_SETTINGS_STRING_BYTES));
    let invalid_endpoint = prop_oneof![
        Just(String::new()),
        Just(oversized_endpoint),
        Just("router.bittorrent.com".to_owned()),
        Just("router.bittorrent.com:0".to_owned()),
        Just("router.bittorrent.com:70000".to_owned()),
        Just("router.bittorrent.com:+6881".to_owned()),
        Just(":6881".to_owned()),
        Just("2001:db8::1:6881".to_owned()),
        Just("[2001:db8::1:6881".to_owned()),
        Just("[not-ipv6]:6881".to_owned()),
        Just("user@router.bittorrent.com:6881".to_owned()),
        Just("router.bittorrent.com/path:6881".to_owned()),
        Just("router bittorrent:6881".to_owned()),
        Just("router\n.com:6881".to_owned()),
    ]
    .prop_map(|endpoint| serde_json::json!({ "bootstrap_nodes": [endpoint] }));
    prop_oneof![
        Just(serde_json::json!({ "bootstrap_nodes": [] })),
        too_many,
        invalid_endpoint,
    ]
    .boxed()
}

fn arb_malformed_operational_bounds() -> BoxedStrategy<serde_json::Value> {
    let bad_fan_out = prop_oneof![
        Just(0_u64),
        (u64::from(MAX_QUERY_FAN_OUT).saturating_add(1)..=64_u64),
    ]
    .prop_map(|val| serde_json::json!({ "query_fan_out": val }));
    let bad_lookups = prop_oneof![
        Just(0_u64),
        (u64::from(MAX_MAX_CONCURRENT_LOOKUPS).saturating_add(1)..=128_u64),
    ]
    .prop_map(|val| serde_json::json!({ "max_concurrent_lookups": val }));
    let max_candidates_u64 = u64::try_from(MAX_CANDIDATES_PER_SOURCE_LIMIT)
        .expect("MAX_CANDIDATES_PER_SOURCE_LIMIT fits in u64");
    let bad_candidates = prop_oneof![
        Just(0_u64),
        (max_candidates_u64.saturating_add(1)..=1_024_u64),
    ]
    .prop_map(|val| serde_json::json!({ "max_candidates_per_query": val }));
    let bad_port = prop_oneof![
        (1_u64..u64::from(MIN_EXPLICIT_UDP_BIND_PORT)),
        (u64::from(MAX_UDP_BIND_PORT).saturating_add(1)..=70_000_u64),
    ]
    .prop_map(|val| serde_json::json!({ "udp_bind_port": val }));
    let bad_datagram = prop_oneof![
        (0_u64..u64::from(MIN_UDP_DATAGRAM_BYTES)),
        (u64::from(MAX_UDP_DATAGRAM_BYTES).saturating_add(1)..=8_192_u64),
    ]
    .prop_map(|val| serde_json::json!({ "max_udp_datagram_bytes": val }));
    let bad_deadline = prop_oneof![
        (0_u64..MIN_CALL_DEADLINE_MILLIS),
        (MAX_CALL_DEADLINE_MILLIS.saturating_add(1)..=120_000_u64),
    ]
    .prop_map(|val| serde_json::json!({ "call_deadline_millis": val }));
    let bad_initial = prop_oneof![
        (0_u64..MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        (MAX_RETRY_INITIAL_BACKOFF_MILLIS.saturating_add(1)..=30_000_u64),
    ]
    .prop_map(|val| serde_json::json!({ "retry_initial_backoff_millis": val }));
    let bad_ceiling = prop_oneof![
        (0_u64..MIN_RETRY_BACKOFF_CEILING_MILLIS),
        (MAX_RETRY_BACKOFF_CEILING_MILLIS.saturating_add(1)..=120_000_u64),
    ]
    .prop_map(|val| serde_json::json!({ "retry_backoff_ceiling_millis": val }));
    let bad_retries = (u64::from(MAX_MAX_RETRY_ATTEMPTS).saturating_add(1)..=64_u64)
        .prop_map(|val| serde_json::json!({ "max_retry_attempts": val }));
    let inverted_backoff = (MIN_RETRY_BACKOFF_CEILING_MILLIS.saturating_add(1)
        ..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
        .prop_flat_map(|initial| {
            (MIN_RETRY_BACKOFF_CEILING_MILLIS..initial).prop_map(move |ceiling| {
                serde_json::json!({
                    "retry_initial_backoff_millis": initial,
                    "retry_backoff_ceiling_millis": ceiling,
                    "query_fan_out": DEFAULT_QUERY_FAN_OUT,
                    "max_candidates_per_query": DEFAULT_MAX_CANDIDATES_PER_QUERY,
                })
            })
        });
    prop_oneof![
        bad_fan_out,
        bad_lookups,
        bad_candidates,
        bad_port,
        bad_datagram,
        bad_deadline,
        bad_initial,
        bad_ceiling,
        bad_retries,
        inverted_backoff,
    ]
    .boxed()
}

/// Shrinking malformed-settings `proptest` generator covering every refusal arm of [`super::admit_dht_discovery_settings`].
pub fn arb_malformed_dht_discovery_settings_json() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        arb_malformed_document_envelope(),
        arb_malformed_field_types_and_identifiers(),
        arb_malformed_bootstrap_nodes(),
        arb_malformed_operational_bounds(),
    ]
    .boxed()
}

/// Deterministic fuzz seed corpus entry pairing a label, expected validity flag, and raw UTF-8 JSON bytes for `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtDiscoverySettingsFuzzSeedEntry {
    /// Descriptive label for the seed entry.
    pub label: &'static str,
    /// `true` when `raw_bytes` encodes a valid settings document; `false` when malformed.
    pub expected_valid: bool,
    /// Raw UTF-8 serialized JSON payload bytes.
    pub raw_bytes: Vec<u8>,
}

/// Deterministic fuzz seed corpus consumed by `fuzz/fuzz_targets/settings.rs`.
pub type DhtDiscoverySettingsFuzzSeedCorpus = Vec<DhtDiscoverySettingsFuzzSeedEntry>;

fn seeded_runner(seed: u64) -> TestRunner {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = seed.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0xA5, 0x5A, 0xC3, 0x3C, s0, s3, s5, s7,
    ];
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    TestRunner::new_with_rng(settings_proptest_config(file!()), rng)
}

/// Builds the deterministic seed corpus seeding `fuzz/fuzz_targets/settings.rs` from persisted regression fixtures, [`arb_valid_dht_discovery_settings_json`], and [`arb_malformed_dht_discovery_settings_json`].
#[must_use]
pub fn build_dht_discovery_settings_fuzz_seed_corpus() -> DhtDiscoverySettingsFuzzSeedCorpus {
    let mut corpus = Vec::new();
    for case in persisted_dht_discovery_settings_regression_cases() {
        corpus.push(DhtDiscoverySettingsFuzzSeedEntry {
            label: case.label,
            expected_valid: case.expected_valid,
            raw_bytes: serde_json::to_vec(&case.payload)
                .expect("persisted regression DHT settings JSON serializes"),
        });
    }

    let mut runner = seeded_runner(FUZZ_CORPUS_SEED);
    let valid_strategy = arb_valid_dht_discovery_settings_json();
    let malformed_strategy = arb_malformed_dht_discovery_settings_json();
    for _ in 0..FUZZ_CORPUS_GENERATED_SAMPLES {
        let valid_doc = valid_strategy
            .new_tree(&mut runner)
            .expect("valid DHT settings JSON strategy yields a value tree")
            .current();
        corpus.push(DhtDiscoverySettingsFuzzSeedEntry {
            label: "seeded-valid-dht-settings-json",
            expected_valid: true,
            raw_bytes: serde_json::to_vec(&valid_doc).expect("valid DHT settings JSON serializes"),
        });
        let malformed_doc = malformed_strategy
            .new_tree(&mut runner)
            .expect("malformed DHT settings JSON strategy yields a value tree")
            .current();
        corpus.push(DhtDiscoverySettingsFuzzSeedEntry {
            label: "seeded-malformed-dht-settings-json",
            expected_valid: false,
            raw_bytes: serde_json::to_vec(&malformed_doc)
                .expect("malformed DHT settings JSON serializes"),
        });
    }

    corpus
}
