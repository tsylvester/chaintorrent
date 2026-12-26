//! Unit tests covering every admission and refusal branch of [`super::admit_dht_discovery_settings`].

use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

use super::{
    AdmitDhtDiscoverySettingsDepsOverrides, AdmitDhtDiscoverySettingsParamsOverrides,
    DhtDiscoverySettingField, DhtDiscoverySettings, DhtDiscoverySettingsRefusal, DhtUdpBindScope,
    MAX_BOOTSTRAP_NODES, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS,
    MAX_MAX_RETRY_ATTEMPTS, MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS,
    MAX_SETTINGS_STRING_BYTES, MAX_UDP_BIND_PORT, MAX_UDP_DATAGRAM_BYTES, MIN_CALL_DEADLINE_MILLIS,
    MIN_EXPLICIT_UDP_BIND_PORT, MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_QUERY_FAN_OUT, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_UDP_DATAGRAM_BYTES, admit_dht_discovery_settings, build_admit_dht_discovery_settings_deps,
    build_admit_dht_discovery_settings_params,
};

// Covers: XA-01, BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE, BRANCH-ADMIT-SETTINGS-NOT-OBJECT, BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY
// Contract: admit_dht_discovery_settings enforces document byte-size, JSON object shape, key-count ceiling, and deterministic unknown-key refusal before field admission.
// Arrange: builder deps/params, an oversized JSON document, a non-object JSON array, a 17-key JSON object, and an object with two unknown keys.
// Act:     invoke admit_dht_discovery_settings on all four malformed documents.
// Assert:  each call returns its exact DocumentExceedsSizeLimit, DocumentNotObject, TooManyDocumentKeys, or deterministic lexicographically first UnknownSettingKey refusal.
#[test]
fn admit_settings_enforces_pre_admission_document_guards() {
    // Arrange
    let deps =
        build_admit_dht_discovery_settings_deps(AdmitDhtDiscoverySettingsDepsOverrides::default());
    let params = build_admit_dht_discovery_settings_params(
        AdmitDhtDiscoverySettingsParamsOverrides::default(),
    );
    let oversized_doc = serde_json::json!({
        "schema_version": "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES),
    });
    let expected_oversized_bytes =
        serde_json::to_vec(&oversized_doc).map_or(0, |bytes| bytes.len());
    let non_object = serde_json::json!(["router.bittorrent.com:6881"]);
    let mut too_many_keys_map = serde_json::Map::new();
    for idx in 0..=MAX_SETTINGS_DOCUMENT_KEYS {
        too_many_keys_map.insert(format!("k_{idx:02}"), serde_json::json!(1));
    }
    let too_many_keys = serde_json::Value::Object(too_many_keys_map);
    let unknown_keys = serde_json::json!({
        "z_unknown": 1,
        "a_unknown": 2,
    });

    // Act
    let oversized_err = admit_dht_discovery_settings(&deps, params, oversized_doc);
    let non_object_err = admit_dht_discovery_settings(&deps, params, non_object);
    let too_many_keys_err = admit_dht_discovery_settings(&deps, params, too_many_keys);
    let unknown_key_err = admit_dht_discovery_settings(&deps, params, unknown_keys);

    // Assert
    assert_eq!(
        oversized_err,
        Err(DhtDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: expected_oversized_bytes,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(
        non_object_err,
        Err(DhtDiscoverySettingsRefusal::DocumentNotObject)
    );
    assert_eq!(
        too_many_keys_err,
        Err(DhtDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: MAX_SETTINGS_DOCUMENT_KEYS + 1,
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        })
    );
    assert_eq!(
        unknown_key_err,
        Err(DhtDiscoverySettingsRefusal::UnknownSettingKey {
            key: "a_unknown".to_owned(),
        })
    );
} // admit_settings_enforces_pre_admission_document_guards

// Covers: XA-01, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE
// Contract: admit_dht_discovery_settings refuses wrong JSON types and oversized string values across all twelve fields with InvalidFieldType naming the offending field.
// Arrange: builder deps/params and 15 single-field JSON documents pairing wrong JSON types or oversized strings with their DhtDiscoverySettingField.
// Act:     invoke admit_dht_discovery_settings on every case in the table.
// Assert:  every case returns InvalidFieldType naming its exact DhtDiscoverySettingField.
#[test]
fn admit_settings_refuses_invalid_field_types_and_oversized_strings() {
    // Arrange
    let deps =
        build_admit_dht_discovery_settings_deps(AdmitDhtDiscoverySettingsDepsOverrides::default());
    let params = build_admit_dht_discovery_settings_params(
        AdmitDhtDiscoverySettingsParamsOverrides::default(),
    );
    let oversized_str = "s".repeat(MAX_SETTINGS_STRING_BYTES + 1);
    let cases = [
        (
            serde_json::json!({ "schema_version": 1 }),
            DhtDiscoverySettingField::SchemaVersion,
        ),
        (
            serde_json::json!({ "schema_version": oversized_str.clone() }),
            DhtDiscoverySettingField::SchemaVersion,
        ),
        (
            serde_json::json!({ "bootstrap_nodes": "router.bittorrent.com:6881" }),
            DhtDiscoverySettingField::BootstrapNodes,
        ),
        (
            serde_json::json!({ "bootstrap_nodes": [6881] }),
            DhtDiscoverySettingField::BootstrapNodes,
        ),
        (
            serde_json::json!({ "query_fan_out": "3" }),
            DhtDiscoverySettingField::QueryFanOut,
        ),
        (
            serde_json::json!({ "max_concurrent_lookups": -1 }),
            DhtDiscoverySettingField::MaxConcurrentLookups,
        ),
        (
            serde_json::json!({ "max_candidates_per_query": 64.5 }),
            DhtDiscoverySettingField::MaxCandidatesPerQuery,
        ),
        (
            serde_json::json!({ "udp_bind_scope": true }),
            DhtDiscoverySettingField::UdpBindScope,
        ),
        (
            serde_json::json!({ "udp_bind_scope": oversized_str }),
            DhtDiscoverySettingField::UdpBindScope,
        ),
        (
            serde_json::json!({ "udp_bind_port": "6881" }),
            DhtDiscoverySettingField::UdpBindPort,
        ),
        (
            serde_json::json!({ "max_udp_datagram_bytes": false }),
            DhtDiscoverySettingField::MaxUdpDatagramBytes,
        ),
        (
            serde_json::json!({ "call_deadline_millis": -100 }),
            DhtDiscoverySettingField::CallDeadlineMillis,
        ),
        (
            serde_json::json!({ "retry_initial_backoff_millis": "250" }),
            DhtDiscoverySettingField::RetryInitialBackoffMillis,
        ),
        (
            serde_json::json!({ "retry_backoff_ceiling_millis": null }),
            DhtDiscoverySettingField::RetryBackoffCeilingMillis,
        ),
        (
            serde_json::json!({ "max_retry_attempts": -2 }),
            DhtDiscoverySettingField::MaxRetryAttempts,
        ),
    ];

    // Act
    let results: Vec<(
        DhtDiscoverySettingField,
        Result<DhtDiscoverySettings, DhtDiscoverySettingsRefusal>,
    )> = cases
        .into_iter()
        .map(|(doc, field)| (field, admit_dht_discovery_settings(&deps, params, doc)))
        .collect();

    // Assert
    for (field, result) in results {
        assert_eq!(
            result,
            Err(DhtDiscoverySettingsRefusal::InvalidFieldType { field })
        );
    }
} // admit_settings_refuses_invalid_field_types_and_oversized_strings

// Covers: XA-01, SW-02@v3, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-SETTINGS-BOOTSTRAP-COUNT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-BOOTSTRAP-ENDPOINT-INVALID, BRANCH-ADMIT-SETTINGS-UNKNOWN-UDP-BIND-SCOPE
// Contract: admit_dht_discovery_settings refuses unknown schema versions, empty/oversized/malformed bootstrap lists, and unknown UDP bind scopes.
// Arrange: builder deps/params and JSON documents with unknown schema_version, empty/oversized/malformed bootstrap_nodes, and unknown udp_bind_scope.
// Act:     invoke admit_dht_discovery_settings on all five documents.
// Assert:  each call returns its exact UnsupportedSchemaVersion, EmptyBootstrapNodes, TooManyBootstrapNodes, InvalidBootstrapEndpoint, or UnknownUdpBindScope refusal.
#[test]
fn admit_settings_refuses_schema_bootstrap_and_scope_errors() {
    // Arrange
    let deps =
        build_admit_dht_discovery_settings_deps(AdmitDhtDiscoverySettingsDepsOverrides::default());
    let params = build_admit_dht_discovery_settings_params(
        AdmitDhtDiscoverySettingsParamsOverrides::default(),
    );
    let too_many_bootstrap: Vec<String> = (0..=MAX_BOOTSTRAP_NODES)
        .map(|idx| format!("n{idx}.dht.example:6881"))
        .collect();

    // Act
    let bad_version =
        admit_dht_discovery_settings(&deps, params, serde_json::json!({ "schema_version": "v2" }));
    let empty_nodes =
        admit_dht_discovery_settings(&deps, params, serde_json::json!({ "bootstrap_nodes": [] }));
    let too_many_nodes = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "bootstrap_nodes": too_many_bootstrap }),
    );
    let bad_endpoint = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({
            "bootstrap_nodes": ["router.bittorrent.com:6881", "bad-endpoint:0"],
        }),
    );
    let bad_scope = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "udp_bind_scope": "link_local" }),
    );

    // Assert
    assert_eq!(
        bad_version,
        Err(DhtDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v2".to_owned(),
        })
    );
    assert_eq!(
        empty_nodes,
        Err(DhtDiscoverySettingsRefusal::EmptyBootstrapNodes)
    );
    assert_eq!(
        too_many_nodes,
        Err(DhtDiscoverySettingsRefusal::TooManyBootstrapNodes {
            actual_count: MAX_BOOTSTRAP_NODES + 1,
            max_count: MAX_BOOTSTRAP_NODES,
        })
    );
    assert_eq!(
        bad_endpoint,
        Err(DhtDiscoverySettingsRefusal::InvalidBootstrapEndpoint {
            index: 1,
            endpoint: "bad-endpoint:0".to_owned(),
        })
    );
    assert_eq!(
        bad_scope,
        Err(DhtDiscoverySettingsRefusal::UnknownUdpBindScope {
            scope: "link_local".to_owned(),
        })
    );
} // admit_settings_refuses_schema_bootstrap_and_scope_errors

// Covers: SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-FANOUT-OR-CONCURRENCY-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-UDP-BOUNDS-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL
// Contract: admit_dht_discovery_settings refuses out-of-bounds fan-out, lookup concurrency, candidate limits, UDP bind ports, datagram sizes, deadlines, backoff bounds, retry counts, and inverted backoff windows.
// Arrange: builder deps/params and JSON documents exercising below-min, above-max, privileged-port, and inverted-backoff violations.
// Act:     invoke admit_dht_discovery_settings on all 18 out-of-bounds documents.
// Assert:  each call returns its exact typed out-of-bounds or BackoffCeilingBelowInitialDelay refusal carrying the offending value and bounds.
#[test]
fn admit_settings_refuses_all_operational_bounds_and_inverted_backoff() {
    // Arrange
    let deps =
        build_admit_dht_discovery_settings_deps(AdmitDhtDiscoverySettingsDepsOverrides::default());
    let params = build_admit_dht_discovery_settings_params(
        AdmitDhtDiscoverySettingsParamsOverrides::default(),
    );

    // Act
    let fan_out_low =
        admit_dht_discovery_settings(&deps, params, serde_json::json!({ "query_fan_out": 0 }));
    let fan_out_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "query_fan_out": u64::from(MAX_QUERY_FAN_OUT) + 1 }),
    );
    let lookups_low = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_concurrent_lookups": 0 }),
    );
    let lookups_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_concurrent_lookups": u64::from(MAX_MAX_CONCURRENT_LOOKUPS) + 1 }),
    );
    let candidates_low = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_candidates_per_query": 0 }),
    );
    let candidates_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_candidates_per_query": MAX_CANDIDATES_PER_SOURCE_LIMIT + 1 }),
    );
    let port_privileged = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "udp_bind_port": MIN_EXPLICIT_UDP_BIND_PORT - 1 }),
    );
    let port_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "udp_bind_port": u64::from(MAX_UDP_BIND_PORT) + 1 }),
    );
    let datagram_low = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_udp_datagram_bytes": MIN_UDP_DATAGRAM_BYTES - 1 }),
    );
    let datagram_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_udp_datagram_bytes": u64::from(MAX_UDP_DATAGRAM_BYTES) + 1 }),
    );
    let deadline_low = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "call_deadline_millis": MIN_CALL_DEADLINE_MILLIS - 1 }),
    );
    let deadline_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "call_deadline_millis": MAX_CALL_DEADLINE_MILLIS + 1 }),
    );
    let initial_low = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "retry_initial_backoff_millis": MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1 }),
    );
    let initial_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "retry_initial_backoff_millis": MAX_RETRY_INITIAL_BACKOFF_MILLIS + 1 }),
    );
    let ceiling_low = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "retry_backoff_ceiling_millis": MIN_RETRY_BACKOFF_CEILING_MILLIS - 1 }),
    );
    let ceiling_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "retry_backoff_ceiling_millis": MAX_RETRY_BACKOFF_CEILING_MILLIS + 1 }),
    );
    let retries_high = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_retry_attempts": u64::from(MAX_MAX_RETRY_ATTEMPTS) + 1 }),
    );
    let inverted = admit_dht_discovery_settings(
        &deps,
        params,
        serde_json::json!({
            "retry_initial_backoff_millis": 1_000,
            "retry_backoff_ceiling_millis": 500,
        }),
    );

    // Assert
    assert_eq!(
        fan_out_low,
        Err(DhtDiscoverySettingsRefusal::QueryFanOutOutOfBounds {
            actual: 0,
            min: MIN_QUERY_FAN_OUT,
            max: MAX_QUERY_FAN_OUT,
        })
    );
    assert_eq!(
        fan_out_high,
        Err(DhtDiscoverySettingsRefusal::QueryFanOutOutOfBounds {
            actual: u64::from(MAX_QUERY_FAN_OUT) + 1,
            min: MIN_QUERY_FAN_OUT,
            max: MAX_QUERY_FAN_OUT,
        })
    );
    assert_eq!(
        lookups_low,
        Err(
            DhtDiscoverySettingsRefusal::MaxConcurrentLookupsOutOfBounds {
                actual: 0,
                min: MIN_MAX_CONCURRENT_LOOKUPS,
                max: MAX_MAX_CONCURRENT_LOOKUPS,
            }
        )
    );
    assert_eq!(
        lookups_high,
        Err(
            DhtDiscoverySettingsRefusal::MaxConcurrentLookupsOutOfBounds {
                actual: u64::from(MAX_MAX_CONCURRENT_LOOKUPS) + 1,
                min: MIN_MAX_CONCURRENT_LOOKUPS,
                max: MAX_MAX_CONCURRENT_LOOKUPS,
            }
        )
    );
    assert_eq!(
        candidates_low,
        Err(
            DhtDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual: 0,
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            }
        )
    );
    assert_eq!(
        candidates_high,
        Err(
            DhtDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual: u64::try_from(MAX_CANDIDATES_PER_SOURCE_LIMIT).map_or(0, |limit| limit + 1),
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            }
        )
    );
    assert_eq!(
        port_privileged,
        Err(DhtDiscoverySettingsRefusal::UdpBindPortOutOfBounds {
            actual: u64::from(MIN_EXPLICIT_UDP_BIND_PORT - 1),
            min_explicit: MIN_EXPLICIT_UDP_BIND_PORT,
            max: MAX_UDP_BIND_PORT,
        })
    );
    assert_eq!(
        port_high,
        Err(DhtDiscoverySettingsRefusal::UdpBindPortOutOfBounds {
            actual: u64::from(MAX_UDP_BIND_PORT) + 1,
            min_explicit: MIN_EXPLICIT_UDP_BIND_PORT,
            max: MAX_UDP_BIND_PORT,
        })
    );
    assert_eq!(
        datagram_low,
        Err(
            DhtDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
                actual: u64::from(MIN_UDP_DATAGRAM_BYTES - 1),
                min: MIN_UDP_DATAGRAM_BYTES,
                max: MAX_UDP_DATAGRAM_BYTES,
            }
        )
    );
    assert_eq!(
        datagram_high,
        Err(
            DhtDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
                actual: u64::from(MAX_UDP_DATAGRAM_BYTES) + 1,
                min: MIN_UDP_DATAGRAM_BYTES,
                max: MAX_UDP_DATAGRAM_BYTES,
            }
        )
    );
    assert_eq!(
        deadline_low,
        Err(DhtDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: MIN_CALL_DEADLINE_MILLIS - 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        deadline_high,
        Err(DhtDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: MAX_CALL_DEADLINE_MILLIS + 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        initial_low,
        Err(
            DhtDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        initial_high,
        Err(
            DhtDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS + 1,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        ceiling_low,
        Err(
            DhtDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS - 1,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            }
        )
    );
    assert_eq!(
        ceiling_high,
        Err(
            DhtDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS + 1,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            }
        )
    );
    assert_eq!(
        retries_high,
        Err(DhtDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
            actual: u64::from(MAX_MAX_RETRY_ATTEMPTS) + 1,
            min: MIN_MAX_RETRY_ATTEMPTS,
            max: MAX_MAX_RETRY_ATTEMPTS,
        })
    );
    assert_eq!(
        inverted,
        Err(
            DhtDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: 1_000,
                ceiling_millis: 500,
            }
        )
    );
} // admit_settings_refuses_all_operational_bounds_and_inverted_backoff

// Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
// Contract: admit_dht_discovery_settings admits empty objects as defaults, admits explicit min/max extrema including candidate limit 256 and ephemeral port 0, and binds to DiscoveryIdentifier::Dht.
// Arrange: builder deps/params, an empty JSON object, and an explicit JSON object exercising max extrema, candidate limit 256, IPv4+IPv6 bootstrap nodes, ephemeral port 0, equal backoff bounds, and 0 retries.
// Act:     invoke admit_dht_discovery_settings on both documents.
// Assert:  empty object equals DhtDiscoverySettings::defaults() and explicit extrema document admits with DiscoveryIdentifier::Dht and every field matching its input.
#[test]
fn admit_settings_admits_defaults_and_explicit_extrema() {
    // Arrange
    let deps =
        build_admit_dht_discovery_settings_deps(AdmitDhtDiscoverySettingsDepsOverrides::default());
    let params = build_admit_dht_discovery_settings_params(
        AdmitDhtDiscoverySettingsParamsOverrides::default(),
    );
    let empty_doc = serde_json::json!({});
    let explicit_doc = serde_json::json!({
        "schema_version": "v1",
        "bootstrap_nodes": ["127.0.0.1:6881", "[2001:db8::1]:6881"],
        "query_fan_out": MAX_QUERY_FAN_OUT,
        "max_concurrent_lookups": MAX_MAX_CONCURRENT_LOOKUPS,
        "max_candidates_per_query": MAX_CANDIDATES_PER_SOURCE_LIMIT,
        "udp_bind_scope": "dual_stack_unspecified",
        "udp_bind_port": 0,
        "max_udp_datagram_bytes": MAX_UDP_DATAGRAM_BYTES,
        "call_deadline_millis": MAX_CALL_DEADLINE_MILLIS,
        "retry_initial_backoff_millis": 1_000,
        "retry_backoff_ceiling_millis": 1_000,
        "max_retry_attempts": MIN_MAX_RETRY_ATTEMPTS,
    });

    // Act
    let from_empty = admit_dht_discovery_settings(&deps, params, empty_doc);
    let from_explicit = admit_dht_discovery_settings(&deps, params, explicit_doc);

    // Assert
    assert_eq!(from_empty, Ok(DhtDiscoverySettings::defaults()));
    let explicit = from_explicit.unwrap_or_else(|err| panic!("expected valid settings: {err}"));
    assert_eq!(explicit.member_identifier(), DiscoveryIdentifier::Dht);
    assert_eq!(explicit.bootstrap_nodes().len(), 2);
    assert_eq!(explicit.query_fan_out(), MAX_QUERY_FAN_OUT);
    assert_eq!(
        explicit.max_concurrent_lookups(),
        MAX_MAX_CONCURRENT_LOOKUPS
    );
    assert_eq!(
        explicit.max_candidates_per_query().get(),
        MAX_CANDIDATES_PER_SOURCE_LIMIT
    );
    assert_eq!(
        explicit.udp_bind_scope(),
        DhtUdpBindScope::DualStackUnspecified
    );
    assert_eq!(explicit.udp_bind_port(), 0);
    assert_eq!(explicit.max_udp_datagram_bytes(), MAX_UDP_DATAGRAM_BYTES);
    assert_eq!(explicit.call_deadline_millis(), MAX_CALL_DEADLINE_MILLIS);
    assert_eq!(explicit.retry_initial_backoff_millis(), 1_000);
    assert_eq!(explicit.retry_backoff_ceiling_millis(), 1_000);
    assert_eq!(explicit.max_retry_attempts(), MIN_MAX_RETRY_ATTEMPTS);
} // admit_settings_admits_defaults_and_explicit_extrema
