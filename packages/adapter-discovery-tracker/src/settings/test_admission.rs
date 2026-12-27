//! Unit tests covering every admission and refusal branch of [`super::admit_tracker_discovery_settings`].

use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

use super::{
    AdmitTrackerDiscoverySettingsDepsOverrides, AdmitTrackerDiscoverySettingsParamsOverrides,
    MAX_ANNOUNCE_FAN_OUT, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_HTTP_RESPONSE_BYTES,
    MAX_MAX_RETRY_ATTEMPTS, MAX_MAX_UDP_DATAGRAM_BYTES, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS,
    MAX_SETTINGS_STRING_BYTES, MAX_TRACKER_ENDPOINTS, MIN_ANNOUNCE_FAN_OUT,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_HTTP_RESPONSE_BYTES, MIN_MAX_RETRY_ATTEMPTS,
    MIN_MAX_UDP_DATAGRAM_BYTES, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    TrackerDiscoverySettingField, TrackerDiscoverySettings, TrackerDiscoverySettingsRefusal,
    admit_tracker_discovery_settings, build_admit_tracker_discovery_settings_deps,
    build_admit_tracker_discovery_settings_params,
};

// Covers: XA-01, BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE, BRANCH-ADMIT-SETTINGS-NOT-OBJECT, BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY
// Contract: admit_tracker_discovery_settings enforces document byte-size, JSON object shape, key-count ceiling, and deterministic unknown-key refusal before field admission.
// Arrange: builder deps/params, an oversized JSON document, a non-object JSON array, a 17-key JSON object, and an object with two unknown keys.
// Act:     invoke admit_tracker_discovery_settings on all four malformed documents.
// Assert:  each call returns its exact DocumentExceedsSizeLimit, DocumentNotObject, TooManyDocumentKeys, or deterministic lexicographically first UnknownSettingKey refusal.
#[test]
fn admit_settings_enforces_pre_admission_document_guards() {
    // Arrange
    let deps = build_admit_tracker_discovery_settings_deps(
        AdmitTrackerDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_tracker_discovery_settings_params(
        AdmitTrackerDiscoverySettingsParamsOverrides::default(),
    );
    let oversized_doc = serde_json::json!({
        "schema_version": "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES),
    });
    let expected_oversized_bytes =
        serde_json::to_vec(&oversized_doc).map_or(0, |bytes| bytes.len());
    let non_object = serde_json::json!(["udp://tracker.chaintorrent.org:6969/announce"]);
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
    let oversized_err = admit_tracker_discovery_settings(&deps, params, oversized_doc);
    let non_object_err = admit_tracker_discovery_settings(&deps, params, non_object);
    let too_many_keys_err = admit_tracker_discovery_settings(&deps, params, too_many_keys);
    let unknown_key_err = admit_tracker_discovery_settings(&deps, params, unknown_keys);

    // Assert
    assert_eq!(
        oversized_err,
        Err(TrackerDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: expected_oversized_bytes,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(
        non_object_err,
        Err(TrackerDiscoverySettingsRefusal::DocumentNotObject)
    );
    assert_eq!(
        too_many_keys_err,
        Err(TrackerDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: MAX_SETTINGS_DOCUMENT_KEYS + 1,
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        })
    );
    assert_eq!(
        unknown_key_err,
        Err(TrackerDiscoverySettingsRefusal::UnknownSettingKey {
            key: "a_unknown".to_owned(),
        })
    );
} // admit_settings_enforces_pre_admission_document_guards

// Covers: XA-01, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE
// Contract: admit_tracker_discovery_settings refuses wrong JSON types and oversized string values across all ten fields with InvalidFieldType naming the offending field.
// Arrange: builder deps/params and 12 single-field JSON documents pairing wrong JSON types or oversized strings with their TrackerDiscoverySettingField.
// Act:     invoke admit_tracker_discovery_settings on every case in the table.
// Assert:  every case returns InvalidFieldType naming its exact TrackerDiscoverySettingField.
#[test]
fn admit_settings_refuses_invalid_field_types_and_oversized_strings() {
    // Arrange
    let deps = build_admit_tracker_discovery_settings_deps(
        AdmitTrackerDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_tracker_discovery_settings_params(
        AdmitTrackerDiscoverySettingsParamsOverrides::default(),
    );
    let oversized_str = "s".repeat(MAX_SETTINGS_STRING_BYTES + 1);
    let cases = [
        (
            serde_json::json!({ "schema_version": 1 }),
            TrackerDiscoverySettingField::SchemaVersion,
        ),
        (
            serde_json::json!({ "schema_version": oversized_str }),
            TrackerDiscoverySettingField::SchemaVersion,
        ),
        (
            serde_json::json!({ "tracker_urls": "udp://tracker.chaintorrent.org:6969/announce" }),
            TrackerDiscoverySettingField::TrackerUrls,
        ),
        (
            serde_json::json!({ "tracker_urls": [6969] }),
            TrackerDiscoverySettingField::TrackerUrls,
        ),
        (
            serde_json::json!({ "announce_fan_out": "2" }),
            TrackerDiscoverySettingField::AnnounceFanOut,
        ),
        (
            serde_json::json!({ "max_http_response_bytes": -1 }),
            TrackerDiscoverySettingField::MaxHttpResponseBytes,
        ),
        (
            serde_json::json!({ "max_udp_datagram_bytes": false }),
            TrackerDiscoverySettingField::MaxUdpDatagramBytes,
        ),
        (
            serde_json::json!({ "max_candidates_per_query": 64.5 }),
            TrackerDiscoverySettingField::MaxCandidatesPerQuery,
        ),
        (
            serde_json::json!({ "call_deadline_millis": -100 }),
            TrackerDiscoverySettingField::CallDeadlineMillis,
        ),
        (
            serde_json::json!({ "retry_initial_backoff_millis": "250" }),
            TrackerDiscoverySettingField::RetryInitialBackoffMillis,
        ),
        (
            serde_json::json!({ "retry_backoff_ceiling_millis": null }),
            TrackerDiscoverySettingField::RetryBackoffCeilingMillis,
        ),
        (
            serde_json::json!({ "max_retry_attempts": -2 }),
            TrackerDiscoverySettingField::MaxRetryAttempts,
        ),
    ];

    // Act
    let results: Vec<(
        TrackerDiscoverySettingField,
        Result<TrackerDiscoverySettings, TrackerDiscoverySettingsRefusal>,
    )> = cases
        .into_iter()
        .map(|(doc, field)| (field, admit_tracker_discovery_settings(&deps, params, doc)))
        .collect();

    // Assert
    for (field, result) in results {
        assert_eq!(
            result,
            Err(TrackerDiscoverySettingsRefusal::InvalidFieldType { field })
        );
    }
} // admit_settings_refuses_invalid_field_types_and_oversized_strings

// Covers: XA-01, SW-02@v3, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-SETTINGS-TRACKER-URL-COUNT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-TRACKER-URL-UNSUPPORTED-SCHEME, BRANCH-ADMIT-SETTINGS-TRACKER-URL-INVALID
// Contract: admit_tracker_discovery_settings refuses unknown schema versions, empty/oversized tracker URL lists, unsupported schemes including https://, and invalid tracker URLs with exact index and diagnostics.
// Arrange: builder deps/params and JSON documents with unknown schema_version, empty/oversized tracker_urls, an https:// URL at index 1, and a portless udp:// URL at index 1.
// Act:     invoke admit_tracker_discovery_settings on all five documents.
// Assert:  each call returns its exact UnsupportedSchemaVersion, EmptyTrackerUrls, TooManyTrackerUrls, UnsupportedTrackerScheme, or InvalidTrackerUrl refusal.
#[test]
fn admit_settings_refuses_schema_and_tracker_url_errors() {
    // Arrange
    let deps = build_admit_tracker_discovery_settings_deps(
        AdmitTrackerDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_tracker_discovery_settings_params(
        AdmitTrackerDiscoverySettingsParamsOverrides::default(),
    );
    let too_many_trackers: Vec<String> = (0..=MAX_TRACKER_ENDPOINTS)
        .map(|idx| format!("udp://t{idx}.tracker.example:6969/announce"))
        .collect();

    // Act
    let bad_version = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "schema_version": "v2" }),
    );
    let empty_urls =
        admit_tracker_discovery_settings(&deps, params, serde_json::json!({ "tracker_urls": [] }));
    let too_many_urls = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "tracker_urls": too_many_trackers }),
    );
    let unsupported_https = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({
            "tracker_urls": [
                "udp://tracker.chaintorrent.org:6969/announce",
                "https://tracker.chaintorrent.org/announce",
            ],
        }),
    );
    let invalid_url = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({
            "tracker_urls": [
                "http://tracker.chaintorrent.org:6969/announce",
                "udp://tracker.chaintorrent.org/announce",
            ],
        }),
    );

    // Assert
    assert_eq!(
        bad_version,
        Err(TrackerDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v2".to_owned(),
        })
    );
    assert_eq!(
        empty_urls,
        Err(TrackerDiscoverySettingsRefusal::EmptyTrackerUrls)
    );
    assert_eq!(
        too_many_urls,
        Err(TrackerDiscoverySettingsRefusal::TooManyTrackerUrls {
            actual_count: MAX_TRACKER_ENDPOINTS + 1,
            max_count: MAX_TRACKER_ENDPOINTS,
        })
    );
    assert_eq!(
        unsupported_https,
        Err(TrackerDiscoverySettingsRefusal::UnsupportedTrackerScheme {
            index: 1,
            url: "https://tracker.chaintorrent.org/announce".to_owned(),
            scheme: "https".to_owned(),
        })
    );
    assert_eq!(
        invalid_url,
        Err(TrackerDiscoverySettingsRefusal::InvalidTrackerUrl {
            index: 1,
            url: "udp://tracker.chaintorrent.org/announce".to_owned(),
        })
    );
} // admit_settings_refuses_schema_and_tracker_url_errors

// Covers: SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ANNOUNCE-OR-RESPONSE-BOUNDS-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL
// Contract: admit_tracker_discovery_settings refuses out-of-bounds announce fan-out, HTTP/UDP response ceilings, candidate limits, deadlines, backoff bounds, retry counts, and inverted backoff windows.
// Arrange: builder deps/params and JSON documents exercising below-min, above-max, and inverted-backoff violations across all numeric bounds.
// Act:     invoke admit_tracker_discovery_settings on all 16 out-of-bounds documents.
// Assert:  each call returns its exact typed out-of-bounds or BackoffCeilingBelowInitialDelay refusal carrying the offending value and bounds.
#[test]
fn admit_settings_refuses_all_operational_bounds_and_inverted_backoff() {
    // Arrange
    let deps = build_admit_tracker_discovery_settings_deps(
        AdmitTrackerDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_tracker_discovery_settings_params(
        AdmitTrackerDiscoverySettingsParamsOverrides::default(),
    );

    // Act
    let fan_out_low = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "announce_fan_out": 0 }),
    );
    let fan_out_high = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "announce_fan_out": u64::from(MAX_ANNOUNCE_FAN_OUT) + 1 }),
    );
    let http_low = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_http_response_bytes": u64::from(MIN_MAX_HTTP_RESPONSE_BYTES) - 1 }),
    );
    let http_high = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_http_response_bytes": u64::from(MAX_MAX_HTTP_RESPONSE_BYTES) + 1 }),
    );
    let udp_low = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_udp_datagram_bytes": u64::from(MIN_MAX_UDP_DATAGRAM_BYTES) - 1 }),
    );
    let udp_high = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_udp_datagram_bytes": u64::from(MAX_MAX_UDP_DATAGRAM_BYTES) + 1 }),
    );
    let candidates_low = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_candidates_per_query": 0 }),
    );
    let candidates_high = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_candidates_per_query": MAX_CANDIDATES_PER_SOURCE_LIMIT + 1 }),
    );
    let deadline_low = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "call_deadline_millis": MIN_CALL_DEADLINE_MILLIS - 1 }),
    );
    let deadline_high = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "call_deadline_millis": MAX_CALL_DEADLINE_MILLIS + 1 }),
    );
    let initial_low = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "retry_initial_backoff_millis": MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1 }),
    );
    let initial_high = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "retry_initial_backoff_millis": MAX_RETRY_INITIAL_BACKOFF_MILLIS + 1 }),
    );
    let ceiling_low = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "retry_backoff_ceiling_millis": MIN_RETRY_BACKOFF_CEILING_MILLIS - 1 }),
    );
    let ceiling_high = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "retry_backoff_ceiling_millis": MAX_RETRY_BACKOFF_CEILING_MILLIS + 1 }),
    );
    let retries_high = admit_tracker_discovery_settings(
        &deps,
        params,
        serde_json::json!({ "max_retry_attempts": u64::from(MAX_MAX_RETRY_ATTEMPTS) + 1 }),
    );
    let inverted = admit_tracker_discovery_settings(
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
        Err(TrackerDiscoverySettingsRefusal::AnnounceFanOutOutOfBounds {
            actual: 0,
            min: MIN_ANNOUNCE_FAN_OUT,
            max: MAX_ANNOUNCE_FAN_OUT,
        })
    );
    assert_eq!(
        fan_out_high,
        Err(TrackerDiscoverySettingsRefusal::AnnounceFanOutOutOfBounds {
            actual: u64::from(MAX_ANNOUNCE_FAN_OUT) + 1,
            min: MIN_ANNOUNCE_FAN_OUT,
            max: MAX_ANNOUNCE_FAN_OUT,
        })
    );
    assert_eq!(
        http_low,
        Err(
            TrackerDiscoverySettingsRefusal::MaxHttpResponseBytesOutOfBounds {
                actual: u64::from(MIN_MAX_HTTP_RESPONSE_BYTES) - 1,
                min: MIN_MAX_HTTP_RESPONSE_BYTES,
                max: MAX_MAX_HTTP_RESPONSE_BYTES,
            }
        )
    );
    assert_eq!(
        http_high,
        Err(
            TrackerDiscoverySettingsRefusal::MaxHttpResponseBytesOutOfBounds {
                actual: u64::from(MAX_MAX_HTTP_RESPONSE_BYTES) + 1,
                min: MIN_MAX_HTTP_RESPONSE_BYTES,
                max: MAX_MAX_HTTP_RESPONSE_BYTES,
            }
        )
    );
    assert_eq!(
        udp_low,
        Err(
            TrackerDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
                actual: u64::from(MIN_MAX_UDP_DATAGRAM_BYTES) - 1,
                min: MIN_MAX_UDP_DATAGRAM_BYTES,
                max: MAX_MAX_UDP_DATAGRAM_BYTES,
            }
        )
    );
    assert_eq!(
        udp_high,
        Err(
            TrackerDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
                actual: u64::from(MAX_MAX_UDP_DATAGRAM_BYTES) + 1,
                min: MIN_MAX_UDP_DATAGRAM_BYTES,
                max: MAX_MAX_UDP_DATAGRAM_BYTES,
            }
        )
    );
    assert_eq!(
        candidates_low,
        Err(
            TrackerDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual: 0,
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            }
        )
    );
    assert_eq!(
        candidates_high,
        Err(
            TrackerDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual: u64::try_from(MAX_CANDIDATES_PER_SOURCE_LIMIT).map_or(0, |limit| limit + 1),
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            }
        )
    );
    assert_eq!(
        deadline_low,
        Err(TrackerDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: MIN_CALL_DEADLINE_MILLIS - 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        deadline_high,
        Err(TrackerDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: MAX_CALL_DEADLINE_MILLIS + 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        initial_low,
        Err(
            TrackerDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        initial_high,
        Err(
            TrackerDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS + 1,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        ceiling_low,
        Err(
            TrackerDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS - 1,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            }
        )
    );
    assert_eq!(
        ceiling_high,
        Err(
            TrackerDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS + 1,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            }
        )
    );
    assert_eq!(
        retries_high,
        Err(
            TrackerDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
                actual: u64::from(MAX_MAX_RETRY_ATTEMPTS) + 1,
                min: MIN_MAX_RETRY_ATTEMPTS,
                max: MAX_MAX_RETRY_ATTEMPTS,
            }
        )
    );
    assert_eq!(
        inverted,
        Err(
            TrackerDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: 1_000,
                ceiling_millis: 500,
            }
        )
    );
} // admit_settings_refuses_all_operational_bounds_and_inverted_backoff

// Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
// Contract: admit_tracker_discovery_settings admits empty objects as defaults, admits explicit min/max extrema including candidate limit 256, equal backoff bounds, and 0 retries, and binds to DiscoveryIdentifier::Tracker.
// Arrange: builder deps/params, an empty JSON object, and an explicit JSON object exercising max extrema, candidate limit 256, IPv4+IPv6 HTTP/UDP tracker URLs, equal backoff bounds, and 0 retries.
// Act:     invoke admit_tracker_discovery_settings on both documents.
// Assert:  empty object equals TrackerDiscoverySettings::defaults() and explicit extrema document admits with DiscoveryIdentifier::Tracker and every field matching its input.
#[test]
fn admit_settings_admits_defaults_and_explicit_extrema() {
    // Arrange
    let deps = build_admit_tracker_discovery_settings_deps(
        AdmitTrackerDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_tracker_discovery_settings_params(
        AdmitTrackerDiscoverySettingsParamsOverrides::default(),
    );
    let empty_doc = serde_json::json!({});
    let explicit_doc = serde_json::json!({
        "schema_version": "v1",
        "tracker_urls": [
            "http://127.0.0.1",
            "udp://[2001:db8::1]:6969/announce",
        ],
        "announce_fan_out": MAX_ANNOUNCE_FAN_OUT,
        "max_http_response_bytes": MAX_MAX_HTTP_RESPONSE_BYTES,
        "max_udp_datagram_bytes": MAX_MAX_UDP_DATAGRAM_BYTES,
        "max_candidates_per_query": MAX_CANDIDATES_PER_SOURCE_LIMIT,
        "call_deadline_millis": MAX_CALL_DEADLINE_MILLIS,
        "retry_initial_backoff_millis": 1_000,
        "retry_backoff_ceiling_millis": 1_000,
        "max_retry_attempts": MIN_MAX_RETRY_ATTEMPTS,
    });

    // Act
    let from_empty = admit_tracker_discovery_settings(&deps, params, empty_doc);
    let from_explicit = admit_tracker_discovery_settings(&deps, params, explicit_doc);

    // Assert
    assert_eq!(from_empty, Ok(TrackerDiscoverySettings::defaults()));
    let explicit = from_explicit.unwrap_or_else(|err| panic!("expected valid settings: {err}"));
    assert_eq!(explicit.member_identifier(), DiscoveryIdentifier::Tracker);
    assert_eq!(explicit.tracker_urls().len(), 2);
    assert_eq!(explicit.announce_fan_out(), MAX_ANNOUNCE_FAN_OUT);
    assert_eq!(
        explicit.max_http_response_bytes(),
        MAX_MAX_HTTP_RESPONSE_BYTES
    );
    assert_eq!(
        explicit.max_udp_datagram_bytes(),
        MAX_MAX_UDP_DATAGRAM_BYTES
    );
    assert_eq!(
        explicit.max_candidates_per_query().get(),
        MAX_CANDIDATES_PER_SOURCE_LIMIT
    );
    assert_eq!(explicit.call_deadline_millis(), MAX_CALL_DEADLINE_MILLIS);
    assert_eq!(explicit.retry_initial_backoff_millis(), 1_000);
    assert_eq!(explicit.retry_backoff_ceiling_millis(), 1_000);
    assert_eq!(explicit.max_retry_attempts(), MIN_MAX_RETRY_ATTEMPTS);
} // admit_settings_admits_defaults_and_explicit_extrema
