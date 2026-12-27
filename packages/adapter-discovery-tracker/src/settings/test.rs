//! Unit tests covering closed identifiers, [`TrackerEndpointUrl`] parsing, [`TrackerDiscoverySettings::defaults`],
//! refusal error traits, and `test-support` builders for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryPerSourceCandidateLimitOverrides,
    build_discovery_per_source_candidate_limit,
};

use super::{
    AdmitTrackerDiscoverySettingsDepsOverrides, AdmitTrackerDiscoverySettingsFn,
    AdmitTrackerDiscoverySettingsParamsOverrides, DEFAULT_ANNOUNCE_FAN_OUT,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY,
    DEFAULT_MAX_HTTP_RESPONSE_BYTES, DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_MAX_UDP_DATAGRAM_BYTES,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_TRACKER_URLS, MAX_SETTINGS_STRING_BYTES, TrackerDiscoverySettingField,
    TrackerDiscoverySettings, TrackerDiscoverySettingsOverrides, TrackerDiscoverySettingsRefusal,
    TrackerDiscoverySettingsSchemaVersion, TrackerEndpointScheme, TrackerEndpointUrl,
    TrackerEndpointUrlOverrides, admit_tracker_discovery_settings,
    build_admit_tracker_discovery_settings_deps, build_admit_tracker_discovery_settings_params,
    build_tracker_discovery_settings, build_tracker_endpoint_url,
    build_valid_tracker_discovery_settings_json,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

// Covers: XA-01, SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN, BRANCH-TRACKER-SCHEME-DEFAULT-PORT
// Contract: Every closed identifier maps ALL to distinct canonical snake-case spellings in ascending Ord order, TrackerEndpointScheme::default_port returns Some(80)/None, known spellings round-trip via try_from_name and TryFrom<&str>, and unknown spellings (including "https") fail closed with typed refusals.
// Arrange: ALL slices for TrackerDiscoverySettingsSchemaVersion, TrackerEndpointScheme, and TrackerDiscoverySettingField.
// Act:     project name(), default_port(), sort fields via BTreeSet, round-trip every spelling, and pass unknown spellings including "https" to try_from_name and TryFrom<&str>.
// Assert:  spellings, default ports, and Ord order match, all known spellings round-trip via both APIs, and unknown spellings return their exact typed refusals.
#[test]
fn closed_identifiers_round_trip_and_refuse_unknown_spellings() {
    // Arrange
    let versions = TrackerDiscoverySettingsSchemaVersion::ALL;
    let schemes = TrackerEndpointScheme::ALL;
    let fields = TrackerDiscoverySettingField::ALL;

    // Act
    let version_names: Vec<&'static str> = versions
        .into_iter()
        .map(TrackerDiscoverySettingsSchemaVersion::name)
        .collect();
    let scheme_names: Vec<&'static str> = schemes
        .into_iter()
        .map(TrackerEndpointScheme::name)
        .collect();
    let scheme_ports: Vec<Option<u16>> = schemes
        .into_iter()
        .map(TrackerEndpointScheme::default_port)
        .collect();
    let field_names: Vec<&'static str> = fields
        .into_iter()
        .map(TrackerDiscoverySettingField::name)
        .collect();
    let bad_version = TrackerDiscoverySettingsSchemaVersion::try_from_name("v2");
    let bad_scheme_https = TrackerEndpointScheme::try_from("https");
    let bad_scheme_wss = TrackerEndpointScheme::try_from_name("wss");
    let bad_field = TrackerDiscoverySettingField::try_from_name("unknown_field");
    let ordered_fields: Vec<TrackerDiscoverySettingField> = fields
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(version_names, vec!["v1"]);
    assert_eq!(scheme_names, vec!["http", "udp"]);
    assert_eq!(scheme_ports, vec![Some(80), None]);
    assert_eq!(
        field_names,
        vec![
            "schema_version",
            "tracker_urls",
            "announce_fan_out",
            "max_http_response_bytes",
            "max_udp_datagram_bytes",
            "max_candidates_per_query",
            "call_deadline_millis",
            "retry_initial_backoff_millis",
            "retry_backoff_ceiling_millis",
            "max_retry_attempts",
        ]
    );
    assert_eq!(ordered_fields, fields);
    for (variant, name) in versions.into_iter().zip(version_names) {
        assert_eq!(
            TrackerDiscoverySettingsSchemaVersion::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(
            TrackerDiscoverySettingsSchemaVersion::try_from(name),
            Ok(variant)
        );
    }
    for (variant, name) in schemes.into_iter().zip(scheme_names) {
        assert_eq!(TrackerEndpointScheme::try_from_name(name), Ok(variant));
        assert_eq!(TrackerEndpointScheme::try_from(name), Ok(variant));
    }
    for (variant, name) in fields.into_iter().zip(field_names) {
        assert_eq!(
            TrackerDiscoverySettingField::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(TrackerDiscoverySettingField::try_from(name), Ok(variant));
    }
    assert_eq!(
        bad_version,
        Err(TrackerDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v2".to_owned(),
        })
    );
    assert_eq!(
        bad_scheme_https,
        Err(TrackerDiscoverySettingsRefusal::UnknownTrackerScheme {
            scheme: "https".to_owned(),
        })
    );
    assert_eq!(
        bad_scheme_wss,
        Err(TrackerDiscoverySettingsRefusal::UnknownTrackerScheme {
            scheme: "wss".to_owned(),
        })
    );
    assert_eq!(
        bad_field,
        Err(TrackerDiscoverySettingsRefusal::UnknownSettingKey {
            key: "unknown_field".to_owned(),
        })
    );
} // closed_identifiers_round_trip_and_refuse_unknown_spellings

// Covers: XA-01, SW-02@v3, BRANCH-TRACKER-URL-ADMIT-VALID
// Contract: TrackerEndpointUrl::try_from_url admits valid http:// (defaulting omitted port to 80 and omitted path to /announce) and udp:// (with explicit port and optional path) across DNS, IPv4, and bracketed IPv6 hosts, normalizing scheme/host to lowercase and round-tripping canonical_url().
// Arrange: five valid http:// and udp:// URLs covering default port/path, mixed-case scheme/host, IPv4, and bracketed IPv6.
// Act:     parse all five via TrackerEndpointUrl::try_from_url and re-parse canonical_url().
// Assert:  every URL parses Ok with normalized scheme, host, port, path, and round-tripping canonical_url().
#[test]
fn tracker_url_admits_valid_http_and_udp_endpoints() {
    // Arrange
    let http_default = "HTTP://Tracker.Example.COM";
    let http_explicit = "http://192.0.2.10:8080/v1/announce";
    let http_ipv6 = "http://[2001:DB8::42]/custom";
    let udp_no_path = "udp://192.0.2.11:6969";
    let udp_ipv6 = "UDP://[2001:db8::1]:65535/announce";

    // Act
    let parsed_http_default = TrackerEndpointUrl::try_from_url(http_default, 0);
    let parsed_http_explicit = TrackerEndpointUrl::try_from_url(http_explicit, 1);
    let parsed_http_ipv6 = TrackerEndpointUrl::try_from_url(http_ipv6, 2);
    let parsed_udp_no_path = TrackerEndpointUrl::try_from_url(udp_no_path, 3);
    let parsed_udp_ipv6 = TrackerEndpointUrl::try_from_url(udp_ipv6, 4);

    // Assert
    let u0 = parsed_http_default.unwrap_or_else(|err| panic!("expected valid HTTP URL: {err}"));
    let u1 = parsed_http_explicit.unwrap_or_else(|err| panic!("expected valid HTTP IPv4: {err}"));
    let u2 = parsed_http_ipv6.unwrap_or_else(|err| panic!("expected valid HTTP IPv6: {err}"));
    let u3 = parsed_udp_no_path.unwrap_or_else(|err| panic!("expected valid UDP URL: {err}"));
    let u4 = parsed_udp_ipv6.unwrap_or_else(|err| panic!("expected valid UDP IPv6: {err}"));

    assert_eq!(u0.scheme(), TrackerEndpointScheme::Http);
    assert_eq!(u0.host(), "tracker.example.com");
    assert_eq!(u0.port(), 80);
    assert_eq!(u0.path(), "/announce");
    assert_eq!(u0.canonical_url(), "http://tracker.example.com:80/announce");

    assert_eq!(u1.scheme(), TrackerEndpointScheme::Http);
    assert_eq!(u1.host(), "192.0.2.10");
    assert_eq!(u1.port(), 8080);
    assert_eq!(u1.path(), "/v1/announce");
    assert_eq!(u1.canonical_url(), http_explicit);

    assert_eq!(u2.scheme(), TrackerEndpointScheme::Http);
    assert_eq!(u2.host(), "2001:db8::42");
    assert_eq!(u2.port(), 80);
    assert_eq!(u2.path(), "/custom");
    assert_eq!(u2.canonical_url(), "http://[2001:db8::42]:80/custom");

    assert_eq!(u3.scheme(), TrackerEndpointScheme::Udp);
    assert_eq!(u3.host(), "192.0.2.11");
    assert_eq!(u3.port(), 6969);
    assert_eq!(u3.path(), "");
    assert_eq!(u3.canonical_url(), udp_no_path);

    assert_eq!(u4.scheme(), TrackerEndpointScheme::Udp);
    assert_eq!(u4.host(), "2001:db8::1");
    assert_eq!(u4.port(), 65535);
    assert_eq!(u4.path(), "/announce");
    assert_eq!(u4.canonical_url(), "udp://[2001:db8::1]:65535/announce");

    for parsed in [&u0, &u1, &u2, &u3, &u4] {
        assert_eq!(
            TrackerEndpointUrl::try_from_url(&parsed.canonical_url(), 0),
            Ok(parsed.clone())
        );
    }
} // tracker_url_admits_valid_http_and_udp_endpoints

// Covers: XA-01, SW-02@v3, BRANCH-TRACKER-URL-REFUSE-UNSUPPORTED-SCHEME, BRANCH-TRACKER-URL-REFUSE-INVALID
// Contract: TrackerEndpointUrl::try_from_url refuses unsupported schemes (including https://, HTTPS://, wss://, ftp://) with UnsupportedTrackerScheme and refuses empty, oversized, malformed, credential-bearing, query/fragment-bearing, portless-udp, or invalid-host/path URLs with InvalidTrackerUrl.
// Arrange: table of 4 unsupported-scheme URLs and table of 24 structurally invalid URLs.
// Act:     parse every unsupported-scheme URL and every malformed URL with its table index through TrackerEndpointUrl::try_from_url.
// Assert:  unsupported schemes return UnsupportedTrackerScheme with lowercased scheme, and invalid URLs return InvalidTrackerUrl with exact index and URL.
#[test]
fn tracker_url_refuses_unsupported_schemes_and_malformed_urls() {
    // Arrange
    let unsupported_cases = [
        ("https://tracker.chaintorrent.org/announce", "https"),
        ("HTTPS://tracker.chaintorrent.org:443/announce", "https"),
        ("wss://tracker.chaintorrent.org/announce", "wss"),
        ("ftp://tracker.chaintorrent.org:21/announce", "ftp"),
    ];
    let oversized = format!(
        "http://tracker.example/{}",
        "a".repeat(MAX_SETTINGS_STRING_BYTES)
    );
    let invalid_cases = [
        "",
        oversized.as_str(),
        "tracker.chaintorrent.org:6969/announce",
        "://tracker.chaintorrent.org:6969/announce",
        "1http://tracker.chaintorrent.org:6969/announce",
        "udp://tracker.chaintorrent.org/announce",
        "udp://[2001:db8::1]/announce",
        "udp://tracker.chaintorrent.org:0/announce",
        "http://tracker.chaintorrent.org:0/announce",
        "http://tracker.chaintorrent.org:65536/announce",
        "http://tracker.chaintorrent.org:+80/announce",
        "http://tracker.chaintorrent.org:abc/announce",
        "http://:80/announce",
        "http://2001:db8::1:6969/announce",
        "http://[2001:db8::1:6969/announce",
        "http://[not-ipv6]:6969/announce",
        "http://[2001:db8::1]extra/announce",
        "http://user:pass@tracker.chaintorrent.org:6969/announce",
        "http://tracker.chaintorrent.org:6969/announce?info_hash=abc",
        "http://tracker.chaintorrent.org:6969/announce#frag",
        "http://tracker.chaintorrent.org:6969\\announce",
        "http://tracker chaintorrent.org:6969/announce",
        "http://-bad.example:80/announce",
        "http://tracker.chaintorrent.org:6969/%ZZ",
    ];

    // Act
    let unsupported_results: Vec<(
        usize,
        &str,
        &str,
        Result<TrackerEndpointUrl, TrackerDiscoverySettingsRefusal>,
    )> = unsupported_cases
        .into_iter()
        .enumerate()
        .map(|(index, (raw, expected_scheme))| {
            (
                index,
                raw,
                expected_scheme,
                TrackerEndpointUrl::try_from_url(raw, index),
            )
        })
        .collect();
    let invalid_results: Vec<(
        usize,
        &str,
        Result<TrackerEndpointUrl, TrackerDiscoverySettingsRefusal>,
    )> = invalid_cases
        .into_iter()
        .enumerate()
        .map(|(index, raw)| (index, raw, TrackerEndpointUrl::try_from_url(raw, index)))
        .collect();

    // Assert
    for (index, raw, expected_scheme, outcome) in unsupported_results {
        assert_eq!(
            outcome,
            Err(TrackerDiscoverySettingsRefusal::UnsupportedTrackerScheme {
                index,
                url: raw.to_owned(),
                scheme: expected_scheme.to_owned(),
            })
        );
    }
    for (index, raw, outcome) in invalid_results {
        assert_eq!(
            outcome,
            Err(TrackerDiscoverySettingsRefusal::InvalidTrackerUrl {
                index,
                url: raw.to_owned(),
            })
        );
    }
} // tracker_url_refuses_unsupported_schemes_and_malformed_urls

// Covers: SW-02@v3, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
// Contract: TrackerDiscoverySettings::defaults constructs the canonical admitted default configuration bound to DiscoveryIdentifier::Tracker with exact default values.
// Arrange: expected tracker URL strings derived from DEFAULT_TRACKER_URLS.
// Act:     call TrackerDiscoverySettings::defaults() and collect its tracker_urls() canonical_url() strings.
// Assert:  member_identifier, schema_version, tracker URLs, and every operational default accessor match declared constants.
#[test]
fn settings_defaults_matches_declared_constants() {
    // Arrange
    let expected_urls: Vec<String> = DEFAULT_TRACKER_URLS
        .iter()
        .map(|url| (*url).to_owned())
        .collect();

    // Act
    let defaults = TrackerDiscoverySettings::defaults();
    let actual_urls: Vec<String> = defaults
        .tracker_urls()
        .iter()
        .map(TrackerEndpointUrl::canonical_url)
        .collect();

    // Assert
    assert_eq!(defaults.member_identifier(), DiscoveryIdentifier::Tracker);
    assert_eq!(
        defaults.schema_version(),
        TrackerDiscoverySettingsSchemaVersion::V1
    );
    assert_eq!(actual_urls, expected_urls);
    assert_eq!(defaults.announce_fan_out(), DEFAULT_ANNOUNCE_FAN_OUT);
    assert_eq!(
        defaults.max_http_response_bytes(),
        DEFAULT_MAX_HTTP_RESPONSE_BYTES
    );
    assert_eq!(
        defaults.max_udp_datagram_bytes(),
        DEFAULT_MAX_UDP_DATAGRAM_BYTES
    );
    assert_eq!(
        defaults.max_candidates_per_query().get(),
        DEFAULT_MAX_CANDIDATES_PER_QUERY
    );
    assert_eq!(
        defaults.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.retry_initial_backoff_millis(),
        DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        defaults.retry_backoff_ceiling_millis(),
        DEFAULT_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(defaults.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
} // settings_defaults_matches_declared_constants

// Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
// Contract: TrackerDiscoverySettingsRefusal is Send + Sync + 'static with non-empty Display and None source across all 20 variants, AdmitTrackerDiscoverySettingsFn binds admit_tracker_discovery_settings, and test-support builders (reusing discovery_port::declaration builders) produce valid admitted settings.
// Arrange: Send+Sync+'static check, function pointer binding, builder deps/params/overrides reusing build_discovery_per_source_candidate_limit, and all 20 TrackerDiscoverySettingsRefusal variants.
// Act:     build settings and valid JSON via test-support builders and invoke admit_tracker_discovery_settings through AdmitTrackerDiscoverySettingsFn.
// Assert:  admitted settings equal built settings with overridden fields preserved, and every refusal variant has non-empty Display and None source().
#[test]
fn refusal_error_contract_and_test_support_builders_hold() {
    // Arrange
    assert_send_sync_static::<TrackerDiscoverySettingsRefusal>();
    let fn_ptr: AdmitTrackerDiscoverySettingsFn = admit_tracker_discovery_settings;
    let deps = build_admit_tracker_discovery_settings_deps(
        AdmitTrackerDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_tracker_discovery_settings_params(
        AdmitTrackerDiscoverySettingsParamsOverrides::default(),
    );
    let custom_url = build_tracker_endpoint_url(TrackerEndpointUrlOverrides {
        url: Some("http://127.0.0.1:6969/announce".to_owned()),
    });
    let custom_limit =
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(128),
        });
    let overrides = TrackerDiscoverySettingsOverrides {
        tracker_urls: Some(vec![custom_url.clone()]),
        announce_fan_out: Some(4),
        max_candidates_per_query: Some(custom_limit),
        ..Default::default()
    };
    let all_refusals = [
        TrackerDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: 9_000,
            max_bytes: 8_192,
        },
        TrackerDiscoverySettingsRefusal::DocumentNotObject,
        TrackerDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: 17,
            max_keys: 16,
        },
        TrackerDiscoverySettingsRefusal::UnknownSettingKey {
            key: "extra".to_owned(),
        },
        TrackerDiscoverySettingsRefusal::InvalidFieldType {
            field: TrackerDiscoverySettingField::AnnounceFanOut,
        },
        TrackerDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v2".to_owned(),
        },
        TrackerDiscoverySettingsRefusal::UnknownTrackerScheme {
            scheme: "https".to_owned(),
        },
        TrackerDiscoverySettingsRefusal::EmptyTrackerUrls,
        TrackerDiscoverySettingsRefusal::TooManyTrackerUrls {
            actual_count: 17,
            max_count: 16,
        },
        TrackerDiscoverySettingsRefusal::UnsupportedTrackerScheme {
            index: 0,
            url: "https://tracker.example/announce".to_owned(),
            scheme: "https".to_owned(),
        },
        TrackerDiscoverySettingsRefusal::InvalidTrackerUrl {
            index: 0,
            url: "bad".to_owned(),
        },
        TrackerDiscoverySettingsRefusal::AnnounceFanOutOutOfBounds {
            actual: 0,
            min: 1,
            max: 8,
        },
        TrackerDiscoverySettingsRefusal::MaxHttpResponseBytesOutOfBounds {
            actual: 128,
            min: 4_096,
            max: 262_144,
        },
        TrackerDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
            actual: 128,
            min: 512,
            max: 4_096,
        },
        TrackerDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
            actual: 0,
            min: 1,
            max: 256,
        },
        TrackerDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: 10,
            min_millis: 100,
            max_millis: 60_000,
        },
        TrackerDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
            actual_millis: 10,
            min_millis: 50,
            max_millis: 10_000,
        },
        TrackerDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
            actual_millis: 10,
            min_millis: 100,
            max_millis: 60_000,
        },
        TrackerDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
            initial_millis: 500,
            ceiling_millis: 250,
        },
        TrackerDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
            actual: 9,
            min: 0,
            max: 8,
        },
    ];

    // Act
    let built = build_tracker_discovery_settings(overrides.clone());
    let json = build_valid_tracker_discovery_settings_json(overrides);
    let admitted = fn_ptr(&deps, params, json);

    // Assert
    assert_eq!(admitted, Ok(built.clone()));
    assert_eq!(built.tracker_urls(), &[custom_url]);
    assert_eq!(built.announce_fan_out(), 4);
    assert_eq!(built.max_candidates_per_query(), custom_limit);
    for refusal in all_refusals {
        assert!(!refusal.to_string().is_empty());
        assert!(refusal.source().is_none());
    }
} // refusal_error_contract_and_test_support_builders_hold
