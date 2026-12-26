//! Unit tests covering closed identifiers, [`DhtBootstrapNode`] parsing, [`DhtDiscoverySettings::defaults`],
//! refusal error traits, and `test-support` builders for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use discovery_port::declaration::{DiscoveryIdentifier, DiscoveryPerSourceCandidateLimit};

use super::{
    AdmitDhtDiscoverySettingsDepsOverrides, AdmitDhtDiscoverySettingsFn,
    AdmitDhtDiscoverySettingsParamsOverrides, DEFAULT_BOOTSTRAP_ENDPOINTS,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_CONCURRENT_LOOKUPS,
    DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_MAX_UDP_DATAGRAM_BYTES, DEFAULT_QUERY_FAN_OUT,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_UDP_BIND_PORT, DhtBootstrapNode, DhtBootstrapNodeOverrides, DhtDiscoverySettingField,
    DhtDiscoverySettings, DhtDiscoverySettingsOverrides, DhtDiscoverySettingsRefusal,
    DhtDiscoverySettingsSchemaVersion, DhtUdpBindScope, MAX_SETTINGS_STRING_BYTES,
    admit_dht_discovery_settings, build_admit_dht_discovery_settings_deps,
    build_admit_dht_discovery_settings_params, build_dht_bootstrap_node,
    build_dht_discovery_settings, build_valid_dht_discovery_settings_json,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

// Covers: XA-01, SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
// Contract: Every closed identifier maps ALL to distinct canonical snake-case spellings in ascending Ord order, round-trips via try_from_name and TryFrom<&str>, and fails closed with its typed refusal on unknown spellings.
// Arrange: ALL slices for DhtDiscoverySettingsSchemaVersion, DhtUdpBindScope, and DhtDiscoverySettingField.
// Act:     project name(), sort fields via BTreeSet, round-trip every spelling, and pass unknown spellings to try_from_name and TryFrom<&str>.
// Assert:  spellings and Ord order match, all known spellings round-trip via both APIs, and unknown spellings return their exact typed refusals.
#[test]
fn closed_identifiers_round_trip_and_refuse_unknown_spellings() {
    // Arrange
    let versions = DhtDiscoverySettingsSchemaVersion::ALL;
    let scopes = DhtUdpBindScope::ALL;
    let fields = DhtDiscoverySettingField::ALL;

    // Act
    let version_names: Vec<&'static str> = versions
        .into_iter()
        .map(DhtDiscoverySettingsSchemaVersion::name)
        .collect();
    let scope_names: Vec<&'static str> = scopes.into_iter().map(DhtUdpBindScope::name).collect();
    let field_names: Vec<&'static str> = fields
        .into_iter()
        .map(DhtDiscoverySettingField::name)
        .collect();
    let bad_version = DhtDiscoverySettingsSchemaVersion::try_from_name("v2");
    let bad_scope = DhtUdpBindScope::try_from("any_addr");
    let bad_field = DhtDiscoverySettingField::try_from_name("unknown_field");
    let ordered_fields: Vec<DhtDiscoverySettingField> = fields
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(version_names, vec!["v1"]);
    assert_eq!(
        scope_names,
        vec![
            "loopback_only",
            "ipv4_unspecified",
            "dual_stack_unspecified"
        ]
    );
    assert_eq!(
        field_names,
        vec![
            "schema_version",
            "bootstrap_nodes",
            "query_fan_out",
            "max_concurrent_lookups",
            "max_candidates_per_query",
            "udp_bind_scope",
            "udp_bind_port",
            "max_udp_datagram_bytes",
            "call_deadline_millis",
            "retry_initial_backoff_millis",
            "retry_backoff_ceiling_millis",
            "max_retry_attempts",
        ]
    );
    assert_eq!(ordered_fields, fields);
    for (variant, name) in versions.into_iter().zip(version_names) {
        assert_eq!(
            DhtDiscoverySettingsSchemaVersion::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(
            DhtDiscoverySettingsSchemaVersion::try_from(name),
            Ok(variant)
        );
    }
    for (variant, name) in scopes.into_iter().zip(scope_names) {
        assert_eq!(DhtUdpBindScope::try_from_name(name), Ok(variant));
        assert_eq!(DhtUdpBindScope::try_from(name), Ok(variant));
    }
    for (variant, name) in fields.into_iter().zip(field_names) {
        assert_eq!(DhtDiscoverySettingField::try_from_name(name), Ok(variant));
        assert_eq!(DhtDiscoverySettingField::try_from(name), Ok(variant));
    }
    assert_eq!(
        bad_version,
        Err(DhtDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v2".to_owned(),
        })
    );
    assert_eq!(
        bad_scope,
        Err(DhtDiscoverySettingsRefusal::UnknownUdpBindScope {
            scope: "any_addr".to_owned(),
        })
    );
    assert_eq!(
        bad_field,
        Err(DhtDiscoverySettingsRefusal::UnknownSettingKey {
            key: "unknown_field".to_owned(),
        })
    );
} // closed_identifiers_round_trip_and_refuse_unknown_spellings

// Covers: XA-01, SW-02@v3, BRANCH-BOOTSTRAP-NODE-ADMIT-VALID
// Contract: DhtBootstrapNode::try_from_endpoint admits valid DNS hostnames, IPv4 literals, and bracketed IPv6 literals with nonzero ports and round-trips endpoint().
// Arrange: one valid DNS endpoint, one valid IPv4 endpoint, and one valid bracketed IPv6 endpoint.
// Act:     parse all three via DhtBootstrapNode::try_from_endpoint.
// Assert:  each parses Ok and preserves host(), port(), and canonical endpoint().
#[test]
fn bootstrap_node_admits_valid_dns_ipv4_and_ipv6_endpoints() {
    // Arrange
    let dns_raw = "router.bittorrent.com:6881";
    let ipv4_raw = "192.0.2.10:1";
    let ipv6_raw = "[2001:db8::42]:65535";

    // Act
    let dns = DhtBootstrapNode::try_from_endpoint(dns_raw, 0);
    let ipv4 = DhtBootstrapNode::try_from_endpoint(ipv4_raw, 1);
    let ipv6 = DhtBootstrapNode::try_from_endpoint(ipv6_raw, 2);

    // Assert
    let dns_node = dns.unwrap_or_else(|err| panic!("expected valid DNS endpoint: {err}"));
    let ipv4_node = ipv4.unwrap_or_else(|err| panic!("expected valid IPv4 endpoint: {err}"));
    let ipv6_node = ipv6.unwrap_or_else(|err| panic!("expected valid IPv6 endpoint: {err}"));
    assert_eq!(dns_node.host(), "router.bittorrent.com");
    assert_eq!(dns_node.port(), 6881);
    assert_eq!(dns_node.endpoint(), dns_raw);
    assert_eq!(ipv4_node.host(), "192.0.2.10");
    assert_eq!(ipv4_node.port(), 1);
    assert_eq!(ipv4_node.endpoint(), ipv4_raw);
    assert_eq!(ipv6_node.host(), "2001:db8::42");
    assert_eq!(ipv6_node.port(), 65535);
    assert_eq!(ipv6_node.endpoint(), ipv6_raw);
} // bootstrap_node_admits_valid_dns_ipv4_and_ipv6_endpoints

// Covers: XA-01, SW-02@v3, BRANCH-BOOTSTRAP-NODE-REFUSE-INVALID
// Contract: DhtBootstrapNode::try_from_endpoint refuses empty, oversized, missing/zero/non-digit/overflowing port, malformed IPv6, and disallowed-character endpoints with exact index and endpoint.
// Arrange: table of 22 malformed bootstrap endpoint strings covering length, port, IPv6 bracket, and host character violations.
// Act:     parse each entry with its table index through DhtBootstrapNode::try_from_endpoint.
// Assert:  every entry returns InvalidBootstrapEndpoint carrying its exact index and endpoint string.
#[test]
fn bootstrap_node_refuses_malformed_endpoints() {
    // Arrange
    let oversized = format!("{}:6881", "a".repeat(MAX_SETTINGS_STRING_BYTES));
    let malformed_cases = [
        "",
        oversized.as_str(),
        "router.bittorrent.com",
        "router.bittorrent.com:0",
        "router.bittorrent.com:65536",
        "router.bittorrent.com:+6881",
        "router.bittorrent.com:abc",
        ":6881",
        "2001:db8::1:6881",
        "[2001:db8::1:6881",
        "[2001:db8::1]",
        "[not-an-ipv6]:6881",
        "user:pass@router.bittorrent.com:6881",
        "router.bittorrent.com/path:6881",
        "router.bittorrent.com?q=1:6881",
        "router bittorrent:6881",
        "router\t.com:6881",
        ".leading.dot:6881",
        "trailing.dot.:6881",
        "double..dot:6881",
        "-leading-hyphen.com:6881",
        "trailing-hyphen-.com:6881",
    ];

    // Act
    let results: Vec<(
        usize,
        &str,
        Result<DhtBootstrapNode, DhtDiscoverySettingsRefusal>,
    )> = malformed_cases
        .into_iter()
        .enumerate()
        .map(|(index, raw)| (index, raw, DhtBootstrapNode::try_from_endpoint(raw, index)))
        .collect();

    // Assert
    for (index, raw, outcome) in results {
        assert_eq!(
            outcome,
            Err(DhtDiscoverySettingsRefusal::InvalidBootstrapEndpoint {
                index,
                endpoint: raw.to_owned(),
            })
        );
    }
} // bootstrap_node_refuses_malformed_endpoints

// Covers: SW-02@v3, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
// Contract: DhtDiscoverySettings::defaults constructs the canonical admitted default configuration bound to DiscoveryIdentifier::Dht with exact default values.
// Arrange: expected bootstrap endpoint strings derived from DEFAULT_BOOTSTRAP_ENDPOINTS.
// Act:     call DhtDiscoverySettings::defaults() and collect its bootstrap_nodes() endpoints.
// Assert:  member_identifier, schema_version, bootstrap endpoints, and every operational default accessor match declared constants.
#[test]
fn settings_defaults_matches_declared_constants() {
    // Arrange
    let expected_endpoints: Vec<String> = DEFAULT_BOOTSTRAP_ENDPOINTS
        .iter()
        .map(|endpoint| (*endpoint).to_owned())
        .collect();

    // Act
    let defaults = DhtDiscoverySettings::defaults();
    let actual_endpoints: Vec<String> = defaults
        .bootstrap_nodes()
        .iter()
        .map(DhtBootstrapNode::endpoint)
        .collect();

    // Assert
    assert_eq!(defaults.member_identifier(), DiscoveryIdentifier::Dht);
    assert_eq!(
        defaults.schema_version(),
        DhtDiscoverySettingsSchemaVersion::V1
    );
    assert_eq!(actual_endpoints, expected_endpoints);
    assert_eq!(defaults.query_fan_out(), DEFAULT_QUERY_FAN_OUT);
    assert_eq!(
        defaults.max_concurrent_lookups(),
        DEFAULT_MAX_CONCURRENT_LOOKUPS
    );
    assert_eq!(
        defaults.max_candidates_per_query().get(),
        DEFAULT_MAX_CANDIDATES_PER_QUERY
    );
    assert_eq!(defaults.udp_bind_scope(), DhtUdpBindScope::Ipv4Unspecified);
    assert_eq!(defaults.udp_bind_port(), DEFAULT_UDP_BIND_PORT);
    assert_eq!(
        defaults.max_udp_datagram_bytes(),
        DEFAULT_MAX_UDP_DATAGRAM_BYTES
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
// Contract: DhtDiscoverySettingsRefusal is Send + Sync + 'static with non-empty Display and None source across all variants, AdmitDhtDiscoverySettingsFn binds admit_dht_discovery_settings, and test-support builders produce valid admitted settings.
// Arrange: Send+Sync+'static check, function pointer binding, builder deps/params/overrides, and all 20 DhtDiscoverySettingsRefusal variants.
// Act:     build settings and valid JSON via test-support builders and invoke admit_dht_discovery_settings through AdmitDhtDiscoverySettingsFn.
// Assert:  admitted settings equal built settings with overridden fields preserved, and every refusal variant has non-empty Display and None source().
#[test]
fn refusal_error_contract_and_test_support_builders_hold() {
    // Arrange
    assert_send_sync_static::<DhtDiscoverySettingsRefusal>();
    let fn_ptr: AdmitDhtDiscoverySettingsFn = admit_dht_discovery_settings;
    let deps =
        build_admit_dht_discovery_settings_deps(AdmitDhtDiscoverySettingsDepsOverrides::default());
    let params = build_admit_dht_discovery_settings_params(
        AdmitDhtDiscoverySettingsParamsOverrides::default(),
    );
    let custom_node = build_dht_bootstrap_node(DhtBootstrapNodeOverrides {
        endpoint: Some("127.0.0.1:6881".to_owned()),
    });
    let overrides = DhtDiscoverySettingsOverrides {
        bootstrap_nodes: Some(vec![custom_node.clone()]),
        max_candidates_per_query: Some(DiscoveryPerSourceCandidateLimit::MAX),
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        ..Default::default()
    };
    let all_refusals = [
        DhtDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: 9_000,
            max_bytes: 8_192,
        },
        DhtDiscoverySettingsRefusal::DocumentNotObject,
        DhtDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: 17,
            max_keys: 16,
        },
        DhtDiscoverySettingsRefusal::UnknownSettingKey {
            key: "extra".to_owned(),
        },
        DhtDiscoverySettingsRefusal::InvalidFieldType {
            field: DhtDiscoverySettingField::QueryFanOut,
        },
        DhtDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v2".to_owned(),
        },
        DhtDiscoverySettingsRefusal::UnknownUdpBindScope {
            scope: "bad".to_owned(),
        },
        DhtDiscoverySettingsRefusal::EmptyBootstrapNodes,
        DhtDiscoverySettingsRefusal::TooManyBootstrapNodes {
            actual_count: 17,
            max_count: 16,
        },
        DhtDiscoverySettingsRefusal::InvalidBootstrapEndpoint {
            index: 0,
            endpoint: "bad".to_owned(),
        },
        DhtDiscoverySettingsRefusal::QueryFanOutOutOfBounds {
            actual: 0,
            min: 1,
            max: 16,
        },
        DhtDiscoverySettingsRefusal::MaxConcurrentLookupsOutOfBounds {
            actual: 0,
            min: 1,
            max: 32,
        },
        DhtDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
            actual: 0,
            min: 1,
            max: 256,
        },
        DhtDiscoverySettingsRefusal::UdpBindPortOutOfBounds {
            actual: 80,
            min_explicit: 1_024,
            max: 65_535,
        },
        DhtDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
            actual: 128,
            min: 512,
            max: 4_096,
        },
        DhtDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: 10,
            min_millis: 100,
            max_millis: 60_000,
        },
        DhtDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
            actual_millis: 10,
            min_millis: 50,
            max_millis: 10_000,
        },
        DhtDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
            actual_millis: 10,
            min_millis: 100,
            max_millis: 60_000,
        },
        DhtDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
            initial_millis: 500,
            ceiling_millis: 250,
        },
        DhtDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
            actual: 9,
            min: 0,
            max: 8,
        },
    ];

    // Act
    let built = build_dht_discovery_settings(overrides.clone());
    let json = build_valid_dht_discovery_settings_json(overrides);
    let admitted = fn_ptr(&deps, params, json);

    // Assert
    assert_eq!(admitted, Ok(built.clone()));
    assert_eq!(built.bootstrap_nodes(), &[custom_node]);
    assert_eq!(
        built.max_candidates_per_query(),
        DiscoveryPerSourceCandidateLimit::MAX
    );
    assert_eq!(built.udp_bind_scope(), DhtUdpBindScope::LoopbackOnly);
    for refusal in all_refusals {
        assert!(!refusal.to_string().is_empty());
        assert!(refusal.source().is_none());
    }
} // refusal_error_contract_and_test_support_builders_hold
