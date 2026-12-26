//! Persisted regression-fixture replay and seeded `proptest` conformance tests for [`super`].

use std::error::Error;

use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};
use proptest::proptest;

use super::{
    AdmitDhtDiscoverySettingsDepsOverrides, AdmitDhtDiscoverySettingsParamsOverrides,
    MAX_BOOTSTRAP_NODES, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS,
    MAX_MAX_RETRY_ATTEMPTS, MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_UDP_BIND_PORT, MAX_UDP_DATAGRAM_BYTES,
    MIN_BOOTSTRAP_NODES, MIN_CALL_DEADLINE_MILLIS, MIN_EXPLICIT_UDP_BIND_PORT,
    MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS, MIN_QUERY_FAN_OUT,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_UDP_DATAGRAM_BYTES,
    admit_dht_discovery_settings, arb_malformed_dht_discovery_settings_json,
    arb_valid_dht_discovery_settings_json, build_admit_dht_discovery_settings_deps,
    build_admit_dht_discovery_settings_params, build_dht_discovery_settings_fuzz_seed_corpus,
    persisted_dht_discovery_settings_regression_cases, settings_proptest_config,
};

// Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
// Contract: All persisted regression fixtures and deterministic fuzz seed corpus entries match their expected validity and never panic.
// Arrange: builder deps/params, persisted_dht_discovery_settings_regression_cases(), and build_dht_discovery_settings_fuzz_seed_corpus().
// Act:     replay every regression case and parsed fuzz corpus entry through admit_dht_discovery_settings.
// Assert:  both collections are non-empty, every entry matches expected_valid, and every refusal has non-empty Display and None source().
#[test]
fn persisted_regression_cases_and_fuzz_seed_corpus_match_expected_validity() {
    // Arrange
    let deps =
        build_admit_dht_discovery_settings_deps(AdmitDhtDiscoverySettingsDepsOverrides::default());
    let params = build_admit_dht_discovery_settings_params(
        AdmitDhtDiscoverySettingsParamsOverrides::default(),
    );
    let cases = persisted_dht_discovery_settings_regression_cases();
    let corpus = build_dht_discovery_settings_fuzz_seed_corpus();

    // Act
    let case_outcomes: Vec<(&'static str, bool, bool)> = cases
        .into_iter()
        .map(|case| {
            let result = admit_dht_discovery_settings(&deps, params, case.payload);
            if let Err(ref refusal) = result {
                assert!(!refusal.to_string().is_empty());
                assert!(refusal.source().is_none());
            }
            (case.label, case.expected_valid, result.is_ok())
        })
        .collect();
    let corpus_outcomes: Vec<(&'static str, bool, bool)> = corpus
        .into_iter()
        .map(|entry| {
            let parsed = serde_json::from_slice::<serde_json::Value>(&entry.raw_bytes)
                .unwrap_or_else(|err| panic!("corpus entry {} invalid JSON: {err}", entry.label));
            let result = admit_dht_discovery_settings(&deps, params, parsed);
            (entry.label, entry.expected_valid, result.is_ok())
        })
        .collect();

    // Assert
    assert!(!case_outcomes.is_empty());
    assert!(!corpus_outcomes.is_empty());
    for (label, expected_valid, actual_valid) in case_outcomes {
        assert_eq!(actual_valid, expected_valid, "regression case {label}");
    }
    for (label, expected_valid, actual_valid) in corpus_outcomes {
        assert_eq!(actual_valid, expected_valid, "fuzz corpus entry {label}");
    }
} // persisted_regression_cases_and_fuzz_seed_corpus_match_expected_validity

// Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
// Contract: Every document emitted by arb_valid_dht_discovery_settings_json is admitted with all operational bounds and cross-field invariants preserved.
// Arrange: builder deps/params and seeded valid settings JSON payload from arb_valid_dht_discovery_settings_json().
// Act:     invoke admit_dht_discovery_settings on the generated payload.
// Assert:  admission succeeds with DiscoveryIdentifier::Dht and every field satisfies its declared bounds and monotonic backoff invariant.
proptest! {
    #![proptest_config(settings_proptest_config(file!()))]

    #[test]
    fn valid_generated_settings_documents_are_admitted_within_bounds(
        payload in arb_valid_dht_discovery_settings_json()
    ) {
        // Arrange
        let deps = build_admit_dht_discovery_settings_deps(
            AdmitDhtDiscoverySettingsDepsOverrides::default(),
        );
        let params = build_admit_dht_discovery_settings_params(
            AdmitDhtDiscoverySettingsParamsOverrides::default(),
        );

        // Act
        let outcome = admit_dht_discovery_settings(&deps, params, payload);

        // Assert
        let admitted = outcome.unwrap_or_else(|err| panic!("expected valid document: {err}"));
        assert_eq!(admitted.member_identifier(), DiscoveryIdentifier::Dht);
        assert!(
            (MIN_BOOTSTRAP_NODES..=MAX_BOOTSTRAP_NODES).contains(&admitted.bootstrap_nodes().len())
        );
        assert!((MIN_QUERY_FAN_OUT..=MAX_QUERY_FAN_OUT).contains(&admitted.query_fan_out()));
        assert!(
            (MIN_MAX_CONCURRENT_LOOKUPS..=MAX_MAX_CONCURRENT_LOOKUPS)
                .contains(&admitted.max_concurrent_lookups())
        );
        assert!(
            (MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT)
                .contains(&admitted.max_candidates_per_query().get())
        );
        assert!(
            admitted.udp_bind_port() == 0
                || (MIN_EXPLICIT_UDP_BIND_PORT..=MAX_UDP_BIND_PORT)
                    .contains(&admitted.udp_bind_port())
        );
        assert!(
            (MIN_UDP_DATAGRAM_BYTES..=MAX_UDP_DATAGRAM_BYTES)
                .contains(&admitted.max_udp_datagram_bytes())
        );
        assert!(
            (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
                .contains(&admitted.call_deadline_millis())
        );
        assert!(
            (MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
                .contains(&admitted.retry_initial_backoff_millis())
        );
        assert!(
            (MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
                .contains(&admitted.retry_backoff_ceiling_millis())
        );
        assert!(
            admitted.retry_backoff_ceiling_millis() >= admitted.retry_initial_backoff_millis()
        );
        assert!(
            (MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS)
                .contains(&admitted.max_retry_attempts())
        );
    } // valid_generated_settings_documents_are_admitted_within_bounds
}

// Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE, BRANCH-ADMIT-SETTINGS-NOT-OBJECT, BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-SETTINGS-BOOTSTRAP-COUNT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-BOOTSTRAP-ENDPOINT-INVALID, BRANCH-ADMIT-SETTINGS-UNKNOWN-UDP-BIND-SCOPE, BRANCH-ADMIT-SETTINGS-FANOUT-OR-CONCURRENCY-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-UDP-BOUNDS-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL
// Contract: Every document emitted by arb_malformed_dht_discovery_settings_json is refused with a non-empty Display message and None Error::source.
// Arrange: builder deps/params and seeded malformed settings JSON payload from arb_malformed_dht_discovery_settings_json().
// Act:     invoke admit_dht_discovery_settings on the generated malformed payload.
// Assert:  admission returns Err with a non-empty Display message and None Error::source().
proptest! {
    #![proptest_config(settings_proptest_config(file!()))]

    #[test]
    fn malformed_generated_settings_documents_are_refused(
        payload in arb_malformed_dht_discovery_settings_json()
    ) {
        // Arrange
        let deps = build_admit_dht_discovery_settings_deps(
            AdmitDhtDiscoverySettingsDepsOverrides::default(),
        );
        let params = build_admit_dht_discovery_settings_params(
            AdmitDhtDiscoverySettingsParamsOverrides::default(),
        );

        // Act
        let outcome = admit_dht_discovery_settings(&deps, params, payload);

        // Assert
        let refusal = outcome.expect_err("malformed DHT settings document must be refused");
        assert!(!refusal.to_string().is_empty());
        assert!(refusal.source().is_none());
    } // malformed_generated_settings_documents_are_refused
}
