//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_discovery_tracker::settings` public
//! and `test-support` boundary intakes (`admit_tracker_discovery_settings`,
//! `TrackerEndpointUrl::try_from_url`, `TrackerDiscoverySettingsSchemaVersion::try_from_name`,
//! `TrackerEndpointScheme::try_from_name`, and `TrackerDiscoverySettingField::try_from_name`), seeded
//! from `build_tracker_discovery_settings_fuzz_seed_corpus` (built over
//! `arb_valid_tracker_discovery_settings_json`, `arb_malformed_tracker_discovery_settings_json`, and
//! persisted `TrackerDiscoverySettingsRegressionCase` fixtures).
//!
//! Configuration: `-max_len=16384 -max_total_time=60 -runs=100000`, cadence: per settings-admission
//! change and milestone verification (bounded per-input length and run/duration budget; reduced failing
//! inputs are persisted as `TrackerDiscoverySettingsRegressionCase` fixtures in `src/settings/mock.rs`
//! and replayed by unit tests).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_discovery_tracker::settings::{
    AdmitTrackerDiscoverySettingsDepsOverrides, AdmitTrackerDiscoverySettingsParamsOverrides,
    MAX_ANNOUNCE_FAN_OUT, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_HTTP_RESPONSE_BYTES,
    MAX_MAX_RETRY_ATTEMPTS, MAX_MAX_UDP_DATAGRAM_BYTES, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_TRACKER_ENDPOINTS, MIN_ANNOUNCE_FAN_OUT,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_HTTP_RESPONSE_BYTES, MIN_MAX_RETRY_ATTEMPTS,
    MIN_MAX_UDP_DATAGRAM_BYTES, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_TRACKER_ENDPOINTS, TrackerDiscoverySettingField, TrackerDiscoverySettingsFuzzSeedCorpus,
    TrackerDiscoverySettingsRefusal, TrackerDiscoverySettingsSchemaVersion, TrackerEndpointScheme,
    TrackerEndpointUrl, admit_tracker_discovery_settings,
    build_admit_tracker_discovery_settings_deps, build_admit_tracker_discovery_settings_params,
    build_tracker_discovery_settings_fuzz_seed_corpus,
};
use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_INPUT_BYTES: usize = 16_384;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_refusal_invariants(refusal: &TrackerDiscoverySettingsRefusal) {
    assert!(!refusal.to_string().is_empty());
    assert!(refusal.source().is_none());
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_tracker_discovery_settings_deps(
            AdmitTrackerDiscoverySettingsDepsOverrides::default(),
        );
        let params = build_admit_tracker_discovery_settings_params(
            AdmitTrackerDiscoverySettingsParamsOverrides::default(),
        );
        let corpus: TrackerDiscoverySettingsFuzzSeedCorpus =
            build_tracker_discovery_settings_fuzz_seed_corpus();
        for entry in corpus {
            let document = serde_json::from_slice::<serde_json::Value>(&entry.raw_bytes)
                .expect("seeded tracker settings corpus entry is valid JSON");
            let result = admit_tracker_discovery_settings(&deps, params, document);
            assert_eq!(
                result.is_ok(),
                entry.expected_valid,
                "seeded corpus validity mismatch for {}",
                entry.label
            );
            if let Err(refusal) = result {
                assert_refusal_invariants(&refusal);
            }
        }
    });
}

fn exercise_text_boundaries(raw: &[u8]) {
    let Ok(text) = std::str::from_utf8(raw) else {
        return;
    };

    let version_by_method = TrackerDiscoverySettingsSchemaVersion::try_from_name(text);
    let version_by_trait = TrackerDiscoverySettingsSchemaVersion::try_from(text);
    assert_eq!(version_by_method, version_by_trait);
    if let Err(refusal) = version_by_method {
        assert_refusal_invariants(&refusal);
    }

    let scheme_by_method = TrackerEndpointScheme::try_from_name(text);
    let scheme_by_trait = TrackerEndpointScheme::try_from(text);
    assert_eq!(scheme_by_method, scheme_by_trait);
    if let Err(refusal) = scheme_by_method {
        assert_refusal_invariants(&refusal);
    }

    let field_by_method = TrackerDiscoverySettingField::try_from_name(text);
    let field_by_trait = TrackerDiscoverySettingField::try_from(text);
    assert_eq!(field_by_method, field_by_trait);
    if let Err(refusal) = field_by_method {
        assert_refusal_invariants(&refusal);
    }

    match TrackerEndpointUrl::try_from_url(text, 0) {
        Ok(url) => {
            assert!(!url.host().is_empty());
            assert_ne!(url.port(), 0);
            assert_eq!(
                TrackerEndpointUrl::try_from_url(&url.canonical_url(), 0),
                Ok(url)
            );
        }
        Err(refusal) => {
            assert_refusal_invariants(&refusal);
        }
    }
}

fn exercise_json_settings_admission(raw_json: &[u8]) {
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(raw_json) else {
        return;
    };
    let deps = build_admit_tracker_discovery_settings_deps(
        AdmitTrackerDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_tracker_discovery_settings_params(
        AdmitTrackerDiscoverySettingsParamsOverrides::default(),
    );

    match admit_tracker_discovery_settings(&deps, params, document) {
        Ok(admitted) => {
            assert_eq!(admitted.member_identifier(), DiscoveryIdentifier::Tracker);
            assert!(
                (MIN_TRACKER_ENDPOINTS..=MAX_TRACKER_ENDPOINTS)
                    .contains(&admitted.tracker_urls().len())
            );
            assert!(
                (MIN_ANNOUNCE_FAN_OUT..=MAX_ANNOUNCE_FAN_OUT)
                    .contains(&admitted.announce_fan_out())
            );
            assert!(
                (MIN_MAX_HTTP_RESPONSE_BYTES..=MAX_MAX_HTTP_RESPONSE_BYTES)
                    .contains(&admitted.max_http_response_bytes())
            );
            assert!(
                (MIN_MAX_UDP_DATAGRAM_BYTES..=MAX_MAX_UDP_DATAGRAM_BYTES)
                    .contains(&admitted.max_udp_datagram_bytes())
            );
            assert!(
                (MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT)
                    .contains(&admitted.max_candidates_per_query().get())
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
        }
        Err(refusal) => {
            assert_refusal_invariants(&refusal);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_text_boundaries(bounded);
    exercise_json_settings_admission(bounded);
});
