//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_discovery_dht::settings` public and
//! `test-support` boundary intakes (`admit_dht_discovery_settings`, `DhtBootstrapNode::try_from_endpoint`,
//! `DhtDiscoverySettingsSchemaVersion::try_from_name`, `DhtUdpBindScope::try_from_name`, and
//! `DhtDiscoverySettingField::try_from_name`), seeded from `build_dht_discovery_settings_fuzz_seed_corpus`
//! (built over `arb_valid_dht_discovery_settings_json`, `arb_malformed_dht_discovery_settings_json`, and
//! persisted `DhtDiscoverySettingsRegressionCase` fixtures).
//!
//! Configuration: `-max_len=16384 -max_total_time=60 -runs=100000`, cadence: per settings-admission change
//! and milestone verification (bounded per-input length and run/duration budget; reduced failing inputs are
//! persisted as `DhtDiscoverySettingsRegressionCase` fixtures in `src/settings/mock.rs` and replayed by
//! unit tests).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_discovery_dht::settings::{
    AdmitDhtDiscoverySettingsDepsOverrides, AdmitDhtDiscoverySettingsParamsOverrides,
    DhtBootstrapNode, DhtDiscoverySettingField, DhtDiscoverySettingsFuzzSeedCorpus,
    DhtDiscoverySettingsRefusal, DhtDiscoverySettingsSchemaVersion, DhtUdpBindScope,
    MAX_BOOTSTRAP_NODES, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS,
    MAX_MAX_RETRY_ATTEMPTS, MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_UDP_BIND_PORT, MAX_UDP_DATAGRAM_BYTES,
    MIN_BOOTSTRAP_NODES, MIN_CALL_DEADLINE_MILLIS, MIN_EXPLICIT_UDP_BIND_PORT,
    MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS, MIN_QUERY_FAN_OUT,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_UDP_DATAGRAM_BYTES,
    admit_dht_discovery_settings, build_admit_dht_discovery_settings_deps,
    build_admit_dht_discovery_settings_params, build_dht_discovery_settings_fuzz_seed_corpus,
};
use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_INPUT_BYTES: usize = 16_384;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_refusal_invariants(refusal: &DhtDiscoverySettingsRefusal) {
    assert!(!refusal.to_string().is_empty());
    assert!(refusal.source().is_none());
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_dht_discovery_settings_deps(
            AdmitDhtDiscoverySettingsDepsOverrides::default(),
        );
        let params = build_admit_dht_discovery_settings_params(
            AdmitDhtDiscoverySettingsParamsOverrides::default(),
        );
        let corpus: DhtDiscoverySettingsFuzzSeedCorpus =
            build_dht_discovery_settings_fuzz_seed_corpus();
        for entry in corpus {
            let document = serde_json::from_slice::<serde_json::Value>(&entry.raw_bytes)
                .expect("seeded DHT settings corpus entry is valid JSON");
            let result = admit_dht_discovery_settings(&deps, params, document);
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

    let version_by_method = DhtDiscoverySettingsSchemaVersion::try_from_name(text);
    let version_by_trait = DhtDiscoverySettingsSchemaVersion::try_from(text);
    assert_eq!(version_by_method, version_by_trait);
    if let Err(refusal) = version_by_method {
        assert_refusal_invariants(&refusal);
    }

    let scope_by_method = DhtUdpBindScope::try_from_name(text);
    let scope_by_trait = DhtUdpBindScope::try_from(text);
    assert_eq!(scope_by_method, scope_by_trait);
    if let Err(refusal) = scope_by_method {
        assert_refusal_invariants(&refusal);
    }

    let field_by_method = DhtDiscoverySettingField::try_from_name(text);
    let field_by_trait = DhtDiscoverySettingField::try_from(text);
    assert_eq!(field_by_method, field_by_trait);
    if let Err(refusal) = field_by_method {
        assert_refusal_invariants(&refusal);
    }

    match DhtBootstrapNode::try_from_endpoint(text, 0) {
        Ok(node) => {
            assert!(!node.host().is_empty());
            assert_ne!(node.port(), 0);
            assert_eq!(DhtBootstrapNode::try_from_endpoint(&node.endpoint(), 0), Ok(node));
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
    let deps = build_admit_dht_discovery_settings_deps(
        AdmitDhtDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_dht_discovery_settings_params(
        AdmitDhtDiscoverySettingsParamsOverrides::default(),
    );

    match admit_dht_discovery_settings(&deps, params, document) {
        Ok(admitted) => {
            assert_eq!(admitted.member_identifier(), DiscoveryIdentifier::Dht);
            assert!(
                (MIN_BOOTSTRAP_NODES..=MAX_BOOTSTRAP_NODES)
                    .contains(&admitted.bootstrap_nodes().len())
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
