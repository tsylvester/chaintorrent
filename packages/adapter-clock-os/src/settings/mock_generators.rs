//! Deterministic `proptest`-seeded valid and malformed settings document generators with persisted regression replay for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use clock_port::declaration::ClockAuthorityScope;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any, prop_oneof};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    AdmitOsClockSettingsParams, DEFAULT_CALL_DEADLINE_MILLIS,
    MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH, MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS,
};
use super::mock::{
    AdmitOsClockSettingsParamsOverrides, OsClockSettingsJsonOverrides,
    OsClockSettingsPayloadCorruptions, build_admit_os_clock_settings_params,
    build_os_clock_settings_json, invalidate_os_clock_settings_payload,
};

const PERSISTED_REGRESSION_DIRECTORY: &str = "proptest-regressions";
const VALID_SEEDED_SAMPLES: usize = 24;
const MALFORMED_SEEDED_SAMPLES: usize = 24;

/// Paired composition-root caller parameters and untrusted JSON configuration document emitted by [`generate_valid_os_clock_settings_documents`] and [`generate_malformed_os_clock_settings_documents`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsClockSettingsDocumentSample {
    /// Composition-root holder authority ceiling parameter for [`super::admit_os_clock_settings`].
    pub params: AdmitOsClockSettingsParams,
    /// Untrusted JSON configuration document passed to [`super::admit_os_clock_settings`].
    pub payload: serde_json::Value,
}

pub(super) fn settings_proptest_config(source_file: &'static str) -> Config {
    Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            PERSISTED_REGRESSION_DIRECTORY,
        ))),
        source_file: Some(source_file),
        ..Config::default()
    }
}

fn derive_chacha_seed(seed: u64, domain_byte: u8) -> [u8; 32] {
    let le = seed.to_le_bytes();
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let lane = le[idx.checked_rem(8).unwrap_or(0)];
        let offset = u8::try_from(idx).expect("32-byte seed index fits in u8");
        *slot = lane ^ domain_byte.wrapping_add(offset.wrapping_mul(0x9E));
    }
    if out == [0_u8; 32] {
        out[0] = 0xA5;
    }
    out
}

fn seeded_runner(seed: u64, domain_byte: u8) -> TestRunner {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &derive_chacha_seed(seed, domain_byte));
    TestRunner::new_with_rng(settings_proptest_config(file!()), rng)
}

fn admitting_scope_pairs() -> Vec<(ClockAuthorityScope, ClockAuthorityScope)> {
    let mut pairs = Vec::new();
    for ceiling in ClockAuthorityScope::ALL {
        for requested in ClockAuthorityScope::ALL {
            if ceiling.permits_scope(requested) {
                pairs.push((ceiling, requested));
            }
        }
    }
    pairs
}

fn widening_scope_pairs() -> Vec<(ClockAuthorityScope, ClockAuthorityScope)> {
    let mut pairs = Vec::new();
    for ceiling in ClockAuthorityScope::ALL {
        for requested in ClockAuthorityScope::ALL {
            if !ceiling.permits_scope(requested) {
                pairs.push((ceiling, requested));
            }
        }
    }
    pairs
}

pub(super) fn valid_os_clock_settings_document_strategy()
-> BoxedStrategy<OsClockSettingsDocumentSample> {
    let pairs = admitting_scope_pairs();
    let deadline_strategy = prop_oneof![
        Just(None),
        Just(Some(MIN_CALL_DEADLINE_MILLIS)),
        Just(Some(DEFAULT_CALL_DEADLINE_MILLIS)),
        Just(Some(MAX_CALL_DEADLINE_MILLIS)),
        (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).prop_map(Some),
    ];
    (0_usize..pairs.len(), deadline_strategy)
        .prop_map(move |(pair_idx, call_deadline_millis)| {
            let (ceiling, requested) = pairs[pair_idx];
            OsClockSettingsDocumentSample {
                params: build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
                    holder_scope_ceiling: Some(ceiling),
                }),
                payload: build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                    authority_scope: Some(requested),
                    call_deadline_millis: Some(call_deadline_millis),
                }),
            }
        })
        .boxed()
}

pub(super) fn malformed_os_clock_settings_document_strategy()
-> BoxedStrategy<OsClockSettingsDocumentSample> {
    let default_params =
        build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides::default());
    let non_object = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(n.into())),
        "[a-z_]{0,16}".prop_map(serde_json::Value::String),
        Just(serde_json::Value::Array(Vec::new())),
    ]
    .prop_map(move |doc| OsClockSettingsDocumentSample {
        params: default_params,
        payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
            replacement_document: Some(doc),
            ..Default::default()
        }),
    });

    let too_many_keys = "[a-z]{1,8}".prop_map(move |extra_key| {
        let key = if extra_key == "authority_scope" || extra_key == "call_deadline_millis" {
            String::from("extra_key")
        } else {
            extra_key
        };
        OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                extra_entries: Some(BTreeMap::from([(key, serde_json::Value::Bool(true))])),
                ..Default::default()
            }),
        }
    });

    let unknown_key = "[a-z]{1,10}".prop_map(move |raw_key| {
        let key = format!("unknown_{raw_key}");
        OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_call_deadline_millis: true,
                extra_entries: Some(BTreeMap::from([(key, serde_json::Value::Number(1.into()))])),
                ..Default::default()
            }),
        }
    });

    let overlong_scope = (1_usize..=16_usize).prop_map(move |excess| {
        let total = MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH.saturating_add(excess);
        OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String("a".repeat(total))),
                ..Default::default()
            }),
        }
    });

    let unknown_scope = "[a-z]{1,12}".prop_map(move |suffix| OsClockSettingsDocumentSample {
        params: default_params,
        payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
            authority_scope: Some(serde_json::Value::String(format!("bad_scope_{suffix}"))),
            ..Default::default()
        }),
    });

    let widening_pairs = widening_scope_pairs();
    let widening_scope = (0_usize..widening_pairs.len()).prop_map(move |idx| {
        let (ceiling, requested) = widening_pairs[idx];
        OsClockSettingsDocumentSample {
            params: build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
                holder_scope_ceiling: Some(ceiling),
            }),
            payload: build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(requested),
                call_deadline_millis: Some(Some(DEFAULT_CALL_DEADLINE_MILLIS)),
            }),
        }
    });

    let invalid_deadline_type = prop_oneof![
        Just(serde_json::Value::Null),
        (i64::MIN..=-1_i64).prop_map(|n| serde_json::Value::Number(n.into())),
        Just(serde_json::json!(1.5)),
        Just(serde_json::Value::String(String::from("5000"))),
        any::<bool>().prop_map(serde_json::Value::Bool),
        Just(serde_json::Value::Array(Vec::new())),
        Just(serde_json::Value::Object(serde_json::Map::new())),
    ]
    .prop_map(move |bad_deadline| OsClockSettingsDocumentSample {
        params: default_params,
        payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
            call_deadline_millis: Some(bad_deadline),
            ..Default::default()
        }),
    });

    let out_of_bounds_deadline = prop_oneof![
        Just(0_u64),
        (MAX_CALL_DEADLINE_MILLIS.saturating_add(1)..=u64::MAX),
    ]
    .prop_map(move |millis| OsClockSettingsDocumentSample {
        params: default_params,
        payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
            call_deadline_millis: Some(serde_json::Value::Number(millis.into())),
            ..Default::default()
        }),
    });

    prop_oneof![
        non_object,
        too_many_keys,
        unknown_key,
        overlong_scope,
        unknown_scope,
        widening_scope,
        invalid_deadline_type,
        out_of_bounds_deadline,
    ]
    .boxed()
}

fn persisted_valid_regression_fixtures() -> Vec<OsClockSettingsDocumentSample> {
    vec![
        // Persisted valid boundary fixture: exact scope equality with omitted call_deadline_millis.
        OsClockSettingsDocumentSample {
            params: build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
                holder_scope_ceiling: Some(ClockAuthorityScope::WallClockReadOnly),
            }),
            payload: build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                call_deadline_millis: Some(None),
            }),
        },
        // Persisted valid boundary fixture: full scope with MIN_CALL_DEADLINE_MILLIS.
        OsClockSettingsDocumentSample {
            params: build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
                holder_scope_ceiling: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            }),
            payload: build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
                call_deadline_millis: Some(Some(MIN_CALL_DEADLINE_MILLIS)),
            }),
        },
        // Persisted valid boundary fixture: narrowed scope with MAX_CALL_DEADLINE_MILLIS.
        OsClockSettingsDocumentSample {
            params: build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
                holder_scope_ceiling: Some(ClockAuthorityScope::MonotonicReadAndWait),
            }),
            payload: build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
                call_deadline_millis: Some(Some(MAX_CALL_DEADLINE_MILLIS)),
            }),
        },
    ]
}

fn persisted_malformed_regression_fixtures() -> Vec<OsClockSettingsDocumentSample> {
    let default_params =
        build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides::default());
    vec![
        // Persisted reduced malformed fixture: empty JSON object omitting required authority_scope.
        OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_authority_scope: true,
                remove_call_deadline_millis: true,
                ..Default::default()
            }),
        },
        // Persisted reduced malformed fixture: 65-byte authority_scope exceeding 64-byte cap by 1.
        OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(
                    "x".repeat(MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH.saturating_add(1)),
                )),
                ..Default::default()
            }),
        },
        // Persisted reduced malformed fixture: multibyte UTF-8 authority_scope (> 64 bytes, <= 64 chars).
        OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String("é".repeat(33))),
                ..Default::default()
            }),
        },
        // Persisted reduced malformed fixture: float JSON number 5000.0 rejected for call_deadline_millis.
        OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::json!(5000.0)),
                ..Default::default()
            }),
        },
    ]
}

/// Generates valid paired `AdmitOsClockSettingsParams` and JSON documents replaying persisted regression fixtures first, then covering all five [`ClockAuthorityScope`] variants, omitted `call_deadline_millis`, deadline boundary extremes, and `proptest`-seeded interior values.
#[must_use]
pub fn generate_valid_os_clock_settings_documents(seed: u64) -> Vec<OsClockSettingsDocumentSample> {
    let mut samples = persisted_valid_regression_fixtures();

    for scope in ClockAuthorityScope::ALL {
        let exact_params =
            build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
                holder_scope_ceiling: Some(scope),
            });
        for call_deadline_millis in [
            None,
            Some(MIN_CALL_DEADLINE_MILLIS),
            Some(DEFAULT_CALL_DEADLINE_MILLIS),
            Some(MAX_CALL_DEADLINE_MILLIS),
        ] {
            samples.push(OsClockSettingsDocumentSample {
                params: exact_params,
                payload: build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                    authority_scope: Some(scope),
                    call_deadline_millis: Some(call_deadline_millis),
                }),
            });
        }
    }

    let mut runner = seeded_runner(seed, 0x11_u8);
    let strategy = valid_os_clock_settings_document_strategy();
    for _ in 0..VALID_SEEDED_SAMPLES {
        let sample = strategy
            .new_tree(&mut runner)
            .expect("valid settings document strategy produces a value tree")
            .current();
        samples.push(sample);
    }
    samples
}

/// Generates malformed paired `AdmitOsClockSettingsParams` and JSON documents replaying persisted reduced regression fixtures first, then covering every refusal class and `proptest`-seeded malformed samples.
#[must_use]
pub fn generate_malformed_os_clock_settings_documents(
    seed: u64,
) -> Vec<OsClockSettingsDocumentSample> {
    let default_params =
        build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides::default());
    let mut samples = persisted_malformed_regression_fixtures();

    // Non-object JSON values.
    for non_obj in [
        serde_json::Value::Null,
        serde_json::Value::Bool(true),
        serde_json::Value::Number(42_u64.into()),
        serde_json::Value::String(String::from("wall_clock_read_only")),
        serde_json::Value::Array(vec![serde_json::Value::Number(1_u64.into())]),
    ] {
        samples.push(OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                replacement_document: Some(non_obj),
                ..Default::default()
            }),
        });
    }

    // Objects exceeding MAX_SETTINGS_OBJECT_KEYS (3 keys).
    samples.push(OsClockSettingsDocumentSample {
        params: default_params,
        payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
            extra_entries: Some(BTreeMap::from([(
                String::from("third_key"),
                serde_json::Value::Bool(false),
            )])),
            ..Default::default()
        }),
    });

    // Unknown keys (within MAX_SETTINGS_OBJECT_KEYS).
    samples.push(OsClockSettingsDocumentSample {
        params: default_params,
        payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
            remove_call_deadline_millis: true,
            extra_entries: Some(BTreeMap::from([(
                String::from("unknown_key"),
                serde_json::Value::Number(1_u64.into()),
            )])),
            ..Default::default()
        }),
    });

    // Missing required "authority_scope" with only valid optional key present.
    samples.push(OsClockSettingsDocumentSample {
        params: default_params,
        payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
            remove_authority_scope: true,
            ..Default::default()
        }),
    });

    // Non-string "authority_scope" values.
    for bad_scope_value in [
        serde_json::Value::Null,
        serde_json::Value::Bool(false),
        serde_json::Value::Number(1_u64.into()),
        serde_json::Value::Array(Vec::new()),
        serde_json::Value::Object(serde_json::Map::new()),
    ] {
        samples.push(OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(bad_scope_value),
                ..Default::default()
            }),
        });
    }

    // Unrecognized "authority_scope" spellings within byte limit.
    for bad_spelling in ["", "WALL_CLOCK_READ_ONLY", "unknown_scope"] {
        samples.push(OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(String::from(bad_spelling))),
                ..Default::default()
            }),
        });
    }

    // Scopes widening beyond holder_scope_ceiling.
    for (ceiling, requested) in widening_scope_pairs() {
        samples.push(OsClockSettingsDocumentSample {
            params: build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
                holder_scope_ceiling: Some(ceiling),
            }),
            payload: build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(requested),
                call_deadline_millis: Some(Some(DEFAULT_CALL_DEADLINE_MILLIS)),
            }),
        });
    }

    // Non-u64 "call_deadline_millis" values (null, negative, float, string, bool, array, object).
    for bad_deadline in [
        serde_json::Value::Null,
        serde_json::Value::Number((-1_i64).into()),
        serde_json::json!(1.5),
        serde_json::Value::String(String::from("5000")),
        serde_json::Value::Bool(true),
        serde_json::Value::Array(Vec::new()),
        serde_json::Value::Object(serde_json::Map::new()),
    ] {
        samples.push(OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(bad_deadline),
                ..Default::default()
            }),
        });
    }

    // Out-of-bounds "call_deadline_millis" (0 and > MAX_CALL_DEADLINE_MILLIS).
    for oob_millis in [0_u64, MAX_CALL_DEADLINE_MILLIS.saturating_add(1), u64::MAX] {
        samples.push(OsClockSettingsDocumentSample {
            params: default_params,
            payload: invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::Value::Number(oob_millis.into())),
                ..Default::default()
            }),
        });
    }

    let mut runner = seeded_runner(seed, 0x22_u8);
    let strategy = malformed_os_clock_settings_document_strategy();
    for _ in 0..MALFORMED_SEEDED_SAMPLES {
        let sample = strategy
            .new_tree(&mut runner)
            .expect("malformed settings document strategy produces a value tree")
            .current();
        samples.push(sample);
    }
    samples
}
