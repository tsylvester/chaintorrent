//! Unit tests proving [`super::admit_os_clock_settings`], [`OsClockSettings`] inspection, [`OsClockConfigurationRefusal`] formatting/error traits, `test-support` builders/function mock, and `proptest`-seeded valid/malformed settings generators.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use clock_port::declaration::{ClockAuthorityScope, ClockDeclarationError};
use proptest::test_runner::TestRunner;

use super::admit_os_clock_settings;
use super::interface::{
    AdmitOsClockSettingsFn, DEFAULT_CALL_DEADLINE_MILLIS, MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH,
    MAX_CALL_DEADLINE_MILLIS, MAX_SETTINGS_OBJECT_KEYS, MIN_CALL_DEADLINE_MILLIS,
    OsClockConfigurationRefusal, OsClockSettingKey,
};
use super::mock::{
    AdmitOsClockSettingsDepsOverrides, AdmitOsClockSettingsParamsOverrides,
    DEFAULT_MOCK_AUTHORITY_SCOPE, OsClockSettingsJsonOverrides, OsClockSettingsOverrides,
    OsClockSettingsPayloadCorruptions, build_admit_os_clock_settings_deps,
    build_admit_os_clock_settings_params, build_os_clock_settings, build_os_clock_settings_json,
    generate_malformed_os_clock_settings_documents, generate_valid_os_clock_settings_documents,
    invalidate_os_clock_settings_payload, mock_admit_os_clock_settings,
};
use super::mock_generators::{
    malformed_os_clock_settings_document_strategy, settings_proptest_config,
    valid_os_clock_settings_document_strategy,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ADMIT-PAYLOAD-REFUSED
/// Contract: admit_os_clock_settings narrows untrusted JSON on entry and propagates OsClockSettingsPayload::try_from refusals unchanged before checking holder_scope_ceiling or deadline bounds.
/// Arrange: fieldless deps, narrow holder_scope_ceiling (WallClockReadOnly), and corrupted JSON documents triggering non-object, too-many-keys, unknown-key, missing-scope, invalid-type, overlong-scope, and unknown-scope refusals.
/// Act: invoke admit_os_clock_settings on each corrupted document.
/// Assert: each call returns the exact upstream payload refusal unchanged, and ClockDeclaration carries a downcastable ClockDeclarationError source.
#[test]
fn admit_os_clock_settings_propagates_payload_refusals_before_ceiling_or_bounds() {
    // Arrange
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
    let narrow_params = build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
        holder_scope_ceiling: Some(ClockAuthorityScope::WallClockReadOnly),
    });
    let cases = [
        (
            "BRANCH-ADMIT-PAYLOAD-REFUSED:non-object",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                replacement_document: Some(serde_json::Value::Null),
                ..Default::default()
            }),
            OsClockConfigurationRefusal::ExpectedJsonObject,
        ),
        (
            "BRANCH-ADMIT-PAYLOAD-REFUSED:too-many-keys",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions::default()),
            OsClockConfigurationRefusal::TooManySettingKeys {
                actual_key_count: 3,
                max_key_count: MAX_SETTINGS_OBJECT_KEYS,
            },
        ),
        (
            "BRANCH-ADMIT-PAYLOAD-REFUSED:unknown-key",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_call_deadline_millis: true,
                extra_entries: Some(BTreeMap::from([(
                    String::from("unknown_setting"),
                    serde_json::Value::Bool(true),
                )])),
                ..Default::default()
            }),
            OsClockConfigurationRefusal::UnknownSettingKey,
        ),
        (
            "BRANCH-ADMIT-PAYLOAD-REFUSED:missing-authority-scope",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_authority_scope: true,
                call_deadline_millis: Some(serde_json::Value::Number(0_u64.into())),
                ..Default::default()
            }),
            OsClockConfigurationRefusal::MissingRequiredSetting {
                setting: OsClockSettingKey::AuthorityScope,
            },
        ),
        (
            "BRANCH-ADMIT-PAYLOAD-REFUSED:overlong-authority-scope",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(
                    "a".repeat(MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH.saturating_add(1)),
                )),
                call_deadline_millis: Some(serde_json::Value::Number(0_u64.into())),
                ..Default::default()
            }),
            OsClockConfigurationRefusal::AuthorityScopeSpellingTooLong {
                actual_byte_length: MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH.saturating_add(1),
                max_byte_length: MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-ADMIT-PAYLOAD-REFUSED:unknown-authority-scope",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(String::from("bad_scope"))),
                call_deadline_millis: Some(serde_json::Value::Number(0_u64.into())),
                ..Default::default()
            }),
            OsClockConfigurationRefusal::ClockDeclaration(
                ClockDeclarationError::UnknownClockAuthorityScopeName,
            ),
        ),
        (
            "BRANCH-ADMIT-PAYLOAD-REFUSED:invalid-deadline-type",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(String::from(
                    ClockAuthorityScope::WallAndMonotonicReadAndWait.name(),
                ))),
                call_deadline_millis: Some(serde_json::Value::String(String::from("5000"))),
                ..Default::default()
            }),
            OsClockConfigurationRefusal::InvalidSettingValueType {
                setting: OsClockSettingKey::CallDeadlineMillis,
            },
        ),
    ];

    for (case_name, payload, expected_refusal) in cases {
        // Act
        let result = admit_os_clock_settings(&deps, narrow_params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
        if let Err(refusal @ OsClockConfigurationRefusal::ClockDeclaration(expected_source)) =
            result
        {
            let recovered = refusal
                .source()
                .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
                .copied();
            assert_eq!(recovered, Some(expected_source), "{case_name}");
        }
    }
} // admit_os_clock_settings_propagates_payload_refusals_before_ceiling_or_bounds

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ADMIT-AUTHORITY-SCOPE-EXCEEDS-CEILING
/// Contract: admit_os_clock_settings refuses any requested ClockAuthorityScope not permitted by params.holder_scope_ceiling ahead of deadline bounds checking.
/// Arrange: table of every non-contained (holder_scope_ceiling, requested_scope) pair across ClockAuthorityScope::ALL, including one with out-of-bounds call_deadline_millis (0) to verify check ordering.
/// Act: invoke admit_os_clock_settings on each widening pair.
/// Assert: every pair returns Err(OsClockConfigurationRefusal::AuthorityScopeExceedsHolderCeiling { holder_scope_ceiling, requested_scope }).
#[test]
fn admit_os_clock_settings_refuses_every_widening_authority_scope_pair() {
    // Arrange
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
    let mut widening_pairs = Vec::new();
    for ceiling in ClockAuthorityScope::ALL {
        for requested in ClockAuthorityScope::ALL {
            if !ceiling.permits_scope(requested) {
                widening_pairs.push((ceiling, requested));
            }
        }
    }
    assert!(!widening_pairs.is_empty());

    for (ceiling, requested) in widening_pairs {
        let params = build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
            holder_scope_ceiling: Some(ceiling),
        });
        let payload = build_os_clock_settings_json(OsClockSettingsJsonOverrides {
            authority_scope: Some(requested),
            call_deadline_millis: Some(Some(0_u64)),
        });

        // Act
        let result = admit_os_clock_settings(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                OsClockConfigurationRefusal::AuthorityScopeExceedsHolderCeiling {
                    holder_scope_ceiling: ceiling,
                    requested_scope: requested,
                }
            ),
            "BRANCH-ADMIT-AUTHORITY-SCOPE-EXCEEDS-CEILING:ceiling={}-requested={}",
            ceiling.name(),
            requested.name()
        );
    }
} // admit_os_clock_settings_refuses_every_widening_authority_scope_pair

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ADMIT-CALL-DEADLINE-OUT-OF-BOUNDS
/// Contract: admit_os_clock_settings refuses explicit "call_deadline_millis" below MIN_CALL_DEADLINE_MILLIS (0) or above MAX_CALL_DEADLINE_MILLIS (3_600_000) fail-closed.
/// Arrange: table of out-of-bounds deadlines (0, MAX_CALL_DEADLINE_MILLIS + 1, u64::MAX) paired with an admitting holder_scope_ceiling.
/// Act: invoke admit_os_clock_settings on each out-of-bounds document.
/// Assert: every case returns Err(OsClockConfigurationRefusal::CallDeadlineOutOfBounds { actual_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS }).
#[test]
fn admit_os_clock_settings_refuses_out_of_bounds_call_deadlines() {
    // Arrange
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
    let params =
        build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides::default());
    let cases = [
        (
            "BRANCH-ADMIT-CALL-DEADLINE-OUT-OF-BOUNDS:zero",
            build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                call_deadline_millis: Some(Some(0_u64)),
                ..Default::default()
            }),
            0_u64,
        ),
        (
            "BRANCH-ADMIT-CALL-DEADLINE-OUT-OF-BOUNDS:max-plus-one",
            build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                call_deadline_millis: Some(Some(3_600_001_u64)),
                ..Default::default()
            }),
            3_600_001_u64,
        ),
        (
            "BRANCH-ADMIT-CALL-DEADLINE-OUT-OF-BOUNDS:u64-max",
            build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                call_deadline_millis: Some(Some(u64::MAX)),
                ..Default::default()
            }),
            u64::MAX,
        ),
    ];

    for (case_name, payload, actual_millis) in cases {
        // Act
        let result = admit_os_clock_settings(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(OsClockConfigurationRefusal::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            }),
            "{case_name}"
        );
    }
} // admit_os_clock_settings_refuses_out_of_bounds_call_deadlines

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ADMIT-DEFAULT-CALL-DEADLINE, BRANCH-SETTINGS-INSPECT-AUTHORITY-SCOPE, BRANCH-SETTINGS-INSPECT-CALL-DEADLINE
/// Contract: admit_os_clock_settings applies DEFAULT_CALL_DEADLINE_MILLIS (5_000 ms) when "call_deadline_millis" is omitted, and OsClockSettings accessors return the admitted scope and default deadline.
/// Arrange: valid JSON documents omitting "call_deadline_millis" for each ClockAuthorityScope paired with an admitting holder_scope_ceiling.
/// Act: invoke admit_os_clock_settings and inspect authority_scope() and call_deadline_millis() on the returned OsClockSettings.
/// Assert: every call returns Ok(settings) with settings.authority_scope() == scope and settings.call_deadline_millis() == DEFAULT_CALL_DEADLINE_MILLIS.
#[test]
fn admit_os_clock_settings_applies_default_deadline_when_omitted() {
    // Arrange
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());

    for scope in ClockAuthorityScope::ALL {
        let params = build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
            holder_scope_ceiling: Some(scope),
        });
        let payload = build_os_clock_settings_json(OsClockSettingsJsonOverrides {
            authority_scope: Some(scope),
            call_deadline_millis: Some(None),
        });

        // Act
        let result = admit_os_clock_settings(&deps, params, payload);

        // Assert
        let expected = build_os_clock_settings(OsClockSettingsOverrides {
            authority_scope: Some(scope),
            call_deadline_millis: Some(DEFAULT_CALL_DEADLINE_MILLIS),
        });
        assert_eq!(result, Ok(expected), "scope={}", scope.name());
        if let Ok(settings) = result {
            assert_eq!(settings.authority_scope(), scope);
            assert_eq!(settings.call_deadline_millis(), 5_000_u64);
        }
    }
} // admit_os_clock_settings_applies_default_deadline_when_omitted

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ADMIT-EXPLICIT-CALL-DEADLINE, BRANCH-SETTINGS-INSPECT-AUTHORITY-SCOPE, BRANCH-SETTINGS-INSPECT-CALL-DEADLINE
/// Contract: admit_os_clock_settings admits explicit call_deadline_millis at MIN_CALL_DEADLINE_MILLIS, interior values, and MAX_CALL_DEADLINE_MILLIS across permitted (ceiling, requested) scope pairs, and the production function and function mock match AdmitOsClockSettingsFn.
/// Arrange: table of permitted (holder_scope_ceiling, requested_scope, explicit_deadline) tuples plus typed AdmitOsClockSettingsFn bindings for admit_os_clock_settings and mock_admit_os_clock_settings.
/// Act: invoke admit_os_clock_settings via AdmitOsClockSettingsFn and inspect authority_scope(), call_deadline_millis(), and mock_admit_os_clock_settings defaults.
/// Assert: every case returns Ok matching its exact scope and explicit deadline, and mock_admit_os_clock_settings returns the built default settings.
#[test]
fn admit_os_clock_settings_admits_explicit_deadlines_and_matches_function_signature() {
    // Arrange
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
    let production_fn: AdmitOsClockSettingsFn = admit_os_clock_settings;
    let mock_fn: AdmitOsClockSettingsFn = mock_admit_os_clock_settings;
    let cases = [
        (
            "BRANCH-ADMIT-EXPLICIT-CALL-DEADLINE:min-deadline-exact-scope",
            ClockAuthorityScope::WallClockReadOnly,
            ClockAuthorityScope::WallClockReadOnly,
            MIN_CALL_DEADLINE_MILLIS,
        ),
        (
            "BRANCH-ADMIT-EXPLICIT-CALL-DEADLINE:interior-deadline-narrowed-scope",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::MonotonicReadOnly,
            42_000_u64,
        ),
        (
            "BRANCH-ADMIT-EXPLICIT-CALL-DEADLINE:max-deadline-full-ceiling",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            ClockAuthorityScope::MonotonicReadAndWait,
            MAX_CALL_DEADLINE_MILLIS,
        ),
    ];

    for (case_name, ceiling, requested, deadline_millis) in cases {
        let params = build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
            holder_scope_ceiling: Some(ceiling),
        });
        let payload = build_os_clock_settings_json(OsClockSettingsJsonOverrides {
            authority_scope: Some(requested),
            call_deadline_millis: Some(Some(deadline_millis)),
        });

        // Act
        let result = production_fn(&deps, params, payload);

        // Assert
        assert!(result.is_ok(), "{case_name}: {result:?}");
        if let Ok(settings) = result {
            assert_eq!(settings.authority_scope(), requested, "{case_name}");
            assert_eq!(
                settings.call_deadline_millis(),
                deadline_millis,
                "{case_name}"
            );
        }
    }

    // Act (function mock)
    let mock_outcome = mock_fn(
        &deps,
        build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides::default()),
        serde_json::Value::Null,
    );

    // Assert (function mock)
    assert_eq!(
        mock_outcome,
        Ok(build_os_clock_settings(OsClockSettingsOverrides {
            authority_scope: Some(DEFAULT_MOCK_AUTHORITY_SCOPE),
            call_deadline_millis: Some(DEFAULT_CALL_DEADLINE_MILLIS),
        }))
    );
} // admit_os_clock_settings_admits_explicit_deadlines_and_matches_function_signature

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-CLOCK-DECLARATION, BRANCH-CONFIG-REFUSAL-SOURCE-NONE
/// Contract: OsClockConfigurationRefusal is Send + Sync + 'static, formats all nine variants secret-free using canonical OsClockSettingKey::name and ClockAuthorityScope::name spellings without echoing raw JSON text, exposes ClockDeclarationError via Error::source on ClockDeclaration, and returns None on all eight other variants.
/// Arrange: table of all nine OsClockConfigurationRefusal variants paired with expected canonical tokens and whether Error::source must downcast to ClockDeclarationError.
/// Act: format each refusal via Display and inspect std::error::Error::source(&refusal).
/// Assert: compile-time Send + Sync + 'static bound holds, every Display string contains its expected canonical token, ClockDeclaration downcasts source() to ClockDeclarationError::UnknownClockAuthorityScopeName, all eight other variants return source() == None, and Display does not echo raw untrusted scope text.
#[test]
fn configuration_refusal_display_and_error_source_cover_all_nine_variants() {
    // Arrange
    assert_send_sync_static::<OsClockConfigurationRefusal>();
    let variants: [(&str, OsClockConfigurationRefusal, &str, bool); 9] = [
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-NONE:ExpectedJsonObject",
            OsClockConfigurationRefusal::ExpectedJsonObject,
            "JSON object",
            false,
        ),
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-NONE:TooManySettingKeys",
            OsClockConfigurationRefusal::TooManySettingKeys {
                actual_key_count: 5,
                max_key_count: MAX_SETTINGS_OBJECT_KEYS,
            },
            "5",
            false,
        ),
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-NONE:UnknownSettingKey",
            OsClockConfigurationRefusal::UnknownSettingKey,
            "setting key",
            false,
        ),
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-NONE:MissingRequiredSetting",
            OsClockConfigurationRefusal::MissingRequiredSetting {
                setting: OsClockSettingKey::AuthorityScope,
            },
            "authority_scope",
            false,
        ),
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-NONE:InvalidSettingValueType",
            OsClockConfigurationRefusal::InvalidSettingValueType {
                setting: OsClockSettingKey::CallDeadlineMillis,
            },
            "call_deadline_millis",
            false,
        ),
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-NONE:AuthorityScopeSpellingTooLong",
            OsClockConfigurationRefusal::AuthorityScopeSpellingTooLong {
                actual_byte_length: 70,
                max_byte_length: MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH,
            },
            "authority_scope",
            false,
        ),
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-CLOCK-DECLARATION:ClockDeclaration",
            OsClockConfigurationRefusal::ClockDeclaration(
                ClockDeclarationError::UnknownClockAuthorityScopeName,
            ),
            "authority scope",
            true,
        ),
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-NONE:AuthorityScopeExceedsHolderCeiling",
            OsClockConfigurationRefusal::AuthorityScopeExceedsHolderCeiling {
                holder_scope_ceiling: ClockAuthorityScope::WallClockReadOnly,
                requested_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
            },
            "wall_and_monotonic_read_and_wait",
            false,
        ),
        (
            "BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-NONE:CallDeadlineOutOfBounds",
            OsClockConfigurationRefusal::CallDeadlineOutOfBounds {
                actual_millis: 0,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
            "call_deadline_millis",
            false,
        ),
    ];

    for (case_name, refusal, expected_token, expects_source) in variants {
        // Act
        let rendered = format!("{refusal}");
        let source = refusal.source();

        // Assert
        assert!(
            rendered.contains(expected_token),
            "{case_name}: Display `{rendered}` missing `{expected_token}`"
        );
        if expects_source {
            let recovered = source
                .and_then(|err| err.downcast_ref::<ClockDeclarationError>())
                .copied();
            assert_eq!(
                recovered,
                Some(ClockDeclarationError::UnknownClockAuthorityScopeName),
                "{case_name}"
            );
        } else {
            assert!(source.is_none(), "{case_name}: expected source() == None");
        }
    }

    // Assert secret-free Display does not echo raw untrusted scope text.
    let secret_token = "SECRET_UNTRUSTED_KEY_TOKEN_999";
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
    let params =
        build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides::default());
    let raw_secret_doc = invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
        remove_call_deadline_millis: true,
        authority_scope: Some(serde_json::Value::String(String::from(secret_token))),
        ..Default::default()
    });
    let refusal = admit_os_clock_settings(&deps, params, raw_secret_doc)
        .expect_err("unrecognized secret token scope must be refused");
    assert!(!format!("{refusal}").contains(secret_token));
} // configuration_refusal_display_and_error_source_cover_all_nine_variants

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ADMIT-DEFAULT-CALL-DEADLINE, BRANCH-ADMIT-EXPLICIT-CALL-DEADLINE, BRANCH-ADMIT-PAYLOAD-REFUSED, BRANCH-ADMIT-AUTHORITY-SCOPE-EXCEEDS-CEILING, BRANCH-ADMIT-CALL-DEADLINE-OUT-OF-BOUNDS
/// Contract: generate_valid_os_clock_settings_documents covers all five ClockAuthorityScope variants, omitted deadlines, and boundary extremes and passes admit_os_clock_settings on every sample, while generate_malformed_os_clock_settings_documents fails admit_os_clock_settings on every sample and proptest strategies hold across shrinking runs.
/// Arrange: deterministic seeded batches from generate_valid_os_clock_settings_documents and generate_malformed_os_clock_settings_documents plus proptest TestRunner configured with FileFailurePersistence.
/// Act: run admit_os_clock_settings over every valid and malformed generated sample and drive both proptest strategies.
/// Assert: all five ClockAuthorityScope variants, MIN/DEFAULT/MAX deadlines, and omitted-deadline defaults appear and succeed on the valid batch; every malformed sample fails admit_os_clock_settings; both proptest runs succeed.
#[test]
fn valid_and_malformed_settings_generators_and_proptest_strategies_conform() {
    // Arrange
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
    let valid_samples = generate_valid_os_clock_settings_documents(0xC10C_5E77_0001);
    let malformed_samples = generate_malformed_os_clock_settings_documents(0xC10C_5E77_0002);
    let mut runner = TestRunner::new(settings_proptest_config(file!()));

    // Act
    let mut seen_scopes = BTreeSet::new();
    let mut seen_deadlines = BTreeSet::new();
    let mut seen_omitted_deadline = false;
    for (idx, sample) in valid_samples.iter().enumerate() {
        let omits_deadline = sample.payload.as_object().is_some_and(|object| {
            !object.contains_key(OsClockSettingKey::CallDeadlineMillis.name())
        });
        let admitted = admit_os_clock_settings(&deps, sample.params, sample.payload.clone());
        assert!(
            admitted.is_ok(),
            "valid sample {idx} refused unexpectedly: {admitted:?}"
        );
        if let Ok(settings) = admitted {
            seen_scopes.insert(settings.authority_scope());
            seen_deadlines.insert(settings.call_deadline_millis());
            if omits_deadline {
                assert_eq!(
                    settings.call_deadline_millis(),
                    DEFAULT_CALL_DEADLINE_MILLIS,
                    "omitted-deadline valid sample {idx} must apply DEFAULT_CALL_DEADLINE_MILLIS"
                );
                seen_omitted_deadline = true;
            }
        }
    }

    let mut malformed_error_count = 0_usize;
    for (idx, sample) in malformed_samples.iter().enumerate() {
        let refused = admit_os_clock_settings(&deps, sample.params, sample.payload.clone());
        assert!(
            refused.is_err(),
            "malformed sample {idx} admitted unexpectedly: {refused:?}"
        );
        malformed_error_count = malformed_error_count.saturating_add(1);
    }

    let valid_prop = runner.run(&valid_os_clock_settings_document_strategy(), |sample| {
        let admitted = admit_os_clock_settings(&deps, sample.params, sample.payload);
        proptest::prop_assert!(admitted.is_ok());
        Ok(())
    });
    let malformed_prop = runner.run(&malformed_os_clock_settings_document_strategy(), |sample| {
        let refused = admit_os_clock_settings(&deps, sample.params, sample.payload);
        proptest::prop_assert!(refused.is_err());
        Ok(())
    });

    // Assert
    assert_eq!(seen_scopes.len(), ClockAuthorityScope::ALL.len());
    assert!(seen_deadlines.contains(&MIN_CALL_DEADLINE_MILLIS));
    assert!(seen_deadlines.contains(&DEFAULT_CALL_DEADLINE_MILLIS));
    assert!(seen_deadlines.contains(&MAX_CALL_DEADLINE_MILLIS));
    assert!(seen_omitted_deadline);
    assert_eq!(malformed_error_count, malformed_samples.len());
    assert!(valid_prop.is_ok());
    assert!(malformed_prop.is_ok());
} // valid_and_malformed_settings_generators_and_proptest_strategies_conform
