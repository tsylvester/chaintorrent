//! Unit tests for `PaymasterEndpointUrl`, `PaymasterLiabilityBounds`, and `PaymasterRetryBackoffPolicy`.

use submission_port::declaration::{
    MAX_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_PERIOD_DURATION_SECONDS, MAX_SPONSOR_UNITS,
    MAX_SUBMISSION_DEADLINE_MILLIS, MIN_QUOTA_PERIOD_DURATION_SECONDS, MIN_SPONSOR_UNITS,
    MIN_SUBMISSION_DEADLINE_MILLIS,
};

use super::interface::{
    DEFAULT_HTTPS_PORT, MAX_BACKOFF_MILLIS, MAX_ENDPOINT_URL_BYTES, MAX_INITIAL_BACKOFF_MILLIS,
    MAX_RETRY_ATTEMPTS, MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW, MIN_ENDPOINT_URL_BYTES,
    MIN_INITIAL_BACKOFF_MILLIS, PaymasterEndpointUrl, PaymasterLiabilityBounds,
    PaymasterRetryBackoffPolicy, PaymasterSettingKey, PaymasterSettingsConfigurationRefusal,
};
use super::mock::{
    PaymasterEndpointUrlConstructorParamsOverrides,
    PaymasterLiabilityBoundsConstructorParamsOverrides,
    PaymasterRetryBackoffPolicyConstructorParamsOverrides,
    build_paymaster_endpoint_url_constructor_params,
    build_paymaster_liability_bounds_constructor_params,
    build_paymaster_retry_backoff_policy_constructor_params,
};
use super::values::checked_nominal_identity_exposure_units;

/// Covers: XA-01, XA-11, RO-01, BRANCH-ENDPOINT-URL-LENGTH-OUT-OF-BOUNDS, BRANCH-ENDPOINT-URL-NON-HTTPS-REFUSAL, BRANCH-ENDPOINT-URL-FORBIDDEN-COMPONENT-REFUSAL
/// Contract: PaymasterEndpointUrl::try_new refuses out-of-bounds lengths, non-https:// schemes, and URLs containing whitespace, control bytes, '@', '?', or '#'.
/// Arrange: too-short, too-long, plaintext http://, uppercase HTTPS://, credentialed, query, fragment, whitespace, and control-byte URL inputs.
/// Act: call PaymasterEndpointUrl::try_new on each malformed input.
/// Assert: each returns the exact typed endpoint URL refusal variant.
#[test]
fn endpoint_url_refuses_length_scheme_and_forbidden_components() {
    // Arrange
    let too_short = "https://";
    let too_long = format!("https://a.example/{}", "a".repeat(MAX_ENDPOINT_URL_BYTES));
    let plaintext = "http://paymaster.example.invalid";
    let uppercase_scheme = "HTTPS://paymaster.example.invalid";
    let userinfo = "https://user:pass@paymaster.example.invalid/rpc";
    let query = "https://paymaster.example.invalid/rpc?key=1";
    let fragment = "https://paymaster.example.invalid/rpc#frag";
    let space = "https://paymaster.example.invalid/r pc";
    let control = "https://paymaster.example.invalid/rpc\n";

    // Act
    let too_short_res =
        PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
            PaymasterEndpointUrlConstructorParamsOverrides {
                raw_url: Some(too_short.to_owned()),
            },
        ));
    let too_long_res =
        PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
            PaymasterEndpointUrlConstructorParamsOverrides {
                raw_url: Some(too_long.clone()),
            },
        ));
    let plaintext_res =
        PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
            PaymasterEndpointUrlConstructorParamsOverrides {
                raw_url: Some(plaintext.to_owned()),
            },
        ));
    let uppercase_res =
        PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
            PaymasterEndpointUrlConstructorParamsOverrides {
                raw_url: Some(uppercase_scheme.to_owned()),
            },
        ));
    let forbidden_results: Vec<_> = [userinfo, query, fragment, space, control]
        .into_iter()
        .map(|bad| {
            PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
                PaymasterEndpointUrlConstructorParamsOverrides {
                    raw_url: Some(bad.to_owned()),
                },
            ))
        })
        .collect();

    // Assert
    assert_eq!(
        too_short_res,
        Err(
            PaymasterSettingsConfigurationRefusal::EndpointUrlLengthOutOfBounds {
                actual_bytes: too_short.len(),
                min_bytes: MIN_ENDPOINT_URL_BYTES,
                max_bytes: MAX_ENDPOINT_URL_BYTES,
            }
        )
    );
    assert_eq!(
        too_long_res,
        Err(
            PaymasterSettingsConfigurationRefusal::EndpointUrlLengthOutOfBounds {
                actual_bytes: too_long.len(),
                min_bytes: MIN_ENDPOINT_URL_BYTES,
                max_bytes: MAX_ENDPOINT_URL_BYTES,
            }
        )
    );
    assert_eq!(
        plaintext_res,
        Err(PaymasterSettingsConfigurationRefusal::EndpointUrlRequiresHttpsScheme)
    );
    assert_eq!(
        uppercase_res,
        Err(PaymasterSettingsConfigurationRefusal::EndpointUrlRequiresHttpsScheme)
    );
    for res in forbidden_results {
        assert_eq!(
            res,
            Err(PaymasterSettingsConfigurationRefusal::EndpointUrlContainsForbiddenComponent)
        );
    }
} // endpoint_url_refuses_length_scheme_and_forbidden_components

/// Covers: XA-01, XA-11, RO-01, BRANCH-ENDPOINT-URL-INVALID-HOST-OR-PORT-REFUSAL, BRANCH-ENDPOINT-URL-INVALID-PATH-REFUSAL, BRANCH-ENDPOINT-URL-VALID
/// Contract: PaymasterEndpointUrl::try_new refuses invalid DNS/IPv6 hosts, invalid ports, and traversal/invalid paths while admitting valid DNS and bracketed IPv6 HTTPS URLs.
/// Arrange: invalid host, port, and path strings alongside valid DNS default-port, explicit-port, and bracketed IPv6 URLs.
/// Act: call PaymasterEndpointUrl::try_new on each input.
/// Assert: invalid cases fail with exact host/port/path refusals and valid cases expose normalized host, port, path, and Display.
#[test]
fn endpoint_url_validates_host_port_and_path() {
    // Arrange
    let bad_hosts = [
        "https:///rpc",
        "https://-bad.example/rpc",
        "https://bad..example/rpc",
        "https://[not-ipv6]/rpc",
        "https://[::1/rpc",
    ];
    let bad_ports = [
        "https://paymaster.example.invalid:/rpc",
        "https://paymaster.example.invalid:0/rpc",
        "https://paymaster.example.invalid:65536/rpc",
        "https://paymaster.example.invalid:abc/rpc",
        "https://[::1]:0/rpc",
    ];
    let bad_paths = [
        "https://paymaster.example.invalid/../secret",
        "https://paymaster.example.invalid/v1/..",
        "https://paymaster.example.invalid/v1/bad\\path",
    ];

    // Act
    let bad_host_results: Vec<_> = bad_hosts
        .into_iter()
        .map(|bad| {
            PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
                PaymasterEndpointUrlConstructorParamsOverrides {
                    raw_url: Some(bad.to_owned()),
                },
            ))
        })
        .collect();
    let bad_port_results: Vec<_> = bad_ports
        .into_iter()
        .map(|bad| {
            PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
                PaymasterEndpointUrlConstructorParamsOverrides {
                    raw_url: Some(bad.to_owned()),
                },
            ))
        })
        .collect();
    let bad_path_results: Vec<_> = bad_paths
        .into_iter()
        .map(|bad| {
            PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
                PaymasterEndpointUrlConstructorParamsOverrides {
                    raw_url: Some(bad.to_owned()),
                },
            ))
        })
        .collect();
    let dns_default =
        PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
            PaymasterEndpointUrlConstructorParamsOverrides {
                raw_url: Some("https://PayMaster.Example.Invalid".to_owned()),
            },
        ));
    let ipv6_explicit =
        PaymasterEndpointUrl::try_new(build_paymaster_endpoint_url_constructor_params(
            PaymasterEndpointUrlConstructorParamsOverrides {
                raw_url: Some("https://[::1]:8443/v1/bundler".to_owned()),
            },
        ));

    // Assert
    for res in bad_host_results {
        assert_eq!(
            res,
            Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidHost)
        );
    }
    for res in bad_port_results {
        assert_eq!(
            res,
            Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPort)
        );
    }
    for res in bad_path_results {
        assert_eq!(
            res,
            Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPath)
        );
    }
    match dns_default {
        Ok(url) => {
            assert_eq!(url.host(), "paymaster.example.invalid");
            assert_eq!(url.port(), DEFAULT_HTTPS_PORT);
            assert_eq!(url.path(), "");
            assert_eq!(url.as_str(), "https://paymaster.example.invalid");
            assert_eq!(url.to_string(), "https://paymaster.example.invalid");
        }
        Err(err) => assert_eq!(format!("{err}"), "expected valid DNS URL"),
    }
    match ipv6_explicit {
        Ok(url) => {
            assert_eq!(url.host(), "[::1]");
            assert_eq!(url.port(), 8443);
            assert_eq!(url.path(), "/v1/bundler");
            assert_eq!(url.as_str(), "https://[::1]:8443/v1/bundler");
        }
        Err(err) => assert_eq!(format!("{err}"), "expected valid IPv6 URL"),
    }
} // endpoint_url_validates_host_port_and_path

/// Covers: LC-10, LC07, RO-01, BRANCH-LIABILITY-SPONSOR-UNITS-OUT-OF-BOUNDS, BRANCH-LIABILITY-HIERARCHY-VIOLATION, BRANCH-LIABILITY-WINDOW-OR-INTENT-COUNT-OUT-OF-BOUNDS, BRANCH-LIABILITY-EXPOSURE-OVERFLOW, BRANCH-LIABILITY-BOUNDS-VALID
/// Contract: PaymasterLiabilityBounds::try_new enforces unit bounds, monotonic per-intent <= per-identity <= global hierarchy, window/count bounds, and checked nominal exposure arithmetic.
/// Arrange: out-of-bounds unit, inverted hierarchy, out-of-bounds window/count, overflowing exposure inputs, and valid boundary inputs.
/// Act: invoke PaymasterLiabilityBounds::try_new and checked_nominal_identity_exposure_units across all cases.
/// Assert: each invalid input yields its exact refusal and valid bounds expose exact accessors and checked nominal exposure.
#[test]
fn liability_bounds_enforce_lc10_ceilings_hierarchy_and_checked_exposure() {
    // Arrange
    let zero_intent = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            max_sponsor_units_per_intent: Some(0),
            ..Default::default()
        },
    );
    let high_identity = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            max_sponsor_units_per_identity_window: Some(
                MAX_QUOTA_ALLOWANCE_UNITS.saturating_add(1),
            ),
            ..Default::default()
        },
    );
    let high_global = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            max_global_sponsor_units_per_window: Some(MAX_QUOTA_ALLOWANCE_UNITS.saturating_add(1)),
            ..Default::default()
        },
    );
    let inverted_identity = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            max_sponsor_units_per_intent: Some(500),
            max_sponsor_units_per_identity_window: Some(400),
            max_global_sponsor_units_per_window: Some(1_000),
            ..Default::default()
        },
    );
    let inverted_global = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            max_sponsor_units_per_intent: Some(500),
            max_sponsor_units_per_identity_window: Some(1_000),
            max_global_sponsor_units_per_window: Some(900),
            ..Default::default()
        },
    );
    let bad_window = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            liability_window_seconds: Some(MAX_QUOTA_PERIOD_DURATION_SECONDS.saturating_add(1)),
            ..Default::default()
        },
    );
    let bad_intents = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            max_sponsored_intents_per_identity_window: Some(0),
            ..Default::default()
        },
    );
    let valid_max = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            max_sponsor_units_per_intent: Some(MAX_SPONSOR_UNITS),
            max_sponsor_units_per_identity_window: Some(MAX_QUOTA_ALLOWANCE_UNITS),
            max_global_sponsor_units_per_window: Some(MAX_QUOTA_ALLOWANCE_UNITS),
            liability_window_seconds: Some(MAX_QUOTA_PERIOD_DURATION_SECONDS),
            max_sponsored_intents_per_identity_window: Some(
                MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
            ),
        },
    );

    // Act
    let overflow_res = checked_nominal_identity_exposure_units(2_u32, u64::MAX);
    let valid_res = PaymasterLiabilityBounds::try_new(valid_max);

    // Assert
    assert_eq!(
        PaymasterLiabilityBounds::try_new(zero_intent),
        Err(
            PaymasterSettingsConfigurationRefusal::SponsorUnitsOutOfBounds {
                field: PaymasterSettingKey::MaxSponsorUnitsPerIntent,
                actual_units: 0,
                min_units: MIN_SPONSOR_UNITS,
                max_units: MAX_SPONSOR_UNITS,
            }
        )
    );
    assert_eq!(
        PaymasterLiabilityBounds::try_new(high_identity),
        Err(
            PaymasterSettingsConfigurationRefusal::SponsorUnitsOutOfBounds {
                field: PaymasterSettingKey::MaxSponsorUnitsPerIdentityWindow,
                actual_units: MAX_QUOTA_ALLOWANCE_UNITS.saturating_add(1),
                min_units: MIN_SPONSOR_UNITS,
                max_units: MAX_QUOTA_ALLOWANCE_UNITS,
            }
        )
    );
    assert_eq!(
        PaymasterLiabilityBounds::try_new(high_global),
        Err(
            PaymasterSettingsConfigurationRefusal::SponsorUnitsOutOfBounds {
                field: PaymasterSettingKey::MaxGlobalSponsorUnitsPerWindow,
                actual_units: MAX_QUOTA_ALLOWANCE_UNITS.saturating_add(1),
                min_units: MIN_SPONSOR_UNITS,
                max_units: MAX_QUOTA_ALLOWANCE_UNITS,
            }
        )
    );
    assert_eq!(
        PaymasterLiabilityBounds::try_new(inverted_identity),
        Err(
            PaymasterSettingsConfigurationRefusal::IdentityWindowLimitBelowIntentLimit {
                intent_limit_units: 500,
                identity_window_limit_units: 400,
            }
        )
    );
    assert_eq!(
        PaymasterLiabilityBounds::try_new(inverted_global),
        Err(
            PaymasterSettingsConfigurationRefusal::GlobalWindowLimitBelowIdentityLimit {
                identity_window_limit_units: 1_000,
                global_window_limit_units: 900,
            }
        )
    );
    assert_eq!(
        PaymasterLiabilityBounds::try_new(bad_window),
        Err(
            PaymasterSettingsConfigurationRefusal::LiabilityWindowDurationOutOfBounds {
                actual_seconds: MAX_QUOTA_PERIOD_DURATION_SECONDS.saturating_add(1),
                min_seconds: MIN_QUOTA_PERIOD_DURATION_SECONDS,
                max_seconds: MAX_QUOTA_PERIOD_DURATION_SECONDS,
            }
        )
    );
    assert_eq!(
        PaymasterLiabilityBounds::try_new(bad_intents),
        Err(
            PaymasterSettingsConfigurationRefusal::MaxIntentsPerIdentityWindowOutOfBounds {
                actual_count: 0,
                min_count: 1,
                max_count: MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
            }
        )
    );
    assert_eq!(
        overflow_res,
        Err(
            PaymasterSettingsConfigurationRefusal::LiabilityExposureOverflow {
                max_intents: 2_u32,
                max_units_per_intent: u64::MAX,
            }
        )
    );
    match valid_res {
        Ok(bounds) => {
            assert_eq!(bounds.max_sponsor_units_per_intent(), MAX_SPONSOR_UNITS);
            assert_eq!(
                bounds.max_sponsor_units_per_identity_window(),
                MAX_QUOTA_ALLOWANCE_UNITS
            );
            assert_eq!(
                bounds.max_global_sponsor_units_per_window(),
                MAX_QUOTA_ALLOWANCE_UNITS
            );
            assert_eq!(
                bounds.liability_window_seconds(),
                MAX_QUOTA_PERIOD_DURATION_SECONDS
            );
            assert_eq!(
                bounds.max_sponsored_intents_per_identity_window(),
                MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW
            );
            assert_eq!(
                bounds.max_nominal_identity_exposure_units(),
                10_000_000_000_000_000_u64
            );
        }
        Err(err) => assert_eq!(format!("{err}"), "expected valid liability bounds"),
    }
} // liability_bounds_enforce_lc10_ceilings_hierarchy_and_checked_exposure

/// Covers: XA-01, RO-01, BRANCH-RETRY-DEADLINE-OR-ATTEMPTS-OUT-OF-BOUNDS, BRANCH-RETRY-BACKOFF-OUT-OF-BOUNDS, BRANCH-RETRY-POLICY-VALID, BRANCH-RETRY-BACKOFF-EXHAUSTED, BRANCH-RETRY-BACKOFF-COMPUTED
/// Contract: PaymasterRetryBackoffPolicy::try_new enforces deadline, retry, and backoff bounds and computes capped exponential delays returning None once exhausted.
/// Arrange: out-of-bounds deadline, attempts, initial/max backoff, inverted backoff, deadline-exceeding backoff, and valid policy parameters.
/// Act: invoke PaymasterRetryBackoffPolicy::try_new and backoff_delay_millis_for_attempt across attempts 0..=8.
/// Assert: invalid cases fail with exact refusals and valid policy computes exact exponential delays capped at max_backoff_millis and returns None past max_retry_attempts.
#[test]
fn retry_backoff_policy_enforces_bounds_and_computes_capped_exponential_delays() {
    // Arrange
    let low_deadline = build_paymaster_retry_backoff_policy_constructor_params(
        PaymasterRetryBackoffPolicyConstructorParamsOverrides {
            call_deadline_millis: Some(99),
            ..Default::default()
        },
    );
    let high_retries = build_paymaster_retry_backoff_policy_constructor_params(
        PaymasterRetryBackoffPolicyConstructorParamsOverrides {
            max_retry_attempts: Some(MAX_RETRY_ATTEMPTS.saturating_add(1)),
            ..Default::default()
        },
    );
    let low_init = build_paymaster_retry_backoff_policy_constructor_params(
        PaymasterRetryBackoffPolicyConstructorParamsOverrides {
            initial_backoff_millis: Some(49),
            ..Default::default()
        },
    );
    let high_max = build_paymaster_retry_backoff_policy_constructor_params(
        PaymasterRetryBackoffPolicyConstructorParamsOverrides {
            max_backoff_millis: Some(MAX_BACKOFF_MILLIS.saturating_add(1)),
            ..Default::default()
        },
    );
    let inverted_backoff = build_paymaster_retry_backoff_policy_constructor_params(
        PaymasterRetryBackoffPolicyConstructorParamsOverrides {
            call_deadline_millis: Some(5_000),
            max_retry_attempts: Some(2),
            initial_backoff_millis: Some(500),
            max_backoff_millis: Some(250),
        },
    );
    let exceeds_deadline = build_paymaster_retry_backoff_policy_constructor_params(
        PaymasterRetryBackoffPolicyConstructorParamsOverrides {
            call_deadline_millis: Some(1_000),
            max_retry_attempts: Some(2),
            initial_backoff_millis: Some(250),
            max_backoff_millis: Some(1_500),
        },
    );
    let valid_params = build_paymaster_retry_backoff_policy_constructor_params(
        PaymasterRetryBackoffPolicyConstructorParamsOverrides {
            call_deadline_millis: Some(10_000),
            max_retry_attempts: Some(5),
            initial_backoff_millis: Some(200),
            max_backoff_millis: Some(1_000),
        },
    );

    // Act
    let valid = PaymasterRetryBackoffPolicy::try_new(valid_params);

    // Assert
    assert_eq!(
        PaymasterRetryBackoffPolicy::try_new(low_deadline),
        Err(
            PaymasterSettingsConfigurationRefusal::CallDeadlineOutOfBounds {
                actual_millis: 99,
                min_millis: MIN_SUBMISSION_DEADLINE_MILLIS,
                max_millis: MAX_SUBMISSION_DEADLINE_MILLIS,
            }
        )
    );
    assert_eq!(
        PaymasterRetryBackoffPolicy::try_new(high_retries),
        Err(
            PaymasterSettingsConfigurationRefusal::MaxRetryAttemptsOutOfBounds {
                actual_attempts: 9,
                max_attempts: MAX_RETRY_ATTEMPTS,
            }
        )
    );
    assert_eq!(
        PaymasterRetryBackoffPolicy::try_new(low_init),
        Err(
            PaymasterSettingsConfigurationRefusal::InitialBackoffOutOfBounds {
                actual_millis: 49,
                min_millis: MIN_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_INITIAL_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        PaymasterRetryBackoffPolicy::try_new(high_max),
        Err(
            PaymasterSettingsConfigurationRefusal::MaxBackoffOutOfBounds {
                actual_millis: MAX_BACKOFF_MILLIS.saturating_add(1),
                min_millis: MIN_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        PaymasterRetryBackoffPolicy::try_new(inverted_backoff),
        Err(
            PaymasterSettingsConfigurationRefusal::MaxBackoffBelowInitialBackoff {
                initial_millis: 500,
                max_millis: 250,
            }
        )
    );
    assert_eq!(
        PaymasterRetryBackoffPolicy::try_new(exceeds_deadline),
        Err(
            PaymasterSettingsConfigurationRefusal::MaxBackoffExceedsCallDeadline {
                max_backoff_millis: 1_500,
                call_deadline_millis: 1_000,
            }
        )
    );
    match valid {
        Ok(policy) => {
            assert_eq!(policy.call_deadline_millis(), 10_000);
            assert_eq!(policy.max_retry_attempts(), 5);
            assert_eq!(policy.initial_backoff_millis(), 200);
            assert_eq!(policy.max_backoff_millis(), 1_000);
            assert_eq!(policy.backoff_delay_millis_for_attempt(0), Some(200));
            assert_eq!(policy.backoff_delay_millis_for_attempt(1), Some(400));
            assert_eq!(policy.backoff_delay_millis_for_attempt(2), Some(800));
            assert_eq!(policy.backoff_delay_millis_for_attempt(3), Some(1_000));
            assert_eq!(policy.backoff_delay_millis_for_attempt(4), Some(1_000));
            assert_eq!(policy.backoff_delay_millis_for_attempt(5), None);
        }
        Err(err) => assert_eq!(format!("{err}"), "expected valid retry policy"),
    }
} // retry_backoff_policy_enforces_bounds_and_computes_capped_exponential_delays
