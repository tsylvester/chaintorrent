//! Unit tests covering `RelayerEndpointUrl`, `RelayerLiabilityCeilings`, and `RelayerRetryBackoffPolicy` validation and backoff computation.

use submission_port::declaration::{
    MAX_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_PERIOD_DURATION_SECONDS, MAX_SPONSOR_UNITS,
    MAX_SUBMISSION_DEADLINE_MILLIS, MIN_QUOTA_ALLOWANCE_UNITS, MIN_QUOTA_PERIOD_DURATION_SECONDS,
    MIN_SPONSOR_UNITS, MIN_SUBMISSION_DEADLINE_MILLIS,
};

use super::{
    MAX_INTENTS_PER_IDENTITY_WINDOW, MAX_RELAYER_BACKOFF_MILLIS, MAX_RELAYER_BACKOFF_MULTIPLIER,
    MAX_RELAYER_ENDPOINT_URL_BYTES, MAX_RELAYER_RETRY_ATTEMPTS, MIN_INTENTS_PER_IDENTITY_WINDOW,
    MIN_RELAYER_BACKOFF_MILLIS, MIN_RELAYER_BACKOFF_MULTIPLIER, MIN_RELAYER_ENDPOINT_URL_BYTES,
    RelayerEndpointUrl, RelayerEndpointUrlConstructorParamsOverrides, RelayerLiabilityCeilings,
    RelayerLiabilityCeilingsConstructorParamsOverrides, RelayerRetryBackoffPolicy,
    RelayerRetryBackoffPolicyConstructorParamsOverrides, RelayerSubmissionSettingsError,
    build_relayer_endpoint_url_constructor_params,
    build_relayer_liability_ceilings_constructor_params,
    build_relayer_retry_backoff_policy_constructor_params,
};

/// Covers: XA-01, BRANCH-ENDPOINT-URL-LENGTH-OUT-OF-BOUNDS
/// Contract: RelayerEndpointUrl::try_new refuses URLs shorter than MIN_RELAYER_ENDPOINT_URL_BYTES (10) or longer than MAX_RELAYER_ENDPOINT_URL_BYTES (2_048).
/// Arrange: a 9-byte URL ("https://a") and a 2_049-byte https:// URL.
/// Act: invoke RelayerEndpointUrl::try_new on both URLs.
/// Assert: both return EndpointUrlLengthOutOfBounds with exact actual, min, and max byte lengths.
#[test]
fn endpoint_url_refuses_too_short_or_too_long() {
    // Arrange
    let short_url = "https://a".to_owned();
    let long_url = format!("https://a/{}", "b".repeat(MAX_RELAYER_ENDPOINT_URL_BYTES));

    // Act
    let short_result = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
        RelayerEndpointUrlConstructorParamsOverrides {
            raw_url: Some(short_url.clone()),
        },
    ));
    let long_result = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
        RelayerEndpointUrlConstructorParamsOverrides {
            raw_url: Some(long_url.clone()),
        },
    ));

    // Assert
    assert_eq!(
        short_result,
        Err(
            RelayerSubmissionSettingsError::EndpointUrlLengthOutOfBounds {
                actual_bytes: short_url.len(),
                min_bytes: MIN_RELAYER_ENDPOINT_URL_BYTES,
                max_bytes: MAX_RELAYER_ENDPOINT_URL_BYTES,
            }
        )
    );
    assert_eq!(
        long_result,
        Err(
            RelayerSubmissionSettingsError::EndpointUrlLengthOutOfBounds {
                actual_bytes: long_url.len(),
                min_bytes: MIN_RELAYER_ENDPOINT_URL_BYTES,
                max_bytes: MAX_RELAYER_ENDPOINT_URL_BYTES,
            }
        )
    );
} // endpoint_url_refuses_too_short_or_too_long

/// Covers: XA-11, BRANCH-ENDPOINT-URL-NON-HTTPS-SCHEME
/// Contract: RelayerEndpointUrl::try_new refuses cleartext http://, uppercase HTTPS://, and non-HTTPS schemes.
/// Arrange: "http://relayer.example/v1", "HTTPS://relayer.example/v1", and "wss://relayer.example/v1".
/// Act: invoke RelayerEndpointUrl::try_new on all three strings.
/// Assert: every call returns EndpointUrlRequiresHttpsScheme.
#[test]
fn endpoint_url_refuses_non_https_schemes() {
    // Arrange
    let http_url = "http://relayer.example/v1".to_owned();
    let upper_url = "HTTPS://relayer.example/v1".to_owned();
    let wss_url = "wss://relayer.example/v1".to_owned();

    // Act
    let r_http = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
        RelayerEndpointUrlConstructorParamsOverrides {
            raw_url: Some(http_url),
        },
    ));
    let r_upper = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
        RelayerEndpointUrlConstructorParamsOverrides {
            raw_url: Some(upper_url),
        },
    ));
    let r_wss = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
        RelayerEndpointUrlConstructorParamsOverrides {
            raw_url: Some(wss_url),
        },
    ));

    // Assert
    assert_eq!(
        r_http,
        Err(RelayerSubmissionSettingsError::EndpointUrlRequiresHttpsScheme)
    );
    assert_eq!(
        r_upper,
        Err(RelayerSubmissionSettingsError::EndpointUrlRequiresHttpsScheme)
    );
    assert_eq!(
        r_wss,
        Err(RelayerSubmissionSettingsError::EndpointUrlRequiresHttpsScheme)
    );
} // endpoint_url_refuses_non_https_schemes

/// Covers: XA-01, XA-11, BRANCH-ENDPOINT-URL-FORBIDDEN-CHARS-OR-COMPONENTS
/// Contract: RelayerEndpointUrl::try_new refuses forbidden chars, userinfo, query/fragment, invalid authority, invalid port, and dot path traversal segments.
/// Arrange: invalid https:// URLs exercising each forbidden character or component class.
/// Act: invoke RelayerEndpointUrl::try_new on each malformed URL.
/// Assert: each returns its exact EndpointUrl* refusal variant.
#[test]
fn endpoint_url_refuses_forbidden_characters_and_components() {
    // Arrange
    let cases = [
        (
            "https://relayer.example/v1 bad",
            RelayerSubmissionSettingsError::EndpointUrlContainsForbiddenCharacter,
        ),
        (
            "https://user:pass@relayer.example/v1",
            RelayerSubmissionSettingsError::EndpointUrlContainsUserinfo,
        ),
        (
            "https://relayer.example/v1?a=1",
            RelayerSubmissionSettingsError::EndpointUrlContainsQueryOrFragment,
        ),
        (
            "https://relayer.example/v1#frag",
            RelayerSubmissionSettingsError::EndpointUrlContainsQueryOrFragment,
        ),
        (
            "https://-bad.example/v1",
            RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority,
        ),
        (
            "https://[::1/v1",
            RelayerSubmissionSettingsError::EndpointUrlInvalidAuthority,
        ),
        (
            "https://relayer.example:0/v1",
            RelayerSubmissionSettingsError::EndpointUrlInvalidPort,
        ),
        (
            "https://relayer.example:0443/v1",
            RelayerSubmissionSettingsError::EndpointUrlInvalidPort,
        ),
        (
            "https://relayer.example:70000/v1",
            RelayerSubmissionSettingsError::EndpointUrlInvalidPort,
        ),
        (
            "https://relayer.example/v1/../secret",
            RelayerSubmissionSettingsError::EndpointUrlInvalidPathTraversal,
        ),
        (
            "https://relayer.example/./v1",
            RelayerSubmissionSettingsError::EndpointUrlInvalidPathTraversal,
        ),
    ];

    // Act
    for (raw, expected_error) in cases {
        let result = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
            RelayerEndpointUrlConstructorParamsOverrides {
                raw_url: Some(raw.to_owned()),
            },
        ));
        // Assert
        assert_eq!(result, Err(expected_error));
    }
} // endpoint_url_refuses_forbidden_characters_and_components

/// Covers: XA-01, XA-11, BRANCH-ENDPOINT-URL-VALID
/// Contract: RelayerEndpointUrl::try_new normalizes valid DNS and bracketed IPv6 https:// URLs, defaults omitted path to "/", and formats via Display.
/// Arrange: valid DNS URL without path, valid DNS URL with port and path, and valid bracketed IPv6 URL with port.
/// Act: construct all three RelayerEndpointUrl values and inspect as_str, host, port, path, and Display.
/// Assert: hosts are normalized to lowercase, omitted path becomes "/", ports match, and Display equals as_str.
#[test]
fn endpoint_url_accepts_and_normalizes_valid_dns_and_ipv6_urls() {
    // Arrange
    let no_path = "https://Relayer.Example".to_owned();
    let with_port = "https://Relay-01.Example.COM:8443/v1/submit".to_owned();
    let ipv6 = "https://[2001:DB8::1]:9443/rpc".to_owned();

    // Act
    let r_no_path = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
        RelayerEndpointUrlConstructorParamsOverrides {
            raw_url: Some(no_path),
        },
    ));
    let r_with_port = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
        RelayerEndpointUrlConstructorParamsOverrides {
            raw_url: Some(with_port),
        },
    ));
    let r_ipv6 = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
        RelayerEndpointUrlConstructorParamsOverrides {
            raw_url: Some(ipv6),
        },
    ));

    // Assert
    let Ok(u1) = r_no_path else {
        assert!(r_no_path.is_ok());
        return;
    };
    let Ok(u2) = r_with_port else {
        assert!(r_with_port.is_ok());
        return;
    };
    let Ok(u3) = r_ipv6 else {
        assert!(r_ipv6.is_ok());
        return;
    };
    assert_eq!(u1.as_str(), "https://relayer.example/");
    assert_eq!(u1.host(), "relayer.example");
    assert_eq!(u1.port(), None);
    assert_eq!(u1.path(), "/");
    assert_eq!(u1.to_string(), "https://relayer.example/");
    assert_eq!(u2.as_str(), "https://relay-01.example.com:8443/v1/submit");
    assert_eq!(u2.host(), "relay-01.example.com");
    assert_eq!(u2.port(), Some(8443));
    assert_eq!(u2.path(), "/v1/submit");
    assert_eq!(u3.as_str(), "https://[2001:db8::1]:9443/rpc");
    assert_eq!(u3.host(), "[2001:db8::1]");
    assert_eq!(u3.port(), Some(9443));
    assert_eq!(u3.path(), "/rpc");
} // endpoint_url_accepts_and_normalizes_valid_dns_and_ipv6_urls

/// Covers: LC-10, LC07, RO-01, BRANCH-LIABILITY-CEILINGS-OUT-OF-BOUNDS-OR-INVERTED
/// Contract: RelayerLiabilityCeilings::try_new refuses out-of-bounds individual ceilings and inverted per-intent/per-identity/global hierarchies.
/// Arrange: parameter sets violating each individual bound and both hierarchy inequalities.
/// Act: invoke RelayerLiabilityCeilings::try_new on each invalid parameter set.
/// Assert: each call returns the exact typed liability-ceiling refusal variant.
#[test]
fn liability_ceilings_refuse_out_of_bounds_and_inverted_hierarchies() {
    // Arrange
    let zero_per_intent = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            max_per_intent_sponsor_units: Some(0),
            ..Default::default()
        },
    );
    let zero_per_identity = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            max_per_identity_window_units: Some(0),
            ..Default::default()
        },
    );
    let zero_global = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            max_global_window_units: Some(0),
            ..Default::default()
        },
    );
    let inverted_intent = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            max_per_intent_sponsor_units: Some(100),
            max_per_identity_window_units: Some(50),
            max_global_window_units: Some(500),
            ..Default::default()
        },
    );
    let inverted_identity = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            max_per_intent_sponsor_units: Some(100),
            max_per_identity_window_units: Some(500),
            max_global_window_units: Some(200),
            ..Default::default()
        },
    );
    let bad_duration = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            quota_window_duration_seconds: Some(0),
            ..Default::default()
        },
    );
    let bad_intents = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            max_intents_per_identity_per_window: Some(0),
            ..Default::default()
        },
    );

    // Act
    let r1 = RelayerLiabilityCeilings::try_new(zero_per_intent);
    let r2 = RelayerLiabilityCeilings::try_new(zero_per_identity);
    let r3 = RelayerLiabilityCeilings::try_new(zero_global);
    let r4 = RelayerLiabilityCeilings::try_new(inverted_intent);
    let r5 = RelayerLiabilityCeilings::try_new(inverted_identity);
    let r6 = RelayerLiabilityCeilings::try_new(bad_duration);
    let r7 = RelayerLiabilityCeilings::try_new(bad_intents);

    // Assert
    assert_eq!(
        r1,
        Err(
            RelayerSubmissionSettingsError::PerIntentSponsorUnitsOutOfBounds {
                actual_units: 0,
                min_units: MIN_SPONSOR_UNITS,
                max_units: MAX_SPONSOR_UNITS,
            }
        )
    );
    assert_eq!(
        r2,
        Err(
            RelayerSubmissionSettingsError::PerIdentityWindowUnitsOutOfBounds {
                actual_units: 0,
                min_units: MIN_QUOTA_ALLOWANCE_UNITS,
                max_units: MAX_QUOTA_ALLOWANCE_UNITS,
            }
        )
    );
    assert_eq!(
        r3,
        Err(
            RelayerSubmissionSettingsError::GlobalWindowUnitsOutOfBounds {
                actual_units: 0,
                min_units: MIN_QUOTA_ALLOWANCE_UNITS,
                max_units: MAX_QUOTA_ALLOWANCE_UNITS,
            }
        )
    );
    assert_eq!(
        r4,
        Err(
            RelayerSubmissionSettingsError::PerIntentExceedsPerIdentityCeiling {
                per_intent_units: 100,
                per_identity_units: 50,
            }
        )
    );
    assert_eq!(
        r5,
        Err(
            RelayerSubmissionSettingsError::PerIdentityExceedsGlobalCeiling {
                per_identity_units: 500,
                global_units: 200,
            }
        )
    );
    assert_eq!(
        r6,
        Err(
            RelayerSubmissionSettingsError::QuotaWindowDurationOutOfBounds {
                actual_seconds: 0,
                min_seconds: MIN_QUOTA_PERIOD_DURATION_SECONDS,
                max_seconds: MAX_QUOTA_PERIOD_DURATION_SECONDS,
            }
        )
    );
    assert_eq!(
        r7,
        Err(
            RelayerSubmissionSettingsError::IntentsPerIdentityWindowOutOfBounds {
                actual_count: 0,
                min_count: MIN_INTENTS_PER_IDENTITY_WINDOW,
                max_count: MAX_INTENTS_PER_IDENTITY_WINDOW,
            }
        )
    );
} // liability_ceilings_refuse_out_of_bounds_and_inverted_hierarchies

/// Covers: LC-10, BRANCH-LIABILITY-CEILINGS-EXPOSURE-OVERFLOW
/// Contract: RelayerLiabilityCeilings::try_new refuses worst-case per-identity exposure exceeding MAX_QUOTA_ALLOWANCE_UNITS via checked multiplication.
/// Arrange: valid individual ceilings with MAX_SPONSOR_UNITS and MAX_INTENTS_PER_IDENTITY_WINDOW whose product (10^16) exceeds 10^14.
/// Act: invoke RelayerLiabilityCeilings::try_new.
/// Assert: returns IdentityWindowExposureExceedsCeiling with exact per_intent_units, max_intents, and MAX_QUOTA_ALLOWANCE_UNITS.
#[test]
fn liability_ceilings_refuse_excessive_worst_case_window_exposure() {
    // Arrange
    let params = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            max_per_intent_sponsor_units: Some(MAX_SPONSOR_UNITS),
            max_per_identity_window_units: Some(MAX_QUOTA_ALLOWANCE_UNITS),
            max_global_window_units: Some(MAX_QUOTA_ALLOWANCE_UNITS),
            max_intents_per_identity_per_window: Some(MAX_INTENTS_PER_IDENTITY_WINDOW),
            ..Default::default()
        },
    );

    // Act
    let result = RelayerLiabilityCeilings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            RelayerSubmissionSettingsError::IdentityWindowExposureExceedsCeiling {
                per_intent_units: MAX_SPONSOR_UNITS,
                max_intents: MAX_INTENTS_PER_IDENTITY_WINDOW,
                max_exposure_units: MAX_QUOTA_ALLOWANCE_UNITS,
            }
        )
    );
} // liability_ceilings_refuse_excessive_worst_case_window_exposure

/// Covers: LC-10, LC07, RO-01, BRANCH-LIABILITY-CEILINGS-VALID
/// Contract: RelayerLiabilityCeilings::try_new accepts valid monotonic ceilings within worst-case exposure and exposes const fn accessors.
/// Arrange: valid RelayerLiabilityCeilingsConstructorParams at exact ceiling boundary (10^12 * 100 == 10^14).
/// Act: construct RelayerLiabilityCeilings and inspect all five accessors.
/// Assert: returns Ok with every accessor matching its configured value.
#[test]
fn liability_ceilings_accept_valid_boundary_configuration() {
    // Arrange
    let params = build_relayer_liability_ceilings_constructor_params(
        RelayerLiabilityCeilingsConstructorParamsOverrides {
            max_per_intent_sponsor_units: Some(MAX_SPONSOR_UNITS),
            max_per_identity_window_units: Some(MAX_QUOTA_ALLOWANCE_UNITS),
            max_global_window_units: Some(MAX_QUOTA_ALLOWANCE_UNITS),
            quota_window_duration_seconds: Some(MAX_QUOTA_PERIOD_DURATION_SECONDS),
            max_intents_per_identity_per_window: Some(100),
        },
    );

    // Act
    let result = RelayerLiabilityCeilings::try_new(params);

    // Assert
    let Ok(ceilings) = result else {
        assert!(result.is_ok());
        return;
    };
    assert_eq!(ceilings.max_per_intent_sponsor_units(), MAX_SPONSOR_UNITS);
    assert_eq!(
        ceilings.max_per_identity_window_units(),
        MAX_QUOTA_ALLOWANCE_UNITS
    );
    assert_eq!(
        ceilings.max_global_window_units(),
        MAX_QUOTA_ALLOWANCE_UNITS
    );
    assert_eq!(
        ceilings.quota_window_duration_seconds(),
        MAX_QUOTA_PERIOD_DURATION_SECONDS
    );
    assert_eq!(ceilings.max_intents_per_identity_per_window(), 100);
} // liability_ceilings_accept_valid_boundary_configuration

/// Covers: XA-01, RO-01, BRANCH-RETRY-BACKOFF-INVALID-BOUNDS
/// Contract: RelayerRetryBackoffPolicy::try_new refuses out-of-range deadlines, retry counts, backoff bounds, inverted initial/max backoff, max backoff exceeding deadline, and out-of-range multipliers.
/// Arrange: parameter sets violating each deadline, retry, backoff, ordering, and multiplier bound.
/// Act: invoke RelayerRetryBackoffPolicy::try_new on each invalid set.
/// Assert: each returns the exact typed refusal error.
#[test]
fn retry_backoff_policy_refuses_invalid_bounds() {
    // Arrange
    let bad_deadline = build_relayer_retry_backoff_policy_constructor_params(
        RelayerRetryBackoffPolicyConstructorParamsOverrides {
            request_deadline_millis: Some(50),
            ..Default::default()
        },
    );
    let bad_retries = build_relayer_retry_backoff_policy_constructor_params(
        RelayerRetryBackoffPolicyConstructorParamsOverrides {
            max_retry_attempts: Some(9),
            ..Default::default()
        },
    );
    let bad_initial = build_relayer_retry_backoff_policy_constructor_params(
        RelayerRetryBackoffPolicyConstructorParamsOverrides {
            initial_backoff_millis: Some(10),
            ..Default::default()
        },
    );
    let inverted_backoff = build_relayer_retry_backoff_policy_constructor_params(
        RelayerRetryBackoffPolicyConstructorParamsOverrides {
            initial_backoff_millis: Some(2_000),
            max_backoff_millis: Some(1_000),
            ..Default::default()
        },
    );
    let exceeds_deadline = build_relayer_retry_backoff_policy_constructor_params(
        RelayerRetryBackoffPolicyConstructorParamsOverrides {
            request_deadline_millis: Some(500),
            initial_backoff_millis: Some(100),
            max_backoff_millis: Some(1_000),
            ..Default::default()
        },
    );
    let bad_multiplier = build_relayer_retry_backoff_policy_constructor_params(
        RelayerRetryBackoffPolicyConstructorParamsOverrides {
            backoff_multiplier: Some(5),
            ..Default::default()
        },
    );

    // Act
    let r1 = RelayerRetryBackoffPolicy::try_new(bad_deadline);
    let r2 = RelayerRetryBackoffPolicy::try_new(bad_retries);
    let r3 = RelayerRetryBackoffPolicy::try_new(bad_initial);
    let r4 = RelayerRetryBackoffPolicy::try_new(inverted_backoff);
    let r5 = RelayerRetryBackoffPolicy::try_new(exceeds_deadline);
    let r6 = RelayerRetryBackoffPolicy::try_new(bad_multiplier);

    // Assert
    assert_eq!(
        r1,
        Err(RelayerSubmissionSettingsError::RequestDeadlineOutOfBounds {
            actual_millis: 50,
            min_millis: MIN_SUBMISSION_DEADLINE_MILLIS,
            max_millis: MAX_SUBMISSION_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        r2,
        Err(
            RelayerSubmissionSettingsError::RetryAttemptsExceedsMaximum {
                actual_attempts: 9,
                max_attempts: MAX_RELAYER_RETRY_ATTEMPTS,
            }
        )
    );
    assert_eq!(
        r3,
        Err(RelayerSubmissionSettingsError::BackoffMillisOutOfBounds {
            actual_millis: 10,
            min_millis: MIN_RELAYER_BACKOFF_MILLIS,
            max_millis: MAX_RELAYER_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        r4,
        Err(
            RelayerSubmissionSettingsError::InitialBackoffExceedsMaxBackoff {
                initial_millis: 2_000,
                max_millis: 1_000,
            }
        )
    );
    assert_eq!(
        r5,
        Err(
            RelayerSubmissionSettingsError::MaxBackoffExceedsRequestDeadline {
                max_backoff_millis: 1_000,
                request_deadline_millis: 500,
            }
        )
    );
    assert_eq!(
        r6,
        Err(
            RelayerSubmissionSettingsError::BackoffMultiplierOutOfBounds {
                actual_multiplier: 5,
                min_multiplier: MIN_RELAYER_BACKOFF_MULTIPLIER,
                max_multiplier: MAX_RELAYER_BACKOFF_MULTIPLIER,
            }
        )
    );
} // retry_backoff_policy_refuses_invalid_bounds

/// Covers: XA-01, RO-01, BRANCH-RETRY-BACKOFF-VALID, BRANCH-RETRY-BACKOFF-DELAY-COMPUTED, BRANCH-RETRY-BACKOFF-ATTEMPT-EXHAUSTED
/// Contract: RelayerRetryBackoffPolicy constructs valid policies, computes clamped exponential backoff via checked multiplication, and returns None when attempt_index >= max_retry_attempts.
/// Arrange: valid policy with max_retry_attempts = 4, initial = 100 ms, max = 1_000 ms, multiplier = 4.
/// Act: construct policy, read accessors, and evaluate backoff_delay_millis_for_attempt for indices 0..=5.
/// Assert: delays are Some(100), Some(400), Some(1_000), Some(1_000), None, None, and accessors match params.
#[test]
fn retry_backoff_policy_computes_clamped_delays_and_exhausts() {
    // Arrange
    let params = build_relayer_retry_backoff_policy_constructor_params(
        RelayerRetryBackoffPolicyConstructorParamsOverrides {
            request_deadline_millis: Some(15_000),
            max_retry_attempts: Some(4),
            initial_backoff_millis: Some(100),
            max_backoff_millis: Some(1_000),
            backoff_multiplier: Some(4),
        },
    );

    // Act
    let result = RelayerRetryBackoffPolicy::try_new(params);

    // Assert
    let Ok(policy) = result else {
        assert!(result.is_ok());
        return;
    };
    assert_eq!(policy.request_deadline_millis(), 15_000);
    assert_eq!(policy.max_retry_attempts(), 4);
    assert_eq!(policy.initial_backoff_millis(), 100);
    assert_eq!(policy.max_backoff_millis(), 1_000);
    assert_eq!(policy.backoff_multiplier(), 4);
    assert_eq!(policy.backoff_delay_millis_for_attempt(0), Some(100));
    assert_eq!(policy.backoff_delay_millis_for_attempt(1), Some(400));
    assert_eq!(policy.backoff_delay_millis_for_attempt(2), Some(1_000));
    assert_eq!(policy.backoff_delay_millis_for_attempt(3), Some(1_000));
    assert_eq!(policy.backoff_delay_millis_for_attempt(4), None);
    assert_eq!(policy.backoff_delay_millis_for_attempt(5), None);
} // retry_backoff_policy_computes_clamped_delays_and_exhausts
