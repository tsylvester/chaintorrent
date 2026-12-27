//! Unit tests covering fail-closed `shipped_defaults` and `AppleNotarizationVerifierSettings::try_new` bounds and cross-field validation for [`super`].

use artifact_verifier_port::declaration::{
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MAX_VERIFIED_ARTIFACT_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES,
};

use super::{
    AppleNotarizationSettingsField, AppleNotarizationSettingsSchemaVersion,
    AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsConstructorParamsOverrides,
    AppleNotarizationVerifierSettingsError, BOUND_PROVENANCE_FORM, BOUND_SIGNED_BUNDLE_FORM,
    BOUND_TARGET_OS, BOUND_VERIFIER_IDENTIFIER, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_CLOCK_SKEW_MILLIS, DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH,
    DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES, DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
    DEFAULT_MAX_TRUSTED_SIGNER_KEYS, DEFAULT_MIN_NOTARIZATION_TICKET_VERSION,
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_RETRY_JITTER_RATIO_BPS,
    DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_TRUSTED_ROOT_ID, HistoricalSignerPolicy,
    MAX_CALL_DEADLINE_MILLIS, MAX_CERTIFICATE_CHAIN_DEPTH, MAX_CLOCK_SKEW_MILLIS,
    MAX_NOTARIZATION_TICKET_VERSION, MAX_RETRY_ATTEMPTS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_RETRY_JITTER_RATIO_BPS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_TRUSTED_ROOT_ID_BYTES,
    MAX_TRUSTED_SIGNER_KEYS_LIMIT, MIN_CALL_DEADLINE_MILLIS, MIN_CERTIFICATE_CHAIN_DEPTH,
    MIN_CLOCK_SKEW_MILLIS, MIN_NOTARIZATION_TICKET_VERSION, MIN_RETRY_ATTEMPTS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_RETRY_JITTER_RATIO_BPS, MIN_RETRY_MAX_BACKOFF_MILLIS,
    MIN_TRUSTED_ROOT_ID_BYTES, MIN_TRUSTED_SIGNER_KEYS, StapledTicketPolicy,
    build_apple_notarization_verifier_settings_constructor_params,
};

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-SHIPPED-DEFAULTS
/// Contract: `shipped_defaults` infallibly constructs fail-closed settings bound to macOS Apple Notarization constants and declared `DEFAULT_*` values.
/// Arrange: no external inputs required.
/// Act: call `AppleNotarizationVerifierSettings::shipped_defaults`.
/// Assert: every configurable getter returns its declared fail-closed default and every constant accessor returns the fixed macOS Apple Notarization binding.
#[test]
fn shipped_defaults_populate_fail_closed_constants_and_macos_bindings() {
    // Arrange
    let expected_root = DEFAULT_TRUSTED_ROOT_ID;

    // Act
    let settings = AppleNotarizationVerifierSettings::shipped_defaults();

    // Assert
    assert_eq!(settings.verifier_identifier(), BOUND_VERIFIER_IDENTIFIER);
    assert_eq!(settings.target_os(), BOUND_TARGET_OS);
    assert_eq!(settings.signed_bundle_form(), BOUND_SIGNED_BUNDLE_FORM);
    assert_eq!(settings.provenance_form(), BOUND_PROVENANCE_FORM);
    assert_eq!(
        settings.schema_version(),
        AppleNotarizationSettingsSchemaVersion::V1
    );
    assert_eq!(settings.trusted_root_id(), expected_root);
    assert_eq!(
        settings.stapled_ticket_policy(),
        StapledTicketPolicy::HardenedRuntime
    );
    assert_eq!(
        settings.min_notarization_ticket_version(),
        DEFAULT_MIN_NOTARIZATION_TICKET_VERSION
    );
    assert_eq!(
        settings.historical_signer_policy(),
        HistoricalSignerPolicy::ValidityWindow
    );
    assert_eq!(
        settings.max_trusted_signer_keys(),
        DEFAULT_MAX_TRUSTED_SIGNER_KEYS
    );
    assert_eq!(
        settings.max_certificate_chain_depth(),
        DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH
    );
    assert_eq!(settings.max_artifact_bytes(), DEFAULT_MAX_ARTIFACT_BYTES);
    assert_eq!(
        settings.max_signature_bundle_bytes(),
        DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES
    );
    assert_eq!(
        settings.max_notarization_receipt_bytes(),
        DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES
    );
    assert_eq!(settings.max_clock_skew_millis(), DEFAULT_CLOCK_SKEW_MILLIS);
    assert_eq!(
        settings.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(settings.max_retry_attempts(), DEFAULT_RETRY_ATTEMPTS);
    assert_eq!(
        settings.retry_initial_backoff_millis(),
        DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        settings.retry_max_backoff_millis(),
        DEFAULT_RETRY_MAX_BACKOFF_MILLIS
    );
    assert_eq!(
        settings.retry_jitter_ratio_bps(),
        DEFAULT_RETRY_JITTER_RATIO_BPS
    );
}

/// Covers: XA-01, XA-08@v2, BRANCH-TRY-NEW-REFUSE-TRUSTED-ROOT-ID-LENGTH, BRANCH-TRY-NEW-REFUSE-TRUSTED-ROOT-ID-CHAR
/// Contract: `try_new` refuses empty or overlong `trusted_root_id` values and refuses any byte outside lowercase ASCII `[a-z0-9._-]`.
/// Arrange: constructor params overridden with empty, 129-byte, uppercase, and path-separator `trusted_root_id` values.
/// Act: invoke `AppleNotarizationVerifierSettings::try_new` on each invalid root identifier.
/// Assert: each call returns the exact `InvalidTrustedRootIdLength` or `InvalidTrustedRootIdCharacter` refusal with precise byte counts/offsets.
#[test]
fn try_new_refuses_invalid_trusted_root_id_length_and_characters() {
    // Arrange
    let overlong_len = MAX_TRUSTED_ROOT_ID_BYTES.saturating_add(1);
    let empty_params = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some(String::new()),
            ..Default::default()
        },
    );
    let overlong_params = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("a".repeat(overlong_len)),
            ..Default::default()
        },
    );
    let bad_char_params = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("apple-Root/1".to_owned()),
            ..Default::default()
        },
    );

    // Act
    let empty_res = AppleNotarizationVerifierSettings::try_new(empty_params);
    let overlong_res = AppleNotarizationVerifierSettings::try_new(overlong_params);
    let bad_char_res = AppleNotarizationVerifierSettings::try_new(bad_char_params);

    // Assert
    assert_eq!(
        empty_res,
        Err(
            AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdLength {
                min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
                max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
                actual_bytes: 0,
            }
        )
    );
    assert_eq!(
        overlong_res,
        Err(
            AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdLength {
                min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
                max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
                actual_bytes: overlong_len,
            }
        )
    );
    assert_eq!(
        bad_char_res,
        Err(
            AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdCharacter { byte_index: 6 }
        )
    );
}

/// Covers: SI-04@v2, XA-08@v2, S30@v2, BRANCH-TRY-NEW-REFUSE-TRUST-OR-CEILING-BOUNDS
/// Contract: `try_new` refuses any trust, signer, byte-ceiling, or clock-skew setting outside its declared interval.
/// Arrange: out-of-bounds parameter overrides for all seven trust and ceiling fields.
/// Act: invoke `AppleNotarizationVerifierSettings::try_new` for each case.
/// Assert: every case returns `IntegerSettingOutOfBounds` naming the exact owning `AppleNotarizationSettingsField` and bounds.
#[test]
fn try_new_refuses_trust_and_ceiling_out_of_bounds() {
    // Arrange
    let cases = [
        (
            AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                min_notarization_ticket_version: Some(0),
                ..Default::default()
            },
            AppleNotarizationSettingsField::MinTicketVersion,
            u64::from(MIN_NOTARIZATION_TICKET_VERSION),
            u64::from(MAX_NOTARIZATION_TICKET_VERSION),
            0_u64,
        ),
        (
            AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                min_notarization_ticket_version: Some(
                    MAX_NOTARIZATION_TICKET_VERSION.saturating_add(1),
                ),
                ..Default::default()
            },
            AppleNotarizationSettingsField::MinTicketVersion,
            u64::from(MIN_NOTARIZATION_TICKET_VERSION),
            u64::from(MAX_NOTARIZATION_TICKET_VERSION),
            u64::from(MAX_NOTARIZATION_TICKET_VERSION.saturating_add(1)),
        ),
        (
            AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                max_trusted_signer_keys: Some(MAX_TRUSTED_SIGNER_KEYS_LIMIT.saturating_add(1)),
                ..Default::default()
            },
            AppleNotarizationSettingsField::TrustedKeyLimit,
            u64::try_from(MIN_TRUSTED_SIGNER_KEYS).unwrap_or(1),
            u64::try_from(MAX_TRUSTED_SIGNER_KEYS_LIMIT).unwrap_or(64),
            u64::try_from(MAX_TRUSTED_SIGNER_KEYS_LIMIT.saturating_add(1)).unwrap_or(65),
        ),
        (
            AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                max_certificate_chain_depth: Some(MAX_CERTIFICATE_CHAIN_DEPTH.saturating_add(1)),
                ..Default::default()
            },
            AppleNotarizationSettingsField::CertChainDepth,
            u64::from(MIN_CERTIFICATE_CHAIN_DEPTH),
            u64::from(MAX_CERTIFICATE_CHAIN_DEPTH),
            u64::from(MAX_CERTIFICATE_CHAIN_DEPTH.saturating_add(1)),
        ),
        (
            AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                max_artifact_bytes: Some(MAX_VERIFIED_ARTIFACT_BYTES.saturating_add(1)),
                ..Default::default()
            },
            AppleNotarizationSettingsField::ArtifactByteCeiling,
            MIN_VERIFIED_ARTIFACT_BYTES,
            MAX_VERIFIED_ARTIFACT_BYTES,
            MAX_VERIFIED_ARTIFACT_BYTES.saturating_add(1),
        ),
        (
            AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                max_signature_bundle_bytes: Some(MAX_SIGNATURE_BUNDLE_BYTES.saturating_add(1)),
                ..Default::default()
            },
            AppleNotarizationSettingsField::BundleByteCeiling,
            u64::try_from(MIN_SIGNATURE_BUNDLE_BYTES).unwrap_or(1),
            u64::try_from(MAX_SIGNATURE_BUNDLE_BYTES).unwrap_or(16_384),
            u64::try_from(MAX_SIGNATURE_BUNDLE_BYTES.saturating_add(1)).unwrap_or(16_385),
        ),
        (
            AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                max_notarization_receipt_bytes: Some(
                    MAX_PROVENANCE_PAYLOAD_BYTES.saturating_add(1),
                ),
                ..Default::default()
            },
            AppleNotarizationSettingsField::ReceiptByteCeiling,
            u64::try_from(MIN_PROVENANCE_PAYLOAD_BYTES).unwrap_or(1),
            u64::try_from(MAX_PROVENANCE_PAYLOAD_BYTES).unwrap_or(16_384),
            u64::try_from(MAX_PROVENANCE_PAYLOAD_BYTES.saturating_add(1)).unwrap_or(16_385),
        ),
        (
            AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                max_clock_skew_millis: Some(MAX_CLOCK_SKEW_MILLIS.saturating_add(1)),
                ..Default::default()
            },
            AppleNotarizationSettingsField::ClockSkewMillis,
            MIN_CLOCK_SKEW_MILLIS,
            MAX_CLOCK_SKEW_MILLIS,
            MAX_CLOCK_SKEW_MILLIS.saturating_add(1),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(overrides, _, _, _, _)| {
            let params =
                build_apple_notarization_verifier_settings_constructor_params(overrides.clone());
            AppleNotarizationVerifierSettings::try_new(params)
        })
        .collect();

    // Assert
    for (result, (_, field, min_value, max_value, actual_value)) in results.into_iter().zip(cases) {
        assert_eq!(
            result,
            Err(
                AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                    field,
                    min_value,
                    max_value,
                    actual_value,
                }
            )
        );
    }
}

/// Covers: S30@v2, BRANCH-TRY-NEW-REFUSE-DEADLINE-OR-RETRY-BOUNDS, BRANCH-TRY-NEW-REFUSE-INVERTED-BACKOFF, BRANCH-TRY-NEW-REFUSE-BACKOFF-EXCEEDS-DEADLINE, BRANCH-TRY-NEW-ADMIT-SETTINGS
/// Contract: `try_new` refuses out-of-bounds deadline/retry settings, inverted backoff intervals, and max backoff exceeding call deadline, while admitting valid boundary configurations.
/// Arrange: out-of-bounds deadline/retry cases, inverted backoff, backoff > deadline, and a valid minimal-boundary configuration.
/// Act: invoke `AppleNotarizationVerifierSettings::try_new` on each configuration.
/// Assert: each invalid case returns its exact refusal variant and the valid boundary configuration is admitted with matching getters.
#[test]
fn try_new_enforces_deadline_retry_cross_field_bounds_and_admits_valid_settings() {
    // Arrange
    let deadline_low = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS.saturating_sub(1)),
            ..Default::default()
        },
    );
    let retries_high = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(MAX_RETRY_ATTEMPTS.saturating_add(1)),
            ..Default::default()
        },
    );
    let init_low = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS.saturating_sub(1)),
            ..Default::default()
        },
    );
    let max_high = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            retry_max_backoff_millis: Some(MAX_RETRY_MAX_BACKOFF_MILLIS.saturating_add(1)),
            ..Default::default()
        },
    );
    let jitter_high = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            retry_jitter_ratio_bps: Some(MAX_RETRY_JITTER_RATIO_BPS.saturating_add(1)),
            ..Default::default()
        },
    );
    let inverted_backoff = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            retry_initial_backoff_millis: Some(1_500),
            retry_max_backoff_millis: Some(1_000),
            ..Default::default()
        },
    );
    let backoff_over_deadline = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            call_deadline_millis: Some(500),
            retry_initial_backoff_millis: Some(100),
            retry_max_backoff_millis: Some(1_000),
            ..Default::default()
        },
    );
    let valid_min = build_apple_notarization_verifier_settings_constructor_params(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("a".to_owned()),
            stapled_ticket_policy: Some(StapledTicketPolicy::StapledOnly),
            min_notarization_ticket_version: Some(MAX_NOTARIZATION_TICKET_VERSION),
            historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
            max_trusted_signer_keys: Some(MIN_TRUSTED_SIGNER_KEYS),
            max_certificate_chain_depth: Some(MIN_CERTIFICATE_CHAIN_DEPTH),
            max_artifact_bytes: Some(MIN_VERIFIED_ARTIFACT_BYTES),
            max_signature_bundle_bytes: Some(MIN_SIGNATURE_BUNDLE_BYTES),
            max_notarization_receipt_bytes: Some(MIN_PROVENANCE_PAYLOAD_BYTES),
            max_clock_skew_millis: Some(MIN_CLOCK_SKEW_MILLIS),
            call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
            max_retry_attempts: Some(MIN_RETRY_ATTEMPTS),
            retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
            retry_max_backoff_millis: Some(MIN_RETRY_MAX_BACKOFF_MILLIS),
            retry_jitter_ratio_bps: Some(MIN_RETRY_JITTER_RATIO_BPS),
            ..Default::default()
        },
    );

    // Act
    let r_deadline = AppleNotarizationVerifierSettings::try_new(deadline_low);
    let r_retries = AppleNotarizationVerifierSettings::try_new(retries_high);
    let r_init = AppleNotarizationVerifierSettings::try_new(init_low);
    let r_max = AppleNotarizationVerifierSettings::try_new(max_high);
    let r_jitter = AppleNotarizationVerifierSettings::try_new(jitter_high);
    let r_inv = AppleNotarizationVerifierSettings::try_new(inverted_backoff);
    let r_over = AppleNotarizationVerifierSettings::try_new(backoff_over_deadline);
    let r_valid = AppleNotarizationVerifierSettings::try_new(valid_min);

    // Assert
    assert_eq!(
        r_deadline,
        Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field: AppleNotarizationSettingsField::CallDeadlineMillis,
                min_value: MIN_CALL_DEADLINE_MILLIS,
                max_value: MAX_CALL_DEADLINE_MILLIS,
                actual_value: MIN_CALL_DEADLINE_MILLIS.saturating_sub(1),
            }
        )
    );
    assert_eq!(
        r_retries,
        Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field: AppleNotarizationSettingsField::RetryAttempts,
                min_value: u64::from(MIN_RETRY_ATTEMPTS),
                max_value: u64::from(MAX_RETRY_ATTEMPTS),
                actual_value: u64::from(MAX_RETRY_ATTEMPTS.saturating_add(1)),
            }
        )
    );
    assert_eq!(
        r_init,
        Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field: AppleNotarizationSettingsField::InitialBackoffMillis,
                min_value: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_value: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
                actual_value: MIN_RETRY_INITIAL_BACKOFF_MILLIS.saturating_sub(1),
            }
        )
    );
    assert_eq!(
        r_max,
        Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field: AppleNotarizationSettingsField::MaxBackoffMillis,
                min_value: MIN_RETRY_MAX_BACKOFF_MILLIS,
                max_value: MAX_RETRY_MAX_BACKOFF_MILLIS,
                actual_value: MAX_RETRY_MAX_BACKOFF_MILLIS.saturating_add(1),
            }
        )
    );
    assert_eq!(
        r_jitter,
        Err(
            AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field: AppleNotarizationSettingsField::JitterRatioBps,
                min_value: u64::from(MIN_RETRY_JITTER_RATIO_BPS),
                max_value: u64::from(MAX_RETRY_JITTER_RATIO_BPS),
                actual_value: u64::from(MAX_RETRY_JITTER_RATIO_BPS.saturating_add(1)),
            }
        )
    );
    assert_eq!(
        r_inv,
        Err(
            AppleNotarizationVerifierSettingsError::InitialBackoffExceedsMaxBackoff {
                initial_backoff_millis: 1_500,
                max_backoff_millis: 1_000,
            }
        )
    );
    assert_eq!(
        r_over,
        Err(
            AppleNotarizationVerifierSettingsError::MaxBackoffExceedsCallDeadline {
                max_backoff_millis: 1_000,
                call_deadline_millis: 500,
            }
        )
    );
    let Ok(admitted) = r_valid else {
        assert!(r_valid.is_ok());
        return;
    };
    assert_eq!(admitted.trusted_root_id(), "a");
    assert_eq!(
        admitted.stapled_ticket_policy(),
        StapledTicketPolicy::StapledOnly
    );
    assert_eq!(
        admitted.historical_signer_policy(),
        HistoricalSignerPolicy::ActiveOnly
    );
    assert_eq!(admitted.call_deadline_millis(), MIN_CALL_DEADLINE_MILLIS);
}
