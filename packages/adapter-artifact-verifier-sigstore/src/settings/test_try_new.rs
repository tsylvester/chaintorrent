//! Unit tests for `SigstoreVerifierSettings::try_new` bounds and cross-field invariants.

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MAX_VERIFIED_ARTIFACT_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES,
};

use super::{
    MAX_CALL_DEADLINE_MILLIS, MAX_CERTIFICATE_CHAIN_DEPTH, MAX_CLOCK_SKEW_MILLIS,
    MAX_REKOR_CHECKPOINT_QUORUM, MAX_RETRY_ATTEMPTS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_RETRY_JITTER_RATIO_BPS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_TRUSTED_ROOT_ID_BYTES,
    MAX_TRUSTED_SIGNER_KEYS_LIMIT, MIN_CALL_DEADLINE_MILLIS, MIN_CERTIFICATE_CHAIN_DEPTH,
    MIN_CLOCK_SKEW_MILLIS, MIN_REKOR_CHECKPOINT_QUORUM, MIN_RETRY_ATTEMPTS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_RETRY_JITTER_RATIO_BPS, MIN_RETRY_MAX_BACKOFF_MILLIS,
    MIN_TRUSTED_ROOT_ID_BYTES, MIN_TRUSTED_SIGNER_KEYS, SigstoreSettingsField,
    SigstoreVerifierSettings, SigstoreVerifierSettingsConstructorParamsOverrides,
    SigstoreVerifierSettingsError, build_sigstore_verifier_settings_constructor_params,
};

/// Covers: XA-01, XA-08@v2, BRANCH-TRY-NEW-REFUSE-TRUSTED-ROOT-ID-LENGTH, BRANCH-TRY-NEW-REFUSE-TRUSTED-ROOT-ID-CHAR
/// Contract: try_new refuses empty or overlong trusted_root_id values and any byte outside lowercase ASCII [a-z0-9._-].
/// Arrange: constructor params with empty root ID, 129-byte root ID, and uppercase character.
/// Act: invoke SigstoreVerifierSettings::try_new on each variant.
/// Assert: each returns the exact InvalidTrustedRootIdLength or InvalidTrustedRootIdCharacter error.
#[test]
fn try_new_refuses_invalid_trusted_root_id_length_and_characters() {
    // Arrange
    let empty_params = build_sigstore_verifier_settings_constructor_params(
        SigstoreVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some(String::new()),
            ..Default::default()
        },
    );
    let long_params = build_sigstore_verifier_settings_constructor_params(
        SigstoreVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("a".repeat(MAX_TRUSTED_ROOT_ID_BYTES + 1)),
            ..Default::default()
        },
    );
    let upper_params = build_sigstore_verifier_settings_constructor_params(
        SigstoreVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("root-A".to_owned()),
            ..Default::default()
        },
    );

    // Act
    let empty_res = SigstoreVerifierSettings::try_new(empty_params);
    let long_res = SigstoreVerifierSettings::try_new(long_params);
    let upper_res = SigstoreVerifierSettings::try_new(upper_params);

    // Assert
    assert_eq!(
        empty_res,
        Err(SigstoreVerifierSettingsError::InvalidTrustedRootIdLength {
            min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
            max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        long_res,
        Err(SigstoreVerifierSettingsError::InvalidTrustedRootIdLength {
            min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
            max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
            actual_bytes: MAX_TRUSTED_ROOT_ID_BYTES + 1,
        })
    );
    assert_eq!(
        upper_res,
        Err(SigstoreVerifierSettingsError::InvalidTrustedRootIdCharacter { byte_index: 5 })
    );
}

/// Covers: SI-04@v2, XA-08@v2, S30@v2, BRANCH-TRY-NEW-REFUSE-TRUST-OR-CEILING-BOUNDS
/// Contract: try_new refuses out-of-bounds values on every trust, signer, certificate-depth, byte-ceiling, and clock-skew setting.
/// Arrange: table of out-of-bounds constructor params for all seven trust and ceiling fields.
/// Act: invoke SigstoreVerifierSettings::try_new for each case.
/// Assert: every case returns exact IntegerSettingOutOfBounds with its owning SigstoreSettingsField and inclusive bounds.
#[test]
fn try_new_refuses_out_of_bounds_trust_and_ceiling_settings() {
    // Arrange
    let cases = [
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                min_rekor_checkpoint_quorum: Some(0),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::CheckpointQuorum,
                min_value: u64::from(MIN_REKOR_CHECKPOINT_QUORUM),
                max_value: u64::from(MAX_REKOR_CHECKPOINT_QUORUM),
                actual_value: 0,
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                max_trusted_signer_keys: Some(MAX_TRUSTED_SIGNER_KEYS_LIMIT + 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::TrustedKeyLimit,
                min_value: u64::try_from(MIN_TRUSTED_SIGNER_KEYS).unwrap_or(u64::MAX),
                max_value: u64::try_from(MAX_TRUSTED_SIGNER_KEYS_LIMIT).unwrap_or(u64::MAX),
                actual_value: u64::try_from(MAX_TRUSTED_SIGNER_KEYS_LIMIT + 1).unwrap_or(u64::MAX),
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                max_certificate_chain_depth: Some(MAX_CERTIFICATE_CHAIN_DEPTH + 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::CertChainDepth,
                min_value: u64::from(MIN_CERTIFICATE_CHAIN_DEPTH),
                max_value: u64::from(MAX_CERTIFICATE_CHAIN_DEPTH),
                actual_value: u64::from(MAX_CERTIFICATE_CHAIN_DEPTH + 1),
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                max_artifact_bytes: Some(MAX_VERIFIED_ARTIFACT_BYTES + 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::ArtifactByteCeiling,
                min_value: MIN_VERIFIED_ARTIFACT_BYTES,
                max_value: MAX_VERIFIED_ARTIFACT_BYTES,
                actual_value: MAX_VERIFIED_ARTIFACT_BYTES + 1,
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                max_signature_bundle_bytes: Some(0),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::BundleByteCeiling,
                min_value: u64::try_from(MIN_SIGNATURE_BUNDLE_BYTES).unwrap_or(u64::MAX),
                max_value: u64::try_from(MAX_SIGNATURE_BUNDLE_BYTES).unwrap_or(u64::MAX),
                actual_value: 0,
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                max_provenance_payload_bytes: Some(MAX_PROVENANCE_PAYLOAD_BYTES + 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::ProvenanceByteCeiling,
                min_value: u64::try_from(MIN_PROVENANCE_PAYLOAD_BYTES).unwrap_or(u64::MAX),
                max_value: u64::try_from(MAX_PROVENANCE_PAYLOAD_BYTES).unwrap_or(u64::MAX),
                actual_value: u64::try_from(MAX_PROVENANCE_PAYLOAD_BYTES + 1).unwrap_or(u64::MAX),
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                max_clock_skew_millis: Some(MAX_CLOCK_SKEW_MILLIS + 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::ClockSkewMillis,
                min_value: MIN_CLOCK_SKEW_MILLIS,
                max_value: MAX_CLOCK_SKEW_MILLIS,
                actual_value: MAX_CLOCK_SKEW_MILLIS + 1,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(overrides, _)| {
            SigstoreVerifierSettings::try_new(build_sigstore_verifier_settings_constructor_params(
                overrides.clone(),
            ))
        })
        .collect();

    // Assert
    for (result, (_, expected)) in results.into_iter().zip(cases) {
        assert_eq!(result, Err(expected));
    }
}

/// Covers: IC-02, S30@v2, BRANCH-TRY-NEW-REFUSE-EMPTY-TARGET-OS-SET, BRANCH-TRY-NEW-REFUSE-DEADLINE-OR-RETRY-BOUNDS, BRANCH-TRY-NEW-REFUSE-INVERTED-BACKOFF, BRANCH-TRY-NEW-REFUSE-BACKOFF-EXCEEDS-DEADLINE
/// Contract: try_new refuses empty allowed_target_oses, out-of-bounds deadline/retry settings, inverted backoff, and max_backoff > call_deadline.
/// Arrange: constructor params for empty OS set, each out-of-bounds deadline/retry setting, inverted backoff, and backoff exceeding deadline.
/// Act: invoke SigstoreVerifierSettings::try_new on each case.
/// Assert: each case returns its exact expected SigstoreVerifierSettingsError variant.
#[test]
fn try_new_refuses_empty_os_set_deadline_retry_bounds_and_cross_field_invariants() {
    // Arrange
    let cases = [
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                allowed_target_oses: Some(BTreeSet::new()),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::EmptyAllowedTargetOsSet,
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS - 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::CallDeadlineMillis,
                min_value: MIN_CALL_DEADLINE_MILLIS,
                max_value: MAX_CALL_DEADLINE_MILLIS,
                actual_value: MIN_CALL_DEADLINE_MILLIS - 1,
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                max_retry_attempts: Some(MAX_RETRY_ATTEMPTS + 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::RetryAttempts,
                min_value: u64::from(MIN_RETRY_ATTEMPTS),
                max_value: u64::from(MAX_RETRY_ATTEMPTS),
                actual_value: u64::from(MAX_RETRY_ATTEMPTS + 1),
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::InitialBackoffMillis,
                min_value: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_value: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
                actual_value: MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1,
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                retry_max_backoff_millis: Some(MAX_RETRY_MAX_BACKOFF_MILLIS + 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::MaxBackoffMillis,
                min_value: MIN_RETRY_MAX_BACKOFF_MILLIS,
                max_value: MAX_RETRY_MAX_BACKOFF_MILLIS,
                actual_value: MAX_RETRY_MAX_BACKOFF_MILLIS + 1,
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                retry_jitter_ratio_bps: Some(MAX_RETRY_JITTER_RATIO_BPS + 1),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::JitterRatioBps,
                min_value: u64::from(MIN_RETRY_JITTER_RATIO_BPS),
                max_value: u64::from(MAX_RETRY_JITTER_RATIO_BPS),
                actual_value: u64::from(MAX_RETRY_JITTER_RATIO_BPS + 1),
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                retry_initial_backoff_millis: Some(2_000),
                retry_max_backoff_millis: Some(1_000),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::InitialBackoffExceedsMaxBackoff {
                initial_backoff_millis: 2_000,
                max_backoff_millis: 1_000,
            },
        ),
        (
            SigstoreVerifierSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(500),
                retry_initial_backoff_millis: Some(100),
                retry_max_backoff_millis: Some(1_000),
                ..Default::default()
            },
            SigstoreVerifierSettingsError::MaxBackoffExceedsCallDeadline {
                max_backoff_millis: 1_000,
                call_deadline_millis: 500,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(overrides, _)| {
            SigstoreVerifierSettings::try_new(build_sigstore_verifier_settings_constructor_params(
                overrides.clone(),
            ))
        })
        .collect();

    // Assert
    for (result, (_, expected)) in results.into_iter().zip(cases) {
        assert_eq!(result, Err(expected));
    }
}
