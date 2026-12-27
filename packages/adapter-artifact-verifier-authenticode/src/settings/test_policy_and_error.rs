//! Unit tests for deadline/retry `try_new` policies, valid accessors, and secret-free `Display`/`Error::source`.

use std::collections::BTreeSet;
use std::error::Error;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierDeclarationError, ArtifactVerifierDomain,
    ArtifactVerifierIdentifier, MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES,
    MAX_TRUSTED_SIGNER_KEYS, MAX_VERIFIED_ARTIFACT_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES,
    MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole,
    SignedArtifactBundleFormDescriptor,
};

use super::{
    AUTHENTICODE_REJECT_REVOKED_SIGNERS, AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU,
    AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE, AUTHENTICODE_VERIFIER_BUNDLE_FORM,
    AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER, AUTHENTICODE_VERIFIER_PROVENANCE_FORM,
    AUTHENTICODE_VERIFIER_TARGET_OS, AdmitAuthenticodeVerifierSettingsBytesFn,
    AdmitAuthenticodeVerifierSettingsFn, AuthenticodeRevocationCheckMode,
    AuthenticodeSettingsField, AuthenticodeSettingsSchemaVersion, AuthenticodeSettingsValueKind,
    AuthenticodeVerifierSettings, AuthenticodeVerifierSettingsConstructorParamsOverrides,
    AuthenticodeVerifierSettingsError, DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS,
    DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH, DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS,
    DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS, DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES, DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
    DEFAULT_MAX_TRUSTED_ROOT_CERTS, DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
    MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS, MAX_AUTHENTICODE_CERT_CHAIN_DEPTH,
    MAX_AUTHENTICODE_RETRY_ATTEMPTS, MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
    MAX_AUTHENTICODE_SETTINGS_JSON_BYTES, MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS,
    MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS, MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS,
    MIN_AUTHENTICODE_CERT_CHAIN_DEPTH, MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
    MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS, MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS,
    admit_authenticode_verifier_settings, admit_authenticode_verifier_settings_bytes,
    build_authenticode_verifier_settings_constructor_params,
};

/// Covers: XA-01, S30@v2, BRANCH-TRY-NEW-DEADLINE-OR-RETRY-POLICY
/// Contract: AuthenticodeVerifierSettings::try_new enforces call-deadline bounds, retry-attempt cap, zero-retry backoff absence, positive-retry backoff presence/bounds/ordering, and backoff <= deadline.
/// Arrange: eleven constructor params instances each violating one deadline or retry-backoff rule.
/// Act: invoke AuthenticodeVerifierSettings::try_new on every case.
/// Assert: every case returns its exact whole-error refusal variant.
#[test]
fn try_new_refuses_invalid_deadline_and_retry_policies() {
    // Arrange
    let cases = [
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    call_deadline_millis: Some(MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS - 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::CallDeadlineOutOfRange {
                millis: MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS - 1,
                min_millis: MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS,
                max_millis: MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    call_deadline_millis: Some(MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS + 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::CallDeadlineOutOfRange {
                millis: MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS + 1,
                min_millis: MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS,
                max_millis: MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(MAX_AUTHENTICODE_RETRY_ATTEMPTS + 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::RetryAttemptsOutOfRange {
                attempts: MAX_AUTHENTICODE_RETRY_ATTEMPTS + 1,
                max_attempts: MAX_AUTHENTICODE_RETRY_ATTEMPTS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(0),
                    retry_base_backoff_millis: Some(Some(100)),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::UnexpectedRetryBackoffWithoutRetries,
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(0),
                    retry_max_backoff_millis: Some(Some(500)),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::UnexpectedRetryBackoffWithoutRetries,
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(1),
                    retry_base_backoff_millis: Some(None),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::MissingRetryBackoffForRetries {
                field: AuthenticodeSettingsField::RetryBaseBackoffMillis,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(1),
                    retry_max_backoff_millis: Some(None),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::MissingRetryBackoffForRetries {
                field: AuthenticodeSettingsField::RetryMaxBackoffMillis,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(1),
                    retry_base_backoff_millis: Some(Some(
                        MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS - 1,
                    )),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::RetryBaseBackoffOutOfRange {
                millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS - 1,
                min_millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(1),
                    retry_max_backoff_millis: Some(Some(MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS + 1)),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::RetryMaxBackoffOutOfRange {
                millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS + 1,
                min_millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_retry_attempts: Some(1),
                    retry_base_backoff_millis: Some(Some(600)),
                    retry_max_backoff_millis: Some(Some(200)),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::RetryMaxBackoffPrecedesBase {
                base_millis: 600,
                max_millis: 200,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    call_deadline_millis: Some(500),
                    max_retry_attempts: Some(1),
                    retry_base_backoff_millis: Some(Some(100)),
                    retry_max_backoff_millis: Some(Some(600)),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::RetryMaxBackoffExceedsDeadline {
                max_backoff_millis: 600,
                call_deadline_millis: 500,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(params, expected)| (AuthenticodeVerifierSettings::try_new(params), expected))
        .collect();

    // Assert
    for (actual, expected) in outcomes {
        assert_eq!(actual, Err(expected));
    }
} // try_new_refuses_invalid_deadline_and_retry_policies

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-TRY-NEW-VALID
/// Contract: AuthenticodeVerifierSettings::try_new seals valid fields and exposes exact read-only accessors plus fixed Windows-only Authenticode fail-closed constants.
/// Arrange: default zero-retry constructor params and fn-pointer alias checks.
/// Act: construct settings with AuthenticodeVerifierSettings::try_new and read every accessor.
/// Assert: construction succeeds and all 23 accessors return the exact fixed constants and admitted field values.
#[test]
fn try_new_admits_valid_params_and_exposes_all_accessors() {
    // Arrange
    let val_fn: AdmitAuthenticodeVerifierSettingsFn = admit_authenticode_verifier_settings;
    let bytes_fn: AdmitAuthenticodeVerifierSettingsBytesFn =
        admit_authenticode_verifier_settings_bytes;
    let _ = (val_fn, bytes_fn);
    let params = build_authenticode_verifier_settings_constructor_params(
        AuthenticodeVerifierSettingsConstructorParamsOverrides::default(),
    );

    // Act
    let outcome = AuthenticodeVerifierSettings::try_new(params);

    // Assert
    let Ok(settings) = outcome else {
        panic!("expected valid settings construction");
    };
    assert_eq!(
        settings.member_id(),
        AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER
    );
    assert_eq!(
        settings.member_id(),
        ArtifactVerifierIdentifier::Authenticode
    );
    assert_eq!(settings.target_os(), AUTHENTICODE_VERIFIER_TARGET_OS);
    assert_eq!(settings.target_os(), ArtifactTargetOs::Windows);
    assert_eq!(settings.bundle_form(), AUTHENTICODE_VERIFIER_BUNDLE_FORM);
    assert_eq!(
        settings.bundle_form(),
        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary
    );
    assert_eq!(
        settings.provenance_form(),
        AUTHENTICODE_VERIFIER_PROVENANCE_FORM
    );
    assert_eq!(
        settings.provenance_form(),
        ArtifactProvenanceFormDescriptor::TimestampedCounterSignature
    );
    assert!(settings.require_rfc3161_countersignature());
    assert_eq!(
        settings.require_rfc3161_countersignature(),
        AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE
    );
    assert!(settings.reject_revoked_signers());
    assert_eq!(
        settings.reject_revoked_signers(),
        AUTHENTICODE_REJECT_REVOKED_SIGNERS
    );
    assert!(settings.require_code_signing_eku());
    assert_eq!(
        settings.require_code_signing_eku(),
        AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU
    );
    assert_eq!(
        settings.schema_version(),
        AuthenticodeSettingsSchemaVersion::V1
    );
    assert_eq!(
        settings.allowed_target_architectures(),
        &BTreeSet::from(ArtifactTargetArchitecture::ALL)
    );
    assert_eq!(
        settings.allowed_artifact_roles(),
        &BTreeSet::from(NativeArtifactRole::ALL)
    );
    assert_eq!(
        settings.allowed_update_channels(),
        &BTreeSet::from([ArtifactUpdateChannel::Stable])
    );
    assert_eq!(settings.max_artifact_bytes(), DEFAULT_MAX_ARTIFACT_BYTES);
    assert_eq!(
        settings.max_signature_bundle_bytes(),
        DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES
    );
    assert_eq!(
        settings.max_provenance_payload_bytes(),
        DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES
    );
    assert_eq!(
        settings.max_trusted_signer_keys(),
        DEFAULT_MAX_TRUSTED_SIGNER_KEYS
    );
    assert_eq!(
        settings.max_trusted_root_certs(),
        DEFAULT_MAX_TRUSTED_ROOT_CERTS
    );
    assert_eq!(
        settings.max_certificate_chain_depth(),
        DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH
    );
    assert_eq!(
        settings.max_countersignature_clock_skew_seconds(),
        DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS
    );
    assert_eq!(
        settings.revocation_check_mode(),
        AuthenticodeRevocationCheckMode::OfflineCrlBundleOnly
    );
    assert_eq!(
        settings.call_deadline_millis(),
        DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        settings.max_retry_attempts(),
        DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS
    );
    assert_eq!(settings.retry_base_backoff_millis(), None);
    assert_eq!(settings.retry_max_backoff_millis(), None);
} // try_new_admits_valid_params_and_exposes_all_accessors

/// Covers: XA-01, S30@v2, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: every AuthenticodeVerifierSettingsError variant renders secret-free Display text, returns Some(inner) via Error::source for Declaration(inner), and returns None for all 27 direct variants.
/// Arrange: all 28 AuthenticodeVerifierSettingsError variants including Declaration(UnknownIdentifierName).
/// Act: format each variant via Display and inspect Error::source() with downcast_ref::<ArtifactVerifierDeclarationError>.
/// Assert: every Display output is non-empty, Declaration(inner) downcasts to exact inner error, and every direct variant yields source() == None.
#[test]
fn settings_error_display_is_non_empty_and_source_downcasts_declaration() {
    // Arrange
    let inner = ArtifactVerifierDeclarationError::UnknownIdentifierName {
        domain: ArtifactVerifierDomain::TargetArchitecture,
        unrecognized_name: "sparc64".to_owned(),
    };
    let direct_errors = [
        AuthenticodeVerifierSettingsError::EmptySettingsDocument,
        AuthenticodeVerifierSettingsError::SettingsDocumentExceedsMaximum {
            actual_bytes: MAX_AUTHENTICODE_SETTINGS_JSON_BYTES + 1,
            max_bytes: MAX_AUTHENTICODE_SETTINGS_JSON_BYTES,
        },
        AuthenticodeVerifierSettingsError::MalformedJsonDocument,
        AuthenticodeVerifierSettingsError::RootMustBeJsonObject,
        AuthenticodeVerifierSettingsError::UnknownSettingsField,
        AuthenticodeVerifierSettingsError::MissingRequiredField {
            field: AuthenticodeSettingsField::SchemaVersion,
        },
        AuthenticodeVerifierSettingsError::UnsupportedSchemaVersion,
        AuthenticodeVerifierSettingsError::UnsupportedRevocationCheckMode,
        AuthenticodeVerifierSettingsError::InvalidFieldType {
            field: AuthenticodeSettingsField::CallDeadlineMillis,
            expected: AuthenticodeSettingsValueKind::UnsignedInteger,
        },
        AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange {
            field: AuthenticodeSettingsField::MaxRetryAttempts,
        },
        AuthenticodeVerifierSettingsError::DuplicateListEntry {
            field: AuthenticodeSettingsField::AllowedUpdateChannels,
        },
        AuthenticodeVerifierSettingsError::EmptyAllowedSet {
            field: AuthenticodeSettingsField::AllowedArtifactRoles,
        },
        AuthenticodeVerifierSettingsError::ArtifactByteCeilingOutOfRange {
            actual_bytes: 0,
            min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
            max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
        },
        AuthenticodeVerifierSettingsError::SignatureBundleByteCeilingOutOfRange {
            actual_bytes: 0,
            min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
            max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
        },
        AuthenticodeVerifierSettingsError::ProvenancePayloadByteCeilingOutOfRange {
            actual_bytes: 0,
            min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
            max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
        },
        AuthenticodeVerifierSettingsError::TrustedSignerKeyBoundOutOfRange {
            count: 0,
            min_count: MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS,
            max_count: MAX_TRUSTED_SIGNER_KEYS,
        },
        AuthenticodeVerifierSettingsError::TrustedRootCertBoundOutOfRange {
            count: 0,
            min_count: MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS,
            max_count: MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS,
        },
        AuthenticodeVerifierSettingsError::CertificateChainDepthOutOfRange {
            depth: 1,
            min_depth: MIN_AUTHENTICODE_CERT_CHAIN_DEPTH,
            max_depth: MAX_AUTHENTICODE_CERT_CHAIN_DEPTH,
        },
        AuthenticodeVerifierSettingsError::CountersignatureClockSkewOutOfRange {
            seconds: 301,
            max_seconds: MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
        },
        AuthenticodeVerifierSettingsError::CallDeadlineOutOfRange {
            millis: 100,
            min_millis: MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS,
            max_millis: MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS,
        },
        AuthenticodeVerifierSettingsError::RetryAttemptsOutOfRange {
            attempts: 4,
            max_attempts: MAX_AUTHENTICODE_RETRY_ATTEMPTS,
        },
        AuthenticodeVerifierSettingsError::UnexpectedRetryBackoffWithoutRetries,
        AuthenticodeVerifierSettingsError::MissingRetryBackoffForRetries {
            field: AuthenticodeSettingsField::RetryBaseBackoffMillis,
        },
        AuthenticodeVerifierSettingsError::RetryBaseBackoffOutOfRange {
            millis: 10,
            min_millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
        },
        AuthenticodeVerifierSettingsError::RetryMaxBackoffOutOfRange {
            millis: 6_000,
            min_millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
        },
        AuthenticodeVerifierSettingsError::RetryMaxBackoffPrecedesBase {
            base_millis: 500,
            max_millis: 200,
        },
        AuthenticodeVerifierSettingsError::RetryMaxBackoffExceedsDeadline {
            max_backoff_millis: 600,
            call_deadline_millis: 500,
        },
    ];
    let wrapped = AuthenticodeVerifierSettingsError::Declaration(inner.clone());

    // Act
    let direct_displays: Vec<_> = direct_errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();
    let wrapped_display = wrapped.to_string();
    let recovered = wrapped
        .source()
        .and_then(|src| src.downcast_ref::<ArtifactVerifierDeclarationError>());

    // Assert
    assert_eq!(direct_displays.len(), 27);
    for (rendered, has_no_source) in direct_displays {
        assert!(!rendered.is_empty());
        assert!(has_no_source);
    }
    assert!(!wrapped_display.is_empty());
    assert_eq!(recovered, Some(&inner));
} // settings_error_display_is_non_empty_and_source_downcasts_declaration
