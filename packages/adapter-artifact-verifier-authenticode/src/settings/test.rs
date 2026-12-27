//! Unit tests for closed-set ordering/admission and `AuthenticodeVerifierSettings::try_new` allowed-set, byte-ceiling, and trust-bound validation.

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MAX_TRUSTED_SIGNER_KEYS,
    MAX_VERIFIED_ARTIFACT_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES,
    MIN_VERIFIED_ARTIFACT_BYTES,
};

use super::{
    AUTHENTICODE_SETTINGS_SCHEMA_VERSION, AuthenticodeRevocationCheckMode,
    AuthenticodeSettingsField, AuthenticodeSettingsSchemaVersion, AuthenticodeSettingsValueKind,
    AuthenticodeVerifierSettings, AuthenticodeVerifierSettingsConstructorParamsOverrides,
    AuthenticodeVerifierSettingsError, MAX_AUTHENTICODE_CERT_CHAIN_DEPTH,
    MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS, MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
    MIN_AUTHENTICODE_CERT_CHAIN_DEPTH, MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS,
    MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS, build_authenticode_verifier_settings_constructor_params,
};

/// Covers: XA-01, XA-08@v2, S30@v2, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME
/// Contract: derived Ord ranks every closed set in strictly ascending ALL order and name() maps each variant to its distinct canonical lowercase snake-case spelling.
/// Arrange: ALL arrays for SchemaVersion, Field, ValueKind, and RevocationCheckMode.
/// Act: collect each ALL into a BTreeSet and collect each variant's name() into a BTreeSet.
/// Assert: adjacent ALL pairs are strictly increasing, BTreeSet iteration matches ALL, and all names are distinct lowercase snake-case strings with expected counts.
#[test]
fn closed_sets_match_ascending_ord_and_canonical_names() {
    // Arrange
    let versions = AuthenticodeSettingsSchemaVersion::ALL;
    let fields = AuthenticodeSettingsField::ALL;
    let kinds = AuthenticodeSettingsValueKind::ALL;
    let modes = AuthenticodeRevocationCheckMode::ALL;

    // Act
    let versions_set: Vec<_> = versions
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let fields_set: Vec<_> = fields
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kinds_set: Vec<_> = kinds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let modes_set: Vec<_> = modes
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_names: BTreeSet<&str> = fields.into_iter().map(|f| f.name()).collect();
    let kind_names: BTreeSet<&str> = kinds.into_iter().map(|k| k.name()).collect();
    let mode_names: BTreeSet<&str> = modes.into_iter().map(|m| m.name()).collect();

    // Assert
    for pair in versions.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in fields.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in kinds.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in modes.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(versions_set, versions.to_vec());
    assert_eq!(fields_set, fields.to_vec());
    assert_eq!(kinds_set, kinds.to_vec());
    assert_eq!(modes_set, modes.to_vec());
    assert_eq!(AuthenticodeSettingsSchemaVersion::V1.name(), "v1");
    assert_eq!(field_names.len(), 16);
    assert_eq!(kind_names.len(), 4);
    assert_eq!(mode_names.len(), 2);
    for name in field_names
        .iter()
        .chain(kind_names.iter())
        .chain(mode_names.iter())
    {
        assert!(!name.is_empty());
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    }
} // closed_sets_match_ascending_ord_and_canonical_names

/// Covers: XA-01, BRANCH-SCHEMA-VERSION-ADMIT-VALID, BRANCH-SCHEMA-VERSION-ADMIT-UNSUPPORTED
/// Contract: AuthenticodeSettingsSchemaVersion admits "v1" via try_from_name and TryFrom<&str> and refuses any other string with UnsupportedSchemaVersion.
/// Arrange: valid spelling "v1" and invalid spellings "", "V1", " v1", "v1 ", "v2".
/// Act: invoke try_from_name and TryFrom<&str>::try_from on each input.
/// Assert: "v1" admits V1 and every invalid spelling returns Err(UnsupportedSchemaVersion).
#[test]
fn schema_version_admits_v1_and_refuses_unsupported_names() {
    // Arrange
    let invalid_inputs = ["", "V1", " v1", "v1 ", "v2"];

    // Act
    let valid_direct =
        AuthenticodeSettingsSchemaVersion::try_from_name(AUTHENTICODE_SETTINGS_SCHEMA_VERSION);
    let valid_try_from =
        AuthenticodeSettingsSchemaVersion::try_from(AUTHENTICODE_SETTINGS_SCHEMA_VERSION);
    let invalid_outcomes: Vec<_> = invalid_inputs
        .into_iter()
        .map(AuthenticodeSettingsSchemaVersion::try_from_name)
        .collect();

    // Assert
    assert_eq!(valid_direct, Ok(AuthenticodeSettingsSchemaVersion::V1));
    assert_eq!(valid_try_from, Ok(AuthenticodeSettingsSchemaVersion::V1));
    for outcome in invalid_outcomes {
        assert_eq!(
            outcome,
            Err(AuthenticodeVerifierSettingsError::UnsupportedSchemaVersion)
        );
    }
} // schema_version_admits_v1_and_refuses_unsupported_names

/// Covers: XA-01, BRANCH-SETTINGS-FIELD-ADMIT-VALID, BRANCH-SETTINGS-FIELD-ADMIT-UNKNOWN
/// Contract: AuthenticodeSettingsField round-trips every declared key via try_from_name and TryFrom<&str> and refuses unknown keys with UnknownSettingsField.
/// Arrange: all 16 AuthenticodeSettingsField::ALL variants plus unknown key spellings.
/// Act: admit every canonical field name and each unknown key spelling.
/// Assert: every canonical key returns Ok(field) via both APIs and every unknown key returns Err(UnknownSettingsField).
#[test]
fn settings_field_admits_all_canonical_keys_and_refuses_unknown() {
    // Arrange
    let unknown_keys = ["", "SCHEMA_VERSION", "target_os", "allow_revoked", "extra"];

    // Act
    let round_tripped: Vec<_> = AuthenticodeSettingsField::ALL
        .into_iter()
        .map(|field| {
            (
                field,
                AuthenticodeSettingsField::try_from_name(field.name()),
                AuthenticodeSettingsField::try_from(field.name()),
            )
        })
        .collect();
    let unknown_outcomes: Vec<_> = unknown_keys
        .into_iter()
        .map(AuthenticodeSettingsField::try_from_name)
        .collect();

    // Assert
    for (field, direct, via_try_from) in round_tripped {
        assert_eq!(direct, Ok(field));
        assert_eq!(via_try_from, Ok(field));
    }
    for outcome in unknown_outcomes {
        assert_eq!(
            outcome,
            Err(AuthenticodeVerifierSettingsError::UnknownSettingsField)
        );
    }
} // settings_field_admits_all_canonical_keys_and_refuses_unknown

/// Covers: XA-08@v2, S30@v2, BRANCH-REVOCATION-MODE-ADMIT-VALID, BRANCH-REVOCATION-MODE-ADMIT-UNSUPPORTED
/// Contract: AuthenticodeRevocationCheckMode admits both canonical modes and refuses any other spelling with UnsupportedRevocationCheckMode.
/// Arrange: both AuthenticodeRevocationCheckMode::ALL variants and disallowed spellings including "disabled" and "none".
/// Act: admit valid spellings via try_from_name and TryFrom<&str>, and admit disallowed spellings.
/// Assert: valid spellings return Ok(mode) and disallowed spellings return Err(UnsupportedRevocationCheckMode).
#[test]
fn revocation_check_mode_admits_known_and_refuses_unsupported() {
    // Arrange
    let disallowed = [
        "",
        "none",
        "disabled",
        "best_effort",
        "OFFLINE_CRL_BUNDLE_ONLY",
    ];

    // Act
    let valid_outcomes: Vec<_> = AuthenticodeRevocationCheckMode::ALL
        .into_iter()
        .map(|mode| {
            (
                mode,
                AuthenticodeRevocationCheckMode::try_from_name(mode.name()),
                AuthenticodeRevocationCheckMode::try_from(mode.name()),
            )
        })
        .collect();
    let invalid_outcomes: Vec<_> = disallowed
        .into_iter()
        .map(AuthenticodeRevocationCheckMode::try_from_name)
        .collect();

    // Assert
    for (mode, direct, via_try_from) in valid_outcomes {
        assert_eq!(direct, Ok(mode));
        assert_eq!(via_try_from, Ok(mode));
    }
    for outcome in invalid_outcomes {
        assert_eq!(
            outcome,
            Err(AuthenticodeVerifierSettingsError::UnsupportedRevocationCheckMode)
        );
    }
} // revocation_check_mode_admits_known_and_refuses_unsupported

/// Covers: IC-02, SI-04@v2, BRANCH-TRY-NEW-EMPTY-ALLOWED-SET
/// Contract: AuthenticodeVerifierSettings::try_new refuses empty architecture, role, or channel sets in deterministic field order.
/// Arrange: constructor params with each compatibility-matrix set emptied in turn, plus all three empty simultaneously.
/// Act: invoke AuthenticodeVerifierSettings::try_new on each params instance.
/// Assert: each returns Err(EmptyAllowedSet { field }) with the exact offending field in deterministic order.
#[test]
fn try_new_refuses_empty_allowed_sets_in_deterministic_order() {
    // Arrange
    let cases = [
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    allowed_target_architectures: Some(BTreeSet::new()),
                    allowed_artifact_roles: Some(BTreeSet::new()),
                    allowed_update_channels: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            AuthenticodeSettingsField::AllowedTargetArchitectures,
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    allowed_artifact_roles: Some(BTreeSet::new()),
                    allowed_update_channels: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            AuthenticodeSettingsField::AllowedArtifactRoles,
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    allowed_update_channels: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            AuthenticodeSettingsField::AllowedUpdateChannels,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(params, expected_field)| {
            (
                AuthenticodeVerifierSettings::try_new(params),
                AuthenticodeVerifierSettingsError::EmptyAllowedSet {
                    field: expected_field,
                },
            )
        })
        .collect();

    // Assert
    for (actual, expected) in outcomes {
        assert_eq!(actual, Err(expected));
    }
} // try_new_refuses_empty_allowed_sets_in_deterministic_order

/// Covers: XA-01, SI-04@v2, BRANCH-TRY-NEW-BYTE-CEILING-OUT-OF-RANGE
/// Contract: AuthenticodeVerifierSettings::try_new enforces artifact, signature-bundle, and provenance payload byte bounds against artifact-verifier-port::declaration.
/// Arrange: constructor params below min and above max for max_artifact_bytes, max_signature_bundle_bytes, and max_provenance_payload_bytes.
/// Act: invoke AuthenticodeVerifierSettings::try_new on all six out-of-range cases.
/// Assert: each returns the exact *ByteCeilingOutOfRange error carrying actual, min, and max bounds.
#[test]
fn try_new_refuses_out_of_range_byte_ceilings() {
    // Arrange
    let cases = [
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_artifact_bytes: Some(0),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::ArtifactByteCeilingOutOfRange {
                actual_bytes: 0,
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_artifact_bytes: Some(MAX_VERIFIED_ARTIFACT_BYTES + 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::ArtifactByteCeilingOutOfRange {
                actual_bytes: MAX_VERIFIED_ARTIFACT_BYTES + 1,
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_signature_bundle_bytes: Some(0),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::SignatureBundleByteCeilingOutOfRange {
                actual_bytes: 0,
                min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
                max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_signature_bundle_bytes: Some(MAX_SIGNATURE_BUNDLE_BYTES + 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::SignatureBundleByteCeilingOutOfRange {
                actual_bytes: MAX_SIGNATURE_BUNDLE_BYTES + 1,
                min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
                max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_provenance_payload_bytes: Some(0),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::ProvenancePayloadByteCeilingOutOfRange {
                actual_bytes: 0,
                min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
                max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_provenance_payload_bytes: Some(MAX_PROVENANCE_PAYLOAD_BYTES + 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::ProvenancePayloadByteCeilingOutOfRange {
                actual_bytes: MAX_PROVENANCE_PAYLOAD_BYTES + 1,
                min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
                max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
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
} // try_new_refuses_out_of_range_byte_ceilings

/// Covers: XA-08@v2, S30@v2, BRANCH-TRY-NEW-TRUST-BOUND-OUT-OF-RANGE
/// Contract: AuthenticodeVerifierSettings::try_new enforces signer-key, root-cert, cert-chain-depth, and countersignature clock-skew bounds.
/// Arrange: constructor params below min and above max for signer keys, root certs, cert chain depth, plus clock skew above 300 s.
/// Act: invoke AuthenticodeVerifierSettings::try_new on all seven out-of-range cases.
/// Assert: each returns the exact trust-bound or clock-skew out-of-range error variant.
#[test]
fn try_new_refuses_out_of_range_trust_and_clock_skew_bounds() {
    // Arrange
    let cases = [
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_trusted_signer_keys: Some(0),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::TrustedSignerKeyBoundOutOfRange {
                count: 0,
                min_count: MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS,
                max_count: MAX_TRUSTED_SIGNER_KEYS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_trusted_signer_keys: Some(MAX_TRUSTED_SIGNER_KEYS + 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::TrustedSignerKeyBoundOutOfRange {
                count: MAX_TRUSTED_SIGNER_KEYS + 1,
                min_count: MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS,
                max_count: MAX_TRUSTED_SIGNER_KEYS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_trusted_root_certs: Some(0),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::TrustedRootCertBoundOutOfRange {
                count: 0,
                min_count: MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS,
                max_count: MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_trusted_root_certs: Some(MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS + 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::TrustedRootCertBoundOutOfRange {
                count: MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS + 1,
                min_count: MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS,
                max_count: MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_certificate_chain_depth: Some(1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::CertificateChainDepthOutOfRange {
                depth: 1,
                min_depth: MIN_AUTHENTICODE_CERT_CHAIN_DEPTH,
                max_depth: MAX_AUTHENTICODE_CERT_CHAIN_DEPTH,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_certificate_chain_depth: Some(MAX_AUTHENTICODE_CERT_CHAIN_DEPTH + 1),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::CertificateChainDepthOutOfRange {
                depth: MAX_AUTHENTICODE_CERT_CHAIN_DEPTH + 1,
                min_depth: MIN_AUTHENTICODE_CERT_CHAIN_DEPTH,
                max_depth: MAX_AUTHENTICODE_CERT_CHAIN_DEPTH,
            },
        ),
        (
            build_authenticode_verifier_settings_constructor_params(
                AuthenticodeVerifierSettingsConstructorParamsOverrides {
                    max_countersignature_clock_skew_seconds: Some(
                        MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS + 1,
                    ),
                    ..Default::default()
                },
            ),
            AuthenticodeVerifierSettingsError::CountersignatureClockSkewOutOfRange {
                seconds: MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS + 1,
                max_seconds: MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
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
} // try_new_refuses_out_of_range_trust_and_clock_skew_bounds
