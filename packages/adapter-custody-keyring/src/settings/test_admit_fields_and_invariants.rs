//! Unit tests for identifier-set bounds, upstream `custody-port` identifier propagation, path/namespace validation, numeric bounds, cross-field invariants, and valid admission.

use custody_port::declaration::{
    CustodyDeclarationDomain, CustodyDeclarationError, CustodyKdfProfile, CustodyUserPresenceMode,
    DeviceRole, MultiDeviceCustodyMode, WrappingKeyProtectionKind,
};
use serde_json::{Value, json};

use super::{
    AdmitKeyringCustodySettingsDepsOverrides, AdmitKeyringCustodySettingsParamsOverrides,
    DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES, KeyringCustodySettings,
    KeyringCustodySettingsDocumentCorruptions, KeyringCustodySettingsError,
    KeyringCustodySettingsField, MAX_ALLOWED_IDENTIFIER_SET_ENTRIES, MAX_BLOB_STORE_SUBDIR_BYTES,
    MAX_CALL_DEADLINE_MILLIS, MAX_CUSTODY_BLOB_BYTES, MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER,
    MAX_KEYSTORE_NAMESPACE_BYTES, MAX_LEASE_TTL_MILLIS, MAX_RECOVERY_ENVELOPES_PER_CALL,
    MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN, MAX_USER_PRESENCE_DEADLINE_MILLIS,
    MIN_CALL_DEADLINE_MILLIS, MIN_CUSTODY_BLOB_BYTES, MIN_ENTITLEMENT_ENVELOPES_PER_HOLDER,
    MIN_LEASE_TTL_MILLIS, MIN_RECOVERY_ENVELOPES_PER_CALL,
    MIN_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN, MIN_UPGRADE_HELD_ENVELOPE_SUITES,
    MIN_USER_PRESENCE_DEADLINE_MILLIS, admit_keyring_custody_settings,
    build_admit_keyring_custody_settings_deps, build_admit_keyring_custody_settings_params,
    invalidate_keyring_custody_settings_document,
};

// Covers: XA-01, IW-02, BRANCH-ADMIT-IDENTIFIER-SET-BOUNDS-REFUSAL
// Contract: array-valued policy fields refuse empty arrays and arrays longer than MAX_ALLOWED_IDENTIFIER_SET_ENTRIES ahead of element admission.
// Arrange: empty arrays and 17-element arrays for all four allowed-set fields.
// Act: admit each corrupted document.
// Assert: empty arrays yield EmptyIdentifierSet and oversized arrays yield IdentifierSetExceedsMaxEntries.
#[test]
fn admit_refuses_empty_and_oversized_identifier_sets() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let oversized: Vec<Value> = (0..=MAX_ALLOWED_IDENTIFIER_SET_ENTRIES)
        .map(|_| json!("v1"))
        .collect();
    let set_fields = [
        KeyringCustodySettingsField::ReadableBlobVersions,
        KeyringCustodySettingsField::AllowedKdfProfiles,
        KeyringCustodySettingsField::AllowedWrappingKeyProtections,
        KeyringCustodySettingsField::AllowedUserPresenceModes,
    ];

    // Act & Assert
    for field in set_fields {
        let empty_doc = invalidate_keyring_custody_settings_document(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((field, json!([]))),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            },
        );
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, empty_doc),
            Err(KeyringCustodySettingsError::EmptyIdentifierSet { field })
        );

        let over_doc = invalidate_keyring_custody_settings_document(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((field, Value::Array(oversized.clone()))),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            },
        );
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, over_doc),
            Err(
                KeyringCustodySettingsError::IdentifierSetExceedsMaxEntries {
                    field,
                    actual_entries: MAX_ALLOWED_IDENTIFIER_SET_ENTRIES + 1,
                    max_entries: MAX_ALLOWED_IDENTIFIER_SET_ENTRIES,
                }
            )
        );
    }
} // admit_refuses_empty_and_oversized_identifier_sets

// Covers: IW-02, IW-05, BRANCH-ADMIT-UNKNOWN-CUSTODY-IDENTIFIER
// Contract: unknown spellings on every custody-port identifier field propagate CustodyDeclarationError unchanged.
// Arrange: unrecognized spelling "bogus" across scalar and array custody-port identifier fields.
// Act: admit each corrupted document.
// Assert: each returns CustodyDeclaration(UnknownIdentifierName { domain, unrecognized_name: "bogus" }).
#[test]
fn admit_propagates_upstream_custody_declaration_identifier_errors_unchanged() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let cases = [
        (
            KeyringCustodySettingsField::DeviceRole,
            json!("bogus"),
            CustodyDeclarationDomain::DeviceRole,
        ),
        (
            KeyringCustodySettingsField::MultiDeviceMode,
            json!("bogus"),
            CustodyDeclarationDomain::MultiDeviceMode,
        ),
        (
            KeyringCustodySettingsField::EmittedBlobVersion,
            json!("bogus"),
            CustodyDeclarationDomain::BlobVersion,
        ),
        (
            KeyringCustodySettingsField::ReadableBlobVersions,
            json!(["bogus"]),
            CustodyDeclarationDomain::BlobVersion,
        ),
        (
            KeyringCustodySettingsField::DefaultKdfProfile,
            json!("bogus"),
            CustodyDeclarationDomain::KdfProfile,
        ),
        (
            KeyringCustodySettingsField::AllowedKdfProfiles,
            json!(["bogus"]),
            CustodyDeclarationDomain::KdfProfile,
        ),
        (
            KeyringCustodySettingsField::DefaultWrappingKeyProtection,
            json!("bogus"),
            CustodyDeclarationDomain::WrappingKeyProtection,
        ),
        (
            KeyringCustodySettingsField::AllowedWrappingKeyProtections,
            json!(["bogus"]),
            CustodyDeclarationDomain::WrappingKeyProtection,
        ),
        (
            KeyringCustodySettingsField::DefaultUserPresenceMode,
            json!("bogus"),
            CustodyDeclarationDomain::UserPresence,
        ),
        (
            KeyringCustodySettingsField::AllowedUserPresenceModes,
            json!(["bogus"]),
            CustodyDeclarationDomain::UserPresence,
        ),
    ];

    // Act & Assert
    for (field, value, domain) in cases {
        let doc = invalidate_keyring_custody_settings_document(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((field, value)),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            },
        );
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, doc),
            Err(KeyringCustodySettingsError::CustodyDeclaration(
                CustodyDeclarationError::UnknownIdentifierName {
                    domain,
                    unrecognized_name: "bogus".to_owned(),
                }
            ))
        );
    }
} // admit_propagates_upstream_custody_declaration_identifier_errors_unchanged

// Covers: XA-01, IW-04, BRANCH-ADMIT-INVALID-NAMESPACE-OR-SUBDIR
// Contract: keystore_service_namespace enforces length and [a-zA-Z0-9._-] while blob_store_relative_subdir refuses empty, oversized, absolute, separator/drive/control, and traversal segments.
// Arrange: invalid namespaces (empty, oversized, slash, space) and invalid subdirs (empty, oversized, leading '/', '\', ':', NUL, control, "//", ".", "..", trailing '/').
// Act: admit each corrupted document.
// Assert: each returns InvalidKeystoreServiceNamespace or InvalidBlobStoreRelativeSubdir with exact byte_length.
#[test]
fn admit_refuses_invalid_keystore_namespaces_and_traversal_subdirs() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let long_ns = "a".repeat(MAX_KEYSTORE_NAMESPACE_BYTES + 1);
    let bad_namespaces = ["", long_ns.as_str(), "bad/ns", "bad ns", "bad:ns"];

    let long_subdir = "b".repeat(MAX_BLOB_STORE_SUBDIR_BYTES + 1);
    let bad_subdirs = [
        "",
        long_subdir.as_str(),
        "/abs/path",
        "win\\path",
        "C:drive",
        "nul\0byte",
        "ctrl\nchar",
        "empty//seg",
        ".",
        "..",
        "custody/../escape",
        "custody/./here",
        "trailing/",
    ];

    // Act & Assert
    for ns in bad_namespaces {
        let doc = invalidate_keyring_custody_settings_document(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((
                    KeyringCustodySettingsField::KeystoreServiceNamespace,
                    json!(ns),
                )),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            },
        );
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, doc),
            Err(
                KeyringCustodySettingsError::InvalidKeystoreServiceNamespace {
                    byte_length: ns.len(),
                }
            )
        );
    }

    for subdir in bad_subdirs {
        let doc = invalidate_keyring_custody_settings_document(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((
                    KeyringCustodySettingsField::BlobStoreRelativeSubdir,
                    json!(subdir),
                )),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            },
        );
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, doc),
            Err(
                KeyringCustodySettingsError::InvalidBlobStoreRelativeSubdir {
                    byte_length: subdir.len(),
                }
            )
        );
    }
} // admit_refuses_invalid_keystore_namespaces_and_traversal_subdirs

// Covers: XA-01, IW-02, IW-04, IW-05, BRANCH-ADMIT-NUMERIC-BOUND-OUT-OF-RANGE
// Contract: every numeric ceiling, deadline, and lease TTL refuses values strictly below its min or strictly above its max.
// Arrange: (field, min_u64, max_u64) table covering all 12 numeric settings.
// Act: admit min - 1 and max + 1 for every field.
// Assert: every call returns the exact NumericBoundOutOfRange whole error.
#[test]
fn admit_refuses_numeric_bounds_below_min_and_above_max() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let bounds: [(KeyringCustodySettingsField, u64, u64); 12] = [
        (
            KeyringCustodySettingsField::MaxCustodyBlobBytes,
            u64::try_from(MIN_CUSTODY_BLOB_BYTES).unwrap_or(u64::MAX),
            u64::try_from(MAX_CUSTODY_BLOB_BYTES).unwrap_or(u64::MAX),
        ),
        (
            KeyringCustodySettingsField::MaxEntitlementEnvelopesPerHolder,
            u64::try_from(MIN_ENTITLEMENT_ENVELOPES_PER_HOLDER).unwrap_or(u64::MAX),
            u64::try_from(MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER).unwrap_or(u64::MAX),
        ),
        (
            KeyringCustodySettingsField::MaxUpgradeHeldEnvelopeSuites,
            u64::try_from(MIN_UPGRADE_HELD_ENVELOPE_SUITES).unwrap_or(u64::MAX),
            u64::try_from(DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES).unwrap_or(u64::MAX),
        ),
        (
            KeyringCustodySettingsField::MaxUpgradeEntitlementEnvelopesPerRun,
            u64::try_from(MIN_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN).unwrap_or(u64::MAX),
            u64::try_from(MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN).unwrap_or(u64::MAX),
        ),
        (
            KeyringCustodySettingsField::MaxRecoveryEnvelopesPerCall,
            u64::try_from(MIN_RECOVERY_ENVELOPES_PER_CALL).unwrap_or(u64::MAX),
            u64::try_from(MAX_RECOVERY_ENVELOPES_PER_CALL).unwrap_or(u64::MAX),
        ),
        (
            KeyringCustodySettingsField::CredentialStoreCallDeadlineMillis,
            MIN_CALL_DEADLINE_MILLIS,
            MAX_CALL_DEADLINE_MILLIS,
        ),
        (
            KeyringCustodySettingsField::FilesystemCallDeadlineMillis,
            MIN_CALL_DEADLINE_MILLIS,
            MAX_CALL_DEADLINE_MILLIS,
        ),
        (
            KeyringCustodySettingsField::IdempotencyStoreCallDeadlineMillis,
            MIN_CALL_DEADLINE_MILLIS,
            MAX_CALL_DEADLINE_MILLIS,
        ),
        (
            KeyringCustodySettingsField::AtRestCipherCallDeadlineMillis,
            MIN_CALL_DEADLINE_MILLIS,
            MAX_CALL_DEADLINE_MILLIS,
        ),
        (
            KeyringCustodySettingsField::ChainReadCallDeadlineMillis,
            MIN_CALL_DEADLINE_MILLIS,
            MAX_CALL_DEADLINE_MILLIS,
        ),
        (
            KeyringCustodySettingsField::UserPresencePromptDeadlineMillis,
            MIN_USER_PRESENCE_DEADLINE_MILLIS,
            MAX_USER_PRESENCE_DEADLINE_MILLIS,
        ),
        (
            KeyringCustodySettingsField::LeaseTtlMillis,
            MIN_LEASE_TTL_MILLIS,
            MAX_LEASE_TTL_MILLIS,
        ),
    ];

    // Act & Assert
    for (field, min_value, max_value) in bounds {
        let low = min_value - 1;
        let high = max_value + 1;
        for actual_value in [low, high] {
            let doc = invalidate_keyring_custody_settings_document(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((field, json!(actual_value))),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                },
            );
            assert_eq!(
                admit_keyring_custody_settings(&deps, params, doc),
                Err(KeyringCustodySettingsError::NumericBoundOutOfRange {
                    field,
                    actual_value,
                    min_value,
                    max_value,
                })
            );
        }
    }
} // admit_refuses_numeric_bounds_below_min_and_above_max

// Covers: IW-02, BRANCH-ADMIT-DEFAULT-NOT-IN-ALLOWED-SET
// Contract: default KDF, wrapping-key protection, and user-presence modes must belong to their corresponding allowed sets.
// Arrange: documents where each default is excluded from its allowed set.
// Act: admit each inconsistent document.
// Assert: each returns DefaultNotInAllowedSet naming the exact default field.
#[test]
fn admit_refuses_defaults_absent_from_allowed_sets() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let cases = [
        (
            KeyringCustodySettingsField::DefaultKdfProfile,
            json!(CustodyKdfProfile::Blake3Keyed.name()),
            KeyringCustodySettingsField::AllowedKdfProfiles,
            json!([CustodyKdfProfile::Kmac256Sp800_185.name()]),
        ),
        (
            KeyringCustodySettingsField::DefaultWrappingKeyProtection,
            json!(WrappingKeyProtectionKind::HardwareSecurityModule.name()),
            KeyringCustodySettingsField::AllowedWrappingKeyProtections,
            json!([WrappingKeyProtectionKind::OsNativeKeystore.name()]),
        ),
        (
            KeyringCustodySettingsField::DefaultUserPresenceMode,
            json!(CustodyUserPresenceMode::InteractiveDaemonConfirmation.name()),
            KeyringCustodySettingsField::AllowedUserPresenceModes,
            json!([CustodyUserPresenceMode::KeystoreAndDaemonPrompt.name()]),
        ),
    ];

    // Act & Assert
    for (default_field, default_val, allowed_field, allowed_val) in cases {
        let doc = invalidate_keyring_custody_settings_document(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((default_field, default_val)),
                secondary_override_field: Some((allowed_field, allowed_val)),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            },
        );
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, doc),
            Err(KeyringCustodySettingsError::DefaultNotInAllowedSet {
                field: default_field,
            })
        );
    }
} // admit_refuses_defaults_absent_from_allowed_sets

// Covers: IW-04, IW-05, BRANCH-ADMIT-READER-ROLE-CONFINEMENT-REFUSAL, BRANCH-ADMIT-LEASE-TTL-BELOW-CALL-DEADLINE
// Contract: Reader role refuses SingleRootOnly and allow_root_publisher_seed: true, and lease_ttl_millis refuses values strictly below max_inner_call_deadline_millis.
// Arrange: Reader + SingleRootOnly, Reader + allow_root_publisher_seed=true, and chain_read_call_deadline_millis=60_000 with lease_ttl_millis=59_999.
// Act: admit each document.
// Assert: each returns the exact whole refusal error.
#[test]
fn admit_refuses_reader_role_confinement_and_lease_below_inner_deadline() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let reader_single =
        invalidate_keyring_custody_settings_document(KeyringCustodySettingsDocumentCorruptions {
            override_field: Some((
                KeyringCustodySettingsField::DeviceRole,
                json!(DeviceRole::Reader.name()),
            )),
            secondary_override_field: Some((
                KeyringCustodySettingsField::MultiDeviceMode,
                json!(MultiDeviceCustodyMode::SingleRootOnly.name()),
            )),
            ..KeyringCustodySettingsDocumentCorruptions::default()
        });
    let reader_pub_seed =
        invalidate_keyring_custody_settings_document(KeyringCustodySettingsDocumentCorruptions {
            override_field: Some((
                KeyringCustodySettingsField::DeviceRole,
                json!(DeviceRole::Reader.name()),
            )),
            secondary_override_field: Some((
                KeyringCustodySettingsField::AllowRootPublisherSeed,
                json!(true),
            )),
            ..KeyringCustodySettingsDocumentCorruptions::default()
        });
    let short_lease =
        invalidate_keyring_custody_settings_document(KeyringCustodySettingsDocumentCorruptions {
            override_field: Some((
                KeyringCustodySettingsField::ChainReadCallDeadlineMillis,
                json!(60_000_u64),
            )),
            secondary_override_field: Some((
                KeyringCustodySettingsField::LeaseTtlMillis,
                json!(59_999_u64),
            )),
            ..KeyringCustodySettingsDocumentCorruptions::default()
        });

    // Act & Assert
    assert_eq!(
        admit_keyring_custody_settings(&deps, params, reader_single),
        Err(KeyringCustodySettingsError::ReaderRoleForbidsSingleRootOnlyMode)
    );
    assert_eq!(
        admit_keyring_custody_settings(&deps, params, reader_pub_seed),
        Err(KeyringCustodySettingsError::ReaderRoleForbidsRootPublisherSeed)
    );
    assert_eq!(
        admit_keyring_custody_settings(&deps, params, short_lease),
        Err(
            KeyringCustodySettingsError::LeaseTtlBelowMaxInnerCallDeadline {
                lease_ttl_millis: 59_999,
                max_inner_call_deadline_millis: 60_000,
            }
        )
    );
} // admit_refuses_reader_role_confinement_and_lease_below_inner_deadline

// Covers: XA-01, IW-02, IW-04, IW-05, BRANCH-ADMIT-VALID
// Contract: empty JSON object admits shipped_defaults, while valid Reader and Root overrides seal into KeyringCustodySettings.
// Arrange: empty object, customized Reader object with boundary-equal lease_ttl_millis == max_inner_call_deadline_millis, and customized Root SingleRootOnly object with allow_root_publisher_seed: true.
// Act: admit all three documents.
// Assert: all three return Ok with exact field values and max_inner_call_deadline_millis.
#[test]
fn admit_valid_empty_and_customized_reader_and_root_documents() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let reader_doc = json!({
        "schema_version": 1,
        "device_role": "reader",
        "multi_device_mode": "account_registry_paired_readers",
        "allow_root_publisher_seed": false,
        "keystore_service_namespace": "ct.reader_01-prod",
        "blob_store_relative_subdir": "custody/reader_v1",
        "credential_store_call_deadline_millis": 45_000,
        "lease_ttl_millis": 45_000
    });
    let root_doc = json!({
        "device_role": "root",
        "multi_device_mode": "single_root_only",
        "allow_root_publisher_seed": true
    });

    // Act
    let empty_admitted = admit_keyring_custody_settings(&deps, params, json!({}));
    let reader_admitted = admit_keyring_custody_settings(&deps, params, reader_doc);
    let root_admitted = admit_keyring_custody_settings(&deps, params, root_doc);

    // Assert
    assert_eq!(
        empty_admitted,
        Ok(KeyringCustodySettings::shipped_defaults())
    );
    let Ok(reader) = reader_admitted else {
        assert!(reader_admitted.is_ok());
        return;
    };
    assert_eq!(reader.device_role(), DeviceRole::Reader);
    assert_eq!(
        reader.multi_device_mode(),
        MultiDeviceCustodyMode::AccountRegistryPairedReaders
    );
    assert!(!reader.allow_root_publisher_seed());
    assert_eq!(reader.keystore_service_namespace(), "ct.reader_01-prod");
    assert_eq!(reader.blob_store_relative_subdir(), "custody/reader_v1");
    assert_eq!(reader.max_inner_call_deadline_millis(), 45_000);
    assert_eq!(reader.lease_ttl_millis(), 45_000);

    let Ok(root) = root_admitted else {
        assert!(root_admitted.is_ok());
        return;
    };
    assert_eq!(root.device_role(), DeviceRole::Root);
    assert_eq!(
        root.multi_device_mode(),
        MultiDeviceCustodyMode::SingleRootOnly
    );
    assert!(root.allow_root_publisher_seed());
} // admit_valid_empty_and_customized_reader_and_root_documents
