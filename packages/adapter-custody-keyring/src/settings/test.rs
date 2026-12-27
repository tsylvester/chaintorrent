//! Unit test root for `adapter_custody_keyring::settings`, proving closed-set ordering, schema-version/field boundary spellings, shipped defaults, and getters.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::MAX_SECRET_BYTE_LENGTH;
use custody_port::declaration::{
    CUSTODY_BLOB_HEADER_WIRE_BYTES, CustodyBlobVersion, CustodyKdfProfile, CustodyUserPresenceMode,
    DeviceRole, MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES, MultiDeviceCustodyMode,
    WrappingKeyProtectionKind,
};

use super::{
    AdmitKeyringCustodySettingsBytesFn, AdmitKeyringCustodySettingsFn,
    DEFAULT_AT_REST_CIPHER_CALL_DEADLINE_MILLIS, DEFAULT_BLOB_STORE_RELATIVE_SUBDIR,
    DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS, DEFAULT_CREDENTIAL_STORE_CALL_DEADLINE_MILLIS,
    DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS, DEFAULT_IDEMPOTENCY_STORE_CALL_DEADLINE_MILLIS,
    DEFAULT_KEYSTORE_SERVICE_NAMESPACE, DEFAULT_LEASE_TTL_MILLIS, DEFAULT_MAX_CUSTODY_BLOB_BYTES,
    DEFAULT_MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER, DEFAULT_MAX_RECOVERY_ENVELOPES_PER_CALL,
    DEFAULT_MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN, DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES,
    DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS, KeyringCustodySettings,
    KeyringCustodySettingsError, KeyringCustodySettingsExpectedType, KeyringCustodySettingsField,
    KeyringCustodySettingsSchemaVersion, MAX_CUSTODY_BLOB_BYTES, MIN_CUSTODY_BLOB_BYTES,
    admit_keyring_custody_settings, admit_keyring_custody_settings_bytes,
    mock_admit_keyring_custody_settings, mock_admit_keyring_custody_settings_bytes,
};

// Covers: XA-01, BRANCH-CLOSED-SET-ORDER
// Contract: ALL on SchemaVersion, Field, and ExpectedType is strictly ascending under Ord and matches BTreeSet iteration order.
// Arrange: ALL arrays for all three closed-set identifier enums.
// Act: verify strict adjacent Ord ordering and collect each ALL into a BTreeSet.
// Assert: adjacent pairs are strictly increasing, wire_codes are strictly increasing, and BTreeSet iteration equals ALL.
#[test]
fn closed_set_all_arrays_match_derived_ord_and_btreeset_order() {
    // Arrange
    let versions = KeyringCustodySettingsSchemaVersion::ALL;
    let fields = KeyringCustodySettingsField::ALL;
    let expected_types = KeyringCustodySettingsExpectedType::ALL;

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
    let expected_set: Vec<_> = expected_types
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    for pair in versions.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in fields.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in expected_types.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(versions_set, versions.to_vec());
    assert_eq!(fields_set, fields.to_vec());
    assert_eq!(expected_set, expected_types.to_vec());
} // closed_set_all_arrays_match_derived_ord_and_btreeset_order

// Covers: XA-01, BRANCH-SCHEMA-VERSION-SPELLING-AND-WIRE-CODE, BRANCH-SCHEMA-VERSION-ADMIT-KNOWN, BRANCH-SCHEMA-VERSION-REFUSE-UNKNOWN
// Contract: KeyringCustodySettingsSchemaVersion maps V1 to "v1"/1_u16, admits V1, and refuses unknown codes/names fail-closed.
// Arrange: V1 plus unknown wire codes (0_u16, 2_u16) and unknown names ("", "v2", "V1").
// Act: call name, wire_code, try_from_wire_code, try_from_name, and TryFrom impls.
// Assert: V1 round-trips identically and every unknown input yields the exact typed refusal error.
#[test]
fn schema_version_spelling_wire_code_and_boundary_admission() {
    // Arrange
    let v1 = KeyringCustodySettingsSchemaVersion::V1;

    // Act
    let name = v1.name();
    let code = v1.wire_code();
    let admit_code = KeyringCustodySettingsSchemaVersion::try_from_wire_code(1_u16);
    let admit_name = KeyringCustodySettingsSchemaVersion::try_from_name("v1");
    let refuse_zero = KeyringCustodySettingsSchemaVersion::try_from_wire_code(0_u16);
    let refuse_two = KeyringCustodySettingsSchemaVersion::try_from_wire_code(2_u16);
    let refuse_empty = KeyringCustodySettingsSchemaVersion::try_from_name("");
    let refuse_upper = KeyringCustodySettingsSchemaVersion::try_from_name("V1");
    let refuse_v2 = KeyringCustodySettingsSchemaVersion::try_from_name("v2");

    // Assert
    assert_eq!(name, "v1");
    assert_eq!(code, 1_u16);
    assert_eq!(admit_code, Ok(v1));
    assert_eq!(admit_name, Ok(v1));
    assert_eq!(KeyringCustodySettingsSchemaVersion::try_from(1_u16), Ok(v1));
    assert_eq!(KeyringCustodySettingsSchemaVersion::try_from("v1"), Ok(v1));
    assert_eq!(
        refuse_zero,
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersion { version: 0_u64 })
    );
    assert_eq!(
        refuse_two,
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersion { version: 2_u64 })
    );
    assert_eq!(
        refuse_empty,
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersionName { byte_length: 0 })
    );
    assert_eq!(
        refuse_upper,
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersionName { byte_length: 2 })
    );
    assert_eq!(
        refuse_v2,
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersionName { byte_length: 2 })
    );
} // schema_version_spelling_wire_code_and_boundary_admission

// Covers: XA-01, BRANCH-SETTINGS-FIELD-SPELLING-AND-ADMIT, BRANCH-SETTINGS-FIELD-REFUSE-UNKNOWN
// Contract: every KeyringCustodySettingsField and KeyringCustodySettingsExpectedType has a distinct snake-case spelling and unknown field names return None.
// Arrange: all declared field and expected-type variants plus unknown field spellings.
// Act: map each variant through name() and try_from_name(), and query unknown spellings.
// Assert: all names are unique lowercase snake-case, every declared field round-trips to Some(field), and unknown names return None.
#[test]
fn settings_field_and_expected_type_spellings_round_trip_and_refuse_unknown() {
    // Arrange
    let mut field_names = BTreeSet::new();
    let mut expected_names = BTreeSet::new();

    // Act & Assert
    for field in KeyringCustodySettingsField::ALL {
        let name = field.name();
        assert!(!name.is_empty());
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        assert!(field_names.insert(name));
        assert_eq!(
            KeyringCustodySettingsField::try_from_name(name),
            Some(field)
        );
    }
    for expected in KeyringCustodySettingsExpectedType::ALL {
        let name = expected.name();
        assert!(!name.is_empty());
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        assert!(expected_names.insert(name));
    }
    assert_eq!(field_names.len(), 26);
    assert_eq!(expected_names.len(), 5);
    assert_eq!(KeyringCustodySettingsField::try_from_name(""), None);
    assert_eq!(
        KeyringCustodySettingsField::try_from_name("SCHEMA_VERSION"),
        None
    );
    assert_eq!(
        KeyringCustodySettingsField::try_from_name("unknown_field"),
        None
    );
} // settings_field_and_expected_type_spellings_round_trip_and_refuse_unknown

// Covers: XA-01, IW-02, IW-04, IW-05, BRANCH-SHIPPED-DEFAULTS-AND-GETTERS
// Contract: KeyringCustodySettings::shipped_defaults populates canonical V1 Root defaults and max_inner_call_deadline_millis returns the maximum of the five inner port deadlines.
// Arrange: call KeyringCustodySettings::shipped_defaults() and check fn-pointer alias compatibility.
// Act: inspect every field getter, max_inner_call_deadline_millis, and cross-package constant bounds.
// Assert: every getter equals its declared shipped constant and cross-package bounds hold strictly.
#[test]
fn shipped_defaults_and_getters_satisfy_declared_bounds_and_invariants() {
    // Arrange
    let prod_val_fn: AdmitKeyringCustodySettingsFn = admit_keyring_custody_settings;
    let prod_bytes_fn: AdmitKeyringCustodySettingsBytesFn = admit_keyring_custody_settings_bytes;
    let mock_val_fn: AdmitKeyringCustodySettingsFn = mock_admit_keyring_custody_settings;
    let mock_bytes_fn: AdmitKeyringCustodySettingsBytesFn =
        mock_admit_keyring_custody_settings_bytes;
    let _ = (prod_val_fn, prod_bytes_fn, mock_val_fn, mock_bytes_fn);

    // Act
    let defaults = KeyringCustodySettings::shipped_defaults();

    // Assert
    const {
        assert!(MIN_CUSTODY_BLOB_BYTES > CUSTODY_BLOB_HEADER_WIRE_BYTES);
        assert!(MAX_CUSTODY_BLOB_BYTES < MAX_SECRET_BYTE_LENGTH);
    }
    assert_eq!(
        DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES,
        MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES
    );
    assert_eq!(
        defaults.schema_version(),
        KeyringCustodySettingsSchemaVersion::V1
    );
    assert_eq!(defaults.device_role(), DeviceRole::Root);
    assert_eq!(
        defaults.multi_device_mode(),
        MultiDeviceCustodyMode::AccountRegistryPairedReaders
    );
    assert!(!defaults.allow_root_publisher_seed());
    assert_eq!(
        defaults.keystore_service_namespace(),
        DEFAULT_KEYSTORE_SERVICE_NAMESPACE
    );
    assert_eq!(
        defaults.blob_store_relative_subdir(),
        DEFAULT_BLOB_STORE_RELATIVE_SUBDIR
    );
    assert_eq!(
        defaults.max_custody_blob_bytes(),
        DEFAULT_MAX_CUSTODY_BLOB_BYTES
    );
    assert_eq!(
        defaults.max_entitlement_envelopes_per_holder(),
        DEFAULT_MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER
    );
    assert_eq!(defaults.emitted_blob_version(), CustodyBlobVersion::V1);
    assert_eq!(
        defaults.readable_blob_versions(),
        &CustodyBlobVersion::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        defaults.default_kdf_profile(),
        CustodyKdfProfile::Kmac256Sp800_185
    );
    assert_eq!(
        defaults.allowed_kdf_profiles(),
        &CustodyKdfProfile::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        defaults.default_wrapping_key_protection(),
        WrappingKeyProtectionKind::OsNativeKeystore
    );
    assert_eq!(
        defaults.allowed_wrapping_key_protections(),
        &WrappingKeyProtectionKind::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        defaults.default_user_presence_mode(),
        CustodyUserPresenceMode::KeystoreAndDaemonPrompt
    );
    assert_eq!(
        defaults.allowed_user_presence_modes(),
        &CustodyUserPresenceMode::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        defaults.max_upgrade_held_envelope_suites(),
        DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES
    );
    assert_eq!(
        defaults.max_upgrade_entitlement_envelopes_per_run(),
        DEFAULT_MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN
    );
    assert_eq!(
        defaults.max_recovery_envelopes_per_call(),
        DEFAULT_MAX_RECOVERY_ENVELOPES_PER_CALL
    );
    assert_eq!(
        defaults.credential_store_call_deadline_millis(),
        DEFAULT_CREDENTIAL_STORE_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.filesystem_call_deadline_millis(),
        DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.idempotency_store_call_deadline_millis(),
        DEFAULT_IDEMPOTENCY_STORE_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.at_rest_cipher_call_deadline_millis(),
        DEFAULT_AT_REST_CIPHER_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.chain_read_call_deadline_millis(),
        DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.user_presence_prompt_deadline_millis(),
        DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS
    );
    assert_eq!(defaults.lease_ttl_millis(), DEFAULT_LEASE_TTL_MILLIS);
    assert_eq!(
        defaults.max_inner_call_deadline_millis(),
        DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS
    );
} // shipped_defaults_and_getters_satisfy_declared_bounds_and_invariants
