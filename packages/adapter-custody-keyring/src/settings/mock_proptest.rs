//! Multi-sample `proptest` valid settings generator and shrinking malformed-settings byte generator for [`super`].

use std::collections::BTreeSet;

use custody_port::declaration::{
    CustodyBlobVersion, CustodyKdfProfile, CustodyUserPresenceMode, DeviceRole,
    MultiDeviceCustodyMode, WrappingKeyProtectionKind,
};
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use serde_json::{Value, json};

use super::interface::{
    DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES, DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES,
    KeyringCustodySettingsBytesStrategy, KeyringCustodySettingsField,
    KeyringCustodySettingsStrategy, MAX_ALLOWED_IDENTIFIER_SET_ENTRIES, MAX_CALL_DEADLINE_MILLIS,
    MAX_CUSTODY_BLOB_BYTES, MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER, MAX_LEASE_TTL_MILLIS,
    MAX_RECOVERY_ENVELOPES_PER_CALL, MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN,
    MAX_USER_PRESENCE_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS, MIN_CUSTODY_BLOB_BYTES,
    MIN_ENTITLEMENT_ENVELOPES_PER_HOLDER, MIN_LEASE_TTL_MILLIS, MIN_RECOVERY_ENVELOPES_PER_CALL,
    MIN_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN, MIN_UPGRADE_HELD_ENVELOPE_SUITES,
    MIN_USER_PRESENCE_DEADLINE_MILLIS,
};
use super::mock::{
    KeyringCustodySettingsDocumentCorruptions, KeyringCustodySettingsOverrides,
    build_keyring_custody_settings, invalidate_keyring_custody_settings_document,
};

fn arb_valid_namespace() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("chaintorrent.custody.keyring".to_owned()),
        Just("ct_keyring-01.prod".to_owned()),
        Just("a".to_owned()),
        Just("ns.holder-2026_v1".to_owned()),
    ]
}

fn arb_valid_relative_subdir() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("custody/keyring".to_owned()),
        Just("keyring".to_owned()),
        Just("state/custody/v1".to_owned()),
        Just("holder_blobs/active-set".to_owned()),
    ]
}

fn arb_kdf_choice() -> impl Strategy<Value = (CustodyKdfProfile, BTreeSet<CustodyKdfProfile>)> {
    prop_oneof![
        Just((
            CustodyKdfProfile::Kmac256Sp800_185,
            BTreeSet::from([CustodyKdfProfile::Kmac256Sp800_185]),
        )),
        Just((
            CustodyKdfProfile::Blake3Keyed,
            BTreeSet::from([CustodyKdfProfile::Blake3Keyed]),
        )),
        Just((
            CustodyKdfProfile::Kmac256Sp800_185,
            CustodyKdfProfile::ALL.into_iter().collect(),
        )),
        Just((
            CustodyKdfProfile::Blake3Keyed,
            CustodyKdfProfile::ALL.into_iter().collect(),
        )),
    ]
}

fn arb_wrapping_choice() -> impl Strategy<
    Value = (
        WrappingKeyProtectionKind,
        BTreeSet<WrappingKeyProtectionKind>,
    ),
> {
    prop_oneof![
        Just((
            WrappingKeyProtectionKind::OsNativeKeystore,
            BTreeSet::from([WrappingKeyProtectionKind::OsNativeKeystore]),
        )),
        Just((
            WrappingKeyProtectionKind::HardwareSecurityModule,
            BTreeSet::from([WrappingKeyProtectionKind::HardwareSecurityModule]),
        )),
        Just((
            WrappingKeyProtectionKind::OsNativeKeystore,
            WrappingKeyProtectionKind::ALL.into_iter().collect(),
        )),
        Just((
            WrappingKeyProtectionKind::HardwareSecurityModule,
            WrappingKeyProtectionKind::ALL.into_iter().collect(),
        )),
    ]
}

fn arb_presence_choice()
-> impl Strategy<Value = (CustodyUserPresenceMode, BTreeSet<CustodyUserPresenceMode>)> {
    prop_oneof![
        Just((
            CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            BTreeSet::from([CustodyUserPresenceMode::InteractiveDaemonConfirmation]),
        )),
        Just((
            CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
            BTreeSet::from([CustodyUserPresenceMode::KeystoreAndDaemonPrompt]),
        )),
        Just((
            CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
            CustodyUserPresenceMode::ALL.into_iter().collect(),
        )),
        Just((
            CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            CustodyUserPresenceMode::ALL.into_iter().collect(),
        )),
    ]
}

fn arb_role_topology() -> impl Strategy<Value = (DeviceRole, MultiDeviceCustodyMode, bool)> {
    prop_oneof![
        Just((
            DeviceRole::Root,
            MultiDeviceCustodyMode::SingleRootOnly,
            false
        )),
        Just((
            DeviceRole::Root,
            MultiDeviceCustodyMode::SingleRootOnly,
            true
        )),
        Just((
            DeviceRole::Root,
            MultiDeviceCustodyMode::AccountRegistryPairedReaders,
            false,
        )),
        Just((
            DeviceRole::Root,
            MultiDeviceCustodyMode::AccountRegistryPairedReaders,
            true,
        )),
        Just((
            DeviceRole::Reader,
            MultiDeviceCustodyMode::AccountRegistryPairedReaders,
            false,
        )),
    ]
}

fn arb_ceilings() -> impl Strategy<Value = (usize, usize, usize, usize, usize)> {
    (
        MIN_CUSTODY_BLOB_BYTES..=MAX_CUSTODY_BLOB_BYTES,
        MIN_ENTITLEMENT_ENVELOPES_PER_HOLDER..=MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER,
        MIN_UPGRADE_HELD_ENVELOPE_SUITES..=DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES,
        MIN_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN..=MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN,
        MIN_RECOVERY_ENVELOPES_PER_CALL..=MAX_RECOVERY_ENVELOPES_PER_CALL,
    )
}

fn arb_deadlines() -> impl Strategy<Value = (u64, u64, u64, u64, u64, u64, u64)> {
    (
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_USER_PRESENCE_DEADLINE_MILLIS..=MAX_USER_PRESENCE_DEADLINE_MILLIS,
    )
        .prop_flat_map(|(cred, fs, idem, cipher, chain, presence)| {
            let max_inner = cred.max(fs).max(idem).max(cipher).max(chain);
            let min_lease = max_inner.max(MIN_LEASE_TTL_MILLIS);
            (
                Just(cred),
                Just(fs),
                Just(idem),
                Just(cipher),
                Just(chain),
                Just(presence),
                min_lease..=MAX_LEASE_TTL_MILLIS,
            )
        })
}

/// Multi-sample `proptest` generator producing valid [`super::KeyringCustodySettings`] across roles, topologies, capability sets, paths, ceilings, and deadlines.
pub fn arb_keyring_custody_settings() -> KeyringCustodySettingsStrategy {
    (
        arb_role_topology(),
        arb_valid_namespace(),
        arb_valid_relative_subdir(),
        arb_kdf_choice(),
        arb_wrapping_choice(),
        arb_presence_choice(),
        arb_ceilings(),
        arb_deadlines(),
    )
        .prop_map(
            |(
                (device_role, multi_device_mode, allow_root_publisher_seed),
                keystore_service_namespace,
                blob_store_relative_subdir,
                (default_kdf_profile, allowed_kdf_profiles),
                (default_wrapping_key_protection, allowed_wrapping_key_protections),
                (default_user_presence_mode, allowed_user_presence_modes),
                (
                    max_custody_blob_bytes,
                    max_entitlement_envelopes_per_holder,
                    max_upgrade_held_envelope_suites,
                    max_upgrade_entitlement_envelopes_per_run,
                    max_recovery_envelopes_per_call,
                ),
                (
                    credential_store_call_deadline_millis,
                    filesystem_call_deadline_millis,
                    idempotency_store_call_deadline_millis,
                    at_rest_cipher_call_deadline_millis,
                    chain_read_call_deadline_millis,
                    user_presence_prompt_deadline_millis,
                    lease_ttl_millis,
                ),
            )| {
                build_keyring_custody_settings(KeyringCustodySettingsOverrides {
                    schema_version: None,
                    device_role: Some(device_role),
                    multi_device_mode: Some(multi_device_mode),
                    allow_root_publisher_seed: Some(allow_root_publisher_seed),
                    keystore_service_namespace: Some(keystore_service_namespace),
                    blob_store_relative_subdir: Some(blob_store_relative_subdir),
                    max_custody_blob_bytes: Some(max_custody_blob_bytes),
                    max_entitlement_envelopes_per_holder: Some(
                        max_entitlement_envelopes_per_holder,
                    ),
                    emitted_blob_version: Some(CustodyBlobVersion::V1),
                    readable_blob_versions: Some(CustodyBlobVersion::ALL.into_iter().collect()),
                    default_kdf_profile: Some(default_kdf_profile),
                    allowed_kdf_profiles: Some(allowed_kdf_profiles),
                    default_wrapping_key_protection: Some(default_wrapping_key_protection),
                    allowed_wrapping_key_protections: Some(allowed_wrapping_key_protections),
                    default_user_presence_mode: Some(default_user_presence_mode),
                    allowed_user_presence_modes: Some(allowed_user_presence_modes),
                    max_upgrade_held_envelope_suites: Some(max_upgrade_held_envelope_suites),
                    max_upgrade_entitlement_envelopes_per_run: Some(
                        max_upgrade_entitlement_envelopes_per_run,
                    ),
                    max_recovery_envelopes_per_call: Some(max_recovery_envelopes_per_call),
                    credential_store_call_deadline_millis: Some(
                        credential_store_call_deadline_millis,
                    ),
                    filesystem_call_deadline_millis: Some(filesystem_call_deadline_millis),
                    idempotency_store_call_deadline_millis: Some(
                        idempotency_store_call_deadline_millis,
                    ),
                    at_rest_cipher_call_deadline_millis: Some(at_rest_cipher_call_deadline_millis),
                    chain_read_call_deadline_millis: Some(chain_read_call_deadline_millis),
                    user_presence_prompt_deadline_millis: Some(
                        user_presence_prompt_deadline_millis,
                    ),
                    lease_ttl_millis: Some(lease_ttl_millis),
                })
            },
        )
        .boxed()
}

fn serialize_corrupted(corruptions: KeyringCustodySettingsDocumentCorruptions) -> Vec<u8> {
    let document = invalidate_keyring_custody_settings_document(corruptions);
    serde_json::to_vec(&document).unwrap_or_else(|_| b"{".to_vec())
}

fn oversized_settings_bytes(extra_bytes: usize) -> Vec<u8> {
    let total = DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES
        .saturating_add(1)
        .saturating_add(extra_bytes);
    let mut bytes = Vec::with_capacity(total);
    bytes.push(b'{');
    bytes.resize(total.saturating_sub(1), b' ');
    bytes.push(b'}');
    bytes
}

fn oversized_identifier_array_bytes() -> Vec<u8> {
    let entries: Vec<Value> = (0..=MAX_ALLOWED_IDENTIFIER_SET_ENTRIES)
        .map(|_| Value::String(CustodyKdfProfile::Kmac256Sp800_185.name().to_owned()))
        .collect();
    serialize_corrupted(KeyringCustodySettingsDocumentCorruptions {
        override_field: Some((
            KeyringCustodySettingsField::AllowedKdfProfiles,
            Value::Array(entries),
        )),
        ..KeyringCustodySettingsDocumentCorruptions::default()
    })
}

/// Shrinking `proptest` generator composing every malformed settings byte category for unit tests and fuzz seeding (`XA-01`).
pub fn arb_malformed_keyring_custody_settings_bytes() -> KeyringCustodySettingsBytesStrategy {
    prop_oneof![
        // Empty slice
        Just(Vec::new()),
        // Oversized > DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES
        (0_usize..=128_usize).prop_map(oversized_settings_bytes),
        // Invalid JSON syntax / non-UTF-8
        prop_oneof![
            Just(b"{".to_vec()),
            Just(b"{\"schema_version\":}".to_vec()),
            Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]),
        ],
        // Non-object JSON roots
        prop_oneof![
            Just(b"null".to_vec()),
            Just(b"true".to_vec()),
            Just(b"42".to_vec()),
            Just(b"\"text\"".to_vec()),
            Just(b"[]".to_vec()),
        ],
        // Unknown fields
        "[a-z]{1,12}".prop_map(|suffix| {
            serialize_corrupted(KeyringCustodySettingsDocumentCorruptions {
                insert_extra_entry: Some((format!("unknown_{suffix}"), json!(1))),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            })
        }),
        // Unsupported schema_version
        prop_oneof![Just(0_u64), 2_u64..=100_000_u64].prop_map(|version| {
            serialize_corrupted(KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((KeyringCustodySettingsField::SchemaVersion, json!(version))),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            })
        }),
        // Wrong field types
        prop_oneof![
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some(
                        (KeyringCustodySettingsField::SchemaVersion, json!("v1"),)
                    ),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::AllowRootPublisherSeed,
                        json!("false"),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::MaxCustodyBlobBytes,
                        json!(-1),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::AllowedKdfProfiles,
                        json!([123]),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
        ],
        // Unknown custody-port identifier spellings
        prop_oneof![
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::DeviceRole,
                        json!("unknown_role"),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::DefaultKdfProfile,
                        json!("argon2id"),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
        ],
        // Empty or oversized allowed sets
        prop_oneof![
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::ReadableBlobVersions,
                        json!([]),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
            Just(oversized_identifier_array_bytes()),
        ],
        // Unsafe keystore namespaces and traversal subdirs
        prop_oneof![
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::KeystoreServiceNamespace,
                        json!("bad/namespace"),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::BlobStoreRelativeSubdir,
                        json!("../escape"),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::BlobStoreRelativeSubdir,
                        json!("/absolute/path"),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
        ],
        // Out-of-range numeric bounds
        any::<bool>().prop_map(|below_min| {
            let value = if below_min {
                MIN_CUSTODY_BLOB_BYTES.saturating_sub(1)
            } else {
                MAX_CUSTODY_BLOB_BYTES.saturating_add(1)
            };
            serialize_corrupted(KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((
                    KeyringCustodySettingsField::MaxCustodyBlobBytes,
                    json!(value),
                )),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            })
        }),
        // Defaults absent from allowed sets
        Just(serialize_corrupted(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((
                    KeyringCustodySettingsField::DefaultKdfProfile,
                    json!(CustodyKdfProfile::Blake3Keyed.name()),
                )),
                secondary_override_field: Some((
                    KeyringCustodySettingsField::AllowedKdfProfiles,
                    json!([CustodyKdfProfile::Kmac256Sp800_185.name()]),
                )),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            }
        )),
        // Reader role confinement violations
        prop_oneof![
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::DeviceRole,
                        json!(DeviceRole::Reader.name()),
                    )),
                    secondary_override_field: Some((
                        KeyringCustodySettingsField::MultiDeviceMode,
                        json!(MultiDeviceCustodyMode::SingleRootOnly.name()),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
            Just(serialize_corrupted(
                KeyringCustodySettingsDocumentCorruptions {
                    override_field: Some((
                        KeyringCustodySettingsField::DeviceRole,
                        json!(DeviceRole::Reader.name()),
                    )),
                    secondary_override_field: Some((
                        KeyringCustodySettingsField::AllowRootPublisherSeed,
                        json!(true),
                    )),
                    ..KeyringCustodySettingsDocumentCorruptions::default()
                }
            )),
        ],
        // lease_ttl_millis below max inner call deadline
        Just(serialize_corrupted(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((
                    KeyringCustodySettingsField::ChainReadCallDeadlineMillis,
                    json!(MAX_CALL_DEADLINE_MILLIS),
                )),
                secondary_override_field: Some((
                    KeyringCustodySettingsField::LeaseTtlMillis,
                    json!(MIN_LEASE_TTL_MILLIS),
                )),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            }
        )),
    ]
    .boxed()
}
