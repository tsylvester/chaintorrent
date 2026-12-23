//! Multi-sample valid-document and shrinking malformed-document `proptest` strategies for [`super`] (`CR-07`, `IW-05`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherOperation, AtRestCustodyPurpose, DeviceCustodyRole, MAX_AT_REST_PLAINTEXT_BYTES,
    MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES, MIN_AT_REST_PLAINTEXT_BYTES,
};
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample::select;

use super::interface::{
    AdmitAes256GcmAtRestSettingsPayload, Aes256GcmAtRestSettingsField,
    Aes256GcmAtRestSettingsSchemaVersion, Aes256GcmMalformedSettingsStrategy,
    Aes256GcmSettingsDocumentStrategy, DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS,
    DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS, MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
    MAX_AES_256_GCM_MANAGED_KEY_SLOTS, MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
    MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS, MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
    MIN_AES_256_GCM_MANAGED_KEY_SLOTS, OptionalOperationSet, ValidPurposeRoleScope,
};
use super::mock::{
    AdmitAes256GcmAtRestSettingsPayloadCorruptions, AdmitAes256GcmAtRestSettingsPayloadOverrides,
    build_valid_aes_256_gcm_settings_json, invalidate_admit_aes_256_gcm_at_rest_settings_payload,
    payload_to_json, purposes_have_holder_managed_slot,
};

fn all_valid_purpose_role_pairs() -> Vec<ValidPurposeRoleScope> {
    let mut pairs = Vec::new();
    for mask in 1_u8..16_u8 {
        let mut purposes = BTreeSet::new();
        for (bit, purpose) in AtRestCustodyPurpose::ALL.into_iter().enumerate() {
            let bit_u32 = u32::try_from(bit).expect("purpose index fits in u32");
            let flag = 1_u8.checked_shl(bit_u32).expect("purpose bit fits in u8");
            if (mask & flag) != 0 {
                purposes.insert(purpose);
            }
        }
        let has_keyring = purposes.contains(&AtRestCustodyPurpose::HolderKeyring);
        let has_pairwise = purposes.contains(&AtRestCustodyPurpose::PairwiseReaderSync);
        match (has_keyring, has_pairwise) {
            (true, true) => {
                pairs.push(ValidPurposeRoleScope {
                    allowed_purposes: purposes.clone(),
                    allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
                });
                pairs.push(ValidPurposeRoleScope {
                    allowed_purposes: purposes,
                    allowed_device_roles: Some(BTreeSet::from(DeviceCustodyRole::ALL)),
                });
            }
            (true, false) => {
                pairs.push(ValidPurposeRoleScope {
                    allowed_purposes: purposes.clone(),
                    allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Root])),
                });
                pairs.push(ValidPurposeRoleScope {
                    allowed_purposes: purposes.clone(),
                    allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
                });
                pairs.push(ValidPurposeRoleScope {
                    allowed_purposes: purposes,
                    allowed_device_roles: Some(BTreeSet::from(DeviceCustodyRole::ALL)),
                });
            }
            (false, true) => {
                pairs.push(ValidPurposeRoleScope {
                    allowed_purposes: purposes,
                    allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Reader])),
                });
            }
            (false, false) => {
                pairs.push(ValidPurposeRoleScope {
                    allowed_purposes: purposes.clone(),
                    allowed_device_roles: None,
                });
                pairs.push(ValidPurposeRoleScope {
                    allowed_purposes: purposes,
                    allowed_device_roles: Some(BTreeSet::new()),
                });
            }
        }
    }
    pairs
}

fn all_valid_operation_options() -> Vec<OptionalOperationSet> {
    let mut options = vec![OptionalOperationSet {
        allowed_operations: None,
    }];
    for mask in 1_u8..8_u8 {
        let mut ops = BTreeSet::new();
        for (bit, op) in AtRestCipherOperation::ALL.into_iter().enumerate() {
            let bit_u32 = u32::try_from(bit).expect("operation index fits in u32");
            let flag = 1_u8.checked_shl(bit_u32).expect("operation bit fits in u8");
            if (mask & flag) != 0 {
                ops.insert(op);
            }
        }
        options.push(OptionalOperationSet {
            allowed_operations: Some(ops),
        });
    }
    options
}

fn arb_valid_deadline_option() -> impl Strategy<Value = Option<u64>> {
    prop_oneof![
        Just(None),
        Just(Some(MIN_AES_256_GCM_CALL_DEADLINE_MILLIS)),
        Just(Some(DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS)),
        Just(Some(MAX_AES_256_GCM_CALL_DEADLINE_MILLIS)),
        (11_u64..=59_999_u64).prop_map(Some),
    ]
}

fn arb_valid_plaintext_option(has_pairwise: bool) -> impl Strategy<Value = Option<u64>> {
    let min_bytes = if has_pairwise {
        u64::try_from(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES)
            .expect("MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES fits in u64")
    } else {
        u64::try_from(MIN_AT_REST_PLAINTEXT_BYTES).expect("MIN_AT_REST_PLAINTEXT_BYTES fits in u64")
    };
    let max_bytes = u64::try_from(MAX_AT_REST_PLAINTEXT_BYTES)
        .expect("MAX_AT_REST_PLAINTEXT_BYTES fits in u64");
    let interior_start = min_bytes.saturating_add(1);
    let interior_end = max_bytes.saturating_sub(1);
    prop_oneof![
        Just(None),
        Just(Some(min_bytes)),
        Just(Some(max_bytes)),
        (interior_start..=interior_end).prop_map(Some),
    ]
}

fn arb_valid_slots_option(has_holder_managed: bool) -> impl Strategy<Value = Option<u64>> {
    if has_holder_managed {
        let min_slots = u64::try_from(MIN_AES_256_GCM_MANAGED_KEY_SLOTS)
            .expect("MIN_AES_256_GCM_MANAGED_KEY_SLOTS fits in u64");
        let default_slots = u64::try_from(DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS)
            .expect("DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS fits in u64");
        let max_slots = u64::try_from(MAX_AES_256_GCM_MANAGED_KEY_SLOTS)
            .expect("MAX_AES_256_GCM_MANAGED_KEY_SLOTS fits in u64");
        prop_oneof![
            Just(None),
            Just(Some(min_slots)),
            Just(Some(default_slots)),
            Just(Some(max_slots)),
            (2_u64..=65_535_u64).prop_map(Some),
        ]
        .boxed()
    } else {
        prop_oneof![Just(None), Just(Some(0_u64))].boxed()
    }
}

/// Multi-sample seeded `proptest` generator emitting valid holder-scoped `AES-256-GCM` settings JSON documents covering every valid `(allowed_purposes, allowed_device_roles, allowed_operations)` combination, omitted vs explicit optional fields, bound extremes, and interior ranges (`CR-07`, `IW-05`).
pub fn arb_valid_aes_256_gcm_settings_document() -> Aes256GcmSettingsDocumentStrategy {
    let purpose_role_pairs = all_valid_purpose_role_pairs();
    let operation_options = all_valid_operation_options();
    (select(purpose_role_pairs), select(operation_options))
        .prop_flat_map(
            |(
                ValidPurposeRoleScope {
                    allowed_purposes,
                    allowed_device_roles,
                },
                OptionalOperationSet { allowed_operations },
            )| {
                let has_pairwise =
                    allowed_purposes.contains(&AtRestCustodyPurpose::PairwiseReaderSync);
                let has_holder_managed = purposes_have_holder_managed_slot(&allowed_purposes);
                (
                    Just(allowed_purposes),
                    Just(allowed_device_roles),
                    Just(allowed_operations),
                    arb_valid_deadline_option(),
                    arb_valid_plaintext_option(has_pairwise),
                    arb_valid_slots_option(has_holder_managed),
                )
            },
        )
        .prop_map(
            |(
                allowed_purposes,
                allowed_device_roles,
                allowed_operations,
                call_deadline_millis,
                max_plaintext_bytes,
                max_managed_key_slots,
            )| {
                payload_to_json(&AdmitAes256GcmAtRestSettingsPayload {
                    schema_version: Aes256GcmAtRestSettingsSchemaVersion::V1,
                    allowed_purposes,
                    allowed_device_roles,
                    allowed_operations,
                    call_deadline_millis,
                    max_plaintext_bytes,
                    max_managed_key_slots,
                })
            },
        )
        .boxed()
}

fn minimal_lease_doc() -> serde_json::Value {
    build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
        allowed_device_roles: Some(None),
        allowed_operations: Some(None),
        call_deadline_millis: Some(None),
        max_plaintext_bytes: Some(None),
        max_managed_key_slots: Some(None),
        ..Default::default()
    })
}

fn minimal_pairwise_doc() -> serde_json::Value {
    build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
        allowed_device_roles: Some(Some(BTreeSet::from([DeviceCustodyRole::Reader]))),
        allowed_operations: Some(None),
        call_deadline_millis: Some(None),
        max_plaintext_bytes: Some(None),
        max_managed_key_slots: Some(None),
        ..Default::default()
    })
}

fn arb_non_object_root() -> Aes256GcmMalformedSettingsStrategy {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        "[a-z0-9_]{0,16}".prop_map(serde_json::Value::String),
        Just(serde_json::json!([])),
        Just(serde_json::json!(["v1"])),
    ]
    .boxed()
}

fn arb_key_and_missing_refusals() -> Aes256GcmMalformedSettingsStrategy {
    let overlong_len_min = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(1);
    let overlong_len_max = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(32);
    let too_many_min = MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS.saturating_add(1);
    let too_many_max = MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS.saturating_add(5);
    prop_oneof![
        (too_many_min..=too_many_max).prop_map(|count| {
            let mut map = serde_json::Map::new();
            for index in 0..count {
                map.insert(format!("extra_{index}"), serde_json::Value::Bool(true));
            }
            serde_json::Value::Object(map)
        }),
        (overlong_len_min..=overlong_len_max).prop_map(|len| {
            let mut doc = minimal_lease_doc();
            let fields = doc.as_object_mut().expect("minimal_lease_doc is an object");
            fields.insert("k".repeat(len), serde_json::Value::Bool(true));
            doc
        }),
        "[a-z]{1,8}".prop_map(|suffix| {
            let mut doc = minimal_lease_doc();
            let fields = doc.as_object_mut().expect("minimal_lease_doc is an object");
            fields.insert(format!("unknown_{suffix}"), serde_json::Value::Bool(true));
            doc
        }),
        Just({
            let mut doc = minimal_lease_doc();
            doc.as_object_mut()
                .expect("minimal_lease_doc is an object")
                .remove(Aes256GcmAtRestSettingsField::SchemaVersion.name());
            doc
        }),
        Just({
            let mut doc = minimal_lease_doc();
            doc.as_object_mut()
                .expect("minimal_lease_doc is an object")
                .remove(Aes256GcmAtRestSettingsField::AllowedPurposes.name());
            doc
        }),
    ]
    .boxed()
}

fn arb_wrong_type_and_identifier_refusals() -> Aes256GcmMalformedSettingsStrategy {
    let overlong_len_min = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(1);
    let overlong_len_max = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(32);
    prop_oneof![
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                schema_version: Some(serde_json::json!(1)),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!("in_flight_lease")),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["in_flight_lease", 42])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_device_roles: Some(serde_json::json!([true])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_operations: Some(serde_json::json!({})),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::json!(-5)),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                max_plaintext_bytes: Some(serde_json::json!(12.5)),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                max_managed_key_slots: Some(serde_json::json!("256")),
                ..Default::default()
            }
        )),
        (overlong_len_min..=overlong_len_max).prop_map(|len| {
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    schema_version: Some(serde_json::Value::String("v".repeat(len))),
                    ..Default::default()
                },
            )
        }),
        (overlong_len_min..=overlong_len_max).prop_map(|len| {
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    allowed_purposes: Some(serde_json::json!(["p".repeat(len)])),
                    ..Default::default()
                },
            )
        }),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!([
                    "holder_keyring",
                    "in_flight_lease",
                    "settled_outcome_slot",
                    "pairwise_reader_sync",
                    "holder_keyring"
                ])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_device_roles: Some(serde_json::json!(["root", "reader", "root"])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_operations: Some(serde_json::json!(["seal", "open", "erase", "seal"])),
                ..Default::default()
            }
        )),
        select(vec!["v0", "v2", "V1", ""]).prop_map(|bad_version| {
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    schema_version: Some(serde_json::Value::String(String::from(bad_version))),
                    ..Default::default()
                },
            )
        }),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["unknown_purpose"])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_device_roles: Some(serde_json::json!(["admin"])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_operations: Some(serde_json::json!(["rotate"])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["in_flight_lease", "in_flight_lease"])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_device_roles: Some(serde_json::json!(["reader", "reader"])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_operations: Some(serde_json::json!(["seal", "seal"])),
                ..Default::default()
            }
        )),
    ]
    .boxed()
}

fn arb_scope_and_bound_refusals() -> Aes256GcmMalformedSettingsStrategy {
    let max_plaintext_plus_one = u64::try_from(MAX_AT_REST_PLAINTEXT_BYTES)
        .expect("MAX_AT_REST_PLAINTEXT_BYTES fits in u64")
        .saturating_add(1);
    let max_slots_plus_one = u64::try_from(MAX_AES_256_GCM_MANAGED_KEY_SLOTS)
        .expect("MAX_AES_256_GCM_MANAGED_KEY_SLOTS fits in u64")
        .saturating_add(1);
    let pairwise_min_minus_one = u64::try_from(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES)
        .expect("MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES fits in u64")
        .saturating_sub(1);
    prop_oneof![
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!([])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_operations: Some(serde_json::json!([])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["holder_keyring"])),
                allowed_device_roles: Some(serde_json::json!([])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["pairwise_reader_sync"])),
                allowed_device_roles: Some(serde_json::json!(["root"])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["in_flight_lease"])),
                allowed_device_roles: Some(serde_json::json!(["root"])),
                ..Default::default()
            }
        )),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["settled_outcome_slot"])),
                allowed_device_roles: Some(serde_json::json!(["reader"])),
                ..Default::default()
            }
        )),
        (0_u64..MIN_AES_256_GCM_CALL_DEADLINE_MILLIS).prop_map(|bad| {
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    call_deadline_millis: Some(serde_json::Value::Number(bad.into())),
                    ..Default::default()
                },
            )
        }),
        (MAX_AES_256_GCM_CALL_DEADLINE_MILLIS.saturating_add(1)..=u64::MAX).prop_map(|bad| {
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    call_deadline_millis: Some(serde_json::Value::Number(bad.into())),
                    ..Default::default()
                },
            )
        }),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                max_plaintext_bytes: Some(serde_json::json!(0)),
                ..Default::default()
            }
        )),
        (1_u64..=pairwise_min_minus_one).prop_map(|bad| {
            let mut doc = minimal_pairwise_doc();
            doc.as_object_mut()
                .expect("minimal_pairwise_doc is an object")
                .insert(
                    String::from(Aes256GcmAtRestSettingsField::MaxPlaintextBytes.name()),
                    serde_json::Value::Number(bad.into()),
                );
            doc
        }),
        (max_plaintext_plus_one..=u64::MAX).prop_map(|bad| {
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    max_plaintext_bytes: Some(serde_json::Value::Number(bad.into())),
                    ..Default::default()
                },
            )
        }),
        Just(invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                max_managed_key_slots: Some(serde_json::json!(0)),
                ..Default::default()
            }
        )),
        (max_slots_plus_one..=u64::MAX).prop_map(|bad| {
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    max_managed_key_slots: Some(serde_json::Value::Number(bad.into())),
                    ..Default::default()
                },
            )
        }),
        (1_u64..=u64::MAX).prop_map(|bad| {
            let mut doc = minimal_pairwise_doc();
            doc.as_object_mut()
                .expect("minimal_pairwise_doc is an object")
                .insert(
                    String::from(Aes256GcmAtRestSettingsField::MaxManagedKeySlots.name()),
                    serde_json::Value::Number(bad.into()),
                );
            doc
        }),
    ]
    .boxed()
}

/// Shrinking `proptest` generator emitting malformed `AES-256-GCM` settings JSON documents covering every refusal class (`CR-07`, `IW-05`).
pub fn arb_malformed_aes_256_gcm_settings_document() -> Aes256GcmMalformedSettingsStrategy {
    prop_oneof![
        arb_non_object_root(),
        arb_key_and_missing_refusals(),
        arb_wrong_type_and_identifier_refusals(),
        arb_scope_and_bound_refusals(),
    ]
    .boxed()
}
