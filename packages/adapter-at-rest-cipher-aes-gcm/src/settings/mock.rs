//! Reusable `test-support` `Option`-override builders, per-field JSON invalidator, standalone function mock, and persisted regression fixtures for [`super`] (`CR-07`, `IW-05`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherOperation, AtRestCustodyPurpose, AtRestKeyBindingMode, DeviceCustodyRole,
};

use super::interface::{
    AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsFn,
    AdmitAes256GcmAtRestSettingsParams, AdmitAes256GcmAtRestSettingsPayload,
    AdmitAes256GcmAtRestSettingsReturn, AdmitAes256GcmAtRestSettingsSuccessReturn,
    Aes256GcmAtRestSettings, Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsSchemaVersion,
    Aes256GcmSettingsRegressionCase, DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS,
    DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS, DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES,
};

pub use super::mock_proptest::{
    arb_malformed_aes_256_gcm_settings_document, arb_valid_aes_256_gcm_settings_document,
};

const DEFAULT_REGRESSION_CASE_NAME: &str = "extra_unknown_key";
const DEFAULT_REGRESSION_RAW_JSON: &str =
    r#"{"schema_version":"v1","allowed_purposes":["in_flight_lease"],"unexpected_setting":true}"#;

/// Persisted reduced regression fixtures replayed by unit tests and fuzz targets ahead of seeded property generation (`CR-07`, `IW-05`).
pub const AES_256_GCM_SETTINGS_REGRESSION_CASES: &[Aes256GcmSettingsRegressionCase] = &[
    Aes256GcmSettingsRegressionCase {
        case_name: "non_object_null_root",
        raw_json: "null",
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "too_many_top_level_keys",
        raw_json: r#"{"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":8}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "oversized_top_level_key",
        raw_json: r#"{"schema_version":"v1","allowed_purposes":["in_flight_lease"],"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: DEFAULT_REGRESSION_CASE_NAME,
        raw_json: DEFAULT_REGRESSION_RAW_JSON,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "missing_schema_version",
        raw_json: r#"{"allowed_purposes":["in_flight_lease"]}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "wrong_type_fractional_deadline",
        raw_json: r#"{"schema_version":"v1","allowed_purposes":["in_flight_lease"],"call_deadline_millis":12.5}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "duplicate_purpose",
        raw_json: r#"{"schema_version":"v1","allowed_purposes":["in_flight_lease","in_flight_lease"]}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "pairwise_sync_missing_reader_role",
        raw_json: r#"{"schema_version":"v1","allowed_purposes":["pairwise_reader_sync"],"allowed_device_roles":["root"]}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "unused_root_role_for_pairwise_only",
        raw_json: r#"{"schema_version":"v1","allowed_purposes":["pairwise_reader_sync"],"allowed_device_roles":["root","reader"]}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "pairwise_plaintext_below_sync_floor",
        raw_json: r#"{"schema_version":"v1","allowed_purposes":["pairwise_reader_sync"],"allowed_device_roles":["reader"],"max_plaintext_bytes":262127}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "pairwise_only_nonzero_managed_key_slots",
        raw_json: r#"{"schema_version":"v1","allowed_purposes":["pairwise_reader_sync"],"allowed_device_roles":["reader"],"max_managed_key_slots":1}"#,
    },
    Aes256GcmSettingsRegressionCase {
        case_name: "holder_managed_zero_key_slots",
        raw_json: r#"{"schema_version":"v1","allowed_purposes":["in_flight_lease"],"max_managed_key_slots":0}"#,
    },
];

/// Optional field overrides for [`build_admit_aes_256_gcm_at_rest_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitAes256GcmAtRestSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitAes256GcmAtRestSettingsDeps`] instance.
#[must_use]
pub const fn build_admit_aes_256_gcm_at_rest_settings_deps(
    overrides: AdmitAes256GcmAtRestSettingsDepsOverrides,
) -> AdmitAes256GcmAtRestSettingsDeps {
    let AdmitAes256GcmAtRestSettingsDepsOverrides {} = overrides;
    AdmitAes256GcmAtRestSettingsDeps {}
}

/// Optional field overrides for [`build_admit_aes_256_gcm_at_rest_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitAes256GcmAtRestSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitAes256GcmAtRestSettingsParams`] instance.
#[must_use]
pub const fn build_admit_aes_256_gcm_at_rest_settings_params(
    overrides: AdmitAes256GcmAtRestSettingsParamsOverrides,
) -> AdmitAes256GcmAtRestSettingsParams {
    let AdmitAes256GcmAtRestSettingsParamsOverrides {} = overrides;
    AdmitAes256GcmAtRestSettingsParams {}
}

/// Optional field overrides for [`build_admit_aes_256_gcm_at_rest_settings_payload`] and [`build_valid_aes_256_gcm_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitAes256GcmAtRestSettingsPayloadOverrides {
    /// Optional replacement [`Aes256GcmAtRestSettingsSchemaVersion`] (defaults to `V1`).
    pub schema_version: Option<Aes256GcmAtRestSettingsSchemaVersion>,
    /// Optional replacement custody-purpose set (defaults to all four [`AtRestCustodyPurpose::ALL`] members).
    pub allowed_purposes: Option<BTreeSet<AtRestCustodyPurpose>>,
    /// Optional replacement `Option<BTreeSet<DeviceCustodyRole>>` (outer `None` derives coherent roles for `allowed_purposes`).
    pub allowed_device_roles: Option<Option<BTreeSet<DeviceCustodyRole>>>,
    /// Optional replacement `Option<BTreeSet<AtRestCipherOperation>>` (outer `None` defaults to `Some(ALL)`).
    pub allowed_operations: Option<Option<BTreeSet<AtRestCipherOperation>>>,
    /// Optional replacement `Option<u64>` deadline in milliseconds (outer `None` defaults to `Some(DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS)`).
    pub call_deadline_millis: Option<Option<u64>>,
    /// Optional replacement `Option<u64>` maximum plaintext byte ceiling (outer `None` defaults to `Some(DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES)`).
    pub max_plaintext_bytes: Option<Option<u64>>,
    /// Optional replacement `Option<u64>` managed key-slot count (outer `None` defaults coherently to `Some(256)` or `Some(0)`).
    pub max_managed_key_slots: Option<Option<u64>>,
}

pub(super) fn default_coherent_roles_for_purposes(
    purposes: &BTreeSet<AtRestCustodyPurpose>,
) -> BTreeSet<DeviceCustodyRole> {
    if purposes.contains(&AtRestCustodyPurpose::HolderKeyring) {
        BTreeSet::from(DeviceCustodyRole::ALL)
    } else if purposes.contains(&AtRestCustodyPurpose::PairwiseReaderSync) {
        BTreeSet::from([DeviceCustodyRole::Reader])
    } else {
        BTreeSet::new()
    }
}

pub(super) fn purposes_have_holder_managed_slot(purposes: &BTreeSet<AtRestCustodyPurpose>) -> bool {
    purposes
        .iter()
        .any(|purpose| match purpose.key_binding_mode() {
            AtRestKeyBindingMode::HolderManagedSlot => true,
            AtRestKeyBindingMode::PairwiseSessionDerived => false,
        })
}

/// Builds a valid narrowed [`AdmitAes256GcmAtRestSettingsPayload`] instance.
#[must_use]
pub fn build_admit_aes_256_gcm_at_rest_settings_payload(
    overrides: AdmitAes256GcmAtRestSettingsPayloadOverrides,
) -> AdmitAes256GcmAtRestSettingsPayload {
    let allowed_purposes = overrides
        .allowed_purposes
        .unwrap_or_else(|| BTreeSet::from(AtRestCustodyPurpose::ALL));
    let allowed_device_roles = overrides.allowed_device_roles.unwrap_or_else(|| {
        let roles = default_coherent_roles_for_purposes(&allowed_purposes);
        if roles.is_empty() { None } else { Some(roles) }
    });
    let allowed_operations = overrides
        .allowed_operations
        .unwrap_or_else(|| Some(BTreeSet::from(AtRestCipherOperation::ALL)));
    let call_deadline_millis = overrides
        .call_deadline_millis
        .unwrap_or(Some(DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS));
    let max_plaintext_bytes = overrides.max_plaintext_bytes.unwrap_or_else(|| {
        Some(
            u64::try_from(DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES)
                .expect("DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES fits in u64"),
        )
    });
    let max_managed_key_slots = overrides.max_managed_key_slots.unwrap_or_else(|| {
        let default_slots = if purposes_have_holder_managed_slot(&allowed_purposes) {
            u64::try_from(DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS)
                .expect("DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS fits in u64")
        } else {
            0_u64
        };
        Some(default_slots)
    });

    AdmitAes256GcmAtRestSettingsPayload {
        schema_version: overrides
            .schema_version
            .unwrap_or(Aes256GcmAtRestSettingsSchemaVersion::V1),
        allowed_purposes,
        allowed_device_roles,
        allowed_operations,
        call_deadline_millis,
        max_plaintext_bytes,
        max_managed_key_slots,
    }
}

pub(super) fn payload_to_json(payload: &AdmitAes256GcmAtRestSettingsPayload) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        String::from(Aes256GcmAtRestSettingsField::SchemaVersion.name()),
        serde_json::Value::String(String::from(payload.schema_version.name())),
    );
    map.insert(
        String::from(Aes256GcmAtRestSettingsField::AllowedPurposes.name()),
        serde_json::Value::Array(
            payload
                .allowed_purposes
                .iter()
                .map(|purpose| serde_json::Value::String(String::from(purpose.name())))
                .collect(),
        ),
    );
    if let Some(roles) = &payload.allowed_device_roles {
        map.insert(
            String::from(Aes256GcmAtRestSettingsField::AllowedDeviceRoles.name()),
            serde_json::Value::Array(
                roles
                    .iter()
                    .map(|role| serde_json::Value::String(String::from(role.name())))
                    .collect(),
            ),
        );
    }
    if let Some(operations) = &payload.allowed_operations {
        map.insert(
            String::from(Aes256GcmAtRestSettingsField::AllowedOperations.name()),
            serde_json::Value::Array(
                operations
                    .iter()
                    .map(|operation| serde_json::Value::String(String::from(operation.name())))
                    .collect(),
            ),
        );
    }
    if let Some(call_deadline_millis) = payload.call_deadline_millis {
        map.insert(
            String::from(Aes256GcmAtRestSettingsField::CallDeadlineMillis.name()),
            serde_json::Value::Number(call_deadline_millis.into()),
        );
    }
    if let Some(max_plaintext_bytes) = payload.max_plaintext_bytes {
        map.insert(
            String::from(Aes256GcmAtRestSettingsField::MaxPlaintextBytes.name()),
            serde_json::Value::Number(max_plaintext_bytes.into()),
        );
    }
    if let Some(max_managed_key_slots) = payload.max_managed_key_slots {
        map.insert(
            String::from(Aes256GcmAtRestSettingsField::MaxManagedKeySlots.name()),
            serde_json::Value::Number(max_managed_key_slots.into()),
        );
    }
    serde_json::Value::Object(map)
}

/// Builds a valid untrusted [`serde_json::Value`] settings document rendered exclusively from closed identifier spellings.
#[must_use]
pub fn build_valid_aes_256_gcm_settings_json(
    overrides: AdmitAes256GcmAtRestSettingsPayloadOverrides,
) -> serde_json::Value {
    let payload = build_admit_aes_256_gcm_at_rest_settings_payload(overrides);
    payload_to_json(&payload)
}

/// Optional field overrides for [`build_aes_256_gcm_at_rest_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmAtRestSettingsOverrides {
    /// Optional replacement [`Aes256GcmAtRestSettingsSchemaVersion`] (defaults to `V1`).
    pub schema_version: Option<Aes256GcmAtRestSettingsSchemaVersion>,
    /// Optional replacement custody-purpose set (defaults to all four [`AtRestCustodyPurpose::ALL`] members).
    pub allowed_purposes: Option<BTreeSet<AtRestCustodyPurpose>>,
    /// Optional replacement device-role set (defaults coherently for `allowed_purposes`).
    pub allowed_device_roles: Option<BTreeSet<DeviceCustodyRole>>,
    /// Optional replacement operation set (defaults to all three [`AtRestCipherOperation::ALL`] members).
    pub allowed_operations: Option<BTreeSet<AtRestCipherOperation>>,
    /// Optional replacement operational call deadline in milliseconds (defaults to `5_000`).
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement maximum plaintext byte ceiling (defaults to `8_388_608`).
    pub max_plaintext_bytes: Option<usize>,
    /// Optional replacement managed key-slot count (defaults coherently to `256` or `0`).
    pub max_managed_key_slots: Option<usize>,
}

/// Builds a validated immutable [`Aes256GcmAtRestSettings`] instance by routing through [`super::admit_aes_256_gcm_at_rest_settings`].
#[must_use]
pub fn build_aes_256_gcm_at_rest_settings(
    overrides: Aes256GcmAtRestSettingsOverrides,
) -> Aes256GcmAtRestSettings {
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let document =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            schema_version: overrides.schema_version,
            allowed_purposes: overrides.allowed_purposes,
            allowed_device_roles: overrides.allowed_device_roles.map(Some),
            allowed_operations: overrides.allowed_operations.map(Some),
            call_deadline_millis: overrides.call_deadline_millis.map(Some),
            max_plaintext_bytes: overrides
                .max_plaintext_bytes
                .map(|bytes| Some(u64::try_from(bytes).expect("max_plaintext_bytes fits in u64"))),
            max_managed_key_slots: overrides.max_managed_key_slots.map(|slots| {
                Some(u64::try_from(slots).expect("max_managed_key_slots fits in u64"))
            }),
        });
    super::admit_aes_256_gcm_at_rest_settings(&deps, params, document)
        .expect("Aes256GcmAtRestSettingsOverrides satisfy admit_aes_256_gcm_at_rest_settings")
        .settings
}

/// Optional field overrides for [`build_admit_aes_256_gcm_at_rest_settings_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitAes256GcmAtRestSettingsSuccessReturnOverrides {
    /// Optional replacement validated [`Aes256GcmAtRestSettings`].
    pub settings: Option<Aes256GcmAtRestSettings>,
}

/// Builds a valid [`AdmitAes256GcmAtRestSettingsSuccessReturn`] instance.
#[must_use]
pub fn build_admit_aes_256_gcm_at_rest_settings_success_return(
    overrides: AdmitAes256GcmAtRestSettingsSuccessReturnOverrides,
) -> AdmitAes256GcmAtRestSettingsSuccessReturn {
    AdmitAes256GcmAtRestSettingsSuccessReturn {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_aes_256_gcm_at_rest_settings(Default::default())),
    }
}

/// Standalone function mock implementing [`AdmitAes256GcmAtRestSettingsFn`] with built success defaults.
pub fn mock_admit_aes_256_gcm_at_rest_settings(
    _deps: &AdmitAes256GcmAtRestSettingsDeps,
    _params: AdmitAes256GcmAtRestSettingsParams,
    _payload: serde_json::Value,
) -> AdmitAes256GcmAtRestSettingsReturn {
    Ok(build_admit_aes_256_gcm_at_rest_settings_success_return(
        AdmitAes256GcmAtRestSettingsSuccessReturnOverrides::default(),
    ))
}

const _: AdmitAes256GcmAtRestSettingsFn = mock_admit_aes_256_gcm_at_rest_settings;

/// Per-field raw JSON corruptions across all seven [`Aes256GcmAtRestSettingsField`] keys for [`invalidate_admit_aes_256_gcm_at_rest_settings_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitAes256GcmAtRestSettingsPayloadCorruptions {
    /// Optional corrupt raw JSON value for `"schema_version"`.
    pub schema_version: Option<serde_json::Value>,
    /// Optional corrupt raw JSON value for `"allowed_purposes"`.
    pub allowed_purposes: Option<serde_json::Value>,
    /// Optional corrupt raw JSON value for `"allowed_device_roles"`.
    pub allowed_device_roles: Option<serde_json::Value>,
    /// Optional corrupt raw JSON value for `"allowed_operations"`.
    pub allowed_operations: Option<serde_json::Value>,
    /// Optional corrupt raw JSON value for `"call_deadline_millis"`.
    pub call_deadline_millis: Option<serde_json::Value>,
    /// Optional corrupt raw JSON value for `"max_plaintext_bytes"`.
    pub max_plaintext_bytes: Option<serde_json::Value>,
    /// Optional corrupt raw JSON value for `"max_managed_key_slots"`.
    pub max_managed_key_slots: Option<serde_json::Value>,
}

/// Produces a corrupt untrusted [`serde_json::Value`] settings document from [`build_valid_aes_256_gcm_settings_json`], defaulting to a `null` `"schema_version"` when all corruption fields are `None`.
#[must_use]
pub fn invalidate_admit_aes_256_gcm_at_rest_settings_payload(
    corruptions: AdmitAes256GcmAtRestSettingsPayloadCorruptions,
) -> serde_json::Value {
    let mut document = build_valid_aes_256_gcm_settings_json(
        AdmitAes256GcmAtRestSettingsPayloadOverrides::default(),
    );
    let fields = document
        .as_object_mut()
        .expect("build_valid_aes_256_gcm_settings_json returns a JSON object");

    let replacements: [(Aes256GcmAtRestSettingsField, Option<serde_json::Value>); 7] = [
        (
            Aes256GcmAtRestSettingsField::SchemaVersion,
            corruptions.schema_version,
        ),
        (
            Aes256GcmAtRestSettingsField::AllowedPurposes,
            corruptions.allowed_purposes,
        ),
        (
            Aes256GcmAtRestSettingsField::AllowedDeviceRoles,
            corruptions.allowed_device_roles,
        ),
        (
            Aes256GcmAtRestSettingsField::AllowedOperations,
            corruptions.allowed_operations,
        ),
        (
            Aes256GcmAtRestSettingsField::CallDeadlineMillis,
            corruptions.call_deadline_millis,
        ),
        (
            Aes256GcmAtRestSettingsField::MaxPlaintextBytes,
            corruptions.max_plaintext_bytes,
        ),
        (
            Aes256GcmAtRestSettingsField::MaxManagedKeySlots,
            corruptions.max_managed_key_slots,
        ),
    ];

    let mut mutated = false;
    for (field, maybe_value) in replacements {
        if let Some(value) = maybe_value {
            fields.insert(String::from(field.name()), value);
            mutated = true;
        }
    }
    if !mutated {
        fields.insert(
            String::from(Aes256GcmAtRestSettingsField::SchemaVersion.name()),
            serde_json::Value::Null,
        );
    }
    document
}

/// Optional field overrides for [`build_aes_256_gcm_settings_regression_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256GcmSettingsRegressionCaseOverrides {
    /// Optional replacement descriptive case name.
    pub case_name: Option<&'static str>,
    /// Optional replacement reduced raw UTF-8 JSON document.
    pub raw_json: Option<&'static str>,
}

/// Builds a persisted [`Aes256GcmSettingsRegressionCase`] fixture.
#[must_use]
pub const fn build_aes_256_gcm_settings_regression_case(
    overrides: Aes256GcmSettingsRegressionCaseOverrides,
) -> Aes256GcmSettingsRegressionCase {
    Aes256GcmSettingsRegressionCase {
        case_name: match overrides.case_name {
            Some(name) => name,
            None => DEFAULT_REGRESSION_CASE_NAME,
        },
        raw_json: match overrides.raw_json {
            Some(raw) => raw,
            None => DEFAULT_REGRESSION_RAW_JSON,
        },
    }
}
