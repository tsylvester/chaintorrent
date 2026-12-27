//! Untrusted JSON byte and [`serde_json::Value`] admission for [`super::Settings`] (`XA-01`).

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use resolution_stage_port::declaration::{HealthProbeComponent, ResolutionOperatingMode};
use serde_json::Value;

use super::interface::{
    DEFAULT_AUTOMATIC_GRANT_REQUESTS_CONSENTED, DEFAULT_BOUNDED_GRANT_WAIT_MILLIS,
    DEFAULT_CAIP2_NAMESPACE, DEFAULT_CIPHERTEXT_PREFETCH_CONSENTED,
    DEFAULT_DEFER_PREFETCH_ON_BATTERY_POWER, DEFAULT_DEFER_PREFETCH_ON_METERED_NETWORK,
    DEFAULT_FIRST_RUN_DOUBLING_DISCLOSED, DEFAULT_GRANT_REQUEST_BATCH_SIZE,
    DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS, DEFAULT_HEDGE_DELAY_MILLIS, DEFAULT_OPERATING_MODE,
    DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS, DEFAULT_PREFETCH_CONCURRENCY, ExpectedJsonValueKind,
    GrantBatchSettingsInput, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_FIELDS, MAX_SETTINGS_STRING_BYTES, PrefetchSettingsInput,
    ResolutionSettingsError, ResolutionSettingsField, SETTINGS_SCHEMA_VERSION_V1, Settings,
    SettingsAdmissionReturn, SettingsConstructorParams,
};

struct RawParsedSettingsFields {
    schema_version: Option<u16>,
    operating_mode: Option<ResolutionOperatingMode>,
    automatic_grant_requests_consented: Option<bool>,
    ciphertext_prefetch_consented: Option<bool>,
    first_run_doubling_disclosed: Option<bool>,
    hedge_delay_millis: Option<u64>,
    bounded_grant_wait_millis: Option<u64>,
    health_probe_deadline_millis: Option<u64>,
    required_health_probe_components: Option<BTreeSet<HealthProbeComponent>>,
    grant_request_batch_size: Option<u16>,
    caip2_namespace: Option<Caip2ChainNamespace>,
    prefetch_concurrency: Option<u16>,
    defer_prefetch_on_metered_network: Option<bool>,
    defer_prefetch_on_battery_power: Option<bool>,
    outage_packument_max_versions: Option<u16>,
}

impl RawParsedSettingsFields {
    const fn empty() -> Self {
        Self {
            schema_version: None,
            operating_mode: None,
            automatic_grant_requests_consented: None,
            ciphertext_prefetch_consented: None,
            first_run_doubling_disclosed: None,
            hedge_delay_millis: None,
            bounded_grant_wait_millis: None,
            health_probe_deadline_millis: None,
            required_health_probe_components: None,
            grant_request_batch_size: None,
            caip2_namespace: None,
            prefetch_concurrency: None,
            defer_prefetch_on_metered_network: None,
            defer_prefetch_on_battery_power: None,
            outage_packument_max_versions: None,
        }
    }
}

fn verify_json_depth(value: &Value) -> Result<(), ResolutionSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 1_usize)];
    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(ResolutionSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        }
        match current {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            Value::Array(items) => {
                let next_depth = depth.checked_add(1_usize).ok_or(
                    ResolutionSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    },
                )?;
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(entries) => {
                let next_depth = depth.checked_add(1_usize).ok_or(
                    ResolutionSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    },
                )?;
                for entry_value in entries.values() {
                    stack.push((entry_value, next_depth));
                }
            }
        }
    }
    Ok(())
}

fn extract_u64(
    field: ResolutionSettingsField,
    value: &Value,
) -> Result<u64, ResolutionSettingsError> {
    match value {
        Value::Number(num) => num
            .as_u64()
            .ok_or(ResolutionSettingsError::FieldValueOutOfRange { field }),
        Value::Null | Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_) => {
            Err(ResolutionSettingsError::FieldTypeMismatch {
                field,
                expected_kind: ExpectedJsonValueKind::UnsignedInteger,
            })
        }
    }
}

fn extract_u16(
    field: ResolutionSettingsField,
    value: &Value,
) -> Result<u16, ResolutionSettingsError> {
    let raw = extract_u64(field, value)?;
    u16::try_from(raw).map_err(|_| ResolutionSettingsError::FieldValueOutOfRange { field })
}

fn extract_bool(
    field: ResolutionSettingsField,
    value: &Value,
) -> Result<bool, ResolutionSettingsError> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        Value::Null | Value::Number(_) | Value::String(_) | Value::Array(_) | Value::Object(_) => {
            Err(ResolutionSettingsError::FieldTypeMismatch {
                field,
                expected_kind: ExpectedJsonValueKind::Boolean,
            })
        }
    }
}

fn extract_bounded_str(
    field: ResolutionSettingsField,
    value: &Value,
) -> Result<&str, ResolutionSettingsError> {
    match value {
        Value::String(text) => {
            if text.len() > MAX_SETTINGS_STRING_BYTES {
                return Err(ResolutionSettingsError::FieldStringLengthExceedsMaximum {
                    field,
                    actual_bytes: text.len(),
                    max_bytes: MAX_SETTINGS_STRING_BYTES,
                });
            }
            Ok(text.as_str())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            Err(ResolutionSettingsError::FieldTypeMismatch {
                field,
                expected_kind: ExpectedJsonValueKind::Text,
            })
        }
    }
}

fn extract_health_probe_components(
    value: &Value,
) -> Result<BTreeSet<HealthProbeComponent>, ResolutionSettingsError> {
    let field = ResolutionSettingsField::RequiredHealthProbeComponents;
    let items = match value {
        Value::Array(items) => items,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Object(_) => {
            return Err(ResolutionSettingsError::FieldTypeMismatch {
                field,
                expected_kind: ExpectedJsonValueKind::StringArray,
            });
        }
    };

    let mut components = BTreeSet::new();
    for item in items {
        let text = match item {
            Value::String(text) => text,
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::Array(_)
            | Value::Object(_) => {
                return Err(ResolutionSettingsError::FieldTypeMismatch {
                    field,
                    expected_kind: ExpectedJsonValueKind::StringArray,
                });
            }
        };
        if text.len() > MAX_SETTINGS_STRING_BYTES {
            return Err(ResolutionSettingsError::FieldStringLengthExceedsMaximum {
                field,
                actual_bytes: text.len(),
                max_bytes: MAX_SETTINGS_STRING_BYTES,
            });
        }
        let component = HealthProbeComponent::try_from_name(text.as_str())
            .map_err(ResolutionSettingsError::DeclarationPolicy)?;
        if !components.insert(component) {
            return Err(ResolutionSettingsError::DuplicateHealthProbeComponent { component });
        }
    }
    Ok(components)
}

fn parse_recognized_fields(
    recognized: &[(ResolutionSettingsField, &Value)],
) -> Result<RawParsedSettingsFields, ResolutionSettingsError> {
    let mut parsed = RawParsedSettingsFields::empty();
    for &(field, value) in recognized {
        match field {
            ResolutionSettingsField::SchemaVersion => {
                parsed.schema_version = Some(extract_u16(field, value)?);
            }
            ResolutionSettingsField::OperatingMode => {
                let text = extract_bounded_str(field, value)?;
                let mode = ResolutionOperatingMode::try_from_name(text)
                    .map_err(ResolutionSettingsError::DeclarationPolicy)?;
                parsed.operating_mode = Some(mode);
            }
            ResolutionSettingsField::AutomaticGrantRequestsConsented => {
                parsed.automatic_grant_requests_consented = Some(extract_bool(field, value)?);
            }
            ResolutionSettingsField::CiphertextPrefetchConsented => {
                parsed.ciphertext_prefetch_consented = Some(extract_bool(field, value)?);
            }
            ResolutionSettingsField::FirstRunDoublingDisclosed => {
                parsed.first_run_doubling_disclosed = Some(extract_bool(field, value)?);
            }
            ResolutionSettingsField::HedgeDelayMillis => {
                parsed.hedge_delay_millis = Some(extract_u64(field, value)?);
            }
            ResolutionSettingsField::BoundedGrantWaitMillis => {
                parsed.bounded_grant_wait_millis = Some(extract_u64(field, value)?);
            }
            ResolutionSettingsField::HealthProbeDeadlineMillis => {
                parsed.health_probe_deadline_millis = Some(extract_u64(field, value)?);
            }
            ResolutionSettingsField::RequiredHealthProbeComponents => {
                parsed.required_health_probe_components =
                    Some(extract_health_probe_components(value)?);
            }
            ResolutionSettingsField::GrantRequestBatchSize => {
                parsed.grant_request_batch_size = Some(extract_u16(field, value)?);
            }
            ResolutionSettingsField::Caip2Namespace => {
                let text = extract_bounded_str(field, value)?;
                let namespace = Caip2ChainNamespace::try_from_name(text)
                    .map_err(ResolutionSettingsError::InvalidCaip2Namespace)?;
                parsed.caip2_namespace = Some(namespace);
            }
            ResolutionSettingsField::PrefetchConcurrency => {
                parsed.prefetch_concurrency = Some(extract_u16(field, value)?);
            }
            ResolutionSettingsField::DeferPrefetchOnMeteredNetwork => {
                parsed.defer_prefetch_on_metered_network = Some(extract_bool(field, value)?);
            }
            ResolutionSettingsField::DeferPrefetchOnBatteryPower => {
                parsed.defer_prefetch_on_battery_power = Some(extract_bool(field, value)?);
            }
            ResolutionSettingsField::OutagePackumentMaxVersions => {
                parsed.outage_packument_max_versions = Some(extract_u16(field, value)?);
            }
        }
    }
    Ok(parsed)
}

fn reject_hedged_only_fields_in_cache_only(
    parsed: &RawParsedSettingsFields,
) -> Result<(), ResolutionSettingsError> {
    if parsed.grant_request_batch_size.is_some() {
        return Err(ResolutionSettingsError::FieldDisallowedInCacheOnlyMode {
            field: ResolutionSettingsField::GrantRequestBatchSize,
        });
    }
    if parsed.caip2_namespace.is_some() {
        return Err(ResolutionSettingsError::FieldDisallowedInCacheOnlyMode {
            field: ResolutionSettingsField::Caip2Namespace,
        });
    }
    if parsed.prefetch_concurrency.is_some() {
        return Err(ResolutionSettingsError::FieldDisallowedInCacheOnlyMode {
            field: ResolutionSettingsField::PrefetchConcurrency,
        });
    }
    if parsed.defer_prefetch_on_metered_network.is_some() {
        return Err(ResolutionSettingsError::FieldDisallowedInCacheOnlyMode {
            field: ResolutionSettingsField::DeferPrefetchOnMeteredNetwork,
        });
    }
    if parsed.defer_prefetch_on_battery_power.is_some() {
        return Err(ResolutionSettingsError::FieldDisallowedInCacheOnlyMode {
            field: ResolutionSettingsField::DeferPrefetchOnBatteryPower,
        });
    }
    Ok(())
}

impl Settings {
    /// Admits untrusted external JSON bytes under pre-parse byte ceilings (`XA-01`).
    pub fn admit_json_bytes(raw_bytes: &[u8]) -> SettingsAdmissionReturn {
        if raw_bytes.is_empty() {
            return Err(ResolutionSettingsError::EmptyJsonInput);
        }
        if raw_bytes.len() > MAX_SETTINGS_JSON_BYTES {
            return Err(ResolutionSettingsError::JsonByteLengthExceedsMaximum {
                actual_bytes: raw_bytes.len(),
                max_bytes: MAX_SETTINGS_JSON_BYTES,
            });
        }
        let value: Value = serde_json::from_slice(raw_bytes).map_err(|err| {
            ResolutionSettingsError::JsonSyntaxInvalid {
                line: err.line(),
                column: err.column(),
            }
        })?;
        Self::admit_json_value(&value)
    }

    /// Admits an untrusted [`Value`] document under depth, field-count, key-recognition, and mode-scoped policy checks (`XA-01`).
    pub fn admit_json_value(value: &Value) -> SettingsAdmissionReturn {
        verify_json_depth(value)?;

        let Value::Object(map) = value else {
            return Err(ResolutionSettingsError::JsonRootNotObject);
        };
        if map.len() > MAX_SETTINGS_JSON_FIELDS {
            return Err(ResolutionSettingsError::JsonFieldCountExceedsMaximum {
                actual_fields: map.len(),
                max_fields: MAX_SETTINGS_JSON_FIELDS,
            });
        }

        let mut recognized: Vec<(ResolutionSettingsField, &Value)> = Vec::with_capacity(map.len());
        for (key, field_value) in map {
            let field = ResolutionSettingsField::try_from_name(key.as_str()).map_err(|_| {
                ResolutionSettingsError::UnknownField {
                    unrecognized_field: key.clone(),
                }
            })?;
            recognized.push((field, field_value));
        }

        let parsed = parse_recognized_fields(&recognized)?;
        let operating_mode = parsed.operating_mode.unwrap_or(DEFAULT_OPERATING_MODE);

        let params = match operating_mode {
            ResolutionOperatingMode::CacheOnly => {
                reject_hedged_only_fields_in_cache_only(&parsed)?;
                SettingsConstructorParams {
                    schema_version: parsed.schema_version.unwrap_or(SETTINGS_SCHEMA_VERSION_V1),
                    operating_mode,
                    automatic_grant_requests_consented: parsed
                        .automatic_grant_requests_consented
                        .unwrap_or(false),
                    ciphertext_prefetch_consented: parsed
                        .ciphertext_prefetch_consented
                        .unwrap_or(false),
                    first_run_doubling_disclosed: parsed
                        .first_run_doubling_disclosed
                        .unwrap_or(false),
                    hedge_delay_millis: parsed
                        .hedge_delay_millis
                        .unwrap_or(DEFAULT_HEDGE_DELAY_MILLIS),
                    bounded_grant_wait_millis: parsed
                        .bounded_grant_wait_millis
                        .unwrap_or(DEFAULT_BOUNDED_GRANT_WAIT_MILLIS),
                    health_probe_deadline_millis: parsed
                        .health_probe_deadline_millis
                        .unwrap_or(DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS),
                    required_health_probe_components: parsed
                        .required_health_probe_components
                        .unwrap_or_else(|| {
                            BTreeSet::from([
                                HealthProbeComponent::PlaintextCas,
                                HealthProbeComponent::IngestEndpoint,
                            ])
                        }),
                    grant_batch: None,
                    prefetch: None,
                    outage_packument_max_versions: parsed
                        .outage_packument_max_versions
                        .unwrap_or(DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS),
                }
            }
            ResolutionOperatingMode::DefaultHedged => SettingsConstructorParams {
                schema_version: parsed.schema_version.unwrap_or(SETTINGS_SCHEMA_VERSION_V1),
                operating_mode,
                automatic_grant_requests_consented: parsed
                    .automatic_grant_requests_consented
                    .unwrap_or(DEFAULT_AUTOMATIC_GRANT_REQUESTS_CONSENTED),
                ciphertext_prefetch_consented: parsed
                    .ciphertext_prefetch_consented
                    .unwrap_or(DEFAULT_CIPHERTEXT_PREFETCH_CONSENTED),
                first_run_doubling_disclosed: parsed
                    .first_run_doubling_disclosed
                    .unwrap_or(DEFAULT_FIRST_RUN_DOUBLING_DISCLOSED),
                hedge_delay_millis: parsed
                    .hedge_delay_millis
                    .unwrap_or(DEFAULT_HEDGE_DELAY_MILLIS),
                bounded_grant_wait_millis: parsed
                    .bounded_grant_wait_millis
                    .unwrap_or(DEFAULT_BOUNDED_GRANT_WAIT_MILLIS),
                health_probe_deadline_millis: parsed
                    .health_probe_deadline_millis
                    .unwrap_or(DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS),
                required_health_probe_components: parsed
                    .required_health_probe_components
                    .unwrap_or_else(|| {
                        HealthProbeComponent::ALL
                            .into_iter()
                            .collect::<BTreeSet<_>>()
                    }),
                grant_batch: Some(GrantBatchSettingsInput {
                    max_batch_size: parsed
                        .grant_request_batch_size
                        .unwrap_or(DEFAULT_GRANT_REQUEST_BATCH_SIZE),
                    caip2_namespace: parsed.caip2_namespace.unwrap_or(DEFAULT_CAIP2_NAMESPACE),
                }),
                prefetch: Some(PrefetchSettingsInput {
                    max_concurrency: parsed
                        .prefetch_concurrency
                        .unwrap_or(DEFAULT_PREFETCH_CONCURRENCY),
                    defer_on_metered_network: parsed
                        .defer_prefetch_on_metered_network
                        .unwrap_or(DEFAULT_DEFER_PREFETCH_ON_METERED_NETWORK),
                    defer_on_battery_power: parsed
                        .defer_prefetch_on_battery_power
                        .unwrap_or(DEFAULT_DEFER_PREFETCH_ON_BATTERY_POWER),
                }),
                outage_packument_max_versions: parsed
                    .outage_packument_max_versions
                    .unwrap_or(DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS),
            },
        };

        Self::try_new(params)
    }
}
