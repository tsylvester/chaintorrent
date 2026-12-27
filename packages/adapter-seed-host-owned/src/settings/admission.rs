//! Pre-fold untrusted `serde_json::Value` admission implementation (`admit_owned_seed_host_settings`) for [`super`].

use std::collections::BTreeSet;

use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams,
    SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostDeclarationError,
    SeedHostEvictionPolicy, SeedHostHoldingKind, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostQuotaMode, VoluntaryHoldingPolicy,
};
use serde_json::{Map, Value};

use super::interface::{
    AdmitOwnedSeedHostSettingsDeps, AdmitOwnedSeedHostSettingsParams,
    AdmitOwnedSeedHostSettingsReturn, BandwidthLimit, BandwidthLimitConstructorParams,
    BandwidthLimitMode, CiphertextStoreRoot, CiphertextStoreRootConstructorParams,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_PAUSE_ON_BATTERY, DEFAULT_PAUSE_ON_METERED_CONNECTION,
    IdleCpuLimit, IdleCpuLimitConstructorParams, IdleCpuLimitMode, MAX_CALL_DEADLINE_MILLIS,
    MAX_SCHEDULE_WINDOWS, MAX_SETTINGS_ARRAY_LEN, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES,
    MAX_SETTINGS_STRING_BYTES, MIN_CALL_DEADLINE_MILLIS, OwnedSeedHostSettings,
    OwnedSeedHostSettingsError, OwnedSeedHostSettingsField, OwnedSeedHostSettingsSchemaVersion,
    ScheduleDayOfWeek, SeedingScheduleWindow, SeedingScheduleWindowConstructorParams,
};

const ROOT_ALLOWED_FIELDS: [OwnedSeedHostSettingsField; 14] = [
    OwnedSeedHostSettingsField::SchemaVersion,
    OwnedSeedHostSettingsField::AuthorityScope,
    OwnedSeedHostSettingsField::CiphertextStoreRoot,
    OwnedSeedHostSettingsField::CapacityQuota,
    OwnedSeedHostSettingsField::EvictionPolicy,
    OwnedSeedHostSettingsField::VoluntaryHoldingPolicy,
    OwnedSeedHostSettingsField::DefaultSeedingDirective,
    OwnedSeedHostSettingsField::UploadBandwidthLimit,
    OwnedSeedHostSettingsField::DownloadBandwidthLimit,
    OwnedSeedHostSettingsField::IdleCpuLimit,
    OwnedSeedHostSettingsField::ScheduleWindows,
    OwnedSeedHostSettingsField::PauseOnBattery,
    OwnedSeedHostSettingsField::PauseOnMeteredConnection,
    OwnedSeedHostSettingsField::CallDeadlineMillis,
];

const AUTHORITY_SCOPE_ALLOWED_FIELDS: [OwnedSeedHostSettingsField; 4] = [
    OwnedSeedHostSettingsField::AdmittedOperations,
    OwnedSeedHostSettingsField::AdmittedObjectRoles,
    OwnedSeedHostSettingsField::AdmittedHoldingKinds,
    OwnedSeedHostSettingsField::MaxCapacityQuota,
];

const QUOTA_ALLOWED_FIELDS: [OwnedSeedHostSettingsField; 2] = [
    OwnedSeedHostSettingsField::QuotaMode,
    OwnedSeedHostSettingsField::QuotaMaxBytes,
];

const BANDWIDTH_ALLOWED_FIELDS: [OwnedSeedHostSettingsField; 2] = [
    OwnedSeedHostSettingsField::BandwidthMode,
    OwnedSeedHostSettingsField::BandwidthBytesPerSec,
];

const IDLE_CPU_ALLOWED_FIELDS: [OwnedSeedHostSettingsField; 2] = [
    OwnedSeedHostSettingsField::IdleCpuMode,
    OwnedSeedHostSettingsField::IdleCpuMaxPercent,
];

const SCHEDULE_WINDOW_ALLOWED_FIELDS: [OwnedSeedHostSettingsField; 3] = [
    OwnedSeedHostSettingsField::ScheduleDays,
    OwnedSeedHostSettingsField::ScheduleStartMinuteUtc,
    OwnedSeedHostSettingsField::ScheduleEndMinuteUtc,
];

fn enforce_pre_admission_ceilings(payload: &Value) -> Result<(), OwnedSeedHostSettingsError> {
    let mut visited_nodes: usize = 0;
    let mut stack: Vec<(usize, &Value)> = Vec::new();
    stack.push((0_usize, payload));

    while let Some((depth, value)) = stack.pop() {
        let Some(next_nodes) = visited_nodes.checked_add(1) else {
            return Err(
                OwnedSeedHostSettingsError::DocumentNodeCountExceedsMaximum {
                    actual_nodes: usize::MAX,
                    max_nodes: MAX_SETTINGS_JSON_NODES,
                },
            );
        };
        visited_nodes = next_nodes;
        if visited_nodes > MAX_SETTINGS_JSON_NODES {
            return Err(
                OwnedSeedHostSettingsError::DocumentNodeCountExceedsMaximum {
                    actual_nodes: visited_nodes,
                    max_nodes: MAX_SETTINGS_JSON_NODES,
                },
            );
        }
        if depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(OwnedSeedHostSettingsError::DocumentDepthExceedsMaximum {
                actual_depth: depth,
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        }
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                if text.len() > MAX_SETTINGS_STRING_BYTES {
                    return Err(OwnedSeedHostSettingsError::DocumentStringExceedsMaximum {
                        actual_bytes: text.len(),
                        max_bytes: MAX_SETTINGS_STRING_BYTES,
                    });
                }
            }
            Value::Array(items) => {
                if items.len() > MAX_SETTINGS_ARRAY_LEN {
                    return Err(OwnedSeedHostSettingsError::DocumentArrayExceedsMaximum {
                        actual_len: items.len(),
                        max_len: MAX_SETTINGS_ARRAY_LEN,
                    });
                }
                let next_depth = depth.saturating_add(1);
                for item in items {
                    stack.push((next_depth, item));
                }
            }
            Value::Object(map) => {
                let next_depth = depth.saturating_add(1);
                for (key, child) in map {
                    if key.len() > MAX_SETTINGS_STRING_BYTES {
                        return Err(OwnedSeedHostSettingsError::DocumentStringExceedsMaximum {
                            actual_bytes: key.len(),
                            max_bytes: MAX_SETTINGS_STRING_BYTES,
                        });
                    }
                    stack.push((next_depth, child));
                }
            }
        }
    }

    Ok(())
}

fn reject_unknown_keys(
    map: &Map<String, Value>,
    allowed: &[OwnedSeedHostSettingsField],
) -> Result<(), OwnedSeedHostSettingsError> {
    for key in map.keys() {
        let Ok(field) = OwnedSeedHostSettingsField::try_from_name(key) else {
            return Err(OwnedSeedHostSettingsError::UnknownConfigurationKey { key: key.clone() });
        };
        if !allowed.contains(&field) {
            return Err(OwnedSeedHostSettingsError::UnknownConfigurationKey { key: key.clone() });
        }
    }
    Ok(())
}

fn parse_required_string(
    map: &Map<String, Value>,
    field: OwnedSeedHostSettingsField,
) -> Result<&str, OwnedSeedHostSettingsError> {
    let Some(raw) = map.get(field.name()) else {
        return Err(OwnedSeedHostSettingsError::MissingRequiredField { field });
    };
    raw.as_str()
        .ok_or(OwnedSeedHostSettingsError::UnexpectedFieldType { field })
}

fn parse_optional_u64(
    map: &Map<String, Value>,
    field: OwnedSeedHostSettingsField,
) -> Result<Option<u64>, OwnedSeedHostSettingsError> {
    match map.get(field.name()) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(num)) => num
            .as_u64()
            .map(Some)
            .ok_or(OwnedSeedHostSettingsError::UnexpectedFieldType { field }),
        Some(Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_)) => {
            Err(OwnedSeedHostSettingsError::UnexpectedFieldType { field })
        }
    }
}

fn parse_required_u16(
    map: &Map<String, Value>,
    field: OwnedSeedHostSettingsField,
) -> Result<u16, OwnedSeedHostSettingsError> {
    let Some(raw) = map.get(field.name()) else {
        return Err(OwnedSeedHostSettingsError::MissingRequiredField { field });
    };
    let Some(as_u64) = raw.as_u64() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType { field });
    };
    u16::try_from(as_u64).map_err(|_| OwnedSeedHostSettingsError::UnexpectedFieldType { field })
}

fn parse_scope_set<T: Ord>(
    map: &Map<String, Value>,
    field: OwnedSeedHostSettingsField,
    admit: fn(&str) -> Result<T, SeedHostDeclarationError>,
) -> Result<BTreeSet<T>, OwnedSeedHostSettingsError> {
    let Some(raw) = map.get(field.name()) else {
        return Err(OwnedSeedHostSettingsError::MissingRequiredField { field });
    };
    let Some(items) = raw.as_array() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType { field });
    };
    let mut set = BTreeSet::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(OwnedSeedHostSettingsError::UnexpectedFieldType { field });
        };
        let parsed = admit(text).map_err(OwnedSeedHostSettingsError::Declaration)?;
        if !set.insert(parsed) {
            return Err(OwnedSeedHostSettingsError::DuplicateScopeSetElement { field });
        }
    }
    Ok(set)
}

fn parse_capacity_quota(
    value: &Value,
    container_field: OwnedSeedHostSettingsField,
) -> Result<SeedHostCapacityQuota, OwnedSeedHostSettingsError> {
    let Some(map) = value.as_object() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: container_field,
        });
    };
    reject_unknown_keys(map, &QUOTA_ALLOWED_FIELDS)?;
    let mode_text = parse_required_string(map, OwnedSeedHostSettingsField::QuotaMode)?;
    let mode = SeedHostQuotaMode::try_from_name(mode_text)
        .map_err(OwnedSeedHostSettingsError::Declaration)?;
    let max_bytes = parse_optional_u64(map, OwnedSeedHostSettingsField::QuotaMaxBytes)?;
    SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams { mode, max_bytes })
        .map_err(OwnedSeedHostSettingsError::Declaration)
}

fn parse_authority_scope(
    root: &Map<String, Value>,
    holder_scope: &SeedHostAuthorityScope,
) -> Result<SeedHostAuthorityScope, OwnedSeedHostSettingsError> {
    let Some(raw_scope) = root.get(OwnedSeedHostSettingsField::AuthorityScope.name()) else {
        return Ok(holder_scope.clone());
    };
    let Some(map) = raw_scope.as_object() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::AuthorityScope,
        });
    };
    reject_unknown_keys(map, &AUTHORITY_SCOPE_ALLOWED_FIELDS)?;
    let admitted_operations = parse_scope_set(
        map,
        OwnedSeedHostSettingsField::AdmittedOperations,
        SeedHostOperationKind::try_from_name,
    )?;
    let admitted_object_roles = parse_scope_set(
        map,
        OwnedSeedHostSettingsField::AdmittedObjectRoles,
        SeedHostObjectRole::try_from_name,
    )?;
    let admitted_holding_kinds = parse_scope_set(
        map,
        OwnedSeedHostSettingsField::AdmittedHoldingKinds,
        SeedHostHoldingKind::try_from_name,
    )?;
    let Some(raw_max_quota) = map.get(OwnedSeedHostSettingsField::MaxCapacityQuota.name()) else {
        return Err(OwnedSeedHostSettingsError::MissingRequiredField {
            field: OwnedSeedHostSettingsField::MaxCapacityQuota,
        });
    };
    let max_capacity_quota =
        parse_capacity_quota(raw_max_quota, OwnedSeedHostSettingsField::MaxCapacityQuota)?;
    let effective = SeedHostAuthorityScope::try_new(SeedHostAuthorityScopeConstructorParams {
        admitted_operations,
        admitted_object_roles,
        admitted_holding_kinds,
        admitted_commitment_schemes: holder_scope.admitted_commitment_schemes().clone(),
        max_capacity_quota,
    })
    .map_err(OwnedSeedHostSettingsError::Declaration)?;
    if !holder_scope.admits_subscope(&effective) {
        return Err(OwnedSeedHostSettingsError::AuthorityScopeWidensGrantedCeiling);
    }
    Ok(effective)
}

fn parse_optional_declaration_enum<T>(
    root: &Map<String, Value>,
    field: OwnedSeedHostSettingsField,
    default_value: T,
    admit: fn(&str) -> Result<T, SeedHostDeclarationError>,
) -> Result<T, OwnedSeedHostSettingsError> {
    let Some(raw) = root.get(field.name()) else {
        return Ok(default_value);
    };
    let Some(text) = raw.as_str() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType { field });
    };
    admit(text).map_err(OwnedSeedHostSettingsError::Declaration)
}

fn parse_bandwidth_limit(
    root: &Map<String, Value>,
    field: OwnedSeedHostSettingsField,
) -> Result<BandwidthLimit, OwnedSeedHostSettingsError> {
    let Some(raw) = root.get(field.name()) else {
        return BandwidthLimit::try_new(BandwidthLimitConstructorParams {
            field,
            mode: BandwidthLimitMode::Unlimited,
            bytes_per_sec: None,
        });
    };
    let Some(map) = raw.as_object() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType { field });
    };
    reject_unknown_keys(map, &BANDWIDTH_ALLOWED_FIELDS)?;
    let mode_text = parse_required_string(map, OwnedSeedHostSettingsField::BandwidthMode)?;
    let mode = BandwidthLimitMode::try_from_name(mode_text)?;
    let bytes_per_sec = parse_optional_u64(map, OwnedSeedHostSettingsField::BandwidthBytesPerSec)?;
    BandwidthLimit::try_new(BandwidthLimitConstructorParams {
        field,
        mode,
        bytes_per_sec,
    })
}

fn parse_idle_cpu_limit(
    root: &Map<String, Value>,
) -> Result<IdleCpuLimit, OwnedSeedHostSettingsError> {
    let Some(raw) = root.get(OwnedSeedHostSettingsField::IdleCpuLimit.name()) else {
        return IdleCpuLimit::try_new(IdleCpuLimitConstructorParams {
            mode: IdleCpuLimitMode::Unlimited,
            max_percent: None,
        });
    };
    let Some(map) = raw.as_object() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::IdleCpuLimit,
        });
    };
    reject_unknown_keys(map, &IDLE_CPU_ALLOWED_FIELDS)?;
    let mode_text = parse_required_string(map, OwnedSeedHostSettingsField::IdleCpuMode)?;
    let mode = IdleCpuLimitMode::try_from_name(mode_text)?;
    let max_percent = match parse_optional_u64(map, OwnedSeedHostSettingsField::IdleCpuMaxPercent)?
    {
        None => None,
        Some(value) => Some(u8::try_from(value).map_err(|_| {
            OwnedSeedHostSettingsError::UnexpectedFieldType {
                field: OwnedSeedHostSettingsField::IdleCpuMaxPercent,
            }
        })?),
    };
    IdleCpuLimit::try_new(IdleCpuLimitConstructorParams { mode, max_percent })
}

fn parse_schedule_windows(
    root: &Map<String, Value>,
) -> Result<Vec<SeedingScheduleWindow>, OwnedSeedHostSettingsError> {
    let Some(raw) = root.get(OwnedSeedHostSettingsField::ScheduleWindows.name()) else {
        return Ok(Vec::new());
    };
    let Some(items) = raw.as_array() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::ScheduleWindows,
        });
    };
    if items.len() > MAX_SCHEDULE_WINDOWS {
        return Err(
            OwnedSeedHostSettingsError::ScheduleWindowCountExceedsMaximum {
                actual_count: items.len(),
                max_count: MAX_SCHEDULE_WINDOWS,
            },
        );
    }
    let mut windows = Vec::with_capacity(items.len());
    for item in items {
        let Some(map) = item.as_object() else {
            return Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
                field: OwnedSeedHostSettingsField::ScheduleWindows,
            });
        };
        reject_unknown_keys(map, &SCHEDULE_WINDOW_ALLOWED_FIELDS)?;
        let Some(raw_days) = map.get(OwnedSeedHostSettingsField::ScheduleDays.name()) else {
            return Err(OwnedSeedHostSettingsError::MissingRequiredField {
                field: OwnedSeedHostSettingsField::ScheduleDays,
            });
        };
        let Some(day_items) = raw_days.as_array() else {
            return Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
                field: OwnedSeedHostSettingsField::ScheduleDays,
            });
        };
        let mut days = BTreeSet::new();
        for day_item in day_items {
            let Some(day_text) = day_item.as_str() else {
                return Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
                    field: OwnedSeedHostSettingsField::ScheduleDays,
                });
            };
            let day = ScheduleDayOfWeek::try_from_name(day_text)?;
            if !days.insert(day) {
                return Err(OwnedSeedHostSettingsError::DuplicateScheduleWindowDay { day });
            }
        }
        let start_minute_utc =
            parse_required_u16(map, OwnedSeedHostSettingsField::ScheduleStartMinuteUtc)?;
        let end_minute_utc =
            parse_required_u16(map, OwnedSeedHostSettingsField::ScheduleEndMinuteUtc)?;
        windows.push(SeedingScheduleWindow::try_new(
            SeedingScheduleWindowConstructorParams {
                days,
                start_minute_utc,
                end_minute_utc,
            },
        )?);
    }
    Ok(windows)
}

fn parse_optional_bool(
    root: &Map<String, Value>,
    field: OwnedSeedHostSettingsField,
    default_value: bool,
) -> Result<bool, OwnedSeedHostSettingsError> {
    let Some(raw) = root.get(field.name()) else {
        return Ok(default_value);
    };
    raw.as_bool()
        .ok_or(OwnedSeedHostSettingsError::UnexpectedFieldType { field })
}

fn parse_call_deadline_millis(
    root: &Map<String, Value>,
) -> Result<u64, OwnedSeedHostSettingsError> {
    let Some(raw) = root.get(OwnedSeedHostSettingsField::CallDeadlineMillis.name()) else {
        return Ok(DEFAULT_CALL_DEADLINE_MILLIS);
    };
    let Some(millis) = raw.as_u64() else {
        return Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::CallDeadlineMillis,
        });
    };
    if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).contains(&millis) {
        return Err(OwnedSeedHostSettingsError::CallDeadlineOutOfBounds {
            actual_millis: millis,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        });
    }
    Ok(millis)
}

/// Validates an untrusted `serde_json::Value` configuration document into an immutable [`OwnedSeedHostSettings`] value prior to composition-root fold and adapter construction.
pub fn admit_owned_seed_host_settings(
    _deps: &AdmitOwnedSeedHostSettingsDeps,
    params: AdmitOwnedSeedHostSettingsParams,
    payload: Value,
) -> AdmitOwnedSeedHostSettingsReturn {
    enforce_pre_admission_ceilings(&payload)?;
    let Some(root) = payload.as_object() else {
        return Err(OwnedSeedHostSettingsError::RootDocumentNotObject);
    };
    reject_unknown_keys(root, &ROOT_ALLOWED_FIELDS)?;

    let version_text = parse_required_string(root, OwnedSeedHostSettingsField::SchemaVersion)?;
    let schema_version = OwnedSeedHostSettingsSchemaVersion::try_from_name(version_text)?;

    let store_root_text =
        parse_required_string(root, OwnedSeedHostSettingsField::CiphertextStoreRoot)?;
    let ciphertext_store_root =
        CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
            path: store_root_text.to_owned(),
        })?;

    let authority_scope = parse_authority_scope(root, &params.holder_authority_scope)?;

    let capacity_quota = match root.get(OwnedSeedHostSettingsField::CapacityQuota.name()) {
        None => SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
            mode: SeedHostQuotaMode::Unbounded,
            max_bytes: None,
        })
        .map_err(OwnedSeedHostSettingsError::Declaration)?,
        Some(raw) => parse_capacity_quota(raw, OwnedSeedHostSettingsField::CapacityQuota)?,
    };
    if !capacity_quota.fits_within(authority_scope.max_capacity_quota()) {
        return Err(OwnedSeedHostSettingsError::CapacityQuotaExceedsAuthorityCeiling);
    }

    let eviction_policy = parse_optional_declaration_enum(
        root,
        OwnedSeedHostSettingsField::EvictionPolicy,
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        SeedHostEvictionPolicy::try_from_name,
    )?;
    let voluntary_holding_policy = parse_optional_declaration_enum(
        root,
        OwnedSeedHostSettingsField::VoluntaryHoldingPolicy,
        VoluntaryHoldingPolicy::OwnClosure,
        VoluntaryHoldingPolicy::try_from_name,
    )?;
    let default_seeding_directive = parse_optional_declaration_enum(
        root,
        OwnedSeedHostSettingsField::DefaultSeedingDirective,
        ObjectSeedingDirective::Seed,
        ObjectSeedingDirective::try_from_name,
    )?;

    let upload_bandwidth_limit =
        parse_bandwidth_limit(root, OwnedSeedHostSettingsField::UploadBandwidthLimit)?;
    let download_bandwidth_limit =
        parse_bandwidth_limit(root, OwnedSeedHostSettingsField::DownloadBandwidthLimit)?;
    let idle_cpu_limit = parse_idle_cpu_limit(root)?;
    let schedule_windows = parse_schedule_windows(root)?;
    let pause_on_battery = parse_optional_bool(
        root,
        OwnedSeedHostSettingsField::PauseOnBattery,
        DEFAULT_PAUSE_ON_BATTERY,
    )?;
    let pause_on_metered_connection = parse_optional_bool(
        root,
        OwnedSeedHostSettingsField::PauseOnMeteredConnection,
        DEFAULT_PAUSE_ON_METERED_CONNECTION,
    )?;
    let call_deadline_millis = parse_call_deadline_millis(root)?;

    Ok(OwnedSeedHostSettings {
        schema_version,
        authority_scope,
        ciphertext_store_root,
        capacity_quota,
        eviction_policy,
        voluntary_holding_policy,
        default_seeding_directive,
        upload_bandwidth_limit,
        download_bandwidth_limit,
        idle_cpu_limit,
        schedule_windows,
        pause_on_battery,
        pause_on_metered_connection,
        call_deadline_millis,
    })
}
