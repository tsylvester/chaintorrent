//! Pre-fold untrusted JSON byte and `serde_json::Value` boundary admission for [`super`].

use std::collections::BTreeSet;

use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectLoopbackPort, RedirectLoopbackPortConstructorParams,
    RedirectPassthroughCount, RedirectPassthroughCountConstructorParams, RedirectScope,
    RedirectTargetBindingKind,
};
use serde_json::{Map, Value};

use super::interface::{
    DEFAULT_APPLY_DEADLINE_MILLIS, DEFAULT_BACKUP_POLICY, DEFAULT_FINALIZE_DEADLINE_MILLIS,
    DEFAULT_MAX_LOOPBACK_PORT, DEFAULT_MAX_NPMRC_FILE_BYTES, DEFAULT_MAX_PASSTHROUGH_SCOPES,
    DEFAULT_MIN_LOOPBACK_PORT, DEFAULT_OBSERVE_DEADLINE_MILLIS, DEFAULT_RESTORE_DEADLINE_MILLIS,
    MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES, MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH,
    NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1, NpmBackupAndPassthroughBoundsParams,
    NpmLoopbackPortBoundsParams, NpmRedirectCallDeadlinesParams, NpmRedirectJsonValueKind,
    NpmRedirectSettings, NpmRedirectSettingsError, NpmRedirectSettingsField,
    NpmRedirectSettingsParams, NpmRedirectSettingsReturn, NpmrcTargetBoundsParams,
};

/// Admits untrusted raw JSON bytes into a validated [`NpmRedirectSettings`] after enforcing size, UTF-8, syntax, depth, schema, and domain bounds.
pub fn admit_npm_redirect_settings_bytes(raw_bytes: &[u8]) -> NpmRedirectSettingsReturn {
    if raw_bytes.len() > MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES {
        return Err(NpmRedirectSettingsError::DocumentTooLarge {
            actual_bytes: raw_bytes.len(),
            max_bytes: MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES,
        });
    }
    let utf8 = std::str::from_utf8(raw_bytes)
        .map_err(|_| NpmRedirectSettingsError::InvalidUtf8Document)?;
    let value: Value =
        serde_json::from_str(utf8).map_err(|err| NpmRedirectSettingsError::InvalidJsonSyntax {
            message: err.to_string(),
        })?;
    admit_npm_redirect_settings_value(&value)
}

/// Admits an untrusted [`serde_json::Value`] into a validated [`NpmRedirectSettings`] after enforcing container depth, closed keys, schema version, and domain bounds.
pub fn admit_npm_redirect_settings_value(value: &Value) -> NpmRedirectSettingsReturn {
    check_json_depth(value)?;
    let Value::Object(object) = value else {
        return Err(NpmRedirectSettingsError::RootMustBeJsonObject);
    };
    reject_unknown_fields(object)?;
    let schema_version = parse_schema_version(object)?;

    let allowed_scopes =
        match parse_optional_string_array(object, NpmRedirectSettingsField::AllowedScopes)? {
            Some(names) => {
                let mut set = BTreeSet::new();
                for name in names {
                    let scope = RedirectScope::from_name(name)
                        .map_err(NpmRedirectSettingsError::RedirectDeclaration)?;
                    set.insert(scope);
                }
                set
            }
            None => RedirectScope::ALL.into_iter().collect(),
        };

    let allowed_target_bindings =
        match parse_optional_string_array(object, NpmRedirectSettingsField::AllowedTargetBindings)?
        {
            Some(names) => {
                let mut set = BTreeSet::new();
                for name in names {
                    let binding = RedirectTargetBindingKind::from_name(name)
                        .map_err(NpmRedirectSettingsError::RedirectDeclaration)?;
                    set.insert(binding);
                }
                set
            }
            None => RedirectTargetBindingKind::ALL.into_iter().collect(),
        };

    let user_npmrc_root_prefix =
        parse_optional_string(object, NpmRedirectSettingsField::UserNpmrcRootPrefix)?;
    let workspace_root_prefix =
        parse_optional_string(object, NpmRedirectSettingsField::WorkspaceRootPrefix)?;
    let max_npmrc_file_bytes =
        parse_optional_u64(object, NpmRedirectSettingsField::MaxNpmrcFileBytes)?
            .unwrap_or(DEFAULT_MAX_NPMRC_FILE_BYTES);

    let min_port_raw = parse_optional_u16(object, NpmRedirectSettingsField::MinLoopbackPort)?
        .unwrap_or(DEFAULT_MIN_LOOPBACK_PORT);
    let max_port_raw = parse_optional_u16(object, NpmRedirectSettingsField::MaxLoopbackPort)?
        .unwrap_or(DEFAULT_MAX_LOOPBACK_PORT);
    let min_port =
        RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: min_port_raw })
            .map_err(NpmRedirectSettingsError::RedirectDeclaration)?;
    let max_port =
        RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: max_port_raw })
            .map_err(NpmRedirectSettingsError::RedirectDeclaration)?;

    let default_backup_policy =
        match parse_optional_string(object, NpmRedirectSettingsField::DefaultBackupPolicy)? {
            Some(name) => RedirectBackupPolicy::from_name(&name)
                .map_err(NpmRedirectSettingsError::RedirectDeclaration)?,
            None => DEFAULT_BACKUP_POLICY,
        };

    let allowed_backup_policies =
        match parse_optional_string_array(object, NpmRedirectSettingsField::AllowedBackupPolicies)?
        {
            Some(names) => {
                let mut set = BTreeSet::new();
                for name in names {
                    let policy = RedirectBackupPolicy::from_name(name)
                        .map_err(NpmRedirectSettingsError::RedirectDeclaration)?;
                    set.insert(policy);
                }
                set
            }
            None => RedirectBackupPolicy::ALL.into_iter().collect(),
        };

    let max_passthrough_raw =
        parse_optional_u16(object, NpmRedirectSettingsField::MaxPassthroughScopes)?
            .unwrap_or(DEFAULT_MAX_PASSTHROUGH_SCOPES);
    let max_passthrough_scopes =
        RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams {
            count: max_passthrough_raw,
        })
        .map_err(NpmRedirectSettingsError::RedirectDeclaration)?;

    let apply_deadline_millis =
        parse_optional_u64(object, NpmRedirectSettingsField::ApplyDeadlineMillis)?
            .unwrap_or(DEFAULT_APPLY_DEADLINE_MILLIS);
    let restore_deadline_millis =
        parse_optional_u64(object, NpmRedirectSettingsField::RestoreDeadlineMillis)?
            .unwrap_or(DEFAULT_RESTORE_DEADLINE_MILLIS);
    let finalize_deadline_millis =
        parse_optional_u64(object, NpmRedirectSettingsField::FinalizeDeadlineMillis)?
            .unwrap_or(DEFAULT_FINALIZE_DEADLINE_MILLIS);
    let observe_deadline_millis =
        parse_optional_u64(object, NpmRedirectSettingsField::ObserveDeadlineMillis)?
            .unwrap_or(DEFAULT_OBSERVE_DEADLINE_MILLIS);

    NpmRedirectSettings::try_new(NpmRedirectSettingsParams {
        schema_version,
        target_bounds: NpmrcTargetBoundsParams {
            allowed_scopes,
            allowed_target_bindings,
            user_npmrc_root_prefix,
            workspace_root_prefix,
            max_npmrc_file_bytes,
        },
        loopback_port_bounds: NpmLoopbackPortBoundsParams { min_port, max_port },
        backup_and_passthrough: NpmBackupAndPassthroughBoundsParams {
            default_backup_policy,
            allowed_backup_policies,
            max_passthrough_scopes,
        },
        call_deadlines: NpmRedirectCallDeadlinesParams {
            apply_deadline_millis,
            restore_deadline_millis,
            finalize_deadline_millis,
            observe_deadline_millis,
        },
    })
}

fn check_json_depth(root: &Value) -> Result<(), NpmRedirectSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0_usize)];
    while let Some((node, depth)) = stack.pop() {
        match node {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            Value::Array(items) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH {
                    return Err(NpmRedirectSettingsError::JsonDepthExceeded {
                        max_depth: MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH,
                    });
                }
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(map) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH {
                    return Err(NpmRedirectSettingsError::JsonDepthExceeded {
                        max_depth: MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH,
                    });
                }
                for child in map.values() {
                    stack.push((child, next_depth));
                }
            }
        }
    }
    Ok(())
}

fn reject_unknown_fields(object: &Map<String, Value>) -> Result<(), NpmRedirectSettingsError> {
    for key in object.keys() {
        let known = NpmRedirectSettingsField::ALL
            .iter()
            .any(|field| field.name() == key.as_str());
        if !known {
            return Err(NpmRedirectSettingsError::UnknownField {
                field_name: key.clone(),
            });
        }
    }
    Ok(())
}

fn parse_schema_version(object: &Map<String, Value>) -> Result<u16, NpmRedirectSettingsError> {
    let Some(raw) = object.get(NpmRedirectSettingsField::SchemaVersion.name()) else {
        return Err(NpmRedirectSettingsError::InvalidFieldType {
            field: NpmRedirectSettingsField::SchemaVersion,
            expected_kind: NpmRedirectJsonValueKind::UnsignedInteger,
        });
    };
    let Some(actual_version) = raw.as_u64() else {
        return Err(NpmRedirectSettingsError::InvalidFieldType {
            field: NpmRedirectSettingsField::SchemaVersion,
            expected_kind: NpmRedirectJsonValueKind::UnsignedInteger,
        });
    };
    if actual_version != u64::from(NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1) {
        return Err(NpmRedirectSettingsError::UnsupportedSchemaVersion {
            actual_version,
            supported_version: NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1,
        });
    }
    Ok(NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1)
}

fn parse_optional_string(
    object: &Map<String, Value>,
    field: NpmRedirectSettingsField,
) -> Result<Option<String>, NpmRedirectSettingsError> {
    let Some(raw) = object.get(field.name()) else {
        return Ok(None);
    };
    match raw.as_str() {
        Some(text) => Ok(Some(text.to_owned())),
        None => Err(NpmRedirectSettingsError::InvalidFieldType {
            field,
            expected_kind: NpmRedirectJsonValueKind::String,
        }),
    }
}

fn parse_optional_string_array(
    object: &Map<String, Value>,
    field: NpmRedirectSettingsField,
) -> Result<Option<Vec<&str>>, NpmRedirectSettingsError> {
    let Some(raw) = object.get(field.name()) else {
        return Ok(None);
    };
    let Some(items) = raw.as_array() else {
        return Err(NpmRedirectSettingsError::InvalidFieldType {
            field,
            expected_kind: NpmRedirectJsonValueKind::StringArray,
        });
    };
    let mut strings = Vec::with_capacity(items.len());
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(NpmRedirectSettingsError::InvalidFieldType {
                field,
                expected_kind: NpmRedirectJsonValueKind::StringArray,
            });
        };
        strings.push(text);
    }
    Ok(Some(strings))
}

fn parse_optional_u64(
    object: &Map<String, Value>,
    field: NpmRedirectSettingsField,
) -> Result<Option<u64>, NpmRedirectSettingsError> {
    let Some(raw) = object.get(field.name()) else {
        return Ok(None);
    };
    match raw.as_u64() {
        Some(value) => Ok(Some(value)),
        None => Err(NpmRedirectSettingsError::InvalidFieldType {
            field,
            expected_kind: NpmRedirectJsonValueKind::UnsignedInteger,
        }),
    }
}

fn parse_optional_u16(
    object: &Map<String, Value>,
    field: NpmRedirectSettingsField,
) -> Result<Option<u16>, NpmRedirectSettingsError> {
    let Some(value) = parse_optional_u64(object, field)? else {
        return Ok(None);
    };
    match u16::try_from(value) {
        Ok(narrowed) => Ok(Some(narrowed)),
        Err(_) => Err(NpmRedirectSettingsError::InvalidFieldType {
            field,
            expected_kind: NpmRedirectJsonValueKind::UnsignedInteger,
        }),
    }
}
