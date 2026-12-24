//! Shared JSON entry-value validation helpers and complex decoders (`NetworkContractBindings`, `ObjectSeedingDirective`, `DevicePairingPolicy`) in [`super`].

use std::collections::BTreeMap;

use pairing_stage_port::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
    PairingStageIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use seed_host_port::declaration::{ObjectSeedingDirective, SeedHostHoldingKind};
use serde_json::{Map, Value};

use crate::declaration::{ChainNetworkProfileIdentifier, SettingIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause,
};

use super::interface_identifiers::SettingsAdmissionKeyClassification;
use super::interface_values_policies::{
    SettingValue, ValidatedDevicePairingPolicy, ValidatedDevicePairingPolicyConstructorParams,
    ValidatedNetworkContractBinding, ValidatedNetworkContractBindingConstructorParams,
    ValidatedNetworkContractBindings, ValidatedNetworkContractBindingsConstructorParams,
    ValidatedObjectSeedingEntry, ValidatedObjectSeedingEntryConstructorParams,
    ValidatedPerObjectSeedingPolicy, ValidatedPerObjectSeedingPolicyConstructorParams,
};
use super::values_paths::setting_failure_context;

pub(super) fn parse_failure(
    setting: SettingIdentifier,
    kind: SettingsDocumentParseFailureKind,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::DocumentParseFailure {
            kind,
            setting: Some(setting),
        },
        context: setting_failure_context(setting),
        unconsumed_single_use_input: None,
    })
}

pub(super) fn declaration_error(
    setting: SettingIdentifier,
    source: crate::declaration::SettingsDeclarationError,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::DeclarationValidation { source },
        context: setting_failure_context(setting),
        unconsumed_single_use_input: None,
    })
}

pub(super) fn require_str(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<&str, SettingsCatalogueError> {
    raw.as_str().ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        )
    })
}

fn out_of_bounds_error(setting: SettingIdentifier) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::ConstraintViolation {
            setting,
            violation: crate::error::SettingsConstraintViolationKind::OutOfBounds,
            expected_domain: Some(setting.catalogue_entry().value_domain),
            bound_field: None,
        },
        context: setting_failure_context(setting),
        unconsumed_single_use_input: None,
    })
}

pub(super) fn decode_u8_field(
    setting: SettingIdentifier,
    raw: u64,
) -> Result<u8, SettingsCatalogueError> {
    u8::try_from(raw).map_err(|_| out_of_bounds_error(setting))
}

pub(super) fn decode_u16_field(
    setting: SettingIdentifier,
    raw: u64,
) -> Result<u16, SettingsCatalogueError> {
    u16::try_from(raw).map_err(|_| out_of_bounds_error(setting))
}

pub(super) fn decode_u32_field(
    setting: SettingIdentifier,
    raw: u64,
) -> Result<u32, SettingsCatalogueError> {
    u32::try_from(raw).map_err(|_| out_of_bounds_error(setting))
}

pub(super) fn decode_member_set<T: Ord, E>(
    setting: SettingIdentifier,
    raw: &Value,
    parse_fn: fn(&str) -> Result<T, E>,
) -> Result<std::collections::BTreeSet<T>, SettingsCatalogueError> {
    let Some(arr) = raw.as_array() else {
        return Err(parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ));
    };
    let mut set = std::collections::BTreeSet::new();
    for item in arr {
        let name = require_str(setting, item)?;
        let member = parse_fn(name).map_err(|_| {
            parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            )
        })?;
        set.insert(member);
    }
    Ok(set)
}

pub(super) fn decode_https_url_array(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<Vec<super::interface_values_paths::ValidatedHttpsEndpointUrl>, SettingsCatalogueError> {
    let Some(arr) = raw.as_array() else {
        return Err(parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ));
    };
    let mut urls = Vec::with_capacity(arr.len());
    for item in arr {
        let s = require_str(setting, item)?;
        urls.push(
            super::interface_values_paths::ValidatedHttpsEndpointUrl::try_new(
                super::interface_values_paths::ValidatedHttpsEndpointUrlConstructorParams {
                    setting,
                    raw_url: s.to_owned(),
                },
            )?,
        );
    }
    Ok(urls)
}

pub(super) fn decode_identifier_from_str<T, E>(
    setting: SettingIdentifier,
    raw: &Value,
    parse_fn: fn(&str) -> Result<T, E>,
) -> Result<T, SettingsCatalogueError> {
    let s = require_str(setting, raw)?;
    parse_fn(s).map_err(|_| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        )
    })
}

pub(super) fn check_object_keys<'a>(
    setting: SettingIdentifier,
    value: &'a Value,
    allowed_keys: &[&str],
) -> Result<&'a Map<String, Value>, SettingsCatalogueError> {
    let Some(map) = value.as_object() else {
        return Err(parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ));
    };
    for key in map.keys() {
        match SettingsAdmissionKeyClassification::classify(key) {
            SettingsAdmissionKeyClassification::SecretKeyPattern {
                material_kind,
                custody_class,
                ..
            } => {
                return Err(SettingsCatalogueError::from_local_refusal(
                    LocalRefusalSettingsErrorParams {
                        cause: SettingsLocalRefusalCause::SecretMaterialRefused {
                            material_kind,
                            custody_class,
                        },
                        context: setting_failure_context(setting),
                        unconsumed_single_use_input: None,
                    },
                ));
            }
            SettingsAdmissionKeyClassification::ForbiddenSetting(kind) => {
                return Err(SettingsCatalogueError::from_local_refusal(
                    LocalRefusalSettingsErrorParams {
                        cause: SettingsLocalRefusalCause::ForbiddenSetting { kind },
                        context: setting_failure_context(setting),
                        unconsumed_single_use_input: None,
                    },
                ));
            }
            SettingsAdmissionKeyClassification::DeclaredSetting(_)
            | SettingsAdmissionKeyClassification::ProtocolFixedField(_)
            | SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. }
            | SettingsAdmissionKeyClassification::UnknownKey => {}
        }
        if !allowed_keys.contains(&key.as_str()) {
            return Err(parse_failure(
                setting,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        }
    }
    Ok(map)
}

pub(super) fn req_str<'a>(
    setting: SettingIdentifier,
    map: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a str, SettingsCatalogueError> {
    let val = map.get(field).ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        )
    })?;
    val.as_str().ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        )
    })
}

pub(super) fn req_bool(
    setting: SettingIdentifier,
    map: &Map<String, Value>,
    field: &str,
) -> Result<bool, SettingsCatalogueError> {
    let val = map.get(field).ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        )
    })?;
    val.as_bool().ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        )
    })
}

pub(super) fn req_u64(
    setting: SettingIdentifier,
    map: &Map<String, Value>,
    field: &str,
) -> Result<u64, SettingsCatalogueError> {
    let val = map.get(field).ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        )
    })?;
    val.as_u64().ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        )
    })
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        _ => None,
    }
}

pub(super) fn decode_fixed_lower_hex<const N: usize>(
    setting: SettingIdentifier,
    hex: &str,
) -> Result<[u8; N], SettingsCatalogueError> {
    let bytes = hex.as_bytes();
    if bytes.len() != N.saturating_mul(2) {
        return Err(parse_failure(
            setting,
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        ));
    }
    let mut out = [0_u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let base = idx.saturating_mul(2);
        let hi_b = bytes.get(base).copied().and_then(hex_nibble);
        let lo_b = bytes
            .get(base.saturating_add(1))
            .copied()
            .and_then(hex_nibble);
        let (Some(hi), Some(lo)) = (hi_b, lo_b) else {
            return Err(parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            ));
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_principal(
    setting: SettingIdentifier,
    form: PrincipalIdFormDescriptor,
    hex: &str,
) -> Result<PrincipalId, SettingsCatalogueError> {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let bytes = decode_fixed_lower_hex::<EVM_PRINCIPAL_ID_BYTES>(setting, hex)?;
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let bytes = decode_fixed_lower_hex::<BYTES64_IDENTIFIER_BYTES>(setting, hex)?;
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        )
    })
}

pub(super) fn decode_network_contract_bindings(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<SettingValue, SettingsCatalogueError> {
    let Some(items) = raw.as_array() else {
        return Err(parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ));
    };
    let mut bindings = BTreeMap::new();
    for item in items {
        let map = check_object_keys(
            setting,
            item,
            &[
                "network_profile",
                "registry_contract",
                "entitlement_contract",
                "b_freeze_snapshot_root",
            ],
        )?;
        let profile =
            ChainNetworkProfileIdentifier::try_from_name(req_str(setting, map, "network_profile")?)
                .map_err(|_| {
                    parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                    )
                })?;
        let form = profile.principal_form();
        let registry_contract =
            decode_principal(setting, form, req_str(setting, map, "registry_contract")?)?;
        let entitlement_contract = decode_principal(
            setting,
            form,
            req_str(setting, map, "entitlement_contract")?,
        )?;
        let b_freeze_snapshot_root = match map.get("b_freeze_snapshot_root") {
            Some(Value::Null) | None => None,
            Some(Value::String(hex)) => Some(decode_fixed_lower_hex::<BYTES64_IDENTIFIER_BYTES>(
                setting, hex,
            )?),
            Some(Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
                return Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            }
        };
        let binding = ValidatedNetworkContractBinding::try_new(
            ValidatedNetworkContractBindingConstructorParams {
                network_profile: profile,
                registry_contract,
                entitlement_contract,
                b_freeze_snapshot_root,
            },
        )?;
        if bindings.insert(profile, binding).is_some() {
            return Err(parse_failure(
                setting,
                SettingsDocumentParseFailureKind::DuplicateSettingKey,
            ));
        }
    }
    let validated = ValidatedNetworkContractBindings::try_new(
        ValidatedNetworkContractBindingsConstructorParams { bindings },
    )?;
    Ok(SettingValue::NetworkContractBindings(validated))
}

pub(super) fn decode_per_object_seeding_policy(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<SettingValue, SettingsCatalogueError> {
    let map = check_object_keys(setting, raw, &["default_directive", "overrides"])?;
    let default_directive =
        ObjectSeedingDirective::try_from_name(req_str(setting, map, "default_directive")?)
            .map_err(|_| {
                parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                )
            })?;
    let overrides_val = map.get("overrides").ok_or_else(|| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        )
    })?;
    let Some(overrides_obj) = overrides_val.as_object() else {
        return Err(parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ));
    };
    let mut overrides = BTreeMap::new();
    for (root_hex, entry_val) in overrides_obj {
        match SettingsAdmissionKeyClassification::classify(root_hex) {
            SettingsAdmissionKeyClassification::SecretKeyPattern {
                material_kind,
                custody_class,
                ..
            } => {
                return Err(SettingsCatalogueError::from_local_refusal(
                    LocalRefusalSettingsErrorParams {
                        cause: SettingsLocalRefusalCause::SecretMaterialRefused {
                            material_kind,
                            custody_class,
                        },
                        context: setting_failure_context(setting),
                        unconsumed_single_use_input: None,
                    },
                ));
            }
            SettingsAdmissionKeyClassification::ForbiddenSetting(kind) => {
                return Err(SettingsCatalogueError::from_local_refusal(
                    LocalRefusalSettingsErrorParams {
                        cause: SettingsLocalRefusalCause::ForbiddenSetting { kind },
                        context: setting_failure_context(setting),
                        unconsumed_single_use_input: None,
                    },
                ));
            }
            SettingsAdmissionKeyClassification::DeclaredSetting(_)
            | SettingsAdmissionKeyClassification::ProtocolFixedField(_)
            | SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. }
            | SettingsAdmissionKeyClassification::UnknownKey => {}
        }
        let root = decode_fixed_lower_hex::<BYTES64_IDENTIFIER_BYTES>(setting, root_hex)?;
        let entry_map = check_object_keys(setting, entry_val, &["holding_kind", "directive"])?;
        let holding_kind =
            SeedHostHoldingKind::try_from_name(req_str(setting, entry_map, "holding_kind")?)
                .map_err(|_| {
                    parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                    )
                })?;
        let directive =
            ObjectSeedingDirective::try_from_name(req_str(setting, entry_map, "directive")?)
                .map_err(|_| {
                    parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                    )
                })?;
        let entry =
            ValidatedObjectSeedingEntry::try_new(ValidatedObjectSeedingEntryConstructorParams {
                holding_kind,
                directive,
            })?;
        overrides.insert(root, entry);
    }
    let validated = ValidatedPerObjectSeedingPolicy::try_new(
        ValidatedPerObjectSeedingPolicyConstructorParams {
            default_directive,
            overrides,
        },
    )?;
    Ok(SettingValue::ObjectSeedingDirective(validated))
}

pub(super) fn decode_device_pairing_policy(
    setting: SettingIdentifier,
    raw: &Value,
) -> Result<SettingValue, SettingsCatalogueError> {
    let map = check_object_keys(
        setting,
        raw,
        &[
            "pairing_stage",
            "kem_suite",
            "commit_reveal_form",
            "sas_confirmation_form",
        ],
    )?;
    let pairing_stage =
        PairingStageIdentifier::try_from_name(req_str(setting, map, "pairing_stage")?).map_err(
            |_| {
                parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                )
            },
        )?;
    let kem_suite =
        PairingKemSuite::try_from_name(req_str(setting, map, "kem_suite")?).map_err(|_| {
            parse_failure(
                setting,
                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            )
        })?;
    let commit_reveal_form = PairingCommitRevealFormDescriptor::try_from_name(req_str(
        setting,
        map,
        "commit_reveal_form",
    )?)
    .map_err(|_| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        )
    })?;
    let sas_confirmation_form = PairingSasConfirmationFormDescriptor::try_from_name(req_str(
        setting,
        map,
        "sas_confirmation_form",
    )?)
    .map_err(|_| {
        parse_failure(
            setting,
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        )
    })?;
    let policy =
        ValidatedDevicePairingPolicy::try_new(ValidatedDevicePairingPolicyConstructorParams {
            pairing_stage,
            kem_suite,
            commit_reveal_form,
            sas_confirmation_form,
        })?;
    Ok(SettingValue::DevicePairingPolicy(policy))
}
