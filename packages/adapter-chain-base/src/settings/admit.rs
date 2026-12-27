//! Pre-parse structural guard and JSON field-extraction helpers for [`super::admit_base_chain_settings`].

use std::io::{self, Write};

use chain_port::declaration::{
    DistinctBaseContractPair, DistinctBaseContractPairConstructorParams,
    ValidatedBasePricingPolicySet,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams,
};
use serde_json::{Map, Value};

use super::admit_nested::{parse_gas_oracle, parse_tls_profile};
use super::interface::{
    BaseArchiveEndpointList, BaseArchiveEndpointListConstructorParams, BaseChainAdapterSettings,
    BaseEndpointRole, BaseRetryAndDeadlineSettings, BaseRetryAndDeadlineSettingsConstructorParams,
    BaseRpcEndpointList, BaseRpcEndpointListConstructorParams, BaseSettingKey,
    BaseSettingsAdmissionParams, BaseSettingsAdmissionPayload, BaseSettingsAdmissionReturn,
    BaseSettingsRefusal, BaseSettingsSchemaVersion, HttpsRpcEndpointUrl,
    HttpsRpcEndpointUrlConstructorParams, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_OBJECT_KEYS, MAX_SETTINGS_STRING_BYTES, ValidatedBaseChainAdapterSettingsParams,
};

const HEX_PREFIX: &str = "0x";
const EVM_HEX_ADDR_LEN: usize = 42;

struct SerializedByteCounter {
    bytes: usize,
    overflowed: bool,
}

impl Write for SerializedByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.bytes.checked_add(buf.len()) {
            Some(total) => self.bytes = total,
            None => self.overflowed = true,
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn measure_serialized_json_bytes(value: &Value) -> usize {
    let mut counter = SerializedByteCounter {
        bytes: 0,
        overflowed: false,
    };
    if serde_json::to_writer(&mut counter, value).is_ok() && !counter.overflowed {
        counter.bytes
    } else {
        usize::MAX
    }
}

fn validate_ceilings(params: BaseSettingsAdmissionParams) -> Result<(), BaseSettingsRefusal> {
    if params.max_document_bytes == 0 || params.max_document_bytes > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: params.max_document_bytes,
            max_allowed: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }
    if params.max_json_depth == 0 || params.max_json_depth > MAX_SETTINGS_JSON_DEPTH {
        return Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: params.max_json_depth,
            max_allowed: MAX_SETTINGS_JSON_DEPTH,
        });
    }
    if params.max_object_keys == 0 || params.max_object_keys > MAX_SETTINGS_OBJECT_KEYS {
        return Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: params.max_object_keys,
            max_allowed: MAX_SETTINGS_OBJECT_KEYS,
        });
    }
    if params.max_string_bytes == 0 || params.max_string_bytes > MAX_SETTINGS_STRING_BYTES {
        return Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: params.max_string_bytes,
            max_allowed: MAX_SETTINGS_STRING_BYTES,
        });
    }
    Ok(())
}

fn enforce_value_structural_limits(
    root: &Value,
    params: BaseSettingsAdmissionParams,
) -> Result<(), BaseSettingsRefusal> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1)];
    while let Some((node, depth)) = stack.pop() {
        if depth > params.max_json_depth {
            return Err(BaseSettingsRefusal::JsonDepthExceedsMaximum {
                max_depth: params.max_json_depth,
            });
        }
        match node {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                if text.len() > params.max_string_bytes {
                    return Err(BaseSettingsRefusal::JsonStringExceedsMaximum {
                        actual_bytes: text.len(),
                        max_bytes: params.max_string_bytes,
                    });
                }
            }
            Value::Array(items) => {
                let next_depth =
                    depth
                        .checked_add(1)
                        .ok_or(BaseSettingsRefusal::JsonDepthExceedsMaximum {
                            max_depth: params.max_json_depth,
                        })?;
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(map) => {
                if map.len() > params.max_object_keys {
                    return Err(BaseSettingsRefusal::JsonObjectKeysExceedMaximum {
                        actual_keys: map.len(),
                        max_keys: params.max_object_keys,
                    });
                }
                let next_depth =
                    depth
                        .checked_add(1)
                        .ok_or(BaseSettingsRefusal::JsonDepthExceedsMaximum {
                            max_depth: params.max_json_depth,
                        })?;
                for (key, value) in map {
                    if key.len() > params.max_string_bytes {
                        return Err(BaseSettingsRefusal::JsonStringExceedsMaximum {
                            actual_bytes: key.len(),
                            max_bytes: params.max_string_bytes,
                        });
                    }
                    stack.push((value, next_depth));
                }
            }
        }
    }
    Ok(())
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => byte.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

pub(super) fn decode_fixed_hex<const N: usize>(text: &str, expected_len: usize) -> Option<[u8; N]> {
    if text.len() != expected_len {
        return None;
    }
    let hex_body = text.strip_prefix(HEX_PREFIX)?;
    let bytes = hex_body.as_bytes();
    let mut out = [0_u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi_idx = idx.checked_mul(2)?;
        let lo_idx = hi_idx.checked_add(1)?;
        let hi = decode_hex_nibble(*bytes.get(hi_idx)?)?;
        let lo = decode_hex_nibble(*bytes.get(lo_idx)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn require_value(
    map: &Map<String, Value>,
    key: BaseSettingKey,
) -> Result<&Value, BaseSettingsRefusal> {
    map.get(key.name())
        .ok_or(BaseSettingsRefusal::MissingRequiredSetting { key })
}

pub(super) fn parse_string_field(
    value: &Value,
    key: BaseSettingKey,
) -> Result<&str, BaseSettingsRefusal> {
    match value {
        Value::String(s) => Ok(s.as_str()),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            Err(BaseSettingsRefusal::InvalidFieldType { key })
        }
    }
}

pub(super) fn parse_u64_field(
    value: &Value,
    key: BaseSettingKey,
) -> Result<u64, BaseSettingsRefusal> {
    match value {
        Value::Number(n) => n
            .as_u64()
            .ok_or(BaseSettingsRefusal::InvalidFieldType { key }),
        Value::Null | Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_) => {
            Err(BaseSettingsRefusal::InvalidFieldType { key })
        }
    }
}

pub(super) fn parse_bool_field(
    value: &Value,
    key: BaseSettingKey,
) -> Result<bool, BaseSettingsRefusal> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::Null | Value::Number(_) | Value::String(_) | Value::Array(_) | Value::Object(_) => {
            Err(BaseSettingsRefusal::InvalidFieldType { key })
        }
    }
}

fn parse_endpoints(
    value: &Value,
    key: BaseSettingKey,
    role: BaseEndpointRole,
) -> Result<Vec<HttpsRpcEndpointUrl>, BaseSettingsRefusal> {
    let items = match value {
        Value::Array(items) => items,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Object(_) => {
            return Err(BaseSettingsRefusal::InvalidFieldType { key });
        }
    };
    let mut urls = Vec::with_capacity(items.len());
    for item in items {
        let raw = parse_string_field(item, key)?;
        urls.push(HttpsRpcEndpointUrl::try_new(
            HttpsRpcEndpointUrlConstructorParams {
                role,
                url: raw.to_owned(),
            },
        )?);
    }
    Ok(urls)
}

fn parse_evm_contract_principal(
    value: &Value,
    key: BaseSettingKey,
) -> Result<PrincipalId, BaseSettingsRefusal> {
    let text = parse_string_field(value, key)?;
    let bytes = decode_fixed_hex::<EVM_PRINCIPAL_ID_BYTES>(text, EVM_HEX_ADDR_LEN).ok_or(
        BaseSettingsRefusal::InvalidContractAddressHex {
            key,
            byte_length: text.len(),
        },
    )?;
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
    })
    .map_err(BaseSettingsRefusal::InvalidPrincipalAddress)
}

fn parse_pricing_policy_set(
    map: &Map<String, Value>,
) -> Result<ValidatedBasePricingPolicySet, BaseSettingsRefusal> {
    let Some(value) = map.get(BaseSettingKey::PricingPolicySet.name()) else {
        return Ok(ValidatedBasePricingPolicySet::ZeroPricePublicOnly);
    };
    let text = parse_string_field(value, BaseSettingKey::PricingPolicySet)?;
    if text == ValidatedBasePricingPolicySet::ZeroPricePublicOnly.name() {
        Ok(ValidatedBasePricingPolicySet::ZeroPricePublicOnly)
    } else if text == ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof.name() {
        Ok(ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof)
    } else {
        Err(BaseSettingsRefusal::DisallowedBasePricingPolicy)
    }
}

fn parse_retry_and_deadline(
    map: &Map<String, Value>,
) -> Result<BaseRetryAndDeadlineSettings, BaseSettingsRefusal> {
    let defaults = BaseRetryAndDeadlineSettings::shipped_defaults();
    let call_deadline_millis = match map.get(BaseSettingKey::CallDeadlineMillis.name()) {
        Some(v) => parse_u64_field(v, BaseSettingKey::CallDeadlineMillis)?,
        None => defaults.call_deadline_millis(),
    };
    let max_retry_attempts = match map.get(BaseSettingKey::MaxRetryAttempts.name()) {
        Some(v) => {
            let raw = parse_u64_field(v, BaseSettingKey::MaxRetryAttempts)?;
            u8::try_from(raw).map_err(|_| BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: super::interface::BaseNumericBoundField::MaxRetryAttempts,
                actual: u128::from(raw),
                max_allowed: u128::from(super::interface::MAX_RETRY_ATTEMPTS),
            })?
        }
        None => defaults.max_retry_attempts(),
    };
    let retry_base_backoff_millis = match map.get(BaseSettingKey::RetryBaseBackoffMillis.name()) {
        Some(v) => parse_u64_field(v, BaseSettingKey::RetryBaseBackoffMillis)?,
        None => defaults.retry_base_backoff_millis(),
    };
    let retry_max_backoff_millis = match map.get(BaseSettingKey::RetryMaxBackoffMillis.name()) {
        Some(v) => parse_u64_field(v, BaseSettingKey::RetryMaxBackoffMillis)?,
        None => defaults.retry_max_backoff_millis(),
    };
    BaseRetryAndDeadlineSettings::try_new(BaseRetryAndDeadlineSettingsConstructorParams {
        call_deadline_millis,
        max_retry_attempts,
        retry_base_backoff_millis,
        retry_max_backoff_millis,
    })
}

pub(super) fn admit_base_chain_settings_impl(
    params: BaseSettingsAdmissionParams,
    payload: BaseSettingsAdmissionPayload,
) -> BaseSettingsAdmissionReturn {
    validate_ceilings(params)?;

    let value = match payload {
        BaseSettingsAdmissionPayload::RawJsonBytes(bytes) => {
            if bytes.len() > params.max_document_bytes {
                return Err(BaseSettingsRefusal::DocumentExceedsMaxBytes {
                    actual_bytes: bytes.len(),
                    max_bytes: params.max_document_bytes,
                });
            }
            serde_json::from_slice::<Value>(&bytes)
                .map_err(|_| BaseSettingsRefusal::MalformedJsonSyntax)?
        }
        BaseSettingsAdmissionPayload::JsonValue(value) => {
            let actual_bytes = measure_serialized_json_bytes(&value);
            if actual_bytes > params.max_document_bytes {
                return Err(BaseSettingsRefusal::DocumentExceedsMaxBytes {
                    actual_bytes,
                    max_bytes: params.max_document_bytes,
                });
            }
            value
        }
    };

    enforce_value_structural_limits(&value, params)?;

    let map = match value {
        Value::Object(map) => map,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return Err(BaseSettingsRefusal::ExpectedJsonObjectRoot);
        }
    };

    for key in map.keys() {
        if BaseSettingKey::try_from_name(key).is_err() {
            return Err(BaseSettingsRefusal::UnknownSettingKey);
        }
    }

    let raw_version = parse_string_field(
        require_value(&map, BaseSettingKey::SchemaVersion)?,
        BaseSettingKey::SchemaVersion,
    )?;
    let schema_version = BaseSettingsSchemaVersion::try_from_name(raw_version)
        .map_err(|_| BaseSettingsRefusal::UnsupportedSchemaVersion)?;

    let raw_chain_id = parse_u64_field(
        require_value(&map, BaseSettingKey::ChainId)?,
        BaseSettingKey::ChainId,
    )?;
    let caip2_chain_id = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams {
        chain_id: raw_chain_id,
    })
    .map_err(BaseSettingsRefusal::InvalidChainId)?;

    let rpc_urls = parse_endpoints(
        require_value(&map, BaseSettingKey::RpcEndpoints)?,
        BaseSettingKey::RpcEndpoints,
        BaseEndpointRole::QuorumRpc,
    )?;
    let rpc_endpoints = BaseRpcEndpointList::try_new(BaseRpcEndpointListConstructorParams {
        endpoints: rpc_urls,
    })?;

    let archive_urls = parse_endpoints(
        require_value(&map, BaseSettingKey::ArchiveEndpoints)?,
        BaseSettingKey::ArchiveEndpoints,
        BaseEndpointRole::ArchiveHistory,
    )?;
    let archive_endpoints =
        BaseArchiveEndpointList::try_new(BaseArchiveEndpointListConstructorParams {
            endpoints: archive_urls,
        })?;

    let registry_contract = parse_evm_contract_principal(
        require_value(&map, BaseSettingKey::RegistryContract)?,
        BaseSettingKey::RegistryContract,
    )?;
    let adapter_registry_contract = parse_evm_contract_principal(
        require_value(&map, BaseSettingKey::AdapterRegistryContract)?,
        BaseSettingKey::AdapterRegistryContract,
    )?;
    let contracts = DistinctBaseContractPair::try_new(DistinctBaseContractPairConstructorParams {
        registry_contract,
        adapter_registry_contract,
    })
    .map_err(BaseSettingsRefusal::InvalidContractPair)?;

    let pricing_policy_set = parse_pricing_policy_set(&map)?;
    let tls_profile = parse_tls_profile(require_value(&map, BaseSettingKey::TlsProfile)?)?;
    let retry_and_deadline = parse_retry_and_deadline(&map)?;
    let gas_oracle = parse_gas_oracle(&map)?;
    let prefer_own_node = match map.get(BaseSettingKey::PreferOwnNode.name()) {
        Some(v) => parse_bool_field(v, BaseSettingKey::PreferOwnNode)?,
        None => false,
    };

    Ok(BaseChainAdapterSettings::from_validated(
        ValidatedBaseChainAdapterSettingsParams {
            schema_version,
            caip2_chain_id,
            rpc_endpoints,
            archive_endpoints,
            contracts,
            pricing_policy_set,
            tls_profile,
            retry_and_deadline,
            gas_oracle,
            prefer_own_node,
        },
    ))
}
