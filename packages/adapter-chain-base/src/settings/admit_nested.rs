//! Nested JSON object parsers (`tls_profile` and `gas_oracle`) for [`super::admit`].

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    PinnedTlsProfileView, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorView, WebPkiTlsProfileView,
};
use serde_json::{Map, Value};

use super::admit::{decode_fixed_hex, parse_bool_field, parse_string_field, parse_u64_field};
use super::interface::{
    BaseGasOracleSettings, BaseGasOracleSettingsConstructorParams, BaseNumericBoundField,
    BaseSettingKey, BaseSettingsRefusal, MAX_FEE_HISTORY_BLOCKS, MAX_GAS_FEE_MULTIPLIER_BPS,
    MAX_L1_DATA_FEE_BUFFER_BPS,
};

const BYTES64_HEX_LEN: usize = 130;

pub(super) fn parse_tls_profile(
    value: &Value,
) -> Result<TlsProfileDescriptor, BaseSettingsRefusal> {
    let map = match value {
        Value::Object(map) => map,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return Err(BaseSettingsRefusal::InvalidFieldType {
                key: BaseSettingKey::TlsProfile,
            });
        }
    };
    for nested_key in map.keys() {
        match nested_key.as_str() {
            "form"
            | "primary_group"
            | "fallback_floor_group"
            | "cipher_suite"
            | "peer_authentication_mode"
            | "classical_only_ecdhe_enabled"
            | "kyber_draft_enabled"
            | "fips203_ek_validation_required"
            | "hedged_encapsulation_rng_required"
            | "zero_rtt_early_data_enabled"
            | "pinned_peer_scheme"
            | "pinned_mldsa87_key_commitment" => {}
            _ => return Err(BaseSettingsRefusal::UnknownSettingKey),
        }
    }

    let get_str = |name: &str| -> Result<&str, BaseSettingsRefusal> {
        let v = map.get(name).ok_or(BaseSettingsRefusal::InvalidFieldType {
            key: BaseSettingKey::TlsProfile,
        })?;
        parse_string_field(v, BaseSettingKey::TlsProfile)
    };
    let get_bool = |name: &str| -> Result<bool, BaseSettingsRefusal> {
        let v = map.get(name).ok_or(BaseSettingsRefusal::InvalidFieldType {
            key: BaseSettingKey::TlsProfile,
        })?;
        parse_bool_field(v, BaseSettingKey::TlsProfile)
    };

    let form_descriptor = TlsProfileDescriptorFormDescriptor::try_from_name(get_str("form")?)
        .map_err(BaseSettingsRefusal::InvalidTlsProfile)?;
    let primary_group = TlsKeyExchangeGroupIdentifier::try_from_name(get_str("primary_group")?)
        .map_err(BaseSettingsRefusal::InvalidTlsProfile)?;
    let fallback_floor_group =
        TlsKeyExchangeGroupIdentifier::try_from_name(get_str("fallback_floor_group")?)
            .map_err(BaseSettingsRefusal::InvalidTlsProfile)?;
    let cipher_suite = TlsCipherSuiteIdentifier::try_from_name(get_str("cipher_suite")?)
        .map_err(BaseSettingsRefusal::InvalidTlsProfile)?;
    let peer_authentication_mode =
        TlsPeerAuthenticationMode::try_from_name(get_str("peer_authentication_mode")?)
            .map_err(BaseSettingsRefusal::InvalidTlsProfile)?;
    let classical_only_ecdhe_enabled = get_bool("classical_only_ecdhe_enabled")?;
    let kyber_draft_enabled = get_bool("kyber_draft_enabled")?;
    let fips203_ek_validation_required = get_bool("fips203_ek_validation_required")?;
    let hedged_encapsulation_rng_required = get_bool("hedged_encapsulation_rng_required")?;
    let zero_rtt_early_data_enabled = get_bool("zero_rtt_early_data_enabled")?;

    let view = match form_descriptor {
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
            if map.contains_key("pinned_peer_scheme")
                || map.contains_key("pinned_mldsa87_key_commitment")
            {
                return Err(BaseSettingsRefusal::UnknownSettingKey);
            }
            TlsProfileDescriptorView::WebPkiBrowserEndpoint(WebPkiTlsProfileView {
                primary_group,
                fallback_floor_group,
                cipher_suite,
                peer_authentication_mode,
                classical_only_ecdhe_enabled,
                kyber_draft_enabled,
                fips203_ek_validation_required,
                hedged_encapsulation_rng_required,
                zero_rtt_early_data_enabled,
            })
        }
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
            let pinned_peer_scheme =
                SignatureSchemeId::try_from_name(get_str("pinned_peer_scheme")?)
                    .map_err(BaseSettingsRefusal::InvalidTlsProfile)?;
            let commitment_hex = get_str("pinned_mldsa87_key_commitment")?;
            let pinned_mldsa87_key_commitment =
                decode_fixed_hex::<BYTES64_IDENTIFIER_BYTES>(commitment_hex, BYTES64_HEX_LEN)
                    .ok_or(BaseSettingsRefusal::InvalidFieldType {
                        key: BaseSettingKey::TlsProfile,
                    })?;
            TlsProfileDescriptorView::PinnedMlDsa87Channel(PinnedTlsProfileView {
                primary_group,
                fallback_floor_group,
                cipher_suite,
                peer_authentication_mode,
                classical_only_ecdhe_enabled,
                kyber_draft_enabled,
                fips203_ek_validation_required,
                hedged_encapsulation_rng_required,
                zero_rtt_early_data_enabled,
                pinned_peer_scheme,
                pinned_mldsa87_key_commitment,
            })
        }
    };

    TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(BaseSettingsRefusal::InvalidTlsProfile)
}

pub(super) fn parse_gas_oracle(
    map: &Map<String, Value>,
) -> Result<BaseGasOracleSettings, BaseSettingsRefusal> {
    let defaults = BaseGasOracleSettings::shipped_defaults();
    let Some(raw) = map.get(BaseSettingKey::GasOracle.name()) else {
        return Ok(defaults);
    };
    let gas_map = match raw {
        Value::Object(m) => m,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return Err(BaseSettingsRefusal::InvalidFieldType {
                key: BaseSettingKey::GasOracle,
            });
        }
    };
    for nested_key in gas_map.keys() {
        match nested_key.as_str() {
            "gas_fee_multiplier_bps"
            | "max_priority_fee_per_gas_wei"
            | "max_fee_per_gas_wei"
            | "l1_data_fee_buffer_bps"
            | "fee_history_blocks" => {}
            _ => return Err(BaseSettingsRefusal::UnknownSettingKey),
        }
    }
    let gas_fee_multiplier_bps = match gas_map.get("gas_fee_multiplier_bps") {
        Some(v) => {
            let n = parse_u64_field(v, BaseSettingKey::GasOracle)?;
            u32::try_from(n).map_err(|_| BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::GasFeeMultiplierBps,
                actual: u128::from(n),
                max_allowed: u128::from(MAX_GAS_FEE_MULTIPLIER_BPS),
            })?
        }
        None => defaults.gas_fee_multiplier_bps(),
    };
    let max_priority_fee_per_gas_wei = match gas_map.get("max_priority_fee_per_gas_wei") {
        Some(v) => u128::from(parse_u64_field(v, BaseSettingKey::GasOracle)?),
        None => defaults.max_priority_fee_per_gas_wei(),
    };
    let max_fee_per_gas_wei = match gas_map.get("max_fee_per_gas_wei") {
        Some(v) => u128::from(parse_u64_field(v, BaseSettingKey::GasOracle)?),
        None => defaults.max_fee_per_gas_wei(),
    };
    let l1_data_fee_buffer_bps = match gas_map.get("l1_data_fee_buffer_bps") {
        Some(v) => {
            let n = parse_u64_field(v, BaseSettingKey::GasOracle)?;
            u32::try_from(n).map_err(|_| BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::L1DataFeeBufferBps,
                actual: u128::from(n),
                max_allowed: u128::from(MAX_L1_DATA_FEE_BUFFER_BPS),
            })?
        }
        None => defaults.l1_data_fee_buffer_bps(),
    };
    let fee_history_blocks = match gas_map.get("fee_history_blocks") {
        Some(v) => {
            let n = parse_u64_field(v, BaseSettingKey::GasOracle)?;
            u16::try_from(n).map_err(|_| BaseSettingsRefusal::NumericBoundExceedsMaximum {
                field: BaseNumericBoundField::FeeHistoryBlocks,
                actual: u128::from(n),
                max_allowed: u128::from(MAX_FEE_HISTORY_BLOCKS),
            })?
        }
        None => defaults.fee_history_blocks(),
    };

    BaseGasOracleSettings::try_new(BaseGasOracleSettingsConstructorParams {
        gas_fee_multiplier_bps,
        max_priority_fee_per_gas_wei,
        max_fee_per_gas_wei,
        l1_data_fee_buffer_bps,
        fee_history_blocks,
    })
}
