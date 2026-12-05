#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use crate::factory::provides::{
    CHAIN_SETTING_IDENTIFIERS, ChainEndpoint, ChainSettingBounds, ChainSettingIdentifier,
};
use interface::{
    AdmitBaseChainSettingsDeps, AdmitBaseChainSettingsErrorReturn, AdmitBaseChainSettingsParams,
    AdmitBaseChainSettingsPayload, AdmitBaseChainSettingsReturn,
    AdmitBaseChainSettingsSuccessReturn, BaseChainSettings, BaseChainSettingsDocument,
    BaseChainSettingsDocumentErrorReturn, BaseChainSettingsDocumentTryFromReturn,
};
use serde_json::Value;
use url::Url;

impl TryFrom<Value> for BaseChainSettingsDocument {
    type Error = BaseChainSettingsDocumentErrorReturn;

    fn try_from(value: Value) -> BaseChainSettingsDocumentTryFromReturn {
        let Value::Object(table) = value else {
            return Err(BaseChainSettingsDocumentErrorReturn::NotATable {
                path: String::new(),
            });
        };
        let mut keys: Vec<&str> = table.keys().map(String::as_str).collect();
        keys.sort_unstable();
        for key in &keys {
            if !CHAIN_SETTING_IDENTIFIERS
                .iter()
                .any(|setting| setting.name() == *key)
            {
                return Err(BaseChainSettingsDocumentErrorReturn::UnknownKey {
                    path: String::new(),
                    key: (*key).to_string(),
                });
            }
        }
        for key in &keys {
            if !table[*key].is_string() {
                return Err(BaseChainSettingsDocumentErrorReturn::NotText {
                    path: (*key).to_string(),
                });
            }
        }
        Ok(BaseChainSettingsDocument {
            endpoint: table
                .get("endpoint")
                .and_then(Value::as_str)
                .map(String::from),
            settlement_endpoint: table
                .get("settlement_endpoint")
                .and_then(Value::as_str)
                .map(String::from),
            chain_identifier: table
                .get("chain_identifier")
                .and_then(Value::as_str)
                .map(String::from),
            registry: table
                .get("registry")
                .and_then(Value::as_str)
                .map(String::from),
            entitlement_contract: table
                .get("entitlement_contract")
                .and_then(Value::as_str)
                .map(String::from),
            anchor_state_registry: table
                .get("anchor_state_registry")
                .and_then(Value::as_str)
                .map(String::from),
            batch_page_limit: table
                .get("batch_page_limit")
                .and_then(Value::as_str)
                .map(String::from),
        })
    }
}

pub fn admit_base_chain_settings<'a>(
    deps: &AdmitBaseChainSettingsDeps<'a>,
    _params: AdmitBaseChainSettingsParams,
    payload: AdmitBaseChainSettingsPayload,
) -> AdmitBaseChainSettingsReturn {
    let document = payload.document;
    Ok(AdmitBaseChainSettingsSuccessReturn {
        settings: BaseChainSettings {
            endpoint: admit_endpoint(
                deps,
                ChainSettingIdentifier::Endpoint,
                document.endpoint.as_deref(),
            )?,
            settlement_endpoint: admit_endpoint(
                deps,
                ChainSettingIdentifier::SettlementEndpoint,
                document.settlement_endpoint.as_deref(),
            )?,
            chain_identifier: admit_chain_identifier(
                deps,
                ChainSettingIdentifier::ChainIdentifier,
                document.chain_identifier.as_deref(),
            )?,
            registry: admit_address(
                deps,
                ChainSettingIdentifier::Registry,
                document.registry.as_deref(),
            )?,
            entitlement_contract: admit_address(
                deps,
                ChainSettingIdentifier::EntitlementContract,
                document.entitlement_contract.as_deref(),
            )?,
            anchor_state_registry: admit_address(
                deps,
                ChainSettingIdentifier::AnchorStateRegistry,
                document.anchor_state_registry.as_deref(),
            )?,
            batch_page_limit: admit_batch_page_limit(
                deps,
                ChainSettingIdentifier::BatchPageLimit,
                document.batch_page_limit.as_deref(),
            )?,
        },
    })
}

fn resolve_setting_text(
    deps: &AdmitBaseChainSettingsDeps<'_>,
    setting: ChainSettingIdentifier,
    supplied: Option<&str>,
) -> Result<String, AdmitBaseChainSettingsErrorReturn> {
    let statement = deps
        .declaration
        .settings
        .iter()
        .find(|statement| statement.setting == setting)
        .ok_or(AdmitBaseChainSettingsErrorReturn::UndeclaredSetting { setting })?;
    check_setting_bounds(
        setting,
        statement.bounds,
        supplied
            .map(str::to_string)
            .unwrap_or_else(|| statement.default.to_string()),
    )
}

fn check_setting_bounds(
    setting: ChainSettingIdentifier,
    bounds: ChainSettingBounds,
    text: String,
) -> Result<String, AdmitBaseChainSettingsErrorReturn> {
    match bounds {
        ChainSettingBounds::Unbounded => Ok(text),
        ChainSettingBounds::TextPrefixedBy { prefixes } => {
            if prefixes.iter().any(|prefix| text.starts_with(prefix)) {
                Ok(text)
            } else {
                Err(AdmitBaseChainSettingsErrorReturn::OutOfBounds {
                    setting,
                    supplied: text,
                })
            }
        }
    }
}

fn admit_endpoint(
    deps: &AdmitBaseChainSettingsDeps<'_>,
    setting: ChainSettingIdentifier,
    supplied: Option<&str>,
) -> Result<ChainEndpoint, AdmitBaseChainSettingsErrorReturn> {
    let text = resolve_setting_text(deps, setting, supplied)?;
    Url::parse(&text)
        .map_err(|error| AdmitBaseChainSettingsErrorReturn::Endpoint { setting, error })?;
    Ok(ChainEndpoint { text })
}

fn admit_chain_identifier(
    deps: &AdmitBaseChainSettingsDeps<'_>,
    setting: ChainSettingIdentifier,
    supplied: Option<&str>,
) -> Result<[u8; 32], AdmitBaseChainSettingsErrorReturn> {
    let text = resolve_setting_text(deps, setting, supplied)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AdmitBaseChainSettingsErrorReturn::ChainIdentifier { setting, text });
    }
    let mut value = [0u8; 32];
    let mut overflow = false;
    for byte in text.bytes() {
        let mut carry = u16::from(byte - b'0');
        for slot in value.iter_mut().rev() {
            let acc = u16::from(*slot) * 10 + carry;
            let [slot_byte, carry_byte] = acc.to_le_bytes();
            *slot = slot_byte;
            carry = u16::from(carry_byte);
        }
        if carry != 0 {
            overflow = true;
            break;
        }
    }
    if overflow {
        return Err(AdmitBaseChainSettingsErrorReturn::ChainIdentifier { setting, text });
    }
    Ok(value)
}

fn admit_address(
    deps: &AdmitBaseChainSettingsDeps<'_>,
    setting: ChainSettingIdentifier,
    supplied: Option<&str>,
) -> Result<[u8; 20], AdmitBaseChainSettingsErrorReturn> {
    let text = resolve_setting_text(deps, setting, supplied)?;
    let Some(body) = text.strip_prefix("0x") else {
        return Err(AdmitBaseChainSettingsErrorReturn::Address { setting, text });
    };
    if body.len() != 40 || !body.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AdmitBaseChainSettingsErrorReturn::Address { setting, text });
    }
    let mut bytes = [0u8; 20];
    for (index, pair) in body.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        bytes[index] = (hex_digit(pair[0]) << 4) | hex_digit(pair[1]);
    }
    Ok(bytes)
}

fn hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => byte - b'A' + 10,
    }
}

fn admit_batch_page_limit(
    deps: &AdmitBaseChainSettingsDeps<'_>,
    setting: ChainSettingIdentifier,
    supplied: Option<&str>,
) -> Result<u64, AdmitBaseChainSettingsErrorReturn> {
    let text = resolve_setting_text(deps, setting, supplied)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AdmitBaseChainSettingsErrorReturn::BatchPageLimit { setting, text });
    }
    let mut value: u64 = 0;
    let mut overflow = false;
    for byte in text.bytes() {
        match value
            .checked_mul(10)
            .and_then(|next| next.checked_add(u64::from(byte - b'0')))
        {
            Some(next) => value = next,
            None => {
                overflow = true;
                break;
            }
        }
    }
    if overflow || value == 0 {
        return Err(AdmitBaseChainSettingsErrorReturn::BatchPageLimit { setting, text });
    }
    Ok(value)
}
