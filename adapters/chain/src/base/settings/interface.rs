use crate::factory::provides::{ChainDeclaration, ChainEndpoint, ChainSettingIdentifier};
use url::ParseError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseChainSettings {
    pub endpoint: ChainEndpoint,
    pub settlement_endpoint: ChainEndpoint,
    pub chain_identifier: [u8; 32],
    pub registry: [u8; 20],
    pub entitlement_contract: [u8; 20],
    pub anchor_state_registry: [u8; 20],
    pub batch_page_limit: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseChainSettingsDocument {
    pub endpoint: Option<String>,
    pub settlement_endpoint: Option<String>,
    pub chain_identifier: Option<String>,
    pub registry: Option<String>,
    pub entitlement_contract: Option<String>,
    pub anchor_state_registry: Option<String>,
    pub batch_page_limit: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseChainSettingsDocumentErrorReturn {
    NotATable { path: String },
    UnknownKey { path: String, key: String },
    NotText { path: String },
}

pub type BaseChainSettingsDocumentTryFromReturn =
    Result<BaseChainSettingsDocument, BaseChainSettingsDocumentErrorReturn>;

pub struct AdmitBaseChainSettingsDeps<'a> {
    pub declaration: &'a ChainDeclaration,
}

pub struct AdmitBaseChainSettingsParams;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitBaseChainSettingsPayload {
    pub document: BaseChainSettingsDocument,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitBaseChainSettingsSuccessReturn {
    pub settings: BaseChainSettings,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitBaseChainSettingsErrorReturn {
    UndeclaredSetting {
        setting: ChainSettingIdentifier,
    },
    OutOfBounds {
        setting: ChainSettingIdentifier,
        supplied: String,
    },
    Endpoint {
        setting: ChainSettingIdentifier,
        error: ParseError,
    },
    ChainIdentifier {
        setting: ChainSettingIdentifier,
        text: String,
    },
    Address {
        setting: ChainSettingIdentifier,
        text: String,
    },
    BatchPageLimit {
        setting: ChainSettingIdentifier,
        text: String,
    },
}

pub type AdmitBaseChainSettingsReturn =
    Result<AdmitBaseChainSettingsSuccessReturn, AdmitBaseChainSettingsErrorReturn>;

pub type AdmitBaseChainSettingsFn<'a> = fn(
    &AdmitBaseChainSettingsDeps<'a>,
    AdmitBaseChainSettingsParams,
    AdmitBaseChainSettingsPayload,
) -> AdmitBaseChainSettingsReturn;
