use core::marker::PhantomData;
use std::io;

use super::settings::provides::BaseChainSettings;
use crate::factory::provides::{
    CHAIN_INTERFACE_VERSION, ChainDeclaration, ChainMemberIdentifier, ChainSettingBounds,
    ChainSettingIdentifier, ChainSettingStatement, ChainValueIdentifier, FeeEntryDeclaration,
};
use alloy::providers::DynProvider;
use alloy::transports::TransportError;
#[cfg(any(test, feature = "mocks"))]
use alloy::transports::mock::Asserter;
use chain_forms::{ChainFormsIdentifier, IChainForms};
use encoding::FromFieldErrorReturn;
use pairing::PrecompileEncoding;
use tokio::runtime::Runtime;

pub(crate) const BASE_CHAIN_DECLARATION: ChainDeclaration = ChainDeclaration {
    identifier: ChainMemberIdentifier::Base,
    value_identifier: ChainValueIdentifier::Base,
    adapter_version: 1,
    interface_version: CHAIN_INTERFACE_VERSION,
    forms_identifier: ChainFormsIdentifier::EvmV1,
    precompile_encodings: &[
        PrecompileEncoding::Eip196Eip197,
        PrecompileEncoding::Eip2537,
    ],
    fee_entries: &[
        FeeEntryDeclaration {
            name: "execution_gas",
            unit: "gas",
        },
        FeeEntryDeclaration {
            name: "l1_data_fee",
            unit: "wei",
        },
    ],
    settings: &[
        ChainSettingStatement {
            setting: ChainSettingIdentifier::Endpoint,
            bounds: ChainSettingBounds::TextPrefixedBy {
                prefixes: &["http://", "https://"],
            },
            default: "https://mainnet.base.org",
        },
        ChainSettingStatement {
            setting: ChainSettingIdentifier::SettlementEndpoint,
            bounds: ChainSettingBounds::TextPrefixedBy {
                prefixes: &["http://", "https://"],
            },
            default: "https://ethereum-rpc.publicnode.com",
        },
        ChainSettingStatement {
            setting: ChainSettingIdentifier::ChainIdentifier,
            bounds: ChainSettingBounds::Unbounded,
            default: "8453",
        },
        ChainSettingStatement {
            setting: ChainSettingIdentifier::Registry,
            bounds: ChainSettingBounds::Unbounded,
            default: "0xdddddddddddddddddddddddddddddddddddddddd",
        },
        ChainSettingStatement {
            setting: ChainSettingIdentifier::EntitlementContract,
            bounds: ChainSettingBounds::Unbounded,
            default: "0x0000000000000000000000000000000000000000",
        },
        ChainSettingStatement {
            setting: ChainSettingIdentifier::AnchorStateRegistry,
            bounds: ChainSettingBounds::Unbounded,
            default: "0x909f6cf47ed12f010a796527f562bfc26c7f4e72",
        },
        ChainSettingStatement {
            setting: ChainSettingIdentifier::BatchPageLimit,
            bounds: ChainSettingBounds::Unbounded,
            default: "64",
        },
    ],
};

pub(crate) const BASE_CHAIN_GAS_PRICE_ORACLE: [u8; 20] = [
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x0f,
];

pub struct BaseChain<F: IChainForms> {
    pub(super) endpoint_provider: DynProvider,
    pub(super) settlement_provider: DynProvider,
    pub(super) runtime: Runtime,
    pub(super) settings: BaseChainSettings,
    pub(super) forms: PhantomData<F>,
}

pub struct BaseChainConstructorParams<'a> {
    pub settings: &'a BaseChainSettings,
}

#[cfg(any(test, feature = "mocks"))]
pub struct BaseChainMockedConstructorParams<'a> {
    pub settings: &'a BaseChainSettings,
    pub endpoint_transport: Asserter,
    pub settlement_transport: Asserter,
}

#[derive(Debug)]
pub enum BaseChainTryNewErrorReturn {
    Runtime(io::Error),
    Endpoint(TransportError),
    SettlementEndpoint(TransportError),
}

pub type BaseChainTryNewReturn<F> = Result<BaseChain<F>, BaseChainTryNewErrorReturn>;

#[derive(Debug)]
pub enum BaseCurrentReferenceAtErrorReturn {
    Transport(TransportError),
    AnchorDecode,
}

#[derive(Debug)]
pub enum BaseTierOfErrorReturn {
    Transport(TransportError),
    AnchorDecode,
}

#[derive(Debug)]
pub enum BaseReferenceAgeErrorReturn {
    Transport(TransportError),
}

#[derive(Debug)]
pub enum BaseEvaluateAuthorizationErrorReturn {
    Transport(TransportError),
    Decode,
    UnknownAuthorizationState { value: u8 },
}

#[derive(Debug)]
pub enum BaseEvaluateAuthorizationBatchErrorReturn {
    Transport(TransportError),
    Decode,
    UnknownAuthorizationState { value: u8 },
    ResultCount { expected: u64, actual: u64 },
}

#[derive(Debug)]
pub enum BaseEstimateFeeErrorReturn {
    Transport(TransportError),
    Decode,
    FeeOutOfRange { fee: [u8; 32] },
}

#[derive(Debug)]
pub enum BaseRecoverEnvelopeErrorReturn {
    Transport(TransportError),
    Decode,
    CalldataDisagrees,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseChainIdentifierErrorReturn {
    Form(FromFieldErrorReturn),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseEntitlementContractErrorReturn {
    Form(FromFieldErrorReturn),
}
