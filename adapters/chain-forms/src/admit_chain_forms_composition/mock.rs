#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use super::interface::{
    AdmitChainFormsCompositionDeps, AdmitChainFormsCompositionFn, AdmitChainFormsCompositionParams,
    AdmitChainFormsCompositionPayload, AdmitChainFormsCompositionReturn,
    AdmitChainFormsCompositionSuccessReturn,
};
use crate::factory::provides::{
    ChainFormsConcrete, ChainFormsConcreteOverrides, ChainFormsIdentifier,
    build_chain_forms_concrete,
};
use crate::lookup_chain_forms_declaration::provides::{
    LookupChainFormsDeclarationFn, mock_lookup_chain_forms_declaration,
};
use encoding::{
    EncodingConcrete, EncodingConcreteOverrides, LookupEncodingDeclarationFn,
    build_encoding_concrete, mock_lookup_encoding_declaration,
};

#[derive(Default)]
pub struct AdmitChainFormsCompositionDepsOverrides {
    pub lookup_chain_forms_declaration: Option<LookupChainFormsDeclarationFn>,
    pub lookup_encoding_declaration: Option<LookupEncodingDeclarationFn>,
}

pub fn build_admit_chain_forms_composition_deps(
    overrides: AdmitChainFormsCompositionDepsOverrides,
) -> AdmitChainFormsCompositionDeps {
    AdmitChainFormsCompositionDeps {
        lookup_chain_forms_declaration: overrides
            .lookup_chain_forms_declaration
            .unwrap_or(mock_lookup_chain_forms_declaration),
        lookup_encoding_declaration: overrides
            .lookup_encoding_declaration
            .unwrap_or(mock_lookup_encoding_declaration),
    }
}

#[derive(Default)]
pub struct AdmitChainFormsCompositionParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub required_forms: Option<ChainFormsIdentifier>,
    pub encoder: Option<EncodingConcrete>,
}

pub fn build_admit_chain_forms_composition_params(
    overrides: AdmitChainFormsCompositionParamsOverrides,
) -> AdmitChainFormsCompositionParams {
    AdmitChainFormsCompositionParams {
        concrete: overrides.concrete.unwrap_or_else(|| {
            build_chain_forms_concrete(ChainFormsConcrete::Evm, ChainFormsConcreteOverrides)
        }),
        required_forms: overrides
            .required_forms
            .unwrap_or(ChainFormsIdentifier::EvmV1),
        encoder: overrides.encoder.unwrap_or_else(|| {
            build_encoding_concrete(EncodingConcrete::Abi, EncodingConcreteOverrides)
        }),
    }
}

#[derive(Default)]
pub struct AdmitChainFormsCompositionPayloadOverrides;

pub fn build_admit_chain_forms_composition_payload(
    _overrides: AdmitChainFormsCompositionPayloadOverrides,
) -> AdmitChainFormsCompositionPayload {
    AdmitChainFormsCompositionPayload
}

#[derive(Default)]
pub struct AdmitChainFormsCompositionSuccessReturnOverrides;

pub fn build_admit_chain_forms_composition_success_return(
    _overrides: AdmitChainFormsCompositionSuccessReturnOverrides,
) -> AdmitChainFormsCompositionSuccessReturn {
    AdmitChainFormsCompositionSuccessReturn
}

pub fn mock_admit_chain_forms_composition(
    _deps: &AdmitChainFormsCompositionDeps,
    _params: AdmitChainFormsCompositionParams,
    _payload: AdmitChainFormsCompositionPayload,
) -> AdmitChainFormsCompositionReturn {
    Ok(build_admit_chain_forms_composition_success_return(
        Default::default(),
    ))
}

const _: AdmitChainFormsCompositionFn = mock_admit_chain_forms_composition;
