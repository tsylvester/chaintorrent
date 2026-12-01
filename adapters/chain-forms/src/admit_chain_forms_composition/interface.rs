use crate::factory::provides::{ChainFormsConcrete, ChainFormsIdentifier};
use crate::lookup_chain_forms_declaration::provides::{
    LookupChainFormsDeclarationFn, lookup_chain_forms_declaration,
};
use encoding::{
    EncodingConcrete, EncodingIdentifier, LookupEncodingDeclarationFn, lookup_encoding_declaration,
};

#[derive(Clone, Copy)]
pub struct AdmitChainFormsCompositionDeps {
    pub lookup_chain_forms_declaration: LookupChainFormsDeclarationFn,
    pub lookup_encoding_declaration: LookupEncodingDeclarationFn,
}

pub const ADMIT_CHAIN_FORMS_COMPOSITION_DEPS: AdmitChainFormsCompositionDeps =
    AdmitChainFormsCompositionDeps {
        lookup_chain_forms_declaration,
        lookup_encoding_declaration,
    };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitChainFormsCompositionParams {
    pub concrete: ChainFormsConcrete,
    pub required_forms: ChainFormsIdentifier,
    pub encoder: EncodingConcrete,
}

pub struct AdmitChainFormsCompositionPayload;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitChainFormsCompositionSuccessReturn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainFormsCompositionDisagreement {
    Forms {
        declared: ChainFormsIdentifier,
        required: ChainFormsIdentifier,
    },
    Encoding {
        declared: EncodingIdentifier,
        required: EncodingIdentifier,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitChainFormsCompositionErrorReturn {
    Incompatible {
        concrete: ChainFormsConcrete,
        disagreements: Vec<ChainFormsCompositionDisagreement>,
    },
}

pub type AdmitChainFormsCompositionReturn =
    Result<AdmitChainFormsCompositionSuccessReturn, AdmitChainFormsCompositionErrorReturn>;

pub type AdmitChainFormsCompositionFn = fn(
    &AdmitChainFormsCompositionDeps,
    AdmitChainFormsCompositionParams,
    AdmitChainFormsCompositionPayload,
) -> AdmitChainFormsCompositionReturn;
