use chain::{ChainDeclaration, ChainFormsIdentifierDisagreement, ChainValueIdentifier};
use chain_forms::ChainFormsDeclaration;
use encoding::EncodingDeclaration;
use pairing::{PairingDeclaration, VerifierGroupArithmetic};

use crate::generate::provides::{
    ContractSuiteIdentifier, EncodingIdentifierDisagreement, GenerateDeclaration,
};

use super::super::factory::provides::VerifierConcreteKind;
use super::super::lookup_verifier_declaration::provides::LookupVerifierDeclarationFn;

#[derive(Clone, Copy)]
pub struct AdmitVerifierCompositionDeps {
    pub lookup_verifier_declaration: LookupVerifierDeclarationFn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitVerifierCompositionParams {
    pub identifier: VerifierConcreteKind,
}

#[derive(Clone, Copy)]
pub struct AdmitVerifierCompositionPayload<'a> {
    pub chain_forms: &'a ChainFormsDeclaration,
    pub chain: &'a ChainDeclaration,
    pub encoder: &'a EncodingDeclaration,
    pub pairing: &'a PairingDeclaration,
    pub generate: &'a GenerateDeclaration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitVerifierCompositionSuccessReturn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainValueIdentifierDisagreement {
    pub required: ChainValueIdentifier,
    pub declared: ChainValueIdentifier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifierFormDisagreement {
    pub required: &'static [VerifierGroupArithmetic],
    pub declared: VerifierGroupArithmetic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContractSuiteDisagreement {
    pub required: ContractSuiteIdentifier,
    pub declared: ContractSuiteIdentifier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitVerifierCompositionErrorReturn {
    Incompatible {
        chain_forms: Option<ChainFormsIdentifierDisagreement>,
        chain_value: Option<ChainValueIdentifierDisagreement>,
        encoding: Option<EncodingIdentifierDisagreement>,
        verifier_form: Option<VerifierFormDisagreement>,
        contract_suite: Option<ContractSuiteDisagreement>,
    },
}

pub type AdmitVerifierCompositionReturn =
    Result<AdmitVerifierCompositionSuccessReturn, AdmitVerifierCompositionErrorReturn>;

pub type AdmitVerifierCompositionFn = for<'a> fn(
    &AdmitVerifierCompositionDeps,
    AdmitVerifierCompositionParams,
    AdmitVerifierCompositionPayload<'a>,
) -> AdmitVerifierCompositionReturn;

pub trait IAdmitVerifierCompositionAdapter {
    fn admit_composition(
        &self,
        params: AdmitVerifierCompositionParams,
        payload: AdmitVerifierCompositionPayload<'_>,
    ) -> AdmitVerifierCompositionReturn;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitVerifierCompositionAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIAdmitVerifierCompositionAdapterFailureMode {
    NoFailure,
    Incompatible,
}
