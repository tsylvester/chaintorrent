#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use chain::{ChainDeclaration, ChainValueIdentifier};
use chain_forms::ChainFormsDeclaration;
use encoding::EncodingDeclaration;
use pairing::{PairingDeclaration, VerifierGroupArithmetic};

use crate::generate::provides::{ContractSuiteIdentifier, GenerateDeclaration};

use super::super::factory::provides::VerifierConcreteKind;
use super::super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationFn, mock_lookup_verifier_declaration,
};
use super::interface::{
    AdmitVerifierCompositionDeps, AdmitVerifierCompositionErrorReturn, AdmitVerifierCompositionFn,
    AdmitVerifierCompositionParams, AdmitVerifierCompositionPayload,
    AdmitVerifierCompositionReturn, AdmitVerifierCompositionSuccessReturn,
    ChainValueIdentifierDisagreement, ContractSuiteDisagreement, IAdmitVerifierCompositionAdapter,
    MockIAdmitVerifierCompositionAdapterFailureMode, VerifierFormDisagreement,
};

#[derive(Default)]
pub struct AdmitVerifierCompositionDepsOverrides {
    pub lookup_verifier_declaration: Option<LookupVerifierDeclarationFn>,
}

pub fn build_admit_verifier_composition_deps(
    overrides: AdmitVerifierCompositionDepsOverrides,
) -> AdmitVerifierCompositionDeps {
    AdmitVerifierCompositionDeps {
        lookup_verifier_declaration: overrides
            .lookup_verifier_declaration
            .unwrap_or(mock_lookup_verifier_declaration),
    }
}

#[derive(Default)]
pub struct AdmitVerifierCompositionParamsOverrides {
    pub identifier: Option<VerifierConcreteKind>,
}

pub fn build_admit_verifier_composition_params(
    overrides: AdmitVerifierCompositionParamsOverrides,
) -> AdmitVerifierCompositionParams {
    AdmitVerifierCompositionParams {
        identifier: overrides.identifier.unwrap_or(VerifierConcreteKind::Evm),
    }
}

#[derive(Default)]
pub struct AdmitVerifierCompositionPayloadOverrides;

pub fn build_admit_verifier_composition_payload<'a>(
    chain_forms: &'a ChainFormsDeclaration,
    chain: &'a ChainDeclaration,
    encoder: &'a EncodingDeclaration,
    pairing: &'a PairingDeclaration,
    generate: &'a GenerateDeclaration,
    _overrides: AdmitVerifierCompositionPayloadOverrides,
) -> AdmitVerifierCompositionPayload<'a> {
    AdmitVerifierCompositionPayload {
        chain_forms,
        chain,
        encoder,
        pairing,
        generate,
    }
}

#[derive(Default)]
pub struct AdmitVerifierCompositionSuccessReturnOverrides;

pub fn build_admit_verifier_composition_success_return(
    _overrides: AdmitVerifierCompositionSuccessReturnOverrides,
) -> AdmitVerifierCompositionSuccessReturn {
    AdmitVerifierCompositionSuccessReturn
}

#[derive(Default)]
pub struct ChainValueIdentifierDisagreementOverrides {
    pub required: Option<ChainValueIdentifier>,
    pub declared: Option<ChainValueIdentifier>,
}

pub fn build_chain_value_identifier_disagreement(
    overrides: ChainValueIdentifierDisagreementOverrides,
) -> ChainValueIdentifierDisagreement {
    ChainValueIdentifierDisagreement {
        required: overrides.required.unwrap_or(ChainValueIdentifier::Base),
        declared: overrides.declared.unwrap_or(ChainValueIdentifier::Base),
    }
}

#[derive(Default)]
pub struct VerifierFormDisagreementOverrides {
    pub required: Option<&'static [VerifierGroupArithmetic]>,
    pub declared: Option<VerifierGroupArithmetic>,
}

pub fn build_verifier_form_disagreement(
    overrides: VerifierFormDisagreementOverrides,
) -> VerifierFormDisagreement {
    VerifierFormDisagreement {
        required: overrides
            .required
            .unwrap_or(&[VerifierGroupArithmetic::FirstGroupOnly]),
        declared: overrides
            .declared
            .unwrap_or(VerifierGroupArithmetic::BothGroups),
    }
}

#[derive(Default)]
pub struct ContractSuiteDisagreementOverrides {
    pub required: Option<ContractSuiteIdentifier>,
    pub declared: Option<ContractSuiteIdentifier>,
}

pub fn build_contract_suite_disagreement(
    overrides: ContractSuiteDisagreementOverrides,
) -> ContractSuiteDisagreement {
    ContractSuiteDisagreement {
        required: overrides.required.unwrap_or(ContractSuiteIdentifier::Evm),
        declared: overrides.declared.unwrap_or(ContractSuiteIdentifier::Evm),
    }
}

pub fn mock_admit_verifier_composition(
    _deps: &AdmitVerifierCompositionDeps,
    _params: AdmitVerifierCompositionParams,
    _payload: AdmitVerifierCompositionPayload<'_>,
) -> AdmitVerifierCompositionReturn {
    let _: AdmitVerifierCompositionFn = mock_admit_verifier_composition;
    Ok(build_admit_verifier_composition_success_return(
        Default::default(),
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockIAdmitVerifierCompositionAdapter {
    failure_mode: MockIAdmitVerifierCompositionAdapterFailureMode,
}

#[derive(Default)]
pub struct MockIAdmitVerifierCompositionAdapterOverrides {
    pub failure_mode: Option<MockIAdmitVerifierCompositionAdapterFailureMode>,
}

pub fn build_mock_i_admit_verifier_composition_adapter(
    overrides: MockIAdmitVerifierCompositionAdapterOverrides,
) -> MockIAdmitVerifierCompositionAdapter {
    MockIAdmitVerifierCompositionAdapter {
        failure_mode: overrides
            .failure_mode
            .unwrap_or(MockIAdmitVerifierCompositionAdapterFailureMode::NoFailure),
    }
}

impl IAdmitVerifierCompositionAdapter for MockIAdmitVerifierCompositionAdapter {
    fn admit_composition(
        &self,
        params: AdmitVerifierCompositionParams,
        payload: AdmitVerifierCompositionPayload<'_>,
    ) -> AdmitVerifierCompositionReturn {
        match self.failure_mode {
            MockIAdmitVerifierCompositionAdapterFailureMode::Incompatible => {
                Err(AdmitVerifierCompositionErrorReturn::Incompatible {
                    chain_forms: None,
                    chain_value: None,
                    encoding: None,
                    verifier_form: Some(build_verifier_form_disagreement(Default::default())),
                    contract_suite: None,
                })
            }
            MockIAdmitVerifierCompositionAdapterFailureMode::NoFailure => {
                mock_admit_verifier_composition(
                    &build_admit_verifier_composition_deps(Default::default()),
                    params,
                    payload,
                )
            }
        }
    }
}
