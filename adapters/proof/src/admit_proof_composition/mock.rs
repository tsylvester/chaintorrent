#![allow(dead_code)]

use envelope::{KeyAgreementDeclaration, build_key_agreement_declaration};
use pairing::{PairingDeclaration, build_pairing_declaration};

use super::interface::{
    AdmitProofCompositionDeps, AdmitProofCompositionParams, AdmitProofCompositionPayload,
    AdmitProofCompositionReturn, AdmitProofCompositionSuccessReturn,
};
use crate::factory::provides::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    build_delivery_proof_concrete,
};
use crate::lookup_proof_declaration::provides::LookupProofDeclarationFn;

#[derive(Default)]
pub struct AdmitProofCompositionDepsOverrides;

pub fn build_admit_proof_composition_deps(
    lookup: LookupProofDeclarationFn,
    _overrides: AdmitProofCompositionDepsOverrides,
) -> AdmitProofCompositionDeps {
    AdmitProofCompositionDeps { lookup }
}

#[derive(Default)]
pub struct AdmitProofCompositionParamsOverrides {
    pub identifier: Option<DeliveryProofConcrete>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
}

pub fn build_admit_proof_composition_params(
    overrides: AdmitProofCompositionParamsOverrides,
) -> AdmitProofCompositionParams {
    AdmitProofCompositionParams {
        identifier: overrides.identifier.unwrap_or_else(|| {
            build_delivery_proof_concrete(DeliveryProofConcrete::SchnorrFs, Default::default())
        }),
        statement_version: overrides
            .statement_version
            .unwrap_or(DELIVERY_STATEMENT_VERSION_ONE),
    }
}

#[derive(Default)]
pub struct AdmitProofCompositionPayloadOverrides {
    pub envelope_declaration: Option<KeyAgreementDeclaration>,
    pub pairing_declaration: Option<PairingDeclaration>,
}

pub fn build_admit_proof_composition_payload(
    overrides: AdmitProofCompositionPayloadOverrides,
) -> AdmitProofCompositionPayload {
    AdmitProofCompositionPayload {
        envelope_declaration: overrides
            .envelope_declaration
            .unwrap_or_else(|| build_key_agreement_declaration(Default::default())),
        pairing_declaration: overrides
            .pairing_declaration
            .unwrap_or_else(|| build_pairing_declaration(Default::default())),
    }
}

#[derive(Default)]
pub struct AdmitProofCompositionSuccessReturnOverrides;

pub fn build_admit_proof_composition_success_return(
    _overrides: AdmitProofCompositionSuccessReturnOverrides,
) -> AdmitProofCompositionSuccessReturn {
    AdmitProofCompositionSuccessReturn
}

pub fn mock_admit_proof_composition(
    _deps: &AdmitProofCompositionDeps,
    _params: AdmitProofCompositionParams,
    _payload: AdmitProofCompositionPayload,
) -> AdmitProofCompositionReturn {
    Ok(build_admit_proof_composition_success_return(
        Default::default(),
    ))
}
