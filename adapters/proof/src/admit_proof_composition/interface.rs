use envelope::{EnvelopeAlgebra, KeyAgreementDeclaration};
use pairing::{PairingDeclaration, VerifierGroupArithmetic};

use crate::factory::provides::{DeliveryProofConcrete, DeliveryStatementVersionIdentifier};
use crate::lookup_proof_declaration::provides::{
    LookupProofDeclarationFn, lookup_proof_declaration,
};

pub struct AdmitProofCompositionDeps {
    pub lookup: LookupProofDeclarationFn,
}

pub const ADMIT_PROOF_COMPOSITION_DEPS: AdmitProofCompositionDeps = AdmitProofCompositionDeps {
    lookup: lookup_proof_declaration,
};

pub struct AdmitProofCompositionParams {
    pub identifier: DeliveryProofConcrete,
    pub statement_version: DeliveryStatementVersionIdentifier,
}

pub struct AdmitProofCompositionPayload {
    pub envelope_declaration: KeyAgreementDeclaration,
    pub pairing_declaration: PairingDeclaration,
}

pub struct AdmitProofCompositionSuccessReturn;

#[derive(Debug, PartialEq, Eq)]
pub enum AdmitProofCompositionIncompatible {
    EnvelopeAlgebra {
        concrete: DeliveryProofConcrete,
        supported: &'static [EnvelopeAlgebra],
        provided: EnvelopeAlgebra,
    },
    VerifierForm {
        concrete: DeliveryProofConcrete,
        supported: &'static [VerifierGroupArithmetic],
        provided: VerifierGroupArithmetic,
    },
    StatementVersion {
        concrete: DeliveryProofConcrete,
        supported: &'static [DeliveryStatementVersionIdentifier],
        required: DeliveryStatementVersionIdentifier,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmitProofCompositionErrorReturn {
    Incompatible(AdmitProofCompositionIncompatible),
}

pub type AdmitProofCompositionReturn =
    Result<AdmitProofCompositionSuccessReturn, AdmitProofCompositionErrorReturn>;

pub type AdmitProofCompositionFn = fn(
    &AdmitProofCompositionDeps,
    AdmitProofCompositionParams,
    AdmitProofCompositionPayload,
) -> AdmitProofCompositionReturn;
