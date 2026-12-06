use chain::{AdmitChainSelectionErrorReturn, ChainMemberIdentifier, ChainSelection};
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier};
use encoding::EncodingConcrete;
use envelope::{EnvelopeAlgebra, KeyAgreementConcrete};
use hash_to_scalar::HashToScalarConcrete;
use kem::{IdentityScope, KemConcrete};
use pairing::{PairingConcrete, TargetGroupEncodingIdentifier};
use proof::{DeliveryProofConcrete, DeliveryStatementVersionIdentifier};
use random::RandomSourceKind;

use super::super::layers::provides::{ChainTable, SelectionsTable};
use crate::verifier::provides::{VerifierConcrete, VerifierConcreteKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedEncoding {
    pub concrete: EncodingConcrete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedHashToScalar {
    pub concrete: HashToScalarConcrete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedChainForms {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedKem {
    pub concrete: KemConcrete,
    pub scope: IdentityScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedKeyAgreement {
    pub concrete: KeyAgreementConcrete,
    pub algebra: EnvelopeAlgebra,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedDeliveryProof {
    pub concrete: DeliveryProofConcrete,
    pub algebra: EnvelopeAlgebra,
    pub statement_version: DeliveryStatementVersionIdentifier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedPairing {
    pub concrete: PairingConcrete,
    pub target_group_encoding: TargetGroupEncodingIdentifier,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedCurve {
    pub label: String,
    pub pairing: AdmittedPairing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedChain {
    pub selection: ChainSelection,
    pub identifier: ChainMemberIdentifier,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedVerifier {
    pub concrete: VerifierConcrete,
    pub identifier: VerifierConcreteKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedSelections {
    pub random_source: RandomSourceKind,
    pub hash_to_scalar: AdmittedHashToScalar,
    pub chain: AdmittedChain,
    pub chain_forms: AdmittedChainForms,
    pub kem: AdmittedKem,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: AdmittedDeliveryProof,
    pub verifier: AdmittedVerifier,
    pub pairing_concretes: Vec<PairingConcrete>,
    pub target_group_encodings: Vec<TargetGroupEncodingIdentifier>,
    pub encodings: Vec<AdmittedEncoding>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingField {
    PairingConcrete,
    TargetGroupEncoding,
}

#[derive(Clone, Copy, Debug)]
pub struct AdmitSelectionsDeps;

#[derive(Clone, Copy, Debug)]
pub struct AdmitSelectionsParams;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitSelectionsPayload {
    pub selections: SelectionsTable,
    pub chain: ChainTable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitSelectionsSuccessReturn {
    pub admitted: AdmittedSelections,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitSelectionsErrorReturn {
    RandomSource { text: String },
    HashToScalar { text: String },
    Chain { text: String },
    Verifier { text: String },
    ChainForms { text: String },
    ChainFormsIdentifier { text: String },
    IdentityScope { text: String },
    EnvelopeAlgebra { text: String },
    Kem { text: String },
    KeyAgreement { text: String },
    DeliveryProof { text: String },
    DeliveryStatementVersion { text: String },
    PairingConcretes { index: usize, text: String },
    TargetGroupEncodings { index: usize, text: String },
    Encodings { index: usize, text: String },
    ChainSelection(AdmitChainSelectionErrorReturn),
}

pub type AdmitSelectionsReturn = Result<AdmitSelectionsSuccessReturn, AdmitSelectionsErrorReturn>;

pub type AdmitSelectionsFn = fn(
    &AdmitSelectionsDeps,
    AdmitSelectionsParams,
    AdmitSelectionsPayload,
) -> AdmitSelectionsReturn;
