#![allow(dead_code, clippy::too_many_arguments)]

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS,
    build_chain_selection,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS, ChainFormsConcrete, ChainFormsIdentifier,
};
use encoding::{ENCODING_CONCRETES, EncodingConcrete};
use envelope::{ENVELOPE_ALGEBRAS, EnvelopeAlgebra, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete};
use hash_to_scalar::{HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete};
use kem::{IDENTITY_SCOPES, IdentityScope, KEM_CONCRETES, KemConcrete};
use pairing::{
    PAIRING_CONCRETES, PairingConcrete, TARGET_GROUP_ENCODING_IDENTIFIERS,
    TargetGroupEncodingIdentifier,
};
use proof::{
    DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_IDENTIFIERS, DeliveryProofConcrete,
    DeliveryStatementVersionIdentifier,
};
use random::{RANDOM_SOURCE_KINDS, RandomSourceKind};
use serde_json::Value;

use super::super::layers::provides::{
    ChainTable, ChainTableOverrides, SelectionsTable, SelectionsTableOverrides, build_chain_table,
    build_selections_table,
};
use super::interface::{
    AdmitSelectionsDeps, AdmitSelectionsFn, AdmitSelectionsParams, AdmitSelectionsPayload,
    AdmitSelectionsReturn, AdmitSelectionsSuccessReturn, AdmittedChain, AdmittedChainForms,
    AdmittedCurve, AdmittedDeliveryProof, AdmittedEncoding, AdmittedHashToScalar, AdmittedKem,
    AdmittedKeyAgreement, AdmittedPairing, AdmittedSelections, AdmittedVerifier,
};
use crate::verifier::provides::{
    VERIFIER_CONCRETES, VerifierConcrete, VerifierConcreteKind, VerifierConcreteOverrides,
    build_verifier_concrete,
};

#[derive(Default)]
pub struct AdmittedEncodingOverrides {
    pub concrete: Option<EncodingConcrete>,
}

pub fn build_admitted_encoding(overrides: AdmittedEncodingOverrides) -> AdmittedEncoding {
    AdmittedEncoding {
        concrete: overrides.concrete.unwrap_or(ENCODING_CONCRETES[0]),
    }
}

#[derive(Default)]
pub struct AdmittedHashToScalarOverrides {
    pub concrete: Option<HashToScalarConcrete>,
}

pub fn build_admitted_hash_to_scalar(
    overrides: AdmittedHashToScalarOverrides,
) -> AdmittedHashToScalar {
    AdmittedHashToScalar {
        concrete: overrides.concrete.unwrap_or(HASH_TO_SCALAR_CONCRETES[0]),
    }
}

#[derive(Default)]
pub struct AdmittedChainFormsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
}

pub fn build_admitted_chain_forms(overrides: AdmittedChainFormsOverrides) -> AdmittedChainForms {
    AdmittedChainForms {
        concrete: overrides.concrete.unwrap_or(CHAIN_FORMS_CONCRETES[0]),
        identifier: overrides.identifier.unwrap_or(CHAIN_FORMS_IDENTIFIERS[0]),
    }
}

#[derive(Default)]
pub struct AdmittedKemOverrides {
    pub concrete: Option<KemConcrete>,
    pub scope: Option<IdentityScope>,
}

pub fn build_admitted_kem(overrides: AdmittedKemOverrides) -> AdmittedKem {
    AdmittedKem {
        concrete: overrides.concrete.unwrap_or(KEM_CONCRETES[0]),
        scope: overrides.scope.unwrap_or(IDENTITY_SCOPES[0]),
    }
}

#[derive(Default)]
pub struct AdmittedKeyAgreementOverrides {
    pub concrete: Option<KeyAgreementConcrete>,
    pub algebra: Option<EnvelopeAlgebra>,
}

pub fn build_admitted_key_agreement(
    overrides: AdmittedKeyAgreementOverrides,
) -> AdmittedKeyAgreement {
    AdmittedKeyAgreement {
        concrete: overrides.concrete.unwrap_or(KEY_AGREEMENT_CONCRETES[0]),
        algebra: overrides.algebra.unwrap_or(ENVELOPE_ALGEBRAS[0]),
    }
}

#[derive(Default)]
pub struct AdmittedDeliveryProofOverrides {
    pub concrete: Option<DeliveryProofConcrete>,
    pub algebra: Option<EnvelopeAlgebra>,
    pub statement_version: Option<DeliveryStatementVersionIdentifier>,
}

pub fn build_admitted_delivery_proof(
    overrides: AdmittedDeliveryProofOverrides,
) -> AdmittedDeliveryProof {
    AdmittedDeliveryProof {
        concrete: overrides.concrete.unwrap_or(DELIVERY_PROOF_CONCRETES[0]),
        algebra: overrides.algebra.unwrap_or(ENVELOPE_ALGEBRAS[0]),
        statement_version: overrides
            .statement_version
            .unwrap_or(DELIVERY_STATEMENT_VERSION_IDENTIFIERS[0]),
    }
}

#[derive(Default)]
pub struct AdmittedPairingOverrides {
    pub concrete: Option<PairingConcrete>,
    pub target_group_encoding: Option<TargetGroupEncodingIdentifier>,
}

pub fn build_admitted_pairing(overrides: AdmittedPairingOverrides) -> AdmittedPairing {
    AdmittedPairing {
        concrete: overrides.concrete.unwrap_or(PAIRING_CONCRETES[0]),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or(TARGET_GROUP_ENCODING_IDENTIFIERS[0]),
    }
}

#[derive(Default)]
pub struct AdmittedCurveOverrides {
    pub label: Option<String>,
    pub pairing: Option<AdmittedPairing>,
}

pub fn build_admitted_curve(overrides: AdmittedCurveOverrides) -> AdmittedCurve {
    AdmittedCurve {
        label: overrides.label.unwrap_or_else(|| "curve-a".to_string()),
        pairing: overrides
            .pairing
            .unwrap_or_else(|| build_admitted_pairing(Default::default())),
    }
}

#[derive(Default)]
pub struct AdmittedChainOverrides {
    pub selection: Option<ChainSelection>,
    pub identifier: Option<ChainMemberIdentifier>,
}

pub fn build_admitted_chain(overrides: AdmittedChainOverrides) -> AdmittedChain {
    let identifier = overrides.identifier.unwrap_or(DECLARED_CHAIN_MEMBERS[0]);
    AdmittedChain {
        selection: overrides.selection.unwrap_or_else(|| {
            build_chain_selection(identifier, ChainSelectionOverrides::default())
        }),
        identifier,
    }
}

#[derive(Default)]
pub struct AdmittedVerifierOverrides {
    pub concrete: Option<VerifierConcrete>,
    pub identifier: Option<VerifierConcreteKind>,
}

pub fn build_admitted_verifier(overrides: AdmittedVerifierOverrides) -> AdmittedVerifier {
    AdmittedVerifier {
        concrete: overrides.concrete.unwrap_or_else(|| {
            build_verifier_concrete(VERIFIER_CONCRETES[0], VerifierConcreteOverrides::default())
        }),
        identifier: overrides.identifier.unwrap_or(VERIFIER_CONCRETES[0]),
    }
}

#[derive(Default)]
pub struct AdmittedSelectionsOverrides {
    pub random_source: Option<RandomSourceKind>,
    pub hash_to_scalar: Option<AdmittedHashToScalar>,
    pub chain: Option<AdmittedChain>,
    pub chain_forms: Option<AdmittedChainForms>,
    pub kem: Option<AdmittedKem>,
    pub key_agreement: Option<AdmittedKeyAgreement>,
    pub delivery_proof: Option<AdmittedDeliveryProof>,
    pub verifier: Option<AdmittedVerifier>,
    pub pairing_concretes: Option<Vec<PairingConcrete>>,
    pub target_group_encodings: Option<Vec<TargetGroupEncodingIdentifier>>,
    pub encodings: Option<Vec<AdmittedEncoding>>,
}

pub fn build_admitted_selections(overrides: AdmittedSelectionsOverrides) -> AdmittedSelections {
    AdmittedSelections {
        random_source: overrides.random_source.unwrap_or(RANDOM_SOURCE_KINDS[0]),
        hash_to_scalar: overrides
            .hash_to_scalar
            .unwrap_or_else(|| build_admitted_hash_to_scalar(Default::default())),
        chain: overrides
            .chain
            .unwrap_or_else(|| build_admitted_chain(Default::default())),
        chain_forms: overrides
            .chain_forms
            .unwrap_or_else(|| build_admitted_chain_forms(Default::default())),
        kem: overrides
            .kem
            .unwrap_or_else(|| build_admitted_kem(Default::default())),
        key_agreement: overrides
            .key_agreement
            .unwrap_or_else(|| build_admitted_key_agreement(Default::default())),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| build_admitted_delivery_proof(Default::default())),
        verifier: overrides
            .verifier
            .unwrap_or_else(|| build_admitted_verifier(Default::default())),
        pairing_concretes: overrides
            .pairing_concretes
            .unwrap_or_else(|| PAIRING_CONCRETES.to_vec()),
        target_group_encodings: overrides
            .target_group_encodings
            .unwrap_or_else(|| TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec()),
        encodings: overrides.encodings.unwrap_or_else(|| {
            ENCODING_CONCRETES
                .iter()
                .map(|concrete| {
                    build_admitted_encoding(AdmittedEncodingOverrides {
                        concrete: Some(*concrete),
                    })
                })
                .collect()
        }),
    }
}

#[derive(Default)]
pub struct AdmitSelectionsDepsOverrides;

pub fn build_admit_selections_deps(
    _overrides: AdmitSelectionsDepsOverrides,
) -> AdmitSelectionsDeps {
    AdmitSelectionsDeps
}

#[derive(Default)]
pub struct AdmitSelectionsParamsOverrides;

pub fn build_admit_selections_params(
    _overrides: AdmitSelectionsParamsOverrides,
) -> AdmitSelectionsParams {
    AdmitSelectionsParams
}

#[derive(Default)]
pub struct AdmitSelectionsPayloadOverrides {
    pub selections: Option<SelectionsTable>,
    pub chain: Option<ChainTable>,
}

pub fn build_admit_selections_payload(
    overrides: AdmitSelectionsPayloadOverrides,
) -> AdmitSelectionsPayload {
    AdmitSelectionsPayload {
        selections: overrides.selections.unwrap_or_else(|| {
            build_selections_table(SelectionsTableOverrides {
                random_source: Some(RANDOM_SOURCE_KINDS[0].name().to_string()),
                hash_to_scalar: Some(HASH_TO_SCALAR_CONCRETES[0].name().to_string()),
                chain_forms: Some(CHAIN_FORMS_CONCRETES[0].name().to_string()),
                chain_forms_identifier: Some(CHAIN_FORMS_IDENTIFIERS[0].name().to_string()),
                chain: Some(DECLARED_CHAIN_MEMBERS[0].name().to_string()),
                verifier: Some(VERIFIER_CONCRETES[0].name().to_string()),
                identity_scope: Some(IDENTITY_SCOPES[0].name().to_string()),
                envelope_algebra: Some(ENVELOPE_ALGEBRAS[0].name().to_string()),
                kem: Some(KEM_CONCRETES[0].name().to_string()),
                key_agreement: Some(KEY_AGREEMENT_CONCRETES[0].name().to_string()),
                delivery_proof: Some(DELIVERY_PROOF_CONCRETES[0].name().to_string()),
                delivery_statement_version: Some(
                    DELIVERY_STATEMENT_VERSION_IDENTIFIERS[0].name().to_string(),
                ),
                pairing_concretes: Some(None),
                target_group_encodings: Some(None),
                encodings: Some(None),
                ..Default::default()
            })
        }),
        chain: overrides.chain.unwrap_or_else(|| {
            build_chain_table(ChainTableOverrides {
                members: Some(std::collections::BTreeMap::from([(
                    DECLARED_CHAIN_MEMBERS[0].name().to_string(),
                    Value::Object(Default::default()),
                )])),
            })
        }),
    }
}

#[derive(Default)]
pub struct AdmitSelectionsSuccessReturnOverrides {
    pub admitted: Option<AdmittedSelections>,
}

pub fn build_admit_selections_success_return(
    overrides: AdmitSelectionsSuccessReturnOverrides,
) -> AdmitSelectionsSuccessReturn {
    AdmitSelectionsSuccessReturn {
        admitted: overrides
            .admitted
            .unwrap_or_else(|| build_admitted_selections(Default::default())),
    }
}

pub fn mock_admit_selections(
    _deps: &AdmitSelectionsDeps,
    _params: AdmitSelectionsParams,
    _payload: AdmitSelectionsPayload,
) -> AdmitSelectionsReturn {
    let _: AdmitSelectionsFn = mock_admit_selections;
    Ok(build_admit_selections_success_return(Default::default()))
}
