#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_error;

use chain::{
    ADMIT_CHAIN_SELECTION_DEPS, AdmitChainSelectionParams, DECLARED_CHAIN_MEMBERS,
    admit_chain_selection,
};
use chain_forms::{
    ADMIT_CHAIN_FORMS_SELECTION_DEPS, AdmitChainFormsSelectionParams, CHAIN_FORMS_CONCRETES,
    CHAIN_FORMS_IDENTIFIERS, admit_chain_forms_selection,
};
use encoding::{
    AdmitEncodingSelectionDeps, AdmitEncodingSelectionParams, ENCODING_CONCRETES,
    admit_encoding_selection,
};
use envelope::{
    AdmitEnvelopeSelectionDeps, AdmitEnvelopeSelectionParams, ENVELOPE_ALGEBRAS,
    KEY_AGREEMENT_CONCRETES, admit_envelope_selection,
};
use hash_to_scalar::{
    AdmitHashToScalarSelectionDeps, AdmitHashToScalarSelectionParams, HASH_TO_SCALAR_CONCRETES,
    admit_hash_to_scalar_selection,
};
use kem::{
    AdmitKemSelectionDeps, AdmitKemSelectionParams, IDENTITY_SCOPES, KEM_CONCRETES,
    admit_kem_selection,
};
use pairing::{
    AdmitPairingSelectionDeps, AdmitPairingSelectionParams, PAIRING_CONCRETES,
    TARGET_GROUP_ENCODING_IDENTIFIERS, admit_pairing_selection,
};
use proof::{
    AdmitProofSelectionDeps, AdmitProofSelectionParams, DELIVERY_PROOF_CONCRETES,
    DELIVERY_STATEMENT_VERSION_IDENTIFIERS, admit_proof_selection,
};
use random::{
    AdmitRandomSelectionDeps, AdmitRandomSelectionParams, RANDOM_SOURCE_KINDS,
    admit_random_selection,
};
use serde_json::{Map, Value};

use crate::verifier::provides::{
    ADMIT_VERIFIER_SELECTION_DEPS, AdmitVerifierSelectionParams, VERIFIER_CONCRETES,
    admit_verifier_selection,
};
use interface::{
    AdmitSelectionsDeps, AdmitSelectionsErrorReturn, AdmitSelectionsFn, AdmitSelectionsParams,
    AdmitSelectionsPayload, AdmitSelectionsReturn, AdmitSelectionsSuccessReturn, AdmittedChain,
    AdmittedChainForms, AdmittedDeliveryProof, AdmittedEncoding, AdmittedHashToScalar, AdmittedKem,
    AdmittedKeyAgreement, AdmittedSelections, AdmittedVerifier,
};

pub fn admit_selections(
    _deps: &AdmitSelectionsDeps,
    _params: AdmitSelectionsParams,
    payload: AdmitSelectionsPayload,
) -> AdmitSelectionsReturn {
    let _: AdmitSelectionsFn = admit_selections;

    let selections = payload.selections;
    let chain_members = payload.chain.members;

    let random_member =
        match member_named(&selections.random_source, RANDOM_SOURCE_KINDS, |member| {
            member.name()
        }) {
            Some(member) => *member,
            None => {
                return Err(AdmitSelectionsErrorReturn::RandomSource {
                    text: selections.random_source.clone(),
                });
            }
        };
    let random_source = match admit_random_selection(
        &AdmitRandomSelectionDeps,
        AdmitRandomSelectionParams {
            identifier: random_member,
        },
        empty_object(),
    ) {
        Ok(success) => success.selection,
        Err(_) => {
            return Err(AdmitSelectionsErrorReturn::RandomSource {
                text: selections.random_source.clone(),
            });
        }
    };

    let hash_to_scalar_member = match member_named(
        &selections.hash_to_scalar,
        HASH_TO_SCALAR_CONCRETES,
        |member| member.name(),
    ) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::HashToScalar {
                text: selections.hash_to_scalar.clone(),
            });
        }
    };
    let hash_to_scalar = match admit_hash_to_scalar_selection(
        &AdmitHashToScalarSelectionDeps,
        AdmitHashToScalarSelectionParams {
            concrete: hash_to_scalar_member,
        },
        empty_object(),
    ) {
        Ok(success) => AdmittedHashToScalar {
            concrete: success.selection,
        },
        Err(_) => {
            return Err(AdmitSelectionsErrorReturn::HashToScalar {
                text: selections.hash_to_scalar.clone(),
            });
        }
    };

    let chain_member = match member_named(&selections.chain, DECLARED_CHAIN_MEMBERS, |member| {
        member.name()
    }) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::Chain {
                text: selections.chain.clone(),
            });
        }
    };
    let chain_document = chain_members
        .get(&selections.chain)
        .cloned()
        .unwrap_or_else(empty_object);
    let chain = match admit_chain_selection(
        &ADMIT_CHAIN_SELECTION_DEPS,
        AdmitChainSelectionParams {
            identifier: chain_member,
        },
        chain_document,
    ) {
        Ok(success) => AdmittedChain {
            selection: success.selection,
            identifier: chain_member,
        },
        Err(error) => return Err(AdmitSelectionsErrorReturn::ChainSelection(error)),
    };

    let verifier_member = match member_named(&selections.verifier, VERIFIER_CONCRETES, |member| {
        member.name()
    }) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::Verifier {
                text: selections.verifier.clone(),
            });
        }
    };
    let verifier = match admit_verifier_selection(
        &ADMIT_VERIFIER_SELECTION_DEPS,
        AdmitVerifierSelectionParams {
            identifier: verifier_member,
        },
        empty_object(),
    ) {
        Ok(success) => AdmittedVerifier {
            concrete: success.selection,
            identifier: verifier_member,
        },
        Err(_) => {
            return Err(AdmitSelectionsErrorReturn::Verifier {
                text: selections.verifier.clone(),
            });
        }
    };

    let chain_forms_member =
        match member_named(&selections.chain_forms, CHAIN_FORMS_CONCRETES, |member| {
            member.name()
        }) {
            Some(member) => *member,
            None => {
                return Err(AdmitSelectionsErrorReturn::ChainForms {
                    text: selections.chain_forms.clone(),
                });
            }
        };
    let chain_forms_concrete = match admit_chain_forms_selection(
        &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
        AdmitChainFormsSelectionParams {
            concrete: chain_forms_member,
        },
        empty_object(),
    ) {
        Ok(success) => success.selection,
        Err(_) => {
            return Err(AdmitSelectionsErrorReturn::ChainForms {
                text: selections.chain_forms.clone(),
            });
        }
    };
    let chain_forms_identifier = match member_named(
        &selections.chain_forms_identifier,
        CHAIN_FORMS_IDENTIFIERS,
        |member| member.name(),
    ) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::ChainFormsIdentifier {
                text: selections.chain_forms_identifier.clone(),
            });
        }
    };
    let chain_forms = AdmittedChainForms {
        concrete: chain_forms_concrete,
        identifier: chain_forms_identifier,
    };

    let scope = match member_named(&selections.identity_scope, IDENTITY_SCOPES, |member| {
        member.name()
    }) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::IdentityScope {
                text: selections.identity_scope.clone(),
            });
        }
    };

    let algebra = match member_named(&selections.envelope_algebra, ENVELOPE_ALGEBRAS, |member| {
        member.name()
    }) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::EnvelopeAlgebra {
                text: selections.envelope_algebra.clone(),
            });
        }
    };

    let kem_member = match member_named(&selections.kem, KEM_CONCRETES, |member| member.name()) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::Kem {
                text: selections.kem.clone(),
            });
        }
    };
    let kem = match admit_kem_selection(
        &AdmitKemSelectionDeps,
        AdmitKemSelectionParams {
            concrete: kem_member,
        },
        empty_object(),
    ) {
        Ok(success) => AdmittedKem {
            concrete: success.selection,
            scope,
        },
        Err(_) => {
            return Err(AdmitSelectionsErrorReturn::Kem {
                text: selections.kem.clone(),
            });
        }
    };

    let key_agreement_member = match member_named(
        &selections.key_agreement,
        KEY_AGREEMENT_CONCRETES,
        |member| member.name(),
    ) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::KeyAgreement {
                text: selections.key_agreement.clone(),
            });
        }
    };
    let key_agreement = match admit_envelope_selection(
        &AdmitEnvelopeSelectionDeps,
        AdmitEnvelopeSelectionParams {
            concrete: key_agreement_member,
        },
        empty_object(),
    ) {
        Ok(success) => AdmittedKeyAgreement {
            concrete: success.selection,
            algebra,
        },
        Err(_) => {
            return Err(AdmitSelectionsErrorReturn::KeyAgreement {
                text: selections.key_agreement.clone(),
            });
        }
    };

    let delivery_proof_member = match member_named(
        &selections.delivery_proof,
        DELIVERY_PROOF_CONCRETES,
        |member| member.name(),
    ) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::DeliveryProof {
                text: selections.delivery_proof.clone(),
            });
        }
    };
    let delivery_proof_concrete = match admit_proof_selection(
        &AdmitProofSelectionDeps,
        AdmitProofSelectionParams {
            identifier: delivery_proof_member,
        },
        empty_object(),
    ) {
        Ok(success) => success.selection,
        Err(_) => {
            return Err(AdmitSelectionsErrorReturn::DeliveryProof {
                text: selections.delivery_proof.clone(),
            });
        }
    };
    let statement_version = match member_named(
        &selections.delivery_statement_version,
        DELIVERY_STATEMENT_VERSION_IDENTIFIERS,
        |member| member.name(),
    ) {
        Some(member) => *member,
        None => {
            return Err(AdmitSelectionsErrorReturn::DeliveryStatementVersion {
                text: selections.delivery_statement_version.clone(),
            });
        }
    };
    let delivery_proof = AdmittedDeliveryProof {
        concrete: delivery_proof_concrete,
        algebra,
        statement_version,
    };

    let mut pairing_concretes = Vec::new();
    match &selections.pairing_concretes {
        Some(texts) => {
            pairing_concretes.reserve(texts.len());
            for (index, text) in texts.iter().enumerate() {
                let member = match member_named(text, PAIRING_CONCRETES, |member| member.name()) {
                    Some(member) => *member,
                    None => {
                        return Err(AdmitSelectionsErrorReturn::PairingConcretes {
                            index,
                            text: text.clone(),
                        });
                    }
                };
                match admit_pairing_selection(
                    &AdmitPairingSelectionDeps,
                    AdmitPairingSelectionParams { identifier: member },
                    empty_object(),
                ) {
                    Ok(success) => pairing_concretes.push(success.selection),
                    Err(_) => {
                        return Err(AdmitSelectionsErrorReturn::PairingConcretes {
                            index,
                            text: text.clone(),
                        });
                    }
                }
            }
        }
        None => {
            pairing_concretes.reserve(PAIRING_CONCRETES.len());
            for member in PAIRING_CONCRETES {
                match admit_pairing_selection(
                    &AdmitPairingSelectionDeps,
                    AdmitPairingSelectionParams {
                        identifier: *member,
                    },
                    empty_object(),
                ) {
                    Ok(success) => pairing_concretes.push(success.selection),
                    Err(_) => {
                        return Err(AdmitSelectionsErrorReturn::PairingConcretes {
                            index: 0,
                            text: member.name().to_string(),
                        });
                    }
                }
            }
        }
    }

    let mut target_group_encodings = Vec::new();
    match &selections.target_group_encodings {
        Some(texts) => {
            target_group_encodings.reserve(texts.len());
            for (index, text) in texts.iter().enumerate() {
                match member_named(text, TARGET_GROUP_ENCODING_IDENTIFIERS, |member| {
                    member.name()
                }) {
                    Some(member) => target_group_encodings.push(*member),
                    None => {
                        return Err(AdmitSelectionsErrorReturn::TargetGroupEncodings {
                            index,
                            text: text.clone(),
                        });
                    }
                }
            }
        }
        None => target_group_encodings.extend_from_slice(TARGET_GROUP_ENCODING_IDENTIFIERS),
    }

    let mut encodings = Vec::new();
    match &selections.encodings {
        Some(texts) => {
            encodings.reserve(texts.len());
            for (index, text) in texts.iter().enumerate() {
                let member = match member_named(text, ENCODING_CONCRETES, |member| member.name()) {
                    Some(member) => *member,
                    None => {
                        return Err(AdmitSelectionsErrorReturn::Encodings {
                            index,
                            text: text.clone(),
                        });
                    }
                };
                match admit_encoding_selection(
                    &AdmitEncodingSelectionDeps,
                    AdmitEncodingSelectionParams { concrete: member },
                    empty_object(),
                ) {
                    Ok(success) => encodings.push(AdmittedEncoding {
                        concrete: success.selection,
                    }),
                    Err(_) => {
                        return Err(AdmitSelectionsErrorReturn::Encodings {
                            index,
                            text: text.clone(),
                        });
                    }
                }
            }
        }
        None => {
            encodings.reserve(ENCODING_CONCRETES.len());
            for member in ENCODING_CONCRETES {
                match admit_encoding_selection(
                    &AdmitEncodingSelectionDeps,
                    AdmitEncodingSelectionParams { concrete: *member },
                    empty_object(),
                ) {
                    Ok(success) => encodings.push(AdmittedEncoding {
                        concrete: success.selection,
                    }),
                    Err(_) => {
                        return Err(AdmitSelectionsErrorReturn::Encodings {
                            index: 0,
                            text: member.name().to_string(),
                        });
                    }
                }
            }
        }
    }

    Ok(AdmitSelectionsSuccessReturn {
        admitted: AdmittedSelections {
            random_source,
            hash_to_scalar,
            chain,
            chain_forms,
            kem,
            key_agreement,
            delivery_proof,
            verifier,
            pairing_concretes,
            target_group_encodings,
            encodings,
        },
    })
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

fn member_named<'a, M>(
    text: &str,
    members: &'a [M],
    name_of: impl Fn(&M) -> &'static str,
) -> Option<&'a M> {
    members.iter().find(|member| name_of(member) == text)
}
