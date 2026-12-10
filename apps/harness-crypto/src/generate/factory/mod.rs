#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use chain_forms::{
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use core::num::NonZeroU32;
use encoding::{
    IEncoderAdapter, LookupEncodingDeclarationDeps, LookupEncodingDeclarationParams,
    LookupEncodingDeclarationPayload, lookup_encoding_declaration,
};
use envelope::{
    IKeyAgreementAdapter, LookupEnvelopeDeclarationDeps, LookupEnvelopeDeclarationParams,
    LookupEnvelopeDeclarationPayload, lookup_envelope_declaration,
};
use hash_to_scalar::IHashToScalarAdapter;
use kem::{
    ICredentialKemAdapter, LookupKemDeclarationDeps, LookupKemDeclarationParams,
    LookupKemDeclarationPayload, lookup_kem_declaration,
};
use pairing::{
    IPairingArithmetic, IPairingReference, LookupPairingDeclarationDeps,
    LookupPairingDeclarationParams, LookupPairingDeclarationPayload, lookup_pairing_declaration,
};
use proof::{
    IDeliveryProofAdapter, LookupProofDeclarationDeps, LookupProofDeclarationParams,
    LookupProofDeclarationPayload, lookup_proof_declaration,
};
use random::IRandomSourceAdapter;

use super::admit_generate_composition::provides::{
    AdmitGenerateCompositionDeps, AdmitGenerateCompositionParams, AdmitGenerateCompositionPayload,
    admit_generate_composition,
};
use super::lookup_generate_declaration::provides::{
    LookupGenerateDeclarationDeps, LookupGenerateDeclarationParams,
    LookupGenerateDeclarationPayload, lookup_generate_declaration,
};
use super::solidity::provides::{
    SolidityGenerate, SolidityGenerateConstructorParams, challenge_vectors, constants,
    group_vectors, mapping_vectors, possession_vectors, proof_vectors, rejection_vectors, render,
};
use interface::{
    ConsumeGenerateParams, ConsumeGeneratePayload, CreateGenerateAdapter,
    CreateGenerateAdapterPayload, CreateGenerateDeps, CreateGenerateErrorReturn,
    CreateGenerateParams, CreateGeneratePayload, CreateGenerateReturn, CreateGenerateSuccessReturn,
    GenerateConcrete, GenerateSelection, ICreateGenerateAdapter, IGenerateConsumer, MsmTermCount,
    MsmTermCountConstructorParams, MsmTermCountTryNewErrorReturn, MsmTermCountTryNewReturn,
    VectorCount, VectorCountConstructorParams, VectorCountTryNewErrorReturn,
    VectorCountTryNewReturn, VectorKindQuantity, VectorKindSettings, VectorKindSize,
    VectorKindSizing,
};
#[cfg(any(test, feature = "mocks"))]
use mock::{MockIGenerateAdapter, MockIGenerateAdapterConstructorParams};

impl VectorCount {
    pub fn try_new(params: VectorCountConstructorParams) -> VectorCountTryNewReturn {
        match NonZeroU32::new(params.count) {
            Some(count) => Ok(VectorCount { count }),
            None => Err(VectorCountTryNewErrorReturn::Zero),
        }
    }

    pub fn get(&self) -> u32 {
        self.count.get()
    }
}

impl MsmTermCount {
    pub fn try_new(params: MsmTermCountConstructorParams) -> MsmTermCountTryNewReturn {
        match NonZeroU32::new(params.count) {
            Some(count) => Ok(MsmTermCount { count }),
            None => Err(MsmTermCountTryNewErrorReturn::Zero),
        }
    }

    pub fn get(&self) -> u32 {
        self.count.get()
    }
}

pub fn create_generate<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    C: IGenerateConsumer<D::Forms>,
>(
    deps: &CreateGenerateDeps<'a, P, E, K, A, D, C>,
    params: CreateGenerateParams,
    _payload: CreateGeneratePayload,
) -> CreateGenerateReturn<C::Output> {
    let member = match &params.concrete {
        GenerateSelection::Solidity { .. } => GenerateConcrete::Solidity,
        #[cfg(any(test, feature = "mocks"))]
        GenerateSelection::Mock(..) => GenerateConcrete::Mock,
    };
    let Ok(chain_forms_lookup) = (deps.lookup_chain_forms_declaration)(
        &LookupChainFormsDeclarationDeps,
        LookupChainFormsDeclarationParams {
            concrete: deps.chain_forms_concrete,
        },
        LookupChainFormsDeclarationPayload,
    );
    let chain_forms_declaration = chain_forms_lookup.declaration;
    let Ok(encoding_lookup) = (deps.lookup_encoding_declaration)(
        &LookupEncodingDeclarationDeps,
        LookupEncodingDeclarationParams {
            concrete: deps.encoding_concrete,
        },
        LookupEncodingDeclarationPayload,
    );
    let encoding_declaration = encoding_lookup.declaration;
    if let Err(error) = (deps.admit_generate_composition)(
        &deps.admit_generate_composition_deps,
        AdmitGenerateCompositionParams { identifier: member },
        AdmitGenerateCompositionPayload {
            chain_forms: &chain_forms_declaration,
            encoder: &encoding_declaration,
        },
    ) {
        return Err(CreateGenerateErrorReturn::Composition(error));
    }
    let Ok(generate_lookup) = (deps.lookup_generate_declaration)(
        &LookupGenerateDeclarationDeps,
        LookupGenerateDeclarationParams { identifier: member },
        LookupGenerateDeclarationPayload,
    );
    let declaration = generate_lookup.declaration;
    let Ok(pairing_lookup) = (deps.lookup_pairing_declaration)(
        &LookupPairingDeclarationDeps,
        LookupPairingDeclarationParams {
            concrete: deps.pairing_concrete,
        },
        LookupPairingDeclarationPayload,
    );
    let pairing_declaration = pairing_lookup.declaration;
    let Ok(kem_lookup) = (deps.lookup_kem_declaration)(
        &LookupKemDeclarationDeps,
        LookupKemDeclarationParams {
            concrete: deps.kem_concrete,
        },
        LookupKemDeclarationPayload,
    );
    let kem_declaration = kem_lookup.declaration;
    let Ok(key_agreement_lookup) = (deps.lookup_envelope_declaration)(
        &LookupEnvelopeDeclarationDeps,
        LookupEnvelopeDeclarationParams {
            concrete: deps.key_agreement_concrete,
        },
        LookupEnvelopeDeclarationPayload,
    );
    let key_agreement_declaration = key_agreement_lookup.declaration;
    let Ok(proof_lookup) = (deps.lookup_proof_declaration)(
        &LookupProofDeclarationDeps,
        LookupProofDeclarationParams {
            identifier: deps.delivery_proof_concrete,
        },
        LookupProofDeclarationPayload,
    );
    let proof_declaration = proof_lookup.declaration;
    let mut admitted = Vec::with_capacity(declaration.kinds.len());
    for (index, entry) in params.kinds.iter().enumerate() {
        let Some(declared) = declaration
            .kinds
            .iter()
            .find(|declared| declared.kind == entry.kind)
        else {
            return Err(CreateGenerateErrorReturn::UndeclaredKind { kind: entry.kind });
        };
        if params.kinds[..index]
            .iter()
            .any(|earlier| earlier.kind == entry.kind)
        {
            return Err(CreateGenerateErrorReturn::DuplicateKind { kind: entry.kind });
        }
        let size = match declared.sizing {
            VectorKindSizing::Drawn => {
                let Some(count) = entry.quantities.count else {
                    return Err(CreateGenerateErrorReturn::MissingQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::Count,
                    });
                };
                if entry.quantities.terms.is_some() {
                    return Err(CreateGenerateErrorReturn::UnexpectedQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::Terms,
                    });
                }
                if entry.quantities.message_length.is_some() {
                    return Err(CreateGenerateErrorReturn::UnexpectedQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::MessageLength,
                    });
                }
                VectorKindSize::Drawn { count }
            }
            VectorKindSizing::DrawnTerms => {
                let Some(count) = entry.quantities.count else {
                    return Err(CreateGenerateErrorReturn::MissingQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::Count,
                    });
                };
                let Some(terms) = entry.quantities.terms else {
                    return Err(CreateGenerateErrorReturn::MissingQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::Terms,
                    });
                };
                if entry.quantities.message_length.is_some() {
                    return Err(CreateGenerateErrorReturn::UnexpectedQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::MessageLength,
                    });
                }
                VectorKindSize::DrawnTerms { count, terms }
            }
            VectorKindSizing::DrawnMessages => {
                let Some(count) = entry.quantities.count else {
                    return Err(CreateGenerateErrorReturn::MissingQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::Count,
                    });
                };
                if entry.quantities.terms.is_some() {
                    return Err(CreateGenerateErrorReturn::UnexpectedQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::Terms,
                    });
                }
                let Some(message_length) = entry.quantities.message_length else {
                    return Err(CreateGenerateErrorReturn::MissingQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::MessageLength,
                    });
                };
                VectorKindSize::DrawnMessages {
                    count,
                    message_length,
                }
            }
            VectorKindSizing::Enumerated | VectorKindSizing::OverConfiguredInputs => {
                if entry.quantities.count.is_some() {
                    return Err(CreateGenerateErrorReturn::UnexpectedQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::Count,
                    });
                }
                if entry.quantities.terms.is_some() {
                    return Err(CreateGenerateErrorReturn::UnexpectedQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::Terms,
                    });
                }
                if entry.quantities.message_length.is_some() {
                    return Err(CreateGenerateErrorReturn::UnexpectedQuantity {
                        kind: entry.kind,
                        quantity: VectorKindQuantity::MessageLength,
                    });
                }
                if declared.sizing == VectorKindSizing::Enumerated {
                    VectorKindSize::Enumerated
                } else {
                    VectorKindSize::OverConfiguredInputs
                }
            }
        };
        admitted.push(VectorKindSettings {
            kind: entry.kind,
            size,
        });
    }
    let mut sizes = Vec::with_capacity(declaration.kinds.len());
    for declared in declaration.kinds {
        let Some(settings) = admitted
            .iter()
            .find(|settings| settings.kind == declared.kind)
        else {
            return Err(CreateGenerateErrorReturn::MissingKind {
                kind: declared.kind,
            });
        };
        sizes.push(*settings);
    }
    let output = match params.concrete {
        GenerateSelection::Solidity { settings } => {
            let Ok(adapter) = SolidityGenerate::try_new(SolidityGenerateConstructorParams {
                pairing: deps.pairing,
                hash_to_scalar: deps.hash_to_scalar,
                encoder: deps.encoder,
                random: deps.random,
                kem: deps.kem,
                key_agreement: deps.key_agreement,
                delivery_proof: deps.delivery_proof,
                render,
                constants: constants::<P, E, D::Forms>,
                group_vectors,
                rejection_vectors,
                mapping_vectors,
                possession_vectors,
                challenge_vectors,
                proof_vectors,
                declaration,
                pairing_declaration,
                encoding_declaration,
                chain_forms_declaration,
                kem_declaration,
                key_agreement_declaration,
                proof_declaration,
                statement_version: params.statement_version,
                settings: *settings,
                sizes,
            });
            deps.consumer.consume_generate(
                ConsumeGenerateParams,
                ConsumeGeneratePayload {
                    adapter,
                    declaration,
                },
            )
        }
        #[cfg(any(test, feature = "mocks"))]
        GenerateSelection::Mock(failure_mode) => {
            let Ok(adapter) =
                MockIGenerateAdapter::<D::Forms>::try_new(MockIGenerateAdapterConstructorParams {
                    failure_mode,
                });
            deps.consumer.consume_generate(
                ConsumeGenerateParams,
                ConsumeGeneratePayload {
                    adapter,
                    declaration,
                },
            )
        }
    };
    Ok(CreateGenerateSuccessReturn { output })
}

impl ICreateGenerateAdapter for CreateGenerateAdapter {
    fn create_generate_adapter<P, H, E, R, K, A, D, C>(
        &self,
        params: CreateGenerateParams,
        payload: CreateGenerateAdapterPayload<'_, P, H, E, R, K, A, D, C>,
    ) -> CreateGenerateReturn<C::Output>
    where
        P: IPairingArithmetic + IPairingReference,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter,
        R: IRandomSourceAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P>,
        C: IGenerateConsumer<D::Forms>,
    {
        create_generate(
            &CreateGenerateDeps {
                pairing: payload.pairing,
                pairing_concrete: payload.pairing_concrete,
                hash_to_scalar: payload.hash_to_scalar,
                encoder: payload.encoder,
                encoding_concrete: payload.encoding_concrete,
                random: payload.random,
                kem: payload.kem,
                kem_concrete: payload.kem_concrete,
                key_agreement: payload.key_agreement,
                key_agreement_concrete: payload.key_agreement_concrete,
                delivery_proof: payload.delivery_proof,
                delivery_proof_concrete: payload.delivery_proof_concrete,
                chain_forms_concrete: payload.chain_forms_concrete,
                lookup_generate_declaration,
                lookup_pairing_declaration,
                lookup_encoding_declaration,
                lookup_chain_forms_declaration,
                lookup_kem_declaration,
                lookup_envelope_declaration,
                lookup_proof_declaration,
                admit_generate_composition,
                admit_generate_composition_deps: AdmitGenerateCompositionDeps {
                    lookup_generate_declaration,
                },
                consumer: payload.consumer,
            },
            params,
            CreateGeneratePayload,
        )
    }
}
