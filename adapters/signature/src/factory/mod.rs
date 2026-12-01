#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_identifiers;

use crate::admit_signature_composition::provides::{
    AdmitSignatureCompositionParams, AdmitSignatureCompositionPayload,
    AdmitSignatureCompositionSuccessReturn,
};
use crate::ed25519::provides::{Ed25519Adapter, Ed25519AdapterConstructorParams};
use crate::ml_dsa_65::provides::{MlDsa65Adapter, MlDsa65AdapterConstructorParams};
use crate::secp256k1::provides::{Secp256k1Adapter, Secp256k1AdapterConstructorParams};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceDeps,
    CreateRandomSourcePayload, IRandomSourceAdapter, IRandomSourceConsumer, create_random_source,
};

use self::interface::{
    ConsumeSignatureParams, ConsumeSignaturePayload, CreateSignatureDeps,
    CreateSignatureErrorReturn, CreateSignatureParams, CreateSignaturePayload,
    CreateSignatureReturn, CreateSignatureSuccessReturn, ISignatureConsumer, SIGNATURE_CONCRETES,
    SIGNATURE_LAYERS, SIGNATURE_SCHEME_IDENTIFIERS, SignatureConcrete,
    SignatureConcreteConstructorParams, SignatureConcreteTryNewErrorReturn,
    SignatureConcreteTryNewReturn, SignatureDeclaration, SignatureLayer,
    SignatureLayerConstructorParams, SignatureLayerTryNewErrorReturn, SignatureLayerTryNewReturn,
    SignatureSchemeIdentifier, SignatureSchemeIdentifierConstructorParams,
    SignatureSchemeIdentifierTryNewErrorReturn, SignatureSchemeIdentifierTryNewReturn,
};
#[cfg(any(test, feature = "mocks"))]
use self::mock::{MockISignatureAdapter, MockISignatureAdapterConstructorParams};

struct MlDsa65RandomConsumer<'a, C: ISignatureConsumer> {
    deps: &'a CreateSignatureDeps<C>,
    declaration: SignatureDeclaration,
}

impl<C: ISignatureConsumer> IRandomSourceConsumer for MlDsa65RandomConsumer<'_, C> {
    type Output = CreateSignatureReturn<C::Output>;

    fn consume_random_source<K: IRandomSourceAdapter>(
        &self,
        _params: ConsumeRandomSourceParams,
        payload: ConsumeRandomSourcePayload<K>,
    ) -> Self::Output {
        let Ok(adapter) = MlDsa65Adapter::try_new(MlDsa65AdapterConstructorParams {
            random_source: &payload.source,
        });
        Ok(CreateSignatureSuccessReturn {
            output: self.deps.consumer.consume_signature(
                ConsumeSignatureParams,
                ConsumeSignaturePayload {
                    adapter,
                    declaration: self.declaration,
                },
            ),
        })
    }
}

pub fn create_signature<C: ISignatureConsumer>(
    deps: &CreateSignatureDeps<C>,
    params: CreateSignatureParams,
    _payload: CreateSignaturePayload,
) -> CreateSignatureReturn<C::Output> {
    let AdmitSignatureCompositionSuccessReturn {
        selection: admitted,
        declaration,
    } = match (deps.admit_signature_composition)(
        &deps.admit_signature_composition_deps,
        AdmitSignatureCompositionParams {
            selection: params.concrete,
            scheme: params.scheme,
            layer: params.layer,
            public_key_length: params.public_key_length,
            signature_length: params.signature_length,
            recovery_supported: params.recovery_supported,
        },
        AdmitSignatureCompositionPayload,
    ) {
        Ok(success) => success,
        Err(error) => return Err(CreateSignatureErrorReturn::Composition(error)),
    };
    match admitted {
        SignatureConcrete::Ed25519 => {
            let Ok(adapter) = Ed25519Adapter::try_new(Ed25519AdapterConstructorParams);
            Ok(CreateSignatureSuccessReturn {
                output: deps.consumer.consume_signature(
                    ConsumeSignatureParams,
                    ConsumeSignaturePayload {
                        adapter,
                        declaration,
                    },
                ),
            })
        }
        SignatureConcrete::Secp256k1 => {
            let Ok(adapter) = Secp256k1Adapter::try_new(Secp256k1AdapterConstructorParams);
            Ok(CreateSignatureSuccessReturn {
                output: deps.consumer.consume_signature(
                    ConsumeSignatureParams,
                    ConsumeSignaturePayload {
                        adapter,
                        declaration,
                    },
                ),
            })
        }
        SignatureConcrete::MlDsa65 => {
            match create_random_source(
                &CreateRandomSourceDeps {
                    consumer: MlDsa65RandomConsumer { deps, declaration },
                },
                params.random_source,
                CreateRandomSourcePayload,
            ) {
                Ok(success) => success.output,
                Err(error) => Err(CreateSignatureErrorReturn::RandomSource(error)),
            }
        }
        #[cfg(any(test, feature = "mocks"))]
        SignatureConcrete::Mock => {
            let Ok(adapter) =
                MockISignatureAdapter::try_new(MockISignatureAdapterConstructorParams);
            Ok(CreateSignatureSuccessReturn {
                output: deps.consumer.consume_signature(
                    ConsumeSignatureParams,
                    ConsumeSignaturePayload {
                        adapter,
                        declaration,
                    },
                ),
            })
        }
    }
}

impl SignatureConcrete {
    pub const fn name(self) -> &'static str {
        match self {
            SignatureConcrete::Ed25519 => "ed25519",
            SignatureConcrete::Secp256k1 => "secp256k1",
            SignatureConcrete::MlDsa65 => "ml_dsa_65",
            #[cfg(any(test, feature = "mocks"))]
            SignatureConcrete::Mock => "mock",
        }
    }

    pub fn try_new(params: SignatureConcreteConstructorParams) -> SignatureConcreteTryNewReturn {
        for member in SIGNATURE_CONCRETES {
            if member.name() == params.text {
                return Ok(*member);
            }
        }
        Err(SignatureConcreteTryNewErrorReturn::Unknown { text: params.text })
    }
}

impl SignatureSchemeIdentifier {
    pub const fn name(self) -> &'static str {
        match self {
            SignatureSchemeIdentifier::Ed25519 => "ed25519",
            SignatureSchemeIdentifier::Secp256k1 => "secp256k1",
            SignatureSchemeIdentifier::MlDsa65 => "ml_dsa_65",
        }
    }

    pub const fn wire_code(self) -> u8 {
        match self {
            SignatureSchemeIdentifier::Ed25519 => 1,
            SignatureSchemeIdentifier::Secp256k1 => 2,
            SignatureSchemeIdentifier::MlDsa65 => 3,
        }
    }

    pub fn try_new(
        params: SignatureSchemeIdentifierConstructorParams,
    ) -> SignatureSchemeIdentifierTryNewReturn {
        for member in SIGNATURE_SCHEME_IDENTIFIERS {
            if member.name() == params.text {
                return Ok(*member);
            }
        }
        Err(SignatureSchemeIdentifierTryNewErrorReturn::Unknown { text: params.text })
    }
}

impl SignatureLayer {
    pub const fn name(self) -> &'static str {
        match self {
            SignatureLayer::Handshake => "handshake",
            SignatureLayer::ContentSigning => "content_signing",
            SignatureLayer::Chain => "chain",
        }
    }

    pub fn try_new(params: SignatureLayerConstructorParams) -> SignatureLayerTryNewReturn {
        for member in SIGNATURE_LAYERS {
            if member.name() == params.text {
                return Ok(*member);
            }
        }
        Err(SignatureLayerTryNewErrorReturn::Unknown { text: params.text })
    }
}
