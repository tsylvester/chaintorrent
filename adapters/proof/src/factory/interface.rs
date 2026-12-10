use chain_forms::IChainForms;
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn};
use core::convert::Infallible;
use domain::{ParameterSetIdentifier, Secret, SuiteIdentifier};
use encoding::IEncoderAdapter;
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams};
#[cfg(any(test, feature = "mocks"))]
use envelope::{CreateKeyAgreementErrorReturn, CreateKeyAgreementParams, IKeyAgreementAdapter};
use envelope::{
    EnvelopeAlgebra, EnvelopeCoins, EnvelopeComponents, KeyAgreementDeclaration, KeyPairComponents,
    PublicKeysComponents,
};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
use hashing::Root;
use kem::MasterScalarComponents;
#[cfg(any(test, feature = "mocks"))]
use kem::{CreateKemErrorReturn, CreateKemParams, ICredentialKemAdapter};
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingAdapter, IPairingArithmetic, PairingDeclaration, VerifierGroupArithmetic};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};
use zeroize::Zeroize;

use crate::admit_proof_composition::provides::{
    AdmitProofCompositionDeps, AdmitProofCompositionErrorReturn, AdmitProofCompositionFn,
};
use crate::lookup_proof_declaration::provides::LookupProofDeclarationFn;
use crate::mint_statement::provides::{DeliveryRelation, MintPurpose, TransferPurpose};
use crate::schnorr_fs::provides::{
    SchnorrFsDeliveryProofTryNewErrorReturn, SchnorrFsProveMintErrorReturn,
    SchnorrFsProveTransferErrorReturn, SchnorrFsVerifyErrorReturn,
};

pub const DELIVERY_PROOF_INTERFACE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryProofDeclaration {
    pub concrete: DeliveryProofConcrete,
    pub algebras: &'static [EnvelopeAlgebra],
    pub verifier_forms: &'static [VerifierGroupArithmetic],
    pub statement_versions: &'static [DeliveryStatementVersionIdentifier],
    pub challenge_tag: &'static [u8],
    pub weight_tag: &'static [u8],
    pub adapter_version: u32,
    pub interface_version: u32,
}

pub struct DeliveryContext<F: IChainForms, Purpose> {
    pub suite_identifier: SuiteIdentifier,
    pub chain: F::ChainIdentifier,
    pub entitlement_contract: F::Identity,
    pub asset_root: Root,
    pub parameter_set_identifier: ParameterSetIdentifier,
    pub source_entitlement: F::Entitlement,
    pub target_entitlement: F::Entitlement,
    pub old_interval: F::Interval,
    pub new_interval: F::Interval,
    pub purpose: Purpose,
    pub seller: F::Identity,
    pub buyer: F::Identity,
    pub expiry: u64,
}

impl<F: IChainForms, Purpose: Clone> Clone for DeliveryContext<F, Purpose> {
    fn clone(&self) -> Self {
        DeliveryContext {
            suite_identifier: self.suite_identifier.clone(),
            chain: self.chain.clone(),
            entitlement_contract: self.entitlement_contract.clone(),
            asset_root: self.asset_root,
            parameter_set_identifier: self.parameter_set_identifier.clone(),
            source_entitlement: self.source_entitlement.clone(),
            target_entitlement: self.target_entitlement.clone(),
            old_interval: self.old_interval.clone(),
            new_interval: self.new_interval.clone(),
            purpose: self.purpose.clone(),
            seller: self.seller.clone(),
            buyer: self.buyer.clone(),
            expiry: self.expiry,
        }
    }
}

pub struct AlgebraicMintStatement<F: IChainForms, G1, G2> {
    pub context: DeliveryContext<F, MintPurpose>,
    pub hpub: G2,
    pub identity_element: G1,
    pub buyer_keys: PublicKeysComponents<G1, G2>,
    pub envelope: EnvelopeComponents<G1, G2>,
}

pub struct AlgebraicTransferStatement<F: IChainForms, G1, G2> {
    pub context: DeliveryContext<F, TransferPurpose>,
    pub identity_element: G1,
    pub seller_keys: PublicKeysComponents<G1, G2>,
    pub buyer_keys: PublicKeysComponents<G1, G2>,
    pub old_envelope: EnvelopeComponents<G1, G2>,
    pub new_envelope: EnvelopeComponents<G1, G2>,
}

pub enum AlgebraicStatement<'a, F: IChainForms, G1, G2> {
    Mint(&'a AlgebraicMintStatement<F, G1, G2>),
    Transfer(&'a AlgebraicTransferStatement<F, G1, G2>),
}

pub struct MintResponses<S> {
    pub alpha: S,
    pub r: S,
    pub rho: S,
    pub sigma: S,
}

pub struct TransferResponses<S> {
    pub x: S,
    pub y: S,
    pub s: S,
    pub rho: S,
    pub sigma: S,
}

pub struct MintSecondGroupFirstMessages<G2> {
    pub hpub: G2,
    pub d1: G2,
    pub d2: G2,
}

pub struct TransferSecondGroupFirstMessages<G2> {
    pub pk2: G2,
    pub d1: G2,
    pub d2: G2,
}

pub enum DeliveryProofComponents<S, G2> {
    MintBothGroups {
        challenge: S,
        responses: MintResponses<S>,
    },
    MintFirstGroupOnly {
        challenge: S,
        responses: MintResponses<S>,
        first_messages: MintSecondGroupFirstMessages<G2>,
    },
    TransferBothGroups {
        challenge: S,
        responses: TransferResponses<S>,
    },
    TransferFirstGroupOnly {
        challenge: S,
        responses: TransferResponses<S>,
        first_messages: TransferSecondGroupFirstMessages<G2>,
    },
}

pub struct DeliveryProofWireComponents<S, G2> {
    pub relation: DeliveryRelation,
    pub verifier_form: VerifierGroupArithmetic,
    pub challenge: S,
    pub responses: Vec<S>,
    pub second_group_first_messages: Vec<G2>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeliveryProofShapeErrorReturn {
    ResponseCount { expected: usize, actual: usize },
    SecondGroupFirstMessageCount { expected: usize, actual: usize },
}

impl<S, G2> TryFrom<DeliveryProofWireComponents<S, G2>> for DeliveryProofComponents<S, G2> {
    type Error = DeliveryProofShapeErrorReturn;

    fn try_from(wire: DeliveryProofWireComponents<S, G2>) -> Result<Self, Self::Error> {
        match wire.relation {
            DeliveryRelation::Mint => {
                let [alpha, r, rho, sigma] = match <[S; 4]>::try_from(wire.responses) {
                    Ok(responses) => responses,
                    Err(responses) => {
                        return Err(DeliveryProofShapeErrorReturn::ResponseCount {
                            expected: 4,
                            actual: responses.len(),
                        });
                    }
                };
                match wire.verifier_form {
                    VerifierGroupArithmetic::BothGroups => {
                        if !wire.second_group_first_messages.is_empty() {
                            return Err(
                                DeliveryProofShapeErrorReturn::SecondGroupFirstMessageCount {
                                    expected: 0,
                                    actual: wire.second_group_first_messages.len(),
                                },
                            );
                        }
                        Ok(DeliveryProofComponents::MintBothGroups {
                            challenge: wire.challenge,
                            responses: MintResponses {
                                alpha,
                                r,
                                rho,
                                sigma,
                            },
                        })
                    }
                    VerifierGroupArithmetic::FirstGroupOnly => {
                        let [hpub, d1, d2] =
                            match <[G2; 3]>::try_from(wire.second_group_first_messages) {
                                Ok(first_messages) => first_messages,
                                Err(first_messages) => {
                                    return Err(
                                    DeliveryProofShapeErrorReturn::SecondGroupFirstMessageCount {
                                        expected: 3,
                                        actual: first_messages.len(),
                                    },
                                );
                                }
                            };
                        Ok(DeliveryProofComponents::MintFirstGroupOnly {
                            challenge: wire.challenge,
                            responses: MintResponses {
                                alpha,
                                r,
                                rho,
                                sigma,
                            },
                            first_messages: MintSecondGroupFirstMessages { hpub, d1, d2 },
                        })
                    }
                }
            }
            DeliveryRelation::Transfer => {
                let [x, y, s, rho, sigma] = match <[S; 5]>::try_from(wire.responses) {
                    Ok(responses) => responses,
                    Err(responses) => {
                        return Err(DeliveryProofShapeErrorReturn::ResponseCount {
                            expected: 5,
                            actual: responses.len(),
                        });
                    }
                };
                match wire.verifier_form {
                    VerifierGroupArithmetic::BothGroups => {
                        if !wire.second_group_first_messages.is_empty() {
                            return Err(
                                DeliveryProofShapeErrorReturn::SecondGroupFirstMessageCount {
                                    expected: 0,
                                    actual: wire.second_group_first_messages.len(),
                                },
                            );
                        }
                        Ok(DeliveryProofComponents::TransferBothGroups {
                            challenge: wire.challenge,
                            responses: TransferResponses {
                                x,
                                y,
                                s,
                                rho,
                                sigma,
                            },
                        })
                    }
                    VerifierGroupArithmetic::FirstGroupOnly => {
                        let [pk2, d1, d2] =
                            match <[G2; 3]>::try_from(wire.second_group_first_messages) {
                                Ok(first_messages) => first_messages,
                                Err(first_messages) => {
                                    return Err(
                                    DeliveryProofShapeErrorReturn::SecondGroupFirstMessageCount {
                                        expected: 3,
                                        actual: first_messages.len(),
                                    },
                                );
                                }
                            };
                        Ok(DeliveryProofComponents::TransferFirstGroupOnly {
                            challenge: wire.challenge,
                            responses: TransferResponses {
                                x,
                                y,
                                s,
                                rho,
                                sigma,
                            },
                            first_messages: TransferSecondGroupFirstMessages { pk2, d1, d2 },
                        })
                    }
                }
            }
        }
    }
}

pub struct ProveMintParams;

pub struct ProveMintPayload<'a, F: IChainForms, S: Zeroize, G1, G2> {
    pub master_scalar: MasterScalarComponents<S>,
    pub credential_randomness: Secret<S>,
    pub coins: EnvelopeCoins<S>,
    pub statement: &'a AlgebraicMintStatement<F, G1, G2>,
}

pub struct ProveMintSuccessReturn<PR> {
    pub proof: PR,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProveMintErrorReturn {
    SchnorrFs(SchnorrFsProveMintErrorReturn),
    #[cfg(any(test, feature = "mocks"))]
    Mock(MockIDeliveryProofAdapterProveMintErrorReturn),
}

pub type ProveMintReturn<PR> = Result<ProveMintSuccessReturn<PR>, ProveMintErrorReturn>;

pub struct ProveTransferParams;

pub struct ProveTransferPayload<'a, F: IChainForms, S: Zeroize, G1, G2> {
    pub seller_secrets: KeyPairComponents<S>,
    pub offset: Secret<S>,
    pub coins: EnvelopeCoins<S>,
    pub statement: &'a AlgebraicTransferStatement<F, G1, G2>,
}

pub struct ProveTransferSuccessReturn<PR> {
    pub proof: PR,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProveTransferErrorReturn {
    SchnorrFs(SchnorrFsProveTransferErrorReturn),
    #[cfg(any(test, feature = "mocks"))]
    Mock(MockIDeliveryProofAdapterProveTransferErrorReturn),
}

pub type ProveTransferReturn<PR> = Result<ProveTransferSuccessReturn<PR>, ProveTransferErrorReturn>;

pub struct VerifyParams;

pub struct VerifyPayload<'a, F: IChainForms, G1, G2, PR> {
    pub statement: AlgebraicStatement<'a, F, G1, G2>,
    pub proof: &'a PR,
}

pub struct VerifySuccessReturn {
    pub is_valid: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyErrorReturn {
    SchnorrFs(SchnorrFsVerifyErrorReturn),
}

pub type VerifyReturn = Result<VerifySuccessReturn, VerifyErrorReturn>;

pub struct ProofComponentsParams;

pub struct ProofComponentsPayload<'a, PR> {
    pub proof: &'a PR,
}

pub struct ProofComponentsSuccessReturn<S, G2> {
    pub components: DeliveryProofComponents<S, G2>,
}

pub type ProofComponentsReturn<S, G2> = Result<ProofComponentsSuccessReturn<S, G2>, Infallible>;

pub struct ProofFromComponentsParams;

pub struct ProofFromComponentsPayload<S, G2> {
    pub components: DeliveryProofComponents<S, G2>,
}

pub struct ProofFromComponentsSuccessReturn<PR> {
    pub proof: PR,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProofFromComponentsErrorReturn {
    VerifierFormMismatch,
}

pub type ProofFromComponentsReturn<PR> =
    Result<ProofFromComponentsSuccessReturn<PR>, ProofFromComponentsErrorReturn>;

pub type AdapterProveMintPayload<'a, A> = ProveMintPayload<
    'a,
    <A as IDeliveryProofAdapter>::Forms,
    <<A as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::Scalar,
    <<A as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::G1,
    <<A as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::G2,
>;

pub type AdapterProveTransferPayload<'a, A> = ProveTransferPayload<
    'a,
    <A as IDeliveryProofAdapter>::Forms,
    <<A as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::Scalar,
    <<A as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::G1,
    <<A as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::G2,
>;

pub type AdapterVerifyPayload<'a, A> = VerifyPayload<
    'a,
    <A as IDeliveryProofAdapter>::Forms,
    <<A as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::G1,
    <<A as IDeliveryProofAdapter>::Pairing as IPairingAdapter>::G2,
    <A as IDeliveryProofAdapter>::Proof,
>;

pub trait IDeliveryProofAdapter {
    type Pairing: IPairingAdapter;
    type Forms: IChainForms;
    type Proof;

    fn prove_mint(
        &self,
        params: ProveMintParams,
        payload: AdapterProveMintPayload<'_, Self>,
    ) -> ProveMintReturn<Self::Proof>;

    fn prove_transfer(
        &self,
        params: ProveTransferParams,
        payload: AdapterProveTransferPayload<'_, Self>,
    ) -> ProveTransferReturn<Self::Proof>;

    fn verify(&self, params: VerifyParams, payload: AdapterVerifyPayload<'_, Self>)
    -> VerifyReturn;

    fn proof_components(
        &self,
        params: ProofComponentsParams,
        payload: ProofComponentsPayload<'_, Self::Proof>,
    ) -> ProofComponentsReturn<
        <Self::Pairing as IPairingAdapter>::Scalar,
        <Self::Pairing as IPairingAdapter>::G2,
    >;

    fn proof_from_components(
        &self,
        params: ProofFromComponentsParams,
        payload: ProofFromComponentsPayload<
            <Self::Pairing as IPairingAdapter>::Scalar,
            <Self::Pairing as IPairingAdapter>::G2,
        >,
    ) -> ProofFromComponentsReturn<Self::Proof>;
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIDeliveryProofAdapterFailureMode {
    NoFailure,
    NonceDrawRefused,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum MockIDeliveryProofAdapterProveMintErrorReturn {
    NonceDrawRefused,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum MockIDeliveryProofAdapterProveTransferErrorReturn {
    NonceDrawRefused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryProofConcrete {
    SchnorrFs,
    #[cfg(any(test, feature = "mocks"))]
    Mock(MockIDeliveryProofAdapterFailureMode),
}

impl DeliveryProofConcrete {
    pub const fn name(self) -> &'static str {
        match self {
            DeliveryProofConcrete::SchnorrFs => "schnorr_fs",
            #[cfg(any(test, feature = "mocks"))]
            DeliveryProofConcrete::Mock(_) => "mock",
        }
    }
}

pub const DELIVERY_PROOF_CONCRETES: &[DeliveryProofConcrete] = &[DeliveryProofConcrete::SchnorrFs];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryStatementVersionIdentifier {
    V1,
}

impl DeliveryStatementVersionIdentifier {
    pub const fn name(self) -> &'static str {
        match self {
            DeliveryStatementVersionIdentifier::V1 => "v1",
        }
    }

    pub const fn wire_code(self) -> u16 {
        match self {
            DeliveryStatementVersionIdentifier::V1 => 1,
        }
    }
}

pub const DELIVERY_STATEMENT_VERSION_IDENTIFIERS: &[DeliveryStatementVersionIdentifier] =
    &[DeliveryStatementVersionIdentifier::V1];

pub const DELIVERY_STATEMENT_VERSION_ONE: DeliveryStatementVersionIdentifier =
    DeliveryStatementVersionIdentifier::V1;

pub struct ConsumeDeliveryProofParams;

pub struct ConsumeDeliveryProofPayload<D: IDeliveryProofAdapter> {
    pub adapter: D,
    pub declaration: DeliveryProofDeclaration,
}

pub trait IDeliveryProofConsumer<P: IPairingAdapter, F: IChainForms> {
    type Output;

    fn consume_delivery_proof<D: IDeliveryProofAdapter<Pairing = P, Forms = F>>(
        &self,
        params: ConsumeDeliveryProofParams,
        payload: ConsumeDeliveryProofPayload<D>,
    ) -> Self::Output;
}

pub struct CreateDeliveryProofDeps<'a, P: IPairingArithmetic, E: IEncoderAdapter, C> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub lookup_proof_declaration: LookupProofDeclarationFn,
    pub admit_proof_composition: AdmitProofCompositionFn,
    pub admit_proof_composition_deps: AdmitProofCompositionDeps,
    pub consumer: C,
}

pub struct CreateDeliveryProofParams {
    pub concrete: DeliveryProofConcrete,
    pub statement_version: DeliveryStatementVersionIdentifier,
}

pub struct CreateDeliveryProofPayload {
    pub envelope_declaration: KeyAgreementDeclaration,
    pub pairing_declaration: PairingDeclaration,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CreateDeliveryProofSuccessReturn<O> {
    pub output: O,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CreateDeliveryProofErrorReturn {
    Composition(AdmitProofCompositionErrorReturn),
    SchnorrFs(SchnorrFsDeliveryProofTryNewErrorReturn),
}

pub type CreateDeliveryProofReturn<O> =
    Result<CreateDeliveryProofSuccessReturn<O>, CreateDeliveryProofErrorReturn>;

pub type CreateDeliveryProofFn<'a, P, E, F, C> =
    fn(
        &CreateDeliveryProofDeps<'a, P, E, C>,
        CreateDeliveryProofParams,
        CreateDeliveryProofPayload,
    ) -> CreateDeliveryProofReturn<<C as IDeliveryProofConsumer<P, F>>::Output>;

pub struct CreateDeliveryProofAdapterPayload<
    'a,
    P: IPairingArithmetic,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    F: IChainForms,
    C: IDeliveryProofConsumer<P, F>,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub random: &'a R,
    pub envelope_declaration: KeyAgreementDeclaration,
    pub pairing_declaration: PairingDeclaration,
    pub consumer: C,
    pub forms: core::marker::PhantomData<F>,
}

pub trait ICreateDeliveryProofAdapter {
    fn create_delivery_proof_adapter<P, H, E, R, F, C>(
        &self,
        params: CreateDeliveryProofParams,
        payload: CreateDeliveryProofAdapterPayload<'_, P, H, E, R, F, C>,
    ) -> CreateDeliveryProofReturn<C::Output>
    where
        P: IPairingArithmetic,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter,
        R: IRandomSourceAdapter,
        F: IChainForms,
        C: IDeliveryProofConsumer<P, F>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateDeliveryProofAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockICreateDeliveryProofAdapterFailureMode {
    NoFailure,
    Incompatible,
}

#[cfg(any(test, feature = "mocks"))]
pub trait ICreateDeliveryProofCaseConsumer {
    type Output;

    fn consume_create_delivery_proof_case<
        P: IPairingArithmetic,
        E: IEncoderAdapter,
        F: IChainForms,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
    >(
        &self,
        params: CreateDeliveryProofCaseConsumeParams,
        payload: CreateDeliveryProofCaseConsumePayload<'_, P, E, F, K, A>,
    ) -> Self::Output;
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateDeliveryProofCaseConsumeParams;

#[cfg(any(test, feature = "mocks"))]
pub struct CreateDeliveryProofCaseConsumePayload<
    'a,
    P: IPairingArithmetic,
    E: IEncoderAdapter,
    F: IChainForms,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub forms: &'a F,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub envelope_declaration: KeyAgreementDeclaration,
    pub pairing_declaration: PairingDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateDeliveryProofCaseDeps<C: ICreateDeliveryProofCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateDeliveryProofCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: CreateDeliveryProofChainFormsCaseParams,
    pub kem: CreateKemParams,
    pub key_agreement: CreateKeyAgreementParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateDeliveryProofChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateDeliveryProofCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct CreateDeliveryProofCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CreateDeliveryProofCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Kem(CreateKemErrorReturn),
    KeyAgreement(CreateKeyAgreementErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type CreateDeliveryProofCaseReturn<O> =
    Result<CreateDeliveryProofCaseSuccessReturn<O>, CreateDeliveryProofCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunCreateDeliveryProofCaseFn<C> =
    fn(
        &CreateDeliveryProofCaseDeps<C>,
        CreateDeliveryProofCaseParams,
        CreateDeliveryProofCasePayload,
    ) -> CreateDeliveryProofCaseReturn<<C as ICreateDeliveryProofCaseConsumer>::Output>;
