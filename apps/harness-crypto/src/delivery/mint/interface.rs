use chain_forms::IChainForms;
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn};
use domain::Secret;
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams};
#[cfg(any(test, feature = "mocks"))]
use envelope::{CreateKeyAgreementErrorReturn, CreateKeyAgreementParams, KeyAgreementDeclaration};
use envelope::{
    EnvelopeCoins, GenerateKeysErrorReturn, IKeyAgreementAdapter,
    PublicKeysFromComponentsErrorReturn, WrapToErrorReturn,
};
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(any(test, feature = "mocks"))]
use hashing::Root;
#[cfg(any(test, feature = "mocks"))]
use kem::{CreateKemErrorReturn, CreateKemParams, KemDeclaration};
use kem::{
    DeriveIdentityErrorReturn, ICredentialKemAdapter, IssueErrorReturn, KemIdentity,
    MasterScalarComponents, SetupErrorReturn, SetupScope,
};
use pairing::IPairingAdapter;
#[cfg(any(test, feature = "mocks"))]
use pairing::{
    CreatePairingErrorReturn, CreatePairingParams, IPairingArithmetic, IPairingReference,
    PairingDeclaration,
};
use proof::{
    AlgebraicMintStatement, DeliveryContext, IDeliveryProofAdapter, MintPurpose,
    ProveMintErrorReturn,
};
#[cfg(any(test, feature = "mocks"))]
use proof::{CreateDeliveryProofErrorReturn, CreateDeliveryProofParams, DeliveryProofDeclaration};
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};
use random::{FillBytesErrorReturn, IRandomSourceAdapter};

#[derive(Clone, Copy)]
pub struct AdmittedKemIdentity<'a> {
    pub setup_scope: SetupScope<'a>,
    pub identity: KemIdentity<'a>,
}

pub struct DeliveryHolder<A: IKeyAgreementAdapter> {
    pub key_pair: A::KeyPair,
    pub public_keys: A::PublicKeys,
    pub envelope: A::Envelope,
}

pub struct MintWitnesses<P: IPairingAdapter> {
    pub master_scalar: MasterScalarComponents<P::Scalar>,
    pub credential_randomness: Secret<P::Scalar>,
    pub coins: EnvelopeCoins<P::Scalar>,
}

pub struct MintDelivery<
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
> {
    pub statement: AlgebraicMintStatement<D::Forms, P::G1, P::G2>,
    pub proof: D::Proof,
    pub parameter_set: K::ParameterSet,
    pub identity_element: K::IdentityElement,
    pub credential: K::Credential,
    pub witnesses: MintWitnesses<P>,
    pub recipient: DeliveryHolder<A>,
    pub draws: Vec<u8>,
}

pub struct MintDeps<
    'a,
    K: ICredentialKemAdapter,
    A: IKeyAgreementAdapter<Pairing = K::Pairing>,
    D: IDeliveryProofAdapter<Pairing = K::Pairing>,
> {
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub random: &'a dyn IRandomSourceAdapter,
}

pub struct MintParams;

pub struct MintPayload<'a, F: IChainForms> {
    pub context: &'a DeliveryContext<F, MintPurpose>,
    pub identity: AdmittedKemIdentity<'a>,
}

pub struct MintSuccessReturn<
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
> {
    pub delivery: MintDelivery<P, K, A, D>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MintErrorReturn {
    RandomSource(FillBytesErrorReturn),
    KemSetup(SetupErrorReturn),
    KemDerivation(DeriveIdentityErrorReturn),
    KemIssuance(IssueErrorReturn),
    KeyAgreementKeys(GenerateKeysErrorReturn),
    KeyAgreementPublicKeys(PublicKeysFromComponentsErrorReturn),
    KeyAgreementEnvelope(WrapToErrorReturn),
    DeliveryProof(ProveMintErrorReturn),
}

pub type MintReturn<P, K, A, D> = Result<MintSuccessReturn<P, K, A, D>, MintErrorReturn>;

pub type MintFn<'a, P, K, A, D> = fn(
    &MintDeps<'a, K, A, D>,
    MintParams,
    MintPayload<'_, <D as IDeliveryProofAdapter>::Forms>,
) -> MintReturn<P, K, A, D>;

pub struct MintAdapterPayload<
    'a,
    K: ICredentialKemAdapter,
    A: IKeyAgreementAdapter<Pairing = K::Pairing>,
    D: IDeliveryProofAdapter<Pairing = K::Pairing>,
    R: IRandomSourceAdapter,
> {
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub random: &'a R,
    pub context: &'a DeliveryContext<D::Forms, MintPurpose>,
    pub identity: AdmittedKemIdentity<'a>,
}

pub trait IMintAdapter {
    fn mint_delivery<P, K, A, D, R>(
        &self,
        params: MintParams,
        payload: MintAdapterPayload<'_, K, A, D, R>,
    ) -> MintReturn<P, K, A, D>
    where
        P: IPairingAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P>,
        R: IRandomSourceAdapter;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIMintAdapterFailureMode {
    NoFailure,
    RandomSourceRefused,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeMintCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeMintCasePayload<'a, P, K, A, D, R> {
    pub pairing: &'a P,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub random: &'a R,
    pub identity: AdmittedKemIdentity<'a>,
    pub pairing_declaration: PairingDeclaration,
    pub kem_declaration: KemDeclaration,
    pub envelope_declaration: KeyAgreementDeclaration,
    pub proof_declaration: DeliveryProofDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub trait IMintCaseConsumer {
    type Output;

    fn consume_mint_case<P, K, A, D, R>(
        &self,
        params: ConsumeMintCaseParams,
        payload: ConsumeMintCasePayload<'_, P, K, A, D, R>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P>,
        R: IRandomSourceAdapter;
}

#[cfg(any(test, feature = "mocks"))]
pub struct MintCaseDeps<C: IMintCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct MintCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: MintChainFormsCaseParams,
    pub kem: CreateKemParams,
    pub key_agreement: CreateKeyAgreementParams,
    pub delivery_proof: CreateDeliveryProofParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct MintCasePayload<'a> {
    pub canonical: &'a [u8],
    pub root: &'a Root,
}

#[cfg(any(test, feature = "mocks"))]
pub struct MintCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum MintCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Kem(CreateKemErrorReturn),
    KeyAgreement(CreateKeyAgreementErrorReturn),
    DeliveryProof(CreateDeliveryProofErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type MintCaseReturn<O> = Result<MintCaseSuccessReturn<O>, MintCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunMintCaseFn<C> = fn(
    &MintCaseDeps<C>,
    MintCaseParams,
    MintCasePayload<'_>,
) -> MintCaseReturn<<C as IMintCaseConsumer>::Output>;
