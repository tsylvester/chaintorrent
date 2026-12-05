use chain_forms::ChainFormsDeclaration;
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{
    ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn, IChainForms,
};
use core::convert::Infallible;
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use encoding::{EncodeErrorReturn, EncodingDeclaration, IEncoderAdapter};
#[cfg(any(test, feature = "mocks"))]
use envelope::{CreateKeyAgreementErrorReturn, CreateKeyAgreementParams};
use envelope::{IKeyAgreementAdapter, KeyAgreementDeclaration};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(any(test, feature = "mocks"))]
use hashing::Root;
#[cfg(any(test, feature = "mocks"))]
use kem::{CreateKemErrorReturn, CreateKemParams};
use kem::{ICredentialKemAdapter, KemDeclaration};
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingArithmetic, IPairingReference, PairingDeclaration};
#[cfg(any(test, feature = "mocks"))]
use proof::{CreateDeliveryProofErrorReturn, CreateDeliveryProofParams};
use proof::{DeliveryProofDeclaration, DeliveryStatementVersionIdentifier, IDeliveryProofAdapter};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};
use std::path::PathBuf;

use super::super::factory::provides::{GenerateDeclaration, VectorKind, VectorKindSettings};
use super::challenge_vectors::provides::{
    ChallengeVectorMemberNamesErrorReturn, ChallengeVectorsErrorReturn, ChallengeVectorsFn,
};
use super::constants::provides::{
    CellValuesMemberNamesErrorReturn, ConstantsErrorReturn, ConstantsFn,
};
use super::group_vectors::provides::{
    GroupVectorsErrorReturn, GroupVectorsFn, VectorRecordMemberNamesErrorReturn,
};
use super::mapping_vectors::provides::{
    MappingVectorMemberNamesErrorReturn, MappingVectorsErrorReturn, MappingVectorsFn,
};
use super::possession_vectors::provides::{
    PossessionVectorMemberNamesErrorReturn, PossessionVectorsErrorReturn, PossessionVectorsFn,
};
use super::proof_vectors::provides::{
    ProofVectorMemberNamesErrorReturn, ProofVectorsErrorReturn, ProofVectorsFn,
};
use super::rejection_vectors::provides::{
    RejectionVectorMemberNamesErrorReturn, RejectionVectorsErrorReturn, RejectionVectorsFn,
};
use super::render::provides::{
    RenderFn, SolidityLibraryEntriesTryNewErrorReturn, SolidityRecordDeclarationsTryNewErrorReturn,
    SolidityRecordMembersTryNewErrorReturn, SolidityStringLiteralTryNewErrorReturn,
};
#[cfg(any(test, feature = "mocks"))]
use crate::delivery::provides::AdmittedKemIdentity;

use super::settings::provides::{GeneratedFileNameTryNewErrorReturn, SolidityGenerateSettings};

pub struct SolidityGenerateConstructorParams<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub render: RenderFn,
    pub constants: ConstantsFn<'a, P, E>,
    pub group_vectors: GroupVectorsFn<'a, P>,
    pub rejection_vectors: RejectionVectorsFn<'a, P>,
    pub mapping_vectors: MappingVectorsFn<'a, P, K>,
    pub possession_vectors: PossessionVectorsFn<'a, P, A>,
    pub challenge_vectors: ChallengeVectorsFn<'a, P, E, <D as IDeliveryProofAdapter>::Forms>,
    pub proof_vectors: ProofVectorsFn<'a, P, K, A, D>,
    pub declaration: GenerateDeclaration,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_declaration: KemDeclaration,
    pub key_agreement_declaration: KeyAgreementDeclaration,
    pub proof_declaration: DeliveryProofDeclaration,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub settings: SolidityGenerateSettings,
    pub sizes: Vec<VectorKindSettings>,
}

pub struct SolidityGenerate<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
> {
    pub(super) pairing: &'a P,
    pub(super) hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub(super) encoder: &'a E,
    pub(super) random: &'a dyn IRandomSourceAdapter,
    pub(super) kem: &'a K,
    pub(super) key_agreement: &'a A,
    pub(super) delivery_proof: &'a D,
    pub(super) render: RenderFn,
    pub(super) constants: ConstantsFn<'a, P, E>,
    pub(super) group_vectors: GroupVectorsFn<'a, P>,
    pub(super) rejection_vectors: RejectionVectorsFn<'a, P>,
    pub(super) mapping_vectors: MappingVectorsFn<'a, P, K>,
    pub(super) possession_vectors: PossessionVectorsFn<'a, P, A>,
    pub(super) challenge_vectors: ChallengeVectorsFn<'a, P, E, <D as IDeliveryProofAdapter>::Forms>,
    pub(super) proof_vectors: ProofVectorsFn<'a, P, K, A, D>,
    pub(super) declaration: GenerateDeclaration,
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) chain_forms_declaration: ChainFormsDeclaration,
    pub(super) kem_declaration: KemDeclaration,
    pub(super) key_agreement_declaration: KeyAgreementDeclaration,
    pub(super) proof_declaration: DeliveryProofDeclaration,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) settings: SolidityGenerateSettings,
    pub(super) sizes: Vec<VectorKindSettings>,
}

pub type SolidityGenerateTryNewReturn<'a, P, E, K, A, D> =
    Result<SolidityGenerate<'a, P, E, K, A, D>, Infallible>;

#[derive(Debug)]
pub enum SolidityGenerateErrorReturn {
    MissingKindSettings {
        kind: VectorKind,
    },
    GeneratedFileName(GeneratedFileNameTryNewErrorReturn),
    Constants(ConstantsErrorReturn),
    GroupVectors(GroupVectorsErrorReturn),
    RejectionVectors(RejectionVectorsErrorReturn),
    MappingVectors(MappingVectorsErrorReturn),
    PossessionVectors(PossessionVectorsErrorReturn),
    ChallengeVectors(ChallengeVectorsErrorReturn),
    ProofVectors(ProofVectorsErrorReturn),
    GroupMembers(VectorRecordMemberNamesErrorReturn),
    RejectionMembers(RejectionVectorMemberNamesErrorReturn),
    MappingMembers(MappingVectorMemberNamesErrorReturn),
    PossessionMembers(PossessionVectorMemberNamesErrorReturn),
    ChallengeMembers(ChallengeVectorMemberNamesErrorReturn),
    ProofMembers(ProofVectorMemberNamesErrorReturn),
    CellValuesMembers(CellValuesMemberNamesErrorReturn),
    MemberCount {
        kind: VectorKind,
        expected: usize,
        actual: usize,
    },
    RecordMembers(SolidityRecordMembersTryNewErrorReturn),
    Encode(EncodeErrorReturn),
    Entries(SolidityLibraryEntriesTryNewErrorReturn),
    Declarations(SolidityRecordDeclarationsTryNewErrorReturn),
    Path(SolidityStringLiteralTryNewErrorReturn),
    CreateDirectory {
        path: PathBuf,
        error: std::io::Error,
    },
    WriteFile {
        path: PathBuf,
        error: std::io::Error,
    },
}

#[cfg(any(test, feature = "mocks"))]
pub trait ISolidityGenerateCaseConsumer {
    type Output;

    fn consume_solidity_generate_case<P, E, F, K, A, D>(
        &self,
        params: ConsumeSolidityGenerateCaseParams,
        payload: ConsumeSolidityGenerateCasePayload<'_, P, E, K, A, D>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        E: IEncoderAdapter + IDecoderAdapter,
        F: IChainForms,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P, Forms = F>;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeSolidityGenerateCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeSolidityGenerateCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub random: &'a dyn IRandomSourceAdapter,
    pub generate_declaration: GenerateDeclaration,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_declaration: KemDeclaration,
    pub key_agreement_declaration: KeyAgreementDeclaration,
    pub proof_declaration: DeliveryProofDeclaration,
    pub identities: Vec<AdmittedKemIdentity<'a>>,
}

#[cfg(any(test, feature = "mocks"))]
pub struct SolidityGenerateCaseDeps<C: ISolidityGenerateCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct SolidityGenerateCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: SolidityChainFormsCaseParams,
    pub kem: CreateKemParams,
    pub key_agreement: CreateKeyAgreementParams,
    pub delivery_proof: CreateDeliveryProofParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct SolidityChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct SolidityGenerateCasePayload<'a> {
    pub canonicals: &'a [&'a [u8]],
    pub roots: &'a [&'a Root],
}

#[cfg(any(test, feature = "mocks"))]
pub struct SolidityGenerateCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum SolidityGenerateCaseErrorReturn {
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
pub type SolidityGenerateCaseReturn<O> =
    Result<SolidityGenerateCaseSuccessReturn<O>, SolidityGenerateCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunSolidityGenerateCaseFn<C: ISolidityGenerateCaseConsumer> =
    fn(
        &SolidityGenerateCaseDeps<C>,
        SolidityGenerateCaseParams,
        SolidityGenerateCasePayload<'_>,
    ) -> SolidityGenerateCaseReturn<<C as ISolidityGenerateCaseConsumer>::Output>;
