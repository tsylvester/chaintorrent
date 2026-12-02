use crate::mint_statement::provides::MintStatement;
use crate::transfer_statement::provides::TransferStatement;
use chain_forms::IChainForms;
#[cfg(test)]
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn};
#[cfg(test)]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use encoding::{EncodeErrorReturn, IEncoderAdapter};
#[cfg(test)]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
use hash_to_scalar::{DomainTag, HashToScalarErrorReturn, IHashToScalarAdapter};
use pairing::IPairingAdapter;
#[cfg(test)]
use pairing::{
    CreatePairingErrorReturn, CreatePairingParams, IPairingArithmetic, IPairingReference,
};

pub const SCHNORR_FS_CHALLENGE_TAG: &[u8] = b"ChainTorrent-v1-proof-challenge";

pub struct ChallengeDeps<'a, P: IPairingAdapter, E: IEncoderAdapter> {
    pub pairing: &'a P,
    pub encoder: &'a E,
    pub tag: &'a DomainTag,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
}

pub struct ChallengeParams;

pub enum ChallengeTranscript<'a, P: IPairingAdapter, F: IChainForms> {
    Mint(&'a MintStatement<P, F>),
    Transfer(&'a TransferStatement<P, F>),
}

pub struct ChallengePayload<'a, P: IPairingAdapter, F: IChainForms> {
    pub transcript: ChallengeTranscript<'a, P, F>,
}

pub struct ChallengeSuccessReturn<S> {
    pub challenge: S,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChallengeErrorReturn {
    Encoding(EncodeErrorReturn),
    HashToScalar(HashToScalarErrorReturn),
}

pub type ChallengeReturn<S> = Result<ChallengeSuccessReturn<S>, ChallengeErrorReturn>;

#[cfg(test)]
pub type ChallengeFn<S, E, P, F> =
    fn(&ChallengeDeps<'_, P, E>, ChallengeParams, ChallengePayload<'_, P, F>) -> ChallengeReturn<S>;

#[cfg(test)]
pub trait IChallengeCaseConsumer {
    type Output;

    fn consume_challenge_case<
        P: IPairingArithmetic + IPairingReference,
        F: IChainForms,
        E: IEncoderAdapter + IDecoderAdapter,
    >(
        &self,
        params: ConsumeChallengeCaseParams,
        payload: ConsumeChallengeCasePayload<'_, P, F, E>,
    ) -> Self::Output;
}

#[cfg(test)]
pub struct ConsumeChallengeCaseParams;

#[cfg(test)]
pub struct ConsumeChallengeCasePayload<'a, P: IPairingAdapter, F: IChainForms, E: IEncoderAdapter> {
    pub pairing: &'a P,
    pub forms: &'a F,
    pub encoder: &'a E,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
}

#[cfg(test)]
pub struct ChallengeCaseDeps<C: IChallengeCaseConsumer> {
    pub consumer: C,
}

#[cfg(test)]
pub struct ChallengeCaseParams {
    pub pairing: CreatePairingParams,
    pub chain_forms: ChallengeChainFormsCaseParams,
    pub encoding: CreateEncodingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChallengeChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(test)]
pub struct ChallengeCasePayload;

#[cfg(test)]
pub struct ChallengeCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub enum ChallengeCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
}

#[cfg(test)]
pub type ChallengeCaseReturn<O> = Result<ChallengeCaseSuccessReturn<O>, ChallengeCaseErrorReturn>;

#[cfg(test)]
pub type RunChallengeCaseFn<C> = fn(
    &ChallengeCaseDeps<C>,
    ChallengeCaseParams,
    ChallengeCasePayload,
) -> ChallengeCaseReturn<<C as IChallengeCaseConsumer>::Output>;
