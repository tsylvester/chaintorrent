use core::convert::Infallible;

use crate::factory::provides::{
    SIGNATURE_INTERFACE_VERSION, SignatureConcrete, SignatureDeclaration, SignatureLayer,
    SignatureSchemeIdentifier,
};
use random::{FillBytesErrorReturn, IRandomSourceAdapter};

pub const ML_DSA_65_ADAPTER_VERSION: u32 = 1;
pub const ML_DSA_65_SECRET_KEY_LENGTH: usize = 32;
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LENGTH: usize = 3309;
pub const ML_DSA_65_RANDOMNESS_LENGTH: usize = 32;
pub const ML_DSA_65_LAYERS: [SignatureLayer; 2] =
    [SignatureLayer::Handshake, SignatureLayer::ContentSigning];
pub const ML_DSA_65_CONTEXT: &[u8] = b"ChainTorrent v1 ml-dsa-65";

pub(crate) const ML_DSA_65_DECLARATION: SignatureDeclaration = SignatureDeclaration {
    concrete: SignatureConcrete::MlDsa65,
    scheme: SignatureSchemeIdentifier::MlDsa65,
    public_key_length: ML_DSA_65_PUBLIC_KEY_LENGTH,
    signature_length: ML_DSA_65_SIGNATURE_LENGTH,
    recovery_supported: false,
    layers: &ML_DSA_65_LAYERS,
    adapter_version: ML_DSA_65_ADAPTER_VERSION,
    interface_version: SIGNATURE_INTERFACE_VERSION,
};

pub struct MlDsa65Adapter<'a> {
    pub(super) random_source: &'a dyn IRandomSourceAdapter,
}

pub struct MlDsa65AdapterConstructorParams<'a> {
    pub random_source: &'a dyn IRandomSourceAdapter,
}

pub type MlDsa65AdapterTryNewReturn<'a> = Result<MlDsa65Adapter<'a>, Infallible>;

#[derive(Clone)]
pub struct MlDsa65PublicKey {
    pub(super) key: fips204::ml_dsa_65::PublicKey,
    #[cfg(test)]
    pub(super) bytes: [u8; 1952],
}

#[cfg(test)]
pub struct MlDsa65PublicKeyConstructorParams {
    pub bytes: Vec<u8>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub enum MlDsa65PublicKeyTryNewErrorReturn {
    Length { expected: usize, actual: usize },
    Encoding(&'static str),
}

#[cfg(test)]
pub type MlDsa65PublicKeyTryNewReturn = Result<MlDsa65PublicKey, MlDsa65PublicKeyTryNewErrorReturn>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa65Signature {
    pub(super) bytes: [u8; 3309],
}

#[cfg(test)]
pub struct MlDsa65SignatureConstructorParams {
    pub bytes: Vec<u8>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub enum MlDsa65SignatureTryNewErrorReturn {
    Length { expected: usize, actual: usize },
}

#[cfg(test)]
pub type MlDsa65SignatureTryNewReturn = Result<MlDsa65Signature, MlDsa65SignatureTryNewErrorReturn>;

#[derive(Debug, PartialEq, Eq)]
pub enum MlDsa65SignErrorReturn {
    RandomSource(FillBytesErrorReturn),
    RandomnessLength { expected: usize, actual: usize },
    Fips204(&'static str),
}
