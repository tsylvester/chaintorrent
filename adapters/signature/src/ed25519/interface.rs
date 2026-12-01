use core::convert::Infallible;

use crate::factory::provides::{
    SIGNATURE_INTERFACE_VERSION, SignatureConcrete, SignatureDeclaration, SignatureLayer,
    SignatureSchemeIdentifier,
};

pub const ED25519_ADAPTER_VERSION: u32 = 1;
pub const ED25519_SECRET_KEY_LENGTH: usize = 32;
pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
pub const ED25519_SIGNATURE_LENGTH: usize = 64;
pub const ED25519_LAYERS: [SignatureLayer; 2] =
    [SignatureLayer::Handshake, SignatureLayer::ContentSigning];

pub(crate) const ED25519_DECLARATION: SignatureDeclaration = SignatureDeclaration {
    concrete: SignatureConcrete::Ed25519,
    scheme: SignatureSchemeIdentifier::Ed25519,
    public_key_length: ED25519_PUBLIC_KEY_LENGTH,
    signature_length: ED25519_SIGNATURE_LENGTH,
    recovery_supported: false,
    layers: &ED25519_LAYERS,
    adapter_version: ED25519_ADAPTER_VERSION,
    interface_version: SIGNATURE_INTERFACE_VERSION,
};

pub struct Ed25519Adapter;

pub struct Ed25519AdapterConstructorParams;

pub type Ed25519AdapterTryNewReturn = Result<Ed25519Adapter, Infallible>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519PublicKey {
    pub(super) key: ed25519_dalek::VerifyingKey,
}

#[cfg(test)]
pub struct Ed25519PublicKeyConstructorParams {
    pub bytes: Vec<u8>,
}

#[cfg(test)]
#[derive(Debug)]
pub enum Ed25519PublicKeyTryNewErrorReturn {
    Length { expected: usize, actual: usize },
    Point(ed25519_dalek::SignatureError),
}

#[cfg(test)]
pub type Ed25519PublicKeyTryNewReturn = Result<Ed25519PublicKey, Ed25519PublicKeyTryNewErrorReturn>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519Signature {
    pub(super) bytes: [u8; 64],
}

#[cfg(test)]
pub struct Ed25519SignatureConstructorParams {
    pub bytes: Vec<u8>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub enum Ed25519SignatureTryNewErrorReturn {
    Length { expected: usize, actual: usize },
}

#[cfg(test)]
pub type Ed25519SignatureTryNewReturn = Result<Ed25519Signature, Ed25519SignatureTryNewErrorReturn>;
