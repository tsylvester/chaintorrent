use core::convert::Infallible;

use crate::factory::provides::{
    SIGNATURE_INTERFACE_VERSION, SignatureConcrete, SignatureDeclaration, SignatureLayer,
    SignatureSchemeIdentifier,
};

pub const SECP256K1_ADAPTER_VERSION: u32 = 1;
pub const SECP256K1_SECRET_KEY_LENGTH: usize = 32;
pub const SECP256K1_PUBLIC_KEY_LENGTH: usize = 33;
pub const SECP256K1_SIGNATURE_LENGTH: usize = 65;
pub const SECP256K1_MESSAGE_LENGTH: usize = 32;
pub const SECP256K1_LAYERS: [SignatureLayer; 1] = [SignatureLayer::Chain];
pub const SECP256K1_GROUP_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

pub(crate) const SECP256K1_DECLARATION: SignatureDeclaration = SignatureDeclaration {
    concrete: SignatureConcrete::Secp256k1,
    scheme: SignatureSchemeIdentifier::Secp256k1,
    public_key_length: SECP256K1_PUBLIC_KEY_LENGTH,
    signature_length: SECP256K1_SIGNATURE_LENGTH,
    recovery_supported: true,
    layers: &SECP256K1_LAYERS,
    adapter_version: SECP256K1_ADAPTER_VERSION,
    interface_version: SIGNATURE_INTERFACE_VERSION,
};

pub struct Secp256k1Adapter;

pub struct Secp256k1AdapterConstructorParams;

pub type Secp256k1AdapterTryNewReturn = Result<Secp256k1Adapter, Infallible>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secp256k1PublicKey {
    pub(super) key: alloy::signers::k256::ecdsa::VerifyingKey,
    pub(super) bytes: [u8; 33],
}

#[cfg(test)]
pub struct Secp256k1PublicKeyConstructorParams {
    pub bytes: Vec<u8>,
}

#[cfg(test)]
#[derive(Debug)]
pub enum Secp256k1PublicKeyTryNewErrorReturn {
    Length { expected: usize, actual: usize },
    Point(alloy::signers::k256::ecdsa::Error),
}

#[cfg(test)]
pub type Secp256k1PublicKeyTryNewReturn =
    Result<Secp256k1PublicKey, Secp256k1PublicKeyTryNewErrorReturn>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secp256k1Signature {
    pub(super) signature: alloy::signers::Signature,
}

#[cfg(test)]
pub struct Secp256k1SignatureConstructorParams {
    pub bytes: Vec<u8>,
}

#[cfg(test)]
#[derive(Debug)]
pub enum Secp256k1SignatureTryNewErrorReturn {
    Length { expected: usize, actual: usize },
    Signature(alloy::primitives::SignatureError),
}

#[cfg(test)]
pub type Secp256k1SignatureTryNewReturn =
    Result<Secp256k1Signature, Secp256k1SignatureTryNewErrorReturn>;

#[derive(Debug)]
pub enum Secp256k1SignErrorReturn {
    PrivateKeySigner(alloy::signers::k256::ecdsa::Error),
    SignerSync(alloy::signers::Error),
}
