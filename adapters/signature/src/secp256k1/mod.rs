#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(test)]
mod mock;
pub(crate) mod provides;
#[cfg(test)]
mod test;

use alloy::signers::SignerSync;
use domain::Secret;

use crate::factory::provides::{
    ISignatureAdapter, IsValidSignatureParams, IsValidSignaturePayload, IsValidSignatureReturn,
    IsValidSignatureSuccessReturn, SignErrorReturn, SignParams, SignPayload, SignReturn,
    SignSuccessReturn,
};
use interface::{
    SECP256K1_GROUP_ORDER, SECP256K1_MESSAGE_LENGTH, SECP256K1_SECRET_KEY_LENGTH, Secp256k1Adapter,
    Secp256k1AdapterConstructorParams, Secp256k1AdapterTryNewReturn, Secp256k1PublicKey,
    Secp256k1SignErrorReturn, Secp256k1Signature,
};
#[cfg(test)]
use interface::{
    SECP256K1_PUBLIC_KEY_LENGTH, SECP256K1_SIGNATURE_LENGTH, Secp256k1PublicKeyConstructorParams,
    Secp256k1PublicKeyTryNewErrorReturn, Secp256k1PublicKeyTryNewReturn,
    Secp256k1SignatureConstructorParams, Secp256k1SignatureTryNewErrorReturn,
    Secp256k1SignatureTryNewReturn,
};

impl Secp256k1Adapter {
    pub fn try_new(_params: Secp256k1AdapterConstructorParams) -> Secp256k1AdapterTryNewReturn {
        Ok(Secp256k1Adapter)
    }
}

impl Secp256k1PublicKey {
    #[cfg(test)]
    pub fn try_new(params: Secp256k1PublicKeyConstructorParams) -> Secp256k1PublicKeyTryNewReturn {
        let bytes = match <[u8; SECP256K1_PUBLIC_KEY_LENGTH]>::try_from(params.bytes.as_slice()) {
            Ok(bytes) => bytes,
            Err(_error) => {
                return Err(Secp256k1PublicKeyTryNewErrorReturn::Length {
                    expected: SECP256K1_PUBLIC_KEY_LENGTH,
                    actual: params.bytes.len(),
                });
            }
        };
        let key = match alloy::signers::k256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes) {
            Ok(key) => key,
            Err(error) => return Err(Secp256k1PublicKeyTryNewErrorReturn::Point(error)),
        };
        Ok(Secp256k1PublicKey { key, bytes })
    }

    #[cfg(test)]
    pub fn to_bytes(&self) -> [u8; 33] {
        self.bytes
    }
}

impl Secp256k1Signature {
    #[cfg(test)]
    pub fn try_new(params: Secp256k1SignatureConstructorParams) -> Secp256k1SignatureTryNewReturn {
        let bytes = match <[u8; SECP256K1_SIGNATURE_LENGTH]>::try_from(params.bytes.as_slice()) {
            Ok(bytes) => bytes,
            Err(_error) => {
                return Err(Secp256k1SignatureTryNewErrorReturn::Length {
                    expected: SECP256K1_SIGNATURE_LENGTH,
                    actual: params.bytes.len(),
                });
            }
        };
        let signature = match alloy::signers::Signature::from_raw_array(&bytes) {
            Ok(signature) => signature,
            Err(error) => return Err(Secp256k1SignatureTryNewErrorReturn::Signature(error)),
        };
        Ok(Secp256k1Signature { signature })
    }

    #[cfg(test)]
    pub fn to_bytes(&self) -> [u8; 65] {
        self.signature.as_bytes()
    }
}

impl ISignatureAdapter for Secp256k1Adapter {
    type PublicKey = Secp256k1PublicKey;
    type Signature = Secp256k1Signature;

    fn sign(
        &self,
        _params: SignParams,
        payload: SignPayload<'_>,
    ) -> SignReturn<Secp256k1Signature> {
        let secret_key: &Secret<Vec<u8>> = payload.secret_key;
        if secret_key.expose().len() != SECP256K1_SECRET_KEY_LENGTH {
            return Err(SignErrorReturn::SecretKeyLength {
                expected: SECP256K1_SECRET_KEY_LENGTH,
                actual: secret_key.expose().len(),
            });
        }
        let message = match <[u8; SECP256K1_MESSAGE_LENGTH]>::try_from(payload.message) {
            Ok(message) => message,
            Err(_error) => {
                return Err(SignErrorReturn::MessageLength {
                    expected: SECP256K1_MESSAGE_LENGTH,
                    actual: payload.message.len(),
                });
            }
        };
        if secret_key.expose().iter().all(|byte| *byte == 0u8)
            || secret_key.expose().as_slice() >= SECP256K1_GROUP_ORDER.as_slice()
        {
            return Err(SignErrorReturn::SecretKeyInvalid);
        }
        let signer = match alloy::signers::local::PrivateKeySigner::from_slice(secret_key.expose())
        {
            Ok(signer) => signer,
            Err(error) => {
                return Err(SignErrorReturn::Secp256k1(
                    Secp256k1SignErrorReturn::PrivateKeySigner(error),
                ));
            }
        };
        let signature = match signer.sign_hash_sync(&alloy::primitives::B256::from(message)) {
            Ok(signature) => signature,
            Err(error) => {
                return Err(SignErrorReturn::Secp256k1(
                    Secp256k1SignErrorReturn::SignerSync(error),
                ));
            }
        };
        Ok(SignSuccessReturn {
            signature: Secp256k1Signature { signature },
        })
    }

    fn is_valid_signature(
        &self,
        _params: IsValidSignatureParams,
        payload: IsValidSignaturePayload<'_, Secp256k1PublicKey, Secp256k1Signature>,
    ) -> IsValidSignatureReturn {
        let message = match <[u8; SECP256K1_MESSAGE_LENGTH]>::try_from(payload.message) {
            Ok(message) => message,
            Err(_error) => return Ok(IsValidSignatureSuccessReturn { valid: false }),
        };
        if payload.signature.signature.normalize_s().is_some() {
            return Ok(IsValidSignatureSuccessReturn { valid: false });
        }
        let valid = match payload
            .signature
            .signature
            .recover_from_prehash(&alloy::primitives::B256::from(message))
        {
            Ok(key) => key == payload.public_key.key,
            Err(_error) => false,
        };
        Ok(IsValidSignatureSuccessReturn { valid })
    }
}
