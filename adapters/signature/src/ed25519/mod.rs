#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(test)]
mod mock;
pub(crate) mod provides;
#[cfg(test)]
mod test;

use domain::Secret;
use ed25519_dalek::Signer;
use zeroize::Zeroize;

use crate::factory::provides::{
    ISignatureAdapter, IsValidSignatureParams, IsValidSignaturePayload, IsValidSignatureReturn,
    IsValidSignatureSuccessReturn, SignErrorReturn, SignParams, SignPayload, SignReturn,
    SignSuccessReturn,
};
#[cfg(test)]
use interface::{
    ED25519_PUBLIC_KEY_LENGTH, ED25519_SIGNATURE_LENGTH, Ed25519PublicKeyConstructorParams,
    Ed25519PublicKeyTryNewErrorReturn, Ed25519PublicKeyTryNewReturn,
    Ed25519SignatureConstructorParams, Ed25519SignatureTryNewErrorReturn,
    Ed25519SignatureTryNewReturn,
};
use interface::{
    ED25519_SECRET_KEY_LENGTH, Ed25519Adapter, Ed25519AdapterConstructorParams,
    Ed25519AdapterTryNewReturn, Ed25519PublicKey, Ed25519Signature,
};

impl Ed25519Adapter {
    pub fn try_new(_params: Ed25519AdapterConstructorParams) -> Ed25519AdapterTryNewReturn {
        Ok(Ed25519Adapter)
    }
}

impl Ed25519PublicKey {
    #[cfg(test)]
    pub fn try_new(params: Ed25519PublicKeyConstructorParams) -> Ed25519PublicKeyTryNewReturn {
        let array = match <[u8; ED25519_PUBLIC_KEY_LENGTH]>::try_from(params.bytes.as_slice()) {
            Ok(array) => array,
            Err(_error) => {
                return Err(Ed25519PublicKeyTryNewErrorReturn::Length {
                    expected: ED25519_PUBLIC_KEY_LENGTH,
                    actual: params.bytes.len(),
                });
            }
        };
        let key = match ed25519_dalek::VerifyingKey::from_bytes(&array) {
            Ok(key) => key,
            Err(error) => return Err(Ed25519PublicKeyTryNewErrorReturn::Point(error)),
        };
        Ok(Ed25519PublicKey { key })
    }

    #[cfg(test)]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.key.to_bytes()
    }
}

impl Ed25519Signature {
    #[cfg(test)]
    pub fn try_new(params: Ed25519SignatureConstructorParams) -> Ed25519SignatureTryNewReturn {
        let bytes = match <[u8; ED25519_SIGNATURE_LENGTH]>::try_from(params.bytes.as_slice()) {
            Ok(bytes) => bytes,
            Err(_error) => {
                return Err(Ed25519SignatureTryNewErrorReturn::Length {
                    expected: ED25519_SIGNATURE_LENGTH,
                    actual: params.bytes.len(),
                });
            }
        };
        Ok(Ed25519Signature { bytes })
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        self.bytes
    }
}

impl ISignatureAdapter for Ed25519Adapter {
    type PublicKey = Ed25519PublicKey;
    type Signature = Ed25519Signature;

    fn sign(&self, _params: SignParams, payload: SignPayload<'_>) -> SignReturn<Ed25519Signature> {
        let secret_key: &Secret<Vec<u8>> = payload.secret_key;
        let mut key_bytes =
            match <[u8; ED25519_SECRET_KEY_LENGTH]>::try_from(secret_key.expose().as_slice()) {
                Ok(bytes) => bytes,
                Err(_error) => {
                    return Err(SignErrorReturn::SecretKeyLength {
                        expected: ED25519_SECRET_KEY_LENGTH,
                        actual: secret_key.expose().len(),
                    });
                }
            };
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&key_bytes);
        let signature = signing_key.sign(payload.message);
        key_bytes.zeroize();
        Ok(SignSuccessReturn {
            signature: Ed25519Signature {
                bytes: signature.to_bytes(),
            },
        })
    }

    fn is_valid_signature(
        &self,
        _params: IsValidSignatureParams,
        payload: IsValidSignaturePayload<'_, Ed25519PublicKey, Ed25519Signature>,
    ) -> IsValidSignatureReturn {
        let signature = ed25519_dalek::Signature::from_bytes(&payload.signature.to_bytes());
        let valid = payload
            .public_key
            .key
            .verify_strict(payload.message, &signature)
            .is_ok();
        Ok(IsValidSignatureSuccessReturn { valid })
    }
}
