#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(test)]
mod mock;
pub(crate) mod provides;
#[cfg(test)]
mod test;

use fips204::ml_dsa_65::KG;
#[cfg(test)]
use fips204::traits::SerDes;
use fips204::traits::{KeyGen, Signer, Verifier};
use random::{FillBytesParams, FillBytesPayload};
use zeroize::Zeroize;

use self::interface::{
    ML_DSA_65_CONTEXT, ML_DSA_65_RANDOMNESS_LENGTH, ML_DSA_65_SECRET_KEY_LENGTH,
    ML_DSA_65_SIGNATURE_LENGTH, MlDsa65Adapter, MlDsa65AdapterConstructorParams,
    MlDsa65AdapterTryNewReturn, MlDsa65PublicKey, MlDsa65SignErrorReturn, MlDsa65Signature,
};
#[cfg(test)]
use self::interface::{
    ML_DSA_65_PUBLIC_KEY_LENGTH, MlDsa65PublicKeyConstructorParams,
    MlDsa65PublicKeyTryNewErrorReturn, MlDsa65PublicKeyTryNewReturn,
    MlDsa65SignatureConstructorParams, MlDsa65SignatureTryNewErrorReturn,
    MlDsa65SignatureTryNewReturn,
};
use crate::factory::provides::{
    ISignatureAdapter, IsValidSignatureParams, IsValidSignaturePayload, IsValidSignatureReturn,
    IsValidSignatureSuccessReturn, SignErrorReturn, SignParams, SignPayload, SignReturn,
    SignSuccessReturn,
};

impl<'a> MlDsa65Adapter<'a> {
    pub fn try_new(params: MlDsa65AdapterConstructorParams<'a>) -> MlDsa65AdapterTryNewReturn<'a> {
        Ok(MlDsa65Adapter {
            random_source: params.random_source,
        })
    }
}

impl MlDsa65PublicKey {
    #[cfg(test)]
    pub fn try_new(params: MlDsa65PublicKeyConstructorParams) -> MlDsa65PublicKeyTryNewReturn {
        let bytes = <[u8; ML_DSA_65_PUBLIC_KEY_LENGTH]>::try_from(params.bytes.as_slice())
            .map_err(|_| MlDsa65PublicKeyTryNewErrorReturn::Length {
                expected: ML_DSA_65_PUBLIC_KEY_LENGTH,
                actual: params.bytes.len(),
            })?;
        let key = fips204::ml_dsa_65::PublicKey::try_from_bytes(bytes)
            .map_err(MlDsa65PublicKeyTryNewErrorReturn::Encoding)?;
        Ok(MlDsa65PublicKey { key, bytes })
    }

    #[cfg(test)]
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LENGTH] {
        self.bytes
    }
}

impl MlDsa65Signature {
    #[cfg(test)]
    pub fn try_new(params: MlDsa65SignatureConstructorParams) -> MlDsa65SignatureTryNewReturn {
        let bytes = <[u8; ML_DSA_65_SIGNATURE_LENGTH]>::try_from(params.bytes.as_slice()).map_err(
            |_| MlDsa65SignatureTryNewErrorReturn::Length {
                expected: ML_DSA_65_SIGNATURE_LENGTH,
                actual: params.bytes.len(),
            },
        )?;
        Ok(MlDsa65Signature { bytes })
    }

    pub fn to_bytes(&self) -> [u8; ML_DSA_65_SIGNATURE_LENGTH] {
        self.bytes
    }
}

impl<'a> ISignatureAdapter for MlDsa65Adapter<'a> {
    type PublicKey = MlDsa65PublicKey;

    type Signature = MlDsa65Signature;

    fn sign(&self, _params: SignParams, payload: SignPayload<'_>) -> SignReturn<Self::Signature> {
        let mut secret_key =
            <[u8; ML_DSA_65_SECRET_KEY_LENGTH]>::try_from(payload.secret_key.expose().as_slice())
                .map_err(|_| SignErrorReturn::SecretKeyLength {
                expected: ML_DSA_65_SECRET_KEY_LENGTH,
                actual: payload.secret_key.expose().len(),
            })?;
        let drawn = self
            .random_source
            .fill_bytes(
                FillBytesParams,
                FillBytesPayload {
                    length: ML_DSA_65_RANDOMNESS_LENGTH,
                },
            )
            .map_err(|error| {
                secret_key.zeroize();
                SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::RandomSource(error))
            })?;
        let mut randomness =
            <[u8; ML_DSA_65_RANDOMNESS_LENGTH]>::try_from(drawn.bytes.expose().as_slice())
                .map_err(|_| {
                    secret_key.zeroize();
                    SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::RandomnessLength {
                        expected: ML_DSA_65_RANDOMNESS_LENGTH,
                        actual: drawn.bytes.expose().len(),
                    })
                })?;
        let (_, private_key) = KG::keygen_from_seed(&secret_key);
        let signature = private_key
            .try_sign_with_seed(&randomness, payload.message, ML_DSA_65_CONTEXT)
            .map_err(|message| {
                secret_key.zeroize();
                randomness.zeroize();
                SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::Fips204(message))
            })?;
        secret_key.zeroize();
        randomness.zeroize();
        Ok(SignSuccessReturn {
            signature: MlDsa65Signature { bytes: signature },
        })
    }

    fn is_valid_signature(
        &self,
        _params: IsValidSignatureParams,
        payload: IsValidSignaturePayload<'_, Self::PublicKey, Self::Signature>,
    ) -> IsValidSignatureReturn {
        Ok(IsValidSignatureSuccessReturn {
            valid: payload.public_key.key.verify(
                payload.message,
                &payload.signature.to_bytes(),
                ML_DSA_65_CONTEXT,
            ),
        })
    }
}
