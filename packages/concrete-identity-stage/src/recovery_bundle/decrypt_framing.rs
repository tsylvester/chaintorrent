//! Single-use `SingleUseWrapper`-guarded `AES-256-GCM` decrypt framing and `CMT-4` key-commitment verification for [`super`].

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::RecoveryBundleRefusal;

use super::interface::{
    AdmittedRecoveryBundle, HOLDER_SEED_BYTES, PUBLISHER_DERIVATION_SEED_BYTES,
    RECOVERY_BUNDLE_AEAD_KEY_BYTES, RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES,
    RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1,
    RECOVERY_BUNDLE_PLAINTEXT_WITH_PUBLISHER_BYTES, RecoveryBundleDecryptFramingReturn,
    RecoveryBundleSecretMaterial,
};
use super::records::is_all_zero;
use super::records_codec::encode_canonical_bundle_aad;

pub(super) fn wrap_single_use_aead_key(
    aead_key: &SecretWrapper,
) -> Result<SingleUseWrapper, RecoveryBundleRefusal> {
    let raw = aead_key.expose_secret_bytes();
    if raw.len() != RECOVERY_BUNDLE_AEAD_KEY_BYTES {
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }
    let secret_form = SecretFormDescriptor::CipherState {
        declared_byte_length: RECOVERY_BUNDLE_AEAD_KEY_BYTES,
    };
    let inner = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: raw.to_vec(),
    })
    .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(inner),
    })
    .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
}

/// Pure `CMT-4` constant-time key-commitment verification and single-use `SingleUseWrapper`-guarded `AES-256-GCM` decryptor (`IW-05`, `CR-07`, `XA-01`).
pub fn decrypt_recovery_bundle_framing(
    bundle: &AdmittedRecoveryBundle,
    aead_key: &SecretWrapper,
    expected_key_commitment: &[u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES],
) -> RecoveryBundleDecryptFramingReturn {
    if aead_key.expose_secret_bytes().len() != RECOVERY_BUNDLE_AEAD_KEY_BYTES {
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }
    if !bool::from(expected_key_commitment.ct_eq(bundle.key_commitment())) {
        return Err(RecoveryBundleRefusal::KeyCommitmentMismatch);
    }
    let aad = encode_canonical_bundle_aad(bundle.header())?;
    let single_use_key = wrap_single_use_aead_key(aead_key)?;
    let cipher = Aes256Gcm::new_from_slice(single_use_key.expose_secret_bytes())
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let nonce = Nonce::from(*bundle.header().nonce());
    let decrypted = cipher.decrypt(
        &nonce,
        Payload {
            msg: bundle.ciphertext(),
            aad: &aad,
        },
    );
    let _commit = single_use_key.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    });
    let mut plaintext = match decrypted {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => return Err(RecoveryBundleRefusal::AeadAuthenticationFailed),
    };

    let has_pub = bundle.header().has_publisher_derivation_seed();
    let expected_len = if has_pub {
        RECOVERY_BUNDLE_PLAINTEXT_WITH_PUBLISHER_BYTES
    } else {
        RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES
    };
    if plaintext.len() != expected_len
        || plaintext.first().copied() != Some(RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1)
    {
        plaintext.zeroize();
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }

    let Some(holder_slice) = plaintext.get(1_usize..RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES)
    else {
        plaintext.zeroize();
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    };
    if is_all_zero(holder_slice) {
        plaintext.zeroize();
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }
    let holder_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: HOLDER_SEED_BYTES,
        },
        secret_bytes: holder_slice.to_vec(),
    })
    .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;

    let publisher_derivation_seed = if has_pub {
        let Some(pub_slice) = plaintext.get(
            RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES
                ..RECOVERY_BUNDLE_PLAINTEXT_WITH_PUBLISHER_BYTES,
        ) else {
            plaintext.zeroize();
            return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
        };
        if is_all_zero(pub_slice) {
            plaintext.zeroize();
            return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
        }
        let pub_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: PUBLISHER_DERIVATION_SEED_BYTES,
            },
            secret_bytes: pub_slice.to_vec(),
        })
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
        Some(pub_wrapper)
    } else {
        None
    };

    plaintext.zeroize();
    Ok(RecoveryBundleSecretMaterial {
        holder_seed,
        publisher_derivation_seed,
    })
}
