//! `KMAC256` slot sealing and constant-time authenticated unsealing with `zeroize::Zeroize` scrubbing for [`super::backend`].

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretWrapper, SecretWrapperConstructorParams,
};
use credential_store_port::declaration::{
    WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId, WrappingKeyWidthClass,
};
use protocol_products::deployment_identity::{PrincipalId, ProductKeyedDigestParams};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::LinuxSecretServiceBackendFailureKind;

use super::interface::STAGE_FINGERPRINT_DIGEST_KEY_BYTES;

const BACKEND_SEAL_STREAM_CUSTOMIZATION: &[u8] =
    b"chaintorrent.linux-secret-service.backend-seal-stream.v1";
const BACKEND_SEAL_TAG_CUSTOMIZATION: &[u8] =
    b"chaintorrent.linux-secret-service.backend-seal-tag.v1";
const BACKEND_SEAL_AUTH_TAG_BYTES: usize = 16;
const DOMAIN_DIGEST_KEY_SEED: [u8; STAGE_FINGERPRINT_DIGEST_KEY_BYTES] =
    *b"chaintorrent.lss.fp.key.v1.00001";

pub(super) struct SealedSlotMaterial {
    ciphertext_and_tag: Vec<u8>,
}

impl SealedSlotMaterial {
    pub(super) fn clone_sealed(&self) -> Self {
        Self {
            ciphertext_and_tag: self.ciphertext_and_tag.clone(),
        }
    }
}

impl Drop for SealedSlotMaterial {
    fn drop(&mut self) {
        self.ciphertext_and_tag.zeroize();
    }
}

pub(super) const fn domain_digest_key_bytes() -> &'static [u8; STAGE_FINGERPRINT_DIGEST_KEY_BYTES] {
    &DOMAIN_DIGEST_KEY_SEED
}

pub(super) fn new_domain_key_secret() -> Option<SecretWrapper> {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
        secret_bytes: DOMAIN_DIGEST_KEY_SEED.to_vec(),
    })
    .ok()
}

fn build_slot_aad(
    scope_prefix: &str,
    domain_key_secret: &SecretWrapper,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
) -> Result<Vec<u8>, LinuxSecretServiceBackendFailureKind> {
    let principal_digest = principal
        .keyed_digest(ProductKeyedDigestParams {
            secret: domain_key_secret,
            digest_key: &DOMAIN_DIGEST_KEY_SEED,
            context: scope_prefix.as_bytes(),
        })
        .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;
    let prefix_bytes = scope_prefix.as_bytes();
    let prefix_len = u32::try_from(prefix_bytes.len()).unwrap_or(u32::MAX);
    let mut aad = Vec::with_capacity(
        4_usize
            .saturating_add(prefix_bytes.len())
            .saturating_add(KEYED_DIGEST_BYTE_LENGTH)
            .saturating_add(WRAPPING_KEY_SLOT_ID_BYTE_LENGTH)
            .saturating_add(1_usize),
    );
    aad.extend_from_slice(&prefix_len.to_le_bytes());
    aad.extend_from_slice(prefix_bytes);
    aad.extend_from_slice(&principal_digest.bytes);
    aad.extend_from_slice(slot_id.as_bytes());
    aad.push(width.tag());
    Ok(aad)
}

fn xor_keystream(
    domain_key_secret: &SecretWrapper,
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<(), LinuxSecretServiceBackendFailureKind> {
    let mut block_counter: u64 = 0_u64;
    for chunk in buffer.chunks_mut(KEYED_DIGEST_BYTE_LENGTH) {
        let mut ctx = Vec::with_capacity(aad.len().saturating_add(8_usize));
        ctx.extend_from_slice(aad);
        ctx.extend_from_slice(&block_counter.to_le_bytes());
        let mut block = domain_key_secret
            .keyed_digest(KeyedDigestParams {
                digest_key: &DOMAIN_DIGEST_KEY_SEED,
                customization: BACKEND_SEAL_STREAM_CUSTOMIZATION,
                context: &ctx,
            })
            .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;
        for (dst, &ks) in chunk.iter_mut().zip(block.bytes.iter()) {
            *dst ^= ks;
        }
        block.bytes.zeroize();
        block_counter = block_counter.saturating_add(1_u64);
    }
    Ok(())
}

fn compute_tag(
    domain_key_secret: &SecretWrapper,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; BACKEND_SEAL_AUTH_TAG_BYTES], LinuxSecretServiceBackendFailureKind> {
    let mut ctx = Vec::with_capacity(aad.len().saturating_add(ciphertext.len()));
    ctx.extend_from_slice(aad);
    ctx.extend_from_slice(ciphertext);
    let digest = domain_key_secret
        .keyed_digest(KeyedDigestParams {
            digest_key: &DOMAIN_DIGEST_KEY_SEED,
            customization: BACKEND_SEAL_TAG_CUSTOMIZATION,
            context: &ctx,
        })
        .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;
    let mut tag = [0_u8; BACKEND_SEAL_AUTH_TAG_BYTES];
    tag.copy_from_slice(&digest.bytes[..BACKEND_SEAL_AUTH_TAG_BYTES]);
    Ok(tag)
}

pub(super) fn seal_slot_material(
    scope_prefix: &str,
    domain_key_secret: &SecretWrapper,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
    plaintext: &[u8],
) -> Result<SealedSlotMaterial, LinuxSecretServiceBackendFailureKind> {
    let aad = build_slot_aad(scope_prefix, domain_key_secret, principal, slot_id, width)?;
    let mut buf = plaintext.to_vec();
    if let Err(err) = xor_keystream(domain_key_secret, &aad, &mut buf) {
        buf.zeroize();
        return Err(err);
    }
    let tag = match compute_tag(domain_key_secret, &aad, &buf) {
        Ok(tag) => tag,
        Err(err) => {
            buf.zeroize();
            return Err(err);
        }
    };
    let mut ciphertext_and_tag =
        Vec::with_capacity(buf.len().saturating_add(BACKEND_SEAL_AUTH_TAG_BYTES));
    ciphertext_and_tag.extend_from_slice(&buf);
    ciphertext_and_tag.extend_from_slice(&tag);
    buf.zeroize();
    Ok(SealedSlotMaterial { ciphertext_and_tag })
}

pub(super) fn unseal_slot_material(
    scope_prefix: &str,
    domain_key_secret: &SecretWrapper,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
    sealed: &SealedSlotMaterial,
) -> Result<SecretWrapper, LinuxSecretServiceBackendFailureKind> {
    let Some(cipher_len) = sealed
        .ciphertext_and_tag
        .len()
        .checked_sub(BACKEND_SEAL_AUTH_TAG_BYTES)
    else {
        return Err(LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial);
    };
    if cipher_len != width.declared_byte_length() {
        return Err(LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial);
    }
    let Some((ciphertext, stored_tag)) = sealed.ciphertext_and_tag.split_at_checked(cipher_len)
    else {
        return Err(LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial);
    };
    let aad = build_slot_aad(scope_prefix, domain_key_secret, principal, slot_id, width)?;
    let expected_tag = compute_tag(domain_key_secret, &aad, ciphertext)?;
    if !bool::from(stored_tag.ct_eq(&expected_tag)) {
        return Err(LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial);
    }
    let mut plaintext = ciphertext.to_vec();
    if let Err(err) = xor_keystream(domain_key_secret, &aad, &mut plaintext) {
        plaintext.zeroize();
        return Err(err);
    }
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: plaintext.clone(),
    })
    .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial);
    plaintext.zeroize();
    secret
}
