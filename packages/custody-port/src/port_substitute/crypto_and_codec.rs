//! `KMAC256` at-rest counter-mode encryption, constant-time `16`-byte tag authentication, in-place `0_u8` scrubbing, header synthesis, and fingerprinting for [`super`].

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, SecretWrapper,
    SecretWrapperConstructorParams,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderConstructorParams, CustodyBlobVersion,
    CustodyDerivationBranch, CustodyIdentifier, CustodyKdfProfile, CustodyRecordKind,
    CustodyStagePlanParams, DeviceRole, MIN_CUSTODY_KEY_GENERATION, WrappingKeyProtectionKind,
};

use super::interface::{
    CUSTODY_SUBSTITUTE_AUTH_TAG_BYTES, CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
    CUSTODY_SUBSTITUTE_FINGERPRINT_CUSTOMIZATION, CUSTODY_SUBSTITUTE_KEYSTREAM_CUSTOMIZATION,
    CUSTODY_SUBSTITUTE_TAG_CUSTOMIZATION, CustodySubstituteMemberError,
};
use super::interface_contract::InternalCryptoReturn;
use super::interface_substitute::{
    EncryptedEnvelopeSecretBlob, EncryptedIssuanceBlob, EncryptedSecretBlob,
};

const KMAC_CHUNK_BYTES: usize = 32_768_usize;

pub(super) fn kmac_folded_digest(
    wrapping_key: &SecretWrapper,
    customization: &[u8],
    domain_header: &[u8],
    data: &[u8],
    record_kind: CustodyRecordKind,
) -> InternalCryptoReturn<KeyedDigest> {
    let err = || CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind };
    let digest_key = wrapping_key.expose_secret_bytes();
    let mut running = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    let mut chunk_index = 0_u32;

    if data.is_empty() {
        let mut ctx = Vec::with_capacity(domain_header.len().saturating_add(4));
        ctx.extend_from_slice(domain_header);
        ctx.extend_from_slice(&0_u32.to_le_bytes());
        return wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization,
                context: &ctx,
            })
            .map_err(|_| err());
    }

    for chunk in data.chunks(KMAC_CHUNK_BYTES) {
        let cap = domain_header
            .len()
            .saturating_add(4)
            .saturating_add(KEYED_DIGEST_BYTE_LENGTH)
            .saturating_add(chunk.len());
        let mut ctx = Vec::with_capacity(cap);
        ctx.extend_from_slice(domain_header);
        ctx.extend_from_slice(&chunk_index.to_le_bytes());
        ctx.extend_from_slice(&running);
        ctx.extend_from_slice(chunk);
        let digest = wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization,
                context: &ctx,
            })
            .map_err(|_| err())?;
        running = digest.bytes;
        chunk_index = chunk_index.saturating_add(1_u32);
    }
    Ok(KeyedDigest { bytes: running })
}

pub(super) fn compute_nonzero_digest(
    wrapping_key: &SecretWrapper,
    customization: &[u8],
    label: &[u8],
    data: &[u8],
    record_kind: CustodyRecordKind,
) -> InternalCryptoReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let mut bytes =
        kmac_folded_digest(wrapping_key, customization, label, data, record_kind)?.bytes;
    if bytes.iter().all(|&b| b == 0_u8) {
        bytes[0] = 0xA5_u8;
    }
    Ok(bytes)
}

pub(super) fn compute_input_fingerprint(
    wrapping_key: &SecretWrapper,
    label: &[u8],
    data: &[u8],
) -> InternalCryptoReturn<InputFingerprint> {
    let bytes = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_FINGERPRINT_CUSTOMIZATION,
        label,
        data,
        CustodyRecordKind::HolderSeed,
    )?;
    InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest { bytes },
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted {
        record_kind: CustodyRecordKind::HolderSeed,
    })
}

fn xor_keystream(
    wrapping_key: &SecretWrapper,
    record_kind: CustodyRecordKind,
    nonce_counter: u64,
    buffer: &mut [u8],
) -> InternalCryptoReturn<()> {
    let err = || CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind };
    let digest_key = wrapping_key.expose_secret_bytes();
    let mut block_counter = 0_u64;
    for chunk in buffer.chunks_mut(KEYED_DIGEST_BYTE_LENGTH) {
        let mut ctx = [0_u8; 17];
        ctx[0] = record_kind.wire_code();
        ctx[1..9].copy_from_slice(&nonce_counter.to_le_bytes());
        ctx[9..17].copy_from_slice(&block_counter.to_le_bytes());
        let block = wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: CUSTODY_SUBSTITUTE_KEYSTREAM_CUSTOMIZATION,
                context: &ctx,
            })
            .map_err(|_| err())?;
        for (dst, &ks) in chunk.iter_mut().zip(block.bytes.iter()) {
            *dst ^= ks;
        }
        block_counter = block_counter.saturating_add(1_u64);
    }
    Ok(())
}

pub(super) fn encrypt_at_rest(
    wrapping_key: &SecretWrapper,
    record_kind: CustodyRecordKind,
    nonce_counter: u64,
    mut plaintext: Vec<u8>,
) -> InternalCryptoReturn<Vec<u8>> {
    xor_keystream(wrapping_key, record_kind, nonce_counter, &mut plaintext)?;
    let mut aad = [0_u8; 9];
    aad[0] = record_kind.wire_code();
    aad[1..9].copy_from_slice(&nonce_counter.to_le_bytes());
    let tag_digest = kmac_folded_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_TAG_CUSTOMIZATION,
        &aad,
        &plaintext,
        record_kind,
    )?;
    let mut out = Vec::with_capacity(
        plaintext
            .len()
            .saturating_add(CUSTODY_SUBSTITUTE_AUTH_TAG_BYTES),
    );
    out.extend_from_slice(&plaintext);
    out.extend_from_slice(&tag_digest.bytes[..CUSTODY_SUBSTITUTE_AUTH_TAG_BYTES]);
    plaintext.fill(0_u8);
    Ok(out)
}

pub(super) fn decrypt_at_rest(
    wrapping_key: &SecretWrapper,
    record_kind: CustodyRecordKind,
    nonce_counter: u64,
    ciphertext_and_tag: &[u8],
) -> InternalCryptoReturn<Vec<u8>> {
    let err = || CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind };
    let Some(ct_len) = ciphertext_and_tag
        .len()
        .checked_sub(CUSTODY_SUBSTITUTE_AUTH_TAG_BYTES)
    else {
        return Err(err());
    };
    let Some((ct, stored_tag)) = ciphertext_and_tag.split_at_checked(ct_len) else {
        return Err(err());
    };
    let mut aad = [0_u8; 9];
    aad[0] = record_kind.wire_code();
    aad[1..9].copy_from_slice(&nonce_counter.to_le_bytes());
    let expected = kmac_folded_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_TAG_CUSTOMIZATION,
        &aad,
        ct,
        record_kind,
    )?;
    let expected_tag = &expected.bytes[..CUSTODY_SUBSTITUTE_AUTH_TAG_BYTES];
    if !bool::from(stored_tag.ct_eq(expected_tag)) {
        return Err(err());
    }
    let mut plaintext = ct.to_vec();
    xor_keystream(wrapping_key, record_kind, nonce_counter, &mut plaintext)?;
    Ok(plaintext)
}

pub(super) fn scrub_secret_blob(blob: &mut EncryptedSecretBlob) {
    blob.ciphertext_and_tag.fill(0_u8);
    blob.ciphertext_and_tag.clear();
}

pub(super) fn scrub_issuance_blob(blob: &mut EncryptedIssuanceBlob) {
    blob.ciphertext_and_tag.fill(0_u8);
    blob.ciphertext_and_tag.clear();
}

pub(super) fn scrub_envelope_secret_blob(blob: &mut EncryptedEnvelopeSecretBlob) {
    blob.ciphertext_and_tag.fill(0_u8);
    blob.ciphertext_and_tag.clear();
}

pub(super) fn decrypt_secret_wrapper(
    wrapping_key: &SecretWrapper,
    blob: &EncryptedSecretBlob,
) -> InternalCryptoReturn<SecretWrapper> {
    let record_kind = blob.header.record_kind();
    let plaintext = decrypt_at_rest(
        wrapping_key,
        record_kind,
        blob.nonce_counter,
        &blob.ciphertext_and_tag,
    )?;
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: blob.form_descriptor,
        secret_bytes: plaintext,
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind })
}

pub(super) struct HeaderBuildParams {
    pub(super) blob_version: CustodyBlobVersion,
    pub(super) adapter_identifier: CustodyIdentifier,
    pub(super) device_role: DeviceRole,
    pub(super) record_kind: CustodyRecordKind,
    pub(super) wrapping_key_protection: WrappingKeyProtectionKind,
    pub(super) kdf_profile: CustodyKdfProfile,
    pub(super) derivation_branch: CustodyDerivationBranch,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) generation: u64,
    pub(super) nonce: u64,
}

pub(super) fn make_blob_header(
    wrapping_key: &SecretWrapper,
    p: HeaderBuildParams,
) -> InternalCryptoReturn<CustodyBlobHeader> {
    let gen_val = p.generation.max(MIN_CUSTODY_KEY_GENERATION);
    let mut seed = Vec::with_capacity(24);
    seed.push(p.device_role.wire_code());
    seed.push(p.record_kind.wire_code());
    seed.push(p.derivation_branch.wire_code());
    seed.extend_from_slice(&gen_val.to_be_bytes());
    seed.extend_from_slice(&p.nonce.to_be_bytes());
    let wrap_digest = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"header-wrap-ref",
        &seed,
        p.record_kind,
    )?;
    let salt_digest = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"header-derivation-salt",
        &seed,
        p.record_kind,
    )?;
    CustodyBlobHeader::try_new(CustodyBlobHeaderConstructorParams {
        blob_version: p.blob_version,
        adapter_identifier: p.adapter_identifier,
        device_role: p.device_role,
        record_kind: p.record_kind,
        wrapping_key_protection: p.wrapping_key_protection,
        kdf_profile: p.kdf_profile,
        derivation_branch: p.derivation_branch,
        principal_id_form: p.principal_id_form,
        wrapping_key_generation: gen_val,
        derivation_generation: gen_val,
        wrapping_key_reference_digest: wrap_digest,
        derivation_salt_digest: salt_digest,
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted {
        record_kind: p.record_kind,
    })
}

pub(super) struct HeaderSlotSpec {
    pub(super) record_kind: CustodyRecordKind,
    pub(super) derivation_branch: CustodyDerivationBranch,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) generation: u64,
    pub(super) nonce: u64,
}

pub(super) fn header_params_from_plan(
    identifier: CustodyIdentifier,
    blob_version: CustodyBlobVersion,
    plan: CustodyStagePlanParams,
    slot: HeaderSlotSpec,
) -> HeaderBuildParams {
    HeaderBuildParams {
        blob_version,
        adapter_identifier: identifier,
        device_role: plan.device_role(),
        record_kind: slot.record_kind,
        wrapping_key_protection: plan.wrapping_key_protection(),
        kdf_profile: plan.kdf_profile(),
        derivation_branch: slot.derivation_branch,
        principal_id_form: slot.principal_id_form,
        generation: slot.generation,
        nonce: slot.nonce,
    }
}
