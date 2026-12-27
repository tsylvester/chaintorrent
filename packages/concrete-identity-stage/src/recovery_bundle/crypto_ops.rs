//! `seal_recovery_bundle` and `unseal_recovery_bundle` orchestration over private `kdf_ops`, `decrypt_framing`, `provenance`, and `entropy-port` for [`super`].

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use entropy_port::call::{EntropyCallDeps, EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyDrawFormDescriptor, EntropyIdentifier, EntropyInput,
    EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use signature_port::call::{
    SignatureCallInput, SignatureCallOutput, SignatureCallParams, SignatureCallPayload,
    call_signature,
};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, DigitalSignatureReceiptParams, SignatureIdentifier,
    SignatureOperationKind, SigningMaterialSlot,
};
use signature_port::port::SignatureSignInput;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};

use super::decrypt_framing::{decrypt_recovery_bundle_framing, wrap_single_use_aead_key};
use super::interface::{
    AdmittedRecoveryBundle, AdmittedRecoveryBundleConstructorParams, HOLDER_SEED_BYTES,
    PUBLISHER_DERIVATION_SEED_BYTES, RECOVERY_BUNDLE_NONCE_BYTES,
    RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1,
    RECOVERY_BUNDLE_PLAINTEXT_WITH_PUBLISHER_BYTES, RECOVERY_BUNDLE_PROVENANCE_DIGEST_DOMAIN,
    RECOVERY_BUNDLE_SALT_BYTES, RECOVERY_KEY_BYTES, RECOVERY_KEY_MASTER_KDF_LABEL,
    RecoveryBundleAadHeader, RecoveryBundleAadHeaderConstructorParams, RecoveryBundleCipherProfile,
    RecoveryBundleKdfParams, RecoveryBundlePqProvenance,
    RecoveryBundlePqProvenanceConstructorParams, RecoveryBundleSealDeps, RecoveryBundleSealFuture,
    RecoveryBundleSealKdfSelection, RecoveryBundleSecretMaterial, RecoveryBundleUnsealDeps,
    RecoveryBundleUnsealReturn, RecoveryBundleVersion, RecoveryUnlockSecret,
    SealRecoveryBundleParams, SealedRecoveryBundleOutput, UnsealRecoveryBundleParams,
};
use super::kdf_ops::{derive_aead_and_cmt4, derive_argon2id_master_ikm, derive_kmac256_32};
use super::passphrase::evaluate_custom_passphrase_policy;
use super::provenance::{
    build_provenance_message, build_provenance_sig_plan, compute_domain_digest_bytes64,
    derive_child_stage_key, frame_provenance_transcript,
};
use super::records::is_all_zero;
use super::records_codec::encode_canonical_bundle_aad;

async fn draw_fixed_entropy<const N: usize>(
    deps: &EntropyCallDeps,
    stage_key: StageIdempotencyKey,
    label: &[u8],
) -> Result<[u8; N], IdentityLifecycleError> {
    let child_key = derive_child_stage_key(stage_key, label)?;
    let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
        form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: N,
        },
        view: EntropyRequestView {
            draw_byte_length: N,
        },
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    })?;
    let output = call_entropy(
        deps,
        EntropyCallParams {
            identifier: EntropyIdentifier::Os,
            plan_params: EntropyPlanParams {
                draw_byte_length: N,
            },
        },
        EntropyPortPayload {
            idempotency_key: child_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
        },
    )
    .await
    .map_err(|err| IdentityLifecycleError::Entropy(Box::new(err)))?;
    let decoded = output
        .random_bytes
        .decode_receipt(EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: N,
        })
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            )
        })?;
    let arr: [u8; N] = decoded
        .random_bytes
        .expose_secret_bytes()
        .try_into()
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            )
        })?;
    drop(decoded);
    if is_all_zero(&arr) {
        return Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
        ));
    }
    Ok(arr)
}

fn validate_secret_material_for_seal(
    secrets: &RecoveryBundleSecretMaterial,
) -> Result<(), RecoveryBundleRefusal> {
    let expected_holder = SecretFormDescriptor::HolderSeed {
        declared_byte_length: HOLDER_SEED_BYTES,
    };
    if secrets.holder_seed.form_descriptor() != expected_holder
        || is_all_zero(secrets.holder_seed.expose_secret_bytes())
    {
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }
    if let Some(pub_seed) = &secrets.publisher_derivation_seed {
        let expected_pub = SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: PUBLISHER_DERIVATION_SEED_BYTES,
        };
        if pub_seed.form_descriptor() != expected_pub || is_all_zero(pub_seed.expose_secret_bytes())
        {
            return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
        }
    }
    Ok(())
}

/// Seals `holder_seed` and optional `publisher_derivation_seed` into a validated `.ctrecovery.json` `v1` bundle with canonical binary AAD, `CMT-4` key commitment, single-use `AES-256-GCM`, and optional `ML-DSA-87` provenance (`IW-05`, `CR-07`, `NF-M13`, `X33`).
pub fn seal_recovery_bundle<'a>(
    deps: &RecoveryBundleSealDeps<'a>,
    params: SealRecoveryBundleParams<'a>,
    secrets: RecoveryBundleSecretMaterial,
) -> RecoveryBundleSealFuture<'a> {
    let entropy_deps = deps.entropy_deps;
    let hashing_deps = deps.hashing_deps;
    let kdf_deps = deps.kdf_deps;
    let signature_deps = deps.signature_deps;
    Box::pin(async move {
        validate_secret_material_for_seal(&secrets)
            .map_err(IdentityLifecycleError::RecoveryBundle)?;
        match (params.kdf_selection, params.unlock_secret) {
            (
                RecoveryBundleSealKdfSelection::Argon2id(_),
                RecoveryUnlockSecret::Passphrase(pass),
            ) => {
                let _ = evaluate_custom_passphrase_policy(pass)
                    .map_err(IdentityLifecycleError::RecoveryBundle)?;
            }
            (
                RecoveryBundleSealKdfSelection::RecoveryKeyKmac256,
                RecoveryUnlockSecret::RecoveryKey256(key),
            ) => {
                if key.expose_secret_bytes().len() != RECOVERY_KEY_BYTES
                    || is_all_zero(key.expose_secret_bytes())
                {
                    return Err(IdentityLifecycleError::RecoveryBundle(
                        RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                    ));
                }
            }
            (
                RecoveryBundleSealKdfSelection::Argon2id(_),
                RecoveryUnlockSecret::RecoveryKey256(_),
            )
            | (
                RecoveryBundleSealKdfSelection::RecoveryKeyKmac256,
                RecoveryUnlockSecret::Passphrase(_),
            ) => {
                return Err(IdentityLifecycleError::RecoveryBundle(
                    RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                ));
            }
        }

        let stage_key = params.execution_key.into_stage_idempotency_key();
        let salt: [u8; RECOVERY_BUNDLE_SALT_BYTES] =
            draw_fixed_entropy(entropy_deps, stage_key, b"recovery-bundle.seal-salt.v1").await?;
        let nonce: [u8; RECOVERY_BUNDLE_NONCE_BYTES] =
            draw_fixed_entropy(entropy_deps, stage_key, b"recovery-bundle.seal-nonce.v1").await?;

        let kdf_params = match params.kdf_selection {
            RecoveryBundleSealKdfSelection::Argon2id(argon_params) => {
                RecoveryBundleKdfParams::try_new_argon2id(argon_params, salt)
                    .map_err(IdentityLifecycleError::RecoveryBundle)?
            }
            RecoveryBundleSealKdfSelection::RecoveryKeyKmac256 => {
                RecoveryBundleKdfParams::try_new_recovery_key(salt)
                    .map_err(IdentityLifecycleError::RecoveryBundle)?
            }
        };

        let has_publisher_derivation_seed = secrets.publisher_derivation_seed.is_some();
        let header = RecoveryBundleAadHeader::try_new(RecoveryBundleAadHeaderConstructorParams {
            bundle_version: RecoveryBundleVersion::V1,
            principal_id_form: params.principal_id_form,
            principal_id: params.principal_id,
            signing_scheme: params.signing_scheme,
            handshake_commitment_form: params.handshake_commitment_form,
            handshake_commitment: params.handshake_commitment,
            pq_anchor_commitment_form: params.pq_anchor_commitment_form,
            pq_anchor_commitment: params.pq_anchor_commitment,
            caip2_chain_id: params.caip2_chain_id,
            binding_status_at_backup: params.binding_status_at_backup,
            has_publisher_derivation_seed,
            kdf_params,
            cipher_profile: RecoveryBundleCipherProfile::Aes256GcmKmac256Cmt4V1,
            nonce,
            created_at_utc_secs: params.created_at_utc_secs,
        })
        .map_err(IdentityLifecycleError::RecoveryBundle)?;

        let aad =
            encode_canonical_bundle_aad(&header).map_err(IdentityLifecycleError::RecoveryBundle)?;

        let master_ikm = match (kdf_params, params.unlock_secret) {
            (
                RecoveryBundleKdfParams::Argon2id {
                    params: argon_params,
                    salt: kdf_salt,
                },
                RecoveryUnlockSecret::Passphrase(pass),
            ) => derive_argon2id_master_ikm(argon_params, pass, &kdf_salt)?,
            (
                RecoveryBundleKdfParams::RecoveryKeyKmac256 { salt: kdf_salt },
                RecoveryUnlockSecret::RecoveryKey256(key),
            ) => {
                let child = derive_child_stage_key(stage_key, b"recovery-bundle.kdf-master.v1")?;
                derive_kmac256_32(
                    kdf_deps,
                    child,
                    RECOVERY_KEY_MASTER_KDF_LABEL,
                    key.clone(),
                    kdf_salt.to_vec(),
                )?
            }
            (RecoveryBundleKdfParams::Argon2id { .. }, RecoveryUnlockSecret::RecoveryKey256(_))
            | (
                RecoveryBundleKdfParams::RecoveryKeyKmac256 { .. },
                RecoveryUnlockSecret::Passphrase(_),
            ) => {
                return Err(IdentityLifecycleError::RecoveryBundle(
                    RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                ));
            }
        };

        let (aead_key, key_commitment) =
            derive_aead_and_cmt4(kdf_deps, stage_key, &master_ikm, &aad)?;
        drop(master_ikm);

        let plain_cap = if has_publisher_derivation_seed {
            RECOVERY_BUNDLE_PLAINTEXT_WITH_PUBLISHER_BYTES
        } else {
            RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES
        };
        let mut plaintext = Zeroizing::new(Vec::with_capacity(plain_cap));
        plaintext.push(RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1);
        plaintext.extend_from_slice(secrets.holder_seed.expose_secret_bytes());
        if let Some(pub_seed) = &secrets.publisher_derivation_seed {
            plaintext.extend_from_slice(pub_seed.expose_secret_bytes());
        }

        let single_use_key =
            wrap_single_use_aead_key(&aead_key).map_err(IdentityLifecycleError::RecoveryBundle)?;
        drop(aead_key);
        let cipher =
            Aes256Gcm::new_from_slice(single_use_key.expose_secret_bytes()).map_err(|_| {
                IdentityLifecycleError::RecoveryBundle(
                    RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                )
            })?;
        let gcm_nonce = Nonce::from(nonce);
        let encrypted = cipher.encrypt(
            &gcm_nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        );
        plaintext.zeroize();
        let _commit = single_use_key.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        });
        let ciphertext = encrypted.map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            )
        })?;

        let pq_provenance = if let Some(prov_sign) = params.provenance_signing {
            let transcript = frame_provenance_transcript(&aad, &key_commitment, &ciphertext)
                .map_err(IdentityLifecycleError::RecoveryBundle)?;
            let digest_key =
                derive_child_stage_key(stage_key, b"recovery-bundle.seal-prov-digest.v1")?;
            let transcript_digest = compute_domain_digest_bytes64(
                hashing_deps,
                digest_key,
                RECOVERY_BUNDLE_PROVENANCE_DIGEST_DOMAIN,
                transcript,
            )?;
            let message = build_provenance_message(&transcript_digest)?;
            let plan_params = build_provenance_sig_plan(SignatureOperationKind::Sign)?;
            let sig_out = call_signature(
                signature_deps,
                SignatureCallParams {
                    identifier: SignatureIdentifier::MlDsa87,
                    plan_params,
                },
                SignatureCallPayload {
                    idempotency_key: params.execution_key,
                    input: SignatureCallInput::Sign(SignatureSignInput {
                        signing_material: SigningMaterialSlot::Persistent(prov_sign.signing_key),
                        message,
                    }),
                },
            )
            .await
            .map_err(|err| IdentityLifecycleError::Signature(Box::new(err)))?;
            let SignatureCallOutput::DigitalSignature(sig_prod) = sig_out else {
                return Err(IdentityLifecycleError::RecoveryBundle(
                    RecoveryBundleRefusal::ProvenanceSignatureInvalid,
                ));
            };
            let decoded_sig = sig_prod
                .decode_receipt(DigitalSignatureReceiptParams {
                    accepted_form: DigitalSignatureFormDescriptor::MlDsa87,
                })
                .map_err(|_| {
                    IdentityLifecycleError::RecoveryBundle(
                        RecoveryBundleRefusal::ProvenanceSignatureInvalid,
                    )
                })?;
            let prov =
                RecoveryBundlePqProvenance::try_new(RecoveryBundlePqProvenanceConstructorParams {
                    mldsa87_public_key: prov_sign.mldsa87_public_key,
                    mldsa87_signature: decoded_sig.signature_bytes,
                })
                .map_err(IdentityLifecycleError::RecoveryBundle)?;
            Some(prov)
        } else {
            None
        };

        let bundle = AdmittedRecoveryBundle::try_new(AdmittedRecoveryBundleConstructorParams {
            header,
            key_commitment,
            ciphertext,
            pq_provenance,
        })
        .map_err(IdentityLifecycleError::RecoveryBundle)?;
        let canonical_json_bytes = bundle
            .to_canonical_json_bytes()
            .map_err(IdentityLifecycleError::RecoveryBundle)?;
        Ok(SealedRecoveryBundleOutput {
            bundle,
            canonical_json_bytes,
        })
    })
}

/// Unseals an admitted `.ctrecovery.json` `v1` bundle by running KDF (`Argon2idV0x13` or `RecoveryKeyKmac256`), deriving `aead_key` + `CMT-4` `key_commitment` via `KMAC256`, and delegating to [`decrypt_recovery_bundle_framing`] (`IW-05`, `CR-07`, `NF-M13`).
pub fn unseal_recovery_bundle(
    deps: &RecoveryBundleUnsealDeps<'_>,
    params: UnsealRecoveryBundleParams<'_>,
) -> RecoveryBundleUnsealReturn {
    let aad = encode_canonical_bundle_aad(params.bundle.header())
        .map_err(IdentityLifecycleError::RecoveryBundle)?;
    let master_ikm = match (params.bundle.header().kdf_params(), params.unlock_secret) {
        (
            RecoveryBundleKdfParams::Argon2id {
                params: argon_params,
                salt,
            },
            RecoveryUnlockSecret::Passphrase(pass),
        ) => derive_argon2id_master_ikm(argon_params, pass, &salt)?,
        (
            RecoveryBundleKdfParams::RecoveryKeyKmac256 { salt },
            RecoveryUnlockSecret::RecoveryKey256(key),
        ) => {
            if key.expose_secret_bytes().len() != RECOVERY_KEY_BYTES
                || is_all_zero(key.expose_secret_bytes())
            {
                return Err(IdentityLifecycleError::RecoveryBundle(
                    RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                ));
            }
            let child =
                derive_child_stage_key(params.stage_key, b"recovery-bundle.unseal-master.v1")?;
            derive_kmac256_32(
                deps.kdf_deps,
                child,
                RECOVERY_KEY_MASTER_KDF_LABEL,
                key.clone(),
                salt.to_vec(),
            )?
        }
        (RecoveryBundleKdfParams::Argon2id { .. }, RecoveryUnlockSecret::RecoveryKey256(_))
        | (
            RecoveryBundleKdfParams::RecoveryKeyKmac256 { .. },
            RecoveryUnlockSecret::Passphrase(_),
        ) => {
            return Err(IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            ));
        }
    };

    let (aead_key, expected_key_commitment) =
        derive_aead_and_cmt4(deps.kdf_deps, params.stage_key, &master_ikm, &aad)?;
    drop(master_ikm);
    let result =
        decrypt_recovery_bundle_framing(params.bundle, &aead_key, &expected_key_commitment)
            .map_err(IdentityLifecycleError::RecoveryBundle);
    drop(aead_key);
    result
}
