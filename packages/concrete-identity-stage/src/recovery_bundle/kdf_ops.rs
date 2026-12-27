//! Private RustCrypto `argon2` `v0x13` and `KMAC256` `kdf-port` derivation helpers for [`super`].

use argon2::{Algorithm, Argon2, Params as Argon2Params, Version as Argon2Version};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use kdf_port::call::{KdfCallDeps, KdfCallParams, call_kdf};
use kdf_port::declaration::{
    CustomDomainLabel, CustomDomainLabelConstructorParams, KdfCustomizationPolicy,
    KdfDomainProfile, KdfIdentifier, KdfOperationMode, KdfOutputFormDescriptor,
    KdfOutputWidthDescriptor, KdfPlanParams, KdfPlanParamsConstructorParams,
};
use kdf_port::port::{
    BoundedPublicTranscriptContext, KdfContextInput, KdfInput, KdfInvocationEnvelope, KdfKeyInput,
    KdfOutput, KdfPayload,
};
use zeroize::Zeroizing;

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};
use crate::settings::Argon2idParameterSet;

use super::interface::{
    RECOVERY_BUNDLE_AEAD_KEY_LABEL, RECOVERY_BUNDLE_CMT4_LABEL,
    RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES, RECOVERY_BUNDLE_MASTER_KEY_BYTES,
    RECOVERY_BUNDLE_SALT_BYTES,
};
use super::provenance::derive_child_stage_key;

pub(super) fn derive_kmac256_32(
    kdf_deps: &KdfCallDeps,
    stage_key: StageIdempotencyKey,
    label_str: &str,
    primary_key: SecretWrapper,
    context_bytes: Vec<u8>,
) -> Result<SecretWrapper, IdentityLifecycleError> {
    let custom_label = CustomDomainLabel::try_new(CustomDomainLabelConstructorParams {
        label: label_str.to_owned(),
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    })?;
    let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::CustomDerivationLabel,
        customization_policy: KdfCustomizationPolicy::Custom(custom_label),
        output_width: KdfOutputWidthDescriptor::Bits256,
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: RECOVERY_BUNDLE_MASTER_KEY_BYTES,
            },
        },
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    })?;
    let output = call_kdf(
        kdf_deps,
        KdfCallParams {
            identifier: KdfIdentifier::Kmac256,
            plan_params,
        },
        KdfPayload {
            stage_key,
            envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                primary_key: KdfKeyInput::MultiUseSecret(primary_key),
                secondary_key: None,
                derivation_context: KdfContextInput::BoundedPublicTranscript(
                    BoundedPublicTranscriptContext {
                        transcript_bytes: context_bytes,
                    },
                ),
            })),
        },
    )
    .map_err(|err| IdentityLifecycleError::Kdf(Box::new(err)))?;
    match output {
        KdfOutput::MultiUseSecret(secret) => Ok(secret),
        KdfOutput::SingleUseSecret(_)
        | KdfOutput::MultiUsePieceGroupKey(_)
        | KdfOutput::SingleUsePieceGroupKey(_)
        | KdfOutput::MultiUseEncapsulatedKey(_)
        | KdfOutput::SingleUseEncapsulatedKey(_) => Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
        )),
    }
}

pub(super) fn derive_argon2id_master_ikm(
    params: Argon2idParameterSet,
    passphrase: &SecretWrapper,
    salt: &[u8; RECOVERY_BUNDLE_SALT_BYTES],
) -> Result<SecretWrapper, IdentityLifecycleError> {
    let argon_params = Argon2Params::new(
        params.memory_kib(),
        params.time_cost(),
        params.lanes(),
        Some(RECOVERY_BUNDLE_MASTER_KEY_BYTES),
    )
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::Argon2idDerivationFailed)
    })?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0_u8; RECOVERY_BUNDLE_MASTER_KEY_BYTES]);
    argon2
        .hash_password_into(passphrase.expose_secret_bytes(), salt, out.as_mut_slice())
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::Argon2idDerivationFailed)
        })?;
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: RECOVERY_BUNDLE_MASTER_KEY_BYTES,
        },
        secret_bytes: out.to_vec(),
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::Argon2idDerivationFailed)
    })
}

pub(super) fn derive_aead_and_cmt4(
    kdf_deps: &KdfCallDeps,
    stage_key: StageIdempotencyKey,
    master_ikm: &SecretWrapper,
    canonical_aad: &[u8],
) -> Result<(SecretWrapper, [u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]), IdentityLifecycleError> {
    let aead_child = derive_child_stage_key(stage_key, b"recovery-bundle.kdf-aead.v1")?;
    let aead_key = derive_kmac256_32(
        kdf_deps,
        aead_child,
        RECOVERY_BUNDLE_AEAD_KEY_LABEL,
        master_ikm.clone(),
        canonical_aad.to_vec(),
    )?;
    let cmt4_child = derive_child_stage_key(stage_key, b"recovery-bundle.kdf-cmt4.v1")?;
    let cmt4_secret = derive_kmac256_32(
        kdf_deps,
        cmt4_child,
        RECOVERY_BUNDLE_CMT4_LABEL,
        master_ikm.clone(),
        canonical_aad.to_vec(),
    )?;
    let cmt4_arr: [u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES] =
        cmt4_secret.expose_secret_bytes().try_into().map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            )
        })?;
    drop(cmt4_secret);
    Ok((aead_key, cmt4_arr))
}
