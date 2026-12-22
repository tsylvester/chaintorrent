//! Root-authority and device/envelope-secret provisioning handlers for [`super::CustodyPortSubstitute`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductReceiptParams;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    CustodyDerivationBranch, CustodyMemberDeclaration, CustodyOperationKind, CustodyRecordKind,
    CustodyStagePlanParams, DeviceRole, RecipientEnvelopeAlgebra,
};
use crate::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition,
};
use crate::port::{
    ProvisionDeviceAndEnvelopeSecretsRequest, ProvisionDeviceAndEnvelopeSecretsResponse,
    ProvisionRootAuthorityRequest, ProvisionRootAuthorityResponse, ProvisionedRecipientEnvelopeKey,
};

use super::crypto_and_codec::{
    HeaderSlotSpec, compute_input_fingerprint, compute_nonzero_digest, encrypt_at_rest,
    header_params_from_plan, make_blob_header, scrub_envelope_secret_blob, scrub_secret_blob,
};
use super::crypto_derivation::{
    derive_handshake_commitment, derive_pq_anchor_commitment, derive_principal_id,
    derive_recipient_public_key,
};
use super::crypto_views::encode_envelope_secret_view;
use super::interface::{CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION, CustodySubstituteMemberError};
use super::interface_contract::InternalMutationPrepareReturn;
use super::interface_substitute::{
    EncryptedEnvelopeSecretBlob, EncryptedSecretBlob, PreparedCustodyMutation,
    PreparedProvisionDeviceDelta, PreparedProvisionRootDelta, SettledCustodyOutput,
    SubstituteStateInner,
};
use super::invoke_validation::{empty_unconsumed, pre_custody_member_error};

fn next_nonce(state: &mut SubstituteStateInner) -> u64 {
    let nonce = state.next_cipher_nonce;
    state.next_cipher_nonce = nonce.saturating_add(1_u64);
    nonce
}

fn crypto_failure(
    declaration: &CustodyMemberDeclaration,
    op: CustodyOperationKind,
    err: CustodySubstituteMemberError,
) -> CustodyError {
    pre_custody_member_error(
        declaration.identifier(),
        op,
        PreCustodyDisposition::PreEffectFailure,
        CustodyFailedCapability::WrappingKeyAndUserPresence,
        CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
        err,
        empty_unconsumed(),
    )
}

fn encrypt_secret_record(
    wrapping_key: &SecretWrapper,
    declaration: &CustodyMemberDeclaration,
    state: &mut SubstituteStateInner,
    plan: CustodyStagePlanParams,
    slot_spec: (
        CustodyRecordKind,
        CustodyDerivationBranch,
        protocol_products::deployment_identity::PrincipalIdFormDescriptor,
        SecretFormDescriptor,
    ),
    plaintext: Vec<u8>,
) -> Result<EncryptedSecretBlob, CustodyError> {
    let (record_kind, derivation_branch, principal_id_form, form_descriptor) = slot_spec;
    let op = plan.operation_kind();
    let nonce = next_nonce(state);
    let header = make_blob_header(
        wrapping_key,
        header_params_from_plan(
            declaration.identifier(),
            declaration.emitted_blob_version(),
            plan,
            HeaderSlotSpec {
                record_kind,
                derivation_branch,
                principal_id_form,
                generation: state.active_wrapping_key_generation,
                nonce,
            },
        ),
    )
    .map_err(|e| crypto_failure(declaration, op, e))?;
    let ciphertext_and_tag = encrypt_at_rest(wrapping_key, record_kind, nonce, plaintext)
        .map_err(|e| crypto_failure(declaration, op, e))?;
    Ok(EncryptedSecretBlob {
        header,
        form_descriptor,
        nonce_counter: nonce,
        ciphertext_and_tag,
    })
}

pub(super) fn prepare_provision_root(
    wrapping_key: &SecretWrapper,
    declaration: &CustodyMemberDeclaration,
    state: &mut SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: ProvisionRootAuthorityRequest,
) -> InternalMutationPrepareReturn {
    let op = CustodyOperationKind::ProvisionRootAuthority;
    let seed_bytes = req.holder_seed.expose_secret_bytes().to_vec();
    let holder_seed_fp = compute_input_fingerprint(wrapping_key, b"holder-seed", &seed_bytes)
        .map_err(|e| crypto_failure(declaration, op, e))?;
    let principal_id = derive_principal_id(wrapping_key, req.principal_id_form, &seed_bytes)
        .map_err(|e| crypto_failure(declaration, op, e))?;

    let (id_secret_form, id_secret_bytes) = match &req.identity_signing_secret {
        Some(secret) => (
            secret.form_descriptor(),
            secret.expose_secret_bytes().to_vec(),
        ),
        None => {
            let derived = compute_nonzero_digest(
                wrapping_key,
                CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
                b"derived-root-identity-key",
                &seed_bytes,
                CustodyRecordKind::RootIdentitySigningKey,
            )
            .map_err(|e| crypto_failure(declaration, op, e))?;
            (
                SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: derived.len(),
                },
                derived.to_vec(),
            )
        }
    };
    let (pq_secret_form, pq_secret_bytes) = match &req.pq_anchor_secret {
        Some(secret) => (
            secret.form_descriptor(),
            secret.expose_secret_bytes().to_vec(),
        ),
        None => {
            let derived = compute_nonzero_digest(
                wrapping_key,
                CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
                b"derived-root-pq-anchor-key",
                &seed_bytes,
                CustodyRecordKind::RootPqAnchorKey,
            )
            .map_err(|e| crypto_failure(declaration, op, e))?;
            (
                SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length: derived.len(),
                },
                derived.to_vec(),
            )
        }
    };

    let handshake_commitment = derive_handshake_commitment(
        wrapping_key,
        req.handshake_commitment_form,
        req.signing_scheme,
        &id_secret_bytes,
        CustodyRecordKind::RootIdentitySigningKey,
    )
    .map_err(|e| crypto_failure(declaration, op, e))?;
    let pq_anchor_commitment = derive_pq_anchor_commitment(
        wrapping_key,
        req.pq_anchor_commitment_form,
        &pq_secret_bytes,
    )
    .map_err(|e| crypto_failure(declaration, op, e))?;

    let holder_seed_blob = encrypt_secret_record(
        wrapping_key,
        declaration,
        state,
        plan,
        (
            CustodyRecordKind::HolderSeed,
            CustodyDerivationBranch::ControlAuthority,
            req.principal_id_form,
            req.holder_seed.form_descriptor(),
        ),
        seed_bytes,
    )?;
    let identity_signing_blob = encrypt_secret_record(
        wrapping_key,
        declaration,
        state,
        plan,
        (
            CustodyRecordKind::RootIdentitySigningKey,
            CustodyDerivationBranch::ControlAuthority,
            req.principal_id_form,
            id_secret_form,
        ),
        id_secret_bytes,
    )?;
    let pq_anchor_blob = encrypt_secret_record(
        wrapping_key,
        declaration,
        state,
        plan,
        (
            CustodyRecordKind::RootPqAnchorKey,
            CustodyDerivationBranch::ControlAuthority,
            req.principal_id_form,
            pq_secret_form,
        ),
        pq_secret_bytes,
    )?;
    let publisher_blob = match req.publisher_derivation_seed {
        Some(pub_seed) => Some(encrypt_secret_record(
            wrapping_key,
            declaration,
            state,
            plan,
            (
                CustodyRecordKind::PublisherDerivationSeed,
                CustodyDerivationBranch::PublisherIssuance,
                req.principal_id_form,
                pub_seed.form_descriptor(),
            ),
            pub_seed.expose_secret_bytes().to_vec(),
        )?),
        None => None,
    };

    let response = Box::new(ProvisionRootAuthorityResponse {
        principal_id: principal_id.clone(),
        signing_scheme: req.signing_scheme,
        handshake_commitment: handshake_commitment.clone(),
        pq_anchor_commitment: pq_anchor_commitment.clone(),
        holder_seed_header: holder_seed_blob.header,
        identity_signing_header: identity_signing_blob.header,
        pq_anchor_header: pq_anchor_blob.header,
        publisher_seed_header: publisher_blob.as_ref().map(|b| b.header),
    });
    Ok(PreparedCustodyMutation::ProvisionRootAuthority(Box::new(
        PreparedProvisionRootDelta {
            principal_id,
            holder_seed_fingerprint: holder_seed_fp,
            holder_seed: holder_seed_blob,
            signing_scheme: req.signing_scheme,
            handshake_commitment,
            identity_signing_key: identity_signing_blob,
            pq_anchor_commitment,
            pq_anchor_key: pq_anchor_blob,
            publisher_derivation_seed: publisher_blob,
            response,
        },
    )))
}

pub(super) fn apply_provision_root(
    state: &mut SubstituteStateInner,
    delta: PreparedProvisionRootDelta,
) -> SettledCustodyOutput {
    let bucket = state.roles.entry(DeviceRole::Root).or_default();
    for old in [
        &mut bucket.holder_seed,
        &mut bucket.root_identity_signing_key,
        &mut bucket.root_pq_anchor_key,
        &mut bucket.publisher_derivation_seed,
    ] {
        if let Some(mut blob) = old.take() {
            bucket.active_headers.remove(&blob.header);
            scrub_secret_blob(&mut blob);
            state.erased_secret_buffer_count = state.erased_secret_buffer_count.saturating_add(1);
        }
    }
    bucket.principal_id = Some(delta.principal_id);
    bucket.holder_seed_fingerprint = Some(delta.holder_seed_fingerprint);
    bucket.root_signing_scheme = Some(delta.signing_scheme);
    bucket.root_handshake_commitment = Some(delta.handshake_commitment);
    bucket.root_pq_anchor_commitment = Some(delta.pq_anchor_commitment);
    bucket.active_headers.insert(delta.holder_seed.header);
    bucket
        .active_headers
        .insert(delta.identity_signing_key.header);
    bucket.active_headers.insert(delta.pq_anchor_key.header);
    if let Some(pub_blob) = &delta.publisher_derivation_seed {
        bucket.active_headers.insert(pub_blob.header);
    }
    bucket.holder_seed = Some(delta.holder_seed);
    bucket.root_identity_signing_key = Some(delta.identity_signing_key);
    bucket.root_pq_anchor_key = Some(delta.pq_anchor_key);
    bucket.publisher_derivation_seed = delta.publisher_derivation_seed;
    SettledCustodyOutput::ProvisionRootAuthority(delta.response)
}

pub(super) fn prepare_provision_device(
    wrapping_key: &SecretWrapper,
    declaration: &CustodyMemberDeclaration,
    state: &mut SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: ProvisionDeviceAndEnvelopeSecretsRequest,
) -> InternalMutationPrepareReturn {
    let op = CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets;
    let role = plan.device_role();
    let pform = req.principal_id.form_descriptor();
    let (dev_form, dev_bytes) = match &req.device_signing_secret {
        Some(secret) => (
            secret.form_descriptor(),
            secret.expose_secret_bytes().to_vec(),
        ),
        None => {
            let derived = compute_nonzero_digest(
                wrapping_key,
                CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
                b"derived-device-signer",
                &[role.wire_code(), pform.wire_code()],
                CustodyRecordKind::DeviceMlDsa87SignerKey,
            )
            .map_err(|e| crypto_failure(declaration, op, e))?;
            (
                SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length: derived.len(),
                },
                derived.to_vec(),
            )
        }
    };
    let device_signer_commitment = derive_handshake_commitment(
        wrapping_key,
        req.handshake_commitment_form,
        SignatureSchemeId::MlDsa87,
        &dev_bytes,
        CustodyRecordKind::DeviceMlDsa87SignerKey,
    )
    .map_err(|e| crypto_failure(declaration, op, e))?;
    let device_signer_key = encrypt_secret_record(
        wrapping_key,
        declaration,
        state,
        plan,
        (
            CustodyRecordKind::DeviceMlDsa87SignerKey,
            CustodyDerivationBranch::EnvelopeSecrets,
            pform,
            dev_form,
        ),
        dev_bytes,
    )?;

    let mut encrypted_keys = BTreeMap::new();
    let mut response_keys = BTreeMap::new();
    for secret_key in std::iter::once(&req.primary_envelope_secret)
        .chain(req.additional_envelope_secrets.iter().flatten())
    {
        let sk_form = secret_key.form_descriptor();
        let algebra =
            RecipientEnvelopeAlgebra::try_from_secret_key_form(sk_form).map_err(|_| {
                crypto_failure(
                    declaration,
                    op,
                    CustodySubstituteMemberError::CipherIntegrityCorrupted {
                        record_kind: CustodyRecordKind::RecipientEnvelopeSecret,
                    },
                )
            })?;
        let view = secret_key
            .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                accepted_form: sk_form,
            })
            .map_err(|_| {
                crypto_failure(
                    declaration,
                    op,
                    CustodySubstituteMemberError::CipherIntegrityCorrupted {
                        record_kind: CustodyRecordKind::RecipientEnvelopeSecret,
                    },
                )
            })?;
        let (suite_id, encoded_view) =
            encode_envelope_secret_view(&view).map_err(|e| crypto_failure(declaration, op, e))?;
        let exposed = secret_key.expose_for_custody().map_err(|_| {
            crypto_failure(
                declaration,
                op,
                CustodySubstituteMemberError::CipherIntegrityCorrupted {
                    record_kind: CustodyRecordKind::RecipientEnvelopeSecret,
                },
            )
        })?;
        let public_key = derive_recipient_public_key(wrapping_key, algebra, suite_id, exposed)
            .map_err(|e| crypto_failure(declaration, op, e))?;
        let nonce = next_nonce(state);
        let header = make_blob_header(
            wrapping_key,
            header_params_from_plan(
                declaration.identifier(),
                declaration.emitted_blob_version(),
                plan,
                HeaderSlotSpec {
                    record_kind: CustodyRecordKind::RecipientEnvelopeSecret,
                    derivation_branch: CustodyDerivationBranch::EnvelopeSecrets,
                    principal_id_form: pform,
                    generation: state.active_wrapping_key_generation,
                    nonce,
                },
            ),
        )
        .map_err(|e| crypto_failure(declaration, op, e))?;
        let ciphertext_and_tag = encrypt_at_rest(
            wrapping_key,
            CustodyRecordKind::RecipientEnvelopeSecret,
            nonce,
            encoded_view,
        )
        .map_err(|e| crypto_failure(declaration, op, e))?;
        response_keys.insert(
            algebra,
            ProvisionedRecipientEnvelopeKey {
                blob_header: header,
                public_key: public_key.clone(),
            },
        );
        encrypted_keys.insert(
            algebra,
            EncryptedEnvelopeSecretBlob {
                header,
                recipient_algebra: algebra,
                secret_key_form: sk_form,
                public_key,
                nonce_counter: nonce,
                ciphertext_and_tag,
            },
        );
    }

    let response = Box::new(ProvisionDeviceAndEnvelopeSecretsResponse {
        device_role: role,
        principal_id: req.principal_id.clone(),
        device_signer_header: device_signer_key.header,
        device_signer_commitment: device_signer_commitment.clone(),
        recipient_envelope_keys: response_keys,
    });
    Ok(PreparedCustodyMutation::ProvisionDeviceAndEnvelopeSecrets(
        Box::new(PreparedProvisionDeviceDelta {
            device_role: role,
            principal_id: req.principal_id,
            device_signer_commitment,
            device_signer_key,
            recipient_envelope_keys: encrypted_keys,
            response,
        }),
    ))
}

pub(super) fn apply_provision_device(
    state: &mut SubstituteStateInner,
    delta: PreparedProvisionDeviceDelta,
) -> SettledCustodyOutput {
    let bucket = state.roles.entry(delta.device_role).or_default();
    if let Some(mut old_dev) = bucket.device_signer_key.take() {
        bucket.active_headers.remove(&old_dev.header);
        scrub_secret_blob(&mut old_dev);
        state.erased_secret_buffer_count = state.erased_secret_buffer_count.saturating_add(1);
    }
    let old_keys = std::mem::take(&mut bucket.recipient_envelope_keys);
    for mut old_env in old_keys.into_values() {
        bucket.active_headers.remove(&old_env.header);
        scrub_envelope_secret_blob(&mut old_env);
        state.erased_secret_buffer_count = state.erased_secret_buffer_count.saturating_add(1);
    }
    bucket.principal_id = Some(delta.principal_id);
    bucket.device_signer_commitment = Some(delta.device_signer_commitment);
    bucket.active_headers.insert(delta.device_signer_key.header);
    bucket.device_signer_key = Some(delta.device_signer_key);
    for (alg, blob) in delta.recipient_envelope_keys {
        bucket.active_headers.insert(blob.header);
        bucket.recipient_envelope_keys.insert(alg, blob);
    }
    SettledCustodyOutput::ProvisionDeviceAndEnvelopeSecrets(delta.response)
}
