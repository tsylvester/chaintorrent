//! Fresh-profile `Root` recovery, revoked-device local custody purge, and mutation-application dispatcher for [`super::CustodyPortSubstitute`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductReceiptParams;

use crate::declaration::{
    CustodyDerivationBranch, CustodyInputSlot, CustodyMemberDeclaration, CustodyOperationKind,
    CustodyRecordKind, CustodyRecoveryMode, CustodyStagePlanParams, DeviceRole,
};
use crate::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusedSlot,
    PreCustodyDisposition, PreCustodyRefusalDetail,
};
use crate::port::{
    CustodyFamilyInput, ProvisionedRecipientEnvelopeKey, PurgeRevokedDeviceCustodyRequest,
    PurgeRevokedDeviceCustodyResponse, RecoverRootFromHolderSeedRequest,
    RecoverRootFromHolderSeedResponse,
};

use super::crypto_and_codec::{
    HeaderSlotSpec, compute_input_fingerprint, compute_nonzero_digest, encrypt_at_rest,
    header_params_from_plan, make_blob_header, scrub_envelope_secret_blob, scrub_issuance_blob,
    scrub_secret_blob,
};
use super::crypto_derivation::{derive_principal_id, synthesize_recovered_recipient_secret_key};
use super::crypto_views::encode_envelope_secret_view;
use super::interface::{
    CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION, CustodySubstituteMemberError,
    CustodySubstituteState,
};
use super::interface_contract::InternalMutationPrepareReturn;
use super::interface_substitute::{
    EncryptedEnvelopeSecretBlob, EncryptedSecretBlob, PreparedCustodyMutation, PreparedPurgeDelta,
    PreparedRecoverRootDelta, RoleCustodyBucket, SettledCustodyOutput, StoredEntitlementEnvelope,
    SubstituteStateInner,
};
use super::invoke_lifecycle::{apply_finalize_upgrade, apply_verify_upgrade};
use super::invoke_provision_and_store::{apply_provision_device, apply_provision_root};
use super::invoke_store::{apply_persist_entitlement, apply_store_issuance};
use super::invoke_validation::{
    canonical_entitlement_key, canonical_interval_key, empty_unconsumed, pre_custody_member_error,
    pre_custody_refusal,
};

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

pub(super) fn prepare_recover_root(
    wrapping_key: &SecretWrapper,
    declaration: &CustodyMemberDeclaration,
    state: &mut SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: Box<RecoverRootFromHolderSeedRequest>,
) -> InternalMutationPrepareReturn {
    let op = CustodyOperationKind::RecoverRootFromHolderSeed;
    let seed_bytes = req.holder_seed.expose_secret_bytes().to_vec();
    let holder_seed_fp = compute_input_fingerprint(wrapping_key, b"holder-seed", &seed_bytes)
        .map_err(|e| crypto_failure(declaration, op, e))?;

    let conflict_principal =
        if state.active_state == CustodySubstituteState::RecoveryPrincipalConflict {
            Some(
                derive_principal_id(
                    wrapping_key,
                    req.expected_principal.form_descriptor(),
                    b"simulated-recovery-conflict",
                )
                .unwrap_or_else(|_| req.expected_principal.clone()),
            )
        } else if req.recovery_mode == CustodyRecoveryMode::PreserveBindings
            && let Some(bucket) = state.roles.get(&DeviceRole::Root)
            && let Some(active_principal) = bucket.principal_id.as_ref()
            && (active_principal != &req.expected_principal
                || bucket
                    .holder_seed_fingerprint
                    .is_some_and(|fp| fp != holder_seed_fp))
        {
            Some(active_principal.clone())
        } else {
            None
        };

    if let Some(recovered_principal) = conflict_principal {
        let detail = PreCustodyRefusalDetail::RootRecoveryBindingMismatch {
            recovery_mode: req.recovery_mode,
            expected_principal: req.expected_principal.clone(),
            recovered_principal,
            signing_scheme: req.signing_scheme,
            pq_anchor_form: req.expected_pq_anchor_commitment.form_descriptor(),
        };
        return Err(pre_custody_refusal(
            declaration.identifier(),
            op,
            PreCustodyDisposition::ValueRefusal,
            detail,
            CustodyFamilyInput::RecoverRootFromHolderSeed(req).into_unconsumed_inputs(),
        ));
    }

    let pform = req.expected_principal.form_descriptor();
    let make_secret_blob = |state: &mut SubstituteStateInner,
                            record_kind: CustodyRecordKind,
                            branch: CustodyDerivationBranch,
                            form: SecretFormDescriptor,
                            bytes: Vec<u8>|
     -> Result<EncryptedSecretBlob, CustodyError> {
        let nonce = next_nonce(state);
        let header = make_blob_header(
            wrapping_key,
            header_params_from_plan(
                declaration.identifier(),
                declaration.emitted_blob_version(),
                plan,
                HeaderSlotSpec {
                    record_kind,
                    derivation_branch: branch,
                    principal_id_form: pform,
                    generation: state.active_wrapping_key_generation,
                    nonce,
                },
            ),
        )
        .map_err(|e| crypto_failure(declaration, op, e))?;
        let ciphertext_and_tag = encrypt_at_rest(wrapping_key, record_kind, nonce, bytes)
            .map_err(|e| crypto_failure(declaration, op, e))?;
        Ok(EncryptedSecretBlob {
            header,
            form_descriptor: form,
            nonce_counter: nonce,
            ciphertext_and_tag,
        })
    };

    let id_key_bytes = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"recovered-root-identity-key",
        &seed_bytes,
        CustodyRecordKind::RootIdentitySigningKey,
    )
    .map_err(|e| crypto_failure(declaration, op, e))?
    .to_vec();
    let pq_key_bytes = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"recovered-root-pq-anchor-key",
        &seed_bytes,
        CustodyRecordKind::RootPqAnchorKey,
    )
    .map_err(|e| crypto_failure(declaration, op, e))?
    .to_vec();

    let holder_seed_blob = make_secret_blob(
        state,
        CustodyRecordKind::HolderSeed,
        CustodyDerivationBranch::ControlAuthority,
        req.holder_seed.form_descriptor(),
        seed_bytes.clone(),
    )?;
    let identity_signing_blob = make_secret_blob(
        state,
        CustodyRecordKind::RootIdentitySigningKey,
        CustodyDerivationBranch::ControlAuthority,
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: id_key_bytes.len(),
        },
        id_key_bytes,
    )?;
    let pq_anchor_blob = make_secret_blob(
        state,
        CustodyRecordKind::RootPqAnchorKey,
        CustodyDerivationBranch::ControlAuthority,
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: pq_key_bytes.len(),
        },
        pq_key_bytes,
    )?;
    let publisher_blob = match req.publisher_derivation_seed {
        Some(pub_seed) => Some(make_secret_blob(
            state,
            CustodyRecordKind::PublisherDerivationSeed,
            CustodyDerivationBranch::PublisherIssuance,
            pub_seed.form_descriptor(),
            pub_seed.expose_secret_bytes().to_vec(),
        )?),
        None => None,
    };

    let mut recovered_env_blobs = BTreeMap::new();
    let mut recovered_env_keys = BTreeMap::new();
    for alg in req.target_envelope_algebras {
        let (sk_product, pk_product) =
            synthesize_recovered_recipient_secret_key(wrapping_key, alg, &seed_bytes)
                .map_err(|e| crypto_failure(declaration, op, e))?;
        let sk_form = sk_product.form_descriptor();
        let sk_view = sk_product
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
        let (_, encoded_sk) = encode_envelope_secret_view(&sk_view)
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
            encoded_sk,
        )
        .map_err(|e| crypto_failure(declaration, op, e))?;
        recovered_env_keys.insert(
            alg,
            ProvisionedRecipientEnvelopeKey {
                blob_header: header,
                public_key: pk_product.clone(),
            },
        );
        recovered_env_blobs.insert(
            alg,
            EncryptedEnvelopeSecretBlob {
                header,
                recipient_algebra: alg,
                secret_key_form: sk_form,
                public_key: pk_product,
                nonce_counter: nonce,
                ciphertext_and_tag,
            },
        );
    }

    let mut restored_envelopes = BTreeMap::new();
    let mut restored_headers = BTreeSet::new();
    for env in req.chain_recovered_envelopes {
        let credential_form = env
            .envelope
            .form_descriptor()
            .credential_form()
            .unwrap_or(CredentialForm::C12MpCat5Asset);
        let nonce = next_nonce(state);
        let header = make_blob_header(
            wrapping_key,
            header_params_from_plan(
                declaration.identifier(),
                declaration.emitted_blob_version(),
                plan,
                HeaderSlotSpec {
                    record_kind: CustodyRecordKind::EntitlementEnvelopeRecord,
                    derivation_branch: CustodyDerivationBranch::DirectWrap,
                    principal_id_form: pform,
                    generation: state.active_wrapping_key_generation,
                    nonce,
                },
            ),
        )
        .map_err(|e| crypto_failure(declaration, op, e))?;
        let key = (
            canonical_entitlement_key(&env.entitlement_id),
            canonical_interval_key(&env.interval_index),
        );
        restored_headers.insert(header);
        restored_envelopes.insert(
            key,
            StoredEntitlementEnvelope {
                header,
                entitlement_id: env.entitlement_id,
                interval_index: env.interval_index,
                parameter_set_digest: env.parameter_set_digest,
                credential_form,
                envelope: env.envelope,
            },
        );
    }

    let response = Box::new(RecoverRootFromHolderSeedResponse {
        recovery_mode: req.recovery_mode,
        recovered_principal: req.expected_principal.clone(),
        signing_scheme: req.signing_scheme,
        handshake_commitment: req.expected_handshake_commitment.clone(),
        pq_anchor_commitment: req.expected_pq_anchor_commitment.clone(),
        recovered_envelope_keys: recovered_env_keys,
        holder_seed_header: holder_seed_blob.header,
        identity_signing_header: identity_signing_blob.header,
        pq_anchor_header: pq_anchor_blob.header,
        publisher_seed_header: publisher_blob.as_ref().map(|b| b.header),
        restored_entitlement_headers: restored_headers,
    });
    Ok(PreparedCustodyMutation::RecoverRootFromHolderSeed(
        Box::new(PreparedRecoverRootDelta {
            principal_id: req.expected_principal,
            holder_seed_fingerprint: holder_seed_fp,
            holder_seed: holder_seed_blob,
            signing_scheme: req.signing_scheme,
            handshake_commitment: req.expected_handshake_commitment,
            identity_signing_key: identity_signing_blob,
            pq_anchor_commitment: req.expected_pq_anchor_commitment,
            pq_anchor_key: pq_anchor_blob,
            publisher_derivation_seed: publisher_blob,
            recipient_envelope_keys: recovered_env_blobs,
            restored_envelopes,
            response,
        }),
    ))
}

fn scrub_role_bucket(bucket: &mut RoleCustodyBucket) -> u32 {
    let mut erased = 0_u32;
    for opt_blob in [
        &mut bucket.holder_seed,
        &mut bucket.root_identity_signing_key,
        &mut bucket.root_pq_anchor_key,
        &mut bucket.publisher_derivation_seed,
        &mut bucket.device_signer_key,
    ] {
        if let Some(mut blob) = opt_blob.take() {
            scrub_secret_blob(&mut blob);
            erased = erased.saturating_add(1_u32);
        }
    }
    let env_keys = std::mem::take(&mut bucket.recipient_envelope_keys);
    for mut blob in env_keys.into_values() {
        scrub_envelope_secret_blob(&mut blob);
        erased = erased.saturating_add(1_u32);
    }
    let iss = std::mem::take(&mut bucket.issuance_secrets);
    for mut blob in iss.into_values() {
        scrub_issuance_blob(&mut blob);
        erased = erased.saturating_add(1_u32);
    }
    *bucket = RoleCustodyBucket::default();
    erased
}

pub(super) fn apply_recover_root(
    state: &mut SubstituteStateInner,
    delta: PreparedRecoverRootDelta,
) -> SettledCustodyOutput {
    let bucket = state.roles.entry(DeviceRole::Root).or_default();
    let mut erased = 0_u32;
    for opt_blob in [
        &mut bucket.holder_seed,
        &mut bucket.root_identity_signing_key,
        &mut bucket.root_pq_anchor_key,
        &mut bucket.publisher_derivation_seed,
    ] {
        if let Some(mut blob) = opt_blob.take() {
            bucket.active_headers.remove(&blob.header);
            scrub_secret_blob(&mut blob);
            erased = erased.saturating_add(1_u32);
        }
    }
    let old_env_keys = std::mem::take(&mut bucket.recipient_envelope_keys);
    for mut blob in old_env_keys.into_values() {
        bucket.active_headers.remove(&blob.header);
        scrub_envelope_secret_blob(&mut blob);
        erased = erased.saturating_add(1_u32);
    }
    bucket.staged_upgrade = None;
    state.erased_secret_buffer_count = state.erased_secret_buffer_count.saturating_add(erased);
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
    for (alg, blob) in delta.recipient_envelope_keys {
        bucket.active_headers.insert(blob.header);
        bucket.recipient_envelope_keys.insert(alg, blob);
    }
    for (key, rec) in delta.restored_envelopes {
        if let Some(old) = bucket.entitlement_envelopes.remove(&key) {
            bucket.active_headers.remove(&old.header);
        }
        bucket.active_headers.insert(rec.header);
        bucket.entitlement_envelopes.insert(key, rec);
    }
    SettledCustodyOutput::RecoverRootFromHolderSeed(delta.response)
}

pub(super) fn prepare_purge_revoked(
    declaration: &CustodyMemberDeclaration,
    state: &SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: PurgeRevokedDeviceCustodyRequest,
) -> InternalMutationPrepareReturn {
    let op = CustodyOperationKind::PurgeRevokedDeviceCustody;
    let role = plan.device_role();
    let active_ok = state.roles.get(&role).is_some_and(|bucket| {
        if bucket.principal_id.as_ref() != Some(&req.principal_id) {
            return false;
        }
        match &req.entitlement_scope_filter {
            None => req
                .target_blob_headers
                .iter()
                .all(|hdr| bucket.active_headers.contains(hdr)),
            Some(filter_id) => req.target_blob_headers.iter().all(|hdr| {
                bucket.active_headers.contains(hdr)
                    && bucket
                        .entitlement_envelopes
                        .values()
                        .any(|rec| rec.header == *hdr && rec.entitlement_id == *filter_id)
            }),
        }
    });
    if !active_ok {
        return Err(pre_custody_refusal(
            declaration.identifier(),
            op,
            PreCustodyDisposition::ValueRefusal,
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                operation_kind: op,
            },
            CustodyFamilyInput::PurgeRevokedDeviceCustody(req).into_unconsumed_inputs(),
        ));
    }

    if let Some(presence_nonce) = req.presence_confirmation_nonce {
        let _ = presence_nonce
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            })
            .map_err(|_| {
                crypto_failure(
                    declaration,
                    op,
                    CustodySubstituteMemberError::CipherIntegrityCorrupted {
                        record_kind: CustodyRecordKind::HolderSeed,
                    },
                )
            })?;
    }

    let retire_wrapping_key = req.entitlement_scope_filter.is_none();
    let purged_record_count = u32::try_from(req.target_blob_headers.len()).unwrap_or(u32::MAX);
    let response = PurgeRevokedDeviceCustodyResponse {
        device_role: role,
        blob_version: plan.expected_blob_version(),
        principal_id: req.principal_id,
        purged_blob_headers: req.target_blob_headers.clone(),
        purged_record_count,
        wrapping_key_retired: retire_wrapping_key,
    };
    Ok(PreparedCustodyMutation::PurgeRevokedDeviceCustody(
        Box::new(PreparedPurgeDelta {
            device_role: role,
            target_headers: req.target_blob_headers,
            retire_wrapping_key,
            response,
        }),
    ))
}

pub(super) fn apply_purge_revoked(
    state: &mut SubstituteStateInner,
    delta: PreparedPurgeDelta,
) -> SettledCustodyOutput {
    let bucket = state.roles.entry(delta.device_role).or_default();
    if delta.retire_wrapping_key {
        let erased = scrub_role_bucket(bucket);
        state.erased_secret_buffer_count = state.erased_secret_buffer_count.saturating_add(erased);
        state.retired_wrapping_key_count = state.retired_wrapping_key_count.saturating_add(1_u32);
    } else {
        for hdr in &delta.target_headers {
            bucket.active_headers.remove(hdr);
        }
        bucket
            .entitlement_envelopes
            .retain(|_, rec| !delta.target_headers.contains(&rec.header));
    }
    SettledCustodyOutput::PurgeRevokedDeviceCustody(delta.response)
}

pub(super) fn apply_prepared_mutation(
    state: &mut SubstituteStateInner,
    mutation: PreparedCustodyMutation,
) -> SettledCustodyOutput {
    match mutation {
        PreparedCustodyMutation::ProvisionRootAuthority(d) => apply_provision_root(state, *d),
        PreparedCustodyMutation::ProvisionDeviceAndEnvelopeSecrets(d) => {
            apply_provision_device(state, *d)
        }
        PreparedCustodyMutation::StoreErasedRzIssuanceSecret(d) => apply_store_issuance(state, *d),
        PreparedCustodyMutation::PersistEntitlementEnvelope(d) => {
            apply_persist_entitlement(state, *d)
        }
        PreparedCustodyMutation::VerifyAndStageInPlaceUpgrade(d) => apply_verify_upgrade(state, *d),
        PreparedCustodyMutation::FinalizeVerifiedUpgrade(d) => apply_finalize_upgrade(state, *d),
        PreparedCustodyMutation::RecoverRootFromHolderSeed(d) => apply_recover_root(state, *d),
        PreparedCustodyMutation::PurgeRevokedDeviceCustody(d) => apply_purge_revoked(state, *d),
    }
}
