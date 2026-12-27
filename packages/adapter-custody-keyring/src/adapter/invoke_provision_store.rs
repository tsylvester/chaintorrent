//! Provisioning, single-use `R_Z`-erased issuance storage, and entitlement-envelope persistence handlers for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use custody_port::declaration::{
    CustodyBlobHeader, CustodyDerivationBranch, CustodyOperationKind, CustodyRecordKind,
    CustodyStagePlanParams, DeviceRole, RecipientEnvelopeAlgebra,
};
use custody_port::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition,
    PreCustodyRefusalDetail,
};
use custody_port::port::{
    CustodyFamilyOutput, ProvisionDeviceAndEnvelopeSecretsRequest,
    ProvisionDeviceAndEnvelopeSecretsResponse, ProvisionRootAuthorityRequest,
    ProvisionRootAuthorityResponse, ProvisionedRecipientEnvelopeKey,
};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductReceiptParams;
use protocol_products::key_commitment::SignatureSchemeId;
use zeroize::Zeroizing;

use crate::error::{KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyErrorOutcome};

use super::blob_frame::encode_custody_blob_frame;
use super::inner_calls::{
    derive_kdf_bytes, draw_entropy_bytes, empty_unconsumed, wrap_keyring_error,
};
use super::interface::{
    CloneableCustodyOutput, EncodeCustodyBlobFrameDeps, EncodeCustodyBlobFrameParams,
    EncodeCustodyBlobFramePayload, KeyringCustodyAdapter, MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES,
    RoleState, SettledCallOutcome, SettledCallRecord, StoredEnvelopeKeyRecord, StoredSecretRecord,
};
use super::invoke_validation::{
    BlobHeaderSpec, build_header, derive_handshake_commitment, derive_principal_from_bytes,
    make_fingerprint, make_nonzero_64, pre_custody_refusal,
};
use super::product_codec::{
    derive_pq_commitment_from_bytes, derive_recipient_public_key, encode_envelope_secret_view,
};

pub(super) fn lock_state(
    adapter: &KeyringCustodyAdapter,
) -> std::sync::MutexGuard<'_, super::interface::AdapterStateInner> {
    match adapter.state.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub(super) fn next_gen_and_nonce(adapter: &KeyringCustodyAdapter) -> (u64, u64) {
    let mut state = lock_state(adapter);
    let key_gen = state.active_wrapping_key_generation;
    let nonce = state.next_nonce_counter;
    state.next_nonce_counter = nonce.saturating_add(1_u64);
    (key_gen, nonce)
}

pub(super) fn seal_and_frame(
    adapter: &KeyringCustodyAdapter,
    op: CustodyOperationKind,
    key: StageIdempotencyKey,
    header: CustodyBlobHeader,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CustodyError> {
    let mut ct = plaintext.to_vec();
    if ct.len() < MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES {
        ct.resize(MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES, 0x5A_u8);
    }
    let framed = encode_custody_blob_frame(
        &EncodeCustodyBlobFrameDeps {},
        EncodeCustodyBlobFrameParams {
            max_custody_blob_bytes: adapter.settings.max_custody_blob_bytes(),
        },
        EncodeCustodyBlobFramePayload {
            header,
            ciphertext_bytes: ct,
        },
    )
    .map_err(|err| {
        wrap_keyring_error(
            op,
            CustodyFailedCapability::SlotFormAcceptance,
            CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
            Some(key),
            KeyringCustodyCause::BlobFraming {
                reason: match err.cause() {
                    KeyringCustodyCause::BlobFraming { reason, .. } => *reason,
                    KeyringCustodyCause::Declaration(_)
                    | KeyringCustodyCause::UpgradeVerification { .. }
                    | KeyringCustodyCause::BackupExportPresence { .. }
                    | KeyringCustodyCause::RecoveryVerification { .. }
                    | KeyringCustodyCause::CallDeadlineExpired { .. }
                    | KeyringCustodyCause::CredentialStore(_)
                    | KeyringCustodyCause::Filesystem(_)
                    | KeyringCustodyCause::IdempotencyStore(_)
                    | KeyringCustodyCause::AtRestCipher(_)
                    | KeyringCustodyCause::Entropy(_)
                    | KeyringCustodyCause::Kdf(_)
                    | KeyringCustodyCause::Signature(_)
                    | KeyringCustodyCause::Chain(_) => {
                        KeyringBlobFramingReason::CorruptPayloadEncoding
                    }
                },
                blob_version: Some(header.blob_version()),
                record_kind: Some(header.record_kind()),
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })?;
    Ok((framed, plaintext.to_vec()))
}

pub(super) async fn handle_provision_root_authority(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    fingerprint: InputFingerprint,
    req: Box<ProvisionRootAuthorityRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::ProvisionRootAuthority;
    let salt = draw_entropy_bytes(adapter, op, key, 32).await?;
    let principal_bytes = derive_kdf_bytes(
        adapter,
        op,
        key,
        &req.holder_seed,
        b"ct.keyring.root.principal.v1",
        true,
    )?;
    let id_key_bytes = match &req.identity_signing_secret {
        Some(secret) => Zeroizing::new(secret.expose_secret_bytes().to_vec()),
        None => derive_kdf_bytes(
            adapter,
            op,
            key,
            &req.holder_seed,
            b"ct.keyring.root.identity.v1",
            false,
        )?,
    };
    let pq_key_bytes = match &req.pq_anchor_secret {
        Some(secret) => Zeroizing::new(secret.expose_secret_bytes().to_vec()),
        None => derive_kdf_bytes(
            adapter,
            op,
            key,
            &req.holder_seed,
            b"ct.keyring.root.pq_anchor.v1",
            false,
        )?,
    };
    let hs_bytes = derive_kdf_bytes(
        adapter,
        op,
        key,
        &req.holder_seed,
        b"ct.keyring.root.handshake_commit.v1",
        true,
    )?;
    let pq_commit_bytes = derive_kdf_bytes(
        adapter,
        op,
        key,
        &req.holder_seed,
        b"ct.keyring.root.pq_commit.v1",
        true,
    )?;
    let holder_seed_fp_bytes = derive_kdf_bytes(
        adapter,
        op,
        key,
        &req.holder_seed,
        b"ct.keyring.root.seed_fp.v1",
        true,
    )?;
    let holder_seed_fp = make_fingerprint(&holder_seed_fp_bytes)?;
    let principal_id = derive_principal_from_bytes(req.principal_id_form, &principal_bytes)?;
    let handshake_commitment =
        derive_handshake_commitment(req.handshake_commitment_form, req.signing_scheme, &hs_bytes)?;
    let pq_anchor_commitment = derive_pq_commitment_from_bytes(
        op,
        req.pq_anchor_commitment_form,
        make_nonzero_64(&pq_commit_bytes),
    )?;

    let blob_version = adapter.settings.emitted_blob_version();
    let make_record = |record_kind: CustodyRecordKind,
                       derivation_branch: CustodyDerivationBranch,
                       form_descriptor: SecretFormDescriptor,
                       raw: &[u8]|
     -> Result<StoredSecretRecord, CustodyError> {
        let (key_gen, nonce) = next_gen_and_nonce(adapter);
        let header = build_header(
            BlobHeaderSpec {
                blob_version,
                plan,
                record_kind,
                derivation_branch,
                principal_id_form: req.principal_id_form,
                wrapping_key_generation: key_gen,
                nonce_counter: nonce,
            },
            &salt,
        )?;
        let (framed_bytes, sealed_key_material) = seal_and_frame(adapter, op, key, header, raw)?;
        Ok(StoredSecretRecord {
            header,
            form_descriptor,
            framed_bytes,
            sealed_key_material,
        })
    };

    let holder_rec = make_record(
        CustodyRecordKind::HolderSeed,
        CustodyDerivationBranch::ControlAuthority,
        req.holder_seed.form_descriptor(),
        req.holder_seed.expose_secret_bytes(),
    )?;
    let id_form = req.identity_signing_secret.as_ref().map_or(
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: id_key_bytes.len(),
        },
        |s| s.form_descriptor(),
    );
    let id_rec = make_record(
        CustodyRecordKind::RootIdentitySigningKey,
        CustodyDerivationBranch::ControlAuthority,
        id_form,
        &id_key_bytes,
    )?;
    let pq_form = req.pq_anchor_secret.as_ref().map_or(
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: pq_key_bytes.len(),
        },
        |s| s.form_descriptor(),
    );
    let pq_rec = make_record(
        CustodyRecordKind::RootPqAnchorKey,
        CustodyDerivationBranch::ControlAuthority,
        pq_form,
        &pq_key_bytes,
    )?;
    let pub_rec = match &req.publisher_derivation_seed {
        Some(pub_seed) => Some(make_record(
            CustodyRecordKind::PublisherDerivationSeed,
            CustodyDerivationBranch::PublisherIssuance,
            pub_seed.form_descriptor(),
            pub_seed.expose_secret_bytes(),
        )?),
        None => None,
    };

    let response = Box::new(ProvisionRootAuthorityResponse {
        principal_id: principal_id.clone(),
        signing_scheme: req.signing_scheme,
        handshake_commitment: handshake_commitment.clone(),
        pq_anchor_commitment: pq_anchor_commitment.clone(),
        holder_seed_header: holder_rec.header,
        identity_signing_header: id_rec.header,
        pq_anchor_header: pq_rec.header,
        publisher_seed_header: pub_rec.as_ref().map(|r| r.header),
    });

    {
        let mut state = lock_state(adapter);
        let bucket = state
            .roles
            .entry(DeviceRole::Root)
            .or_insert_with(RoleState::empty);
        bucket.principal_id = Some(principal_id);
        bucket.holder_seed_fingerprint = Some(holder_seed_fp);
        bucket.root_signing_scheme = Some(req.signing_scheme);
        bucket.root_handshake_commitment = Some(handshake_commitment);
        bucket.root_pq_anchor_commitment = Some(pq_anchor_commitment);
        bucket.active_headers.insert(holder_rec.header);
        bucket.active_headers.insert(id_rec.header);
        bucket.active_headers.insert(pq_rec.header);
        if let Some(ref p) = pub_rec {
            bucket.active_headers.insert(p.header);
        }
        bucket.holder_seed = Some(holder_rec);
        bucket.root_identity_signing_key = Some(id_rec);
        bucket.root_pq_anchor_key = Some(pq_rec);
        bucket.publisher_derivation_seed = pub_rec;
        state.settled_calls.insert(
            key,
            SettledCallRecord {
                operation_kind: op,
                fingerprint,
                outcome: SettledCallOutcome::Committed(
                    CloneableCustodyOutput::ProvisionRootAuthority(response.clone()),
                ),
            },
        );
    }

    Ok(CustodyFamilyOutput::ProvisionRootAuthority(response))
}

pub(super) async fn handle_provision_device_and_envelope_secrets(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    fingerprint: InputFingerprint,
    req: Box<ProvisionDeviceAndEnvelopeSecretsRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets;
    let role = plan.device_role();
    let salt = draw_entropy_bytes(adapter, op, key, 32).await?;
    let pform = req.principal_id.form_descriptor();
    let blob_version = adapter.settings.emitted_blob_version();

    let (signer_form, signer_bytes) = match &req.device_signing_secret {
        Some(secret) => (
            secret.form_descriptor(),
            Zeroizing::new(secret.expose_secret_bytes().to_vec()),
        ),
        None => (
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: 32,
            },
            salt.clone(),
        ),
    };
    let (key_gen, nonce) = next_gen_and_nonce(adapter);
    let signer_header = build_header(
        BlobHeaderSpec {
            blob_version,
            plan,
            record_kind: CustodyRecordKind::DeviceMlDsa87SignerKey,
            derivation_branch: CustodyDerivationBranch::EnvelopeSecrets,
            principal_id_form: pform,
            wrapping_key_generation: key_gen,
            nonce_counter: nonce,
        },
        &salt,
    )?;
    let (signer_framed, signer_sealed) =
        seal_and_frame(adapter, op, key, signer_header, &signer_bytes)?;
    let signer_record = StoredSecretRecord {
        header: signer_header,
        form_descriptor: signer_form,
        framed_bytes: signer_framed,
        sealed_key_material: signer_sealed,
    };
    let device_signer_commitment = derive_handshake_commitment(
        req.handshake_commitment_form,
        SignatureSchemeId::MlDsa87,
        &signer_bytes,
    )?;

    let mut all_sks = vec![req.primary_envelope_secret];
    for extra in req.additional_envelope_secrets.into_iter().flatten() {
        all_sks.push(extra);
    }

    let mut recipient_envelope_keys = BTreeMap::new();
    let mut stored_env_records = BTreeMap::new();
    for sk_product in all_sks {
        let sk_form = sk_product.form_descriptor();
        let Ok(alg) =
            RecipientEnvelopeAlgebra::try_from_envelope_algebra(sk_form.envelope_algebra())
        else {
            return Err(pre_custody_refusal(
                op,
                PreCustodyDisposition::ValueRefusal,
                PreCustodyRefusalDetail::PairwisePairingMaterialForbidden {
                    algebra: sk_form.envelope_algebra(),
                },
                empty_unconsumed(),
            ));
        };
        let sk_view = sk_product
            .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                accepted_form: sk_form,
            })
            .map_err(|_| {
                wrap_keyring_error(
                    op,
                    CustodyFailedCapability::RecipientEnvelopeStorage,
                    CustodyRecoveryAction::CorrectInputFormOrSelection,
                    Some(key),
                    KeyringCustodyCause::BlobFraming {
                        reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
                        blob_version: Some(blob_version),
                        record_kind: Some(CustodyRecordKind::RecipientEnvelopeSecret),
                    },
                    KeyringCustodyErrorOutcome::Recoverable {
                        disposition: PreCustodyDisposition::ValueRefusal,
                        unconsumed_inputs: empty_unconsumed(),
                    },
                )
            })?;
        let (suite_id, encoded_sk) = encode_envelope_secret_view(op, &sk_view)?;
        let raw_sk = Zeroizing::new(encoded_sk);
        let public_key = derive_recipient_public_key(op, alg, suite_id, make_nonzero_64(&raw_sk))?;
        let (env_gen, env_nonce) = next_gen_and_nonce(adapter);
        let env_header = build_header(
            BlobHeaderSpec {
                blob_version,
                plan,
                record_kind: CustodyRecordKind::RecipientEnvelopeSecret,
                derivation_branch: CustodyDerivationBranch::EnvelopeSecrets,
                principal_id_form: pform,
                wrapping_key_generation: env_gen,
                nonce_counter: env_nonce,
            },
            &salt,
        )?;
        let (framed_bytes, sealed_key_material) =
            seal_and_frame(adapter, op, key, env_header, &raw_sk)?;
        recipient_envelope_keys.insert(
            alg,
            ProvisionedRecipientEnvelopeKey {
                blob_header: env_header,
                public_key: public_key.clone(),
            },
        );
        stored_env_records.insert(
            alg,
            StoredEnvelopeKeyRecord {
                header: env_header,
                secret_key_form: sk_form,
                public_key,
                framed_bytes,
                sealed_key_material,
            },
        );
    }

    let response = Box::new(ProvisionDeviceAndEnvelopeSecretsResponse {
        device_role: role,
        principal_id: req.principal_id.clone(),
        device_signer_header: signer_header,
        device_signer_commitment: device_signer_commitment.clone(),
        recipient_envelope_keys,
    });

    {
        let mut state = lock_state(adapter);
        let bucket = state.roles.entry(role).or_insert_with(RoleState::empty);
        if bucket.principal_id.is_none() {
            bucket.principal_id = Some(req.principal_id);
        }
        bucket.device_signer_commitment = Some(device_signer_commitment);
        bucket.active_headers.insert(signer_header);
        bucket.device_signer_key = Some(signer_record);
        for (alg, rec) in stored_env_records {
            bucket.active_headers.insert(rec.header);
            bucket.recipient_envelope_keys.insert(alg, rec);
        }
        state.settled_calls.insert(
            key,
            SettledCallRecord {
                operation_kind: op,
                fingerprint,
                outcome: SettledCallOutcome::Committed(
                    CloneableCustodyOutput::ProvisionDeviceAndEnvelopeSecrets(response.clone()),
                ),
            },
        );
    }

    Ok(CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(
        response,
    ))
}
