//! `IW-05` `RecoverRootFromHolderSeed`, `PurgeRevokedDeviceCustody`, and `E-UX-05` `ReadCustodiedMaterial` handlers for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use custody_port::declaration::{
    CustodyDerivationBranch, CustodyInputSlot, CustodyOperationKind, CustodyRecordKind,
    CustodyRecoveryMode, CustodyStagePlanParams, DeviceRole,
};
use custody_port::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusedSlot,
    PreCustodyDisposition, PreCustodyRefusalDetail,
};
use custody_port::port::{
    CustodyFamilyInput, CustodyFamilyOutput, ProvisionedRecipientEnvelopeKey,
    PurgeRevokedDeviceCustodyRequest, PurgeRevokedDeviceCustodyResponse,
    RecoverRootFromHolderSeedRequest, RecoverRootFromHolderSeedResponse,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductReceiptParams;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use zeroize::Zeroizing;

use crate::error::{
    KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyErrorOutcome,
    KeyringRecoveryVerificationReason,
};
use crate::settings::KeyringCustodySettingsField;

use super::inner_calls::{
    derive_kdf_bytes, draw_entropy_bytes, empty_unconsumed, wrap_keyring_error,
};
use super::interface::{
    CloneableCustodyOutput, KeyringCustodyAdapter, RoleState, SettledCallOutcome,
    SettledCallRecord, StoredEntitlementRecord, StoredEnvelopeKeyRecord, StoredSecretRecord,
};
use super::invoke_provision_store::{lock_state, next_gen_and_nonce, seal_and_frame};
use super::invoke_validation::{
    BlobHeaderSpec, build_header, canonical_entitlement_key, canonical_interval_key,
    make_fingerprint, make_nonzero_64, pre_custody_refusal,
};
use super::product_codec::{encode_envelope_secret_view, synthesize_recovered_envelope_keypair};
use super::telemetry::emit_ceiling_reached_event;

pub(super) async fn handle_recover_root_from_holder_seed(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    fingerprint: InputFingerprint,
    req: Box<RecoverRootFromHolderSeedRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::RecoverRootFromHolderSeed;
    let max_rec = adapter.settings.max_recovery_envelopes_per_call();
    if req.chain_recovered_envelopes.len() > max_rec {
        emit_ceiling_reached_event(
            op,
            KeyringCustodySettingsField::MaxRecoveryEnvelopesPerCall,
            max_rec,
        );
        return Err(wrap_keyring_error(
            op,
            CustodyFailedCapability::RootSeedAndEnvelopeRecovery,
            CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
            Some(key),
            KeyringCustodyCause::RecoveryVerification {
                recovery_mode: req.recovery_mode,
                principal_id_form: req.expected_principal.form_descriptor(),
                signing_scheme: req.signing_scheme,
                pq_anchor_form: req.expected_pq_anchor_commitment.form_descriptor(),
                reason: KeyringRecoveryVerificationReason::EnvelopeLimitExceeded,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: CustodyFamilyInput::RecoverRootFromHolderSeed(req)
                    .into_unconsumed_inputs(),
            },
        ));
    }

    if req.recovery_mode == CustodyRecoveryMode::ExplicitRotation
        && (req.signing_scheme != SignatureSchemeId::MlDsa87
            || req.expected_pq_anchor_commitment.form_descriptor()
                != PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
    {
        return Err(wrap_keyring_error(
            op,
            CustodyFailedCapability::RootSeedAndEnvelopeRecovery,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            Some(key),
            KeyringCustodyCause::RecoveryVerification {
                recovery_mode: req.recovery_mode,
                principal_id_form: req.expected_principal.form_descriptor(),
                signing_scheme: req.signing_scheme,
                pq_anchor_form: req.expected_pq_anchor_commitment.form_descriptor(),
                reason: KeyringRecoveryVerificationReason::ExplicitRotationRequiresMlDsa87,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: CustodyFamilyInput::RecoverRootFromHolderSeed(req)
                    .into_unconsumed_inputs(),
            },
        ));
    }

    let seed_fp_bytes = derive_kdf_bytes(
        adapter,
        op,
        key,
        &req.holder_seed,
        b"ct.keyring.root.seed_fp.v1",
        true,
    )?;
    let holder_seed_fp = make_fingerprint(&seed_fp_bytes)?;

    let conflict_principal = {
        let state = lock_state(adapter);
        if req.recovery_mode == CustodyRecoveryMode::PreserveBindings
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
        }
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
            op,
            PreCustodyDisposition::ValueRefusal,
            detail,
            CustodyFamilyInput::RecoverRootFromHolderSeed(req).into_unconsumed_inputs(),
        ));
    }

    let salt = draw_entropy_bytes(adapter, op, key, 32).await?;
    let id_key_bytes = derive_kdf_bytes(
        adapter,
        op,
        key,
        &req.holder_seed,
        b"ct.keyring.root.identity.v1",
        false,
    )?;
    let pq_key_bytes = derive_kdf_bytes(
        adapter,
        op,
        key,
        &req.holder_seed,
        b"ct.keyring.root.pq_anchor.v1",
        false,
    )?;
    let pform = req.expected_principal.form_descriptor();
    let blob_version = adapter.settings.emitted_blob_version();

    let make_rec = |record_kind: CustodyRecordKind,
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
                principal_id_form: pform,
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

    let holder_rec = make_rec(
        CustodyRecordKind::HolderSeed,
        CustodyDerivationBranch::ControlAuthority,
        req.holder_seed.form_descriptor(),
        req.holder_seed.expose_secret_bytes(),
    )?;
    let id_rec = make_rec(
        CustodyRecordKind::RootIdentitySigningKey,
        CustodyDerivationBranch::ControlAuthority,
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: id_key_bytes.len(),
        },
        &id_key_bytes,
    )?;
    let pq_rec = make_rec(
        CustodyRecordKind::RootPqAnchorKey,
        CustodyDerivationBranch::ControlAuthority,
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: pq_key_bytes.len(),
        },
        &pq_key_bytes,
    )?;
    let pub_rec = match &req.publisher_derivation_seed {
        Some(pub_seed) => Some(make_rec(
            CustodyRecordKind::PublisherDerivationSeed,
            CustodyDerivationBranch::PublisherIssuance,
            pub_seed.form_descriptor(),
            pub_seed.expose_secret_bytes(),
        )?),
        None => None,
    };

    let mut recovered_env_keys = BTreeMap::new();
    let mut stored_env_records = BTreeMap::new();
    for alg in req.target_envelope_algebras {
        let (sk_product, pk_product) =
            synthesize_recovered_envelope_keypair(op, alg, make_nonzero_64(&id_key_bytes))?;
        let sk_form = sk_product.form_descriptor();
        let sk_view = sk_product
            .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                accepted_form: sk_form,
            })
            .map_err(|_| {
                wrap_keyring_error(
                    op,
                    CustodyFailedCapability::RootSeedAndEnvelopeRecovery,
                    CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
                    Some(key),
                    KeyringCustodyCause::BlobFraming {
                        reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
                        blob_version: Some(blob_version),
                        record_kind: Some(CustodyRecordKind::RecipientEnvelopeSecret),
                    },
                    KeyringCustodyErrorOutcome::Recoverable {
                        disposition: PreCustodyDisposition::PreEffectFailure,
                        unconsumed_inputs: empty_unconsumed(),
                    },
                )
            })?;
        let (_, encoded_sk) = encode_envelope_secret_view(op, &sk_view)?;
        let raw_sk = Zeroizing::new(encoded_sk);
        let (key_gen, nonce) = next_gen_and_nonce(adapter);
        let env_header = build_header(
            BlobHeaderSpec {
                blob_version,
                plan,
                record_kind: CustodyRecordKind::RecipientEnvelopeSecret,
                derivation_branch: CustodyDerivationBranch::EnvelopeSecrets,
                principal_id_form: pform,
                wrapping_key_generation: key_gen,
                nonce_counter: nonce,
            },
            &salt,
        )?;
        let (framed_bytes, sealed_key_material) =
            seal_and_frame(adapter, op, key, env_header, &raw_sk)?;
        recovered_env_keys.insert(
            alg,
            ProvisionedRecipientEnvelopeKey {
                blob_header: env_header,
                public_key: pk_product.clone(),
            },
        );
        stored_env_records.insert(
            alg,
            StoredEnvelopeKeyRecord {
                header: env_header,
                secret_key_form: sk_form,
                public_key: pk_product,
                framed_bytes,
                sealed_key_material,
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
        let (key_gen, nonce) = next_gen_and_nonce(adapter);
        let env_header = build_header(
            BlobHeaderSpec {
                blob_version,
                plan,
                record_kind: CustodyRecordKind::EntitlementEnvelopeRecord,
                derivation_branch: CustodyDerivationBranch::DirectWrap,
                principal_id_form: pform,
                wrapping_key_generation: key_gen,
                nonce_counter: nonce,
            },
            &salt,
        )?;
        let map_key = (
            canonical_entitlement_key(&env.entitlement_id),
            canonical_interval_key(&env.interval_index),
        );
        let (framed_bytes, _) = seal_and_frame(adapter, op, key, env_header, &map_key.0)?;
        restored_headers.insert(env_header);
        restored_envelopes.insert(
            map_key,
            StoredEntitlementRecord {
                header: env_header,
                entitlement_id: env.entitlement_id,
                interval_index: env.interval_index,
                parameter_set_digest: env.parameter_set_digest,
                credential_form,
                envelope: env.envelope,
                framed_bytes,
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
        holder_seed_header: holder_rec.header,
        identity_signing_header: id_rec.header,
        pq_anchor_header: pq_rec.header,
        publisher_seed_header: pub_rec.as_ref().map(|r| r.header),
        restored_entitlement_headers: restored_headers,
    });

    {
        let mut state = lock_state(adapter);
        let bucket = state
            .roles
            .entry(DeviceRole::Root)
            .or_insert_with(RoleState::empty);
        bucket.principal_id = Some(req.expected_principal);
        bucket.holder_seed_fingerprint = Some(holder_seed_fp);
        bucket.root_signing_scheme = Some(req.signing_scheme);
        bucket.root_handshake_commitment = Some(req.expected_handshake_commitment);
        bucket.root_pq_anchor_commitment = Some(req.expected_pq_anchor_commitment);
        bucket.staged_upgrade = None;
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
        for (alg, rec) in stored_env_records {
            bucket.active_headers.insert(rec.header);
            bucket.recipient_envelope_keys.insert(alg, rec);
        }
        for (k, rec) in restored_envelopes {
            if let Some(old) = bucket.entitlement_envelopes.remove(&k) {
                bucket.active_headers.remove(&old.header);
            }
            bucket.active_headers.insert(rec.header);
            bucket.entitlement_envelopes.insert(k, rec);
        }
        state.settled_calls.insert(
            key,
            SettledCallRecord {
                operation_kind: op,
                fingerprint,
                outcome: SettledCallOutcome::Committed(
                    CloneableCustodyOutput::RecoverRootFromHolderSeed(response.clone()),
                ),
            },
        );
    }

    Ok(CustodyFamilyOutput::RecoverRootFromHolderSeed(response))
}

pub(super) fn handle_purge_revoked_device_custody(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    fingerprint: InputFingerprint,
    req: PurgeRevokedDeviceCustodyRequest,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::PurgeRevokedDeviceCustody;
    let role = plan.device_role();
    let mut state = lock_state(adapter);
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
        drop(state);
        return Err(pre_custody_refusal(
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
        let _ = presence_nonce.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        });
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

    let bucket = state.roles.entry(role).or_insert_with(RoleState::empty);
    if retire_wrapping_key {
        *bucket = RoleState::empty();
    } else {
        for hdr in &req.target_blob_headers {
            bucket.active_headers.remove(hdr);
        }
        bucket
            .entitlement_envelopes
            .retain(|_, rec| !req.target_blob_headers.contains(&rec.header));
    }
    state.settled_calls.insert(
        key,
        SettledCallRecord {
            operation_kind: op,
            fingerprint,
            outcome: SettledCallOutcome::Committed(
                CloneableCustodyOutput::PurgeRevokedDeviceCustody(response.clone()),
            ),
        },
    );

    Ok(CustodyFamilyOutput::PurgeRevokedDeviceCustody(response))
}
