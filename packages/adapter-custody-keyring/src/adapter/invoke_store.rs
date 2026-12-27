//! Single-use `R_Z`-erased issuance storage and entitlement-envelope persistence handlers for [`super`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use custody_port::declaration::{
    CustodyDerivationBranch, CustodyOperationKind, CustodyRecordKind, CustodyStagePlanParams,
    DeviceRole,
};
use custody_port::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition,
};
use custody_port::port::{
    CustodyFamilyInput, CustodyFamilyOutput, PersistEntitlementEnvelopeRequest,
    PersistEntitlementEnvelopeResponse, StoreErasedRzIssuanceSecretRequest,
    StoreErasedRzIssuanceSecretResponse,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretProductReceiptParams};
use protocol_products::deployment_identity::DeploymentIdReceiptParams;
use zeroize::Zeroizing;

use crate::error::{KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyErrorOutcome};
use crate::settings::KeyringCustodySettingsField;

use super::inner_calls::{draw_entropy_bytes, empty_unconsumed, wrap_keyring_error};
use super::interface::{
    CloneableCustodyOutput, KeyringCustodyAdapter, RoleState, SettledCallOutcome,
    SettledCallRecord, StoredEntitlementRecord, StoredIssuanceRecord,
};
use super::invoke_provision_store::{lock_state, next_gen_and_nonce, seal_and_frame};
use super::invoke_validation::{
    BlobHeaderSpec, build_header, canonical_entitlement_key, canonical_interval_key,
};
use super::product_codec::encode_issuance_view;
use super::telemetry::emit_ceiling_reached_event;

fn canonical_deployment_key(dep: &protocol_products::deployment_identity::DeploymentId) -> Vec<u8> {
    dep.decode_receipt(DeploymentIdReceiptParams {
        accepted_form: dep.form_descriptor(),
    })
    .map(|v| v.bytes.to_vec())
    .unwrap_or_default()
}

pub(super) async fn handle_store_erased_rz_issuance_secret(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    fingerprint: InputFingerprint,
    req: Box<StoreErasedRzIssuanceSecretRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::StoreErasedRzIssuanceSecret;
    let salt = draw_entropy_bytes(adapter, op, key, 32).await?;
    let blob_version = adapter.settings.emitted_blob_version();
    let issuance_form = req.erased_rz_issuance_secret.form_descriptor();
    let raw_bytes = {
        let view = req
            .erased_rz_issuance_secret
            .decode_receipt(IssuanceSecretProductReceiptParams {
                accepted_form: issuance_form,
            })
            .map_err(|_| {
                wrap_keyring_error(
                    op,
                    CustodyFailedCapability::SingleUseIssuanceStorage,
                    CustodyRecoveryAction::CorrectInputFormOrSelection,
                    Some(key),
                    KeyringCustodyCause::BlobFraming {
                        reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
                        blob_version: Some(blob_version),
                        record_kind: Some(CustodyRecordKind::ErasedRzIssuanceSecret),
                    },
                    KeyringCustodyErrorOutcome::Recoverable {
                        disposition: PreCustodyDisposition::ValueRefusal,
                        unconsumed_inputs: empty_unconsumed(),
                    },
                )
            })?;
        Zeroizing::new(encode_issuance_view(op, &view)?)
    };

    let (key_gen, nonce) = next_gen_and_nonce(adapter);
    let header = build_header(
        BlobHeaderSpec {
            blob_version,
            plan,
            record_kind: CustodyRecordKind::ErasedRzIssuanceSecret,
            derivation_branch: CustodyDerivationBranch::PublisherIssuance,
            principal_id_form: req.principal_id_form,
            wrapping_key_generation: key_gen,
            nonce_counter: nonce,
        },
        &salt,
    )?;
    let (framed_bytes, sealed_key_material) = seal_and_frame(adapter, op, key, header, &raw_bytes)?;

    let commit_receipt = req
        .erased_rz_issuance_secret
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .map_err(|_| {
            wrap_keyring_error(
                op,
                CustodyFailedCapability::SingleUseIssuanceStorage,
                CustodyRecoveryAction::CorrectInputFormOrSelection,
                Some(key),
                KeyringCustodyCause::BlobFraming {
                    reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
                    blob_version: Some(blob_version),
                    record_kind: Some(CustodyRecordKind::ErasedRzIssuanceSecret),
                },
                KeyringCustodyErrorOutcome::Recoverable {
                    disposition: PreCustodyDisposition::PreEffectFailure,
                    unconsumed_inputs: empty_unconsumed(),
                },
            )
        })?;
    if let Some(extra_su) = req.accompanying_single_use {
        let _ = extra_su.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        });
    }

    let dep_key = (
        canonical_deployment_key(&req.deployment_id),
        req.credential_form,
    );
    let stored = StoredIssuanceRecord {
        header,
        deployment_id: req.deployment_id.clone(),
        credential_form: req.credential_form,
        parameter_set_digest: req.expected_parameter_set_digest.clone(),
        issuance_origin: req.issuance_origin,
        issuance_form,
        framed_bytes,
        sealed_key_material,
    };
    let response = Box::new(StoreErasedRzIssuanceSecretResponse {
        blob_header: header,
        deployment_id: req.deployment_id,
        credential_form: req.credential_form,
        parameter_set_digest: req.expected_parameter_set_digest,
        issuance_origin: req.issuance_origin,
        commit_receipt,
    });

    {
        let mut state = lock_state(adapter);
        let bucket = state
            .roles
            .entry(DeviceRole::Root)
            .or_insert_with(RoleState::empty);
        bucket.active_headers.insert(header);
        bucket.issuance_secrets.insert(dep_key, stored);
        state.settled_calls.insert(
            key,
            SettledCallRecord {
                operation_kind: op,
                fingerprint,
                outcome: SettledCallOutcome::Committed(
                    CloneableCustodyOutput::StoreErasedRzIssuanceSecret(response.clone()),
                ),
            },
        );
    }

    Ok(CustodyFamilyOutput::StoreErasedRzIssuanceSecret(response))
}

pub(super) async fn handle_persist_entitlement_envelope(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    fingerprint: InputFingerprint,
    req: Box<PersistEntitlementEnvelopeRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::PersistEntitlementEnvelope;
    let role = plan.device_role();
    let env_key = (
        canonical_entitlement_key(&req.entitlement_id),
        canonical_interval_key(&req.interval_index),
    );
    let max_entitlements = adapter.settings.max_entitlement_envelopes_per_holder();
    let ceiling_exceeded = {
        let state = lock_state(adapter);
        state.roles.get(&role).is_some_and(|bucket| {
            !bucket.entitlement_envelopes.contains_key(&env_key)
                && bucket.entitlement_envelopes.len() >= max_entitlements
        })
    };
    if ceiling_exceeded {
        emit_ceiling_reached_event(
            op,
            KeyringCustodySettingsField::MaxEntitlementEnvelopesPerHolder,
            max_entitlements,
        );
        return Err(wrap_keyring_error(
            op,
            CustodyFailedCapability::RecipientEnvelopeStorage,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            Some(key),
            KeyringCustodyCause::BlobFraming {
                reason: KeyringBlobFramingReason::OversizedPayload,
                blob_version: Some(adapter.settings.emitted_blob_version()),
                record_kind: Some(CustodyRecordKind::EntitlementEnvelopeRecord),
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: CustodyFamilyInput::PersistEntitlementEnvelope(req)
                    .into_unconsumed_inputs(),
            },
        ));
    }

    let salt = draw_entropy_bytes(adapter, op, key, 32).await?;
    let blob_version = adapter.settings.emitted_blob_version();
    let credential_form = req
        .envelope
        .form_descriptor()
        .credential_form()
        .unwrap_or(CredentialForm::C12MpCat5Asset);
    let (key_gen, nonce) = next_gen_and_nonce(adapter);
    let header = build_header(
        BlobHeaderSpec {
            blob_version,
            plan,
            record_kind: CustodyRecordKind::EntitlementEnvelopeRecord,
            derivation_branch: CustodyDerivationBranch::DirectWrap,
            principal_id_form: req.principal_id_form,
            wrapping_key_generation: key_gen,
            nonce_counter: nonce,
        },
        &salt,
    )?;
    let (framed_bytes, _) = seal_and_frame(adapter, op, key, header, &env_key.0)?;
    if let Some(presence_nonce) = req.presence_confirmation_nonce {
        let _ = presence_nonce.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        });
    }

    let stored = StoredEntitlementRecord {
        header,
        entitlement_id: req.entitlement_id.clone(),
        interval_index: req.interval_index.clone(),
        parameter_set_digest: req.parameter_set_digest.clone(),
        credential_form,
        envelope: req.envelope,
        framed_bytes,
    };
    let response = Box::new(PersistEntitlementEnvelopeResponse {
        blob_header: header,
        entitlement_id: req.entitlement_id,
        interval_index: req.interval_index,
        parameter_set_digest: req.parameter_set_digest,
        credential_form,
    });

    {
        let mut state = lock_state(adapter);
        let bucket = state.roles.entry(role).or_insert_with(RoleState::empty);
        if let Some(old) = bucket.entitlement_envelopes.remove(&env_key) {
            bucket.active_headers.remove(&old.header);
        }
        bucket.active_headers.insert(header);
        bucket.entitlement_envelopes.insert(env_key, stored);
        state.settled_calls.insert(
            key,
            SettledCallRecord {
                operation_kind: op,
                fingerprint,
                outcome: SettledCallOutcome::Committed(
                    CloneableCustodyOutput::PersistEntitlementEnvelope(response.clone()),
                ),
            },
        );
    }

    Ok(CustodyFamilyOutput::PersistEntitlementEnvelope(response))
}
