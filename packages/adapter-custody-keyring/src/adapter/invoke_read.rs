//! `E-UX-05` `ReadCustodiedMaterial` handler enforcing `DeviceRole::Root` + `XA-02` local presence for backup export and framed blob verification for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use custody_port::declaration::{CustodyOperationKind, CustodyRecordKind, CustodyStagePlanParams};
use custody_port::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition,
    PreCustodyRefusalDetail,
};
use custody_port::port::{
    CustodiedIssuanceSecretMaterial, CustodiedMaterialView, CustodyFamilyOutput, CustodyReadQuery,
    ReadCustodiedMaterialRequest, ReadCustodiedMaterialResponse,
};
use protocol_products::deployment_identity::DeploymentIdReceiptParams;

use crate::error::{KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyErrorOutcome};

use super::blob_frame::decode_custody_blob_frame;
use super::inner_calls::{
    empty_unconsumed, verify_backup_export_presence_e_ux_05, wrap_keyring_error,
};
use super::interface::{
    DecodeCustodyBlobFrameDeps, DecodeCustodyBlobFrameParams, KeyringCustodyAdapter,
    StoredSecretRecord,
};
use super::invoke_provision_store::lock_state;
use super::invoke_validation::{
    canonical_entitlement_key, canonical_interval_key, pre_custody_refusal,
};
use super::product_codec::{decode_envelope_secret_product, decode_issuance_product};

fn canonical_deployment_key(dep: &protocol_products::deployment_identity::DeploymentId) -> Vec<u8> {
    dep.decode_receipt(DeploymentIdReceiptParams {
        accepted_form: dep.form_descriptor(),
    })
    .map(|v| v.bytes.to_vec())
    .unwrap_or_default()
}

pub(super) async fn handle_read_custodied_material(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    req: Box<ReadCustodiedMaterialRequest>,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::ReadCustodiedMaterial;
    let role = plan.device_role();

    match &req.query {
        CustodyReadQuery::HolderSeed => {
            verify_backup_export_presence_e_ux_05(
                adapter,
                plan,
                key,
                CustodyRecordKind::HolderSeed,
            )
            .await?;
        }
        CustodyReadQuery::PublisherDerivationSeed => {
            verify_backup_export_presence_e_ux_05(
                adapter,
                plan,
                key,
                CustodyRecordKind::PublisherDerivationSeed,
            )
            .await?;
        }
        CustodyReadQuery::RootIdentitySigningKey
        | CustodyReadQuery::RootPqAnchorKey
        | CustodyReadQuery::ErasedRzIssuanceSecret { .. }
        | CustodyReadQuery::DeviceMlDsa87SignerKey
        | CustodyReadQuery::RecipientEnvelopeSecret { .. }
        | CustodyReadQuery::EntitlementEnvelopeRecord { .. } => {}
    }

    let state = lock_state(adapter);
    let bucket = state.roles.get(&role);
    let missing_blob = |record_kind: CustodyRecordKind| {
        wrap_keyring_error(
            op,
            CustodyFailedCapability::SlotFormAcceptance,
            CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
            Some(key),
            KeyringCustodyCause::BlobFraming {
                reason: KeyringBlobFramingReason::TruncatedFrame,
                blob_version: Some(plan.expected_blob_version()),
                record_kind: Some(record_kind),
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    };
    let verify_frame = |raw: &[u8], expected_kind: CustodyRecordKind| -> Result<(), CustodyError> {
        let _ = decode_custody_blob_frame(
            &DecodeCustodyBlobFrameDeps {},
            DecodeCustodyBlobFrameParams {
                max_custody_blob_bytes: adapter.settings.max_custody_blob_bytes(),
                expected_device_role: role,
                readable_blob_versions: adapter.settings.readable_blob_versions().clone(),
                expected_record_kind: Some(expected_kind),
            },
            raw,
        )
        .map_err(|_| missing_blob(expected_kind))?;
        Ok(())
    };
    let rebuild_secret = |rec: &StoredSecretRecord| -> Result<SecretWrapper, CustodyError> {
        verify_frame(&rec.framed_bytes, rec.header.record_kind())?;
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: rec.form_descriptor,
            secret_bytes: rec.sealed_key_material.clone(),
        })
        .map_err(|_| missing_blob(rec.header.record_kind()))
    };

    let material = match req.query {
        CustodyReadQuery::HolderSeed => {
            let Some(rec) = bucket.and_then(|b| b.holder_seed.as_ref()) else {
                return Err(missing_blob(CustodyRecordKind::HolderSeed));
            };
            CustodiedMaterialView::HolderSeed {
                blob_header: rec.header,
                holder_seed: rebuild_secret(rec)?,
            }
        }
        CustodyReadQuery::RootIdentitySigningKey => {
            let Some(b) = bucket else {
                return Err(missing_blob(CustodyRecordKind::RootIdentitySigningKey));
            };
            let (Some(rec), Some(hc)) = (
                b.root_identity_signing_key.as_ref(),
                b.root_handshake_commitment.as_ref(),
            ) else {
                return Err(missing_blob(CustodyRecordKind::RootIdentitySigningKey));
            };
            CustodiedMaterialView::RootIdentitySigningKey {
                blob_header: rec.header,
                signing_secret: rebuild_secret(rec)?,
                handshake_commitment: hc.clone(),
            }
        }
        CustodyReadQuery::RootPqAnchorKey => {
            let Some(b) = bucket else {
                return Err(missing_blob(CustodyRecordKind::RootPqAnchorKey));
            };
            let (Some(rec), Some(pq)) = (
                b.root_pq_anchor_key.as_ref(),
                b.root_pq_anchor_commitment.as_ref(),
            ) else {
                return Err(missing_blob(CustodyRecordKind::RootPqAnchorKey));
            };
            CustodiedMaterialView::RootPqAnchorKey {
                blob_header: rec.header,
                pq_anchor_secret: rebuild_secret(rec)?,
                pq_anchor_commitment: pq.clone(),
            }
        }
        CustodyReadQuery::PublisherDerivationSeed => {
            let Some(rec) = bucket.and_then(|b| b.publisher_derivation_seed.as_ref()) else {
                return Err(missing_blob(CustodyRecordKind::PublisherDerivationSeed));
            };
            CustodiedMaterialView::PublisherDerivationSeed {
                blob_header: rec.header,
                publisher_seed: rebuild_secret(rec)?,
            }
        }
        CustodyReadQuery::ErasedRzIssuanceSecret {
            deployment_id,
            credential_form,
        } => {
            let lookup = (canonical_deployment_key(&deployment_id), credential_form);
            let Some(rec) = bucket.and_then(|b| b.issuance_secrets.get(&lookup)) else {
                return Err(missing_blob(CustodyRecordKind::ErasedRzIssuanceSecret));
            };
            verify_frame(&rec.framed_bytes, CustodyRecordKind::ErasedRzIssuanceSecret)?;
            let product = decode_issuance_product(op, rec.issuance_form, &rec.sealed_key_material)?;
            CustodiedMaterialView::ErasedRzIssuanceSecret(Box::new(
                CustodiedIssuanceSecretMaterial {
                    blob_header: rec.header,
                    deployment_id: rec.deployment_id.clone(),
                    credential_form: rec.credential_form,
                    parameter_set_digest: rec.parameter_set_digest.clone(),
                    issuance_origin: rec.issuance_origin,
                    erased_rz_issuance_secret: product,
                },
            ))
        }
        CustodyReadQuery::DeviceMlDsa87SignerKey => {
            let Some(b) = bucket else {
                return Err(missing_blob(CustodyRecordKind::DeviceMlDsa87SignerKey));
            };
            let (Some(rec), Some(hc)) = (
                b.device_signer_key.as_ref(),
                b.device_signer_commitment.as_ref(),
            ) else {
                return Err(missing_blob(CustodyRecordKind::DeviceMlDsa87SignerKey));
            };
            CustodiedMaterialView::DeviceMlDsa87SignerKey {
                blob_header: rec.header,
                device_signing_secret: rebuild_secret(rec)?,
                device_signer_commitment: hc.clone(),
            }
        }
        CustodyReadQuery::RecipientEnvelopeSecret { recipient_algebra } => {
            let Some(rec) = bucket.and_then(|b| b.recipient_envelope_keys.get(&recipient_algebra))
            else {
                return Err(missing_blob(CustodyRecordKind::RecipientEnvelopeSecret));
            };
            verify_frame(
                &rec.framed_bytes,
                CustodyRecordKind::RecipientEnvelopeSecret,
            )?;
            let sk =
                decode_envelope_secret_product(op, rec.secret_key_form, &rec.sealed_key_material)?;
            CustodiedMaterialView::RecipientEnvelopeSecret {
                blob_header: rec.header,
                recipient_algebra,
                secret_key: sk,
                public_key: rec.public_key.clone(),
            }
        }
        CustodyReadQuery::EntitlementEnvelopeRecord {
            entitlement_id,
            expected_interval,
        } => {
            let ent_key = canonical_entitlement_key(&entitlement_id);
            let matched = bucket.and_then(|b| match &expected_interval {
                Some(interval) => b
                    .entitlement_envelopes
                    .get(&(ent_key.clone(), canonical_interval_key(interval))),
                None => b
                    .entitlement_envelopes
                    .iter()
                    .find(|((k, _), _)| *k == ent_key)
                    .map(|(_, v)| v),
            });
            let Some(rec) = matched else {
                drop(state);
                return Err(pre_custody_refusal(
                    op,
                    PreCustodyDisposition::ValueRefusal,
                    PreCustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
                        device_role: role,
                        entitlement_id,
                        expected_interval,
                    },
                    empty_unconsumed(),
                ));
            };
            verify_frame(
                &rec.framed_bytes,
                CustodyRecordKind::EntitlementEnvelopeRecord,
            )?;
            CustodiedMaterialView::EntitlementEnvelopeRecord {
                blob_header: rec.header,
                entitlement_id: rec.entitlement_id.clone(),
                interval_index: rec.interval_index.clone(),
                parameter_set_digest: rec.parameter_set_digest.clone(),
                credential_form: rec.credential_form,
                envelope: rec.envelope.clone(),
            }
        }
    };

    Ok(CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
        ReadCustodiedMaterialResponse {
            device_role: role,
            material,
        },
    )))
}
