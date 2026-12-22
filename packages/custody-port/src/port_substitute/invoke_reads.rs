//! Encrypted and entitlement read-back handler for [`super::CustodyPortSubstitute`].

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::declaration::{
    CustodyMemberDeclaration, CustodyOperationKind, CustodyRecordKind, CustodyStagePlanParams,
};
use crate::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition,
    PreCustodyRefusalDetail,
};
use crate::port::{
    CustodiedIssuanceSecretMaterial, CustodiedMaterialView, CustodyFamilyOutput, CustodyReadQuery,
    ReadCustodiedMaterialRequest, ReadCustodiedMaterialResponse,
};

use super::crypto_and_codec::{decrypt_at_rest, decrypt_secret_wrapper};
use super::crypto_views::{decode_envelope_secret_product, decode_issuance_product};
use super::interface::CustodySubstituteMemberError;
use super::interface_substitute::SubstituteStateInner;
use super::invoke_validation::{
    canonical_deployment_key, canonical_entitlement_key, canonical_interval_key, empty_unconsumed,
    pre_custody_member_error, pre_custody_refusal,
};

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

pub(super) fn execute_read_custodied_material(
    wrapping_key: &SecretWrapper,
    declaration: &CustodyMemberDeclaration,
    state: &SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: ReadCustodiedMaterialRequest,
) -> Result<CustodyFamilyOutput, CustodyError> {
    let op = CustodyOperationKind::ReadCustodiedMaterial;
    let role = plan.device_role();
    let record_kind = req.query.record_kind();
    let missing_record = || {
        pre_custody_member_error(
            declaration.identifier(),
            op,
            PreCustodyDisposition::ValueRefusal,
            CustodyFailedCapability::RoleAndSecretConfinement,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            CustodySubstituteMemberError::MissingCustodiedRecord {
                device_role: role,
                record_kind,
            },
            empty_unconsumed(),
        )
    };
    let check_header = |actual: crate::declaration::CustodyBlobHeader| -> Result<(), CustodyError> {
        if let Some(expected) = req.expected_blob_header
            && actual != expected
        {
            return Err(missing_record());
        }
        Ok(())
    };
    let Some(bucket) = state.roles.get(&role) else {
        if let CustodyReadQuery::EntitlementEnvelopeRecord {
            entitlement_id,
            expected_interval,
        } = req.query
        {
            return Err(pre_custody_refusal(
                declaration.identifier(),
                op,
                PreCustodyDisposition::ValueRefusal,
                PreCustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
                    device_role: role,
                    entitlement_id,
                    expected_interval,
                },
                empty_unconsumed(),
            ));
        }
        return Err(missing_record());
    };

    let material = match req.query {
        CustodyReadQuery::HolderSeed => {
            let blob = bucket.holder_seed.as_ref().ok_or_else(missing_record)?;
            check_header(blob.header)?;
            let holder_seed = decrypt_secret_wrapper(wrapping_key, blob)
                .map_err(|e| crypto_failure(declaration, op, e))?;
            CustodiedMaterialView::HolderSeed {
                blob_header: blob.header,
                holder_seed,
            }
        }
        CustodyReadQuery::RootIdentitySigningKey => {
            let blob = bucket
                .root_identity_signing_key
                .as_ref()
                .ok_or_else(missing_record)?;
            let handshake_commitment = bucket
                .root_handshake_commitment
                .clone()
                .ok_or_else(missing_record)?;
            check_header(blob.header)?;
            let signing_secret = decrypt_secret_wrapper(wrapping_key, blob)
                .map_err(|e| crypto_failure(declaration, op, e))?;
            CustodiedMaterialView::RootIdentitySigningKey {
                blob_header: blob.header,
                signing_secret,
                handshake_commitment,
            }
        }
        CustodyReadQuery::RootPqAnchorKey => {
            let blob = bucket
                .root_pq_anchor_key
                .as_ref()
                .ok_or_else(missing_record)?;
            let pq_anchor_commitment = bucket
                .root_pq_anchor_commitment
                .clone()
                .ok_or_else(missing_record)?;
            check_header(blob.header)?;
            let pq_anchor_secret = decrypt_secret_wrapper(wrapping_key, blob)
                .map_err(|e| crypto_failure(declaration, op, e))?;
            CustodiedMaterialView::RootPqAnchorKey {
                blob_header: blob.header,
                pq_anchor_secret,
                pq_anchor_commitment,
            }
        }
        CustodyReadQuery::PublisherDerivationSeed => {
            let blob = bucket
                .publisher_derivation_seed
                .as_ref()
                .ok_or_else(missing_record)?;
            check_header(blob.header)?;
            let publisher_seed = decrypt_secret_wrapper(wrapping_key, blob)
                .map_err(|e| crypto_failure(declaration, op, e))?;
            CustodiedMaterialView::PublisherDerivationSeed {
                blob_header: blob.header,
                publisher_seed,
            }
        }
        CustodyReadQuery::ErasedRzIssuanceSecret {
            deployment_id,
            credential_form,
        } => {
            let key = (canonical_deployment_key(&deployment_id), credential_form);
            let blob = bucket
                .issuance_secrets
                .get(&key)
                .ok_or_else(missing_record)?;
            check_header(blob.header)?;
            let mut plaintext = decrypt_at_rest(
                wrapping_key,
                CustodyRecordKind::ErasedRzIssuanceSecret,
                blob.nonce_counter,
                &blob.ciphertext_and_tag,
            )
            .map_err(|e| crypto_failure(declaration, op, e))?;
            let product = decode_issuance_product(blob.issuance_form, &plaintext);
            plaintext.fill(0_u8);
            let erased_rz_issuance_secret =
                product.map_err(|e| crypto_failure(declaration, op, e))?;
            CustodiedMaterialView::ErasedRzIssuanceSecret(Box::new(
                CustodiedIssuanceSecretMaterial {
                    blob_header: blob.header,
                    deployment_id: blob.deployment_id.clone(),
                    credential_form: blob.credential_form,
                    parameter_set_digest: blob.parameter_set_digest.clone(),
                    issuance_origin: blob.issuance_origin,
                    erased_rz_issuance_secret,
                },
            ))
        }
        CustodyReadQuery::DeviceMlDsa87SignerKey => {
            let blob = bucket
                .device_signer_key
                .as_ref()
                .ok_or_else(missing_record)?;
            let device_signer_commitment = bucket
                .device_signer_commitment
                .clone()
                .ok_or_else(missing_record)?;
            check_header(blob.header)?;
            let device_signing_secret = decrypt_secret_wrapper(wrapping_key, blob)
                .map_err(|e| crypto_failure(declaration, op, e))?;
            CustodiedMaterialView::DeviceMlDsa87SignerKey {
                blob_header: blob.header,
                device_signing_secret,
                device_signer_commitment,
            }
        }
        CustodyReadQuery::RecipientEnvelopeSecret { recipient_algebra } => {
            let blob = bucket
                .recipient_envelope_keys
                .get(&recipient_algebra)
                .ok_or_else(missing_record)?;
            check_header(blob.header)?;
            let mut plaintext = decrypt_at_rest(
                wrapping_key,
                CustodyRecordKind::RecipientEnvelopeSecret,
                blob.nonce_counter,
                &blob.ciphertext_and_tag,
            )
            .map_err(|e| crypto_failure(declaration, op, e))?;
            let product = decode_envelope_secret_product(blob.secret_key_form, &plaintext);
            plaintext.fill(0_u8);
            let secret_key = product.map_err(|e| crypto_failure(declaration, op, e))?;
            CustodiedMaterialView::RecipientEnvelopeSecret {
                blob_header: blob.header,
                recipient_algebra: blob.recipient_algebra,
                secret_key,
                public_key: blob.public_key.clone(),
            }
        }
        CustodyReadQuery::EntitlementEnvelopeRecord {
            entitlement_id,
            expected_interval,
        } => {
            let ent_key = canonical_entitlement_key(&entitlement_id);
            let found = match &expected_interval {
                Some(interval) => bucket
                    .entitlement_envelopes
                    .get(&(ent_key, canonical_interval_key(interval))),
                None => bucket
                    .entitlement_envelopes
                    .iter()
                    .find(|((k, _), _)| *k == ent_key)
                    .map(|(_, v)| v),
            };
            let Some(rec) = found else {
                return Err(pre_custody_refusal(
                    declaration.identifier(),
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
            if let Some(expected_hdr) = req.expected_blob_header
                && rec.header != expected_hdr
            {
                return Err(pre_custody_refusal(
                    declaration.identifier(),
                    op,
                    PreCustodyDisposition::ValueRefusal,
                    PreCustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
                        device_role: role,
                        entitlement_id,
                        expected_interval,
                    },
                    empty_unconsumed(),
                ));
            }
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
