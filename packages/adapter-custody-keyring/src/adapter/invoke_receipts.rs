//! Borrow-only inbound Ring 1 product receipt decoding across all nine custody operations ahead of any single-use commit or state mutation for [`super`].

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use custody_port::declaration::CustodyInputSlot;
use custody_port::error::{CustodyRefusedSlot, PreCustodyRefusalDetail};
use custody_port::port::{CustodyFamilyInput, CustodyReadQuery};
use protocol_products::credential_forms::IssuanceSecretProductReceiptParams;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexReceiptParams,
    ParameterSetDigest, ParameterSetDigestReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams,
    EnvelopePublicKeyProductReceiptParams, EnvelopeSecretKeyProductReceiptParams, EnvelopeView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams,
};

use super::product_codec::issuance_view_parameter_set_digest;

fn extract_envelope_digest(view: &EnvelopeView) -> Option<&ParameterSetDigest> {
    match view {
        EnvelopeView::C12MpCat5AssetMlwe(m) | EnvelopeView::C12MpCat3AssetMlwe(m) => {
            Some(&m.parameter_set_digest)
        }
        EnvelopeView::BonehBoyenBls12_381AssetElGamal(m)
        | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(m) => Some(&m.parameter_set_digest),
        EnvelopeView::BonehBoyenBn254AssetElGamal(m)
        | EnvelopeView::BonehBoyenBn254EntitlementElGamal(m) => Some(&m.parameter_set_digest),
        EnvelopeView::AlternativeDDualEntitlement(m) => Some(&m.parameter_set_digest),
        EnvelopeView::MlKem1024PairwiseSecretSync(_)
        | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => None,
    }
}

pub(super) fn validate_all_input_receipts(
    input: &CustodyFamilyInput,
) -> Result<(), Box<PreCustodyRefusalDetail>> {
    let op = input.operation_kind();
    let receipt_err = |slot| {
        Box::new(PreCustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(slot),
            operation_kind: op,
        })
    };
    match input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => {
            req.holder_seed
                .expose_for_custody()
                .map_err(|_| receipt_err(CustodyInputSlot::HolderSeedMaterial))?;
            for secret in [
                req.identity_signing_secret.as_ref(),
                req.pq_anchor_secret.as_ref(),
                req.publisher_derivation_seed.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                secret
                    .expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::SigningSecretMaterial))?;
            }
        }
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
            req.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.principal_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::SigningSecretMaterial))?;
            if let Some(secret) = &req.device_signing_secret {
                secret
                    .expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::SigningSecretMaterial))?;
            }
            for key in std::iter::once(&req.primary_envelope_secret)
                .chain(req.additional_envelope_secrets.iter().flatten())
            {
                key.expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::RecipientEnvelopeSecret))?;
                key.decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                    accepted_form: key.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::RecipientEnvelopeSecret))?;
            }
        }
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
            req.deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: req.deployment_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            req.expected_parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: req.expected_parameter_set_digest.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            req.erased_rz_issuance_secret
                .expose_for_custody()
                .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            let view = req
                .erased_rz_issuance_secret
                .decode_receipt(IssuanceSecretProductReceiptParams {
                    accepted_form: req.erased_rz_issuance_secret.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            let actual_digest = issuance_view_parameter_set_digest(&view);
            if actual_digest != &req.expected_parameter_set_digest {
                return Err(Box::new(
                    PreCustodyRefusalDetail::IssuanceParameterSetDigestMismatch {
                        credential_form: req.credential_form,
                        issuance_form: req.erased_rz_issuance_secret.form_descriptor(),
                        expected_digest: req.expected_parameter_set_digest.clone(),
                        actual_digest: actual_digest.clone(),
                    },
                ));
            }
            if let Some(su) = &req.accompanying_single_use {
                let _ = su
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: su.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
                su.expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            }
        }
        CustodyFamilyInput::PersistEntitlementEnvelope(req) => {
            req.entitlement_id
                .decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: req.entitlement_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            req.interval_index
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: req.interval_index.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            req.parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: req.parameter_set_digest.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            let view = req
                .envelope
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: req.envelope.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            if extract_envelope_digest(&view) != Some(&req.parameter_set_digest) {
                return Err(receipt_err(CustodyInputSlot::EntitlementEnvelope));
            }
            if let Some(nonce) = &req.presence_confirmation_nonce {
                let _ = nonce
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: nonce.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            }
        }
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => {
            req.expected_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.expected_principal.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            req.expected_handshake_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: req.expected_handshake_commitment.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            if let Some(pq) = &req.expected_pq_anchor_commitment {
                pq.decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: pq.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
            for pk in req.expected_envelope_public_keys.values() {
                pk.decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: pk.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
            for target in &req.held_envelopes_to_verify {
                target
                    .entitlement_id
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: target.entitlement_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                target
                    .interval_index
                    .decode_receipt(IntervalIndexReceiptParams {
                        accepted_form: target.interval_index.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                target
                    .parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: target.parameter_set_digest.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                let expected_env_form =
                    EnvelopeProductFormDescriptor::from_credential_form(target.credential_form);
                let view = target
                    .envelope
                    .decode_receipt(EnvelopeProductReceiptParams {
                        accepted_form: expected_env_form,
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                if extract_envelope_digest(&view) != Some(&target.parameter_set_digest) {
                    return Err(receipt_err(CustodyInputSlot::EntitlementEnvelope));
                }
            }
            if let Some(nonce) = &req.presence_confirmation_nonce {
                let _ = nonce
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: nonce.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
        }
        CustodyFamilyInput::FinalizeVerifiedUpgrade(req) => {
            req.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.principal_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            if let Some(nonce) = &req.presence_confirmation_nonce {
                let _ = nonce
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: nonce.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            req.holder_seed
                .expose_for_custody()
                .map_err(|_| receipt_err(CustodyInputSlot::HolderSeedMaterial))?;
            if let Some(pub_seed) = &req.publisher_derivation_seed {
                pub_seed
                    .expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::HolderSeedMaterial))?;
            }
            req.expected_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.expected_principal.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
            req.expected_handshake_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: req.expected_handshake_commitment.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
            req.expected_pq_anchor_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: req.expected_pq_anchor_commitment.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
            for rec in &req.chain_recovered_envelopes {
                rec.entitlement_id
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: rec.entitlement_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                rec.interval_index
                    .decode_receipt(IntervalIndexReceiptParams {
                        accepted_form: rec.interval_index.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                rec.parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: rec.parameter_set_digest.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                let view = rec
                    .envelope
                    .decode_receipt(EnvelopeProductReceiptParams {
                        accepted_form: rec.envelope.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                if extract_envelope_digest(&view) != Some(&rec.parameter_set_digest) {
                    return Err(receipt_err(CustodyInputSlot::EntitlementEnvelope));
                }
            }
        }
        CustodyFamilyInput::PurgeRevokedDeviceCustody(req) => {
            req.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.principal_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            if let Some(ent_id) = &req.entitlement_scope_filter {
                ent_id
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: ent_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
            if let Some(nonce) = &req.presence_confirmation_nonce {
                let _ = nonce
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: nonce.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
        }
        CustodyFamilyInput::ReadCustodiedMaterial(req) => match &req.query {
            CustodyReadQuery::ErasedRzIssuanceSecret { deployment_id, .. } => {
                deployment_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: deployment_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
            CustodyReadQuery::EntitlementEnvelopeRecord {
                entitlement_id,
                expected_interval,
            } => {
                entitlement_id
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: entitlement_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
                if let Some(interval) = expected_interval {
                    interval
                        .decode_receipt(IntervalIndexReceiptParams {
                            accepted_form: interval.form_descriptor(),
                        })
                        .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
                }
            }
            CustodyReadQuery::HolderSeed
            | CustodyReadQuery::RootIdentitySigningKey
            | CustodyReadQuery::RootPqAnchorKey
            | CustodyReadQuery::PublisherDerivationSeed
            | CustodyReadQuery::DeviceMlDsa87SignerKey
            | CustodyReadQuery::RecipientEnvelopeSecret { .. } => {}
        },
    }
    Ok(())
}
