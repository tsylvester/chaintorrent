//! Blob-header wire round-trip, protocol-product receipt decoding, and custody-protected material class verification helpers for [`super::contract_producer`].

use protocol_products::credential_forms::IssuanceSecretProductReceiptParams;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexReceiptParams,
    ParameterSetDigestReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, EnvelopePublicKeyProductReceiptParams,
    EnvelopeSecretKeyProductReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyDeclarationError, CustodyIdentifier, CustodyStagePlanParams,
};
use crate::port::{CustodiedMaterialView, CustodyFamilyOutput};

use super::interface_contract::{
    CustodyProducerContractCheck, CustodyProducerContractError, CustodyProducerFailureSummary,
};

pub(super) fn failure_summary(
    check: CustodyProducerContractCheck,
    identifier: CustodyIdentifier,
    plan_params: CustodyStagePlanParams,
    case_index: u32,
) -> CustodyProducerFailureSummary {
    CustodyProducerFailureSummary {
        check,
        identifier,
        operation_kind: plan_params.operation_kind(),
        device_role: plan_params.device_role(),
        case_index,
    }
}

fn verify_blob_header(
    header: &CustodyBlobHeader,
    expected_identifier: CustodyIdentifier,
    plan: CustodyStagePlanParams,
    case_index: u32,
) -> Result<(), CustodyProducerContractError> {
    let summary = failure_summary(
        CustodyProducerContractCheck::BlobHeaderWireRoundTrip,
        expected_identifier,
        plan,
        case_index,
    );
    let wire = header.encode_wire();
    let decoded = CustodyBlobHeader::decode_wire(&wire).map_err(|err| {
        CustodyProducerContractError::BlobHeaderCodec {
            summary,
            source: Box::new(err),
        }
    })?;
    if decoded != *header {
        return Err(CustodyProducerContractError::BlobHeaderCodec {
            summary,
            source: Box::new(CustodyDeclarationError::EmptyBlobHeaderBytes),
        });
    }
    if header.adapter_identifier() != expected_identifier
        || header.device_role() != plan.device_role()
        || header.blob_version() != plan.expected_blob_version()
    {
        return Err(CustodyProducerContractError::BlobHeaderCodec {
            summary,
            source: Box::new(CustodyDeclarationError::RootOnlyOperationRefusedOnReader {
                operation: plan.operation_kind(),
            }),
        });
    }
    Ok(())
}

pub(super) fn verify_output_products_and_custody(
    output: &CustodyFamilyOutput,
    identifier: CustodyIdentifier,
    plan: CustodyStagePlanParams,
    case_index: u32,
) -> Result<(), CustodyProducerContractError> {
    let decode_summary = failure_summary(
        CustodyProducerContractCheck::ProductWrapperReceiptDecode,
        identifier,
        plan,
        case_index,
    );
    let custody_summary = failure_summary(
        CustodyProducerContractCheck::CustodyProtectedMaterialClass,
        identifier,
        plan,
        case_index,
    );

    let map_dep = |err| CustodyProducerContractError::DeploymentIdentityDecode {
        summary: decode_summary,
        source: Box::new(err),
    };
    let map_key = |err| CustodyProducerContractError::KeyCommitmentDecode {
        summary: decode_summary,
        source: Box::new(err),
    };
    let map_cred = |err| CustodyProducerContractError::CredentialFormsDecode {
        summary: decode_summary,
        source: Box::new(err),
    };
    let map_env = |err| CustodyProducerContractError::EnvelopeFormsDecode {
        summary: decode_summary,
        source: Box::new(err),
    };
    let map_sec = |err| CustodyProducerContractError::SecretCustodyViolation {
        summary: custody_summary,
        source: err,
    };

    match output {
        CustodyFamilyOutput::ProvisionRootAuthority(resp) => {
            verify_blob_header(&resp.holder_seed_header, identifier, plan, case_index)?;
            verify_blob_header(&resp.identity_signing_header, identifier, plan, case_index)?;
            verify_blob_header(&resp.pq_anchor_header, identifier, plan, case_index)?;
            if let Some(pub_hdr) = &resp.publisher_seed_header {
                verify_blob_header(pub_hdr, identifier, plan, case_index)?;
            }
            let _ = resp
                .principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: resp.principal_id.form_descriptor(),
                })
                .map_err(map_dep)?;
            let _ = resp
                .handshake_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: resp.handshake_commitment.form_descriptor(),
                })
                .map_err(map_key)?;
            let _ = resp
                .pq_anchor_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: resp.pq_anchor_commitment.form_descriptor(),
                })
                .map_err(map_key)?;
        }
        CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(resp) => {
            verify_blob_header(&resp.device_signer_header, identifier, plan, case_index)?;
            let _ = resp
                .principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: resp.principal_id.form_descriptor(),
                })
                .map_err(map_dep)?;
            let _ = resp
                .device_signer_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: resp.device_signer_commitment.form_descriptor(),
                })
                .map_err(map_key)?;
            for entry in resp.recipient_envelope_keys.values() {
                verify_blob_header(&entry.blob_header, identifier, plan, case_index)?;
                let _ = entry
                    .public_key
                    .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                        accepted_form: entry.public_key.form_descriptor(),
                    })
                    .map_err(map_env)?;
            }
        }
        CustodyFamilyOutput::StoreErasedRzIssuanceSecret(resp) => {
            verify_blob_header(&resp.blob_header, identifier, plan, case_index)?;
            let _ = resp
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: resp.deployment_id.form_descriptor(),
                })
                .map_err(map_dep)?;
            let _ = resp
                .parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: resp.parameter_set_digest.form_descriptor(),
                })
                .map_err(map_dep)?;
        }
        CustodyFamilyOutput::PersistEntitlementEnvelope(resp) => {
            verify_blob_header(&resp.blob_header, identifier, plan, case_index)?;
            let _ = resp
                .entitlement_id
                .decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: resp.entitlement_id.form_descriptor(),
                })
                .map_err(map_dep)?;
            let _ = resp
                .interval_index
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: resp.interval_index.form_descriptor(),
                })
                .map_err(map_dep)?;
            let _ = resp
                .parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: resp.parameter_set_digest.form_descriptor(),
                })
                .map_err(map_dep)?;
        }
        CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(resp) => {
            for hdr in &resp.staged_blob_headers {
                verify_blob_header(hdr, identifier, plan, case_index)?;
            }
            let _ = resp
                .verified_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: resp.verified_principal.form_descriptor(),
                })
                .map_err(map_dep)?;
            let _ = resp
                .verified_handshake_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: resp.verified_handshake_commitment.form_descriptor(),
                })
                .map_err(map_key)?;
            if let Some(pq) = &resp.verified_pq_anchor_commitment {
                let _ = pq
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: pq.form_descriptor(),
                    })
                    .map_err(map_key)?;
            }
            for pk in resp.verified_envelope_public_keys.values() {
                let _ = pk
                    .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                        accepted_form: pk.form_descriptor(),
                    })
                    .map_err(map_env)?;
            }
        }
        CustodyFamilyOutput::FinalizeVerifiedUpgrade(resp) => {
            for hdr in &resp.active_blob_headers {
                verify_blob_header(hdr, identifier, plan, case_index)?;
            }
            let _ = resp
                .principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: resp.principal_id.form_descriptor(),
                })
                .map_err(map_dep)?;
        }
        CustodyFamilyOutput::RecoverRootFromHolderSeed(resp) => {
            verify_blob_header(&resp.holder_seed_header, identifier, plan, case_index)?;
            verify_blob_header(&resp.identity_signing_header, identifier, plan, case_index)?;
            verify_blob_header(&resp.pq_anchor_header, identifier, plan, case_index)?;
            if let Some(pub_hdr) = &resp.publisher_seed_header {
                verify_blob_header(pub_hdr, identifier, plan, case_index)?;
            }
            for hdr in &resp.restored_entitlement_headers {
                verify_blob_header(hdr, identifier, plan, case_index)?;
            }
            let _ = resp
                .recovered_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: resp.recovered_principal.form_descriptor(),
                })
                .map_err(map_dep)?;
            let _ = resp
                .handshake_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: resp.handshake_commitment.form_descriptor(),
                })
                .map_err(map_key)?;
            let _ = resp
                .pq_anchor_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: resp.pq_anchor_commitment.form_descriptor(),
                })
                .map_err(map_key)?;
            for entry in resp.recovered_envelope_keys.values() {
                verify_blob_header(&entry.blob_header, identifier, plan, case_index)?;
                let _ = entry
                    .public_key
                    .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                        accepted_form: entry.public_key.form_descriptor(),
                    })
                    .map_err(map_env)?;
            }
        }
        CustodyFamilyOutput::PurgeRevokedDeviceCustody(resp) => {
            for hdr in &resp.purged_blob_headers {
                verify_blob_header(hdr, identifier, plan, case_index)?;
            }
            let _ = resp
                .principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: resp.principal_id.form_descriptor(),
                })
                .map_err(map_dep)?;
        }
        CustodyFamilyOutput::ReadCustodiedMaterial(resp) => {
            verify_blob_header(resp.material.blob_header(), identifier, plan, case_index)?;
            match &resp.material {
                CustodiedMaterialView::HolderSeed { holder_seed, .. } => {
                    let _ = holder_seed.expose_for_custody().map_err(map_sec)?;
                }
                CustodiedMaterialView::RootIdentitySigningKey {
                    signing_secret,
                    handshake_commitment,
                    ..
                } => {
                    let _ = signing_secret.expose_for_custody().map_err(map_sec)?;
                    let _ = handshake_commitment
                        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                            accepted_form: handshake_commitment.form_descriptor(),
                        })
                        .map_err(map_key)?;
                }
                CustodiedMaterialView::RootPqAnchorKey {
                    pq_anchor_secret,
                    pq_anchor_commitment,
                    ..
                } => {
                    let _ = pq_anchor_secret.expose_for_custody().map_err(map_sec)?;
                    let _ = pq_anchor_commitment
                        .decode_receipt(PqKeyCommitmentReceiptParams {
                            accepted_form: pq_anchor_commitment.form_descriptor(),
                        })
                        .map_err(map_key)?;
                }
                CustodiedMaterialView::PublisherDerivationSeed { publisher_seed, .. } => {
                    let _ = publisher_seed.expose_for_custody().map_err(map_sec)?;
                }
                CustodiedMaterialView::ErasedRzIssuanceSecret(boxed) => {
                    let _ = boxed
                        .deployment_id
                        .decode_receipt(DeploymentIdReceiptParams {
                            accepted_form: boxed.deployment_id.form_descriptor(),
                        })
                        .map_err(map_dep)?;
                    let _ = boxed
                        .parameter_set_digest
                        .decode_receipt(ParameterSetDigestReceiptParams {
                            accepted_form: boxed.parameter_set_digest.form_descriptor(),
                        })
                        .map_err(map_dep)?;
                    let _ = boxed
                        .erased_rz_issuance_secret
                        .expose_for_custody()
                        .map_err(|err| CustodyProducerContractError::CredentialFormsDecode {
                            summary: custody_summary,
                            source: Box::new(err),
                        })?;
                    let _ = boxed
                        .erased_rz_issuance_secret
                        .decode_receipt(IssuanceSecretProductReceiptParams {
                            accepted_form: boxed.erased_rz_issuance_secret.form_descriptor(),
                        })
                        .map_err(map_cred)?;
                }
                CustodiedMaterialView::DeviceMlDsa87SignerKey {
                    device_signing_secret,
                    device_signer_commitment,
                    ..
                } => {
                    let _ = device_signing_secret
                        .expose_for_custody()
                        .map_err(map_sec)?;
                    let _ = device_signer_commitment
                        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                            accepted_form: device_signer_commitment.form_descriptor(),
                        })
                        .map_err(map_key)?;
                }
                CustodiedMaterialView::RecipientEnvelopeSecret {
                    secret_key,
                    public_key,
                    ..
                } => {
                    let _ = secret_key.expose_for_custody().map_err(|err| {
                        CustodyProducerContractError::EnvelopeFormsDecode {
                            summary: custody_summary,
                            source: Box::new(err),
                        }
                    })?;
                    let _ = secret_key
                        .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                            accepted_form: secret_key.form_descriptor(),
                        })
                        .map_err(map_env)?;
                    let _ = public_key
                        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                            accepted_form: public_key.form_descriptor(),
                        })
                        .map_err(map_env)?;
                }
                CustodiedMaterialView::EntitlementEnvelopeRecord {
                    entitlement_id,
                    interval_index,
                    parameter_set_digest,
                    envelope,
                    ..
                } => {
                    let _ = entitlement_id
                        .decode_receipt(EntitlementIdReceiptParams {
                            accepted_form: entitlement_id.form_descriptor(),
                        })
                        .map_err(map_dep)?;
                    let _ = interval_index
                        .decode_receipt(IntervalIndexReceiptParams {
                            accepted_form: interval_index.form_descriptor(),
                        })
                        .map_err(map_dep)?;
                    let _ = parameter_set_digest
                        .decode_receipt(ParameterSetDigestReceiptParams {
                            accepted_form: parameter_set_digest.form_descriptor(),
                        })
                        .map_err(map_dep)?;
                    let _ = envelope
                        .decode_receipt(EnvelopeProductReceiptParams {
                            accepted_form: envelope.form_descriptor(),
                        })
                        .map_err(map_env)?;
                }
            }
        }
    }
    Ok(())
}
