//! Output-form projection, blob-header wire round-trip, product `decode_receipt`, `IW-02`/`IW-04`/`IW-05` verification expectations, and public settled-output slot encoding for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams,
};
use idempotency_store_port::declaration::OutcomeOutputSlotDeclaration;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexReceiptParams,
    ParameterSetDigestReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyProductReceiptParams;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyDeclarationError, CustodyOutputFormDescriptor,
    CustodyStagePlanParams, MIN_CUSTODY_KEY_GENERATION, RecipientEnvelopeAlgebra,
};
use crate::port::{CustodyFamilyOutput, CustodyOutputFormProjectionParams};

use super::interface::{
    CustodyOutputConformanceViolation, CustodyReconcileVerificationExpectation,
};

type ConformanceReturn = Result<(), CustodyOutputConformanceViolation>;

fn verify_blob_header(header: &CustodyBlobHeader) -> ConformanceReturn {
    let wire = header.encode_wire();
    let decoded = CustodyBlobHeader::decode_wire(&wire)
        .map_err(CustodyOutputConformanceViolation::BlobHeader)?;
    if decoded != *header {
        return Err(CustodyOutputConformanceViolation::BlobHeader(
            CustodyDeclarationError::EmptyBlobHeaderBytes,
        ));
    }
    Ok(())
}

fn verify_output_headers_and_receipts(output: &CustodyFamilyOutput) -> ConformanceReturn {
    let map_dep = |err| CustodyOutputConformanceViolation::DeploymentIdentity(Box::new(err));
    let map_key = |err| CustodyOutputConformanceViolation::KeyCommitment(Box::new(err));
    let map_env = |err| CustodyOutputConformanceViolation::EnvelopeForms(Box::new(err));

    match output {
        CustodyFamilyOutput::ProvisionRootAuthority(resp) => {
            verify_blob_header(&resp.holder_seed_header)?;
            verify_blob_header(&resp.identity_signing_header)?;
            verify_blob_header(&resp.pq_anchor_header)?;
            if let Some(pub_hdr) = &resp.publisher_seed_header {
                verify_blob_header(pub_hdr)?;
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
            verify_blob_header(&resp.device_signer_header)?;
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
                verify_blob_header(&entry.blob_header)?;
                let _ = entry
                    .public_key
                    .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                        accepted_form: entry.public_key.form_descriptor(),
                    })
                    .map_err(map_env)?;
            }
        }
        CustodyFamilyOutput::StoreErasedRzIssuanceSecret(resp) => {
            verify_blob_header(&resp.blob_header)?;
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
            verify_blob_header(&resp.blob_header)?;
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
                verify_blob_header(hdr)?;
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
            if let Some(pq_anchor) = &resp.verified_pq_anchor_commitment {
                let _ = pq_anchor
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: pq_anchor.form_descriptor(),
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
                verify_blob_header(hdr)?;
            }
            let _ = resp
                .principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: resp.principal_id.form_descriptor(),
                })
                .map_err(map_dep)?;
        }
        CustodyFamilyOutput::RecoverRootFromHolderSeed(resp) => {
            verify_blob_header(&resp.holder_seed_header)?;
            verify_blob_header(&resp.identity_signing_header)?;
            verify_blob_header(&resp.pq_anchor_header)?;
            if let Some(pub_hdr) = &resp.publisher_seed_header {
                verify_blob_header(pub_hdr)?;
            }
            for hdr in &resp.restored_entitlement_headers {
                verify_blob_header(hdr)?;
            }
            for entry in resp.recovered_envelope_keys.values() {
                verify_blob_header(&entry.blob_header)?;
                let _ = entry
                    .public_key
                    .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                        accepted_form: entry.public_key.form_descriptor(),
                    })
                    .map_err(map_env)?;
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
        }
        CustodyFamilyOutput::PurgeRevokedDeviceCustody(resp) => {
            for hdr in &resp.purged_blob_headers {
                verify_blob_header(hdr)?;
            }
            let _ = resp
                .principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: resp.principal_id.form_descriptor(),
                })
                .map_err(map_dep)?;
        }
        CustodyFamilyOutput::ReadCustodiedMaterial(resp) => {
            verify_blob_header(resp.material.blob_header())?;
        }
    }
    Ok(())
}

fn verify_expectation(
    output: &CustodyFamilyOutput,
    expectation: &CustodyReconcileVerificationExpectation,
) -> ConformanceReturn {
    match expectation {
        CustodyReconcileVerificationExpectation::Unconstrained => Ok(()),
        CustodyReconcileVerificationExpectation::InPlaceUpgrade(expected) => match output {
            CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(resp) => {
                let matches = resp.verified_principal == expected.expected_principal
                    && resp.verified_handshake_commitment == expected.expected_handshake_commitment
                    && resp.verified_pq_anchor_commitment == expected.expected_pq_anchor_commitment
                    && resp.verified_envelope_public_keys == expected.expected_envelope_public_keys
                    && resp.verified_held_suites == expected.expected_held_suites
                    && resp.verified_held_envelope_count
                        >= expected.min_verified_held_envelope_count;
                if matches {
                    Ok(())
                } else {
                    Err(
                        CustodyOutputConformanceViolation::UpgradeExpectationMismatch {
                            expected_principal: expected.expected_principal.clone(),
                            actual_principal: resp.verified_principal.clone(),
                            verified_held_envelope_count: resp.verified_held_envelope_count,
                            min_expected_count: expected.min_verified_held_envelope_count,
                        },
                    )
                }
            }
            CustodyFamilyOutput::ProvisionRootAuthority(_)
            | CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(_)
            | CustodyFamilyOutput::StoreErasedRzIssuanceSecret(_)
            | CustodyFamilyOutput::PersistEntitlementEnvelope(_)
            | CustodyFamilyOutput::FinalizeVerifiedUpgrade(_)
            | CustodyFamilyOutput::RecoverRootFromHolderSeed(_)
            | CustodyFamilyOutput::PurgeRevokedDeviceCustody(_)
            | CustodyFamilyOutput::ReadCustodiedMaterial(_) => Err(
                CustodyOutputConformanceViolation::UpgradeExpectationMismatch {
                    expected_principal: expected.expected_principal.clone(),
                    actual_principal: expected.expected_principal.clone(),
                    verified_held_envelope_count: 0,
                    min_expected_count: expected.min_verified_held_envelope_count,
                },
            ),
        },
        CustodyReconcileVerificationExpectation::FinalizeUpgrade(expected) => match output {
            CustodyFamilyOutput::FinalizeVerifiedUpgrade(resp) => {
                let matches = resp.principal_id == expected.expected_principal
                    && resp.active_blob_version == expected.expected_active_blob_version
                    && resp.retired_wrapping_key_generation >= MIN_CUSTODY_KEY_GENERATION;
                if matches {
                    Ok(())
                } else {
                    Err(
                        CustodyOutputConformanceViolation::FinalizeExpectationMismatch {
                            expected_principal: expected.expected_principal.clone(),
                            actual_principal: resp.principal_id.clone(),
                            expected_active_version: expected.expected_active_blob_version,
                            actual_active_version: resp.active_blob_version,
                            retired_wrapping_key_generation: resp.retired_wrapping_key_generation,
                        },
                    )
                }
            }
            CustodyFamilyOutput::ProvisionRootAuthority(_)
            | CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(_)
            | CustodyFamilyOutput::StoreErasedRzIssuanceSecret(_)
            | CustodyFamilyOutput::PersistEntitlementEnvelope(_)
            | CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(_)
            | CustodyFamilyOutput::RecoverRootFromHolderSeed(_)
            | CustodyFamilyOutput::PurgeRevokedDeviceCustody(_)
            | CustodyFamilyOutput::ReadCustodiedMaterial(_) => Err(
                CustodyOutputConformanceViolation::FinalizeExpectationMismatch {
                    expected_principal: expected.expected_principal.clone(),
                    actual_principal: expected.expected_principal.clone(),
                    expected_active_version: expected.expected_active_blob_version,
                    actual_active_version: expected.expected_active_blob_version,
                    retired_wrapping_key_generation: 0,
                },
            ),
        },
        CustodyReconcileVerificationExpectation::RootRecovery(expected) => match output {
            CustodyFamilyOutput::RecoverRootFromHolderSeed(resp) => {
                let actual_algebras: BTreeSet<RecipientEnvelopeAlgebra> =
                    resp.recovered_envelope_keys.keys().copied().collect();
                let matches = resp.recovery_mode == expected.expected_recovery_mode
                    && resp.recovered_principal == expected.expected_principal
                    && resp.handshake_commitment == expected.expected_handshake_commitment
                    && resp.pq_anchor_commitment == expected.expected_pq_anchor_commitment
                    && actual_algebras == expected.expected_envelope_algebras;
                if matches {
                    Ok(())
                } else {
                    Err(
                        CustodyOutputConformanceViolation::RootRecoveryExpectationMismatch {
                            expected_principal: expected.expected_principal.clone(),
                            actual_principal: resp.recovered_principal.clone(),
                            expected_mode: expected.expected_recovery_mode,
                            actual_mode: resp.recovery_mode,
                        },
                    )
                }
            }
            CustodyFamilyOutput::ProvisionRootAuthority(_)
            | CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(_)
            | CustodyFamilyOutput::StoreErasedRzIssuanceSecret(_)
            | CustodyFamilyOutput::PersistEntitlementEnvelope(_)
            | CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(_)
            | CustodyFamilyOutput::FinalizeVerifiedUpgrade(_)
            | CustodyFamilyOutput::PurgeRevokedDeviceCustody(_)
            | CustodyFamilyOutput::ReadCustodiedMaterial(_) => Err(
                CustodyOutputConformanceViolation::RootRecoveryExpectationMismatch {
                    expected_principal: expected.expected_principal.clone(),
                    actual_principal: expected.expected_principal.clone(),
                    expected_mode: expected.expected_recovery_mode,
                    actual_mode: expected.expected_recovery_mode,
                },
            ),
        },
    }
}

pub(super) fn verify_output_conformance_and_expectations(
    output: &CustodyFamilyOutput,
    plan_params: CustodyStagePlanParams,
    expected_output_form: CustodyOutputFormDescriptor,
    expectation: &CustodyReconcileVerificationExpectation,
) -> ConformanceReturn {
    let actual_output_form = output
        .project_output_form(CustodyOutputFormProjectionParams { plan_params })
        .map_err(CustodyOutputConformanceViolation::ProjectedForm)?;
    if actual_output_form != expected_output_form {
        return Err(CustodyOutputConformanceViolation::ExpectedFormMismatch {
            expected_form: Box::new(expected_output_form),
            actual_form: Box::new(actual_output_form),
        });
    }
    verify_output_headers_and_receipts(output)?;
    verify_expectation(output, expectation)
}

fn encode_public_output_receipt_bytes(
    output: &CustodyFamilyOutput,
    plan_params: CustodyStagePlanParams,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(plan_params.operation_kind().wire_code());
    bytes.push(plan_params.device_role().wire_code());
    bytes.push(plan_params.expected_blob_version().wire_code());
    match output {
        CustodyFamilyOutput::ProvisionRootAuthority(resp) => {
            bytes.extend_from_slice(&resp.holder_seed_header.encode_wire());
            bytes.extend_from_slice(&resp.identity_signing_header.encode_wire());
            bytes.extend_from_slice(&resp.pq_anchor_header.encode_wire());
            if let Some(pub_hdr) = &resp.publisher_seed_header {
                bytes.extend_from_slice(&pub_hdr.encode_wire());
            }
        }
        CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(resp) => {
            bytes.extend_from_slice(&resp.device_signer_header.encode_wire());
            for entry in resp.recipient_envelope_keys.values() {
                bytes.extend_from_slice(&entry.blob_header.encode_wire());
            }
        }
        CustodyFamilyOutput::StoreErasedRzIssuanceSecret(resp) => {
            bytes.extend_from_slice(&resp.blob_header.encode_wire());
            bytes.push(resp.issuance_origin.wire_code());
        }
        CustodyFamilyOutput::PersistEntitlementEnvelope(resp) => {
            bytes.extend_from_slice(&resp.blob_header.encode_wire());
        }
        CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(resp) => {
            bytes.push(resp.source_blob_version.wire_code());
            bytes.push(resp.target_blob_version.wire_code());
            bytes.extend_from_slice(&resp.verified_held_envelope_count.to_be_bytes());
            for hdr in &resp.staged_blob_headers {
                bytes.extend_from_slice(&hdr.encode_wire());
            }
        }
        CustodyFamilyOutput::FinalizeVerifiedUpgrade(resp) => {
            bytes.push(resp.source_blob_version.wire_code());
            bytes.push(resp.active_blob_version.wire_code());
            bytes.extend_from_slice(&resp.retired_blob_count.to_be_bytes());
            bytes.extend_from_slice(&resp.retired_wrapping_key_generation.to_be_bytes());
            for hdr in &resp.active_blob_headers {
                bytes.extend_from_slice(&hdr.encode_wire());
            }
        }
        CustodyFamilyOutput::RecoverRootFromHolderSeed(resp) => {
            bytes.push(resp.recovery_mode.wire_code());
            bytes.extend_from_slice(&resp.holder_seed_header.encode_wire());
            bytes.extend_from_slice(&resp.identity_signing_header.encode_wire());
            bytes.extend_from_slice(&resp.pq_anchor_header.encode_wire());
            if let Some(pub_hdr) = &resp.publisher_seed_header {
                bytes.extend_from_slice(&pub_hdr.encode_wire());
            }
            for hdr in &resp.restored_entitlement_headers {
                bytes.extend_from_slice(&hdr.encode_wire());
            }
        }
        CustodyFamilyOutput::PurgeRevokedDeviceCustody(resp) => {
            bytes.push(resp.blob_version.wire_code());
            bytes.extend_from_slice(&resp.purged_record_count.to_be_bytes());
            bytes.push(u8::from(resp.wrapping_key_retired));
            for hdr in &resp.purged_blob_headers {
                bytes.extend_from_slice(&hdr.encode_wire());
            }
        }
        CustodyFamilyOutput::ReadCustodiedMaterial(resp) => {
            bytes.extend_from_slice(&resp.material.blob_header().encode_wire());
        }
    }
    bytes
}

pub(super) fn build_public_settled_output_slots(
    output: &CustodyFamilyOutput,
    plan_params: CustodyStagePlanParams,
    slot_declarations: &[OutcomeOutputSlotDeclaration],
) -> Result<Vec<SettledOutputSlot>, IdempotencyPrimitiveError> {
    let base_bytes = encode_public_output_receipt_bytes(output, plan_params);
    let mut slots = Vec::with_capacity(slot_declarations.len());
    for decl in slot_declarations {
        let mut encoded_bytes = Vec::with_capacity(base_bytes.len().saturating_add(2));
        encoded_bytes.extend_from_slice(&decl.slot_index().to_be_bytes());
        encoded_bytes.extend_from_slice(&base_bytes);
        let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: decl.slot_index(),
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes,
        })?;
        slots.push(slot);
    }
    Ok(slots)
}
