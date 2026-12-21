//! [`CustodyFamilyOutput::project_output_form`] bridging emitted response wrappers onto canonical [`CustodyOutputFormDescriptor`] values.

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CustodyBlobVersion, CustodyDerivationBranch, CustodyOperationKind, CustodyOutputFormDescriptor,
    CustodyOutputSlot, CustodyRecordKind, CustodyStagePlanParams, DeviceRole,
    RecipientEnvelopeAlgebra,
};
use crate::error::{CustodyRefusalDetail, CustodyRefusedSlot};

use super::interface::{
    CustodyFamilyOutput, CustodyOutputFormProjectionParams, CustodyOutputFormProjectionReturn,
    MAX_CUSTODY_OPERATION_BLOB_HEADERS, MAX_CUSTODY_UPGRADE_HELD_ENVELOPES,
    PersistEntitlementEnvelopeResponse, ProvisionDeviceAndEnvelopeSecretsResponse,
    ProvisionRootAuthorityResponse, RefusalCheckReturn, RootAuthorityHeaders,
    StoreErasedRzIssuanceSecretResponse, VerifyAndStageInPlaceUpgradeResponse,
};
use super::project_output_read_and_lifecycle::{
    project_finalize_verified_upgrade, project_purge_revoked_device_custody,
    project_read_custodied_material, project_recover_root_from_holder_seed,
};
use super::projections_common::{
    check_blob_header_role, first_output_slot, narrow_recipient_public_key_algebra,
};

impl CustodyFamilyOutput {
    /// Projects `self` onto its canonical [`CustodyOutputFormDescriptor`] under `params.plan_params`, enforcing operation parity, role confinement, secret/pairwise guards, header consistency, and collection bounds (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
    pub fn project_output_form(
        &self,
        params: CustodyOutputFormProjectionParams,
    ) -> CustodyOutputFormProjectionReturn {
        let plan = params.plan_params;
        let expected_op = plan.operation_kind();
        if self.operation_kind() != expected_op {
            return Err(Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Output(first_output_slot(expected_op)),
                operation_kind: expected_op,
            }));
        }
        match self {
            Self::ProvisionRootAuthority(resp) => project_provision_root_authority(resp, plan),
            Self::ProvisionDeviceAndEnvelopeSecrets(resp) => {
                project_provision_device_and_envelope_secrets(resp, plan)
            }
            Self::StoreErasedRzIssuanceSecret(resp) => {
                project_store_erased_rz_issuance_secret(resp, plan)
            }
            Self::PersistEntitlementEnvelope(resp) => {
                project_persist_entitlement_envelope(resp, plan)
            }
            Self::VerifyAndStageInPlaceUpgrade(resp) => {
                project_verify_and_stage_in_place_upgrade(resp, plan)
            }
            Self::FinalizeVerifiedUpgrade(resp) => project_finalize_verified_upgrade(resp, plan),
            Self::RecoverRootFromHolderSeed(resp) => {
                project_recover_root_from_holder_seed(resp, plan)
            }
            Self::PurgeRevokedDeviceCustody(resp) => {
                project_purge_revoked_device_custody(resp, plan)
            }
            Self::ReadCustodiedMaterial(resp) => project_read_custodied_material(resp, plan),
        }
    }
}

pub(super) fn output_slot_refusal(
    output_slot: CustodyOutputSlot,
    operation_kind: CustodyOperationKind,
) -> Box<CustodyRefusalDetail> {
    Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
        refused_slot: CustodyRefusedSlot::Output(output_slot),
        operation_kind,
    })
}

pub(super) fn check_root_authority_headers(
    headers: RootAuthorityHeaders<'_>,
    expected_ver: CustodyBlobVersion,
    principal_form: PrincipalIdFormDescriptor,
    operation_kind: CustodyOperationKind,
) -> RefusalCheckReturn {
    check_blob_header_role(headers.holder_seed_header, DeviceRole::Root, operation_kind)?;
    check_blob_header_role(
        headers.identity_signing_header,
        DeviceRole::Root,
        operation_kind,
    )?;
    check_blob_header_role(headers.pq_anchor_header, DeviceRole::Root, operation_kind)?;
    if let Some(pub_hdr) = headers.publisher_seed_header {
        check_blob_header_role(pub_hdr, DeviceRole::Root, operation_kind)?;
    }
    let valid = headers.holder_seed_header.record_kind() == CustodyRecordKind::HolderSeed
        && headers.holder_seed_header.blob_version() == expected_ver
        && headers.holder_seed_header.principal_id_form() == principal_form
        && headers.identity_signing_header.record_kind()
            == CustodyRecordKind::RootIdentitySigningKey
        && headers.identity_signing_header.blob_version() == expected_ver
        && headers.identity_signing_header.principal_id_form() == principal_form
        && headers.pq_anchor_header.record_kind() == CustodyRecordKind::RootPqAnchorKey
        && headers.pq_anchor_header.blob_version() == expected_ver
        && headers.pq_anchor_header.principal_id_form() == principal_form
        && headers.publisher_seed_header.is_none_or(|hdr| {
            hdr.record_kind() == CustodyRecordKind::PublisherDerivationSeed
                && hdr.blob_version() == expected_ver
                && hdr.principal_id_form() == principal_form
        });
    if !valid {
        return Err(output_slot_refusal(
            CustodyOutputSlot::BlobHeader,
            operation_kind,
        ));
    }
    Ok(())
}

fn project_provision_root_authority(
    resp: &ProvisionRootAuthorityResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::ProvisionRootAuthority;
    let role = plan.device_role();
    if role == DeviceRole::Reader {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: Some(CustodyRecordKind::HolderSeed),
            derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
        }));
    }
    let principal_form = resp.principal_id.form_descriptor();
    check_root_authority_headers(
        RootAuthorityHeaders {
            holder_seed_header: &resp.holder_seed_header,
            identity_signing_header: &resp.identity_signing_header,
            pq_anchor_header: &resp.pq_anchor_header,
            publisher_seed_header: resp.publisher_seed_header.as_ref(),
        },
        plan.expected_blob_version(),
        principal_form,
        op,
    )?;
    if !resp
        .handshake_commitment
        .form_descriptor()
        .admits_scheme(resp.signing_scheme)
    {
        return Err(output_slot_refusal(
            CustodyOutputSlot::HandshakeCommitment,
            op,
        ));
    }
    Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority {
        blob_version: resp.holder_seed_header.blob_version(),
        principal_id_form: principal_form,
        handshake_commitment_form: resp.handshake_commitment.form_descriptor(),
        pq_anchor_form: resp.pq_anchor_commitment.form_descriptor(),
    })
}

fn project_provision_device_and_envelope_secrets(
    resp: &ProvisionDeviceAndEnvelopeSecretsResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets;
    let role = plan.device_role();
    if resp.device_role != role {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: None,
            derivation_branch: None,
        }));
    }
    check_blob_header_role(&resp.device_signer_header, role, op)?;
    for entry in resp.recipient_envelope_keys.values() {
        check_blob_header_role(&entry.blob_header, role, op)?;
    }
    for entry in resp.recipient_envelope_keys.values() {
        let _alg = narrow_recipient_public_key_algebra(&entry.public_key)?;
    }
    let Some(&primary_algebra) = resp.recipient_envelope_keys.keys().next() else {
        return Err(output_slot_refusal(
            CustodyOutputSlot::RecipientEnvelopePublicKey,
            op,
        ));
    };
    let expected_ver = plan.expected_blob_version();
    let principal_form = resp.principal_id.form_descriptor();
    if resp.device_signer_header.record_kind() != CustodyRecordKind::DeviceMlDsa87SignerKey
        || resp.device_signer_header.blob_version() != expected_ver
        || resp.device_signer_header.principal_id_form() != principal_form
    {
        return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
    }
    for (&algebra, entry) in &resp.recipient_envelope_keys {
        if entry.blob_header.record_kind() != CustodyRecordKind::RecipientEnvelopeSecret
            || entry.blob_header.blob_version() != expected_ver
            || entry.blob_header.principal_id_form() != principal_form
        {
            return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
        }
        if entry.public_key.form_descriptor() != algebra.public_key_form() {
            return Err(output_slot_refusal(
                CustodyOutputSlot::RecipientEnvelopePublicKey,
                op,
            ));
        }
    }
    Ok(
        CustodyOutputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
            device_role: resp.device_role,
            blob_version: resp.device_signer_header.blob_version(),
            principal_id_form: principal_form,
            handshake_commitment_form: resp.device_signer_commitment.form_descriptor(),
            recipient_envelope_algebra: primary_algebra,
        },
    )
}

fn project_store_erased_rz_issuance_secret(
    resp: &StoreErasedRzIssuanceSecretResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::StoreErasedRzIssuanceSecret;
    let role = plan.device_role();
    if role == DeviceRole::Reader {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: Some(CustodyRecordKind::ErasedRzIssuanceSecret),
            derivation_branch: Some(CustodyDerivationBranch::PublisherIssuance),
        }));
    }
    check_blob_header_role(&resp.blob_header, role, op)?;
    if resp.blob_header.record_kind() != CustodyRecordKind::ErasedRzIssuanceSecret
        || resp.blob_header.blob_version() != plan.expected_blob_version()
    {
        return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
    }
    let issuance_secret_form =
        IssuanceSecretFormDescriptor::from_credential_form(resp.credential_form);
    if resp.commit_receipt.commit_mode != SingleUseCommitMode::DurableStoreCustody
        || CustodyRecordKind::admit_erased_rz_single_use_issuance(
            role,
            resp.commit_receipt.form_descriptor,
            issuance_secret_form,
        )
        .is_err()
    {
        return Err(output_slot_refusal(
            CustodyOutputSlot::UpgradeOrLifecycleReceipt,
            op,
        ));
    }
    Ok(CustodyOutputFormDescriptor::StoreErasedRzIssuanceSecret {
        blob_version: resp.blob_header.blob_version(),
        issuance_secret_form,
    })
}

fn project_persist_entitlement_envelope(
    resp: &PersistEntitlementEnvelopeResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::PersistEntitlementEnvelope;
    let role = plan.device_role();
    check_blob_header_role(&resp.blob_header, role, op)?;
    if resp.blob_header.record_kind() != CustodyRecordKind::EntitlementEnvelopeRecord
        || resp.blob_header.blob_version() != plan.expected_blob_version()
    {
        return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
    }
    Ok(CustodyOutputFormDescriptor::PersistEntitlementEnvelope {
        device_role: resp.blob_header.device_role(),
        blob_version: resp.blob_header.blob_version(),
        entitlement_id_form: resp.entitlement_id.form_descriptor(),
        interval_index_form: resp.interval_index.form_descriptor(),
        credential_form: resp.credential_form,
    })
}

fn project_verify_and_stage_in_place_upgrade(
    resp: &VerifyAndStageInPlaceUpgradeResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::VerifyAndStageInPlaceUpgrade;
    let role = plan.device_role();
    if resp.device_role != role {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: None,
            derivation_branch: None,
        }));
    }
    if resp.staged_blob_headers.len() > MAX_CUSTODY_OPERATION_BLOB_HEADERS {
        return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
    }
    for header in &resp.staged_blob_headers {
        check_blob_header_role(header, role, op)?;
    }
    for public_key in resp.verified_envelope_public_keys.values() {
        let _alg = narrow_recipient_public_key_algebra(public_key)?;
    }
    let anchor_matches_role = match role {
        DeviceRole::Root => resp.verified_pq_anchor_commitment.is_some(),
        DeviceRole::Reader => resp.verified_pq_anchor_commitment.is_none(),
    };
    let verified_count = usize::try_from(resp.verified_held_envelope_count).unwrap_or(usize::MAX);
    if !anchor_matches_role
        || !resp
            .source_blob_version
            .supports_upgrade_to(resp.target_blob_version)
        || resp.target_blob_version != plan.expected_blob_version()
        || resp.verified_envelope_public_keys.is_empty()
        || verified_count > MAX_CUSTODY_UPGRADE_HELD_ENVELOPES
        || (verified_count == 0) != resp.verified_held_suites.is_empty()
        || resp.verified_held_suites.len() > verified_count
    {
        return Err(output_slot_refusal(
            CustodyOutputSlot::UpgradeOrLifecycleReceipt,
            op,
        ));
    }
    for (&algebra, public_key) in &resp.verified_envelope_public_keys {
        if public_key.form_descriptor() != algebra.public_key_form() {
            return Err(output_slot_refusal(
                CustodyOutputSlot::UpgradeOrLifecycleReceipt,
                op,
            ));
        }
    }
    for &suite in &resp.verified_held_suites {
        if !resp
            .verified_envelope_public_keys
            .contains_key(&RecipientEnvelopeAlgebra::for_credential_form(suite))
        {
            return Err(output_slot_refusal(
                CustodyOutputSlot::UpgradeOrLifecycleReceipt,
                op,
            ));
        }
    }
    let principal_form = resp.verified_principal.form_descriptor();
    if resp.staged_blob_headers.is_empty() {
        return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
    }
    for header in &resp.staged_blob_headers {
        if header.blob_version() != resp.target_blob_version
            || header.principal_id_form() != principal_form
        {
            return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
        }
    }
    Ok(CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade {
        device_role: resp.device_role,
        target_blob_version: resp.target_blob_version,
        principal_id_form: principal_form,
        verified_suites: resp.verified_held_suites.clone(),
    })
}
