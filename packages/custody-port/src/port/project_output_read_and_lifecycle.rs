//! Output-form projection helpers for lifecycle, recovery, purge, and read responses in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobVersion, CustodyDerivationBranch, CustodyInputSlot,
    CustodyOperationKind, CustodyOutputFormDescriptor, CustodyOutputSlot, CustodyRecordKind,
    CustodyRecoveryMode, CustodyStagePlanParams, DeviceRole,
};
use crate::error::CustodyRefusalDetail;

use super::interface::{
    CustodiedMaterialView, CustodyOutputFormProjectionReturn, FinalizeVerifiedUpgradeResponse,
    MAX_CUSTODY_OPERATION_BLOB_HEADERS, MAX_CUSTODY_RECOVERY_ENVELOPES,
    PurgeRevokedDeviceCustodyResponse, ReadCustodiedMaterialResponse,
    RecoverRootFromHolderSeedResponse, RefusalCheckReturn, RootAuthorityHeaders,
};
use super::project_output_form::{check_root_authority_headers, output_slot_refusal};
use super::projections_common::{
    admit_entitlement_envelope_suite, check_blob_header_role, check_secret_not_memory_only,
    narrow_recipient_public_key_algebra, narrow_recipient_secret_key_algebra,
};

fn check_read_secret_matches_record(
    secret: &SecretWrapper,
    record_kind: CustodyRecordKind,
    input_slot: CustodyInputSlot,
) -> RefusalCheckReturn {
    check_secret_not_memory_only(secret, input_slot)?;
    let expected_kind: Option<SecretMaterialKind> = record_kind.secret_material_kind();
    if Some(secret.form_descriptor().material_kind()) != expected_kind {
        return Err(output_slot_refusal(
            CustodyOutputSlot::CustodiedMaterialView,
            CustodyOperationKind::ReadCustodiedMaterial,
        ));
    }
    Ok(())
}

fn check_bounded_non_empty_headers(
    headers: &BTreeSet<CustodyBlobHeader>,
    role: DeviceRole,
    expected_ver: CustodyBlobVersion,
    principal_form: PrincipalIdFormDescriptor,
    refused_slot: CustodyOutputSlot,
    operation_kind: CustodyOperationKind,
) -> RefusalCheckReturn {
    if headers.len() > MAX_CUSTODY_OPERATION_BLOB_HEADERS {
        return Err(output_slot_refusal(refused_slot, operation_kind));
    }
    for header in headers {
        check_blob_header_role(header, role, operation_kind)?;
    }
    if headers.is_empty() {
        return Err(output_slot_refusal(refused_slot, operation_kind));
    }
    for header in headers {
        if header.blob_version() != expected_ver || header.principal_id_form() != principal_form {
            return Err(output_slot_refusal(refused_slot, operation_kind));
        }
    }
    Ok(())
}

pub(super) fn project_finalize_verified_upgrade(
    resp: &FinalizeVerifiedUpgradeResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::FinalizeVerifiedUpgrade;
    let role = plan.device_role();
    if resp.device_role != role {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: None,
            derivation_branch: None,
        }));
    }
    let principal_form = resp.principal_id.form_descriptor();
    check_bounded_non_empty_headers(
        &resp.active_blob_headers,
        role,
        resp.active_blob_version,
        principal_form,
        CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        op,
    )?;
    if !resp
        .source_blob_version
        .supports_upgrade_to(resp.active_blob_version)
        || resp.active_blob_version != plan.expected_blob_version()
    {
        return Err(output_slot_refusal(
            CustodyOutputSlot::UpgradeOrLifecycleReceipt,
            op,
        ));
    }
    Ok(CustodyOutputFormDescriptor::FinalizeVerifiedUpgrade {
        device_role: resp.device_role,
        target_blob_version: resp.active_blob_version,
        principal_id_form: principal_form,
    })
}

pub(super) fn project_recover_root_from_holder_seed(
    resp: &RecoverRootFromHolderSeedResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::RecoverRootFromHolderSeed;
    let role = plan.device_role();
    if role == DeviceRole::Reader {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: Some(CustodyRecordKind::HolderSeed),
            derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
        }));
    }
    if resp.restored_entitlement_headers.len() > MAX_CUSTODY_RECOVERY_ENVELOPES {
        return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
    }
    let expected_ver = plan.expected_blob_version();
    let principal_form = resp.recovered_principal.form_descriptor();
    for entry in resp.recovered_envelope_keys.values() {
        check_blob_header_role(&entry.blob_header, role, op)?;
    }
    for header in &resp.restored_entitlement_headers {
        check_blob_header_role(header, role, op)?;
    }
    for entry in resp.recovered_envelope_keys.values() {
        let _alg = narrow_recipient_public_key_algebra(&entry.public_key)?;
    }
    check_root_authority_headers(
        RootAuthorityHeaders {
            holder_seed_header: &resp.holder_seed_header,
            identity_signing_header: &resp.identity_signing_header,
            pq_anchor_header: &resp.pq_anchor_header,
            publisher_seed_header: resp.publisher_seed_header.as_ref(),
        },
        expected_ver,
        principal_form,
        op,
    )?;
    if resp.recovered_envelope_keys.is_empty() {
        return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
    }
    for (&algebra, entry) in &resp.recovered_envelope_keys {
        if entry.blob_header.record_kind() != CustodyRecordKind::RecipientEnvelopeSecret
            || entry.blob_header.blob_version() != expected_ver
            || entry.blob_header.principal_id_form() != principal_form
            || entry.public_key.form_descriptor() != algebra.public_key_form()
        {
            return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
        }
    }
    for header in &resp.restored_entitlement_headers {
        if header.record_kind() != CustodyRecordKind::EntitlementEnvelopeRecord
            || header.blob_version() != expected_ver
            || header.principal_id_form() != principal_form
        {
            return Err(output_slot_refusal(CustodyOutputSlot::BlobHeader, op));
        }
    }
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
    if resp.recovery_mode == CustodyRecoveryMode::ExplicitRotation
        && (!resp
            .signing_scheme
            .has_pq_rotation_and_migration_authority()
            || resp.pq_anchor_commitment.form_descriptor()
                != PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
    {
        return Err(output_slot_refusal(
            CustodyOutputSlot::PqAnchorCommitment,
            op,
        ));
    }
    Ok(CustodyOutputFormDescriptor::RecoverRootFromHolderSeed {
        blob_version: resp.holder_seed_header.blob_version(),
        principal_id_form: principal_form,
        handshake_commitment_form: resp.handshake_commitment.form_descriptor(),
        pq_anchor_form: resp.pq_anchor_commitment.form_descriptor(),
    })
}

pub(super) fn project_purge_revoked_device_custody(
    resp: &PurgeRevokedDeviceCustodyResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::PurgeRevokedDeviceCustody;
    let role = plan.device_role();
    if resp.device_role != role {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: None,
            derivation_branch: None,
        }));
    }
    let principal_form = resp.principal_id.form_descriptor();
    check_bounded_non_empty_headers(
        &resp.purged_blob_headers,
        role,
        resp.blob_version,
        principal_form,
        CustodyOutputSlot::UpgradeOrLifecycleReceipt,
        op,
    )?;
    if resp.blob_version != plan.expected_blob_version() {
        return Err(output_slot_refusal(
            CustodyOutputSlot::UpgradeOrLifecycleReceipt,
            op,
        ));
    }
    Ok(CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
        device_role: resp.device_role,
        principal_id_form: principal_form,
    })
}

pub(super) fn project_read_custodied_material(
    resp: &ReadCustodiedMaterialResponse,
    plan: CustodyStagePlanParams,
) -> CustodyOutputFormProjectionReturn {
    let op = CustodyOperationKind::ReadCustodiedMaterial;
    let role = plan.device_role();
    let record_kind = resp.material.record_kind();
    if resp.device_role != role || !role.admits_record_kind(record_kind) {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: Some(record_kind),
            derivation_branch: None,
        }));
    }
    let header = resp.material.blob_header();
    check_blob_header_role(header, role, op)?;
    if header.record_kind() != record_kind || header.blob_version() != plan.expected_blob_version()
    {
        return Err(output_slot_refusal(
            CustodyOutputSlot::CustodiedMaterialView,
            op,
        ));
    }
    match &resp.material {
        CustodiedMaterialView::HolderSeed { holder_seed, .. } => {
            check_read_secret_matches_record(
                holder_seed,
                record_kind,
                CustodyInputSlot::HolderSeedMaterial,
            )?;
        }
        CustodiedMaterialView::RootIdentitySigningKey {
            signing_secret: secret,
            ..
        }
        | CustodiedMaterialView::RootPqAnchorKey {
            pq_anchor_secret: secret,
            ..
        }
        | CustodiedMaterialView::PublisherDerivationSeed {
            publisher_seed: secret,
            ..
        }
        | CustodiedMaterialView::DeviceMlDsa87SignerKey {
            device_signing_secret: secret,
            ..
        } => {
            check_read_secret_matches_record(
                secret,
                record_kind,
                CustodyInputSlot::SigningSecretMaterial,
            )?;
        }
        CustodiedMaterialView::ErasedRzIssuanceSecret(boxed) => {
            if boxed
                .erased_rz_issuance_secret
                .form_descriptor()
                .credential_form()
                != boxed.credential_form
            {
                return Err(output_slot_refusal(
                    CustodyOutputSlot::CustodiedMaterialView,
                    op,
                ));
            }
        }
        CustodiedMaterialView::RecipientEnvelopeSecret {
            recipient_algebra,
            secret_key,
            public_key,
            ..
        } => {
            let secret_alg = narrow_recipient_secret_key_algebra(secret_key)?;
            let public_alg = narrow_recipient_public_key_algebra(public_key)?;
            if secret_alg != *recipient_algebra || public_alg != *recipient_algebra {
                return Err(output_slot_refusal(
                    CustodyOutputSlot::CustodiedMaterialView,
                    op,
                ));
            }
        }
        CustodiedMaterialView::EntitlementEnvelopeRecord {
            credential_form,
            envelope,
            ..
        } => {
            let admitted_suite = admit_entitlement_envelope_suite(envelope)?;
            if admitted_suite != *credential_form {
                return Err(output_slot_refusal(
                    CustodyOutputSlot::CustodiedMaterialView,
                    op,
                ));
            }
        }
    }
    Ok(CustodyOutputFormDescriptor::ReadCustodiedMaterial {
        device_role: resp.device_role,
        record_kind,
        principal_id_form: header.principal_id_form(),
    })
}
