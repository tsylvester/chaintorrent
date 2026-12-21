//! [`CustodyFamilyInput::project_input_form`] bridging boundary request wrappers onto validated [`CustodyInputFormDescriptor`] values ahead of receipt decoding.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::key_commitment::PqKeyCommitment;

use crate::declaration::{
    CustodyDerivationBranch, CustodyInputFormDescriptor, CustodyInputSlot, CustodyOperationKind,
    CustodyRecordKind, CustodyStagePlanParams, DeviceRole, RecipientEnvelopeAlgebra,
};
use crate::error::{CustodyRefusalDetail, CustodyRefusedSlot};

use super::interface::{
    CustodyFamilyInput, CustodyInputFormProjectionParams, CustodyInputFormProjectionReturn,
    FinalizeVerifiedUpgradeRequest, MAX_CUSTODY_OPERATION_BLOB_HEADERS,
    MAX_CUSTODY_RECOVERY_ENVELOPES, MAX_CUSTODY_UPGRADE_HELD_ENVELOPES,
    PersistEntitlementEnvelopeRequest, ProvisionDeviceAndEnvelopeSecretsRequest,
    ProvisionRootAuthorityRequest, PurgeRevokedDeviceCustodyRequest, ReadCustodiedMaterialRequest,
    RecoverRootFromHolderSeedRequest, StoreErasedRzIssuanceSecretRequest,
    VerifyAndStageInPlaceUpgradeRequest,
};
use super::projections_common::{
    admit_entitlement_envelope_suite, check_blob_header_role, check_custody_secret_slot,
    check_presence_nonce_kind, check_presence_nonce_memory_only, check_secret_not_memory_only,
    first_input_slot, narrow_recipient_envelope_algebra, narrow_recipient_public_key_algebra,
    narrow_recipient_secret_key_algebra,
};

impl CustodyFamilyInput {
    /// Projects `self` onto its validated [`CustodyInputFormDescriptor`] under `params.plan_params`, enforcing operation parity, role confinement, custody-protected secrets, recipient delivery algebras, slot bounds, and declaration slot relations (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
    pub fn project_input_form(
        &self,
        params: CustodyInputFormProjectionParams,
    ) -> CustodyInputFormProjectionReturn {
        let plan = params.plan_params;
        let expected_op = plan.operation_kind();
        if self.operation_kind() != expected_op {
            return Err(Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(first_input_slot(expected_op)),
                operation_kind: expected_op,
            }));
        }
        match self {
            Self::ProvisionRootAuthority(req) => project_provision_root_authority(req, plan),
            Self::ProvisionDeviceAndEnvelopeSecrets(req) => {
                project_provision_device_and_envelope_secrets(req, plan)
            }
            Self::StoreErasedRzIssuanceSecret(req) => {
                project_store_erased_rz_issuance_secret(req, plan)
            }
            Self::PersistEntitlementEnvelope(req) => {
                project_persist_entitlement_envelope(req, plan)
            }
            Self::VerifyAndStageInPlaceUpgrade(req) => {
                project_verify_and_stage_in_place_upgrade(req, plan)
            }
            Self::FinalizeVerifiedUpgrade(req) => project_finalize_verified_upgrade(req, plan),
            Self::RecoverRootFromHolderSeed(req) => {
                project_recover_root_from_holder_seed(req, plan)
            }
            Self::PurgeRevokedDeviceCustody(req) => project_purge_revoked_device_custody(req, plan),
            Self::ReadCustodiedMaterial(req) => project_read_custodied_material(req, plan),
        }
    }
}

fn input_slot_refusal(
    input_slot: CustodyInputSlot,
    operation_kind: CustodyOperationKind,
) -> Box<CustodyRefusalDetail> {
    Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
        refused_slot: CustodyRefusedSlot::Input(input_slot),
        operation_kind,
    })
}

fn project_provision_root_authority(
    req: &ProvisionRootAuthorityRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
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
    check_secret_not_memory_only(&req.holder_seed, CustodyInputSlot::HolderSeedMaterial)?;
    if let Some(secret) = &req.identity_signing_secret {
        check_secret_not_memory_only(secret, CustodyInputSlot::SigningSecretMaterial)?;
    }
    if let Some(secret) = &req.pq_anchor_secret {
        check_secret_not_memory_only(secret, CustodyInputSlot::SigningSecretMaterial)?;
    }
    if let Some(secret) = &req.publisher_derivation_seed {
        check_secret_not_memory_only(secret, CustodyInputSlot::SigningSecretMaterial)?;
    }
    check_custody_secret_slot(
        &req.holder_seed,
        role,
        SecretMaterialKind::HolderSeed,
        CustodyInputSlot::HolderSeedMaterial,
        op,
    )?;
    if let Some(secret) = &req.identity_signing_secret {
        check_custody_secret_slot(
            secret,
            role,
            SecretMaterialKind::IdentitySigningKey,
            CustodyInputSlot::SigningSecretMaterial,
            op,
        )?;
    }
    if let Some(secret) = &req.pq_anchor_secret {
        check_custody_secret_slot(
            secret,
            role,
            SecretMaterialKind::PostQuantumAnchorKey,
            CustodyInputSlot::SigningSecretMaterial,
            op,
        )?;
    }
    if let Some(secret) = &req.publisher_derivation_seed {
        check_custody_secret_slot(
            secret,
            role,
            SecretMaterialKind::PublisherDerivationSeed,
            CustodyInputSlot::SigningSecretMaterial,
            op,
        )?;
    }
    let descriptor = CustodyInputFormDescriptor::ProvisionRootAuthority {
        blob_version: plan.expected_blob_version(),
        principal_id_form: req.principal_id_form,
        handshake_commitment_form: req.handshake_commitment_form,
        signing_scheme: req.signing_scheme,
        pq_anchor_form: req.pq_anchor_commitment_form,
    };
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}

fn project_provision_device_and_envelope_secrets(
    req: &ProvisionDeviceAndEnvelopeSecretsRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
    let op = CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets;
    let role = plan.device_role();
    if let Some(secret) = &req.device_signing_secret {
        check_secret_not_memory_only(secret, CustodyInputSlot::SigningSecretMaterial)?;
    }
    let primary_algebra = narrow_recipient_secret_key_algebra(&req.primary_envelope_secret)?;
    let mut additional_algebras = Vec::new();
    for extra in req.additional_envelope_secrets.iter().flatten() {
        additional_algebras.push(narrow_recipient_secret_key_algebra(extra)?);
    }
    if let Some(secret) = &req.device_signing_secret {
        check_custody_secret_slot(
            secret,
            role,
            SecretMaterialKind::PostQuantumAnchorKey,
            CustodyInputSlot::SigningSecretMaterial,
            op,
        )?;
    }
    let mut seen_algebras = BTreeSet::from([primary_algebra]);
    for algebra in additional_algebras {
        if !seen_algebras.insert(algebra) {
            return Err(input_slot_refusal(
                CustodyInputSlot::RecipientEnvelopeSecret,
                op,
            ));
        }
    }
    let descriptor = CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
        device_role: role,
        blob_version: plan.expected_blob_version(),
        principal_id_form: req.principal_id.form_descriptor(),
        handshake_commitment_form: req.handshake_commitment_form,
        recipient_envelope_algebra: primary_algebra,
    };
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}

fn project_store_erased_rz_issuance_secret(
    req: &StoreErasedRzIssuanceSecretRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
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
    check_presence_nonce_memory_only(
        req.accompanying_single_use.as_ref(),
        CustodyInputSlot::ErasedRzIssuanceSecret,
    )?;
    let issuance_secret_form = req.erased_rz_issuance_secret.form_descriptor();
    if req.credential_form != issuance_secret_form.credential_form() {
        return Err(input_slot_refusal(
            CustodyInputSlot::ErasedRzIssuanceSecret,
            op,
        ));
    }
    if let Some(accompanying) = &req.accompanying_single_use {
        let _admitted = CustodyRecordKind::admit_erased_rz_single_use_issuance(
            role,
            accompanying.form_descriptor(),
            issuance_secret_form,
        )
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    }
    let descriptor = CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
        blob_version: plan.expected_blob_version(),
        issuance_origin: req.issuance_origin,
        issuance_secret_form,
    };
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}

fn project_persist_entitlement_envelope(
    req: &PersistEntitlementEnvelopeRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
    let op = CustodyOperationKind::PersistEntitlementEnvelope;
    let role = plan.device_role();
    check_presence_nonce_memory_only(
        req.presence_confirmation_nonce.as_ref(),
        CustodyInputSlot::EntitlementEnvelope,
    )?;
    let _algebra = narrow_recipient_envelope_algebra(&req.envelope)?;
    check_presence_nonce_kind(
        req.presence_confirmation_nonce.as_ref(),
        CustodyInputSlot::EntitlementEnvelope,
        op,
    )?;
    let descriptor = CustodyInputFormDescriptor::PersistEntitlementEnvelope {
        device_role: role,
        blob_version: plan.expected_blob_version(),
        entitlement_id_form: req.entitlement_id.form_descriptor(),
        interval_index_form: req.interval_index.form_descriptor(),
        envelope_form: req.envelope.form_descriptor(),
    };
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}

fn project_verify_and_stage_in_place_upgrade(
    req: &VerifyAndStageInPlaceUpgradeRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
    let op = CustodyOperationKind::VerifyAndStageInPlaceUpgrade;
    let role = plan.device_role();
    if req.upgrade_form.device_role() != role {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: None,
            derivation_branch: None,
        }));
    }
    if req.retained_blob_headers.len() > MAX_CUSTODY_OPERATION_BLOB_HEADERS {
        return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
    }
    for header in &req.retained_blob_headers {
        check_blob_header_role(header, role, op)?;
    }
    check_presence_nonce_memory_only(
        req.presence_confirmation_nonce.as_ref(),
        CustodyInputSlot::BlobHeader,
    )?;
    for public_key in req.expected_envelope_public_keys.values() {
        let _alg = narrow_recipient_public_key_algebra(public_key)?;
    }
    if req.held_envelopes_to_verify.len() > MAX_CUSTODY_UPGRADE_HELD_ENVELOPES {
        return Err(input_slot_refusal(
            CustodyInputSlot::EntitlementEnvelope,
            op,
        ));
    }
    for target in &req.held_envelopes_to_verify {
        let _alg = narrow_recipient_envelope_algebra(&target.envelope)?;
    }
    check_presence_nonce_kind(
        req.presence_confirmation_nonce.as_ref(),
        CustodyInputSlot::BlobHeader,
        op,
    )?;
    if !req
        .upgrade_form
        .source_blob_version()
        .supports_upgrade_to(req.upgrade_form.target_blob_version())
        || req.upgrade_form.target_blob_version() != plan.expected_blob_version()
        || req.upgrade_form.wrapping_key_protection() != plan.wrapping_key_protection()
        || req.upgrade_form.kdf_profile() != plan.kdf_profile()
        || req.expected_principal.form_descriptor() != req.upgrade_form.principal_id_form()
        || req.expected_handshake_commitment.form_descriptor()
            != req.upgrade_form.handshake_commitment_form()
        || req
            .expected_pq_anchor_commitment
            .as_ref()
            .map(PqKeyCommitment::form_descriptor)
            != req.upgrade_form.pq_anchor_commitment_form()
        || req.retained_blob_headers.is_empty()
    {
        return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
    }
    for header in &req.retained_blob_headers {
        if header.blob_version() != req.upgrade_form.source_blob_version()
            || header.principal_id_form() != req.upgrade_form.principal_id_form()
        {
            return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
        }
    }
    let expected_key_algebras: BTreeSet<RecipientEnvelopeAlgebra> =
        req.expected_envelope_public_keys.keys().copied().collect();
    if expected_key_algebras != *req.upgrade_form.registered_or_synced_envelope_algebras() {
        return Err(input_slot_refusal(
            CustodyInputSlot::EntitlementEnvelope,
            op,
        ));
    }
    for (&algebra, public_key) in &req.expected_envelope_public_keys {
        if public_key.form_descriptor() != algebra.public_key_form() {
            return Err(input_slot_refusal(
                CustodyInputSlot::EntitlementEnvelope,
                op,
            ));
        }
    }
    let mut observed_suites = BTreeSet::new();
    for target in &req.held_envelopes_to_verify {
        let suite = admit_entitlement_envelope_suite(&target.envelope)?;
        if suite != target.credential_form
            || !req.upgrade_form.held_envelope_suites().contains(&suite)
        {
            return Err(input_slot_refusal(
                CustodyInputSlot::EntitlementEnvelope,
                op,
            ));
        }
        observed_suites.insert(suite);
    }
    if observed_suites != *req.upgrade_form.held_envelope_suites() {
        return Err(input_slot_refusal(
            CustodyInputSlot::EntitlementEnvelope,
            op,
        ));
    }
    let descriptor =
        CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(req.upgrade_form.clone());
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}

fn project_finalize_verified_upgrade(
    req: &FinalizeVerifiedUpgradeRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
    let op = CustodyOperationKind::FinalizeVerifiedUpgrade;
    let role = plan.device_role();
    if req.staged_blob_headers.len() > MAX_CUSTODY_OPERATION_BLOB_HEADERS
        || req.superseded_blob_headers.len() > MAX_CUSTODY_OPERATION_BLOB_HEADERS
    {
        return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
    }
    for header in req
        .staged_blob_headers
        .iter()
        .chain(req.superseded_blob_headers.iter())
    {
        check_blob_header_role(header, role, op)?;
    }
    check_presence_nonce_memory_only(
        req.presence_confirmation_nonce.as_ref(),
        CustodyInputSlot::BlobHeader,
    )?;
    check_presence_nonce_kind(
        req.presence_confirmation_nonce.as_ref(),
        CustodyInputSlot::BlobHeader,
        op,
    )?;
    if !req
        .source_blob_version
        .supports_upgrade_to(req.target_blob_version)
        || req.target_blob_version != plan.expected_blob_version()
        || req.staged_blob_headers.is_empty()
        || req.superseded_blob_headers.is_empty()
    {
        return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
    }
    let principal_form = req.principal_id.form_descriptor();
    for header in &req.staged_blob_headers {
        if header.blob_version() != req.target_blob_version
            || header.principal_id_form() != principal_form
        {
            return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
        }
    }
    for header in &req.superseded_blob_headers {
        if header.blob_version() != req.source_blob_version
            || header.principal_id_form() != principal_form
        {
            return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
        }
    }
    let descriptor = CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
        device_role: role,
        source_blob_version: req.source_blob_version,
        target_blob_version: req.target_blob_version,
        principal_id_form: principal_form,
    };
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}

fn project_recover_root_from_holder_seed(
    req: &RecoverRootFromHolderSeedRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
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
    check_secret_not_memory_only(&req.holder_seed, CustodyInputSlot::HolderSeedMaterial)?;
    if let Some(secret) = &req.publisher_derivation_seed {
        check_secret_not_memory_only(secret, CustodyInputSlot::SigningSecretMaterial)?;
    }
    if req.chain_recovered_envelopes.len() > MAX_CUSTODY_RECOVERY_ENVELOPES {
        return Err(input_slot_refusal(
            CustodyInputSlot::OnChainBindingExpectation,
            op,
        ));
    }
    for recovered in &req.chain_recovered_envelopes {
        let _alg = narrow_recipient_envelope_algebra(&recovered.envelope)?;
    }
    check_custody_secret_slot(
        &req.holder_seed,
        role,
        SecretMaterialKind::HolderSeed,
        CustodyInputSlot::HolderSeedMaterial,
        op,
    )?;
    if let Some(secret) = &req.publisher_derivation_seed {
        check_custody_secret_slot(
            secret,
            role,
            SecretMaterialKind::PublisherDerivationSeed,
            CustodyInputSlot::SigningSecretMaterial,
            op,
        )?;
    }
    if req.target_envelope_algebras.is_empty() {
        return Err(input_slot_refusal(
            CustodyInputSlot::OnChainBindingExpectation,
            op,
        ));
    }
    for recovered in &req.chain_recovered_envelopes {
        let suite = admit_entitlement_envelope_suite(&recovered.envelope)?;
        let required_algebra = RecipientEnvelopeAlgebra::for_credential_form(suite);
        if !req.target_envelope_algebras.contains(&required_algebra) {
            return Err(input_slot_refusal(
                CustodyInputSlot::OnChainBindingExpectation,
                op,
            ));
        }
    }
    let descriptor = CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
        blob_version: plan.expected_blob_version(),
        principal_id_form: req.expected_principal.form_descriptor(),
        recovery_mode: req.recovery_mode,
        handshake_commitment_form: req.expected_handshake_commitment.form_descriptor(),
        signing_scheme: req.signing_scheme,
        pq_anchor_form: req.expected_pq_anchor_commitment.form_descriptor(),
    };
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}

fn project_purge_revoked_device_custody(
    req: &PurgeRevokedDeviceCustodyRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
    let op = CustodyOperationKind::PurgeRevokedDeviceCustody;
    let role = plan.device_role();
    if req.target_blob_headers.len() > MAX_CUSTODY_OPERATION_BLOB_HEADERS {
        return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
    }
    for header in &req.target_blob_headers {
        check_blob_header_role(header, role, op)?;
    }
    check_presence_nonce_memory_only(
        req.presence_confirmation_nonce.as_ref(),
        CustodyInputSlot::BlobHeader,
    )?;
    check_presence_nonce_kind(
        req.presence_confirmation_nonce.as_ref(),
        CustodyInputSlot::BlobHeader,
        op,
    )?;
    if req.target_blob_headers.is_empty() {
        return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
    }
    let principal_form = req.principal_id.form_descriptor();
    for header in &req.target_blob_headers {
        if header.blob_version() != plan.expected_blob_version()
            || header.principal_id_form() != principal_form
        {
            return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
        }
    }
    let descriptor = CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
        device_role: role,
        blob_version: plan.expected_blob_version(),
        principal_id_form: principal_form,
    };
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}

fn project_read_custodied_material(
    req: &ReadCustodiedMaterialRequest,
    plan: CustodyStagePlanParams,
) -> CustodyInputFormProjectionReturn {
    let op = CustodyOperationKind::ReadCustodiedMaterial;
    let role = plan.device_role();
    let record_kind = req.query.record_kind();
    if !role.admits_record_kind(record_kind) {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: role,
            operation_kind: op,
            record_kind: Some(record_kind),
            derivation_branch: None,
        }));
    }
    if let Some(header) = &req.expected_blob_header {
        check_blob_header_role(header, role, op)?;
        if header.record_kind() != record_kind
            || header.principal_id_form() != req.principal_id_form
            || header.blob_version() != plan.expected_blob_version()
        {
            return Err(input_slot_refusal(CustodyInputSlot::BlobHeader, op));
        }
    }
    let descriptor = CustodyInputFormDescriptor::ReadCustodiedMaterial {
        device_role: role,
        blob_version: plan.expected_blob_version(),
        record_kind,
        principal_id_form: req.principal_id_form,
    };
    let _validated = descriptor
        .validate_slot_relations()
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))?;
    Ok(descriptor)
}
