//! Record-kind, operation-kind, envelope-state, unconsumed-wrapper move recovery, and shared form-projection validation helpers for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseWrapper};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyDeclarationError, CustodyInputSlot, CustodyOperationKind,
    CustodyOutputSlot, CustodyRecordKind, DeviceRole, RecipientEnvelopeAlgebra,
};
use crate::error::{
    CustodyRefusalDetail, CustodyRefusedSlot, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};

use super::interface::{
    AdmittedSuiteReturn, CustodiedMaterialView, CustodyFamilyInput, CustodyFamilyOutput,
    CustodyInvocationEnvelope, CustodyPortPayload, CustodyReadQuery, NarrowedAlgebraReturn,
    RefusalCheckReturn,
};

impl CustodyReadQuery {
    /// Maps every [`CustodyReadQuery`] variant 1-to-1 onto its owning [`CustodyRecordKind`].
    #[must_use]
    pub const fn record_kind(&self) -> CustodyRecordKind {
        match self {
            Self::HolderSeed => CustodyRecordKind::HolderSeed,
            Self::RootIdentitySigningKey => CustodyRecordKind::RootIdentitySigningKey,
            Self::RootPqAnchorKey => CustodyRecordKind::RootPqAnchorKey,
            Self::PublisherDerivationSeed => CustodyRecordKind::PublisherDerivationSeed,
            Self::ErasedRzIssuanceSecret { .. } => CustodyRecordKind::ErasedRzIssuanceSecret,
            Self::DeviceMlDsa87SignerKey => CustodyRecordKind::DeviceMlDsa87SignerKey,
            Self::RecipientEnvelopeSecret { .. } => CustodyRecordKind::RecipientEnvelopeSecret,
            Self::EntitlementEnvelopeRecord { .. } => CustodyRecordKind::EntitlementEnvelopeRecord,
        }
    }
}

impl CustodiedMaterialView {
    /// Maps every [`CustodiedMaterialView`] variant 1-to-1 onto its owning [`CustodyRecordKind`].
    #[must_use]
    pub const fn record_kind(&self) -> CustodyRecordKind {
        match self {
            Self::HolderSeed { .. } => CustodyRecordKind::HolderSeed,
            Self::RootIdentitySigningKey { .. } => CustodyRecordKind::RootIdentitySigningKey,
            Self::RootPqAnchorKey { .. } => CustodyRecordKind::RootPqAnchorKey,
            Self::PublisherDerivationSeed { .. } => CustodyRecordKind::PublisherDerivationSeed,
            Self::ErasedRzIssuanceSecret(_) => CustodyRecordKind::ErasedRzIssuanceSecret,
            Self::DeviceMlDsa87SignerKey { .. } => CustodyRecordKind::DeviceMlDsa87SignerKey,
            Self::RecipientEnvelopeSecret { .. } => CustodyRecordKind::RecipientEnvelopeSecret,
            Self::EntitlementEnvelopeRecord { .. } => CustodyRecordKind::EntitlementEnvelopeRecord,
        }
    }

    /// Borrows the carried [`CustodyBlobHeader`] from any [`CustodiedMaterialView`] variant.
    #[must_use]
    pub fn blob_header(&self) -> &CustodyBlobHeader {
        match self {
            Self::HolderSeed { blob_header, .. }
            | Self::RootIdentitySigningKey { blob_header, .. }
            | Self::RootPqAnchorKey { blob_header, .. }
            | Self::PublisherDerivationSeed { blob_header, .. }
            | Self::DeviceMlDsa87SignerKey { blob_header, .. }
            | Self::RecipientEnvelopeSecret { blob_header, .. }
            | Self::EntitlementEnvelopeRecord { blob_header, .. } => blob_header,
            Self::ErasedRzIssuanceSecret(boxed) => &boxed.blob_header,
        }
    }
}

impl CustodyFamilyInput {
    /// Maps every [`CustodyFamilyInput`] variant 1-to-1 onto its owning [`CustodyOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> CustodyOperationKind {
        match self {
            Self::ProvisionRootAuthority(_) => CustodyOperationKind::ProvisionRootAuthority,
            Self::ProvisionDeviceAndEnvelopeSecrets(_) => {
                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
            }
            Self::StoreErasedRzIssuanceSecret(_) => {
                CustodyOperationKind::StoreErasedRzIssuanceSecret
            }
            Self::PersistEntitlementEnvelope(_) => CustodyOperationKind::PersistEntitlementEnvelope,
            Self::VerifyAndStageInPlaceUpgrade(_) => {
                CustodyOperationKind::VerifyAndStageInPlaceUpgrade
            }
            Self::FinalizeVerifiedUpgrade(_) => CustodyOperationKind::FinalizeVerifiedUpgrade,
            Self::RecoverRootFromHolderSeed(_) => CustodyOperationKind::RecoverRootFromHolderSeed,
            Self::PurgeRevokedDeviceCustody(_) => CustodyOperationKind::PurgeRevokedDeviceCustody,
            Self::ReadCustodiedMaterial(_) => CustodyOperationKind::ReadCustodiedMaterial,
        }
    }

    /// Consumes `self` and moves every unconsumed secret and single-use wrapper into [`CustodyUnconsumedInputs`] (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CustodyUnconsumedInputs {
        let slots = match self {
            Self::ProvisionRootAuthority(boxed) => {
                let req = *boxed;
                CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                    holder_seed: Some(req.holder_seed),
                    signing_secret: req.identity_signing_secret,
                    pq_anchor_secret: req.pq_anchor_secret,
                    publisher_seed: req.publisher_derivation_seed,
                }
            }
            Self::RecoverRootFromHolderSeed(boxed) => {
                let req = *boxed;
                CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                    holder_seed: Some(req.holder_seed),
                    signing_secret: None,
                    pq_anchor_secret: None,
                    publisher_seed: req.publisher_derivation_seed,
                }
            }
            Self::ProvisionDeviceAndEnvelopeSecrets(boxed) => {
                let req = *boxed;
                CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                    device_signing_secret: req.device_signing_secret,
                    primary_envelope_secret: req.primary_envelope_secret,
                    additional_envelope_secrets: req.additional_envelope_secrets,
                }
            }
            Self::StoreErasedRzIssuanceSecret(boxed) => {
                let req = *boxed;
                CustodyUnconsumedSlotSet::ErasedRzIssuance {
                    issuance_secret: req.erased_rz_issuance_secret,
                    accompanying_single_use: req.accompanying_single_use,
                }
            }
            Self::PersistEntitlementEnvelope(boxed) => {
                optional_nonce_to_slot_set(boxed.presence_confirmation_nonce)
            }
            Self::VerifyAndStageInPlaceUpgrade(boxed) => {
                optional_nonce_to_slot_set(boxed.presence_confirmation_nonce)
            }
            Self::FinalizeVerifiedUpgrade(req) => {
                optional_nonce_to_slot_set(req.presence_confirmation_nonce)
            }
            Self::PurgeRevokedDeviceCustody(req) => {
                optional_nonce_to_slot_set(req.presence_confirmation_nonce)
            }
            Self::ReadCustodiedMaterial(_) => CustodyUnconsumedSlotSet::Empty,
        };
        CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams { slots })
    }
}

impl CustodyFamilyOutput {
    /// Maps every [`CustodyFamilyOutput`] variant 1-to-1 onto its owning [`CustodyOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> CustodyOperationKind {
        match self {
            Self::ProvisionRootAuthority(_) => CustodyOperationKind::ProvisionRootAuthority,
            Self::ProvisionDeviceAndEnvelopeSecrets(_) => {
                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
            }
            Self::StoreErasedRzIssuanceSecret(_) => {
                CustodyOperationKind::StoreErasedRzIssuanceSecret
            }
            Self::PersistEntitlementEnvelope(_) => CustodyOperationKind::PersistEntitlementEnvelope,
            Self::VerifyAndStageInPlaceUpgrade(_) => {
                CustodyOperationKind::VerifyAndStageInPlaceUpgrade
            }
            Self::FinalizeVerifiedUpgrade(_) => CustodyOperationKind::FinalizeVerifiedUpgrade,
            Self::RecoverRootFromHolderSeed(_) => CustodyOperationKind::RecoverRootFromHolderSeed,
            Self::PurgeRevokedDeviceCustody(_) => CustodyOperationKind::PurgeRevokedDeviceCustody,
            Self::ReadCustodiedMaterial(_) => CustodyOperationKind::ReadCustodiedMaterial,
        }
    }
}

impl CustodyInvocationEnvelope {
    /// Returns `true` strictly for [`Self::ResumeByKey`].
    #[must_use]
    pub const fn is_resume_by_key(&self) -> bool {
        match self {
            Self::Fresh(_) => false,
            Self::ResumeByKey => true,
        }
    }

    /// Returns `Some(CustodyOperationKind)` for [`Self::Fresh`] and `None` for [`Self::ResumeByKey`].
    #[must_use]
    pub fn operation_kind(&self) -> Option<CustodyOperationKind> {
        match self {
            Self::Fresh(input) => Some(input.operation_kind()),
            Self::ResumeByKey => None,
        }
    }

    /// Consumes `self` and recovers all unconsumed wrappers by move (empty on [`Self::ResumeByKey`]).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CustodyUnconsumedInputs {
        match self {
            Self::Fresh(input) => input.into_unconsumed_inputs(),
            Self::ResumeByKey => {
                CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::Empty,
                })
            }
        }
    }
}

impl CustodyPortPayload {
    /// Consumes `self` and recovers all unconsumed wrappers from `self.envelope` by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CustodyUnconsumedInputs {
        self.envelope.into_unconsumed_inputs()
    }
}

fn optional_nonce_to_slot_set(nonce: Option<SingleUseWrapper>) -> CustodyUnconsumedSlotSet {
    match nonce {
        Some(primary_single_use) => CustodyUnconsumedSlotSet::SingleUseOnly {
            primary_single_use,
            accompanying_single_use: None,
        },
        None => CustodyUnconsumedSlotSet::Empty,
    }
}

pub(super) const fn first_input_slot(operation_kind: CustodyOperationKind) -> CustodyInputSlot {
    match operation_kind.accepted_input_slots().first() {
        Some(&slot) => slot,
        None => CustodyInputSlot::BlobHeader,
    }
}

pub(super) const fn first_output_slot(operation_kind: CustodyOperationKind) -> CustodyOutputSlot {
    match operation_kind.emitted_output_slots().first() {
        Some(&slot) => slot,
        None => CustodyOutputSlot::BlobHeader,
    }
}

pub(super) fn check_blob_header_role(
    header: &CustodyBlobHeader,
    device_role: DeviceRole,
    operation_kind: CustodyOperationKind,
) -> RefusalCheckReturn {
    let role_disagrees = header.device_role() != device_role;
    let record_disallowed = !device_role.admits_record_kind(header.record_kind());
    let branch_disallowed =
        device_role == DeviceRole::Reader && header.derivation_branch().requires_root_role();
    if role_disagrees || record_disallowed || branch_disallowed {
        return Err(Box::new(CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: device_role,
            operation_kind,
            record_kind: Some(header.record_kind()),
            derivation_branch: Some(header.derivation_branch()),
        }));
    }
    Ok(())
}

pub(super) fn check_secret_not_memory_only(
    secret: &SecretWrapper,
    input_slot: CustodyInputSlot,
) -> RefusalCheckReturn {
    let secret_form = secret.form_descriptor();
    if secret_form.custody_class() == SecretCustodyClass::MemoryOnly {
        return Err(Box::new(
            CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot,
                secret_form,
            },
        ));
    }
    Ok(())
}

pub(super) fn check_custody_secret_slot(
    secret: &SecretWrapper,
    device_role: DeviceRole,
    expected_kind: SecretMaterialKind,
    input_slot: CustodyInputSlot,
    operation_kind: CustodyOperationKind,
) -> RefusalCheckReturn {
    let secret_form = secret.form_descriptor();
    if let Err(err) = device_role.admit_secret_form(secret_form) {
        if err == CustodyDeclarationError::WrappingKeyManagedByCredentialStore {
            return Err(Box::new(CustodyRefusalDetail::Declaration(err)));
        }
        return Err(Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(input_slot),
            operation_kind,
        }));
    }
    if secret_form.material_kind() != expected_kind {
        return Err(Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(input_slot),
            operation_kind,
        }));
    }
    Ok(())
}

pub(super) fn check_presence_nonce_memory_only(
    nonce: Option<&SingleUseWrapper>,
    input_slot: CustodyInputSlot,
) -> RefusalCheckReturn {
    if let Some(wrapper) = nonce
        && let Some(secret_form) = wrapper.form_descriptor().secret_form()
        && secret_form.custody_class() == SecretCustodyClass::MemoryOnly
    {
        return Err(Box::new(
            CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot,
                secret_form,
            },
        ));
    }
    Ok(())
}

pub(super) fn check_presence_nonce_kind(
    nonce: Option<&SingleUseWrapper>,
    input_slot: CustodyInputSlot,
    operation_kind: CustodyOperationKind,
) -> RefusalCheckReturn {
    if let Some(wrapper) = nonce
        && wrapper.form_descriptor().public_material_kind()
            != Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce)
    {
        return Err(Box::new(CustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(input_slot),
            operation_kind,
        }));
    }
    Ok(())
}

pub(super) fn narrow_recipient_secret_key_algebra(
    secret_key: &EnvelopeSecretKeyProduct,
) -> NarrowedAlgebraReturn {
    match RecipientEnvelopeAlgebra::try_from_secret_key_form(secret_key.form_descriptor()) {
        Ok(algebra) => Ok(algebra),
        Err(err) => Err(map_pairwise_declaration_error(err)),
    }
}

pub(super) fn narrow_recipient_public_key_algebra(
    public_key: &EnvelopePublicKeyProduct,
) -> NarrowedAlgebraReturn {
    match RecipientEnvelopeAlgebra::try_from_envelope_algebra(
        public_key.form_descriptor().envelope_algebra(),
    ) {
        Ok(algebra) => Ok(algebra),
        Err(err) => Err(map_pairwise_declaration_error(err)),
    }
}

pub(super) fn narrow_recipient_envelope_algebra(
    envelope: &EnvelopeProduct,
) -> NarrowedAlgebraReturn {
    match RecipientEnvelopeAlgebra::try_from_envelope_algebra(
        envelope.form_descriptor().envelope_algebra(),
    ) {
        Ok(algebra) => Ok(algebra),
        Err(err) => Err(map_pairwise_declaration_error(err)),
    }
}

pub(super) fn admit_entitlement_envelope_suite(envelope: &EnvelopeProduct) -> AdmittedSuiteReturn {
    let _algebra = narrow_recipient_envelope_algebra(envelope)?;
    RecipientEnvelopeAlgebra::admit_entitlement_envelope_form(envelope.form_descriptor())
        .map_err(|err| Box::new(CustodyRefusalDetail::Declaration(err)))
}

fn map_pairwise_declaration_error(err: CustodyDeclarationError) -> Box<CustodyRefusalDetail> {
    if let CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden { algebra } = err {
        Box::new(CustodyRefusalDetail::PairwisePairingMaterialForbidden { algebra })
    } else {
        Box::new(CustodyRefusalDetail::Declaration(err))
    }
}
