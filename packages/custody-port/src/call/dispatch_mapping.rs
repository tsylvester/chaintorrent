//! Secret-free `Debug` formatting, payload conversions, slot-observation extraction, and exhaustive acceptance-refusal mapping for [`super::dispatch`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::acceptance::CustodyCompositionRefusal;
use crate::declaration::{CustodyIdentifier, CustodyInputSlot, CustodyOperationKind};
use crate::error::{
    CustodyRefusalDetail, CustodyRefusedSlot, CustodyUnconsumedInputs, PreCustodyRefusalDetail,
};
use crate::port::{CustodyFamilyInput, CustodyPortPayload};

use super::interface::{CustodyCallDeps, CustodyCallMember, CustodyCallPayload};

const LOWER_HEX_DIGITS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4_u8);
        let lo = usize::from(byte & 0x0F_u8);
        out.push(LOWER_HEX_DIGITS[hi]);
        out.push(LOWER_HEX_DIGITS[lo]);
    }
    out
}

pub(super) struct FormatRefusalDetail<'a>(pub(super) Option<&'a CustodyRefusalDetail>);

impl std::fmt::Display for FormatRefusalDetail<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(detail) => std::fmt::Display::fmt(detail, f),
            None => f.write_str("opaque_member_source"),
        }
    }
}

impl Debug for CustodyCallMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyCallMember")
            .field("declaration", &self.declaration)
            .finish_non_exhaustive()
    }
}

impl Debug for CustodyCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyCallDeps")
            .field("members", &DebugMembersMap(&self.members))
            .finish()
    }
}

struct DebugMembersMap<'a>(&'a BTreeMap<CustodyIdentifier, CustodyCallMember>);

impl Debug for DebugMembersMap<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for (identifier, member) in self.0 {
            map.entry(identifier, &member.declaration);
        }
        map.finish()
    }
}

impl CustodyCallPayload {
    /// Returns `true` strictly when `self.envelope` is [`crate::port::CustodyInvocationEnvelope::ResumeByKey`].
    #[must_use]
    pub const fn is_resume_by_key(&self) -> bool {
        self.envelope.is_resume_by_key()
    }

    /// Returns `Some(CustodyOperationKind)` for a `Fresh` envelope and `None` for `ResumeByKey`.
    #[must_use]
    pub fn operation_kind(&self) -> Option<CustodyOperationKind> {
        self.envelope.operation_kind()
    }

    /// Consumes `self` and moves `{ idempotency_key, envelope }` into [`CustodyPortPayload`] without copying secret buffers.
    #[must_use]
    pub fn into_port_payload(self) -> CustodyPortPayload {
        CustodyPortPayload {
            idempotency_key: self.idempotency_key,
            envelope: self.envelope,
        }
    }

    /// Consumes `self` and recovers every unconsumed secret and single-use wrapper by move (`IW-02`, `IW-04`, `CR-07`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CustodyUnconsumedInputs {
        self.envelope.into_unconsumed_inputs()
    }
}

pub(super) const fn leading_input_slot(operation_kind: CustodyOperationKind) -> CustodyInputSlot {
    match operation_kind.accepted_input_slots().first() {
        Some(&slot) => slot,
        None => CustodyInputSlot::BlobHeader,
    }
}

pub(super) struct ExtractedSlotObservations {
    pub(super) secret_slot_forms: BTreeSet<SecretFormDescriptor>,
    pub(super) single_use_issuance_form: Option<SingleUseFormDescriptor>,
    pub(super) envelope_secret_key_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
}

pub(super) fn extract_acceptance_observations(
    input: &CustodyFamilyInput,
) -> ExtractedSlotObservations {
    let mut secret_slot_forms = BTreeSet::new();
    let mut single_use_issuance_form = None;
    let mut envelope_secret_key_forms = BTreeSet::new();

    match input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => {
            secret_slot_forms.insert(req.holder_seed.form_descriptor());
            for secret in [
                req.identity_signing_secret.as_ref(),
                req.pq_anchor_secret.as_ref(),
                req.publisher_derivation_seed.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                secret_slot_forms.insert(secret.form_descriptor());
            }
        }
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
            if let Some(secret) = &req.device_signing_secret {
                secret_slot_forms.insert(secret.form_descriptor());
            }
            envelope_secret_key_forms.insert(req.primary_envelope_secret.form_descriptor());
            for extra in req.additional_envelope_secrets.iter().flatten() {
                envelope_secret_key_forms.insert(extra.form_descriptor());
            }
        }
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
            single_use_issuance_form = req
                .accompanying_single_use
                .as_ref()
                .map(SingleUseWrapper::form_descriptor);
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            secret_slot_forms.insert(req.holder_seed.form_descriptor());
            if let Some(secret) = &req.publisher_derivation_seed {
                secret_slot_forms.insert(secret.form_descriptor());
            }
        }
        CustodyFamilyInput::PersistEntitlementEnvelope(_)
        | CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(_)
        | CustodyFamilyInput::FinalizeVerifiedUpgrade(_)
        | CustodyFamilyInput::PurgeRevokedDeviceCustody(_)
        | CustodyFamilyInput::ReadCustodiedMaterial(_) => {}
    }

    ExtractedSlotObservations {
        secret_slot_forms,
        single_use_issuance_form,
        envelope_secret_key_forms,
    }
}

pub(super) fn map_acceptance_refusal(
    refusal: CustodyCompositionRefusal,
    key: StageIdempotencyKey,
    operation_kind: CustodyOperationKind,
) -> PreCustodyRefusalDetail {
    match refusal {
        CustodyCompositionRefusal::Declaration(err) => PreCustodyRefusalDetail::Declaration(err),
        CustodyCompositionRefusal::IdempotencyScopeMismatch { .. } => {
            PreCustodyRefusalDetail::InvalidExecutionIdempotencyKey { key }
        }
        CustodyCompositionRefusal::UnexpectedSlotDescriptor { slot, .. } => {
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(slot),
                operation_kind,
            }
        }
        CustodyCompositionRefusal::UnsupportedSigningScheme { .. }
        | CustodyCompositionRefusal::UnsupportedHandshakeCommitmentForm { .. }
        | CustodyCompositionRefusal::UnsupportedPqAnchorForm { .. } => {
            let slot = match operation_kind {
                CustodyOperationKind::RecoverRootFromHolderSeed => {
                    CustodyInputSlot::OnChainBindingExpectation
                }
                CustodyOperationKind::VerifyAndStageInPlaceUpgrade => CustodyInputSlot::BlobHeader,
                CustodyOperationKind::ProvisionRootAuthority
                | CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets => {
                    CustodyInputSlot::SigningSecretMaterial
                }
                CustodyOperationKind::StoreErasedRzIssuanceSecret
                | CustodyOperationKind::PersistEntitlementEnvelope
                | CustodyOperationKind::FinalizeVerifiedUpgrade
                | CustodyOperationKind::PurgeRevokedDeviceCustody
                | CustodyOperationKind::ReadCustodiedMaterial => leading_input_slot(operation_kind),
            };
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(slot),
                operation_kind,
            }
        }
        CustodyCompositionRefusal::UnsupportedRecipientEnvelopeAlgebra { .. } => {
            let slot = match operation_kind {
                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets => {
                    CustodyInputSlot::RecipientEnvelopeSecret
                }
                CustodyOperationKind::PersistEntitlementEnvelope
                | CustodyOperationKind::VerifyAndStageInPlaceUpgrade => {
                    CustodyInputSlot::EntitlementEnvelope
                }
                CustodyOperationKind::ProvisionRootAuthority
                | CustodyOperationKind::StoreErasedRzIssuanceSecret
                | CustodyOperationKind::FinalizeVerifiedUpgrade
                | CustodyOperationKind::RecoverRootFromHolderSeed
                | CustodyOperationKind::PurgeRevokedDeviceCustody
                | CustodyOperationKind::ReadCustodiedMaterial => leading_input_slot(operation_kind),
            };
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(slot),
                operation_kind,
            }
        }
        CustodyCompositionRefusal::UnsupportedIssuanceSecretForm { .. }
        | CustodyCompositionRefusal::SingleUseByteLengthOutOfBounds { .. } => {
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::ErasedRzIssuanceSecret),
                operation_kind,
            }
        }
        CustodyCompositionRefusal::UnsupportedUpgradeVerificationSuite { .. } => {
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::EntitlementEnvelope),
                operation_kind,
            }
        }
        CustodyCompositionRefusal::UnsupportedRecoveryMode { .. } => {
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(
                    CustodyInputSlot::OnChainBindingExpectation,
                ),
                operation_kind,
            }
        }
        CustodyCompositionRefusal::UnsupportedOperation { .. }
        | CustodyCompositionRefusal::OperationKindMismatch { .. }
        | CustodyCompositionRefusal::UnsupportedDeviceRole { .. }
        | CustodyCompositionRefusal::DeviceRoleMismatch { .. }
        | CustodyCompositionRefusal::UnsupportedWrappingProtection { .. }
        | CustodyCompositionRefusal::WrappingProtectionMismatch { .. }
        | CustodyCompositionRefusal::UnsupportedKdfProfile { .. }
        | CustodyCompositionRefusal::KdfProfileMismatch { .. }
        | CustodyCompositionRefusal::UnsupportedUserPresenceMode { .. }
        | CustodyCompositionRefusal::ReadOnlyForbidsCrashRepetitionAdmission { .. }
        | CustodyCompositionRefusal::UnadmittedCrashRepetition { .. }
        | CustodyCompositionRefusal::SecretByteLengthOutOfBounds { .. }
        | CustodyCompositionRefusal::UnsupportedPrincipalIdForm { .. }
        | CustodyCompositionRefusal::PublisherSeedUnsupported { .. } => {
            PreCustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Input(leading_input_slot(operation_kind)),
                operation_kind,
            }
        }
    }
}
