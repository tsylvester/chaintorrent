//! `IdempotencyStoreCause`, form-descriptor-only `RecoveredSingleUseSlotSummary`, and move-only `RecoveredSingleUseInputs` implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use crate::declaration::{SingleUseCustodySlot, SingleUseCustodySlotForm, SingleUseCustodyValue};

use super::interface::{
    BoxedMemberError, DynErrorSourceRef, DynSendSyncErrorRef, IdempotencyStoreCause,
    IdempotencyStoreCauseKind, IdempotencyStoreRefusalDetail, IdempotencyStoreRefusalKind,
    RecoveredClaimVoucherSlot, RecoveredDeploymentAllocationSlot, RecoveredIssuanceSecretSlot,
    RecoveredRawWrapperSlot, RecoveredSignedIntentSlot, RecoveredSingleUseInputs,
    RecoveredSingleUseSlotSummary,
};

impl IdempotencyStoreCause {
    /// Boxes concrete member error `source` into uniquely owned [`BoxedMemberError`] without cloning or altering it.
    #[must_use]
    pub fn from_member_error<E: std::error::Error + Send + Sync + 'static>(source: E) -> Self {
        let boxed: BoxedMemberError = Box::new(source);
        Self::MemberSource(boxed)
    }

    /// Classifies whether this cause holds an opaque [`BoxedMemberError`] or a protocol [`IdempotencyStoreRefusalDetail`].
    #[must_use]
    pub const fn cause_kind(&self) -> IdempotencyStoreCauseKind {
        match self {
            Self::MemberSource(_) => IdempotencyStoreCauseKind::MemberSource,
            Self::RefusalDetail(_) => IdempotencyStoreCauseKind::RefusalDetail,
        }
    }

    /// Borrows the [`IdempotencyStoreRefusalDetail`] when `self` is `RefusalDetail`, or `None` on `MemberSource`.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&IdempotencyStoreRefusalDetail> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Projects the [`IdempotencyStoreRefusalKind`] when `self` is `RefusalDetail`, or `None` on `MemberSource`.
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<IdempotencyStoreRefusalKind> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail.refusal_kind()),
        }
    }

    /// Borrows the thread-safe opaque member error reference when `self` is `MemberSource`, or `None` on `RefusalDetail`.
    #[must_use]
    pub fn member_source(&self) -> Option<DynSendSyncErrorRef<'_>> {
        match self {
            Self::MemberSource(source) => Some(source.as_ref()),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Recovers a typed shared reference `&E` to the opaque member error when `self` holds `E`.
    #[must_use]
    pub fn downcast_member_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::MemberSource(source) => {
                let err_ref: DynErrorSourceRef<'_> = source.as_ref();
                err_ref.downcast_ref::<E>()
            }
            Self::RefusalDetail(_) => None,
        }
    }
}

impl Debug for IdempotencyStoreCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(source) => f.debug_tuple("MemberSource").field(source).finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl Display for IdempotencyStoreCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(source) => write!(f, "member_source({source})"),
            Self::RefusalDetail(detail) => Display::fmt(detail, f),
        }
    }
}

impl PartialEq for IdempotencyStoreCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(lhs), Self::RefusalDetail(rhs)) => lhs == rhs,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for IdempotencyStoreCause {}

impl RecoveredSingleUseSlotSummary {
    /// Summarizes `(slot_index, slot_form)` exclusively from closed form-descriptor metadata without reading payload bytes.
    #[must_use]
    pub const fn from_slot_form(slot_index: u16, slot_form: SingleUseCustodySlotForm) -> Self {
        let single_use_scope = slot_form.single_use_scope();
        let requires_at_rest_encryption = slot_form.requires_at_rest_encryption();
        let (secret_material_kind, raw_secret_form) = match slot_form {
            SingleUseCustodySlotForm::RawWrapper(form) => {
                (form.material_kind(), form.secret_form())
            }
            SingleUseCustodySlotForm::IssuanceSecret(_) => {
                (Some(SecretMaterialKind::IssuanceSecret), None)
            }
            SingleUseCustodySlotForm::DeploymentAllocation(_)
            | SingleUseCustodySlotForm::SignedIntent(_)
            | SingleUseCustodySlotForm::ClaimVoucher(_) => (None, None),
        };
        let secret_custody_class = match secret_material_kind {
            Some(kind) => Some(kind.custody_class()),
            None => None,
        };
        Self {
            slot_index,
            slot_form,
            single_use_scope,
            secret_material_kind,
            secret_custody_class,
            raw_secret_form,
            requires_at_rest_encryption,
        }
    }
}

impl Debug for RecoveredRawWrapperSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredRawWrapperSlot")
            .field("slot_index", &self.slot_index)
            .field("slot_form", &self.slot_form)
            .finish()
    }
}

impl Display for RecoveredRawWrapperSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecoveredRawWrapperSlot(slot_index={}, slot_form={})",
            self.slot_index, self.slot_form
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RecoveredRawWrapperSlot {
    fn eq(&self, other: &Self) -> bool {
        self.slot_index == other.slot_index
            && self.slot_form == other.slot_form
            && self.wrapper == other.wrapper
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RecoveredRawWrapperSlot {}

impl Debug for RecoveredDeploymentAllocationSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredDeploymentAllocationSlot")
            .field("slot_index", &self.slot_index)
            .field("slot_form", &self.slot_form)
            .finish()
    }
}

impl Display for RecoveredDeploymentAllocationSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecoveredDeploymentAllocationSlot(slot_index={}, slot_form={})",
            self.slot_index,
            self.slot_form.name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RecoveredDeploymentAllocationSlot {
    fn eq(&self, other: &Self) -> bool {
        self.slot_index == other.slot_index
            && self.slot_form == other.slot_form
            && self.product == other.product
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RecoveredDeploymentAllocationSlot {}

impl Debug for RecoveredIssuanceSecretSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredIssuanceSecretSlot")
            .field("slot_index", &self.slot_index)
            .field("slot_form", &self.slot_form)
            .finish()
    }
}

impl Display for RecoveredIssuanceSecretSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecoveredIssuanceSecretSlot(slot_index={}, slot_form={})",
            self.slot_index,
            self.slot_form.name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RecoveredIssuanceSecretSlot {
    fn eq(&self, other: &Self) -> bool {
        self.slot_index == other.slot_index
            && self.slot_form == other.slot_form
            && self.product == other.product
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RecoveredIssuanceSecretSlot {}

impl Debug for RecoveredSignedIntentSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredSignedIntentSlot")
            .field("slot_index", &self.slot_index)
            .field("slot_form", &self.slot_form)
            .finish()
    }
}

impl Display for RecoveredSignedIntentSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecoveredSignedIntentSlot(slot_index={}, slot_form={})",
            self.slot_index,
            self.slot_form.name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RecoveredSignedIntentSlot {
    fn eq(&self, other: &Self) -> bool {
        self.slot_index == other.slot_index
            && self.slot_form == other.slot_form
            && self.product == other.product
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RecoveredSignedIntentSlot {}

impl Debug for RecoveredClaimVoucherSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredClaimVoucherSlot")
            .field("slot_index", &self.slot_index)
            .field("slot_form", &self.slot_form)
            .finish()
    }
}

impl Display for RecoveredClaimVoucherSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecoveredClaimVoucherSlot(slot_index={}, slot_form={})",
            self.slot_index,
            self.slot_form.name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RecoveredClaimVoucherSlot {
    fn eq(&self, other: &Self) -> bool {
        self.slot_index == other.slot_index
            && self.slot_form == other.slot_form
            && self.product == other.product
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RecoveredClaimVoucherSlot {}

impl RecoveredSingleUseInputs {
    /// Partitions `slots` into typed single-use slot vectors preserving encounter order per partition across any count or `slot_index` order.
    #[must_use]
    pub fn from_custody_slots(slots: Vec<SingleUseCustodySlot>) -> Self {
        let mut raw_wrappers = Vec::new();
        let mut deployment_allocations = Vec::new();
        let mut issuance_secrets = Vec::new();
        let mut signed_intents = Vec::new();
        let mut claim_vouchers = Vec::new();
        for slot in slots {
            let slot_index = slot.slot_index();
            match slot.into_value() {
                SingleUseCustodyValue::RawWrapper(wrapper) => {
                    let slot_form = wrapper.form_descriptor();
                    raw_wrappers.push(RecoveredRawWrapperSlot {
                        slot_index,
                        slot_form,
                        wrapper,
                    });
                }
                SingleUseCustodyValue::DeploymentAllocation(product) => {
                    let slot_form = product.form_descriptor();
                    deployment_allocations.push(RecoveredDeploymentAllocationSlot {
                        slot_index,
                        slot_form,
                        product,
                    });
                }
                SingleUseCustodyValue::IssuanceSecret(product) => {
                    let slot_form = product.form_descriptor();
                    issuance_secrets.push(RecoveredIssuanceSecretSlot {
                        slot_index,
                        slot_form,
                        product,
                    });
                }
                SingleUseCustodyValue::SignedIntent(product) => {
                    let slot_form = product.form_descriptor();
                    signed_intents.push(RecoveredSignedIntentSlot {
                        slot_index,
                        slot_form,
                        product,
                    });
                }
                SingleUseCustodyValue::ClaimVoucher(product) => {
                    let slot_form = product.form_descriptor();
                    claim_vouchers.push(RecoveredClaimVoucherSlot {
                        slot_index,
                        slot_form,
                        product,
                    });
                }
            }
        }
        Self {
            raw_wrappers,
            deployment_allocations,
            issuance_secrets,
            signed_intents,
            claim_vouchers,
        }
    }

    /// Returns `true` when all five typed single-use partitions are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.raw_wrappers.is_empty()
            && self.deployment_allocations.is_empty()
            && self.issuance_secrets.is_empty()
            && self.signed_intents.is_empty()
            && self.claim_vouchers.is_empty()
    }

    /// Returns the total number of recovered single-use slots across all five partitions via `usize::saturating_add`.
    #[must_use]
    pub fn total_slot_count(&self) -> usize {
        self.raw_wrappers
            .len()
            .saturating_add(self.deployment_allocations.len())
            .saturating_add(self.issuance_secrets.len())
            .saturating_add(self.signed_intents.len())
            .saturating_add(self.claim_vouchers.len())
    }
}

impl Debug for RecoveredSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredSingleUseInputs")
            .field("raw_wrappers", &self.raw_wrappers)
            .field("deployment_allocations", &self.deployment_allocations)
            .field("issuance_secrets", &self.issuance_secrets)
            .field("signed_intents", &self.signed_intents)
            .field("claim_vouchers", &self.claim_vouchers)
            .finish()
    }
}

impl Display for RecoveredSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecoveredSingleUseInputs(raw_wrappers={}, deployment_allocations={}, issuance_secrets={}, signed_intents={}, claim_vouchers={})",
            self.raw_wrappers.len(),
            self.deployment_allocations.len(),
            self.issuance_secrets.len(),
            self.signed_intents.len(),
            self.claim_vouchers.len()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RecoveredSingleUseInputs {
    fn eq(&self, other: &Self) -> bool {
        self.raw_wrappers == other.raw_wrappers
            && self.deployment_allocations == other.deployment_allocations
            && self.issuance_secrets == other.issuance_secrets
            && self.signed_intents == other.signed_intents
            && self.claim_vouchers == other.claim_vouchers
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RecoveredSingleUseInputs {}
