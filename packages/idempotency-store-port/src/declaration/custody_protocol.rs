//! Custody-eligible protocol product projections, secret-free formatting, constant-time equality, and infallible slot wrapping for [`super`].

use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    CustodyEligibleProtocolProduct, ProtocolProductCustodySlotParams, SingleUseCustodySlot,
    SingleUseCustodySlotForm, SingleUseCustodyValue,
};

impl CustodyEligibleProtocolProduct {
    /// Projects this custody-eligible protocol product's [`SingleUseCustodySlotForm`] without reading payload bytes or consuming `self`.
    #[must_use]
    pub const fn slot_form(&self) -> SingleUseCustodySlotForm {
        match self {
            Self::DeploymentAllocation(product) => {
                SingleUseCustodySlotForm::DeploymentAllocation(product.form_descriptor())
            }
            Self::IssuanceSecret(product) => {
                SingleUseCustodySlotForm::IssuanceSecret(product.form_descriptor())
            }
            Self::SignedIntent(product) => {
                SingleUseCustodySlotForm::SignedIntent(product.form_descriptor())
            }
            Self::ClaimVoucher(product) => {
                SingleUseCustodySlotForm::ClaimVoucher(product.form_descriptor())
            }
        }
    }

    /// Widens this custody-eligible protocol product into [`SingleUseCustodyValue`] by move.
    #[must_use]
    pub fn into_custody_value(self) -> SingleUseCustodyValue {
        match self {
            Self::DeploymentAllocation(product) => {
                SingleUseCustodyValue::DeploymentAllocation(product)
            }
            Self::IssuanceSecret(product) => SingleUseCustodyValue::IssuanceSecret(product),
            Self::SignedIntent(product) => SingleUseCustodyValue::SignedIntent(product),
            Self::ClaimVoucher(product) => SingleUseCustodyValue::ClaimVoucher(product),
        }
    }
}

impl Debug for CustodyEligibleProtocolProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyEligibleProtocolProduct")
            .field("slot_form", &self.slot_form())
            .finish()
    }
}

impl Display for CustodyEligibleProtocolProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeploymentAllocation(product) => write!(
                f,
                "CustodyEligibleProtocolProduct::DeploymentAllocation({})",
                product.form_descriptor().name()
            ),
            Self::IssuanceSecret(product) => write!(
                f,
                "CustodyEligibleProtocolProduct::IssuanceSecret({})",
                product.form_descriptor().name()
            ),
            Self::SignedIntent(product) => write!(
                f,
                "CustodyEligibleProtocolProduct::SignedIntent({})",
                product.form_descriptor().name()
            ),
            Self::ClaimVoucher(product) => write!(
                f,
                "CustodyEligibleProtocolProduct::ClaimVoucher({})",
                product.form_descriptor().name()
            ),
        }
    }
}

impl Debug for ProtocolProductCustodySlotParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolProductCustodySlotParams")
            .field("slot_index", &self.slot_index)
            .field("product", &self.product)
            .finish()
    }
}

impl SingleUseCustodySlot {
    /// Wraps any [`CustodyEligibleProtocolProduct`] into [`SingleUseCustodySlot`] without runtime checks.
    #[must_use]
    pub fn from_protocol_product(params: ProtocolProductCustodySlotParams) -> Self {
        let slot_form = params.product.slot_form();
        Self {
            slot_index: params.slot_index,
            slot_form,
            value: params.product.into_custody_value(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl CustodyEligibleProtocolProduct {
    const fn variant_tag(&self) -> u8 {
        match self {
            Self::DeploymentAllocation(_) => 1_u8,
            Self::IssuanceSecret(_) => 2_u8,
            Self::SignedIntent(_) => 3_u8,
            Self::ClaimVoucher(_) => 4_u8,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for CustodyEligibleProtocolProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let tag_match = self.variant_tag().ct_eq(&other.variant_tag());
        let inner_match = match (self, other) {
            (Self::DeploymentAllocation(lhs), Self::DeploymentAllocation(rhs)) => lhs.ct_eq(rhs),
            (Self::IssuanceSecret(lhs), Self::IssuanceSecret(rhs)) => lhs.ct_eq(rhs),
            (Self::SignedIntent(lhs), Self::SignedIntent(rhs)) => lhs.ct_eq(rhs),
            (Self::ClaimVoucher(lhs), Self::ClaimVoucher(rhs)) => lhs.ct_eq(rhs),
            (
                Self::DeploymentAllocation(_),
                Self::IssuanceSecret(_) | Self::SignedIntent(_) | Self::ClaimVoucher(_),
            )
            | (
                Self::IssuanceSecret(_),
                Self::DeploymentAllocation(_) | Self::SignedIntent(_) | Self::ClaimVoucher(_),
            )
            | (
                Self::SignedIntent(_),
                Self::DeploymentAllocation(_) | Self::IssuanceSecret(_) | Self::ClaimVoucher(_),
            )
            | (
                Self::ClaimVoucher(_),
                Self::DeploymentAllocation(_) | Self::IssuanceSecret(_) | Self::SignedIntent(_),
            ) => subtle::Choice::from(0_u8),
        };
        tag_match & inner_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CustodyEligibleProtocolProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CustodyEligibleProtocolProduct {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ProtocolProductCustodySlotParams {
    fn eq(&self, other: &Self) -> bool {
        self.slot_index == other.slot_index && self.product == other.product
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ProtocolProductCustodySlotParams {}
