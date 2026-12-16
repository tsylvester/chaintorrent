//! Move-only single-use secret key input recovery projections, form-descriptor-only diagnostics, and `test-support` constant-time equality for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};

use crate::declaration::{KdfInputSlot, KdfKeyInputFormDescriptor};

use super::interface::{KdfUnconsumedInputs, KdfUnconsumedKeyInput};

impl KdfUnconsumedKeyInput {
    /// Projects this unconsumed single-use key input's [`KdfKeyInputFormDescriptor`] without consuming `self` or reading secret bytes.
    #[must_use]
    pub const fn key_input_form(&self) -> KdfKeyInputFormDescriptor {
        match self {
            Self::SecretMaterial(wrapper) => KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: wrapper.form_descriptor(),
            },
            Self::EncapsulatedKey(product) => KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: product.form_descriptor(),
            },
        }
    }

    /// Projects the secret material kind classification over [`boundary_wrappers::secret_wrapper`].
    #[must_use]
    pub const fn secret_material_kind(&self) -> Option<SecretMaterialKind> {
        match self {
            Self::SecretMaterial(wrapper) => wrapper.form_descriptor().material_kind(),
            Self::EncapsulatedKey(_) => Some(SecretMaterialKind::DerivedKeyMaterial),
        }
    }

    /// Projects the secret persistence custody classification over [`boundary_wrappers::secret_wrapper`].
    #[must_use]
    pub const fn secret_custody_class(&self) -> Option<SecretCustodyClass> {
        match self {
            Self::SecretMaterial(wrapper) => wrapper.form_descriptor().custody_class(),
            Self::EncapsulatedKey(_) => Some(SecretCustodyClass::MemoryOnly),
        }
    }

    /// Projects the single-use payload confidentiality classification over [`boundary_wrappers::single_use_wrapper`].
    #[must_use]
    pub const fn single_use_payload_kind(&self) -> SingleUsePayloadKind {
        match self {
            Self::SecretMaterial(wrapper) => wrapper.form_descriptor().payload_kind(),
            Self::EncapsulatedKey(_) => SingleUsePayloadKind::Secret,
        }
    }

    /// Projects the single-use scope classification over [`boundary_wrappers::single_use_wrapper`].
    #[must_use]
    pub const fn single_use_scope(&self) -> SingleUseScope {
        match self {
            Self::SecretMaterial(wrapper) => wrapper.form_descriptor().scope(),
            Self::EncapsulatedKey(product) => product
                .form_descriptor()
                .identity_scope()
                .to_single_use_scope(),
        }
    }

    /// Projects the associated [`CredentialForm`] for encapsulated-key inputs, or `None` for secret wrappers.
    #[must_use]
    pub const fn credential_form(&self) -> Option<CredentialForm> {
        self.key_input_form().credential_form()
    }

    /// Projects the associated [`AlgebraicCapabilityChoice`] for encapsulated-key inputs, or `None` for secret wrappers.
    #[must_use]
    pub const fn capability_choice(&self) -> Option<AlgebraicCapabilityChoice> {
        self.key_input_form().capability_choice()
    }

    /// Projects the associated [`IdentityScope`] for scoped single-use or encapsulated-key inputs, or `None` when unscoped.
    #[must_use]
    pub fn identity_scope(&self) -> Option<IdentityScope> {
        self.key_input_form().identity_scope()
    }
}

impl Debug for KdfUnconsumedKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretMaterial(wrapper) => {
                f.debug_tuple("SecretMaterial").field(wrapper).finish()
            }
            Self::EncapsulatedKey(product) => {
                f.debug_tuple("EncapsulatedKey").field(product).finish()
            }
        }
    }
}

impl Display for KdfUnconsumedKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretMaterial(wrapper) => Display::fmt(wrapper, f),
            Self::EncapsulatedKey(product) => Display::fmt(product, f),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for KdfUnconsumedKeyInput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::SecretMaterial(lhs), Self::SecretMaterial(rhs)) => lhs.ct_eq(rhs),
            (Self::EncapsulatedKey(lhs), Self::EncapsulatedKey(rhs)) => lhs.ct_eq(rhs),
            (Self::SecretMaterial(_), Self::EncapsulatedKey(_))
            | (Self::EncapsulatedKey(_), Self::SecretMaterial(_)) => subtle::Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KdfUnconsumedKeyInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KdfUnconsumedKeyInput {}

impl KdfUnconsumedInputs {
    /// Constructs an empty [`KdfUnconsumedInputs`] record carrying zero unconsumed single-use inputs.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            primary_key: None,
            secondary_key: None,
        }
    }

    /// Reports whether both `primary_key` and `secondary_key` slots are `None`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        match (&self.primary_key, &self.secondary_key) {
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) | (Some(_), Some(_)) => false,
        }
    }

    /// Returns the exact count of occupied single-use key slots (`0_usize`, `1_usize`, or `2_usize`) without integer operators.
    #[must_use]
    pub const fn count(&self) -> usize {
        match (&self.primary_key, &self.secondary_key) {
            (None, None) => 0_usize,
            (Some(_), None) | (None, Some(_)) => 1_usize,
            (Some(_), Some(_)) => 2_usize,
        }
    }

    /// Projects the `PrimaryKey` slot's [`KdfKeyInputFormDescriptor`], or `None` when absent.
    #[must_use]
    pub const fn primary_key_form(&self) -> Option<KdfKeyInputFormDescriptor> {
        match &self.primary_key {
            Some(input) => Some(input.key_input_form()),
            None => None,
        }
    }

    /// Projects the `SecondaryKey` slot's [`KdfKeyInputFormDescriptor`], or `None` when absent.
    #[must_use]
    pub const fn secondary_key_form(&self) -> Option<KdfKeyInputFormDescriptor> {
        match &self.secondary_key {
            Some(input) => Some(input.key_input_form()),
            None => None,
        }
    }

    /// Borrows the unconsumed single-use key input for `slot`, returning `None` for `DerivationContext` or unoccupied key slots.
    #[must_use]
    pub const fn slot(&self, slot: KdfInputSlot) -> Option<&KdfUnconsumedKeyInput> {
        match slot {
            KdfInputSlot::PrimaryKey => self.primary_key.as_ref(),
            KdfInputSlot::SecondaryKey => self.secondary_key.as_ref(),
            KdfInputSlot::DerivationContext => None,
        }
    }
}

impl Debug for KdfUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdfUnconsumedInputs")
            .field("primary_key", &self.primary_key)
            .field("secondary_key", &self.secondary_key)
            .finish()
    }
}

impl Display for KdfUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match (&self.primary_key, &self.secondary_key) {
            (None, None) => write!(f, "unconsumed_inputs(primary_key=none, secondary_key=none)"),
            (Some(primary), None) => {
                write!(
                    f,
                    "unconsumed_inputs(primary_key={primary}, secondary_key=none)"
                )
            }
            (None, Some(secondary)) => {
                write!(
                    f,
                    "unconsumed_inputs(primary_key=none, secondary_key={secondary})"
                )
            }
            (Some(primary), Some(secondary)) => write!(
                f,
                "unconsumed_inputs(primary_key={primary}, secondary_key={secondary})"
            ),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn ct_eq_optional_key_input(
    lhs: Option<&KdfUnconsumedKeyInput>,
    rhs: Option<&KdfUnconsumedKeyInput>,
) -> subtle::Choice {
    use subtle::ConstantTimeEq;

    match (lhs, rhs) {
        (None, None) => subtle::Choice::from(1_u8),
        (Some(left), Some(right)) => left.ct_eq(right),
        (Some(_), None) | (None, Some(_)) => subtle::Choice::from(0_u8),
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for KdfUnconsumedInputs {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let primary_choice =
            ct_eq_optional_key_input(self.primary_key.as_ref(), other.primary_key.as_ref());
        let secondary_choice =
            ct_eq_optional_key_input(self.secondary_key.as_ref(), other.secondary_key.as_ref());
        primary_choice & secondary_choice
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KdfUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KdfUnconsumedInputs {}
