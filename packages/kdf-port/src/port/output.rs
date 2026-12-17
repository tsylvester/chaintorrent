//! Move-only `KdfOutput` projections, form-descriptor-only diagnostics, and `test-support` constant-time equality for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, IdentityScope};
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{KdfOutputFormDescriptor, KdfOutputKind};

use super::interface::KdfOutput;

impl KdfOutput {
    /// Projects this derived-key output carrier's closed [`KdfOutputFormDescriptor`] without consuming `self` or reading secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> KdfOutputFormDescriptor {
        match self {
            Self::MultiUseSecret(wrapper) => KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: wrapper.form_descriptor(),
            },
            Self::SingleUseSecret(wrapper) => KdfOutputFormDescriptor::SingleUseSecret {
                single_use_form: wrapper.form_descriptor(),
            },
            Self::MultiUsePieceGroupKey(product) => {
                KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                    piece_group_key_form: product.form_descriptor(),
                }
            }
            Self::SingleUsePieceGroupKey(product) => {
                KdfOutputFormDescriptor::SingleUsePieceGroupKey {
                    piece_group_key_form: product.form_descriptor(),
                }
            }
            Self::MultiUseEncapsulatedKey(product) => {
                KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                    encapsulated_key_form: product.form_descriptor(),
                }
            }
            Self::SingleUseEncapsulatedKey(product) => {
                KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: product.form_descriptor(),
                }
            }
        }
    }

    /// Classifies this derived-key output carrier onto [`KdfOutputKind`].
    #[must_use]
    pub const fn kind(&self) -> KdfOutputKind {
        self.form_descriptor().kind()
    }

    /// Reports whether this derived-key output carrier wraps move-only single-use material.
    #[must_use]
    pub const fn is_single_use(&self) -> bool {
        self.form_descriptor().is_single_use()
    }

    /// Projects the declared derived-key output byte length without reading secret bytes.
    #[must_use]
    pub fn declared_output_byte_length(&self) -> usize {
        self.form_descriptor().declared_output_byte_length()
    }

    /// Projects the [`SecretMaterialKind`] classification over [`boundary_wrappers::secret_wrapper`].
    #[must_use]
    pub const fn secret_material_kind(&self) -> Option<SecretMaterialKind> {
        match self {
            Self::MultiUseSecret(wrapper) => Some(wrapper.form_descriptor().material_kind()),
            Self::SingleUseSecret(wrapper) => wrapper.form_descriptor().material_kind(),
            Self::MultiUsePieceGroupKey(_) | Self::SingleUsePieceGroupKey(_) => {
                Some(SecretMaterialKind::PieceGroupKey)
            }
            Self::MultiUseEncapsulatedKey(_) | Self::SingleUseEncapsulatedKey(_) => {
                Some(SecretMaterialKind::DerivedKeyMaterial)
            }
        }
    }

    /// Projects the [`SecretCustodyClass`] persistence classification over [`boundary_wrappers::secret_wrapper`].
    #[must_use]
    pub const fn secret_custody_class(&self) -> Option<SecretCustodyClass> {
        match self {
            Self::MultiUseSecret(wrapper) => Some(wrapper.form_descriptor().custody_class()),
            Self::SingleUseSecret(wrapper) => wrapper.form_descriptor().custody_class(),
            Self::MultiUsePieceGroupKey(_)
            | Self::SingleUsePieceGroupKey(_)
            | Self::MultiUseEncapsulatedKey(_)
            | Self::SingleUseEncapsulatedKey(_) => Some(SecretCustodyClass::MemoryOnly),
        }
    }

    /// Projects the [`SingleUseScope`] classification on single-use output variants, or `None` on multi-use output variants.
    #[must_use]
    pub const fn single_use_scope(&self) -> Option<SingleUseScope> {
        match self {
            Self::MultiUseSecret(_)
            | Self::MultiUsePieceGroupKey(_)
            | Self::MultiUseEncapsulatedKey(_) => None,
            Self::SingleUseSecret(wrapper) => Some(wrapper.form_descriptor().scope()),
            Self::SingleUsePieceGroupKey(_) => Some(SingleUseScope::Unscoped),
            Self::SingleUseEncapsulatedKey(product) => Some(
                product
                    .form_descriptor()
                    .identity_scope()
                    .to_single_use_scope(),
            ),
        }
    }

    /// Projects the [`AlgebraicCapabilityChoice`] for encapsulated-key output variants, or `None` otherwise.
    #[must_use]
    pub const fn capability_choice(&self) -> Option<AlgebraicCapabilityChoice> {
        self.form_descriptor().capability_choice()
    }

    /// Projects the [`IdentityScope`] for scoped single-use or encapsulated-key output variants, or `None` when unscoped.
    #[must_use]
    pub fn identity_scope(&self) -> Option<IdentityScope> {
        self.form_descriptor().identity_scope()
    }

    /// Projects the [`CounterLayout`] for piece-group key output variants, or `None` otherwise.
    #[must_use]
    pub const fn counter_layout(&self) -> Option<CounterLayout> {
        self.form_descriptor().counter_layout()
    }
}

impl Debug for KdfOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MultiUseSecret(wrapper) => {
                f.debug_tuple("MultiUseSecret").field(wrapper).finish()
            }
            Self::SingleUseSecret(wrapper) => {
                f.debug_tuple("SingleUseSecret").field(wrapper).finish()
            }
            Self::MultiUsePieceGroupKey(product) => f
                .debug_tuple("MultiUsePieceGroupKey")
                .field(product)
                .finish(),
            Self::SingleUsePieceGroupKey(product) => f
                .debug_tuple("SingleUsePieceGroupKey")
                .field(product)
                .finish(),
            Self::MultiUseEncapsulatedKey(product) => f
                .debug_tuple("MultiUseEncapsulatedKey")
                .field(product)
                .finish(),
            Self::SingleUseEncapsulatedKey(product) => f
                .debug_tuple("SingleUseEncapsulatedKey")
                .field(product)
                .finish(),
        }
    }
}

impl Display for KdfOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MultiUseSecret(wrapper) => Display::fmt(wrapper, f),
            Self::SingleUseSecret(wrapper) => Display::fmt(wrapper, f),
            Self::MultiUsePieceGroupKey(product) => Display::fmt(product, f),
            Self::SingleUsePieceGroupKey(product) => Display::fmt(product, f),
            Self::MultiUseEncapsulatedKey(product) => Display::fmt(product, f),
            Self::SingleUseEncapsulatedKey(product) => Display::fmt(product, f),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for KdfOutput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::MultiUseSecret(lhs), Self::MultiUseSecret(rhs)) => lhs.ct_eq(rhs),
            (Self::SingleUseSecret(lhs), Self::SingleUseSecret(rhs)) => lhs.ct_eq(rhs),
            (Self::MultiUsePieceGroupKey(lhs), Self::MultiUsePieceGroupKey(rhs)) => lhs.ct_eq(rhs),
            (Self::SingleUsePieceGroupKey(lhs), Self::SingleUsePieceGroupKey(rhs)) => {
                lhs.ct_eq(rhs)
            }
            (Self::MultiUseEncapsulatedKey(lhs), Self::MultiUseEncapsulatedKey(rhs)) => {
                lhs.ct_eq(rhs)
            }
            (Self::SingleUseEncapsulatedKey(lhs), Self::SingleUseEncapsulatedKey(rhs)) => {
                lhs.ct_eq(rhs)
            }
            (
                Self::MultiUseSecret(_),
                Self::SingleUseSecret(_)
                | Self::MultiUsePieceGroupKey(_)
                | Self::SingleUsePieceGroupKey(_)
                | Self::MultiUseEncapsulatedKey(_)
                | Self::SingleUseEncapsulatedKey(_),
            )
            | (
                Self::SingleUseSecret(_),
                Self::MultiUseSecret(_)
                | Self::MultiUsePieceGroupKey(_)
                | Self::SingleUsePieceGroupKey(_)
                | Self::MultiUseEncapsulatedKey(_)
                | Self::SingleUseEncapsulatedKey(_),
            )
            | (
                Self::MultiUsePieceGroupKey(_),
                Self::MultiUseSecret(_)
                | Self::SingleUseSecret(_)
                | Self::SingleUsePieceGroupKey(_)
                | Self::MultiUseEncapsulatedKey(_)
                | Self::SingleUseEncapsulatedKey(_),
            )
            | (
                Self::SingleUsePieceGroupKey(_),
                Self::MultiUseSecret(_)
                | Self::SingleUseSecret(_)
                | Self::MultiUsePieceGroupKey(_)
                | Self::MultiUseEncapsulatedKey(_)
                | Self::SingleUseEncapsulatedKey(_),
            )
            | (
                Self::MultiUseEncapsulatedKey(_),
                Self::MultiUseSecret(_)
                | Self::SingleUseSecret(_)
                | Self::MultiUsePieceGroupKey(_)
                | Self::SingleUsePieceGroupKey(_)
                | Self::SingleUseEncapsulatedKey(_),
            )
            | (
                Self::SingleUseEncapsulatedKey(_),
                Self::MultiUseSecret(_)
                | Self::SingleUseSecret(_)
                | Self::MultiUsePieceGroupKey(_)
                | Self::SingleUsePieceGroupKey(_)
                | Self::MultiUseEncapsulatedKey(_),
            ) => subtle::Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KdfOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KdfOutput {}
