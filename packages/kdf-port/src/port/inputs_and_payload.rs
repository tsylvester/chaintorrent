//! Move-only `KdfKeyInput`, `KdfInput`, `KdfInvocationEnvelope`, and `KdfPayload` projections, slot-form inspection, pre-effect single-use recovery, form-descriptor-only diagnostics, and `test-support` constant-time equality for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};

use crate::declaration::{KdfKeyInputFormDescriptor, KdfKeyInputKind, KdfSlotForms};
use crate::error::{KdfUnconsumedInputs, KdfUnconsumedKeyInput};

use super::interface::{
    KdfInput, KdfInvocationEnvelope, KdfInvocationKind, KdfKeyInput, KdfPayload,
};

impl KdfKeyInput {
    /// Projects this key-slot carrier's closed [`KdfKeyInputFormDescriptor`] without consuming `self` or reading secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> KdfKeyInputFormDescriptor {
        match self {
            Self::MultiUseSecret(wrapper) => KdfKeyInputFormDescriptor::MultiUseSecret {
                secret_form: wrapper.form_descriptor(),
            },
            Self::SingleUseSecret(wrapper) => KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: wrapper.form_descriptor(),
            },
            Self::MultiUseEncapsulatedKey(product) => {
                KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                    encapsulated_key_form: product.form_descriptor(),
                }
            }
            Self::SingleUseEncapsulatedKey(product) => {
                KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: product.form_descriptor(),
                }
            }
        }
    }

    /// Classifies this key-slot carrier onto [`KdfKeyInputKind`].
    #[must_use]
    pub const fn kind(&self) -> KdfKeyInputKind {
        self.form_descriptor().kind()
    }

    /// Reports whether this key-slot carrier wraps move-only single-use material.
    #[must_use]
    pub const fn is_single_use(&self) -> bool {
        self.form_descriptor().is_single_use()
    }

    /// Projects the declared raw key byte length without reading secret bytes.
    #[must_use]
    pub fn declared_key_byte_length(&self) -> usize {
        self.form_descriptor().declared_key_byte_length()
    }

    /// Projects the [`SecretMaterialKind`] classification over [`boundary_wrappers::secret_wrapper`].
    #[must_use]
    pub const fn secret_material_kind(&self) -> Option<SecretMaterialKind> {
        match self {
            Self::MultiUseSecret(wrapper) => Some(wrapper.form_descriptor().material_kind()),
            Self::SingleUseSecret(wrapper) => wrapper.form_descriptor().material_kind(),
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
            Self::MultiUseEncapsulatedKey(_) | Self::SingleUseEncapsulatedKey(_) => {
                Some(SecretCustodyClass::MemoryOnly)
            }
        }
    }

    /// Projects the [`SingleUsePayloadKind`] classification on single-use key variants, or `None` on multi-use variants.
    #[must_use]
    pub const fn single_use_payload_kind(&self) -> Option<SingleUsePayloadKind> {
        match self {
            Self::MultiUseSecret(_) | Self::MultiUseEncapsulatedKey(_) => None,
            Self::SingleUseSecret(wrapper) => Some(wrapper.form_descriptor().payload_kind()),
            Self::SingleUseEncapsulatedKey(_) => Some(SingleUsePayloadKind::Secret),
        }
    }

    /// Projects the [`SingleUseScope`] classification on single-use key variants, or `None` on multi-use variants.
    #[must_use]
    pub const fn single_use_scope(&self) -> Option<SingleUseScope> {
        match self {
            Self::MultiUseSecret(_) | Self::MultiUseEncapsulatedKey(_) => None,
            Self::SingleUseSecret(wrapper) => Some(wrapper.form_descriptor().scope()),
            Self::SingleUseEncapsulatedKey(product) => Some(
                product
                    .form_descriptor()
                    .identity_scope()
                    .to_single_use_scope(),
            ),
        }
    }

    /// Projects the [`CredentialForm`] for encapsulated-key variants, or `None` for secret wrappers.
    #[must_use]
    pub const fn credential_form(&self) -> Option<CredentialForm> {
        self.form_descriptor().credential_form()
    }

    /// Projects the [`AlgebraicCapabilityChoice`] for encapsulated-key variants, or `None` for secret wrappers.
    #[must_use]
    pub const fn capability_choice(&self) -> Option<AlgebraicCapabilityChoice> {
        self.form_descriptor().capability_choice()
    }

    /// Projects the [`IdentityScope`] for scoped single-use or encapsulated-key variants, or `None` when unscoped.
    #[must_use]
    pub fn identity_scope(&self) -> Option<IdentityScope> {
        self.form_descriptor().identity_scope()
    }

    /// Moves single-use key material into [`KdfUnconsumedKeyInput`] on pre-effect refusal, or zeroizes and drops multi-use material returning `None`.
    #[must_use]
    pub fn into_unconsumed_key_input(self) -> Option<KdfUnconsumedKeyInput> {
        match self {
            Self::MultiUseSecret(_) | Self::MultiUseEncapsulatedKey(_) => None,
            Self::SingleUseSecret(wrapper) => Some(KdfUnconsumedKeyInput::SecretMaterial(wrapper)),
            Self::SingleUseEncapsulatedKey(product) => {
                Some(KdfUnconsumedKeyInput::EncapsulatedKey(product))
            }
        }
    }
}

impl Debug for KdfKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MultiUseSecret(wrapper) => {
                f.debug_tuple("MultiUseSecret").field(wrapper).finish()
            }
            Self::SingleUseSecret(wrapper) => {
                f.debug_tuple("SingleUseSecret").field(wrapper).finish()
            }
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

impl Display for KdfKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MultiUseSecret(wrapper) => Display::fmt(wrapper, f),
            Self::SingleUseSecret(wrapper) => Display::fmt(wrapper, f),
            Self::MultiUseEncapsulatedKey(product) => Display::fmt(product, f),
            Self::SingleUseEncapsulatedKey(product) => Display::fmt(product, f),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for KdfKeyInput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::MultiUseSecret(lhs), Self::MultiUseSecret(rhs)) => lhs.ct_eq(rhs),
            (Self::SingleUseSecret(lhs), Self::SingleUseSecret(rhs)) => lhs.ct_eq(rhs),
            (Self::MultiUseEncapsulatedKey(lhs), Self::MultiUseEncapsulatedKey(rhs)) => {
                lhs.ct_eq(rhs)
            }
            (Self::SingleUseEncapsulatedKey(lhs), Self::SingleUseEncapsulatedKey(rhs)) => {
                lhs.ct_eq(rhs)
            }
            (
                Self::MultiUseSecret(_),
                Self::SingleUseSecret(_)
                | Self::MultiUseEncapsulatedKey(_)
                | Self::SingleUseEncapsulatedKey(_),
            )
            | (
                Self::SingleUseSecret(_),
                Self::MultiUseSecret(_)
                | Self::MultiUseEncapsulatedKey(_)
                | Self::SingleUseEncapsulatedKey(_),
            )
            | (
                Self::MultiUseEncapsulatedKey(_),
                Self::MultiUseSecret(_)
                | Self::SingleUseSecret(_)
                | Self::SingleUseEncapsulatedKey(_),
            )
            | (
                Self::SingleUseEncapsulatedKey(_),
                Self::MultiUseSecret(_)
                | Self::SingleUseSecret(_)
                | Self::MultiUseEncapsulatedKey(_),
            ) => subtle::Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KdfKeyInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KdfKeyInput {}

impl KdfInput {
    /// Borrows each slot's closed form descriptor into [`KdfSlotForms`] without consuming single-use key inputs.
    #[must_use]
    pub const fn slot_forms(&self) -> KdfSlotForms {
        KdfSlotForms {
            primary_key: self.primary_key.form_descriptor(),
            secondary_key: match &self.secondary_key {
                Some(secondary) => Some(secondary.form_descriptor()),
                None => None,
            },
            derivation_context: self.derivation_context.form_descriptor(),
        }
    }

    /// Reports whether `self.secondary_key` is occupied (`Some`).
    #[must_use]
    pub const fn has_secondary_key(&self) -> bool {
        self.secondary_key.is_some()
    }

    /// Reports whether `primary_key` or `secondary_key` carries single-use key material.
    #[must_use]
    pub const fn has_single_use_keys(&self) -> bool {
        self.single_use_key_count() > 0_usize
    }

    /// Returns the exact count of single-use key inputs (`0_usize`, `1_usize`, or `2_usize`) via exhaustive boolean pair matching with zero bare integer operators.
    #[must_use]
    pub const fn single_use_key_count(&self) -> usize {
        let secondary_single_use = match &self.secondary_key {
            Some(secondary) => secondary.is_single_use(),
            None => false,
        };
        match (self.primary_key.is_single_use(), secondary_single_use) {
            (false, false) => 0_usize,
            (true, false) | (false, true) => 1_usize,
            (true, true) => 2_usize,
        }
    }

    /// Extracts unconsumed single-use key inputs by move into [`KdfUnconsumedInputs`], dropping multi-use keys and `derivation_context`.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> KdfUnconsumedInputs {
        KdfUnconsumedInputs {
            primary_key: self.primary_key.into_unconsumed_key_input(),
            secondary_key: self
                .secondary_key
                .and_then(KdfKeyInput::into_unconsumed_key_input),
        }
    }
}

impl Debug for KdfInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdfInput")
            .field("primary_key", &self.primary_key)
            .field("secondary_key", &self.secondary_key)
            .field("derivation_context", &self.derivation_context)
            .finish()
    }
}

impl Display for KdfInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.secondary_key {
            Some(secondary) => write!(
                f,
                "kdf_input(primary_key={}, secondary_key={secondary}, derivation_context={})",
                self.primary_key, self.derivation_context
            ),
            None => write!(
                f,
                "kdf_input(primary_key={}, secondary_key=none, derivation_context={})",
                self.primary_key, self.derivation_context
            ),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KdfInput {
    fn eq(&self, other: &Self) -> bool {
        self.primary_key == other.primary_key
            && self.secondary_key == other.secondary_key
            && self.derivation_context == other.derivation_context
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KdfInput {}

impl KdfInvocationEnvelope {
    /// Classifies this invocation envelope onto [`KdfInvocationKind`].
    #[must_use]
    pub const fn kind(&self) -> KdfInvocationKind {
        match self {
            Self::Fresh(_) => KdfInvocationKind::Fresh,
            Self::ResumeByKey => KdfInvocationKind::ResumeByKey,
        }
    }

    /// Reports whether this envelope is [`Self::Fresh`].
    #[must_use]
    pub const fn is_fresh(&self) -> bool {
        match self {
            Self::Fresh(_) => true,
            Self::ResumeByKey => false,
        }
    }

    /// Borrows the live [`KdfInput`] on [`Self::Fresh`], or returns `None` on [`Self::ResumeByKey`].
    #[must_use]
    pub const fn input(&self) -> Option<&KdfInput> {
        match self {
            Self::Fresh(input) => Some(&**input),
            Self::ResumeByKey => None,
        }
    }

    /// Projects [`KdfSlotForms`] on [`Self::Fresh`] without consuming single-use keys, or returns `None` on [`Self::ResumeByKey`].
    #[must_use]
    pub const fn slot_forms(&self) -> Option<KdfSlotForms> {
        match self {
            Self::Fresh(input) => Some(input.slot_forms()),
            Self::ResumeByKey => None,
        }
    }

    /// Extracts unconsumed single-use key inputs by move on [`Self::Fresh`], or returns [`KdfUnconsumedInputs::empty`] on [`Self::ResumeByKey`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> KdfUnconsumedInputs {
        match self {
            Self::Fresh(input) => (*input).into_unconsumed_inputs(),
            Self::ResumeByKey => KdfUnconsumedInputs::empty(),
        }
    }
}

impl Debug for KdfInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => f.debug_tuple("Fresh").field(input).finish(),
            Self::ResumeByKey => f.write_str("ResumeByKey"),
        }
    }
}

impl Display for KdfInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => write!(f, "{}({input})", KdfInvocationKind::Fresh.name()),
            Self::ResumeByKey => f.write_str(KdfInvocationKind::ResumeByKey.name()),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KdfInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(lhs), Self::Fresh(rhs)) => lhs == rhs,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KdfInvocationEnvelope {}

impl KdfPayload {
    /// Borrows the per-call [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> &StageIdempotencyKey {
        &self.stage_key
    }

    /// Classifies `self.envelope` onto [`KdfInvocationKind`].
    #[must_use]
    pub const fn invocation_kind(&self) -> KdfInvocationKind {
        self.envelope.kind()
    }

    /// Borrows the live [`KdfInput`] when `self.envelope` is [`KdfInvocationEnvelope::Fresh`], or `None` on [`KdfInvocationEnvelope::ResumeByKey`].
    #[must_use]
    pub const fn input(&self) -> Option<&KdfInput> {
        self.envelope.input()
    }

    /// Projects [`KdfSlotForms`] when `self.envelope` is [`KdfInvocationEnvelope::Fresh`], or `None` on [`KdfInvocationEnvelope::ResumeByKey`].
    #[must_use]
    pub const fn slot_forms(&self) -> Option<KdfSlotForms> {
        self.envelope.slot_forms()
    }

    /// Extracts unconsumed single-use key inputs by move from `self.envelope`.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> KdfUnconsumedInputs {
        self.envelope.into_unconsumed_inputs()
    }
}

impl Debug for KdfPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdfPayload")
            .field("stage_key", &self.stage_key)
            .field("invocation_kind", &self.invocation_kind().name())
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for KdfPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "kdf_payload(stage_key={}:{}, invocation_kind={}, envelope={})",
            self.stage_key.scope_kind().name(),
            self.stage_key.issued_at_unix_millis(),
            self.invocation_kind().name(),
            self.envelope
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for KdfPayload {
    fn eq(&self, other: &Self) -> bool {
        self.stage_key == other.stage_key && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for KdfPayload {}
