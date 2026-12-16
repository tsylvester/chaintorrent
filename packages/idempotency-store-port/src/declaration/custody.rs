//! Single-use custody slot eligibility, secret-free formatting, pre-custody move recovery, test-support constant-time equality, and encrypted custody record implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretCustodyClass,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, SingleUsePayloadKind, SingleUseScope,
};

use super::interface::{
    CustodySlotFormValidationReturn, CustodyStorageEnvelope, EncryptedCustodySlotRecord,
    EncryptedCustodySlotRecordConstructorParams, EncryptedCustodySlotRecordReturn,
    IdempotencyStoreDeclarationError, MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodySlotRejectedError, SingleUseCustodySlotReturn, SingleUseCustodyValue,
};

impl SingleUseCustodySlotForm {
    /// Refuses `SecretCustodyClass::MemoryOnly` secrets and out-of-bounds byte lengths from entering durable store custody.
    pub const fn validate_custody_eligibility(self) -> CustodySlotFormValidationReturn {
        match self {
            Self::RawWrapper(form) => {
                if let (Some(SecretCustodyClass::MemoryOnly), Some(material_kind)) =
                    (form.custody_class(), form.material_kind())
                {
                    return Err(
                        IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden {
                            material_kind,
                        },
                    );
                }
                let actual_bytes = form.declared_byte_length();
                if actual_bytes < MIN_SINGLE_USE_BYTE_LENGTH
                    || actual_bytes > MAX_SINGLE_USE_BYTE_LENGTH
                {
                    return Err(
                        IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                            actual_bytes,
                        },
                    );
                }
                Ok(self)
            }
            Self::DeploymentAllocation(_)
            | Self::IssuanceSecret(_)
            | Self::SignedIntent(_)
            | Self::ClaimVoucher(_) => Ok(self),
        }
    }

    /// Returns `true` when durable persistence of this custody slot requires authenticated at-rest encryption.
    #[must_use]
    pub const fn requires_at_rest_encryption(self) -> bool {
        match self {
            Self::IssuanceSecret(_) => true,
            Self::RawWrapper(form) => match form.payload_kind() {
                SingleUsePayloadKind::Secret => true,
                SingleUsePayloadKind::Public => false,
            },
            Self::DeploymentAllocation(_) | Self::SignedIntent(_) | Self::ClaimVoucher(_) => false,
        }
    }

    /// Projects the [`SingleUseScope`] governing this custody slot form.
    #[must_use]
    pub const fn single_use_scope(self) -> SingleUseScope {
        match self {
            Self::RawWrapper(form) => form.scope(),
            Self::IssuanceSecret(desc) => desc.identity_scope().to_single_use_scope(),
            Self::DeploymentAllocation(_) | Self::SignedIntent(_) | Self::ClaimVoucher(_) => {
                SingleUseScope::Unscoped
            }
        }
    }
}

impl SingleUseCustodyValue {
    /// Projects this wrapped single-use value's [`SingleUseCustodySlotForm`] without reading payload bytes or consuming `self`.
    #[must_use]
    pub const fn slot_form(&self) -> SingleUseCustodySlotForm {
        match self {
            Self::RawWrapper(wrapper) => {
                SingleUseCustodySlotForm::RawWrapper(wrapper.form_descriptor())
            }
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
}

impl Debug for SingleUseCustodyValue {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCustodyValue")
            .field("slot_form", &self.slot_form())
            .finish()
    }
}

impl Display for SingleUseCustodyValue {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RawWrapper(wrapper) => {
                write!(
                    f,
                    "SingleUseCustodyValue::RawWrapper({})",
                    wrapper.form_descriptor()
                )
            }
            Self::DeploymentAllocation(product) => write!(
                f,
                "SingleUseCustodyValue::DeploymentAllocation({})",
                product.form_descriptor().name()
            ),
            Self::IssuanceSecret(product) => write!(
                f,
                "SingleUseCustodyValue::IssuanceSecret({})",
                product.form_descriptor().name()
            ),
            Self::SignedIntent(product) => write!(
                f,
                "SingleUseCustodyValue::SignedIntent({})",
                product.form_descriptor().name()
            ),
            Self::ClaimVoucher(product) => write!(
                f,
                "SingleUseCustodyValue::ClaimVoucher({})",
                product.form_descriptor().name()
            ),
        }
    }
}

impl Debug for SingleUseCustodySlotConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCustodySlotConstructorParams")
            .field("slot_index", &self.slot_index)
            .field("slot_form", &self.slot_form)
            .field("value", &self.value)
            .finish()
    }
}

impl SingleUseCustodySlot {
    /// Validates `value.slot_form() == slot_form` and `slot_form.validate_custody_eligibility()`, recovering `value` unconsumed by move on refusal.
    pub fn try_new(params: SingleUseCustodySlotConstructorParams) -> SingleUseCustodySlotReturn {
        let actual_form = params.value.slot_form();
        if actual_form != params.slot_form {
            return Err(SingleUseCustodySlotRejectedError {
                reason: IdempotencyStoreDeclarationError::CustodySlotFormMismatch {
                    expected_form: params.slot_form,
                    actual_form,
                },
                unconsumed: Box::new(params.value),
            });
        }
        let slot_form = match params.slot_form.validate_custody_eligibility() {
            Ok(eligible) => eligible,
            Err(reason) => {
                return Err(SingleUseCustodySlotRejectedError {
                    reason,
                    unconsumed: Box::new(params.value),
                });
            }
        };
        Ok(Self {
            slot_index: params.slot_index,
            slot_form,
            value: params.value,
        })
    }

    /// Returns the zero-based canonical custody slot index.
    #[must_use]
    pub const fn slot_index(&self) -> u16 {
        self.slot_index
    }

    /// Returns the validated [`SingleUseCustodySlotForm`].
    #[must_use]
    pub const fn slot_form(&self) -> SingleUseCustodySlotForm {
        self.slot_form
    }

    /// Borrows the encapsulated move-only [`SingleUseCustodyValue`] without consuming custody.
    #[must_use]
    pub const fn borrow_value(&self) -> &SingleUseCustodyValue {
        &self.value
    }

    /// Consumes this custody slot and transfers ownership of [`SingleUseCustodyValue`] by move once.
    #[must_use]
    pub fn into_value(self) -> SingleUseCustodyValue {
        self.value
    }
}

impl Debug for SingleUseCustodySlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCustodySlot")
            .field("slot_index", &self.slot_index)
            .field("slot_form", &self.slot_form)
            .finish()
    }
}

impl Display for SingleUseCustodySlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUseCustodySlot(slot_index={}, value={})",
            self.slot_index, self.value
        )
    }
}

impl SingleUseCustodySlotRejectedError {
    /// Borrows the secret-free [`IdempotencyStoreDeclarationError`] explaining why custody was refused.
    #[must_use]
    pub const fn reason(&self) -> &IdempotencyStoreDeclarationError {
        &self.reason
    }

    /// Consumes this error and recovers the intact unconsumed [`SingleUseCustodyValue`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseCustodyValue {
        *self.unconsumed
    }
}

impl Debug for SingleUseCustodySlotRejectedError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCustodySlotRejectedError")
            .field("reason", &self.reason)
            .field("unconsumed", self.unconsumed.as_ref())
            .finish()
    }
}

impl Display for SingleUseCustodySlotRejectedError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use custody slot rejected ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for SingleUseCustodySlotRejectedError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SingleUseCustodyValue {
    const fn variant_tag(&self) -> u8 {
        match self {
            Self::RawWrapper(_) => 1_u8,
            Self::DeploymentAllocation(_) => 2_u8,
            Self::IssuanceSecret(_) => 3_u8,
            Self::SignedIntent(_) => 4_u8,
            Self::ClaimVoucher(_) => 5_u8,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseCustodyValue {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let tag_match = self.variant_tag().ct_eq(&other.variant_tag());
        let inner_match = match (self, other) {
            (Self::RawWrapper(lhs), Self::RawWrapper(rhs)) => lhs.ct_eq(rhs),
            (Self::DeploymentAllocation(lhs), Self::DeploymentAllocation(rhs)) => lhs.ct_eq(rhs),
            (Self::IssuanceSecret(lhs), Self::IssuanceSecret(rhs)) => lhs.ct_eq(rhs),
            (Self::SignedIntent(lhs), Self::SignedIntent(rhs)) => lhs.ct_eq(rhs),
            (Self::ClaimVoucher(lhs), Self::ClaimVoucher(rhs)) => lhs.ct_eq(rhs),
            (
                Self::RawWrapper(_),
                Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_),
            )
            | (
                Self::DeploymentAllocation(_),
                Self::RawWrapper(_)
                | Self::IssuanceSecret(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_),
            )
            | (
                Self::IssuanceSecret(_),
                Self::RawWrapper(_)
                | Self::DeploymentAllocation(_)
                | Self::SignedIntent(_)
                | Self::ClaimVoucher(_),
            )
            | (
                Self::SignedIntent(_),
                Self::RawWrapper(_)
                | Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::ClaimVoucher(_),
            )
            | (
                Self::ClaimVoucher(_),
                Self::RawWrapper(_)
                | Self::DeploymentAllocation(_)
                | Self::IssuanceSecret(_)
                | Self::SignedIntent(_),
            ) => subtle::Choice::from(0_u8),
        };
        tag_match & inner_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseCustodyValue {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseCustodyValue {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseCustodySlotConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.slot_index == other.slot_index
            && self.slot_form == other.slot_form
            && self.value == other.value
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseCustodySlotConstructorParams {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseCustodySlot {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let index_match = self
            .slot_index
            .to_le_bytes()
            .ct_eq(&other.slot_index.to_le_bytes());
        let form_match = subtle::Choice::from(u8::from(self.slot_form == other.slot_form));
        let value_match = self.value.ct_eq(&other.value);
        index_match & form_match & value_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseCustodySlot {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseCustodySlot {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseCustodySlotRejectedError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed.as_ref() == other.unconsumed.as_ref()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseCustodySlotRejectedError {}

impl EncryptedCustodySlotRecord {
    /// Validates custody eligibility, non-zero digest, mandatory at-rest ciphertext on secret slots, and byte-length bounds.
    pub fn try_new(
        params: EncryptedCustodySlotRecordConstructorParams,
    ) -> EncryptedCustodySlotRecordReturn {
        let slot_form = params.slot_form.validate_custody_eligibility()?;
        if params.payload_digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH] {
            return Err(IdempotencyStoreDeclarationError::ZeroSlotKeyedDigest);
        }
        match (
            slot_form.requires_at_rest_encryption(),
            &params.storage_envelope,
        ) {
            (true, CustodyStorageEnvelope::CanonicalPublicBytes { .. }) => {
                return Err(
                    IdempotencyStoreDeclarationError::SecretCustodyRequiresAtRestCiphertext,
                );
            }
            (false, CustodyStorageEnvelope::AtRestEncryptedCiphertext { .. }) => {
                return Err(
                    IdempotencyStoreDeclarationError::PublicCustodyRejectsCiphertextEnvelope,
                );
            }
            (true, CustodyStorageEnvelope::AtRestEncryptedCiphertext { ciphertext_bytes }) => {
                let actual_bytes = ciphertext_bytes.len();
                if !(MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES
                    ..=MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES)
                    .contains(&actual_bytes)
                {
                    return Err(
                        IdempotencyStoreDeclarationError::EncryptedCiphertextLengthOutOfBounds {
                            min_bytes: MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
                            max_bytes: MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
                            actual_bytes,
                        },
                    );
                }
            }
            (false, CustodyStorageEnvelope::CanonicalPublicBytes { encoded_bytes }) => {
                let actual_bytes = encoded_bytes.len();
                if !(MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH)
                    .contains(&actual_bytes)
                {
                    return Err(
                        IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                            actual_bytes,
                        },
                    );
                }
            }
        }
        Ok(Self {
            slot_index: params.slot_index,
            slot_form,
            payload_digest: params.payload_digest,
            storage_envelope: params.storage_envelope,
        })
    }

    /// Returns the zero-based custody slot index.
    #[must_use]
    pub const fn slot_index(&self) -> u16 {
        self.slot_index
    }

    /// Returns the validated [`SingleUseCustodySlotForm`].
    #[must_use]
    pub const fn slot_form(&self) -> SingleUseCustodySlotForm {
        self.slot_form
    }

    /// Returns the non-zero `64`-byte `KMAC256` [`KeyedDigest`].
    #[must_use]
    pub const fn payload_digest(&self) -> KeyedDigest {
        self.payload_digest
    }

    /// Borrows the validated [`CustodyStorageEnvelope`] in place.
    #[must_use]
    pub const fn storage_envelope(&self) -> &CustodyStorageEnvelope {
        &self.storage_envelope
    }
}
