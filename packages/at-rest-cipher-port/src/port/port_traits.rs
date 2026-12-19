//! Form-descriptor-only [`Debug`] and test-configuration constant-time [`PartialEq`]/[`Eq`] implementations for [`super`].

use std::fmt::{Debug, Formatter};

use boundary_wrappers::secret_wrapper::SecretWrapper;

use super::interface::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestOpenInput, AtRestOpenOutput, AtRestSealInput,
};

impl Debug for AtRestSealInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let session_key_form = self
            .pairwise_session_key
            .as_ref()
            .map(SecretWrapper::form_descriptor);
        f.debug_struct("AtRestSealInput")
            .field("subject_form", &self.subject.form_descriptor())
            .field("context_form", &self.context.form_descriptor())
            .field("pairwise_session_key_form", &session_key_form)
            .finish()
    }
}

impl Debug for AtRestOpenInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let session_key_form = self
            .pairwise_session_key
            .as_ref()
            .map(SecretWrapper::form_descriptor);
        f.debug_struct("AtRestOpenInput")
            .field("ciphertext_form", &self.ciphertext.form_descriptor())
            .field("context_form", &self.context.form_descriptor())
            .field("pairwise_session_key_form", &session_key_form)
            .finish()
    }
}

impl Debug for AtRestCipherInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Seal(input) => f.debug_tuple("Seal").field(input).finish(),
            Self::Open(input) => f.debug_tuple("Open").field(input).finish(),
            Self::Erase(input) => f
                .debug_struct("Erase")
                .field("ciphertext_form", &input.ciphertext.form_descriptor())
                .field("context_form", &input.context.form_descriptor())
                .field("erasure_reason", &input.erasure_reason)
                .finish(),
        }
    }
}

impl Debug for AtRestCipherInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => f.debug_tuple("Fresh").field(input).finish(),
            Self::ResumeByKey => f.write_str("ResumeByKey"),
        }
    }
}

impl Debug for AtRestCipherPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestCipherPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field(
                "call_started_at_unix_millis",
                &self.call_started_at_unix_millis,
            )
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Debug for AtRestOpenOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestOpenOutput")
            .field("subject_form", &self.subject.form_descriptor())
            .field("completed_at_unix_millis", &self.completed_at_unix_millis)
            .finish()
    }
}

impl Debug for AtRestCipherOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SealedCiphertext(output) => f
                .debug_struct("SealedCiphertext")
                .field("ciphertext_form", &output.ciphertext.form_descriptor())
                .field(
                    "single_use_commit_receipt",
                    &output.single_use_commit_receipt,
                )
                .field("completed_at_unix_millis", &output.completed_at_unix_millis)
                .finish(),
            Self::OpenedPlaintext(output) => {
                f.debug_tuple("OpenedPlaintext").field(output).finish()
            }
            Self::ErasureConfirmed(output) => f
                .debug_struct("ErasureConfirmed")
                .field(
                    "erasure_receipt_form",
                    &output.erasure_receipt.form_descriptor(),
                )
                .field("completed_at_unix_millis", &output.completed_at_unix_millis)
                .finish(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn opt_ct_eq<T: subtle::ConstantTimeEq>(left: Option<&T>, right: Option<&T>) -> subtle::Choice {
    match (left, right) {
        (None, None) => subtle::Choice::from(1_u8),
        (Some(a), Some(b)) => a.ct_eq(b),
        (Some(_), None) | (None, Some(_)) => subtle::Choice::from(0_u8),
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestSealInput {
    fn eq(&self, other: &Self) -> bool {
        let subject_eq = subtle::ConstantTimeEq::ct_eq(&self.subject, &other.subject);
        let context_eq = subtle::Choice::from(u8::from(self.context == other.context));
        let key_eq = opt_ct_eq(
            self.pairwise_session_key.as_ref(),
            other.pairwise_session_key.as_ref(),
        );
        bool::from(subject_eq & context_eq & key_eq)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestSealInput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestOpenInput {
    fn eq(&self, other: &Self) -> bool {
        let ciphertext_eq = subtle::Choice::from(u8::from(self.ciphertext == other.ciphertext));
        let context_eq = subtle::Choice::from(u8::from(self.context == other.context));
        let key_eq = opt_ct_eq(
            self.pairwise_session_key.as_ref(),
            other.pairwise_session_key.as_ref(),
        );
        bool::from(ciphertext_eq & context_eq & key_eq)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestOpenInput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestCipherInput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Seal(left), Self::Seal(right)) => left == right,
            (Self::Open(left), Self::Open(right)) => left == right,
            (Self::Erase(left), Self::Erase(right)) => left == right,
            (Self::Seal(_), Self::Open(_) | Self::Erase(_))
            | (Self::Open(_), Self::Seal(_) | Self::Erase(_))
            | (Self::Erase(_), Self::Seal(_) | Self::Open(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestCipherInput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestCipherInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(left), Self::Fresh(right)) => left == right,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestCipherInvocationEnvelope {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestCipherPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key
            && self.call_started_at_unix_millis == other.call_started_at_unix_millis
            && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestCipherPayload {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestOpenOutput {
    fn eq(&self, other: &Self) -> bool {
        let subject_eq = subtle::ConstantTimeEq::ct_eq(&self.subject, &other.subject);
        let timestamp_eq = subtle::Choice::from(u8::from(
            self.completed_at_unix_millis == other.completed_at_unix_millis,
        ));
        bool::from(subject_eq & timestamp_eq)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestOpenOutput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestCipherOutput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::SealedCiphertext(left), Self::SealedCiphertext(right)) => left == right,
            (Self::OpenedPlaintext(left), Self::OpenedPlaintext(right)) => left == right,
            (Self::ErasureConfirmed(left), Self::ErasureConfirmed(right)) => left == right,
            (Self::SealedCiphertext(_), Self::OpenedPlaintext(_) | Self::ErasureConfirmed(_))
            | (Self::OpenedPlaintext(_), Self::SealedCiphertext(_) | Self::ErasureConfirmed(_))
            | (Self::ErasureConfirmed(_), Self::SealedCiphertext(_) | Self::OpenedPlaintext(_)) => {
                false
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AtRestCipherOutput {}
