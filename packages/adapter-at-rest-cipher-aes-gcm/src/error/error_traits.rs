//! Secret-free `Debug`, `Display`, `std::error::Error`, outer `PartialEq`/`Eq`, and test-configuration constant-time wrapper equality implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use at_rest_cipher_port::declaration::AtRestRecoverableInput;
use at_rest_cipher_port::error::AtRestRecoverableInputDescriptors;

use super::interface::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorNewParams,
    Aes256GcmAtRestErrorSplit, Aes256GcmAtRestFailure,
};

fn format_subject_descriptor_label(
    descriptors: Option<AtRestRecoverableInputDescriptors>,
) -> &'static str {
    match descriptors.and_then(AtRestRecoverableInputDescriptors::subject_form) {
        Some(form) => form.target_kind().name(),
        None => "none",
    }
}

fn has_session_key_descriptor(descriptors: Option<AtRestRecoverableInputDescriptors>) -> bool {
    descriptors.is_some_and(|desc| desc.pairwise_session_key_form().is_some())
}

#[cfg(not(any(test, feature = "test-support")))]
fn recoverable_inputs_equal(
    left: Option<&AtRestRecoverableInput>,
    right: Option<&AtRestRecoverableInput>,
) -> bool {
    left.map(AtRestRecoverableInputDescriptors::from_recoverable_input)
        == right.map(AtRestRecoverableInputDescriptors::from_recoverable_input)
}

#[cfg(any(test, feature = "test-support"))]
fn recoverable_inputs_equal(
    left: Option<&AtRestRecoverableInput>,
    right: Option<&AtRestRecoverableInput>,
) -> bool {
    left == right
}

impl Debug for Aes256GcmAtRestErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entropy(error) => f.debug_tuple("Entropy").field(error).finish(),
            Self::Clock(error) => f.debug_tuple("Clock").field(error).finish(),
            Self::EntropyDeclaration(error) => {
                f.debug_tuple("EntropyDeclaration").field(error).finish()
            }
            Self::ClockDeclaration(error) => {
                f.debug_tuple("ClockDeclaration").field(error).finish()
            }
            Self::AdapterDeclaration(error) => {
                f.debug_tuple("AdapterDeclaration").field(error).finish()
            }
            Self::PortDeclaration(error) => f.debug_tuple("PortDeclaration").field(error).finish(),
            Self::SecretCustody(error) => f.debug_tuple("SecretCustody").field(error).finish(),
            Self::SingleUseCustody(error) => {
                f.debug_tuple("SingleUseCustody").field(error).finish()
            }
            Self::AeadEncryptionRejected {
                context_form,
                plaintext_byte_length,
            } => f
                .debug_struct("AeadEncryptionRejected")
                .field("context_form", &context_form.name())
                .field("plaintext_byte_length", plaintext_byte_length)
                .finish(),
            Self::AeadAuthenticationFailed {
                context_form,
                ciphertext_and_tag_byte_length,
            } => f
                .debug_struct("AeadAuthenticationFailed")
                .field("context_form", &context_form.name())
                .field(
                    "ciphertext_and_tag_byte_length",
                    ciphertext_and_tag_byte_length,
                )
                .finish(),
            Self::ManagedKeySlotCapacityExhausted {
                active_slots,
                max_managed_key_slots,
            } => f
                .debug_struct("ManagedKeySlotCapacityExhausted")
                .field("active_slots", active_slots)
                .field("max_managed_key_slots", max_managed_key_slots)
                .finish(),
            Self::ManagedKeySlotUnavailable { context_form } => f
                .debug_struct("ManagedKeySlotUnavailable")
                .field("context_form", &context_form.name())
                .finish(),
            Self::KeySlotBindingMismatch {
                expected_context_form,
                actual_context_form,
            } => f
                .debug_struct("KeySlotBindingMismatch")
                .field("expected_context_form", &expected_context_form.name())
                .field("actual_context_form", &actual_context_form.name())
                .finish(),
            Self::CiphertextPayloadSizeMismatch {
                expected_plaintext_bytes,
                decrypted_plaintext_bytes,
            } => f
                .debug_struct("CiphertextPayloadSizeMismatch")
                .field("expected_plaintext_bytes", expected_plaintext_bytes)
                .field("decrypted_plaintext_bytes", decrypted_plaintext_bytes)
                .finish(),
            Self::CallDeadlineExceeded {
                call_deadline_millis,
                elapsed_millis,
            } => f
                .debug_struct("CallDeadlineExceeded")
                .field("call_deadline_millis", call_deadline_millis)
                .field("elapsed_millis", elapsed_millis)
                .finish(),
            Self::BlockingCryptoTaskAborted => f.write_str("BlockingCryptoTaskAborted"),
            Self::UnexpectedEntropyDrawLength {
                expected_bytes,
                actual_bytes,
            } => f
                .debug_struct("UnexpectedEntropyDrawLength")
                .field("expected_bytes", expected_bytes)
                .field("actual_bytes", actual_bytes)
                .finish(),
            Self::AllZeroEntropyOutput { draw_bytes } => f
                .debug_struct("AllZeroEntropyOutput")
                .field("draw_bytes", draw_bytes)
                .finish(),
            Self::NonMonotonicClockSample {
                started_monotonic_millis,
                observed_monotonic_millis,
            } => f
                .debug_struct("NonMonotonicClockSample")
                .field("started_monotonic_millis", started_monotonic_millis)
                .field("observed_monotonic_millis", observed_monotonic_millis)
                .finish(),
        }
    }
}

impl Display for Aes256GcmAtRestErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entropy(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::Clock(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::EntropyDeclaration(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::ClockDeclaration(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::AdapterDeclaration(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::PortDeclaration(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::SecretCustody(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::SingleUseCustody(error) => write!(f, "{}: {error}", self.kind().name()),
            Self::AeadEncryptionRejected {
                context_form,
                plaintext_byte_length,
            } => write!(
                f,
                "{}: context_form={}, plaintext_byte_length={plaintext_byte_length}",
                self.kind().name(),
                context_form.name()
            ),
            Self::AeadAuthenticationFailed {
                context_form,
                ciphertext_and_tag_byte_length,
            } => write!(
                f,
                "{}: context_form={}, ciphertext_and_tag_byte_length={ciphertext_and_tag_byte_length}",
                self.kind().name(),
                context_form.name()
            ),
            Self::ManagedKeySlotCapacityExhausted {
                active_slots,
                max_managed_key_slots,
            } => write!(
                f,
                "{}: active_slots={active_slots}, max_managed_key_slots={max_managed_key_slots}",
                self.kind().name()
            ),
            Self::ManagedKeySlotUnavailable { context_form } => write!(
                f,
                "{}: context_form={}",
                self.kind().name(),
                context_form.name()
            ),
            Self::KeySlotBindingMismatch {
                expected_context_form,
                actual_context_form,
            } => write!(
                f,
                "{}: expected_context_form={}, actual_context_form={}",
                self.kind().name(),
                expected_context_form.name(),
                actual_context_form.name()
            ),
            Self::CiphertextPayloadSizeMismatch {
                expected_plaintext_bytes,
                decrypted_plaintext_bytes,
            } => write!(
                f,
                "{}: expected_plaintext_bytes={expected_plaintext_bytes}, decrypted_plaintext_bytes={decrypted_plaintext_bytes}",
                self.kind().name()
            ),
            Self::CallDeadlineExceeded {
                call_deadline_millis,
                elapsed_millis,
            } => write!(
                f,
                "{}: call_deadline_millis={call_deadline_millis}, elapsed_millis={elapsed_millis}",
                self.kind().name()
            ),
            Self::BlockingCryptoTaskAborted => f.write_str(self.kind().name()),
            Self::UnexpectedEntropyDrawLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "{}: expected_bytes={expected_bytes}, actual_bytes={actual_bytes}",
                self.kind().name()
            ),
            Self::AllZeroEntropyOutput { draw_bytes } => {
                write!(f, "{}: draw_bytes={draw_bytes}", self.kind().name())
            }
            Self::NonMonotonicClockSample {
                started_monotonic_millis,
                observed_monotonic_millis,
            } => write!(
                f,
                "{}: started_monotonic_millis={started_monotonic_millis}, observed_monotonic_millis={observed_monotonic_millis}",
                self.kind().name()
            ),
        }
    }
}

impl Debug for Aes256GcmAtRestFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreEffect {
                disposition,
                cause,
                recoverable_input,
            } => {
                let descriptors = recoverable_input
                    .as_ref()
                    .map(AtRestRecoverableInputDescriptors::from_recoverable_input);
                f.debug_struct("PreEffect")
                    .field("disposition", &disposition.name())
                    .field("cause_kind", &cause.kind().name())
                    .field("cause", cause)
                    .field("recoverable_input_descriptors", &descriptors)
                    .finish()
            }
            Self::SettledOrAmbiguous { disposition, cause } => f
                .debug_struct("SettledOrAmbiguous")
                .field("disposition", &disposition.name())
                .field("cause_kind", &cause.kind().name())
                .field("cause", cause)
                .finish(),
        }
    }
}

impl Debug for Aes256GcmAtRestErrorNewParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aes256GcmAtRestErrorNewParams")
            .field("operation", &self.operation.name())
            .field("failure", &self.failure)
            .finish()
    }
}

impl Debug for Aes256GcmAtRestError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aes256GcmAtRestError")
            .field("operation", &self.operation.name())
            .field("disposition", &self.disposition().name())
            .field("cause_kind", &self.cause_kind().name())
            .field("cause", &self.cause)
            .field(
                "recoverable_input_descriptors",
                &self.recoverable_input_descriptors(),
            )
            .finish()
    }
}

impl Display for Aes256GcmAtRestError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let descriptors = self.recoverable_input_descriptors();
        let subject_name = format_subject_descriptor_label(descriptors);
        let has_session_key = has_session_key_descriptor(descriptors);
        write!(
            f,
            "aes-256-gcm at-rest {} failed during {} (kind={}, recoverable_subject={subject_name}, recoverable_session_key={has_session_key}): {}",
            self.disposition().name(),
            self.operation.name(),
            self.cause_kind().name(),
            self.cause
        )
    }
}

impl Error for Aes256GcmAtRestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            Aes256GcmAtRestErrorCause::Entropy(error) => Some(error),
            Aes256GcmAtRestErrorCause::Clock(error) => Some(error),
            Aes256GcmAtRestErrorCause::EntropyDeclaration(error) => Some(error),
            Aes256GcmAtRestErrorCause::ClockDeclaration(error) => Some(error),
            Aes256GcmAtRestErrorCause::AdapterDeclaration(error) => Some(error),
            Aes256GcmAtRestErrorCause::PortDeclaration(error) => Some(error),
            Aes256GcmAtRestErrorCause::SecretCustody(error) => Some(error),
            Aes256GcmAtRestErrorCause::SingleUseCustody(error) => Some(error),
            Aes256GcmAtRestErrorCause::AeadEncryptionRejected { .. }
            | Aes256GcmAtRestErrorCause::AeadAuthenticationFailed { .. }
            | Aes256GcmAtRestErrorCause::ManagedKeySlotCapacityExhausted { .. }
            | Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { .. }
            | Aes256GcmAtRestErrorCause::KeySlotBindingMismatch { .. }
            | Aes256GcmAtRestErrorCause::CiphertextPayloadSizeMismatch { .. }
            | Aes256GcmAtRestErrorCause::CallDeadlineExceeded { .. }
            | Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted
            | Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength { .. }
            | Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { .. }
            | Aes256GcmAtRestErrorCause::NonMonotonicClockSample { .. } => None,
        }
    }
}

impl Debug for Aes256GcmAtRestErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let descriptors = self
            .unconsumed_input
            .as_ref()
            .map(AtRestRecoverableInputDescriptors::from_recoverable_input);
        f.debug_struct("Aes256GcmAtRestErrorSplit")
            .field("error", &self.error)
            .field("unconsumed_input_descriptors", &descriptors)
            .finish()
    }
}

impl PartialEq for Aes256GcmAtRestFailure {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::PreEffect {
                    disposition: left_disp,
                    cause: left_cause,
                    recoverable_input: left_rec,
                },
                Self::PreEffect {
                    disposition: right_disp,
                    cause: right_cause,
                    recoverable_input: right_rec,
                },
            ) => {
                left_disp == right_disp
                    && left_cause == right_cause
                    && recoverable_inputs_equal(left_rec.as_ref(), right_rec.as_ref())
            }
            (
                Self::SettledOrAmbiguous {
                    disposition: left_disp,
                    cause: left_cause,
                },
                Self::SettledOrAmbiguous {
                    disposition: right_disp,
                    cause: right_cause,
                },
            ) => left_disp == right_disp && left_cause == right_cause,
            (Self::PreEffect { .. }, Self::SettledOrAmbiguous { .. })
            | (Self::SettledOrAmbiguous { .. }, Self::PreEffect { .. }) => false,
        }
    }
}

impl Eq for Aes256GcmAtRestFailure {}

impl PartialEq for Aes256GcmAtRestErrorNewParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation && self.failure == other.failure
    }
}

impl Eq for Aes256GcmAtRestErrorNewParams {}

impl PartialEq for Aes256GcmAtRestError {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation
            && self.disposition() == other.disposition()
            && self.cause == other.cause
            && recoverable_inputs_equal(self.recoverable_input_ref(), other.recoverable_input_ref())
    }
}

impl Eq for Aes256GcmAtRestError {}

impl PartialEq for Aes256GcmAtRestErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && recoverable_inputs_equal(
                self.unconsumed_input.as_ref(),
                other.unconsumed_input.as_ref(),
            )
    }
}

impl Eq for Aes256GcmAtRestErrorSplit {}
