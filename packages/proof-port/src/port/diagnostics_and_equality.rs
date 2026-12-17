//! Form-descriptor-only `Debug` and `Display` rendering and `test-support` constant-time `PartialEq`/`Eq` implementations across delivery-proof inputs, payloads, and invocation envelopes for [`super`].

use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{DeliveryProofInputFormSet, DeliveryProofOperationKind};

use super::interface::{
    DeliveryProofExecutionContext, DeliveryProofInvocationEnvelope, ProveMintInput,
    ProveMintPayload, ProveTransferInput, ProveTransferPayload, VerifyDeliveryInput,
    VerifyDeliveryPayload,
};

fn write_input_form_fields(
    f: &mut Formatter<'_>,
    operation: DeliveryProofOperationKind,
    forms: DeliveryProofInputFormSet,
) -> std::fmt::Result {
    let witness_name = match forms.single_use_witness_form {
        Some(form) => form.name(),
        None => "none",
    };
    let wrap_coins_name = match forms.single_use_wrap_coins_form {
        Some(form) => form.name(),
        None => "none",
    };
    let author_sk_name = match forms.author_envelope_secret_key_form {
        Some(form) => form.name(),
        None => "none",
    };
    let proof_name = match forms.delivery_proof_form {
        Some(form) => form.name(),
        None => "none",
    };
    write!(
        f,
        "operation={}, parameter_set={}, statement={}, principal={}, entitlement={}, old_interval={}, new_interval={}, witness={witness_name}, witness_single_use=",
        operation.name(),
        forms.parameter_set_form.name(),
        forms.statement_form.name(),
        forms.principal_form.name(),
        forms.entitlement_form.name(),
        forms.interval_forms.old_interval_form.name(),
        forms.interval_forms.new_interval_form.name(),
    )?;
    match forms.witness_single_use_descriptor {
        Some(descriptor) => write!(f, "{descriptor}")?,
        None => f.write_str("none")?,
    }
    write!(f, ", wrap_coins={wrap_coins_name}, wrap_coins_single_use=")?;
    match forms.wrap_coins_single_use_descriptor {
        Some(descriptor) => write!(f, "{descriptor}")?,
        None => f.write_str("none")?,
    }
    write!(
        f,
        ", author_secret_key={author_sk_name}, author_secret_descriptor="
    )?;
    match forms.author_secret_descriptor {
        Some(descriptor) => write!(f, "{descriptor}")?,
        None => f.write_str("none")?,
    }
    write!(f, ", delivery_proof={proof_name}")
}

fn write_input_summary(
    f: &mut Formatter<'_>,
    label: &'static str,
    operation: DeliveryProofOperationKind,
    forms: DeliveryProofInputFormSet,
) -> std::fmt::Result {
    write!(f, "{label}(")?;
    write_input_form_fields(f, operation, forms)?;
    f.write_str(")")
}

fn write_payload_summary(
    f: &mut Formatter<'_>,
    label: &'static str,
    context: DeliveryProofExecutionContext,
    operation: DeliveryProofOperationKind,
    forms: DeliveryProofInputFormSet,
) -> std::fmt::Result {
    write!(
        f,
        "{label}(idempotency_scope={}, issued_at_unix_millis={}, has_input_fingerprint={}, ",
        context.idempotency_key.scope_kind().name(),
        context.idempotency_key.issued_at_unix_millis(),
        context.input_fingerprint.is_some(),
    )?;
    write_input_form_fields(f, operation, forms)?;
    f.write_str(")")
}

impl Debug for ProveMintInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProveMintInput")
            .field("operation", &DeliveryProofOperationKind::ProveMint.name())
            .field("input_forms", &self.input_form_set())
            .finish()
    }
}

impl Display for ProveMintInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write_input_summary(
            f,
            "ProveMintInput",
            DeliveryProofOperationKind::ProveMint,
            self.input_form_set(),
        )
    }
}

impl Debug for ProveMintPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProveMintPayload")
            .field("operation", &DeliveryProofOperationKind::ProveMint.name())
            .field("context", &self.context)
            .field("input", &self.input)
            .finish()
    }
}

impl Display for ProveMintPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write_payload_summary(
            f,
            "ProveMintPayload",
            self.context,
            DeliveryProofOperationKind::ProveMint,
            self.input_form_set(),
        )
    }
}

impl Debug for ProveTransferInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProveTransferInput")
            .field(
                "operation",
                &DeliveryProofOperationKind::ProveTransfer.name(),
            )
            .field("input_forms", &self.input_form_set())
            .finish()
    }
}

impl Display for ProveTransferInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write_input_summary(
            f,
            "ProveTransferInput",
            DeliveryProofOperationKind::ProveTransfer,
            self.input_form_set(),
        )
    }
}

impl Debug for ProveTransferPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProveTransferPayload")
            .field(
                "operation",
                &DeliveryProofOperationKind::ProveTransfer.name(),
            )
            .field("context", &self.context)
            .field("input", &self.input)
            .finish()
    }
}

impl Display for ProveTransferPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write_payload_summary(
            f,
            "ProveTransferPayload",
            self.context,
            DeliveryProofOperationKind::ProveTransfer,
            self.input_form_set(),
        )
    }
}

impl Debug for VerifyDeliveryInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyDeliveryInput")
            .field("operation", &DeliveryProofOperationKind::Verify.name())
            .field("input_forms", &self.input_form_set())
            .finish()
    }
}

impl Display for VerifyDeliveryInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write_input_summary(
            f,
            "VerifyDeliveryInput",
            DeliveryProofOperationKind::Verify,
            self.input_form_set(),
        )
    }
}

impl Debug for VerifyDeliveryPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyDeliveryPayload")
            .field("operation", &DeliveryProofOperationKind::Verify.name())
            .field("context", &self.context)
            .field("input", &self.input)
            .finish()
    }
}

impl Display for VerifyDeliveryPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write_payload_summary(
            f,
            "VerifyDeliveryPayload",
            self.context,
            DeliveryProofOperationKind::Verify,
            self.input_form_set(),
        )
    }
}

impl Debug for DeliveryProofInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProveMint(input) => f
                .debug_tuple("DeliveryProofInvocationEnvelope::ProveMint")
                .field(input)
                .finish(),
            Self::ProveTransfer(input) => f
                .debug_tuple("DeliveryProofInvocationEnvelope::ProveTransfer")
                .field(input)
                .finish(),
            Self::Verify(input) => f
                .debug_tuple("DeliveryProofInvocationEnvelope::Verify")
                .field(input)
                .finish(),
        }
    }
}

impl Display for DeliveryProofInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write_input_summary(
            f,
            "DeliveryProofInvocationEnvelope",
            self.operation_kind(),
            self.input_form_set(),
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ProveMintInput {
    fn eq(&self, other: &Self) -> bool {
        self.parameter_set == other.parameter_set
            && self.statement == other.statement
            && self.addressing_forms == other.addressing_forms
            && self.witness == other.witness
            && self.witness_single_use_descriptor == other.witness_single_use_descriptor
            && self.wrap_coins == other.wrap_coins
            && self.wrap_coins_single_use_descriptor == other.wrap_coins_single_use_descriptor
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ProveMintInput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ProveMintPayload {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context && self.input == other.input
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ProveMintPayload {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ProveTransferInput {
    fn eq(&self, other: &Self) -> bool {
        self.parameter_set == other.parameter_set
            && self.statement == other.statement
            && self.addressing_forms == other.addressing_forms
            && self.witness == other.witness
            && self.witness_single_use_descriptor == other.witness_single_use_descriptor
            && self.wrap_coins == other.wrap_coins
            && self.wrap_coins_single_use_descriptor == other.wrap_coins_single_use_descriptor
            && self.author_envelope_secret_key == other.author_envelope_secret_key
            && self.author_secret_descriptor == other.author_secret_descriptor
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ProveTransferInput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ProveTransferPayload {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context && self.input == other.input
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ProveTransferPayload {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for DeliveryProofInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::ProveMint(left), Self::ProveMint(right)) => left == right,
            (Self::ProveTransfer(left), Self::ProveTransfer(right)) => left == right,
            (Self::Verify(left), Self::Verify(right)) => left == right,
            (Self::ProveMint(_), Self::ProveTransfer(_) | Self::Verify(_))
            | (Self::ProveTransfer(_), Self::ProveMint(_) | Self::Verify(_))
            | (Self::Verify(_), Self::ProveMint(_) | Self::ProveTransfer(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for DeliveryProofInvocationEnvelope {}
