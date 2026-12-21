//! Constructors, projections, pre-effect recovery, secret-safe formatting, and `test-support` constant-time equality for boundary request types in [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

use crate::declaration::{
    AdmittedOutputFormsParams, CredentialStoreInputSlotForms, CredentialStoreOutputSlotForms,
};
use crate::error::CredentialStoreUnconsumedInputs;

use super::interface::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInputParts,
    CredentialStoreInvocationEnvelope, CredentialStoreInvocationEnvelopeKind,
    CredentialStorePortParams, CredentialStorePortPayload,
};

struct OptionalDisplay<T>(Option<T>);

impl<T: Display> Display for OptionalDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(value) => Display::fmt(value, f),
            None => f.write_str("none"),
        }
    }
}

impl CredentialStoreInput {
    /// Infallibly wraps `params` into private move-only fields without copying secret bytes.
    #[must_use]
    pub fn new(params: CredentialStoreInputParams) -> Self {
        Self {
            holder_principal: params.holder_principal,
            single_use_wrapping_key: params.single_use_wrapping_key,
        }
    }

    /// Borrows the authorized holder [`PrincipalId`].
    #[must_use]
    pub const fn holder_principal(&self) -> &PrincipalId {
        &self.holder_principal
    }

    /// Borrows the optional [`SingleUseWrapper`] wrapping key without consuming it.
    #[must_use]
    pub const fn single_use_wrapping_key(&self) -> Option<&SingleUseWrapper> {
        self.single_use_wrapping_key.as_ref()
    }

    /// Projects the holder principal's closed [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn holder_principal_form(&self) -> PrincipalIdFormDescriptor {
        self.holder_principal.form_descriptor()
    }

    /// Projects the optional single-use wrapping key's closed [`SingleUseFormDescriptor`].
    #[must_use]
    pub fn single_use_wrapping_key_form(&self) -> Option<SingleUseFormDescriptor> {
        self.single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Computes the closed [`CredentialStoreInputSlotForms`] bundle for receipt-form verification.
    #[must_use]
    pub fn input_slot_forms(&self) -> CredentialStoreInputSlotForms {
        CredentialStoreInputSlotForms {
            holder_principal_form: self.holder_principal_form(),
            single_use_wrapping_key_form: self.single_use_wrapping_key_form(),
        }
    }

    /// Consumes this input and moves its owned fields into [`CredentialStoreInputParts`].
    #[must_use]
    pub fn into_parts(self) -> CredentialStoreInputParts {
        CredentialStoreInputParts {
            holder_principal: self.holder_principal,
            single_use_wrapping_key: self.single_use_wrapping_key,
        }
    }

    /// Consumes this input on pre-effect refusal and moves any unconsumed [`SingleUseWrapper`] into [`CredentialStoreUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        CredentialStoreUnconsumedInputs {
            single_use_wrapping_key: self.single_use_wrapping_key,
            secret_material: None,
        }
    }
}

impl CredentialStoreInvocationEnvelope {
    /// Projects the closed [`CredentialStoreInvocationEnvelopeKind`] discriminant for this envelope.
    #[must_use]
    pub const fn kind(&self) -> CredentialStoreInvocationEnvelopeKind {
        match self {
            Self::Fresh(_) => CredentialStoreInvocationEnvelopeKind::Fresh,
            Self::ResumeByKey => CredentialStoreInvocationEnvelopeKind::ResumeByKey,
        }
    }

    /// Borrows the inner [`CredentialStoreInput`] when this envelope is [`Self::Fresh`], or returns `None` on [`Self::ResumeByKey`].
    #[must_use]
    pub const fn fresh_input(&self) -> Option<&CredentialStoreInput> {
        match self {
            Self::Fresh(input) => Some(input),
            Self::ResumeByKey => None,
        }
    }

    /// Computes `Some(CredentialStoreInputSlotForms)` on [`Self::Fresh`], or returns `None` on [`Self::ResumeByKey`].
    #[must_use]
    pub fn input_slot_forms(&self) -> Option<CredentialStoreInputSlotForms> {
        match self {
            Self::Fresh(input) => Some(input.input_slot_forms()),
            Self::ResumeByKey => None,
        }
    }

    /// Consumes this envelope on pre-effect refusal and returns any unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        match self {
            Self::Fresh(input) => input.into_unconsumed_inputs(),
            Self::ResumeByKey => CredentialStoreUnconsumedInputs::empty(),
        }
    }
}

impl CredentialStorePortParams {
    /// Derives the static [`CredentialStoreOutputSlotForms`] expected from this stage plan without reading runtime payload bytes.
    #[must_use]
    pub const fn expected_output_slot_forms(&self) -> CredentialStoreOutputSlotForms {
        CredentialStoreOutputSlotForms::from_admitted_stage(AdmittedOutputFormsParams {
            holder_principal_form: self.stage_plan_params.holder_principal().form_descriptor(),
            operation_kind: self.stage_plan_params.operation_kind(),
            wrapping_key_width: self.stage_plan_params.expected_width(),
        })
    }
}

impl CredentialStorePortPayload {
    /// Consumes this payload on pre-effect refusal and moves any unconsumed [`SingleUseWrapper`] out of its envelope.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        self.envelope.into_unconsumed_inputs()
    }
}

impl Debug for CredentialStoreInputParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreInputParams")
            .field(
                "holder_principal_form",
                &self.holder_principal.form_descriptor().name(),
            )
            .field("single_use_wrapping_key", &self.single_use_wrapping_key)
            .finish()
    }
}

impl Debug for CredentialStoreInputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreInputParts")
            .field(
                "holder_principal_form",
                &self.holder_principal.form_descriptor().name(),
            )
            .field("single_use_wrapping_key", &self.single_use_wrapping_key)
            .finish()
    }
}

impl Debug for CredentialStoreInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreInput")
            .field(
                "holder_principal_form",
                &self.holder_principal_form().name(),
            )
            .field("single_use_wrapping_key", &self.single_use_wrapping_key)
            .finish()
    }
}

impl Display for CredentialStoreInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "holder_principal_form={}, single_use_wrapping_key={}",
            self.holder_principal_form().name(),
            OptionalDisplay(self.single_use_wrapping_key.as_ref())
        )
    }
}

impl Debug for CredentialStoreInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => f
                .debug_struct("CredentialStoreInvocationEnvelope")
                .field("kind", &self.kind().name())
                .field("input", input)
                .finish(),
            Self::ResumeByKey => f
                .debug_struct("CredentialStoreInvocationEnvelope")
                .field("kind", &self.kind().name())
                .finish(),
        }
    }
}

impl Display for CredentialStoreInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => write!(f, "{}({input})", self.kind().name()),
            Self::ResumeByKey => f.write_str(self.kind().name()),
        }
    }
}

impl Debug for CredentialStorePortPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStorePortPayload")
            .field(
                "execution_scope",
                &self.idempotency_key.execution_scope_kind().name(),
            )
            .field(
                "issued_at_unix_millis",
                &self.idempotency_key.issued_at_unix_millis(),
            )
            .field("lease_authority_kind", &self.lease_authority.kind().name())
            .field("fencing_token", &self.lease_authority.fencing_token())
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for CredentialStorePortPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "scope={}, lease_authority={}, fencing_token={}, envelope={}",
            self.idempotency_key.execution_scope_kind().name(),
            self.lease_authority.kind().name(),
            OptionalDisplay(self.lease_authority.fencing_token()),
            self.envelope
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreInputParts {
    fn eq(&self, other: &Self) -> bool {
        self.holder_principal == other.holder_principal
            && self.single_use_wrapping_key == other.single_use_wrapping_key
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreInputParts {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreInput {
    fn eq(&self, other: &Self) -> bool {
        self.holder_principal == other.holder_principal
            && self.single_use_wrapping_key == other.single_use_wrapping_key
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreInput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(lhs), Self::Fresh(rhs)) => lhs == rhs,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreInvocationEnvelope {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStorePortPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key
            && self.lease_authority == other.lease_authority
            && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStorePortPayload {}
