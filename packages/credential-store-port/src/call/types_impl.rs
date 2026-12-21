//! Trait implementations, projections, pre-effect recovery, secret-safe formatting, and `test-support` constant-time equality for family-call types in [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    AdmittedOutputFormsParams, CredentialStoreIdentifier, CredentialStoreOperationPlan,
    CredentialStoreOutputSlotForms, SlotTransitionOperationPlan, WrappingKeySlotId,
};
use crate::error::CredentialStoreUnconsumedInputs;

use super::interface::{
    CredentialStoreCallDeps, CredentialStoreCallOutputMismatchError, CredentialStoreCallParams,
    CredentialStoreCallPayload, CredentialStoreMemberMap,
};

struct RegisteredIdentifiers<'a>(&'a CredentialStoreMemberMap);

impl Debug for RegisteredIdentifiers<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.keys().copied().map(CredentialStoreIdentifier::name))
            .finish()
    }
}

struct SlotIdHex(WrappingKeySlotId);

impl Display for SlotIdHex {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.0.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

struct OptionalSlotIdHex(Option<WrappingKeySlotId>);

impl Display for OptionalSlotIdHex {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(slot_id) => Display::fmt(&SlotIdHex(slot_id), f),
            None => f.write_str("none"),
        }
    }
}

impl Debug for CredentialStoreCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreCallDeps")
            .field("members", &RegisteredIdentifiers(&self.members))
            .finish()
    }
}

impl CredentialStoreCallParams {
    /// Statically derives expected [`CredentialStoreOutputSlotForms`] from `self.plan_params`.
    #[must_use]
    pub const fn expected_output_slot_forms(&self) -> CredentialStoreOutputSlotForms {
        CredentialStoreOutputSlotForms::from_admitted_stage(AdmittedOutputFormsParams {
            holder_principal_form: self.plan_params.holder_principal().form_descriptor(),
            operation_kind: self.plan_params.operation_kind(),
            wrapping_key_width: self.plan_params.expected_width(),
        })
    }

    /// Projects the expected optional [`SingleUseFormDescriptor`] (`Some` for key-consuming `StoreWrappingKey` and `RotateWrappingKey`, `None` otherwise).
    #[must_use]
    pub const fn expected_single_use_wrapping_key_form(&self) -> Option<SingleUseFormDescriptor> {
        if self
            .plan_params
            .operation_kind()
            .consumes_single_use_wrapping_key()
        {
            Some(
                self.plan_params
                    .expected_width()
                    .single_use_form_descriptor(),
            )
        } else {
            None
        }
    }

    /// Projects the expected optional related [`WrappingKeySlotId`] (`None` on `SingleSlot`, `Some(origin)` on `RotateWrappingKey`, `Some(target)` on `RetireWrappingKey`).
    #[must_use]
    pub const fn expected_related_slot_id(&self) -> Option<WrappingKeySlotId> {
        match self.plan_params.operation_plan() {
            CredentialStoreOperationPlan::SingleSlot(_) => None,
            CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
                SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                    Some(slot_pair.origin_slot_id())
                }
                SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => {
                    Some(slot_pair.target_slot_id())
                }
            },
        }
    }
}

impl CredentialStoreCallPayload {
    /// Consumes `self` on pre-effect refusal and moves any `Fresh` [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] into [`CredentialStoreUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        self.envelope.into_unconsumed_inputs()
    }
}

impl Debug for CredentialStoreCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreCallPayload")
            .field(
                "execution_scope",
                &self.idempotency_key.execution_scope_kind().name(),
            )
            .field(
                "issued_at_unix_millis",
                &self.idempotency_key.issued_at_unix_millis(),
            )
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for CredentialStoreCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "scope={}, issued_at_unix_millis={}, envelope={}",
            self.idempotency_key.execution_scope_kind().name(),
            self.idempotency_key.issued_at_unix_millis(),
            self.envelope
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreCallPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreCallPayload {}

impl Display for CredentialStoreCallOutputMismatchError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberIdentifier {
                expected_identifier,
                actual_identifier,
            } => write!(
                f,
                "credential_store_port output receipt member_identifier mismatch: expected={}, actual={}",
                expected_identifier.name(),
                actual_identifier.name()
            ),
            Self::OperationKind {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "credential_store_port output receipt operation_kind mismatch: expected={}, actual={}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::HolderPrincipal {
                expected_principal,
                actual_principal,
            } => write!(
                f,
                "credential_store_port output receipt holder_principal mismatch: expected_form={}, actual_form={}",
                expected_principal.form_descriptor().name(),
                actual_principal.form_descriptor().name()
            ),
            Self::PrimaryTargetSlot {
                expected_slot_id,
                actual_slot_id,
            } => write!(
                f,
                "credential_store_port output receipt primary_target_slot mismatch: expected={}, actual={}",
                SlotIdHex(*expected_slot_id),
                SlotIdHex(*actual_slot_id)
            ),
            Self::RelatedSlot {
                expected_related_slot_id,
                actual_related_slot_id,
            } => write!(
                f,
                "credential_store_port output receipt related_slot mismatch: expected={}, actual={}",
                OptionalSlotIdHex(*expected_related_slot_id),
                OptionalSlotIdHex(*actual_related_slot_id)
            ),
        }
    }
}

impl std::error::Error for CredentialStoreCallOutputMismatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}
