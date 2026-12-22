//! Implementations of move-only [`ClaimStageInput`], [`ClaimStageInvocationEnvelope`], and [`ClaimStagePayload`] for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
};

use crate::declaration::{ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageOperation};
use crate::error::{
    ClaimStageError, ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams,
    ClaimStageUnconsumedInputs,
};

use super::interface_inputs::{
    ClaimStageInput, ClaimStageInvocationEnvelope, ClaimStagePayload,
    ClaimStagePayloadConstructorParams, ClaimStagePayloadParts, ClaimStagePayloadReturn,
};

impl ClaimStageInput {
    /// Returns the closed [`ClaimStageOperation`] corresponding to `self`.
    #[must_use]
    pub const fn operation(&self) -> ClaimStageOperation {
        match self {
            Self::ClaimEscrow(_) => ClaimStageOperation::ClaimEscrow,
            Self::AddSidecar(_) => ClaimStageOperation::AddSidecar,
            Self::PublishSuccessor(_) => ClaimStageOperation::PublishSuccessor,
            Self::ReplaceCredential(_) => ClaimStageOperation::ReplaceCredential,
            Self::RetireParameterSet(_) => ClaimStageOperation::RetireParameterSet,
        }
    }

    /// Projects exact `BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>` without decoding payloads.
    #[must_use]
    pub fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor> {
        match self {
            Self::ClaimEscrow(inner) => inner.input_slot_forms(),
            Self::AddSidecar(inner) => inner.input_slot_forms(),
            Self::PublishSuccessor(inner) => inner.input_slot_forms(),
            Self::ReplaceCredential(inner) => inner.input_slot_forms(),
            Self::RetireParameterSet(inner) => inner.input_slot_forms(),
        }
    }

    /// Consumes `self` and moves all contained single-use inputs into [`ClaimStageUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        match self {
            Self::ClaimEscrow(inner) => inner.into_unconsumed_inputs(),
            Self::AddSidecar(inner) => inner.into_unconsumed_inputs(),
            Self::PublishSuccessor(inner) => inner.into_unconsumed_inputs(),
            Self::ReplaceCredential(inner) => inner.into_unconsumed_inputs(),
            Self::RetireParameterSet(inner) => inner.into_unconsumed_inputs(),
        }
    }
}

impl ClaimStageInvocationEnvelope {
    /// Returns `true` when `self` carries [`Self::Fresh`] single-use inputs.
    #[must_use]
    pub const fn is_fresh(&self) -> bool {
        match self {
            Self::Fresh(_) => true,
            Self::ResumeByKey => false,
        }
    }

    /// Returns the operation of the inner [`ClaimStageInput`] when `self` is [`Self::Fresh`], or `None` on [`Self::ResumeByKey`].
    #[must_use]
    pub fn operation(&self) -> Option<ClaimStageOperation> {
        match self {
            Self::Fresh(input) => Some(input.operation()),
            Self::ResumeByKey => None,
        }
    }

    /// Projects exact input slot forms when `self` is [`Self::Fresh`], or `None` on [`Self::ResumeByKey`].
    #[must_use]
    pub fn input_slot_forms(
        &self,
    ) -> Option<BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>> {
        match self {
            Self::Fresh(input) => Some(input.input_slot_forms()),
            Self::ResumeByKey => None,
        }
    }

    /// Consumes `self` and moves any fresh single-use inputs intact into [`ClaimStageUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        match self {
            Self::Fresh(input) => input.into_unconsumed_inputs(),
            Self::ResumeByKey => ClaimStageUnconsumedInputs::None,
        }
    }
}

impl ClaimStagePayload {
    /// Enforces that `SagaFinalizer` and `SagaCompensation` keys carry `ResumeByKey` (refusing `Fresh` with `KeyPayloadMismatch` and recovering moved single-use inputs).
    pub fn try_new(params: ClaimStagePayloadConstructorParams) -> ClaimStagePayloadReturn {
        match params.idempotency_key.execution_scope_kind() {
            ExecutionIdempotencyScopeKind::SagaFinalizer
            | ExecutionIdempotencyScopeKind::SagaCompensation => {
                if params.envelope.is_fresh() {
                    return Err(ClaimStageError::pre_effect_refusal(
                        ClaimStagePreEffectRefusalParams {
                            detail: ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch,
                            unconsumed_inputs: params.envelope.into_unconsumed_inputs(),
                        },
                    ));
                }
            }
            ExecutionIdempotencyScopeKind::StageExecution
            | ExecutionIdempotencyScopeKind::InnerFamilyCall => {}
        }
        Ok(Self {
            idempotency_key: params.idempotency_key,
            envelope: params.envelope,
        })
    }

    /// Borrows the validated [`ExecutionStageIdempotencyKey`].
    #[must_use]
    pub const fn idempotency_key(&self) -> &ExecutionStageIdempotencyKey {
        &self.idempotency_key
    }

    /// Borrows the move-only [`ClaimStageInvocationEnvelope`].
    #[must_use]
    pub const fn envelope(&self) -> &ClaimStageInvocationEnvelope {
        &self.envelope
    }

    /// Returns the operation of the inner [`ClaimStageInput`] when `envelope` is `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub fn operation(&self) -> Option<ClaimStageOperation> {
        self.envelope.operation()
    }

    /// Projects exact input slot forms when `envelope` is `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub fn input_slot_forms(
        &self,
    ) -> Option<BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>> {
        self.envelope.input_slot_forms()
    }

    /// Consumes `self` into its [`ClaimStagePayloadParts`].
    #[must_use]
    pub fn into_parts(self) -> ClaimStagePayloadParts {
        ClaimStagePayloadParts {
            idempotency_key: self.idempotency_key,
            envelope: self.envelope,
        }
    }

    /// Consumes `self` and moves any fresh single-use inputs intact into [`ClaimStageUnconsumedInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        self.envelope.into_unconsumed_inputs()
    }
}
