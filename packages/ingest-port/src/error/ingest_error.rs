//! Infallible and fallible constructors, metadata readers, opaque-source downcasting, single-use inspection and move recovery, and outer equality for [`super::IngestError`] and [`super::IngestErrorConstructionError`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::{IngestIdentifier, IngestInputSlot, IngestOperationKind};

use super::interface::{
    DecomposedIngestError, IngestDisposition, IngestError, IngestErrorCauseInput,
    IngestErrorCauseRef, IngestErrorConstructionError, IngestErrorConstructorParams,
    IngestErrorTryNewReturn, IngestErrorValidationError, IngestFailedCapability,
    IngestRecoveryAction, IngestRefusalDetail, NonRecoverableRefusalIngestErrorParams,
    PostCustodyMemberIngestErrorParams, PreEffectMemberIngestErrorParams,
    RecoverableRefusalIngestErrorParams,
};
use super::interface_error::{IngestErrorCause, IngestErrorInner};

pub(super) fn single_use_map_outer_eq(
    left: &BTreeMap<IngestInputSlot, SingleUseWrapper>,
    right: &BTreeMap<IngestInputSlot, SingleUseWrapper>,
) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        left.len() == right.len()
            && left.iter().zip(right.iter()).all(
                |((left_slot, left_wrapper), (right_slot, right_wrapper))| {
                    left_slot == right_slot
                        && left_wrapper.form_descriptor() == right_wrapper.form_descriptor()
                },
            )
    }
}

fn outer_cause_eq(left: &IngestErrorCause, right: &IngestErrorCause) -> bool {
    match (left, right) {
        (IngestErrorCause::MemberSource(_), IngestErrorCause::MemberSource(_)) => true,
        (IngestErrorCause::RefusalDetail(lhs), IngestErrorCause::RefusalDetail(rhs)) => lhs == rhs,
        (IngestErrorCause::MemberSource(_), IngestErrorCause::RefusalDetail(_))
        | (IngestErrorCause::RefusalDetail(_), IngestErrorCause::MemberSource(_)) => false,
    }
}

impl IngestError {
    /// Infallibly constructs a pre-effect [`IngestError`] carrying an opaque member source and moved single-use inputs.
    #[must_use]
    pub fn from_pre_effect_member_source(params: PreEffectMemberIngestErrorParams) -> Self {
        Self {
            inner: Box::new(IngestErrorInner {
                source_id: params.source_id,
                operation_kind: params.operation_kind,
                stage_idempotency_key: params.stage_idempotency_key,
                disposition: params.disposition.into_disposition(),
                failed_capability: params.failed_capability,
                recovery_action: params.recovery_action,
                cause: IngestErrorCause::MemberSource(params.member_source),
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            }),
        }
    }

    /// Infallibly constructs a post-custody [`IngestError`] carrying an opaque member source and sealing an empty single-use input map.
    #[must_use]
    pub fn from_post_custody_member_source(params: PostCustodyMemberIngestErrorParams) -> Self {
        Self {
            inner: Box::new(IngestErrorInner {
                source_id: params.source_id,
                operation_kind: params.operation_kind,
                stage_idempotency_key: params.stage_idempotency_key,
                disposition: params.disposition.into_disposition(),
                failed_capability: params.failed_capability,
                recovery_action: params.recovery_action,
                cause: IngestErrorCause::MemberSource(params.member_source),
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        }
    }

    /// Infallibly constructs a pre-effect [`IngestError`] projecting canonical metadata from `params.detail` and moving single-use inputs into custody.
    #[must_use]
    pub fn from_recoverable_refusal(params: RecoverableRefusalIngestErrorParams) -> Self {
        let disposition = params
            .detail
            .canonical_pre_effect_disposition()
            .into_disposition();
        let failed_capability = params.detail.failed_capability();
        let recovery_action = params.detail.recovery_action();
        Self {
            inner: Box::new(IngestErrorInner {
                source_id: params.source_id,
                operation_kind: params.operation_kind,
                stage_idempotency_key: params.stage_idempotency_key,
                disposition,
                failed_capability,
                recovery_action,
                cause: IngestErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            }),
        }
    }

    /// Infallibly constructs a non-recoverable [`IngestError`] projecting canonical metadata from `params.detail` and sealing an empty single-use input map.
    #[must_use]
    pub fn from_non_recoverable_refusal(params: NonRecoverableRefusalIngestErrorParams) -> Self {
        let disposition = params.detail.canonical_disposition();
        let failed_capability = params.detail.failed_capability();
        let recovery_action = params.detail.recovery_action();
        Self {
            inner: Box::new(IngestErrorInner {
                source_id: params.source_id,
                operation_kind: params.operation_kind,
                stage_idempotency_key: params.stage_idempotency_key,
                disposition,
                failed_capability,
                recovery_action,
                cause: IngestErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        }
    }

    /// Validates single-use recovery admissibility and refusal-detail metadata agreement, preserving rejected single-use inputs by move on failure.
    pub fn try_new(params: IngestErrorConstructorParams) -> IngestErrorTryNewReturn {
        if !params.unconsumed_single_use_inputs.is_empty()
            && !params.disposition.admits_single_use_recovery()
        {
            let slot_count = params.unconsumed_single_use_inputs.len();
            return Err(IngestErrorConstructionError {
                reason: IngestErrorValidationError::SingleUseInputsForbiddenForDisposition {
                    disposition: params.disposition,
                    slot_count,
                },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            });
        }

        if !params.unconsumed_single_use_inputs.is_empty()
            && let IngestErrorCauseInput::RefusalDetail(detail) = &params.cause
            && !detail.admits_single_use_recovery()
        {
            let slot_count = params.unconsumed_single_use_inputs.len();
            return Err(IngestErrorConstructionError {
                reason: IngestErrorValidationError::SingleUseInputsForbiddenForRefusalDetail {
                    slot_count,
                },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            });
        }

        if let IngestErrorCauseInput::RefusalDetail(detail) = &params.cause {
            let expected_disposition = detail.canonical_disposition();
            let expected_capability = detail.failed_capability();
            let expected_recovery = detail.recovery_action();
            if params.disposition != expected_disposition
                || params.failed_capability != expected_capability
                || params.recovery_action != expected_recovery
            {
                return Err(IngestErrorConstructionError {
                    reason: IngestErrorValidationError::RefusalDetailMetadataMismatch {
                        expected_disposition,
                        actual_disposition: params.disposition,
                        expected_capability,
                        actual_capability: params.failed_capability,
                        expected_recovery,
                        actual_recovery: params.recovery_action,
                    },
                    unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                });
            }
        }

        let cause = match params.cause {
            IngestErrorCauseInput::MemberSource(source) => IngestErrorCause::MemberSource(source),
            IngestErrorCauseInput::RefusalDetail(detail) => IngestErrorCause::RefusalDetail(detail),
        };

        Ok(Self {
            inner: Box::new(IngestErrorInner {
                source_id: params.source_id,
                operation_kind: params.operation_kind,
                stage_idempotency_key: params.stage_idempotency_key,
                disposition: params.disposition,
                failed_capability: params.failed_capability,
                recovery_action: params.recovery_action,
                cause,
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            }),
        })
    }

    /// Returns the closed upstream ingest source identifier.
    #[must_use]
    pub const fn source_id(&self) -> IngestIdentifier {
        self.inner.source_id
    }

    /// Returns the closed ingest operation kind active when this failure arose.
    #[must_use]
    pub const fn operation_kind(&self) -> IngestOperationKind {
        self.inner.operation_kind
    }

    /// Borrows any stage idempotency key bound to this failure.
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey> {
        match &self.inner.stage_idempotency_key {
            Some(key) => Some(key),
            None => None,
        }
    }

    /// Returns the concrete-independent four-arm failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> IngestDisposition {
        self.inner.disposition
    }

    /// Returns the closed failed ingest capability identifier.
    #[must_use]
    pub const fn failed_capability(&self) -> IngestFailedCapability {
        self.inner.failed_capability
    }

    /// Returns the closed fail-closed safe recovery action identifier.
    #[must_use]
    pub const fn recovery_action(&self) -> IngestRecoveryAction {
        self.inner.recovery_action
    }

    /// Returns a borrowed two-arm [`IngestErrorCauseRef`] view over this error's cause.
    #[must_use]
    pub fn cause(&self) -> IngestErrorCauseRef<'_> {
        match &self.inner.cause {
            IngestErrorCause::MemberSource(source) => {
                IngestErrorCauseRef::MemberSource(source.as_ref())
            }
            IngestErrorCause::RefusalDetail(detail) => IngestErrorCauseRef::RefusalDetail(detail),
        }
    }

    /// Borrows `Some(&IngestRefusalDetail)` on family refusals, or `None` on opaque member sources.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&IngestRefusalDetail> {
        match &self.inner.cause {
            IngestErrorCause::MemberSource(_) => None,
            IngestErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows `Some(&(dyn std::error::Error + Send + Sync + 'static))` on opaque member sources, or `None` on family refusals.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.inner.cause {
            IngestErrorCause::MemberSource(source) => Some(source.as_ref()),
            IngestErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts an opaque `MemberSource` by shared reference to concrete member error type `E`, returning `None` on type mismatch or `RefusalDetail`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.inner.cause {
            IngestErrorCause::MemberSource(source) => {
                let std_err: &(dyn Error + 'static) = source.as_ref();
                std_err.downcast_ref::<E>()
            }
            IngestErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Returns `true` when at least one unconsumed [`SingleUseWrapper`] input is held in custody.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.inner.unconsumed_single_use_inputs.is_empty()
    }

    /// Returns the number of unconsumed single-use input slots held in custody.
    #[must_use]
    pub fn unconsumed_single_use_slot_count(&self) -> usize {
        self.inner.unconsumed_single_use_inputs.len()
    }

    /// Projects non-secret [`SingleUseFormDescriptor`] metadata for every custodied single-use input slot without consuming custody.
    #[must_use]
    pub fn unconsumed_single_use_forms(
        &self,
    ) -> BTreeMap<IngestInputSlot, SingleUseFormDescriptor> {
        self.inner
            .unconsumed_single_use_inputs
            .iter()
            .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
            .collect()
    }

    /// Projects non-secret [`SecretFormDescriptor`] metadata for every secret-backed custodied single-use input slot without reading payload bytes.
    #[must_use]
    pub fn unconsumed_secret_forms(&self) -> BTreeMap<IngestInputSlot, SecretFormDescriptor> {
        self.inner
            .unconsumed_single_use_inputs
            .iter()
            .filter_map(|(&slot, wrapper)| {
                wrapper
                    .form_descriptor()
                    .secret_form()
                    .map(|secret_form| (slot, secret_form))
            })
            .collect()
    }

    /// Consumes `self` and returns all unconsumed [`SingleUseWrapper`] inputs intact by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> BTreeMap<IngestInputSlot, SingleUseWrapper> {
        let inner = *self.inner;
        inner.unconsumed_single_use_inputs
    }

    /// Consumes `self` and decomposes it into owned [`DecomposedIngestError`].
    #[must_use]
    pub fn decompose(self) -> DecomposedIngestError {
        let inner = *self.inner;
        let cause = match inner.cause {
            IngestErrorCause::MemberSource(source) => IngestErrorCauseInput::MemberSource(source),
            IngestErrorCause::RefusalDetail(detail) => IngestErrorCauseInput::RefusalDetail(detail),
        };
        DecomposedIngestError {
            source_id: inner.source_id,
            operation_kind: inner.operation_kind,
            stage_idempotency_key: inner.stage_idempotency_key,
            disposition: inner.disposition,
            failed_capability: inner.failed_capability,
            recovery_action: inner.recovery_action,
            cause,
            unconsumed_single_use_inputs: inner.unconsumed_single_use_inputs,
        }
    }
}

impl PartialEq for IngestError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.source_id == other.inner.source_id
            && self.inner.operation_kind == other.inner.operation_kind
            && self.inner.stage_idempotency_key == other.inner.stage_idempotency_key
            && self.inner.disposition == other.inner.disposition
            && self.inner.failed_capability == other.inner.failed_capability
            && self.inner.recovery_action == other.inner.recovery_action
            && outer_cause_eq(&self.inner.cause, &other.inner.cause)
            && single_use_map_outer_eq(
                &self.inner.unconsumed_single_use_inputs,
                &other.inner.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for IngestError {}

impl IngestErrorConstructionError {
    /// Borrows the closed [`IngestErrorValidationError`] describing why [`IngestError::try_new`] refused construction.
    #[must_use]
    pub const fn reason(&self) -> &IngestErrorValidationError {
        &self.reason
    }

    /// Projects non-secret [`SingleUseFormDescriptor`] metadata for every rejected single-use input slot without consuming custody.
    #[must_use]
    pub fn unconsumed_single_use_forms(
        &self,
    ) -> BTreeMap<IngestInputSlot, SingleUseFormDescriptor> {
        self.unconsumed_single_use_inputs
            .iter()
            .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
            .collect()
    }

    /// Consumes `self` and returns all rejected [`SingleUseWrapper`] inputs intact by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> BTreeMap<IngestInputSlot, SingleUseWrapper> {
        self.unconsumed_single_use_inputs
    }
}

impl PartialEq for IngestErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && single_use_map_outer_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for IngestErrorConstructionError {}

impl PartialEq for IngestErrorCauseInput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(lhs), Self::RefusalDetail(rhs)) => lhs == rhs,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for IngestErrorCauseInput {}

impl PartialEq for DecomposedIngestError {
    fn eq(&self, other: &Self) -> bool {
        self.source_id == other.source_id
            && self.operation_kind == other.operation_kind
            && self.stage_idempotency_key == other.stage_idempotency_key
            && self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && self.cause == other.cause
            && single_use_map_outer_eq(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for DecomposedIngestError {}
