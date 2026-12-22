//! Infallible constructors, read-only accessors, opaque member-source downcasting, single-use recovery, and outer `PartialEq`/`Eq` for [`IdentityError`].

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::{IdentityCapabilityLayer, IdentityOperationKind};

use super::interface::{
    IdentityDisposition, IdentityError, IdentityErrorCause,
    IdentityNonRecoverableMemberSourceErrorParams, IdentityNonRecoverableRefusalErrorParams,
    IdentityRecoverableMemberSourceErrorParams, IdentityRecoverableRefusalErrorParams,
    IdentityRecoveryAction, IdentityRefusalDetail, IdentityReplayedFailureErrorParams,
    OpaqueIdentityMemberError,
};

impl IdentityError {
    /// Infallibly constructs a recoverable [`IdentityError`] carrying an opaque member source and moved single-use inputs.
    #[must_use]
    pub fn from_recoverable_member_source(
        params: IdentityRecoverableMemberSourceErrorParams,
    ) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation: params.operation,
            capability_layer: params.capability_layer,
            recovery_action: params.recovery_action,
            cause: IdentityErrorCause::MemberSource(params.member_source),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a non-recoverable [`IdentityError`] carrying an opaque member source and zero single-use inputs.
    #[must_use]
    pub fn from_non_recoverable_member_source(
        params: IdentityNonRecoverableMemberSourceErrorParams,
    ) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation: params.operation,
            capability_layer: params.capability_layer,
            recovery_action: params.recovery_action,
            cause: IdentityErrorCause::MemberSource(params.member_source),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Infallibly constructs a recoverable [`IdentityError`] carrying a non-replayed refusal detail and moved single-use inputs.
    #[must_use]
    pub fn from_recoverable_refusal(params: IdentityRecoverableRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation: params.operation,
            capability_layer: params.capability_layer,
            recovery_action: params.recovery_action,
            cause: IdentityErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a non-recoverable [`IdentityError`] carrying a non-replayed refusal detail and zero single-use inputs.
    #[must_use]
    pub fn from_non_recoverable_refusal(params: IdentityNonRecoverableRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation: params.operation,
            capability_layer: params.capability_layer,
            recovery_action: params.recovery_action,
            cause: IdentityErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Infallibly constructs a settled replayed-failure [`IdentityError`] carrying data-only `ObservedSettlementOutcome` and zero single-use inputs.
    #[must_use]
    pub fn from_replayed_failure(params: IdentityReplayedFailureErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation: params.operation,
            capability_layer: params.capability_layer,
            recovery_action: params.recovery_action,
            cause: IdentityErrorCause::RefusalDetail(IdentityRefusalDetail::ReplayedFailure {
                outcome: params.outcome,
            }),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Returns the concrete-independent [`IdentityDisposition`] classifying this failure.
    #[must_use]
    pub const fn disposition(&self) -> IdentityDisposition {
        self.disposition
    }

    /// Returns the failed [`IdentityOperationKind`] attributed to this error.
    #[must_use]
    pub const fn operation(&self) -> IdentityOperationKind {
        self.operation
    }

    /// Returns the failed [`IdentityCapabilityLayer`] attributed to this error (`IW-01`).
    #[must_use]
    pub const fn capability_layer(&self) -> IdentityCapabilityLayer {
        self.capability_layer
    }

    /// Returns the closed, secret-free, bypass-free [`IdentityRecoveryAction`] (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> IdentityRecoveryAction {
        self.recovery_action
    }

    /// Borrows the closed [`IdentityRefusalDetail`] when present, or returns `None` on an opaque member source.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&IdentityRefusalDetail> {
        match &self.cause {
            IdentityErrorCause::RefusalDetail(detail) => Some(detail),
            IdentityErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns `true` when this error carries an opaque concrete member error source.
    #[must_use]
    pub fn has_member_source(&self) -> bool {
        match &self.cause {
            IdentityErrorCause::MemberSource(_) => true,
            IdentityErrorCause::RefusalDetail(_) => false,
        }
    }

    /// Borrows the uniquely owned opaque member error source, or returns `None` on a closed refusal detail.
    #[must_use]
    pub fn member_source(&self) -> Option<&OpaqueIdentityMemberError> {
        match &self.cause {
            IdentityErrorCause::MemberSource(source) => Some(source.as_ref()),
            IdentityErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers a concrete member error by reference when `self` holds an opaque member source of dynamic type `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + Send + Sync + 'static>(
        &self,
    ) -> Option<&E> {
        match &self.cause {
            IdentityErrorCause::MemberSource(source) => source.as_ref().downcast_ref::<E>(),
            IdentityErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Projects the [`SingleUseFormDescriptor`] of each unconsumed single-use input in positional order without reading secret bytes.
    #[must_use]
    pub fn unconsumed_single_use_forms(&self) -> Vec<SingleUseFormDescriptor> {
        self.unconsumed_single_use_inputs
            .iter()
            .map(SingleUseWrapper::form_descriptor)
            .collect()
    }

    /// Returns the count of unconsumed single-use inputs carried for pre-effect recovery.
    #[must_use]
    pub fn unconsumed_single_use_input_count(&self) -> usize {
        self.unconsumed_single_use_inputs.len()
    }

    /// Returns `true` when at least one unconsumed single-use input is carried for pre-effect recovery.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.unconsumed_single_use_inputs.is_empty()
    }

    /// Consumes this error by value and returns all moved unconsumed [`SingleUseWrapper`] inputs (empty on non-recoverable and replayed failures).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper> {
        self.unconsumed_single_use_inputs
    }
}

impl PartialEq for IdentityError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition != other.disposition
            || self.operation != other.operation
            || self.capability_layer != other.capability_layer
            || self.recovery_action != other.recovery_action
            || self.unconsumed_single_use_forms() != other.unconsumed_single_use_forms()
        {
            return false;
        }
        match (&self.cause, &other.cause) {
            (IdentityErrorCause::RefusalDetail(lhs), IdentityErrorCause::RefusalDetail(rhs)) => {
                lhs == rhs
            }
            (IdentityErrorCause::MemberSource(_), IdentityErrorCause::MemberSource(_)) => true,
            (IdentityErrorCause::RefusalDetail(_), IdentityErrorCause::MemberSource(_))
            | (IdentityErrorCause::MemberSource(_), IdentityErrorCause::RefusalDetail(_)) => false,
        }
    }
}

impl Eq for IdentityError {}
