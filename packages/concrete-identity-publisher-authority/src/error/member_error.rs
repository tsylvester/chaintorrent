//! Cause classification, infallible [`PublisherAuthorityIdentityError`] construction, read-only metadata and preserved-cause accessors, single-use move recovery, and infallible [`IdentityError`] conversion for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use chain_forms_port::error::ChainFormsError;
use chain_port::error::ChainError;
use hashing_port::error::HashingError;
use identity_port::acceptance::IdentityCompositionRefusal;
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityIdentifier, IdentityOperationKind,
};
use identity_port::error::{
    BoxedIdentityMemberError, IdentityDisposition, IdentityDispositionNarrowing, IdentityError,
    IdentityNonRecoverableMemberSourceErrorParams, IdentityRecoverableMemberSourceErrorParams,
    IdentityRecoveryAction,
};
use signature_port::error::SignatureError;

use crate::declaration::{
    PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER, PublisherAuthorityIdentityDeclarationError,
};

use super::interface::{
    PublisherAuthorityFailureCategory, PublisherAuthorityIdentityCause,
    PublisherAuthorityIdentityError, PublisherAuthorityIdentityErrorInner,
    PublisherAuthorityIdentityErrorOutcome, PublisherAuthorityIdentityErrorParams,
    PublisherAuthorityIdentityErrorRecoverySplit, PublisherAuthorityInnerPortFamily,
};

impl PublisherAuthorityIdentityCause {
    /// Total classification mapping every closed cause variant to its [`PublisherAuthorityFailureCategory`].
    #[must_use]
    pub const fn category(&self) -> PublisherAuthorityFailureCategory {
        match self {
            Self::Declaration(_) => PublisherAuthorityFailureCategory::DeclarationInvariant,
            Self::Composition(_) => PublisherAuthorityFailureCategory::CompositionAdmission,
            Self::Receipt(_) => PublisherAuthorityFailureCategory::ReceiptDecode,
            Self::DidAnchor { .. } => PublisherAuthorityFailureCategory::DidAnchorConflict,
            Self::CapabilityLayerReuse { .. } => {
                PublisherAuthorityFailureCategory::CapabilityLayerReuse
            }
            Self::AuthorityBinding { .. } => {
                PublisherAuthorityFailureCategory::AuthorityVerification
            }
            Self::Hashing { .. }
            | Self::Signature { .. }
            | Self::ChainForms { .. }
            | Self::Ledger { .. } => PublisherAuthorityFailureCategory::InnerPortFailure,
        }
    }

    /// Maps preserved inner family-port causes to their [`PublisherAuthorityInnerPortFamily`] and all local causes to `None`.
    #[must_use]
    pub const fn inner_port_family(&self) -> Option<PublisherAuthorityInnerPortFamily> {
        match self {
            Self::Hashing { .. } => Some(PublisherAuthorityInnerPortFamily::Hashing),
            Self::Signature { .. } => Some(PublisherAuthorityInnerPortFamily::Signature),
            Self::ChainForms { .. } => Some(PublisherAuthorityInnerPortFamily::TranscriptForms),
            Self::Ledger { .. } => Some(PublisherAuthorityInnerPortFamily::ChainLedger),
            Self::Declaration(_)
            | Self::Composition(_)
            | Self::Receipt(_)
            | Self::DidAnchor { .. }
            | Self::CapabilityLayerReuse { .. }
            | Self::AuthorityBinding { .. } => None,
        }
    }
}

impl PublisherAuthorityIdentityError {
    /// Total infallible constructor boxing private payload storage to keep [`PublisherAuthorityIdentityError`] pointer-sized.
    #[must_use]
    pub fn new(params: PublisherAuthorityIdentityErrorParams) -> Self {
        let (disposition_narrowing, unconsumed_single_use_inputs) = match params.outcome {
            PublisherAuthorityIdentityErrorOutcome::Recoverable {
                disposition,
                unconsumed_single_use_inputs,
            } => (
                IdentityDispositionNarrowing::Recoverable(disposition),
                unconsumed_single_use_inputs,
            ),
            PublisherAuthorityIdentityErrorOutcome::SettledOrAmbiguous { disposition } => (
                IdentityDispositionNarrowing::SettledOrAmbiguous(disposition),
                Vec::new(),
            ),
        };

        Self {
            inner: Box::new(PublisherAuthorityIdentityErrorInner {
                disposition_narrowing,
                operation: params.operation,
                capability_layer: params.capability_layer,
                recovery_action: params.recovery_action,
                stage_idempotency_key: params.stage_idempotency_key,
                cause: params.cause,
                unconsumed_single_use_inputs,
            }),
        }
    }

    /// Static `identity-port` member identifier (`IdentityIdentifier::PublisherAuthority`).
    #[must_use]
    pub const fn member_identifier(&self) -> IdentityIdentifier {
        PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER
    }

    /// Failed `identity-port` operation kind.
    #[must_use]
    pub const fn operation(&self) -> IdentityOperationKind {
        self.inner.operation
    }

    /// Failed `IW-01` identity capability layer.
    #[must_use]
    pub const fn capability_layer(&self) -> IdentityCapabilityLayer {
        self.inner.capability_layer
    }

    /// Custody classification of [`Self::capability_layer`] onto [`SecretCustodyClass`].
    #[must_use]
    pub const fn capability_layer_custody_class(&self) -> Option<SecretCustodyClass> {
        self.inner.capability_layer.custody_class()
    }

    /// Concrete-independent [`IdentityDisposition`] widened from the private narrowed disposition tag.
    #[must_use]
    pub const fn disposition(&self) -> IdentityDisposition {
        match self.inner.disposition_narrowing {
            IdentityDispositionNarrowing::Recoverable(disposition) => {
                disposition.into_disposition()
            }
            IdentityDispositionNarrowing::SettledOrAmbiguous(disposition) => {
                disposition.into_disposition()
            }
        }
    }

    /// Closed secret-free, bypass-free recovery action (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> IdentityRecoveryAction {
        self.inner.recovery_action
    }

    /// Copyable closed failure category projected from [`Self::cause`].
    #[must_use]
    pub const fn category(&self) -> PublisherAuthorityFailureCategory {
        self.inner.cause.category()
    }

    /// Optional stage idempotency key bound to this failure.
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey> {
        self.inner.stage_idempotency_key.as_ref()
    }

    /// Borrowed closed member cause.
    #[must_use]
    pub const fn cause(&self) -> &PublisherAuthorityIdentityCause {
        &self.inner.cause
    }

    /// Inner family port that raised a preserved inner error, or `None` for local causes.
    #[must_use]
    pub const fn inner_port_family(&self) -> Option<PublisherAuthorityInnerPortFamily> {
        self.inner.cause.inner_port_family()
    }

    /// Borrows the preserved [`PublisherAuthorityIdentityDeclarationError`] when `cause` is `Declaration`.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&PublisherAuthorityIdentityDeclarationError> {
        if let PublisherAuthorityIdentityCause::Declaration(error) = &self.inner.cause {
            Some(error)
        } else {
            None
        }
    }

    /// Borrows the preserved [`IdentityCompositionRefusal`] when `cause` is `Composition`.
    #[must_use]
    pub fn composition_refusal(&self) -> Option<&IdentityCompositionRefusal> {
        if let PublisherAuthorityIdentityCause::Composition(error) = &self.inner.cause {
            Some(error)
        } else {
            None
        }
    }

    /// Borrows the preserved [`IdentityDeclarationError`] when `cause` is `Receipt`.
    #[must_use]
    pub fn receipt_error(&self) -> Option<&IdentityDeclarationError> {
        if let PublisherAuthorityIdentityCause::Receipt(error) = &self.inner.cause {
            Some(error)
        } else {
            None
        }
    }

    /// Borrows the preserved [`HashingError`] when `cause` is `Hashing`.
    #[must_use]
    pub fn hashing_error(&self) -> Option<&HashingError> {
        if let PublisherAuthorityIdentityCause::Hashing { source, .. } = &self.inner.cause {
            Some(source)
        } else {
            None
        }
    }

    /// Borrows the preserved [`SignatureError`] when `cause` is `Signature`.
    #[must_use]
    pub fn signature_error(&self) -> Option<&SignatureError> {
        if let PublisherAuthorityIdentityCause::Signature { source, .. } = &self.inner.cause {
            Some(source)
        } else {
            None
        }
    }

    /// Borrows the preserved [`ChainFormsError`] when `cause` is `ChainForms`.
    #[must_use]
    pub fn chain_forms_error(&self) -> Option<&ChainFormsError> {
        if let PublisherAuthorityIdentityCause::ChainForms { source, .. } = &self.inner.cause {
            Some(source)
        } else {
            None
        }
    }

    /// Borrows the preserved [`ChainError`] when `cause` is `Ledger`.
    #[must_use]
    pub fn chain_error(&self) -> Option<&ChainError> {
        if let PublisherAuthorityIdentityCause::Ledger { source, .. } = &self.inner.cause {
            Some(source)
        } else {
            None
        }
    }

    /// Whether any unconsumed move-only [`SingleUseWrapper`] inputs are currently held for pre-effect recovery.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.inner.unconsumed_single_use_inputs.is_empty()
    }

    /// Number of unconsumed move-only [`SingleUseWrapper`] inputs currently held.
    #[must_use]
    pub fn unconsumed_single_use_input_count(&self) -> usize {
        self.inner.unconsumed_single_use_inputs.len()
    }

    /// Positional [`SingleUseFormDescriptor`] metadata for each held [`SingleUseWrapper`] without reading secret bytes.
    #[must_use]
    pub fn unconsumed_single_use_forms(&self) -> Vec<SingleUseFormDescriptor> {
        self.inner
            .unconsumed_single_use_inputs
            .iter()
            .map(SingleUseWrapper::form_descriptor)
            .collect()
    }

    /// Consumes `self` and returns all unconsumed move-only [`SingleUseWrapper`] inputs by move without cloning.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper> {
        self.inner.unconsumed_single_use_inputs
    }

    /// Consumes `self`, moving unconsumed [`SingleUseWrapper`] inputs out while preserving all metadata and causes on `error_without_inputs`.
    #[must_use]
    pub fn into_recovery_split(mut self) -> PublisherAuthorityIdentityErrorRecoverySplit {
        let unconsumed_single_use_inputs =
            std::mem::take(&mut self.inner.unconsumed_single_use_inputs);
        PublisherAuthorityIdentityErrorRecoverySplit {
            error_without_inputs: self,
            unconsumed_single_use_inputs,
        }
    }

    /// Infallibly converts `self` into [`IdentityError`], preserving `error_without_inputs` unchanged as [`BoxedIdentityMemberError`] and moving any pre-effect [`SingleUseWrapper`] inputs onto the outer error.
    #[must_use]
    pub fn into_identity_error(self) -> IdentityError {
        let operation = self.inner.operation;
        let capability_layer = self.inner.capability_layer;
        let recovery_action = self.inner.recovery_action;
        match self.inner.disposition_narrowing {
            IdentityDispositionNarrowing::Recoverable(disposition) => {
                let PublisherAuthorityIdentityErrorRecoverySplit {
                    error_without_inputs,
                    unconsumed_single_use_inputs,
                } = self.into_recovery_split();
                let member_source: BoxedIdentityMemberError = Box::new(error_without_inputs);
                IdentityError::from_recoverable_member_source(
                    IdentityRecoverableMemberSourceErrorParams {
                        disposition,
                        operation,
                        capability_layer,
                        recovery_action,
                        member_source,
                        unconsumed_single_use_inputs,
                    },
                )
            }
            IdentityDispositionNarrowing::SettledOrAmbiguous(disposition) => {
                let member_source: BoxedIdentityMemberError = Box::new(self);
                IdentityError::from_non_recoverable_member_source(
                    IdentityNonRecoverableMemberSourceErrorParams {
                        disposition,
                        operation,
                        capability_layer,
                        recovery_action,
                        member_source,
                    },
                )
            }
        }
    }
}
