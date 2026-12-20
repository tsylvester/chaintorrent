//! Constructors, inspection, opaque-source downcasting, single-use extraction, and outer equality for [`super::PlatformPathsError`] and [`super::PlatformPathsErrorConstructionError`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use super::interface::{
    BorrowedMemberError, BorrowedStdError, MemberSourceErrorParams, PlatformPathsDisposition,
    PlatformPathsDispositionNarrowing, PlatformPathsError, PlatformPathsErrorCause,
    PlatformPathsErrorConstructionError, PlatformPathsErrorConstructorParams,
    PlatformPathsErrorInvalidRecoveryReason, PlatformPathsErrorTryNewReturn,
    PlatformPathsFailureContext, PlatformPathsRefusalDetail, PreEffectMemberSourceRecoveryParams,
    PreEffectRefusalRecoveryParams, RefusalDetailErrorParams,
};

fn single_use_form_sequences_equal(left: &[SingleUseWrapper], right: &[SingleUseWrapper]) -> bool {
    left.iter()
        .map(SingleUseWrapper::form_descriptor)
        .eq(right.iter().map(SingleUseWrapper::form_descriptor))
}

impl PlatformPathsError {
    /// Infallibly constructs a [`PlatformPathsError`] carrying an opaque member source and zero single-use recovery inputs.
    #[must_use]
    pub fn from_member_source(params: MemberSourceErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            context: params.context,
            cause: PlatformPathsErrorCause::MemberSource(params.source),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Infallibly constructs a pre-effect [`PlatformPathsError`] carrying an opaque member source and moved single-use recovery inputs.
    #[must_use]
    pub fn from_pre_effect_member_source_with_recovery(
        params: PreEffectMemberSourceRecoveryParams,
    ) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            context: params.context,
            cause: PlatformPathsErrorCause::MemberSource(params.source),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a [`PlatformPathsError`] carrying a family-level refusal detail and zero single-use recovery inputs.
    #[must_use]
    pub fn from_refusal_detail(params: RefusalDetailErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            context: params.context,
            cause: PlatformPathsErrorCause::RefusalDetail(params.detail),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Infallibly constructs a pre-effect [`PlatformPathsError`] carrying a non-replay refusal detail and moved single-use recovery inputs.
    #[must_use]
    pub fn from_pre_effect_refusal_with_recovery(params: PreEffectRefusalRecoveryParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            context: params.context,
            cause: PlatformPathsErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Validates pre-effect non-replay single-use recovery invariants and constructs a [`PlatformPathsError`].
    pub fn try_new(params: PlatformPathsErrorConstructorParams) -> PlatformPathsErrorTryNewReturn {
        if !params.unconsumed_single_use_inputs.is_empty() {
            match params.disposition.into_narrowing() {
                PlatformPathsDispositionNarrowing::NonRecovery(disposition) => {
                    return Err(PlatformPathsErrorConstructionError {
                        reason: PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
                            disposition,
                        },
                        unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                    });
                }
                PlatformPathsDispositionNarrowing::PreEffect(_) => match &params.cause {
                    PlatformPathsErrorCause::RefusalDetail(
                        PlatformPathsRefusalDetail::ReplayedFailure { .. },
                    ) => {
                        return Err(PlatformPathsErrorConstructionError {
                            reason: PlatformPathsErrorInvalidRecoveryReason::ReplayedFailureCarry,
                            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                        });
                    }
                    PlatformPathsErrorCause::MemberSource(_)
                    | PlatformPathsErrorCause::RefusalDetail(
                        PlatformPathsRefusalDetail::ReceiptFormRefusal { .. }
                        | PlatformPathsRefusalDetail::UnselectedIdentifier { .. }
                        | PlatformPathsRefusalDetail::LiveLeaseConflict
                        | PlatformPathsRefusalDetail::KeyPayloadMismatch
                        | PlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput,
                    ) => {}
                },
            }
        }
        Ok(Self {
            disposition: params.disposition,
            context: params.context,
            cause: params.cause,
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        })
    }

    /// Returns the concrete-independent [`PlatformPathsDisposition`] of this error.
    #[must_use]
    pub const fn disposition(&self) -> PlatformPathsDisposition {
        self.disposition
    }

    /// Returns the stage and diagnostic [`PlatformPathsFailureContext`] of this error.
    #[must_use]
    pub const fn context(&self) -> &PlatformPathsFailureContext {
        &self.context
    }

    /// Returns `true` if this error carries an opaque member source rather than a family refusal detail.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        match self.cause {
            PlatformPathsErrorCause::MemberSource(_) => true,
            PlatformPathsErrorCause::RefusalDetail(_) => false,
        }
    }

    /// Borrows the opaque member error if present.
    #[must_use]
    pub fn member_source(&self) -> Option<BorrowedMemberError<'_>> {
        match &self.cause {
            PlatformPathsErrorCause::MemberSource(source) => Some(source.as_ref()),
            PlatformPathsErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque member error by shared reference to concrete type `E`.
    #[must_use]
    pub fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            PlatformPathsErrorCause::MemberSource(source) => {
                let dyn_err: BorrowedStdError<'_> = source.as_ref();
                dyn_err.downcast_ref::<E>()
            }
            PlatformPathsErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the family-level [`PlatformPathsRefusalDetail`] if present.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&PlatformPathsRefusalDetail> {
        match &self.cause {
            PlatformPathsErrorCause::RefusalDetail(detail) => Some(detail),
            PlatformPathsErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns the count of unconsumed [`SingleUseWrapper`] inputs custodied on this error.
    #[must_use]
    pub fn unconsumed_single_use_count(&self) -> usize {
        self.unconsumed_single_use_inputs.len()
    }

    /// Collects the non-secret [`SingleUseFormDescriptor`] of every custodied single-use wrapper in order.
    #[must_use]
    pub fn unconsumed_single_use_forms(&self) -> Vec<SingleUseFormDescriptor> {
        self.unconsumed_single_use_inputs
            .iter()
            .map(SingleUseWrapper::form_descriptor)
            .collect()
    }

    /// Collects the non-secret [`SecretFormDescriptor`] of every secret-backed custodied single-use wrapper in order.
    #[must_use]
    pub fn unconsumed_secret_forms(&self) -> Vec<SecretFormDescriptor> {
        self.unconsumed_single_use_inputs
            .iter()
            .filter_map(|wrapper| wrapper.form_descriptor().secret_form())
            .collect()
    }

    /// Consumes this error and returns all unconsumed [`SingleUseWrapper`] inputs unchanged by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper> {
        self.unconsumed_single_use_inputs
    }
}

impl PartialEq for PlatformPathsError {
    fn eq(&self, other: &Self) -> bool {
        let causes_equal = match (&self.cause, &other.cause) {
            (
                PlatformPathsErrorCause::MemberSource(_),
                PlatformPathsErrorCause::MemberSource(_),
            ) => true,
            (
                PlatformPathsErrorCause::RefusalDetail(left),
                PlatformPathsErrorCause::RefusalDetail(right),
            ) => left == right,
            (
                PlatformPathsErrorCause::MemberSource(_),
                PlatformPathsErrorCause::RefusalDetail(_),
            )
            | (
                PlatformPathsErrorCause::RefusalDetail(_),
                PlatformPathsErrorCause::MemberSource(_),
            ) => false,
        };
        self.disposition == other.disposition
            && self.context == other.context
            && causes_equal
            && single_use_form_sequences_equal(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for PlatformPathsError {}

impl PlatformPathsErrorConstructionError {
    /// Returns the closed [`PlatformPathsErrorInvalidRecoveryReason`] that caused [`PlatformPathsError::try_new`] to refuse construction.
    #[must_use]
    pub const fn reason(&self) -> PlatformPathsErrorInvalidRecoveryReason {
        self.reason
    }

    /// Returns the count of unconsumed [`SingleUseWrapper`] inputs returned by move on this refusal.
    #[must_use]
    pub fn unconsumed_single_use_count(&self) -> usize {
        self.unconsumed_single_use_inputs.len()
    }

    /// Collects the non-secret [`SingleUseFormDescriptor`] of every returned single-use wrapper in order.
    #[must_use]
    pub fn unconsumed_single_use_forms(&self) -> Vec<SingleUseFormDescriptor> {
        self.unconsumed_single_use_inputs
            .iter()
            .map(SingleUseWrapper::form_descriptor)
            .collect()
    }

    /// Consumes this construction refusal and returns all unconsumed [`SingleUseWrapper`] inputs unchanged by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper> {
        self.unconsumed_single_use_inputs
    }
}

impl PartialEq for PlatformPathsErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && single_use_form_sequences_equal(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for PlatformPathsErrorConstructionError {}
