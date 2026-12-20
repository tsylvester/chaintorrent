//! Constructors, inspection, opaque member-source downcasting, by-value recovery, secret-free diagnostics, `std::error::Error`, and test equality for [`CustodyError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{CustodyIdentifier, CustodyOperationKind};

use super::interface::{
    CustodyCause, CustodyDisposition, CustodyError, CustodyErrorConstructionError,
    CustodyErrorConstructorParams, CustodyErrorInfallibleParams, CustodyErrorInner,
    CustodyErrorParts, CustodyErrorSpec, CustodyErrorTryNewReturn, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyRefusalDetail, CustodyRefusalDetailKind, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};

const fn replay_or_claim_kind(cause: &CustodyCause) -> Option<CustodyRefusalDetailKind> {
    match cause {
        CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReplayedFailure { .. }
            | CustodyRefusalDetail::AlreadyClaimedSingleUseOutput { .. },
        ) => match cause {
            CustodyCause::RefusalDetail(detail) => Some(detail.kind()),
            CustodyCause::MemberSource { .. } => None,
        },
        CustodyCause::MemberSource { .. }
        | CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReceiptFormRefusal { .. }
            | CustodyRefusalDetail::UnselectedIdentifier { .. }
            | CustodyRefusalDetail::Declaration(_)
            | CustodyRefusalDetail::LiveLeaseConflict { .. }
            | CustodyRefusalDetail::KeyPayloadMismatch { .. }
            | CustodyRefusalDetail::InvalidExecutionIdempotencyKey { .. }
            | CustodyRefusalDetail::MissingInFlightResumeRecord { .. }
            | CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden { .. }
            | CustodyRefusalDetail::RoleConfinementViolation { .. }
            | CustodyRefusalDetail::PairwisePairingMaterialForbidden { .. }
            | CustodyRefusalDetail::IssuanceParameterSetDigestMismatch { .. }
            | CustodyRefusalDetail::UpgradeIdentityBindingMismatch { .. }
            | CustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed { .. }
            | CustodyRefusalDetail::RootRecoveryBindingMismatch { .. }
            | CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope { .. },
        ) => None,
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CustodyErrorSpec {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::PreCustodyMemberSource {
                    disposition: l_disp,
                    failed_capability: l_cap,
                    recovery_action: l_rec,
                    unconsumed_inputs: l_inputs,
                    ..
                },
                Self::PreCustodyMemberSource {
                    disposition: r_disp,
                    failed_capability: r_cap,
                    recovery_action: r_rec,
                    unconsumed_inputs: r_inputs,
                    ..
                },
            ) => l_disp == r_disp && l_cap == r_cap && l_rec == r_rec && l_inputs == r_inputs,
            (
                Self::PostCustodyMemberSource {
                    disposition: l_disp,
                    failed_capability: l_cap,
                    recovery_action: l_rec,
                    ..
                },
                Self::PostCustodyMemberSource {
                    disposition: r_disp,
                    failed_capability: r_cap,
                    recovery_action: r_rec,
                    ..
                },
            ) => l_disp == r_disp && l_cap == r_cap && l_rec == r_rec,
            (
                Self::PreCustodyRefusal {
                    disposition: l_disp,
                    detail: l_detail,
                    unconsumed_inputs: l_inputs,
                },
                Self::PreCustodyRefusal {
                    disposition: r_disp,
                    detail: r_detail,
                    unconsumed_inputs: r_inputs,
                },
            ) => l_disp == r_disp && l_detail == r_detail && l_inputs == r_inputs,
            (
                Self::ReplayOrClaimRefusal {
                    disposition: l_disp,
                    detail: l_detail,
                },
                Self::ReplayOrClaimRefusal {
                    disposition: r_disp,
                    detail: r_detail,
                },
            ) => l_disp == r_disp && l_detail == r_detail,
            (
                Self::PostCustodyRefusal {
                    disposition: l_disp,
                    detail: l_detail,
                },
                Self::PostCustodyRefusal {
                    disposition: r_disp,
                    detail: r_detail,
                },
            ) => l_disp == r_disp && l_detail == r_detail,
            (
                Self::PreCustodyMemberSource { .. },
                Self::PostCustodyMemberSource { .. }
                | Self::PreCustodyRefusal { .. }
                | Self::ReplayOrClaimRefusal { .. }
                | Self::PostCustodyRefusal { .. },
            )
            | (
                Self::PostCustodyMemberSource { .. },
                Self::PreCustodyMemberSource { .. }
                | Self::PreCustodyRefusal { .. }
                | Self::ReplayOrClaimRefusal { .. }
                | Self::PostCustodyRefusal { .. },
            )
            | (
                Self::PreCustodyRefusal { .. },
                Self::PreCustodyMemberSource { .. }
                | Self::PostCustodyMemberSource { .. }
                | Self::ReplayOrClaimRefusal { .. }
                | Self::PostCustodyRefusal { .. },
            )
            | (
                Self::ReplayOrClaimRefusal { .. },
                Self::PreCustodyMemberSource { .. }
                | Self::PostCustodyMemberSource { .. }
                | Self::PreCustodyRefusal { .. }
                | Self::PostCustodyRefusal { .. },
            )
            | (
                Self::PostCustodyRefusal { .. },
                Self::PreCustodyMemberSource { .. }
                | Self::PostCustodyMemberSource { .. }
                | Self::PreCustodyRefusal { .. }
                | Self::ReplayOrClaimRefusal { .. },
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CustodyErrorSpec {}

impl CustodyError {
    /// Infallibly constructs a pointer-sized [`CustodyError`] from a statically invariant-enforcing [`CustodyErrorSpec`].
    #[must_use]
    pub fn new(params: CustodyErrorInfallibleParams) -> Self {
        let empty_inputs = || {
            CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::Empty,
            })
        };
        let (disposition, cause, unconsumed_inputs) = match params.spec {
            CustodyErrorSpec::PreCustodyMemberSource {
                disposition,
                failed_capability,
                recovery_action,
                source,
                unconsumed_inputs,
            } => (
                disposition.into_disposition(),
                CustodyCause::MemberSource {
                    failed_capability,
                    recovery_action,
                    source,
                },
                unconsumed_inputs,
            ),
            CustodyErrorSpec::PostCustodyMemberSource {
                disposition,
                failed_capability,
                recovery_action,
                source,
            } => (
                disposition.into_disposition(),
                CustodyCause::MemberSource {
                    failed_capability,
                    recovery_action,
                    source,
                },
                empty_inputs(),
            ),
            CustodyErrorSpec::PreCustodyRefusal {
                disposition,
                detail,
                unconsumed_inputs,
            } => (
                disposition.into_disposition(),
                CustodyCause::RefusalDetail(detail.into_refusal_detail()),
                unconsumed_inputs,
            ),
            CustodyErrorSpec::ReplayOrClaimRefusal {
                disposition,
                detail,
            } => (
                disposition.into_disposition(),
                CustodyCause::RefusalDetail(detail.into_refusal_detail()),
                empty_inputs(),
            ),
            CustodyErrorSpec::PostCustodyRefusal {
                disposition,
                detail,
            } => (
                disposition.into_disposition(),
                CustodyCause::RefusalDetail(detail.into_refusal_detail()),
                empty_inputs(),
            ),
        };
        Self {
            inner: Box::new(CustodyErrorInner {
                disposition,
                member_identifier: params.member_identifier,
                operation_kind: params.operation_kind,
                cause,
                unconsumed_inputs,
            }),
        }
    }

    /// Validates pre-custody unconsumed-wrapper and replay/claim-once invariants and constructs [`CustodyError`].
    ///
    /// # Errors
    ///
    /// Returns [`CustodyErrorConstructionError::UnconsumedInputsForbiddenForPostCustodyDisposition`], [`CustodyErrorConstructionError::UnconsumedInputsForbiddenOnReplayOrClaimRefusal`], or [`CustodyErrorConstructionError::InvalidDispositionForReplayOrClaimRefusal`] when disposition, refusal detail, and unconsumed-wrapper invariants are violated.
    pub fn try_new(params: CustodyErrorConstructorParams) -> CustodyErrorTryNewReturn {
        if !params.disposition.permits_unconsumed_input_recovery() {
            if !params.unconsumed_inputs.is_empty() {
                return Err(
                    CustodyErrorConstructionError::UnconsumedInputsForbiddenForPostCustodyDisposition {
                        disposition: params.disposition,
                    },
                );
            }
            if let Some(detail_kind) = replay_or_claim_kind(&params.cause) {
                return Err(
                    CustodyErrorConstructionError::InvalidDispositionForReplayOrClaimRefusal {
                        disposition: params.disposition,
                        detail_kind,
                    },
                );
            }
        } else if let Some(detail_kind) = replay_or_claim_kind(&params.cause)
            && !params.unconsumed_inputs.is_empty()
        {
            return Err(
                CustodyErrorConstructionError::UnconsumedInputsForbiddenOnReplayOrClaimRefusal {
                    detail_kind,
                },
            );
        }
        Ok(Self {
            inner: Box::new(CustodyErrorInner {
                disposition: params.disposition,
                member_identifier: params.member_identifier,
                operation_kind: params.operation_kind,
                cause: params.cause,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        })
    }

    /// Returns the concrete-independent [`CustodyDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> CustodyDisposition {
        self.inner.disposition
    }

    /// Returns the optional [`CustodyIdentifier`] member associated with this failure.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<CustodyIdentifier> {
        self.inner.member_identifier
    }

    /// Returns the optional [`CustodyOperationKind`] associated with this failure.
    #[must_use]
    pub const fn operation_kind(&self) -> Option<CustodyOperationKind> {
        self.inner.operation_kind
    }

    /// Returns the closed [`CustodyFailedCapability`] projected from the underlying cause.
    #[must_use]
    pub const fn failed_capability(&self) -> CustodyFailedCapability {
        self.inner.cause.failed_capability()
    }

    /// Returns the safe, bypass-free [`CustodyRecoveryAction`] projected from the underlying cause.
    #[must_use]
    pub const fn recovery_action(&self) -> CustodyRecoveryAction {
        self.inner.cause.recovery_action()
    }

    /// Borrows the closed [`CustodyRefusalDetail`] when this error carries a family-level refusal, or returns `None` on a member source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&CustodyRefusalDetail> {
        match &self.inner.cause {
            CustodyCause::MemberSource { .. } => None,
            CustodyCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Projects the `Copy` [`CustodyRefusalDetailKind`] discriminant when this error carries a family-level refusal, or returns `None` on a member source.
    #[must_use]
    pub const fn refusal_detail_kind(&self) -> Option<CustodyRefusalDetailKind> {
        match &self.inner.cause {
            CustodyCause::MemberSource { .. } => None,
            CustodyCause::RefusalDetail(detail) => Some(detail.kind()),
        }
    }

    /// Returns `true` when this error carries an opaque member error source.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        matches!(&self.inner.cause, CustodyCause::MemberSource { .. })
    }

    /// Borrows the uniquely owned opaque member error source on [`CustodyCause::MemberSource`], or returns `None` on [`CustodyCause::RefusalDetail`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.inner.cause {
            CustodyCause::MemberSource { source, .. } => Some(source.as_ref()),
            CustodyCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers a concrete or adapter member error by reference when `self` carries [`CustodyCause::MemberSource`] of dynamic type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.inner.cause {
            CustodyCause::MemberSource { source, .. } => source.as_ref().downcast_ref::<E>(),
            CustodyCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the [`CustodyUnconsumedInputs`] container without consuming or cloning wrappers.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &CustodyUnconsumedInputs {
        &self.inner.unconsumed_inputs
    }

    /// Returns `true` when any unconsumed secret or single-use wrapper is held on this error.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        !self.inner.unconsumed_inputs.is_empty()
    }

    /// Consumes this error by value and moves all unconsumed secret and single-use wrappers out intact.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CustodyUnconsumedInputs {
        self.inner.unconsumed_inputs
    }

    /// Consumes this error by value and moves all five fields out into [`CustodyErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> CustodyErrorParts {
        let CustodyErrorInner {
            disposition,
            member_identifier,
            operation_kind,
            cause,
            unconsumed_inputs,
        } = *self.inner;
        CustodyErrorParts {
            disposition,
            member_identifier,
            operation_kind,
            cause,
            unconsumed_inputs,
        }
    }
}

impl Debug for CustodyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("CustodyError");
        builder
            .field("disposition", &self.inner.disposition.name())
            .field(
                "member_identifier",
                &self.inner.member_identifier.map(CustodyIdentifier::name),
            )
            .field(
                "operation_kind",
                &self.inner.operation_kind.map(CustodyOperationKind::name),
            )
            .field("failed_capability", &self.failed_capability().name())
            .field("recovery_action", &self.recovery_action().name());
        match &self.inner.cause {
            CustodyCause::MemberSource { .. } => {
                builder.field("cause", &"member_source");
            }
            CustodyCause::RefusalDetail(detail) => {
                builder.field("cause", &detail.kind().name());
            }
        }
        builder
            .field("unconsumed_inputs", &self.inner.unconsumed_inputs)
            .finish()
    }
}

impl Display for CustodyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "custody error [{}]", self.inner.disposition.name())?;
        if let Some(member) = self.inner.member_identifier {
            write!(f, " member={}", member.name())?;
        }
        if let Some(operation) = self.inner.operation_kind {
            write!(f, " operation={}", operation.name())?;
        }
        write!(f, " capability={}", self.failed_capability().name())?;
        match &self.inner.cause {
            CustodyCause::MemberSource { source, .. } => {
                write!(f, " cause=member_source({source})")?;
            }
            CustodyCause::RefusalDetail(detail) => {
                write!(f, " cause={detail}")?;
            }
        }
        write!(
            f,
            " {} recovery={}",
            self.inner.unconsumed_inputs,
            self.recovery_action().name()
        )
    }
}

impl Error for CustodyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            CustodyCause::MemberSource { source, .. } => Some(source.as_ref()),
            CustodyCause::RefusalDetail(CustodyRefusalDetail::Declaration(declaration_error)) => {
                Some(declaration_error)
            }
            CustodyCause::RefusalDetail(
                CustodyRefusalDetail::ReceiptFormRefusal { .. }
                | CustodyRefusalDetail::UnselectedIdentifier { .. }
                | CustodyRefusalDetail::ReplayedFailure { .. }
                | CustodyRefusalDetail::LiveLeaseConflict { .. }
                | CustodyRefusalDetail::KeyPayloadMismatch { .. }
                | CustodyRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
                | CustodyRefusalDetail::InvalidExecutionIdempotencyKey { .. }
                | CustodyRefusalDetail::MissingInFlightResumeRecord { .. }
                | CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden { .. }
                | CustodyRefusalDetail::RoleConfinementViolation { .. }
                | CustodyRefusalDetail::PairwisePairingMaterialForbidden { .. }
                | CustodyRefusalDetail::IssuanceParameterSetDigestMismatch { .. }
                | CustodyRefusalDetail::UpgradeIdentityBindingMismatch { .. }
                | CustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed { .. }
                | CustodyRefusalDetail::RootRecoveryBindingMismatch { .. }
                | CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope { .. },
            ) => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CustodyError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.disposition == other.inner.disposition
            && self.inner.member_identifier == other.inner.member_identifier
            && self.inner.operation_kind == other.inner.operation_kind
            && self.inner.cause == other.inner.cause
            && self.inner.unconsumed_inputs == other.inner.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CustodyError {}
