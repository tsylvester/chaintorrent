//! Constructors, projections, opaque-source downcasting, safe recovery-action mapping, outer equality, secret-free diagnostics, and `std::error::Error` implementations for [`LifecycleError`] and its companion types in [`super`].

use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{
    LifecycleAuthorizationFormDescriptor, SingleUseLifecycleAuthorizationProduct,
};

use super::interface::{
    LIFECYCLE_CAPABILITY_NAME, LifecycleCauseKind, LifecycleDisposition,
    LifecycleDispositionNarrowing, LifecycleError, LifecycleErrorCause, LifecycleErrorCauseRef,
    LifecycleErrorConstructionError, LifecycleErrorConstructorParams,
    LifecycleErrorInvariantViolation, LifecycleErrorParts, LifecycleErrorSpec,
    LifecycleErrorTryNewReturn, LifecycleErrorVerifiedParams, LifecycleRecoveryAction,
    LifecycleRefusalDetail,
};

fn causes_equal(lhs: &LifecycleErrorCause, rhs: &LifecycleErrorCause) -> bool {
    match (lhs, rhs) {
        (LifecycleErrorCause::MemberSource(_), LifecycleErrorCause::MemberSource(_)) => true,
        (
            LifecycleErrorCause::RefusalDetail(left_detail),
            LifecycleErrorCause::RefusalDetail(right_detail),
        ) => left_detail == right_detail,
        (LifecycleErrorCause::MemberSource(_), LifecycleErrorCause::RefusalDetail(_))
        | (LifecycleErrorCause::RefusalDetail(_), LifecycleErrorCause::MemberSource(_)) => false,
    }
}

fn write_authorization_form(
    f: &mut Formatter<'_>,
    form: LifecycleAuthorizationFormDescriptor,
) -> std::fmt::Result {
    write!(
        f,
        "{}:{}:{}:{}",
        form.authorization_kind.name(),
        form.privilege_scope.name(),
        form.lock_scope.name(),
        form.principal_id_form.name()
    )
}

impl Display for LifecycleErrorInvariantViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed single-use authorization forbidden for post-custody disposition {}",
                disposition.name()
            ),
            Self::ReplayedFailure { disposition } => write!(
                f,
                "unconsumed single-use authorization forbidden for replayed failure under disposition {}",
                disposition.name()
            ),
        }
    }
}

impl LifecycleErrorConstructionError {
    /// Returns the closed [`LifecycleErrorInvariantViolation`] explaining why construction was refused.
    #[must_use]
    pub const fn reason(&self) -> LifecycleErrorInvariantViolation {
        self.reason
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] of the returned unconsumed authorization without reading single-use nonce bytes.
    #[must_use]
    pub const fn unconsumed_authorization_form(&self) -> LifecycleAuthorizationFormDescriptor {
        self.unconsumed_authorization.form_descriptor()
    }

    /// Consumes this construction refusal and moves out the unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> SingleUseLifecycleAuthorizationProduct {
        self.unconsumed_authorization
    }
}

impl Debug for LifecycleErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleErrorConstructionError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .finish()
    }
}

impl Display for LifecycleErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (unconsumed_authorization=", self.reason)?;
        write_authorization_form(f, self.unconsumed_authorization_form())?;
        f.write_str(")")
    }
}

impl std::error::Error for LifecycleErrorConstructionError {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LifecycleErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LifecycleErrorConstructionError {}

impl Debug for LifecycleErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("LifecycleErrorConstructorParams")
            .field("disposition", &self.disposition)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &unconsumed_authorization_form,
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LifecycleErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && causes_equal(&self.cause, &other.cause)
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LifecycleErrorConstructorParams {}

impl Debug for LifecycleErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_authorization_form = self
            .unconsumed_authorization
            .as_ref()
            .map(SingleUseLifecycleAuthorizationProduct::form_descriptor);
        f.debug_struct("LifecycleErrorParts")
            .field("disposition", &self.disposition)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &unconsumed_authorization_form,
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LifecycleErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && causes_equal(&self.cause, &other.cause)
            && self.unconsumed_authorization == other.unconsumed_authorization
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LifecycleErrorParts {}

impl LifecycleError {
    /// Constructs a sealed [`LifecycleError`] infallibly from a closed compile-time-verified [`LifecycleErrorSpec`].
    #[must_use]
    pub fn new(params: LifecycleErrorVerifiedParams) -> Self {
        match params.spec {
            LifecycleErrorSpec::PreCustodyMemberSource {
                disposition,
                member_source,
                unconsumed_authorization,
            } => Self {
                disposition: disposition.into_disposition(),
                cause: LifecycleErrorCause::MemberSource(member_source),
                unconsumed_authorization,
            },
            LifecycleErrorSpec::PostCustodyMemberSource {
                disposition,
                member_source,
            } => Self {
                disposition: disposition.into_disposition(),
                cause: LifecycleErrorCause::MemberSource(member_source),
                unconsumed_authorization: None,
            },
            LifecycleErrorSpec::PreCustodyRefusal {
                disposition,
                detail,
                unconsumed_authorization,
            } => Self {
                disposition: disposition.into_disposition(),
                cause: LifecycleErrorCause::RefusalDetail(detail.into_refusal_detail()),
                unconsumed_authorization,
            },
            LifecycleErrorSpec::PostCustodyRefusal {
                disposition,
                detail,
            } => Self {
                disposition: disposition.into_disposition(),
                cause: LifecycleErrorCause::RefusalDetail(detail.into_refusal_detail()),
                unconsumed_authorization: None,
            },
            LifecycleErrorSpec::ReplayedFailure {
                disposition,
                outcome,
            } => Self {
                disposition,
                cause: LifecycleErrorCause::RefusalDetail(
                    LifecycleRefusalDetail::ReplayedFailure { outcome },
                ),
                unconsumed_authorization: None,
            },
        }
    }

    /// Validates boundary constructor parameters, refusing post-custody or replayed-failure single-use authorization attachment while returning any rejected authorization by move.
    pub fn try_new(params: LifecycleErrorConstructorParams) -> LifecycleErrorTryNewReturn {
        let LifecycleErrorConstructorParams {
            disposition,
            cause,
            unconsumed_authorization,
        } = params;
        match unconsumed_authorization {
            None => Ok(Self {
                disposition,
                cause,
                unconsumed_authorization: None,
            }),
            Some(authorization) => match disposition.into_narrowing() {
                LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition) => {
                    Err(LifecycleErrorConstructionError {
                        reason: LifecycleErrorInvariantViolation::PostCustodyDisposition {
                            disposition: post_disposition,
                        },
                        unconsumed_authorization: authorization,
                    })
                }
                LifecycleDispositionNarrowing::PreCustody(pre_disposition) => match &cause {
                    LifecycleErrorCause::MemberSource(_) => Ok(Self {
                        disposition,
                        cause,
                        unconsumed_authorization: Some(authorization),
                    }),
                    LifecycleErrorCause::RefusalDetail(detail) => match detail {
                        LifecycleRefusalDetail::ReplayedFailure { .. } => {
                            Err(LifecycleErrorConstructionError {
                                reason: LifecycleErrorInvariantViolation::ReplayedFailure {
                                    disposition: pre_disposition,
                                },
                                unconsumed_authorization: authorization,
                            })
                        }
                        LifecycleRefusalDetail::ReceiptFormRefusal { .. }
                        | LifecycleRefusalDetail::UnselectedIdentifier { .. }
                        | LifecycleRefusalDetail::LiveLeaseConflict
                        | LifecycleRefusalDetail::KeyPayloadMismatch
                        | LifecycleRefusalDetail::AlreadyClaimedSingleUseOutput => Ok(Self {
                            disposition,
                            cause,
                            unconsumed_authorization: Some(authorization),
                        }),
                    },
                },
            },
        }
    }

    /// Returns the canonical `"lifecycle"` capability identifier emitted in diagnostics and instrumentation.
    #[must_use]
    pub const fn capability_name(&self) -> &'static str {
        LIFECYCLE_CAPABILITY_NAME
    }

    /// Returns the closed concrete-independent [`LifecycleDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> LifecycleDisposition {
        self.disposition
    }

    /// Returns the closed [`LifecycleCauseKind`] distinguishing `MemberSource` from `RefusalDetail`.
    #[must_use]
    pub const fn cause_kind(&self) -> LifecycleCauseKind {
        self.cause.kind()
    }

    /// Borrows this error's cause as a [`LifecycleErrorCauseRef`].
    #[must_use]
    pub fn cause(&self) -> LifecycleErrorCauseRef<'_> {
        self.cause.as_ref()
    }

    /// Borrows the closed [`LifecycleRefusalDetail`] when this error originated from a family-level refusal.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&LifecycleRefusalDetail> {
        match &self.cause {
            LifecycleErrorCause::MemberSource(_) => None,
            LifecycleErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the uniquely owned opaque member error source when this error originated from an adapter member.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match &self.cause {
            LifecycleErrorCause::MemberSource(source) => Some(source.as_ref()),
            LifecycleErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers the opaque member error by shared reference when its concrete type matches `E`.
    #[must_use]
    pub fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            LifecycleErrorCause::MemberSource(source) => {
                let err: &(dyn std::error::Error + 'static) = source.as_ref();
                err.downcast_ref::<E>()
            }
            LifecycleErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Returns `true` when an unconsumed single-use lifecycle authorization is carried for pre-effect recovery.
    #[must_use]
    pub const fn has_unconsumed_authorization(&self) -> bool {
        self.unconsumed_authorization.is_some()
    }

    /// Projects the closed [`LifecycleAuthorizationFormDescriptor`] of any carried unconsumed authorization without consuming custody.
    #[must_use]
    pub const fn unconsumed_authorization_form(
        &self,
    ) -> Option<LifecycleAuthorizationFormDescriptor> {
        match &self.unconsumed_authorization {
            Some(authorization) => Some(authorization.form_descriptor()),
            None => None,
        }
    }

    /// Borrows any carried unconsumed [`SingleUseLifecycleAuthorizationProduct`] without consuming custody.
    #[must_use]
    pub const fn unconsumed_authorization(
        &self,
    ) -> Option<&SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization.as_ref()
    }

    /// Maps every `(disposition, cause)` pair deterministically to its safe closed [`LifecycleRecoveryAction`].
    #[must_use]
    pub const fn recovery_action(&self) -> LifecycleRecoveryAction {
        match &self.cause {
            LifecycleErrorCause::RefusalDetail(detail) => match detail {
                LifecycleRefusalDetail::ReceiptFormRefusal { .. } => {
                    LifecycleRecoveryAction::SupplyAcceptedLifecycleForm
                }
                LifecycleRefusalDetail::UnselectedIdentifier { .. } => {
                    LifecycleRecoveryAction::SelectRegisteredLifecycleMember
                }
                LifecycleRefusalDetail::LiveLeaseConflict => {
                    LifecycleRecoveryAction::AwaitOrReconcileLiveLease
                }
                LifecycleRefusalDetail::KeyPayloadMismatch
                | LifecycleRefusalDetail::AlreadyClaimedSingleUseOutput => {
                    LifecycleRecoveryAction::IssueFreshIdempotencyKey
                }
                LifecycleRefusalDetail::ReplayedFailure { .. } => {
                    LifecycleRecoveryAction::InspectObservedServiceSettlement
                }
            },
            LifecycleErrorCause::MemberSource(_) => match self.disposition {
                LifecycleDisposition::ValueRefusal => {
                    LifecycleRecoveryAction::SupplyAcceptedLifecycleForm
                }
                LifecycleDisposition::PreEffectFailure => {
                    LifecycleRecoveryAction::RetryPreEffectLifecycleCall
                }
                LifecycleDisposition::SettledPostEffectFailure => {
                    LifecycleRecoveryAction::InspectObservedServiceSettlement
                }
                LifecycleDisposition::AmbiguousInFlightFailure => {
                    LifecycleRecoveryAction::AwaitOrReconcileLiveLease
                }
            },
        }
    }

    /// Consumes this error and moves out any carried unconsumed [`SingleUseLifecycleAuthorizationProduct`] intact.
    #[must_use]
    pub fn into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct> {
        self.unconsumed_authorization
    }

    /// Consumes this error into its decomposed [`LifecycleErrorParts`] without copying or consuming single-use custody.
    #[must_use]
    pub fn into_parts(self) -> LifecycleErrorParts {
        LifecycleErrorParts {
            disposition: self.disposition,
            cause: self.cause,
            unconsumed_authorization: self.unconsumed_authorization,
        }
    }
}

impl PartialEq for LifecycleError {
    fn eq(&self, other: &Self) -> bool {
        let outer_matches =
            self.disposition == other.disposition && causes_equal(&self.cause, &other.cause);
        if !outer_matches {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.unconsumed_authorization == other.unconsumed_authorization
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.unconsumed_authorization_form() == other.unconsumed_authorization_form()
        }
    }
}

impl Eq for LifecycleError {}

impl Debug for LifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleError")
            .field("capability", &LIFECYCLE_CAPABILITY_NAME)
            .field("disposition", &self.disposition)
            .field("cause", &self.cause)
            .field(
                "unconsumed_authorization_form",
                &self.unconsumed_authorization_form(),
            )
            .field("recovery_action", &self.recovery_action())
            .finish()
    }
}

impl Display for LifecycleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "capability={} disposition={} cause={}(",
            LIFECYCLE_CAPABILITY_NAME,
            self.disposition.name(),
            self.cause.kind().name()
        )?;
        match &self.cause {
            LifecycleErrorCause::MemberSource(source) => write!(f, "{source}")?,
            LifecycleErrorCause::RefusalDetail(detail) => write!(f, "{detail}")?,
        }
        f.write_str(") unconsumed_authorization=")?;
        match self.unconsumed_authorization_form() {
            Some(form) => write_authorization_form(f, form)?,
            None => f.write_str("none")?,
        }
        write!(f, " recovery_action={}", self.recovery_action().name())
    }
}

impl std::error::Error for LifecycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            LifecycleErrorCause::MemberSource(source) => Some(source.as_ref()),
            LifecycleErrorCause::RefusalDetail(_) => None,
        }
    }
}
