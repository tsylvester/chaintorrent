//! Reusable `test-support` member-error fixture and owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    LifecycleIdentifier, LifecycleOperationKind,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_single_use_lifecycle_authorization_product,
};

use super::interface::{
    LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleError, LifecycleErrorCause,
    LifecycleErrorConstructionError, LifecycleErrorConstructorParams,
    LifecycleErrorInvariantViolation, LifecycleErrorParts, LifecycleErrorSpec,
    LifecycleErrorVerifiedParams, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
    LifecycleReceiptSlot, LifecycleRefusalDetail, LifecycleVerifiedPreCustodyRefusalDetail,
};

/// Deterministic typed member-error fixture exercising opaque-source downcasting over production [`crate::declaration`] identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleLifecycleMemberError {
    /// Production lifecycle adapter member identifier that originated the sample failure.
    pub adapter: LifecycleIdentifier,
    /// Production lifecycle operation kind executed when the sample failure occurred.
    pub operation: LifecycleOperationKind,
}

impl Display for SampleLifecycleMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample lifecycle member error (adapter={}, operation={})",
            self.adapter.name(),
            self.operation.name()
        )
    }
}

impl std::error::Error for SampleLifecycleMemberError {}

/// Optional field overrides for [`build_sample_lifecycle_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleLifecycleMemberErrorOverrides {
    /// Optional replacement lifecycle member identifier.
    pub adapter: Option<LifecycleIdentifier>,
    /// Optional replacement lifecycle operation kind.
    pub operation: Option<LifecycleOperationKind>,
}

/// Builds a deterministic valid [`SampleLifecycleMemberError`] fixture.
#[must_use]
pub fn build_sample_lifecycle_member_error(
    overrides: SampleLifecycleMemberErrorOverrides,
) -> SampleLifecycleMemberError {
    SampleLifecycleMemberError {
        adapter: overrides.adapter.unwrap_or(LifecycleIdentifier::Systemd),
        operation: overrides
            .operation
            .unwrap_or(LifecycleOperationKind::InstallService),
    }
}

/// Optional field overrides for [`build_lifecycle_error_verified_params`].
#[derive(Debug, Default)]
pub struct LifecycleErrorVerifiedParamsOverrides {
    /// Optional replacement verified lifecycle error specification.
    pub spec: Option<LifecycleErrorSpec>,
}

/// Builds valid [`LifecycleErrorVerifiedParams`] defaulting to a pre-custody receipt refusal carrying an unconsumed single-use authorization.
#[must_use]
pub fn build_lifecycle_error_verified_params(
    overrides: LifecycleErrorVerifiedParamsOverrides,
) -> LifecycleErrorVerifiedParams {
    LifecycleErrorVerifiedParams {
        spec: overrides
            .spec
            .unwrap_or_else(|| LifecycleErrorSpec::PreCustodyRefusal {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                    expected_slot: LifecycleReceiptSlot::Command,
                },
                unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                )),
            }),
    }
}

fn admits_default_unconsumed_authorization(
    disposition: LifecycleDisposition,
    cause: &LifecycleErrorCause,
) -> bool {
    match disposition.into_narrowing() {
        LifecycleDispositionNarrowing::AfterCustodyHandoff(_) => false,
        LifecycleDispositionNarrowing::PreCustody(_) => match cause {
            LifecycleErrorCause::MemberSource(_) => true,
            LifecycleErrorCause::RefusalDetail(detail) => match detail {
                LifecycleRefusalDetail::ReplayedFailure { .. } => false,
                LifecycleRefusalDetail::ReceiptFormRefusal { .. }
                | LifecycleRefusalDetail::UnselectedIdentifier { .. }
                | LifecycleRefusalDetail::LiveLeaseConflict
                | LifecycleRefusalDetail::KeyPayloadMismatch
                | LifecycleRefusalDetail::AlreadyClaimedSingleUseOutput => true,
            },
        },
    }
}

/// Optional field overrides for [`build_lifecycle_error_constructor_params`] and [`build_lifecycle_error`].
#[derive(Default)]
pub struct LifecycleErrorConstructorParamsOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement member source or family refusal detail.
    pub cause: Option<LifecycleErrorCause>,
    /// Optional explicit replacement for unconsumed single-use authorization (`Some(None)` forces `None`, `None` aligns with `(disposition, cause)`).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`LifecycleErrorConstructorParams`], aligning default `unconsumed_authorization` presence with whether `(disposition, cause)` admits single-use recovery unless explicitly overridden.
#[must_use]
pub fn build_lifecycle_error_constructor_params(
    overrides: LifecycleErrorConstructorParamsOverrides,
) -> LifecycleErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(LifecycleDisposition::PreEffectFailure);
    let cause = overrides.cause.unwrap_or_else(|| {
        LifecycleErrorCause::MemberSource(Box::new(build_sample_lifecycle_member_error(
            SampleLifecycleMemberErrorOverrides::default(),
        )))
    });
    let unconsumed_authorization = overrides.unconsumed_authorization.unwrap_or_else(|| {
        if admits_default_unconsumed_authorization(disposition, &cause) {
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    LifecycleErrorConstructorParams {
        disposition,
        cause,
        unconsumed_authorization,
    }
}

/// Builds a real validated [`LifecycleError`] through [`LifecycleError::try_new`].
#[must_use]
pub fn build_lifecycle_error(
    overrides: LifecycleErrorConstructorParamsOverrides,
) -> LifecycleError {
    LifecycleError::try_new(build_lifecycle_error_constructor_params(overrides)).expect(
        "built LifecycleErrorConstructorParams satisfy pre-custody single-use authorization invariants",
    )
}

/// Optional field overrides for [`build_lifecycle_error_parts`].
#[derive(Default)]
pub struct LifecycleErrorPartsOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement member source or family refusal detail.
    pub cause: Option<LifecycleErrorCause>,
    /// Optional explicit replacement for unconsumed single-use authorization (`Some(None)` forces `None`, `None` aligns with `(disposition, cause)`).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`LifecycleErrorParts`], aligning default `unconsumed_authorization` presence with whether `(disposition, cause)` admits single-use recovery unless explicitly overridden.
#[must_use]
pub fn build_lifecycle_error_parts(overrides: LifecycleErrorPartsOverrides) -> LifecycleErrorParts {
    let params =
        build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
            disposition: overrides.disposition,
            cause: overrides.cause,
            unconsumed_authorization: overrides.unconsumed_authorization,
        });
    LifecycleErrorParts {
        disposition: params.disposition,
        cause: params.cause,
        unconsumed_authorization: params.unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_lifecycle_error_construction_error`].
#[derive(Default)]
pub struct LifecycleErrorConstructionErrorOverrides {
    /// Optional replacement construction invariant violation reason.
    pub reason: Option<LifecycleErrorInvariantViolation>,
    /// Optional replacement unconsumed single-use authorization product.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Builds a real [`LifecycleErrorConstructionError`] by driving [`LifecycleError::try_new`] across the requested invariant violation.
#[must_use]
pub fn build_lifecycle_error_construction_error(
    overrides: LifecycleErrorConstructionErrorOverrides,
) -> LifecycleErrorConstructionError {
    let reason =
        overrides
            .reason
            .unwrap_or(LifecycleErrorInvariantViolation::PostCustodyDisposition {
                disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
            });
    let unconsumed_authorization = overrides.unconsumed_authorization.unwrap_or_else(|| {
        build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
        )
    });
    match reason {
        LifecycleErrorInvariantViolation::PostCustodyDisposition { disposition } => {
            LifecycleError::try_new(LifecycleErrorConstructorParams {
                disposition: disposition.into_disposition(),
                cause: LifecycleErrorCause::RefusalDetail(
                    LifecycleRefusalDetail::LiveLeaseConflict,
                ),
                unconsumed_authorization: Some(unconsumed_authorization),
            })
            .expect_err(
                "post-custody disposition paired with unconsumed authorization must be refused by LifecycleError::try_new",
            )
        }
        LifecycleErrorInvariantViolation::ReplayedFailure { disposition } => {
            LifecycleError::try_new(LifecycleErrorConstructorParams {
                disposition: disposition.into_disposition(),
                cause: LifecycleErrorCause::RefusalDetail(LifecycleRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                    ),
                }),
                unconsumed_authorization: Some(unconsumed_authorization),
            })
            .expect_err(
                "replayed failure paired with unconsumed authorization must be refused by LifecycleError::try_new",
            )
        }
    }
}
