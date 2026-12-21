//! Reusable `test-support` opaque member error fixture, `<Type>Overrides`, and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitError, SingleUseCommitErrorOverrides,
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_commit_error,
};

use super::interface::{
    RedirectDisposition, RedirectError, RedirectErrorCause, RedirectErrorConstructorParams,
    RedirectErrorParts, RedirectErrorSingleUseSplit, RedirectLiveRefusalDetail,
    RedirectOpaqueMemberError, RedirectPostCustodyDisposition,
    RedirectPostCustodyMemberErrorParams, RedirectPostCustodyRefusalDetailParams,
    RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams,
    RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot, RedirectRefusalDetail,
    RedirectReplayDisposition, RedirectReplayedFailureParams, RedirectSingleUseCommitErrorParams,
};

const DEFAULT_MEMBER_ERROR_CODE: u16 = 409_u16;
const DEFAULT_MEMBER_ERROR_MESSAGE: &str = "npmrc_permission_denied_before_write";
const DEFAULT_PRESENCE_NONCE_BYTE_LENGTH: usize = 32;

fn build_default_presence_single_use_wrapper() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTE_LENGTH,
        }),
        material: None,
    })
}

const fn default_admits_single_use(
    disposition: RedirectDisposition,
    cause: &RedirectErrorCause,
) -> bool {
    let disposition_admits = match disposition {
        RedirectDisposition::ValueRefusal | RedirectDisposition::PreEffectFailure => true,
        RedirectDisposition::SettledPostEffectFailure
        | RedirectDisposition::AmbiguousInFlightFailure => false,
    };
    if !disposition_admits {
        return false;
    }
    match cause {
        RedirectErrorCause::MemberSource(_) => true,
        RedirectErrorCause::RefusalDetail(detail) => match detail {
            RedirectRefusalDetail::ReceiptFormRefusal { .. }
            | RedirectRefusalDetail::UnselectedIdentifier { .. }
            | RedirectRefusalDetail::LiveLeaseConflict
            | RedirectRefusalDetail::KeyPayloadMismatch
            | RedirectRefusalDetail::AlreadyClaimedSingleUseOutput => true,
            RedirectRefusalDetail::ReplayedFailure { .. } => false,
        },
    }
}

/// Concrete test member error implementing `std::error::Error + Send + Sync + 'static` for opaque-source downcasting assertions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleRedirectMemberError {
    /// Synthetic adapter failure code for equality assertions.
    pub code: u16,
    /// Non-secret human-readable member error diagnostic label.
    pub message: String,
}

impl Display for SampleRedirectMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample redirect member error (code={}): {}",
            self.code, self.message
        )
    }
}

impl Error for SampleRedirectMemberError {}

/// Optional field overrides for [`build_sample_redirect_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleRedirectMemberErrorOverrides {
    /// Optional replacement failure code.
    pub code: Option<u16>,
    /// Optional replacement diagnostic message.
    pub message: Option<String>,
}

/// Builds a valid [`SampleRedirectMemberError`] fixture.
#[must_use]
pub fn build_sample_redirect_member_error(
    overrides: SampleRedirectMemberErrorOverrides,
) -> SampleRedirectMemberError {
    SampleRedirectMemberError {
        code: overrides.code.unwrap_or(DEFAULT_MEMBER_ERROR_CODE),
        message: overrides
            .message
            .unwrap_or_else(|| DEFAULT_MEMBER_ERROR_MESSAGE.to_owned()),
    }
}

/// Optional field overrides for [`build_redirect_error_constructor_params`] and [`build_redirect_error`].
#[derive(Debug, Default)]
pub struct RedirectErrorConstructorParamsOverrides {
    /// Optional replacement [`RedirectDisposition`].
    pub disposition: Option<RedirectDisposition>,
    /// Optional replacement [`RedirectErrorCause`].
    pub cause: Option<RedirectErrorCause>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`RedirectErrorConstructorParams`] aligned with the selected `disposition` and `cause` when omitted.
#[must_use]
pub fn build_redirect_error_constructor_params(
    overrides: RedirectErrorConstructorParamsOverrides,
) -> RedirectErrorConstructorParams {
    let cause = overrides.cause.unwrap_or_else(|| {
        RedirectErrorCause::MemberSource(Box::new(build_sample_redirect_member_error(
            SampleRedirectMemberErrorOverrides::default(),
        )))
    });
    let default_disposition = match &cause {
        RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::ReplayedFailure { .. }) => {
            RedirectDisposition::SettledPostEffectFailure
        }
        RedirectErrorCause::MemberSource(_)
        | RedirectErrorCause::RefusalDetail(
            RedirectRefusalDetail::ReceiptFormRefusal { .. }
            | RedirectRefusalDetail::UnselectedIdentifier { .. }
            | RedirectRefusalDetail::LiveLeaseConflict
            | RedirectRefusalDetail::KeyPayloadMismatch
            | RedirectRefusalDetail::AlreadyClaimedSingleUseOutput,
        ) => RedirectDisposition::PreEffectFailure,
    };
    let disposition = overrides.disposition.unwrap_or(default_disposition);
    let unconsumed_single_use = overrides.unconsumed_single_use.unwrap_or_else(|| {
        if default_admits_single_use(disposition, &cause) {
            Some(build_default_presence_single_use_wrapper())
        } else {
            None
        }
    });
    RedirectErrorConstructorParams {
        disposition,
        cause,
        unconsumed_single_use,
    }
}

/// Builds a validated [`RedirectError`] via [`RedirectError::try_new`].
#[must_use]
pub fn build_redirect_error(overrides: RedirectErrorConstructorParamsOverrides) -> RedirectError {
    RedirectError::try_new(build_redirect_error_constructor_params(overrides))
        .expect("built RedirectErrorConstructorParams satisfy RedirectError::try_new invariants")
}

/// Optional field overrides for [`build_redirect_pre_effect_member_error_params`].
#[derive(Debug, Default)]
pub struct RedirectPreEffectMemberErrorParamsOverrides {
    /// Optional replacement [`RedirectPreEffectDisposition`].
    pub disposition: Option<RedirectPreEffectDisposition>,
    /// Optional replacement opaque member error.
    pub member_source: Option<RedirectOpaqueMemberError>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`RedirectPreEffectMemberErrorParams`] carrying an unconsumed presence-nonce wrapper by default.
#[must_use]
pub fn build_redirect_pre_effect_member_error_params(
    overrides: RedirectPreEffectMemberErrorParamsOverrides,
) -> RedirectPreEffectMemberErrorParams {
    RedirectPreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPreEffectDisposition::PreEffectFailure),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_sample_redirect_member_error(
                SampleRedirectMemberErrorOverrides::default(),
            ))
        }),
        unconsumed_single_use: overrides
            .unconsumed_single_use
            .unwrap_or_else(|| Some(build_default_presence_single_use_wrapper())),
    }
}

/// Optional field overrides for [`build_redirect_post_custody_member_error_params`].
#[derive(Debug, Default)]
pub struct RedirectPostCustodyMemberErrorParamsOverrides {
    /// Optional replacement [`RedirectPostCustodyDisposition`].
    pub disposition: Option<RedirectPostCustodyDisposition>,
    /// Optional replacement opaque member error.
    pub member_source: Option<RedirectOpaqueMemberError>,
}

/// Builds valid [`RedirectPostCustodyMemberErrorParams`].
#[must_use]
pub fn build_redirect_post_custody_member_error_params(
    overrides: RedirectPostCustodyMemberErrorParamsOverrides,
) -> RedirectPostCustodyMemberErrorParams {
    RedirectPostCustodyMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPostCustodyDisposition::SettledPostEffectFailure),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_sample_redirect_member_error(
                SampleRedirectMemberErrorOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_redirect_pre_effect_refusal_detail_params`].
#[derive(Debug, Default)]
pub struct RedirectPreEffectRefusalDetailParamsOverrides {
    /// Optional replacement [`RedirectPreEffectDisposition`].
    pub disposition: Option<RedirectPreEffectDisposition>,
    /// Optional replacement [`RedirectLiveRefusalDetail`].
    pub detail: Option<RedirectLiveRefusalDetail>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`RedirectPreEffectRefusalDetailParams`] carrying an unconsumed presence-nonce wrapper by default.
#[must_use]
pub fn build_redirect_pre_effect_refusal_detail_params(
    overrides: RedirectPreEffectRefusalDetailParamsOverrides,
) -> RedirectPreEffectRefusalDetailParams {
    RedirectPreEffectRefusalDetailParams {
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPreEffectDisposition::ValueRefusal),
        detail: overrides
            .detail
            .unwrap_or(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: RedirectReceiptSlot::InputScopeTarget,
                declaration_error: None,
            }),
        unconsumed_single_use: overrides
            .unconsumed_single_use
            .unwrap_or_else(|| Some(build_default_presence_single_use_wrapper())),
    }
}

/// Optional field overrides for [`build_redirect_post_custody_refusal_detail_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectPostCustodyRefusalDetailParamsOverrides {
    /// Optional replacement [`RedirectPostCustodyDisposition`].
    pub disposition: Option<RedirectPostCustodyDisposition>,
    /// Optional replacement [`RedirectLiveRefusalDetail`].
    pub detail: Option<RedirectLiveRefusalDetail>,
}

/// Builds valid [`RedirectPostCustodyRefusalDetailParams`].
#[must_use]
pub fn build_redirect_post_custody_refusal_detail_params(
    overrides: RedirectPostCustodyRefusalDetailParamsOverrides,
) -> RedirectPostCustodyRefusalDetailParams {
    RedirectPostCustodyRefusalDetailParams {
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPostCustodyDisposition::SettledPostEffectFailure),
        detail: overrides
            .detail
            .unwrap_or(RedirectLiveRefusalDetail::AlreadyClaimedSingleUseOutput),
    }
}

/// Optional field overrides for [`build_redirect_replayed_failure_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectReplayedFailureParamsOverrides {
    /// Optional replacement [`RedirectReplayDisposition`].
    pub disposition: Option<RedirectReplayDisposition>,
    /// Optional replacement [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`RedirectReplayedFailureParams`].
#[must_use]
pub fn build_redirect_replayed_failure_params(
    overrides: RedirectReplayedFailureParamsOverrides,
) -> RedirectReplayedFailureParams {
    RedirectReplayedFailureParams {
        disposition: overrides
            .disposition
            .unwrap_or(RedirectReplayDisposition::SettledPostEffectFailure),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_redirect_single_use_commit_error_params`].
#[derive(Debug, Default)]
pub struct RedirectSingleUseCommitErrorParamsOverrides {
    /// Optional replacement [`RedirectPreEffectDisposition`].
    pub disposition: Option<RedirectPreEffectDisposition>,
    /// Optional replacement [`SingleUseCommitError`].
    pub commit_error: Option<SingleUseCommitError>,
}

/// Builds valid [`RedirectSingleUseCommitErrorParams`].
#[must_use]
pub fn build_redirect_single_use_commit_error_params(
    overrides: RedirectSingleUseCommitErrorParamsOverrides,
) -> RedirectSingleUseCommitErrorParams {
    RedirectSingleUseCommitErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPreEffectDisposition::ValueRefusal),
        commit_error: overrides.commit_error.unwrap_or_else(|| {
            build_single_use_commit_error(SingleUseCommitErrorOverrides {
                reason: None,
                unconsumed: Some(build_default_presence_single_use_wrapper()),
            })
        }),
    }
}

/// Optional field overrides for [`build_redirect_error_single_use_split`].
#[derive(Debug, Default)]
pub struct RedirectErrorSingleUseSplitOverrides {
    /// Optional replacement [`RedirectError`] (carrying no unconsumed single-use wrapper by default).
    pub error: Option<RedirectError>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`RedirectErrorSingleUseSplit`] pairing an error carrying `None` with an extracted presence-nonce wrapper.
#[must_use]
pub fn build_redirect_error_single_use_split(
    overrides: RedirectErrorSingleUseSplitOverrides,
) -> RedirectErrorSingleUseSplit {
    RedirectErrorSingleUseSplit {
        error: overrides.error.unwrap_or_else(|| {
            build_redirect_error(RedirectErrorConstructorParamsOverrides {
                disposition: Some(RedirectDisposition::PreEffectFailure),
                cause: None,
                unconsumed_single_use: Some(None),
            })
        }),
        unconsumed_single_use: overrides
            .unconsumed_single_use
            .unwrap_or_else(|| Some(build_default_presence_single_use_wrapper())),
    }
}

/// Optional field overrides for [`build_redirect_error_parts`].
#[derive(Debug, Default)]
pub struct RedirectErrorPartsOverrides {
    /// Optional replacement [`RedirectDisposition`].
    pub disposition: Option<RedirectDisposition>,
    /// Optional replacement [`RedirectErrorCause`].
    pub cause: Option<RedirectErrorCause>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`RedirectErrorParts`] aligned with the selected `disposition` and `cause` when omitted.
#[must_use]
pub fn build_redirect_error_parts(overrides: RedirectErrorPartsOverrides) -> RedirectErrorParts {
    let params = build_redirect_error_constructor_params(RedirectErrorConstructorParamsOverrides {
        disposition: overrides.disposition,
        cause: overrides.cause,
        unconsumed_single_use: overrides.unconsumed_single_use,
    });
    RedirectErrorParts {
        disposition: params.disposition,
        cause: params.cause,
        unconsumed_single_use: params.unconsumed_single_use,
    }
}
