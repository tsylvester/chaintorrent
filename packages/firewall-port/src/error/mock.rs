//! Reusable `test-support` opaque-source fixture, owned-object `Overrides`, and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};

use crate::declaration::{
    FirewallPresenceNonce, FirewallPresenceNonceConstructorParamsOverrides,
    build_firewall_presence_nonce,
};

use super::interface::{
    BoxedFirewallMemberError, FirewallDisposition, FirewallError, FirewallErrorCause,
    FirewallErrorConstructorParams, FirewallErrorParts, FirewallPostCustodyDisposition,
    FirewallPostCustodyMemberParams, FirewallPostCustodyRefusalParams,
    FirewallPreEffectDisposition, FirewallPreEffectMemberParams, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot, FirewallRefusalDetail,
    FirewallReplayedFailureParams, FirewallUnconsumedDigestParams,
};

const DEFAULT_MEMBER_REASON_CODE: u16 = 403_u16;
const DEFAULT_MEMBER_DETAIL_LABEL: &str = "consent_refused_before_rule_write";

/// Typed opaque-source test fixture implementing `std::error::Error + Send + Sync + 'static` for downcasting assertions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleFirewallMemberError {
    pub reason_code: u16,
    pub detail_label: String,
}

impl Display for SampleFirewallMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample firewall member error (code={}): {}",
            self.reason_code, self.detail_label
        )
    }
}

impl Error for SampleFirewallMemberError {}

/// Optional field overrides for [`build_sample_firewall_member_error`] and [`build_boxed_firewall_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleFirewallMemberErrorOverrides {
    pub reason_code: Option<u16>,
    pub detail_label: Option<String>,
}

/// Builds a valid [`SampleFirewallMemberError`] fixture.
#[must_use]
pub fn build_sample_firewall_member_error(
    overrides: SampleFirewallMemberErrorOverrides,
) -> SampleFirewallMemberError {
    SampleFirewallMemberError {
        reason_code: overrides.reason_code.unwrap_or(DEFAULT_MEMBER_REASON_CODE),
        detail_label: overrides
            .detail_label
            .unwrap_or_else(|| DEFAULT_MEMBER_DETAIL_LABEL.to_owned()),
    }
}

/// Builds a uniquely owned [`BoxedFirewallMemberError`] wrapping [`SampleFirewallMemberError`].
#[must_use]
pub fn build_boxed_firewall_member_error(
    overrides: SampleFirewallMemberErrorOverrides,
) -> BoxedFirewallMemberError {
    Box::new(build_sample_firewall_member_error(overrides))
}

/// Optional field overrides for [`build_firewall_pre_effect_member_params`].
#[derive(Debug, Default)]
pub struct FirewallPreEffectMemberParamsOverrides {
    pub disposition: Option<FirewallPreEffectDisposition>,
    pub member_source: Option<BoxedFirewallMemberError>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`FirewallPreEffectMemberParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_firewall_pre_effect_member_params(
    overrides: FirewallPreEffectMemberParamsOverrides,
) -> FirewallPreEffectMemberParams {
    FirewallPreEffectMemberParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPreEffectDisposition::PreEffectFailure),
        member_source: overrides.member_source.unwrap_or_else(|| {
            build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides::default())
        }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_firewall_post_custody_member_params`].
#[derive(Debug, Default)]
pub struct FirewallPostCustodyMemberParamsOverrides {
    pub disposition: Option<FirewallPostCustodyDisposition>,
    pub member_source: Option<BoxedFirewallMemberError>,
}

/// Builds valid [`FirewallPostCustodyMemberParams`].
#[must_use]
pub fn build_firewall_post_custody_member_params(
    overrides: FirewallPostCustodyMemberParamsOverrides,
) -> FirewallPostCustodyMemberParams {
    FirewallPostCustodyMemberParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPostCustodyDisposition::SettledPostEffectFailure),
        member_source: overrides.member_source.unwrap_or_else(|| {
            build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_firewall_pre_effect_refusal_params`].
#[derive(Debug, Default)]
pub struct FirewallPreEffectRefusalParamsOverrides {
    pub disposition: Option<FirewallPreEffectDisposition>,
    pub detail: Option<FirewallPreEffectRefusalDetail>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`FirewallPreEffectRefusalParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_firewall_pre_effect_refusal_params(
    overrides: FirewallPreEffectRefusalParamsOverrides,
) -> FirewallPreEffectRefusalParams {
    FirewallPreEffectRefusalParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPreEffectDisposition::ValueRefusal),
        detail: overrides
            .detail
            .unwrap_or(FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::RuleSpec,
            }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_firewall_post_custody_refusal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallPostCustodyRefusalParamsOverrides {
    pub disposition: Option<FirewallPostCustodyDisposition>,
    pub detail: Option<FirewallPreEffectRefusalDetail>,
}

/// Builds valid [`FirewallPostCustodyRefusalParams`].
#[must_use]
pub fn build_firewall_post_custody_refusal_params(
    overrides: FirewallPostCustodyRefusalParamsOverrides,
) -> FirewallPostCustodyRefusalParams {
    FirewallPostCustodyRefusalParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPostCustodyDisposition::SettledPostEffectFailure),
        detail: overrides
            .detail
            .unwrap_or(FirewallPreEffectRefusalDetail::AlreadyClaimedSingleUseOutput),
    }
}

/// Optional field overrides for [`build_firewall_replayed_failure_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallReplayedFailureParamsOverrides {
    pub disposition: Option<FirewallDisposition>,
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`FirewallReplayedFailureParams`].
#[must_use]
pub fn build_firewall_replayed_failure_params(
    overrides: FirewallReplayedFailureParamsOverrides,
) -> FirewallReplayedFailureParams {
    FirewallReplayedFailureParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallDisposition::SettledPostEffectFailure),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

const fn default_admits_presence_nonce(
    disposition: FirewallDisposition,
    cause: &FirewallErrorCause,
) -> bool {
    let disposition_admits = match disposition {
        FirewallDisposition::ValueRefusal | FirewallDisposition::PreEffectFailure => true,
        FirewallDisposition::SettledPostEffectFailure
        | FirewallDisposition::AmbiguousInFlightFailure => false,
    };
    if !disposition_admits {
        return false;
    }
    match cause {
        FirewallErrorCause::MemberSource(_) => true,
        FirewallErrorCause::RefusalDetail(detail) => match detail {
            FirewallRefusalDetail::ReceiptFormRefusal { .. }
            | FirewallRefusalDetail::UnselectedIdentifier { .. }
            | FirewallRefusalDetail::LiveLeaseConflict
            | FirewallRefusalDetail::KeyPayloadMismatch
            | FirewallRefusalDetail::AlreadyClaimedSingleUseOutput => true,
            FirewallRefusalDetail::ReplayedFailure { .. } => false,
        },
    }
}

/// Optional field overrides for [`build_firewall_error_constructor_params`] and [`build_firewall_error`].
#[derive(Debug, Default)]
pub struct FirewallErrorConstructorParamsOverrides {
    pub disposition: Option<FirewallDisposition>,
    pub cause: Option<FirewallErrorCause>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`FirewallErrorConstructorParams`], aligning default `unconsumed_presence_nonce` to the selected disposition and cause when omitted.
#[must_use]
pub fn build_firewall_error_constructor_params(
    overrides: FirewallErrorConstructorParamsOverrides,
) -> FirewallErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(FirewallDisposition::PreEffectFailure);
    let cause = overrides.cause.unwrap_or_else(|| {
        FirewallErrorCause::MemberSource(build_boxed_firewall_member_error(
            SampleFirewallMemberErrorOverrides::default(),
        ))
    });
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if default_admits_presence_nonce(disposition, &cause) {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    FirewallErrorConstructorParams {
        disposition,
        cause,
        unconsumed_presence_nonce,
    }
}

/// Builds a validated [`FirewallError`] via [`FirewallError::try_new`].
#[must_use]
pub fn build_firewall_error(overrides: FirewallErrorConstructorParamsOverrides) -> FirewallError {
    FirewallError::try_new(build_firewall_error_constructor_params(overrides))
        .expect("built FirewallErrorConstructorParams satisfy FirewallError::try_new invariants")
}

/// Optional field overrides for [`build_firewall_error_parts`].
#[derive(Debug, Default)]
pub struct FirewallErrorPartsOverrides {
    pub disposition: Option<FirewallDisposition>,
    pub cause: Option<FirewallErrorCause>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`FirewallErrorParts`], aligning default `unconsumed_presence_nonce` to the selected disposition and cause when omitted.
#[must_use]
pub fn build_firewall_error_parts(overrides: FirewallErrorPartsOverrides) -> FirewallErrorParts {
    let disposition = overrides
        .disposition
        .unwrap_or(FirewallDisposition::PreEffectFailure);
    let cause = overrides.cause.unwrap_or_else(|| {
        FirewallErrorCause::MemberSource(build_boxed_firewall_member_error(
            SampleFirewallMemberErrorOverrides::default(),
        ))
    });
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if default_admits_presence_nonce(disposition, &cause) {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    FirewallErrorParts {
        disposition,
        cause,
        unconsumed_presence_nonce,
    }
}

/// Unit overrides struct for [`build_firewall_unconsumed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallUnconsumedDigestParamsOverrides;

/// Builds [`FirewallUnconsumedDigestParams`] from handed borrows ahead of `_overrides`.
#[must_use]
pub fn build_firewall_unconsumed_digest_params<'a>(
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: FirewallUnconsumedDigestParamsOverrides,
) -> FirewallUnconsumedDigestParams<'a> {
    FirewallUnconsumedDigestParams {
        digest_key,
        context,
    }
}
