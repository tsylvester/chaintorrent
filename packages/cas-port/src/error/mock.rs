//! Reusable `test-support` sample opaque member error and owned-struct builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, build_public_single_use_wrapper};
use protocol_products::merkle_commitment::build_ct_merkle_512_root;

use crate::declaration::{
    CasIdentifier, CasOperationKind, CasPrimaryIrreversibleOperationKind, CasReadOnlyOperationKind,
};

use super::interface::{
    CasDisposition, CasError, CasErrorCauseInput, CasErrorConstructorError,
    CasErrorConstructorParams, CasErrorInvariantViolation, CasErrorRecoverySplit,
    CasIrreversibleOperationTarget, CasLiveLeaseRefusalErrorParams, CasMemberErrorSource,
    CasPostCustodyDisposition, CasPostCustodyEligibleRefusalDetail,
    CasPostCustodyMemberErrorParams, CasPostCustodyRefusalErrorParams, CasPreEffectDisposition,
    CasPreEffectMemberErrorParams, CasPreEffectRefusalErrorParams,
    CasReadOnlyResumeRefusalErrorParams, CasRefusalDetail, CasTicketEligibleRefusalDetail,
    CasTicketlessIrreversibleErrorParams, CasTicketlessIrreversibleRefusalDetail,
    CasUnselectedMemberErrorParams,
};

const DEFAULT_SAMPLE_MEMBER_ERROR_CODE: u16 = 404;

/// Sample concrete-independent opaque member error for `test-support` downcasting and `Error::source` verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CasSampleMemberError {
    /// Deterministic numeric sample error code.
    pub code: u16,
}

impl Display for CasSampleMemberError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "sample cas member error code {}", self.code)
    }
}

impl std::error::Error for CasSampleMemberError {}

/// Optional field overrides for [`build_cas_sample_member_error`] and [`build_cas_member_error_source`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasSampleMemberErrorOverrides {
    /// Optional replacement sample error code.
    pub code: Option<u16>,
}

/// Builds a valid [`CasSampleMemberError`] with documented numeric code default.
#[must_use]
pub fn build_cas_sample_member_error(
    overrides: CasSampleMemberErrorOverrides,
) -> CasSampleMemberError {
    CasSampleMemberError {
        code: overrides.code.unwrap_or(DEFAULT_SAMPLE_MEMBER_ERROR_CODE),
    }
}

/// Builds a boxed opaque [`CasMemberErrorSource`] wrapping [`build_cas_sample_member_error`].
#[must_use]
pub fn build_cas_member_error_source(
    overrides: CasSampleMemberErrorOverrides,
) -> CasMemberErrorSource {
    Box::new(build_cas_sample_member_error(overrides))
}

/// Optional field overrides for [`build_cas_error_constructor_params`] and [`build_cas_error`].
#[derive(Default)]
pub struct CasErrorConstructorParamsOverrides {
    /// Optional replacement [`CasDisposition`].
    pub disposition: Option<CasDisposition>,
    /// Optional replacement [`CasOperationKind`].
    pub operation: Option<CasOperationKind>,
    /// Optional replacement [`CasErrorCauseInput`].
    pub cause: Option<CasErrorCauseInput>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`CasErrorConstructorParams`] aligned across disposition, operation, cause, and ticket defaults.
#[must_use]
pub fn build_cas_error_constructor_params(
    overrides: CasErrorConstructorParamsOverrides,
) -> CasErrorConstructorParams {
    CasErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(CasOperationKind::CommitArtifact),
        cause: overrides
            .cause
            .unwrap_or_else(|| CasErrorCauseInput::Refusal {
                member: Some(CasIdentifier::Filesystem),
                detail: CasRefusalDetail::ArtifactNotFound {
                    target_root: build_ct_merkle_512_root(Default::default()),
                },
            }),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Builds a valid real [`CasError`] via [`CasError::try_new`].
#[must_use]
pub fn build_cas_error(overrides: CasErrorConstructorParamsOverrides) -> CasError {
    CasError::try_new(build_cas_error_constructor_params(overrides))
        .expect("default and overridden CasErrorConstructorParams satisfy CasError invariants")
}

/// Optional field overrides for [`build_cas_pre_effect_member_error_params`].
#[derive(Default)]
pub struct CasPreEffectMemberErrorParamsOverrides {
    /// Optional replacement [`CasPreEffectDisposition`].
    pub disposition: Option<CasPreEffectDisposition>,
    /// Optional replacement [`CasOperationKind`].
    pub operation: Option<CasOperationKind>,
    /// Optional replacement [`CasIdentifier`].
    pub member: Option<CasIdentifier>,
    /// Optional replacement [`CasMemberErrorSource`].
    pub source: Option<CasMemberErrorSource>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`CasPreEffectMemberErrorParams`].
#[must_use]
pub fn build_cas_pre_effect_member_error_params(
    overrides: CasPreEffectMemberErrorParamsOverrides,
) -> CasPreEffectMemberErrorParams {
    CasPreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPreEffectDisposition::PreEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(CasOperationKind::CommitArtifact),
        member: overrides.member.unwrap_or(CasIdentifier::Filesystem),
        source: overrides
            .source
            .unwrap_or_else(|| build_cas_member_error_source(Default::default())),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_cas_post_custody_member_error_params`].
#[derive(Default)]
pub struct CasPostCustodyMemberErrorParamsOverrides {
    /// Optional replacement [`CasPostCustodyDisposition`].
    pub disposition: Option<CasPostCustodyDisposition>,
    /// Optional replacement [`CasIrreversibleOperationTarget`].
    pub operation: Option<CasIrreversibleOperationTarget>,
    /// Optional replacement [`CasIdentifier`].
    pub member: Option<CasIdentifier>,
    /// Optional replacement [`CasMemberErrorSource`].
    pub source: Option<CasMemberErrorSource>,
}

/// Builds a valid [`CasPostCustodyMemberErrorParams`].
#[must_use]
pub fn build_cas_post_custody_member_error_params(
    overrides: CasPostCustodyMemberErrorParamsOverrides,
) -> CasPostCustodyMemberErrorParams {
    CasPostCustodyMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPostCustodyDisposition::SettledPostEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            )),
        member: overrides.member.unwrap_or(CasIdentifier::Filesystem),
        source: overrides
            .source
            .unwrap_or_else(|| build_cas_member_error_source(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_unselected_member_error_params`].
#[derive(Default)]
pub struct CasUnselectedMemberErrorParamsOverrides {
    /// Optional replacement [`CasPreEffectDisposition`].
    pub disposition: Option<CasPreEffectDisposition>,
    /// Optional replacement [`CasOperationKind`].
    pub operation: Option<CasOperationKind>,
    /// Optional replacement unselected [`CasIdentifier`].
    pub identifier: Option<CasIdentifier>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`CasUnselectedMemberErrorParams`].
#[must_use]
pub fn build_cas_unselected_member_error_params(
    overrides: CasUnselectedMemberErrorParamsOverrides,
) -> CasUnselectedMemberErrorParams {
    CasUnselectedMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPreEffectDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(CasOperationKind::CommitArtifact),
        identifier: overrides.identifier.unwrap_or(CasIdentifier::Filesystem),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_cas_read_only_resume_refusal_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasReadOnlyResumeRefusalErrorParamsOverrides {
    /// Optional replacement [`CasPreEffectDisposition`].
    pub disposition: Option<CasPreEffectDisposition>,
    /// Optional replacement [`CasReadOnlyOperationKind`].
    pub operation: Option<CasReadOnlyOperationKind>,
    /// Optional replacement `Option<CasIdentifier>`.
    pub member: Option<Option<CasIdentifier>>,
}

/// Builds a valid [`CasReadOnlyResumeRefusalErrorParams`].
#[must_use]
pub fn build_cas_read_only_resume_refusal_error_params(
    overrides: CasReadOnlyResumeRefusalErrorParamsOverrides,
) -> CasReadOnlyResumeRefusalErrorParams {
    CasReadOnlyResumeRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPreEffectDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(CasReadOnlyOperationKind::ServeHit),
        member: overrides.member.unwrap_or(Some(CasIdentifier::Filesystem)),
    }
}

/// Optional field overrides for [`build_cas_pre_effect_refusal_error_params`].
#[derive(Default)]
pub struct CasPreEffectRefusalErrorParamsOverrides {
    /// Optional replacement [`CasPreEffectDisposition`].
    pub disposition: Option<CasPreEffectDisposition>,
    /// Optional replacement [`CasOperationKind`].
    pub operation: Option<CasOperationKind>,
    /// Optional replacement `Option<CasIdentifier>`.
    pub member: Option<Option<CasIdentifier>>,
    /// Optional replacement [`CasTicketEligibleRefusalDetail`].
    pub detail: Option<CasTicketEligibleRefusalDetail>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`CasPreEffectRefusalErrorParams`].
#[must_use]
pub fn build_cas_pre_effect_refusal_error_params(
    overrides: CasPreEffectRefusalErrorParamsOverrides,
) -> CasPreEffectRefusalErrorParams {
    CasPreEffectRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPreEffectDisposition::ValueRefusal),
        operation: overrides
            .operation
            .unwrap_or(CasOperationKind::CommitArtifact),
        member: overrides.member.unwrap_or(Some(CasIdentifier::Filesystem)),
        detail: overrides
            .detail
            .unwrap_or(CasTicketEligibleRefusalDetail::SymlinkEntryRejected),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_cas_live_lease_refusal_error_params`].
#[derive(Default)]
pub struct CasLiveLeaseRefusalErrorParamsOverrides {
    /// Optional replacement [`CasPreEffectDisposition`].
    pub disposition: Option<CasPreEffectDisposition>,
    /// Optional replacement [`CasIrreversibleOperationTarget`].
    pub operation: Option<CasIrreversibleOperationTarget>,
    /// Optional replacement `Option<CasIdentifier>`.
    pub member: Option<Option<CasIdentifier>>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`CasLiveLeaseRefusalErrorParams`].
#[must_use]
pub fn build_cas_live_lease_refusal_error_params(
    overrides: CasLiveLeaseRefusalErrorParamsOverrides,
) -> CasLiveLeaseRefusalErrorParams {
    CasLiveLeaseRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPreEffectDisposition::PreEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            )),
        member: overrides.member.unwrap_or(Some(CasIdentifier::Filesystem)),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_cas_ticketless_irreversible_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasTicketlessIrreversibleErrorParamsOverrides {
    /// Optional replacement [`CasDisposition`].
    pub disposition: Option<CasDisposition>,
    /// Optional replacement [`CasIrreversibleOperationTarget`].
    pub operation: Option<CasIrreversibleOperationTarget>,
    /// Optional replacement `Option<CasIdentifier>`.
    pub member: Option<Option<CasIdentifier>>,
    /// Optional replacement [`CasTicketlessIrreversibleRefusalDetail`].
    pub detail: Option<CasTicketlessIrreversibleRefusalDetail>,
}

/// Builds a valid [`CasTicketlessIrreversibleErrorParams`].
#[must_use]
pub fn build_cas_ticketless_irreversible_error_params(
    overrides: CasTicketlessIrreversibleErrorParamsOverrides,
) -> CasTicketlessIrreversibleErrorParams {
    CasTicketlessIrreversibleErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasDisposition::SettledPostEffectFailure),
        operation: overrides
            .operation
            .unwrap_or(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            )),
        member: overrides.member.unwrap_or(Some(CasIdentifier::Filesystem)),
        detail: overrides.detail.unwrap_or_else(|| {
            CasTicketlessIrreversibleRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            }
        }),
    }
}

/// Optional field overrides for [`build_cas_post_custody_refusal_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasPostCustodyRefusalErrorParamsOverrides {
    /// Optional replacement [`CasPostCustodyDisposition`].
    pub disposition: Option<CasPostCustodyDisposition>,
    /// Optional replacement [`CasIrreversibleOperationTarget`].
    pub operation: Option<CasIrreversibleOperationTarget>,
    /// Optional replacement `Option<CasIdentifier>`.
    pub member: Option<Option<CasIdentifier>>,
    /// Optional replacement [`CasPostCustodyEligibleRefusalDetail`].
    pub detail: Option<CasPostCustodyEligibleRefusalDetail>,
}

/// Builds a valid [`CasPostCustodyRefusalErrorParams`].
#[must_use]
pub fn build_cas_post_custody_refusal_error_params(
    overrides: CasPostCustodyRefusalErrorParamsOverrides,
) -> CasPostCustodyRefusalErrorParams {
    CasPostCustodyRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CasPostCustodyDisposition::AmbiguousInFlightFailure),
        operation: overrides
            .operation
            .unwrap_or(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            )),
        member: overrides.member.unwrap_or(Some(CasIdentifier::Filesystem)),
        detail: overrides
            .detail
            .unwrap_or(CasPostCustodyEligibleRefusalDetail::LiveLeaseConflict),
    }
}

/// Optional field overrides for [`build_cas_error_recovery_split`].
#[derive(Default)]
pub struct CasErrorRecoverySplitOverrides {
    /// Optional replacement [`CasError`] with `unconsumed_single_use_ticket: None`.
    pub error: Option<CasError>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`CasErrorRecoverySplit`].
#[must_use]
pub fn build_cas_error_recovery_split(
    overrides: CasErrorRecoverySplitOverrides,
) -> CasErrorRecoverySplit {
    CasErrorRecoverySplit {
        error: overrides
            .error
            .unwrap_or_else(|| build_cas_error(Default::default())),
        unconsumed_single_use_ticket: overrides
            .unconsumed_single_use_ticket
            .unwrap_or_else(|| Some(build_public_single_use_wrapper(Default::default()))),
    }
}

/// Optional field overrides for [`build_cas_error_constructor_error`].
#[derive(Default)]
pub struct CasErrorConstructorErrorOverrides {
    /// Optional replacement [`CasErrorInvariantViolation`].
    pub reason: Option<CasErrorInvariantViolation>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid move-only [`CasErrorConstructorError`] carrying a preserved single-use ticket by default.
#[must_use]
pub fn build_cas_error_constructor_error(
    overrides: CasErrorConstructorErrorOverrides,
) -> CasErrorConstructorError {
    CasErrorConstructorError {
        reason: overrides.reason.unwrap_or(
            CasErrorInvariantViolation::PostCustodyDispositionCarriesSingleUseTicket {
                disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
            },
        ),
        unconsumed_single_use_ticket: overrides
            .unconsumed_single_use_ticket
            .unwrap_or_else(|| Some(build_public_single_use_wrapper(Default::default()))),
    }
}
