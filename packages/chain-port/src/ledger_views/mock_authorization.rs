//! Reusable `test-support` builders for `BS36` authorization batch requests, freshness windows, outcome witnesses, item evaluations, and paginated authorization batch pages.

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, IntervalIndex, SettlementTierIdentifier,
};

use super::interface::AuthorizationDenialReason;
use super::interface_authorization::{
    AuthorizationBatchPageView, AuthorizationBatchPageViewConstructorParams,
    AuthorizationEvaluationBatchRequest, AuthorizationEvaluationBatchRequestConstructorParams,
    AuthorizationEvaluationOutcome, AuthorizationItemEvaluation,
    AuthorizationItemEvaluationConstructorParams, DeclaredFreshnessWindowSeconds,
    DeclaredFreshnessWindowSecondsConstructorParams, DeniedAuthorizationAttemptParams,
    ValidatedAuthorizationItemEvaluationParams, ValidatedAuthorizationOutcome,
    VerifiedAuthorizedAttemptOutcome, VerifiedAuthorizedAttemptOutcomeConstructorParams,
    VerifiedPendingSettlementAttempt, VerifiedPendingSettlementAttemptConstructorParams,
};
use super::interface_proofs_and_resources::CtJmtStateProofPacket;
use super::interface_references_and_auth::{AttemptContext, SettlementReference};
use super::mock::{
    AttemptContextOverrides, DEFAULT_TAU_SOFT_SECONDS, SettlementReferenceOverrides,
    build_attempt_context, build_settlement_reference,
};

/// Optional field overrides for [`build_authorization_evaluation_batch_request_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuthorizationEvaluationBatchRequestConstructorParamsOverrides {
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `page_offset`.
    pub page_offset: Option<u32>,
    /// Optional replacement `max_page_items`.
    pub max_page_items: Option<u16>,
    /// Optional replacement `contexts`.
    pub contexts: Option<Vec<AttemptContext>>,
}

/// Builds valid [`AuthorizationEvaluationBatchRequestConstructorParams`].
#[must_use]
pub fn build_authorization_evaluation_batch_request_constructor_params(
    overrides: AuthorizationEvaluationBatchRequestConstructorParamsOverrides,
) -> AuthorizationEvaluationBatchRequestConstructorParams {
    let settlement_reference = match (overrides.settlement_reference, overrides.contexts.as_ref()) {
        (Some(explicit_ref), _) => explicit_ref,
        (None, Some(ctxs)) => ctxs
            .first()
            .map(|c| *c.settlement_reference())
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        (None, None) => build_settlement_reference(SettlementReferenceOverrides::default()),
    };
    let contexts = overrides.contexts.unwrap_or_else(|| {
        vec![build_attempt_context(AttemptContextOverrides {
            settlement_reference: Some(settlement_reference),
            ..AttemptContextOverrides::default()
        })]
    });
    AuthorizationEvaluationBatchRequestConstructorParams {
        settlement_reference,
        page_offset: overrides.page_offset.unwrap_or(0),
        max_page_items: overrides.max_page_items.unwrap_or(32),
        contexts,
    }
}

/// Optional field overrides for [`build_authorization_evaluation_batch_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuthorizationEvaluationBatchRequestOverrides {
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `page_offset`.
    pub page_offset: Option<u32>,
    /// Optional replacement `max_page_items`.
    pub max_page_items: Option<u16>,
    /// Optional replacement `contexts`.
    pub contexts: Option<Vec<AttemptContext>>,
}

/// Builds a valid [`AuthorizationEvaluationBatchRequest`].
#[must_use]
pub fn build_authorization_evaluation_batch_request(
    overrides: AuthorizationEvaluationBatchRequestOverrides,
) -> AuthorizationEvaluationBatchRequest {
    AuthorizationEvaluationBatchRequest::try_new(
        build_authorization_evaluation_batch_request_constructor_params(
            AuthorizationEvaluationBatchRequestConstructorParamsOverrides {
                settlement_reference: overrides.settlement_reference,
                page_offset: overrides.page_offset,
                max_page_items: overrides.max_page_items,
                contexts: overrides.contexts,
            },
        ),
    )
    .expect("built AuthorizationEvaluationBatchRequestConstructorParams satisfy batch bounds")
}

/// Optional field overrides for [`build_declared_freshness_window_seconds_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclaredFreshnessWindowSecondsConstructorParamsOverrides {
    /// Optional replacement `seconds`.
    pub seconds: Option<u32>,
}

/// Builds valid [`DeclaredFreshnessWindowSecondsConstructorParams`].
#[must_use]
pub fn build_declared_freshness_window_seconds_constructor_params(
    overrides: DeclaredFreshnessWindowSecondsConstructorParamsOverrides,
) -> DeclaredFreshnessWindowSecondsConstructorParams {
    DeclaredFreshnessWindowSecondsConstructorParams {
        seconds: overrides.seconds.unwrap_or(DEFAULT_TAU_SOFT_SECONDS),
    }
}

/// Optional field overrides for [`build_declared_freshness_window_seconds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclaredFreshnessWindowSecondsOverrides {
    /// Optional replacement `seconds`.
    pub seconds: Option<u32>,
}

/// Builds a valid [`DeclaredFreshnessWindowSeconds`].
#[must_use]
pub fn build_declared_freshness_window_seconds(
    overrides: DeclaredFreshnessWindowSecondsOverrides,
) -> DeclaredFreshnessWindowSeconds {
    DeclaredFreshnessWindowSeconds::try_new(
        build_declared_freshness_window_seconds_constructor_params(
            DeclaredFreshnessWindowSecondsConstructorParamsOverrides {
                seconds: overrides.seconds,
            },
        ),
    )
    .expect("built DeclaredFreshnessWindowSecondsConstructorParams satisfy 1..=86_400 bounds")
}

/// Optional field overrides for [`build_verified_authorized_attempt_outcome_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides {
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<Option<u64>>,
    /// Optional replacement `active_interval`.
    pub active_interval: Option<IntervalIndex>,
    /// Optional replacement `recorded_envelope_digest`.
    pub recorded_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds valid [`VerifiedAuthorizedAttemptOutcomeConstructorParams`].
#[must_use]
pub fn build_verified_authorized_attempt_outcome_constructor_params(
    overrides: VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides,
) -> VerifiedAuthorizedAttemptOutcomeConstructorParams {
    let attempt_context = overrides
        .attempt_context
        .unwrap_or_else(|| build_attempt_context(AttemptContextOverrides::default()));
    let active_interval = overrides
        .active_interval
        .unwrap_or_else(|| attempt_context.credential_interval().clone());
    VerifiedAuthorizedAttemptOutcomeConstructorParams {
        attempt_context,
        valid_until_unix_seconds: overrides.valid_until_unix_seconds.unwrap_or(None),
        active_interval,
        recorded_envelope_digest: overrides
            .recorded_envelope_digest
            .unwrap_or([0x91_u8; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_verified_authorized_attempt_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedAuthorizedAttemptOutcomeOverrides {
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<Option<u64>>,
    /// Optional replacement `active_interval`.
    pub active_interval: Option<IntervalIndex>,
    /// Optional replacement `recorded_envelope_digest`.
    pub recorded_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`VerifiedAuthorizedAttemptOutcome`].
#[must_use]
pub fn build_verified_authorized_attempt_outcome(
    overrides: VerifiedAuthorizedAttemptOutcomeOverrides,
) -> VerifiedAuthorizedAttemptOutcome {
    VerifiedAuthorizedAttemptOutcome::try_new(
        build_verified_authorized_attempt_outcome_constructor_params(
            VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides {
                attempt_context: overrides.attempt_context,
                valid_until_unix_seconds: overrides.valid_until_unix_seconds,
                active_interval: overrides.active_interval,
                recorded_envelope_digest: overrides.recorded_envelope_digest,
            },
        ),
    )
    .expect("built VerifiedAuthorizedAttemptOutcomeConstructorParams satisfy Authorized bounds")
}

/// Optional field overrides for [`build_verified_pending_settlement_attempt_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedPendingSettlementAttemptConstructorParamsOverrides {
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<Option<u64>>,
    /// Optional replacement `required_minimum_tier`.
    pub required_minimum_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`VerifiedPendingSettlementAttemptConstructorParams`].
#[must_use]
pub fn build_verified_pending_settlement_attempt_constructor_params(
    overrides: VerifiedPendingSettlementAttemptConstructorParamsOverrides,
) -> VerifiedPendingSettlementAttemptConstructorParams {
    let attempt_context = overrides.attempt_context.unwrap_or_else(|| {
        let included_ref = build_settlement_reference(SettlementReferenceOverrides {
            settlement_tier: Some(SettlementTierIdentifier::Included),
            ..SettlementReferenceOverrides::default()
        });
        build_attempt_context(AttemptContextOverrides {
            settlement_reference: Some(included_ref),
            ..AttemptContextOverrides::default()
        })
    });
    let default_req_tier = match attempt_context.settlement_reference().settlement_tier() {
        SettlementTierIdentifier::Included => SettlementTierIdentifier::Soft,
        SettlementTierIdentifier::Soft => SettlementTierIdentifier::Hard,
        SettlementTierIdentifier::Hard | SettlementTierIdentifier::Settled => {
            SettlementTierIdentifier::Settled
        }
    };
    VerifiedPendingSettlementAttemptConstructorParams {
        attempt_context,
        valid_until_unix_seconds: overrides.valid_until_unix_seconds.unwrap_or(None),
        required_minimum_tier: overrides.required_minimum_tier.unwrap_or(default_req_tier),
    }
}

/// Optional field overrides for [`build_verified_pending_settlement_attempt`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedPendingSettlementAttemptOverrides {
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<Option<u64>>,
    /// Optional replacement `required_minimum_tier`.
    pub required_minimum_tier: Option<SettlementTierIdentifier>,
}

/// Builds a valid [`VerifiedPendingSettlementAttempt`].
#[must_use]
pub fn build_verified_pending_settlement_attempt(
    overrides: VerifiedPendingSettlementAttemptOverrides,
) -> VerifiedPendingSettlementAttempt {
    VerifiedPendingSettlementAttempt::try_new(
        build_verified_pending_settlement_attempt_constructor_params(
            VerifiedPendingSettlementAttemptConstructorParamsOverrides {
                attempt_context: overrides.attempt_context,
                valid_until_unix_seconds: overrides.valid_until_unix_seconds,
                required_minimum_tier: overrides.required_minimum_tier,
            },
        ),
    )
    .expect("built VerifiedPendingSettlementAttemptConstructorParams satisfy pending-tier bounds")
}

/// Optional field overrides for [`build_denied_authorization_attempt_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeniedAuthorizationAttemptParamsOverrides {
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<Option<NonZeroU64>>,
    /// Optional replacement `reason`.
    pub reason: Option<AuthorizationDenialReason>,
    /// Optional replacement `active_interval`.
    pub active_interval: Option<Option<IntervalIndex>>,
}

/// Builds valid [`DeniedAuthorizationAttemptParams`].
#[must_use]
pub fn build_denied_authorization_attempt_params(
    overrides: DeniedAuthorizationAttemptParamsOverrides,
) -> DeniedAuthorizationAttemptParams {
    DeniedAuthorizationAttemptParams {
        attempt_context: overrides
            .attempt_context
            .unwrap_or_else(|| build_attempt_context(AttemptContextOverrides::default())),
        valid_until_unix_seconds: overrides.valid_until_unix_seconds.unwrap_or(None),
        reason: overrides
            .reason
            .unwrap_or(AuthorizationDenialReason::PrincipalNotCurrentHolder),
        active_interval: overrides.active_interval.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_authorization_item_evaluation_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuthorizationItemEvaluationConstructorParamsOverrides {
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `declared_tau_soft_seconds`.
    pub declared_tau_soft_seconds: Option<u32>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<Option<u64>>,
    /// Optional replacement `outcome`.
    pub outcome: Option<AuthorizationEvaluationOutcome>,
}

/// Builds valid [`AuthorizationItemEvaluationConstructorParams`].
#[must_use]
pub fn build_authorization_item_evaluation_constructor_params(
    overrides: AuthorizationItemEvaluationConstructorParamsOverrides,
) -> AuthorizationItemEvaluationConstructorParams {
    let attempt_context = overrides
        .attempt_context
        .unwrap_or_else(|| build_attempt_context(AttemptContextOverrides::default()));
    let outcome = overrides
        .outcome
        .unwrap_or_else(|| AuthorizationEvaluationOutcome::Authorized {
            active_interval: attempt_context.credential_interval().clone(),
            recorded_envelope_digest: [0x92_u8; BYTES64_IDENTIFIER_BYTES],
        });
    AuthorizationItemEvaluationConstructorParams {
        attempt_context,
        declared_tau_soft_seconds: overrides
            .declared_tau_soft_seconds
            .unwrap_or(DEFAULT_TAU_SOFT_SECONDS),
        valid_until_unix_seconds: overrides.valid_until_unix_seconds.unwrap_or(None),
        outcome,
    }
}

/// Optional field overrides for [`build_validated_authorization_item_evaluation_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedAuthorizationItemEvaluationParamsOverrides {
    /// Optional replacement `declared_tau_soft_seconds`.
    pub declared_tau_soft_seconds: Option<DeclaredFreshnessWindowSeconds>,
    /// Optional replacement `outcome`.
    pub outcome: Option<ValidatedAuthorizationOutcome>,
}

/// Builds valid [`ValidatedAuthorizationItemEvaluationParams`].
#[must_use]
pub fn build_validated_authorization_item_evaluation_params(
    overrides: ValidatedAuthorizationItemEvaluationParamsOverrides,
) -> ValidatedAuthorizationItemEvaluationParams {
    ValidatedAuthorizationItemEvaluationParams {
        declared_tau_soft_seconds: overrides.declared_tau_soft_seconds.unwrap_or_else(|| {
            build_declared_freshness_window_seconds(
                DeclaredFreshnessWindowSecondsOverrides::default(),
            )
        }),
        outcome: overrides.outcome.unwrap_or_else(|| {
            ValidatedAuthorizationOutcome::Authorized(build_verified_authorized_attempt_outcome(
                VerifiedAuthorizedAttemptOutcomeOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_authorization_item_evaluation`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuthorizationItemEvaluationOverrides {
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `declared_tau_soft_seconds`.
    pub declared_tau_soft_seconds: Option<u32>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<Option<u64>>,
    /// Optional replacement `outcome`.
    pub outcome: Option<AuthorizationEvaluationOutcome>,
}

/// Builds a valid [`AuthorizationItemEvaluation`].
#[must_use]
pub fn build_authorization_item_evaluation(
    overrides: AuthorizationItemEvaluationOverrides,
) -> AuthorizationItemEvaluation {
    AuthorizationItemEvaluation::try_new(build_authorization_item_evaluation_constructor_params(
        AuthorizationItemEvaluationConstructorParamsOverrides {
            attempt_context: overrides.attempt_context,
            declared_tau_soft_seconds: overrides.declared_tau_soft_seconds,
            valid_until_unix_seconds: overrides.valid_until_unix_seconds,
            outcome: overrides.outcome,
        },
    ))
    .expect("built AuthorizationItemEvaluationConstructorParams satisfy BS36 invariants")
}

/// Optional field overrides for [`build_authorization_batch_page_view_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuthorizationBatchPageViewConstructorParamsOverrides {
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `page_offset`.
    pub page_offset: Option<u32>,
    /// Optional replacement `total_requested_items`.
    pub total_requested_items: Option<u32>,
    /// Optional replacement `next_page_offset`.
    pub next_page_offset: Option<Option<u32>>,
    /// Optional replacement `evaluations`.
    pub evaluations: Option<Vec<AuthorizationItemEvaluation>>,
    /// Optional replacement `state_proof`.
    pub state_proof: Option<Option<CtJmtStateProofPacket>>,
}

/// Builds valid [`AuthorizationBatchPageViewConstructorParams`].
#[must_use]
pub fn build_authorization_batch_page_view_constructor_params(
    overrides: AuthorizationBatchPageViewConstructorParamsOverrides,
) -> AuthorizationBatchPageViewConstructorParams {
    let settlement_reference = match (
        overrides.settlement_reference,
        overrides.evaluations.as_ref(),
        overrides.state_proof.as_ref().and_then(Option::as_ref),
    ) {
        (Some(explicit_ref), _, _) => explicit_ref,
        (None, Some(evals), _) => evals
            .first()
            .map(|e| *e.attempt_context().settlement_reference())
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        (None, None, Some(proof)) => *proof.settlement_reference(),
        (None, None, None) => build_settlement_reference(SettlementReferenceOverrides::default()),
    };
    let evaluations = overrides.evaluations.unwrap_or_else(|| {
        let ctx = build_attempt_context(AttemptContextOverrides {
            settlement_reference: Some(settlement_reference),
            ..AttemptContextOverrides::default()
        });
        vec![build_authorization_item_evaluation(
            AuthorizationItemEvaluationOverrides {
                attempt_context: Some(ctx),
                ..AuthorizationItemEvaluationOverrides::default()
            },
        )]
    });
    let page_offset = overrides.page_offset.unwrap_or(0);
    let len_u32 = u32::try_from(evaluations.len()).unwrap_or(1);
    let end_offset = page_offset.saturating_add(len_u32);
    let total_requested_items = overrides.total_requested_items.unwrap_or(end_offset);
    let default_next = if end_offset < total_requested_items {
        Some(end_offset)
    } else {
        None
    };
    AuthorizationBatchPageViewConstructorParams {
        settlement_reference,
        page_offset,
        total_requested_items,
        next_page_offset: overrides.next_page_offset.unwrap_or(default_next),
        evaluations,
        state_proof: overrides.state_proof.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_authorization_batch_page_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuthorizationBatchPageViewOverrides {
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `page_offset`.
    pub page_offset: Option<u32>,
    /// Optional replacement `total_requested_items`.
    pub total_requested_items: Option<u32>,
    /// Optional replacement `next_page_offset`.
    pub next_page_offset: Option<Option<u32>>,
    /// Optional replacement `evaluations`.
    pub evaluations: Option<Vec<AuthorizationItemEvaluation>>,
    /// Optional replacement `state_proof`.
    pub state_proof: Option<Option<CtJmtStateProofPacket>>,
}

/// Builds a valid [`AuthorizationBatchPageView`].
#[must_use]
pub fn build_authorization_batch_page_view(
    overrides: AuthorizationBatchPageViewOverrides,
) -> AuthorizationBatchPageView {
    AuthorizationBatchPageView::try_new(build_authorization_batch_page_view_constructor_params(
        AuthorizationBatchPageViewConstructorParamsOverrides {
            settlement_reference: overrides.settlement_reference,
            page_offset: overrides.page_offset,
            total_requested_items: overrides.total_requested_items,
            next_page_offset: overrides.next_page_offset,
            evaluations: overrides.evaluations,
            state_proof: overrides.state_proof,
        },
    ))
    .expect("built AuthorizationBatchPageViewConstructorParams satisfy pagination bounds")
}
