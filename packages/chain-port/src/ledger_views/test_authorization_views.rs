//! Unit tests for `AttemptContext` and paginated `BS36` authorization batch requests, item evaluations, and batch pages (`LC-02`, `LC-04`, `LC-06`, `LC-11`–`LC-13`, `LC04`, `BS29`, `BS36`, `X33`).

use std::num::NonZeroU64;

use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, IntervalIndexViewOverrides, PrincipalIdFormDescriptor,
    SettlementTierIdentifier, build_interval_index, build_interval_index_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, SignatureSchemeId, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};

use super::mock::{build_entitlement_for_chain, build_principal_for_chain};
use super::{
    AttemptContext, AttemptContextConstructorParamsOverrides, AttemptContextOverrides,
    AuthorizationBatchPageView, AuthorizationBatchPageViewConstructorParamsOverrides,
    AuthorizationDecision, AuthorizationDenialReason, AuthorizationEvaluationBatchRequest,
    AuthorizationEvaluationBatchRequestConstructorParamsOverrides, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluation, AuthorizationItemEvaluationConstructorParamsOverrides,
    AuthorizationItemEvaluationOverrides, ChainIdentifier, ChainLedgerViewError,
    CtJmtStateProofPacketOverrides, DeclaredFreshnessWindowSeconds,
    DeclaredFreshnessWindowSecondsConstructorParamsOverrides,
    DeniedAuthorizationAttemptParamsOverrides, MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
    SettlementReferenceOverrides, ValidatedAuthorizationItemEvaluationParamsOverrides,
    ValidatedAuthorizationOutcome, VerifiedAuthorizedAttemptOutcome,
    VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides, VerifiedPendingSettlementAttempt,
    VerifiedPendingSettlementAttemptConstructorParamsOverrides, build_attempt_context,
    build_attempt_context_constructor_params,
    build_authorization_batch_page_view_constructor_params,
    build_authorization_evaluation_batch_request_constructor_params,
    build_authorization_item_evaluation, build_authorization_item_evaluation_constructor_params,
    build_ct_jmt_state_proof_packet, build_declared_freshness_window_seconds_constructor_params,
    build_denied_authorization_attempt_params, build_settlement_reference,
    build_validated_authorization_item_evaluation_params,
    build_verified_authorized_attempt_outcome_constructor_params,
    build_verified_pending_settlement_attempt_constructor_params,
};

/// Covers: LC-02, LC-04, LC-06, LC-13, LC04, BS29, BS36, X33, BRANCH-ATTEMPT-CONTEXT-REFUSE-FORM-OR-CLASSICAL-PQ-SIGNER, BRANCH-ATTEMPT-CONTEXT-VALID, BRANCH-AUTH-BATCH-REQUEST-REFUSE-BOUNDS-OR-MIXED-REFERENCE, BRANCH-AUTH-BATCH-REQUEST-VALID
/// Contract: AttemptContext::try_new enforces chain-aligned principal/entitlement widths and refuses classical-only handshake signers on Chain_PQ, and AuthorizationEvaluationBatchRequest::try_new enforces 1..=256 bounds and common settlement_reference across all contexts.
/// Arrange: Chain_PQ SettlementReference, valid MlDsa87 Chain_PQ AttemptContext, mismatched EvmBytes20/EvmUint256/Ed25519 inputs on Chain_PQ, and batch requests with 0 max_page_items, > max_page_items contexts, and mixed-reference contexts.
/// Act: invoke AttemptContext::try_new and AuthorizationEvaluationBatchRequest::try_new on valid and invalid inputs.
/// Assert: valid AttemptContext and batch request succeed while mismatched widths, classical Ed25519 on Chain_PQ, out-of-bounds batch counts, and mixed references fail with exact ChainLedgerViewError variants.
#[test]
fn attempt_context_and_batch_request_enforce_chain_forms_pq_signers_and_page_bounds() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let other_pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        block_height: Some(9_999),
        ..SettlementReferenceOverrides::default()
    });
    let ed25519_handshake =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    commitment: Some([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let valid_ctx_params =
        build_attempt_context_constructor_params(AttemptContextConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            ..AttemptContextConstructorParamsOverrides::default()
        });
    let bad_principal_ctx =
        build_attempt_context_constructor_params(AttemptContextConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            holder_principal: Some(build_principal_for_chain(ChainIdentifier::Base, 0x11)),
            ..AttemptContextConstructorParamsOverrides::default()
        });
    let bad_entitlement_ctx =
        build_attempt_context_constructor_params(AttemptContextConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            entitlement_id: Some(build_entitlement_for_chain(ChainIdentifier::Base, 0x12)),
            ..AttemptContextConstructorParamsOverrides::default()
        });
    let classical_pq_ctx =
        build_attempt_context_constructor_params(AttemptContextConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            bound_handshake_key: Some(ed25519_handshake),
            ..AttemptContextConstructorParamsOverrides::default()
        });
    let ctx_one = build_attempt_context(AttemptContextOverrides {
        settlement_reference: Some(pq_ref),
        ..AttemptContextOverrides::default()
    });
    let ctx_mixed = build_attempt_context(AttemptContextOverrides {
        settlement_reference: Some(other_pq_ref),
        ..AttemptContextOverrides::default()
    });

    // Act
    let valid_ctx = AttemptContext::try_new(valid_ctx_params);
    let valid_batch = AuthorizationEvaluationBatchRequest::try_new(
        build_authorization_evaluation_batch_request_constructor_params(
            AuthorizationEvaluationBatchRequestConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                page_offset: Some(0),
                max_page_items: Some(2),
                contexts: Some(vec![ctx_one.clone()]),
            },
        ),
    );
    let zero_max = AuthorizationEvaluationBatchRequest::try_new(
        build_authorization_evaluation_batch_request_constructor_params(
            AuthorizationEvaluationBatchRequestConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                max_page_items: Some(0),
                contexts: Some(vec![ctx_one.clone()]),
                ..AuthorizationEvaluationBatchRequestConstructorParamsOverrides::default()
            },
        ),
    );
    let exceeds_max = AuthorizationEvaluationBatchRequest::try_new(
        build_authorization_evaluation_batch_request_constructor_params(
            AuthorizationEvaluationBatchRequestConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                max_page_items: Some(1),
                contexts: Some(vec![ctx_one.clone(), ctx_one]),
                ..AuthorizationEvaluationBatchRequestConstructorParamsOverrides::default()
            },
        ),
    );
    let mixed_ref_batch = AuthorizationEvaluationBatchRequest::try_new(
        build_authorization_evaluation_batch_request_constructor_params(
            AuthorizationEvaluationBatchRequestConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                contexts: Some(vec![ctx_mixed]),
                ..AuthorizationEvaluationBatchRequestConstructorParamsOverrides::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        valid_ctx.as_ref().map(AttemptContext::settlement_reference),
        Ok(&pq_ref)
    );
    assert_eq!(
        AttemptContext::try_new(bad_principal_ctx),
        Err(ChainLedgerViewError::PrincipalFormMismatch {
            chain: ChainIdentifier::ChainPq,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        AttemptContext::try_new(bad_entitlement_ctx),
        Err(ChainLedgerViewError::EntitlementFormMismatch {
            chain: ChainIdentifier::ChainPq,
            actual_form: EntitlementIdFormDescriptor::EvmUint256,
        })
    );
    assert_eq!(
        AttemptContext::try_new(classical_pq_ctx),
        Err(ChainLedgerViewError::ClassicalSignerRefusedOnChainPq {
            scheme_id: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(valid_batch.as_ref().map(|b| b.contexts().len()), Ok(1));
    assert_eq!(
        zero_max,
        Err(ChainLedgerViewError::CollectionCountOutOfBounds {
            min_items: 1,
            max_items: MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
            actual_items: 0,
        })
    );
    assert_eq!(
        exceeds_max,
        Err(ChainLedgerViewError::CollectionCountOutOfBounds {
            min_items: 1,
            max_items: 1,
            actual_items: 2,
        })
    );
    assert_eq!(
        mixed_ref_batch,
        Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation)
    );
} // attempt_context_and_batch_request_enforce_chain_forms_pq_signers_and_page_bounds

/// Covers: LC-02, LC-04, LC-06, LC-11, LC-12, LC-13, BS36, BRANCH-AUTH-ITEM-REFUSE-BROADENED-OR-ENVELOPELESS-OUTCOME, BRANCH-AUTH-ITEM-VALID-AND-INFALLIBLE
/// Contract: AuthorizationItemEvaluation::try_new and outcome witnesses refuse tau_soft outside 1..=86_400, zero valid_until, mismatched Authorized interval, all-zero envelope digest, expired valid_until, or already-satisfied PendingSettlement tier, while try_new and from_validated construct identical Authorized, PendingSettlement, and Denied evaluations.
/// Arrange: Soft and Included AttemptContext fixtures, mismatched IntervalIndex(1), all-zero digest, expired timestamp, and validated Authorized/PendingSettlement/Denied parameter sets.
/// Act: invoke DeclaredFreshnessWindowSeconds::try_new, VerifiedAuthorizedAttemptOutcome::try_new, VerifiedPendingSettlementAttempt::try_new, AuthorizationItemEvaluation::try_new, and AuthorizationItemEvaluation::from_validated.
/// Assert: invalid cases fail closed with InvalidFreshnessWindowSeconds, ZeroTimestamp, MissingIntervalEnvelopeDigest, or InconsistentAuthorizationEvaluation, and from_validated produces exact Authorized, PendingSettlement, and Denied decisions.
#[test]
fn authorization_item_evaluation_refuses_broadened_envelopeless_or_expired_outcomes_and_admits_validated_arms()
 {
    // Arrange
    let soft_ref = build_settlement_reference(SettlementReferenceOverrides {
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: Some(1_700_000_000),
        ..SettlementReferenceOverrides::default()
    });
    let included_ref = build_settlement_reference(SettlementReferenceOverrides {
        settlement_tier: Some(SettlementTierIdentifier::Included),
        block_timestamp_unix_seconds: Some(1_700_000_000),
        ..SettlementReferenceOverrides::default()
    });
    let soft_ctx = build_attempt_context(AttemptContextOverrides {
        settlement_reference: Some(soft_ref),
        ..AttemptContextOverrides::default()
    });
    let included_ctx = build_attempt_context(AttemptContextOverrides {
        settlement_reference: Some(included_ref),
        ..AttemptContextOverrides::default()
    });
    let interval_one = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(1),
        })),
    });
    let bad_tau = DeclaredFreshnessWindowSeconds::try_new(
        build_declared_freshness_window_seconds_constructor_params(
            DeclaredFreshnessWindowSecondsConstructorParamsOverrides {
                seconds: Some(86_401),
            },
        ),
    );
    let zero_expiry = AuthorizationItemEvaluation::try_new(
        build_authorization_item_evaluation_constructor_params(
            AuthorizationItemEvaluationConstructorParamsOverrides {
                attempt_context: Some(soft_ctx.clone()),
                valid_until_unix_seconds: Some(Some(0)),
                ..AuthorizationItemEvaluationConstructorParamsOverrides::default()
            },
        ),
    );
    let wrong_interval = VerifiedAuthorizedAttemptOutcome::try_new(
        build_verified_authorized_attempt_outcome_constructor_params(
            VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides {
                attempt_context: Some(soft_ctx.clone()),
                active_interval: Some(interval_one),
                ..VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides::default()
            },
        ),
    );
    let zero_digest = VerifiedAuthorizedAttemptOutcome::try_new(
        build_verified_authorized_attempt_outcome_constructor_params(
            VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides {
                attempt_context: Some(soft_ctx.clone()),
                recorded_envelope_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides::default()
            },
        ),
    );
    let expired_auth = VerifiedAuthorizedAttemptOutcome::try_new(
        build_verified_authorized_attempt_outcome_constructor_params(
            VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides {
                attempt_context: Some(soft_ctx.clone()),
                valid_until_unix_seconds: Some(Some(1_699_999_999)),
                ..VerifiedAuthorizedAttemptOutcomeConstructorParamsOverrides::default()
            },
        ),
    );
    let already_satisfied_pending = VerifiedPendingSettlementAttempt::try_new(
        build_verified_pending_settlement_attempt_constructor_params(
            VerifiedPendingSettlementAttemptConstructorParamsOverrides {
                attempt_context: Some(soft_ctx.clone()),
                required_minimum_tier: Some(SettlementTierIdentifier::Soft),
                ..VerifiedPendingSettlementAttemptConstructorParamsOverrides::default()
            },
        ),
    );
    let valid_pending = VerifiedPendingSettlementAttempt::try_new(
        build_verified_pending_settlement_attempt_constructor_params(
            VerifiedPendingSettlementAttemptConstructorParamsOverrides {
                attempt_context: Some(included_ctx.clone()),
                required_minimum_tier: Some(SettlementTierIdentifier::Soft),
                ..VerifiedPendingSettlementAttemptConstructorParamsOverrides::default()
            },
        ),
    );
    let denied_params =
        build_denied_authorization_attempt_params(DeniedAuthorizationAttemptParamsOverrides {
            attempt_context: Some(soft_ctx.clone()),
            valid_until_unix_seconds: Some(NonZeroU64::new(1_700_000_900)),
            reason: Some(AuthorizationDenialReason::OpenGrantRequestConfersZeroAuthority),
            active_interval: Some(None),
        });

    // Act
    let auth_eval = AuthorizationItemEvaluation::from_validated(
        build_validated_authorization_item_evaluation_params(
            ValidatedAuthorizationItemEvaluationParamsOverrides::default(),
        ),
    );
    let auth_try_new = AuthorizationItemEvaluation::try_new(
        build_authorization_item_evaluation_constructor_params(
            AuthorizationItemEvaluationConstructorParamsOverrides {
                attempt_context: Some(auth_eval.attempt_context().clone()),
                declared_tau_soft_seconds: Some(auth_eval.declared_tau_soft_seconds()),
                valid_until_unix_seconds: Some(auth_eval.valid_until_unix_seconds()),
                outcome: Some(auth_eval.outcome().clone()),
            },
        ),
    );
    let pending_witness = VerifiedPendingSettlementAttempt::try_new(
        build_verified_pending_settlement_attempt_constructor_params(
            VerifiedPendingSettlementAttemptConstructorParamsOverrides {
                attempt_context: Some(included_ctx.clone()),
                required_minimum_tier: Some(SettlementTierIdentifier::Soft),
                ..VerifiedPendingSettlementAttemptConstructorParamsOverrides::default()
            },
        ),
    );
    let pending_eval = pending_witness.map(|verified| {
        AuthorizationItemEvaluation::from_validated(
            build_validated_authorization_item_evaluation_params(
                ValidatedAuthorizationItemEvaluationParamsOverrides {
                    declared_tau_soft_seconds: None,
                    outcome: Some(ValidatedAuthorizationOutcome::PendingSettlement(verified)),
                },
            ),
        )
    });
    let pending_try_new = AuthorizationItemEvaluation::try_new(
        build_authorization_item_evaluation_constructor_params(
            AuthorizationItemEvaluationConstructorParamsOverrides {
                attempt_context: Some(included_ctx),
                outcome: Some(AuthorizationEvaluationOutcome::PendingSettlement {
                    required_minimum_tier: SettlementTierIdentifier::Soft,
                }),
                ..AuthorizationItemEvaluationConstructorParamsOverrides::default()
            },
        ),
    );
    let denied_eval = AuthorizationItemEvaluation::from_validated(
        build_validated_authorization_item_evaluation_params(
            ValidatedAuthorizationItemEvaluationParamsOverrides {
                declared_tau_soft_seconds: None,
                outcome: Some(ValidatedAuthorizationOutcome::Denied(denied_params)),
            },
        ),
    );
    let denied_try_new = AuthorizationItemEvaluation::try_new(
        build_authorization_item_evaluation_constructor_params(
            AuthorizationItemEvaluationConstructorParamsOverrides {
                attempt_context: Some(soft_ctx),
                valid_until_unix_seconds: Some(Some(1_700_000_900)),
                outcome: Some(AuthorizationEvaluationOutcome::Denied {
                    reason: AuthorizationDenialReason::OpenGrantRequestConfersZeroAuthority,
                    active_interval: None,
                }),
                ..AuthorizationItemEvaluationConstructorParamsOverrides::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        bad_tau,
        Err(ChainLedgerViewError::InvalidFreshnessWindowSeconds {
            actual_seconds: 86_401,
            max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
        })
    );
    assert_eq!(zero_expiry, Err(ChainLedgerViewError::ZeroTimestamp));
    assert_eq!(
        wrong_interval,
        Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation)
    );
    assert_eq!(
        zero_digest,
        Err(ChainLedgerViewError::MissingIntervalEnvelopeDigest)
    );
    assert_eq!(
        expired_auth,
        Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation)
    );
    assert_eq!(
        already_satisfied_pending,
        Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation)
    );
    assert_eq!(
        valid_pending
            .as_ref()
            .map(VerifiedPendingSettlementAttempt::required_minimum_tier),
        Ok(SettlementTierIdentifier::Soft)
    );
    assert_eq!(auth_eval.decision(), AuthorizationDecision::Authorized);
    assert_eq!(auth_try_new, Ok(auth_eval));
    assert_eq!(
        pending_eval
            .as_ref()
            .map(AuthorizationItemEvaluation::decision),
        Ok(AuthorizationDecision::PendingSettlement)
    );
    assert_eq!(pending_try_new, pending_eval);
    assert_eq!(denied_eval.decision(), AuthorizationDecision::Denied);
    assert_eq!(denied_try_new, Ok(denied_eval.clone()));
    assert_eq!(
        denied_eval.outcome(),
        &AuthorizationEvaluationOutcome::Denied {
            reason: AuthorizationDenialReason::OpenGrantRequestConfersZeroAuthority,
            active_interval: None,
        }
    );
} // authorization_item_evaluation_refuses_broadened_envelopeless_or_expired_outcomes_and_admits_validated_arms

/// Covers: LC-06, BS36, BRANCH-AUTH-BATCH-PAGE-REFUSE-PAGINATION-OR-PROOF-MISMATCH, BRANCH-AUTH-BATCH-PAGE-VALID
/// Contract: AuthorizationBatchPageView::try_new enforces 1..=256 item count, checked u32 pagination offsets, exact next_page_offset consistency, matching item/proof settlement_reference, and Chain_PQ-only state_proof presence.
/// Arrange: Chain_PQ and Base evaluations, matching and mismatched CtJmtStateProofPacket fixtures, and pagination boundary cases (empty page, u32::MAX overflow, wrong next_page_offset, Base with state_proof).
/// Act: invoke AuthorizationBatchPageView::try_new across valid Chain_PQ proved page and invalid boundary variants.
/// Assert: valid Chain_PQ page with < 4 KiB state_proof succeeds while empty, overflowing, offset-inconsistent, mismatched-proof, and Base-proof pages fail with exact ChainLedgerViewError variants.
#[test]
fn authorization_batch_page_enforces_checked_pagination_and_chain_pq_state_proof_coherence() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let other_pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        block_height: Some(7_777),
        ..SettlementReferenceOverrides::default()
    });
    let base_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..SettlementReferenceOverrides::default()
    });
    let pq_ctx = build_attempt_context(AttemptContextOverrides {
        settlement_reference: Some(pq_ref),
        ..AttemptContextOverrides::default()
    });
    let pq_eval = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(pq_ctx),
        ..AuthorizationItemEvaluationOverrides::default()
    });
    let base_ctx = build_attempt_context(AttemptContextOverrides {
        settlement_reference: Some(base_ref),
        ..AttemptContextOverrides::default()
    });
    let base_eval = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(base_ctx),
        ..AuthorizationItemEvaluationOverrides::default()
    });
    let pq_proof = build_ct_jmt_state_proof_packet(CtJmtStateProofPacketOverrides {
        settlement_reference: Some(pq_ref),
        ..CtJmtStateProofPacketOverrides::default()
    });
    let other_pq_proof = build_ct_jmt_state_proof_packet(CtJmtStateProofPacketOverrides {
        settlement_reference: Some(other_pq_ref),
        ..CtJmtStateProofPacketOverrides::default()
    });

    // Act
    let valid_pq_page = AuthorizationBatchPageView::try_new(
        build_authorization_batch_page_view_constructor_params(
            AuthorizationBatchPageViewConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                page_offset: Some(10),
                total_requested_items: Some(25),
                next_page_offset: Some(Some(11)),
                evaluations: Some(vec![pq_eval.clone()]),
                state_proof: Some(Some(pq_proof.clone())),
            },
        ),
    );
    let empty_page = AuthorizationBatchPageView::try_new(
        build_authorization_batch_page_view_constructor_params(
            AuthorizationBatchPageViewConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                evaluations: Some(Vec::new()),
                ..AuthorizationBatchPageViewConstructorParamsOverrides::default()
            },
        ),
    );
    let overflow_page = AuthorizationBatchPageView::try_new(
        build_authorization_batch_page_view_constructor_params(
            AuthorizationBatchPageViewConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                page_offset: Some(u32::MAX),
                total_requested_items: Some(u32::MAX),
                evaluations: Some(vec![pq_eval.clone()]),
                ..AuthorizationBatchPageViewConstructorParamsOverrides::default()
            },
        ),
    );
    let bad_next_offset = AuthorizationBatchPageView::try_new(
        build_authorization_batch_page_view_constructor_params(
            AuthorizationBatchPageViewConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                page_offset: Some(0),
                total_requested_items: Some(1),
                next_page_offset: Some(Some(1)),
                evaluations: Some(vec![pq_eval.clone()]),
                ..AuthorizationBatchPageViewConstructorParamsOverrides::default()
            },
        ),
    );
    let mismatched_proof = AuthorizationBatchPageView::try_new(
        build_authorization_batch_page_view_constructor_params(
            AuthorizationBatchPageViewConstructorParamsOverrides {
                settlement_reference: Some(pq_ref),
                evaluations: Some(vec![pq_eval]),
                state_proof: Some(Some(other_pq_proof)),
                ..AuthorizationBatchPageViewConstructorParamsOverrides::default()
            },
        ),
    );
    let base_with_proof = AuthorizationBatchPageView::try_new(
        build_authorization_batch_page_view_constructor_params(
            AuthorizationBatchPageViewConstructorParamsOverrides {
                settlement_reference: Some(base_ref),
                evaluations: Some(vec![base_eval]),
                state_proof: Some(Some(pq_proof)),
                ..AuthorizationBatchPageViewConstructorParamsOverrides::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        valid_pq_page
            .as_ref()
            .map(AuthorizationBatchPageView::next_page_offset),
        Ok(Some(11))
    );
    assert_eq!(
        empty_page,
        Err(ChainLedgerViewError::CollectionCountOutOfBounds {
            min_items: 1,
            max_items: MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
            actual_items: 0,
        })
    );
    assert_eq!(overflow_page, Err(ChainLedgerViewError::ArithmeticOverflow));
    assert_eq!(
        bad_next_offset,
        Err(ChainLedgerViewError::InvalidPaginationBounds {
            page_offset: 0,
            page_items: 1,
            total_items: 1,
        })
    );
    assert_eq!(
        mismatched_proof,
        Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation)
    );
    assert_eq!(
        base_with_proof,
        Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
            actual_chain: ChainIdentifier::Base,
        })
    );
} // authorization_batch_page_enforces_checked_pagination_and_chain_pq_state_proof_coherence
