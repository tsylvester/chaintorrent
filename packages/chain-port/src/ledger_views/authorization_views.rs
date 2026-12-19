//! Constructors, outcome witnesses, and accessors for `AttemptContext`, `AuthorizationEvaluationBatchRequest`, `DeclaredFreshnessWindowSeconds`, `AuthorizationItemEvaluation`, and `AuthorizationBatchPageView` (`LC-02`, `LC-04`, `LC-06`, `LC-11`–`LC-13`, `BS29`, `BS36`, `X33`).

use std::num::NonZeroU64;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdReceiptParams, EntitlementId,
    IntervalIndex, IntervalIndexReceiptParams, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentReceiptParams,
};
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{
    AuthorizationDecision, ChainIdentifier, MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
};
use super::interface_authorization::{
    AuthorizationBatchPageView, AuthorizationBatchPageViewConstructorParams,
    AuthorizationBatchPageViewTryNewReturn, AuthorizationEvaluationBatchRequest,
    AuthorizationEvaluationBatchRequestConstructorParams,
    AuthorizationEvaluationBatchRequestTryNewReturn, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluation, AuthorizationItemEvaluationConstructorParams,
    AuthorizationItemEvaluationTryNewReturn, DeclaredFreshnessWindowSeconds,
    DeclaredFreshnessWindowSecondsConstructorParams, DeclaredFreshnessWindowSecondsTryNewReturn,
    ValidatedAuthorizationItemEvaluationParams, ValidatedAuthorizationOutcome,
    VerifiedAuthorizedAttemptOutcome, VerifiedAuthorizedAttemptOutcomeConstructorParams,
    VerifiedAuthorizedAttemptOutcomeTryNewReturn, VerifiedPendingSettlementAttempt,
    VerifiedPendingSettlementAttemptConstructorParams,
    VerifiedPendingSettlementAttemptTryNewReturn,
};
use super::interface_error::{ChainLedgerViewError, InternalOptionalNonZeroU64Return};
use super::interface_proofs_and_resources::CtJmtStateProofPacket;
use super::interface_references_and_auth::{
    AttemptContext, AttemptContextConstructorParams, AttemptContextTryNewReturn,
    SettlementReference,
};
use super::references_and_auth::{
    is_all_zero, validate_entitlement_for_chain, validate_freshness_window,
    validate_pagination_bounds, validate_principal_for_chain,
};

impl AttemptContext {
    /// Validates chain principal/entitlement widths, `bound_handshake_key` receipt conformance, and post-quantum signer policy on `ChainPq` (`LC04`, `BS29`, `LC-13`, `BS36`).
    pub fn try_new(params: AttemptContextConstructorParams) -> AttemptContextTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        let _ = params
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: params.deployment_id.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        validate_principal_for_chain(chain, &params.entitlement_contract)?;
        validate_entitlement_for_chain(chain, &params.entitlement_id)?;
        validate_principal_for_chain(chain, &params.holder_principal)?;
        let hk_view = params
            .bound_handshake_key
            .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: params.bound_handshake_key.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::KeyCommitment)?;
        if chain == ChainIdentifier::ChainPq && !hk_view.scheme_id.is_post_quantum_or_hybrid() {
            return Err(ChainLedgerViewError::ClassicalSignerRefusedOnChainPq {
                scheme_id: hk_view.scheme_id,
            });
        }
        let _ = params
            .credential_interval
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: params.credential_interval.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        Ok(Self {
            asset_root: params.asset_root,
            deployment_id: params.deployment_id,
            entitlement_contract: params.entitlement_contract,
            entitlement_id: params.entitlement_id,
            holder_principal: params.holder_principal,
            bound_handshake_key: params.bound_handshake_key,
            credential_interval: params.credential_interval,
            settlement_reference: params.settlement_reference,
        })
    }

    /// Borrows `asset_root`.
    #[must_use]
    pub const fn asset_root(&self) -> &MerkleRoot {
        &self.asset_root
    }

    /// Borrows `deployment_id`.
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    /// Borrows `entitlement_contract`.
    #[must_use]
    pub const fn entitlement_contract(&self) -> &PrincipalId {
        &self.entitlement_contract
    }

    /// Borrows `entitlement_id`.
    #[must_use]
    pub const fn entitlement_id(&self) -> &EntitlementId {
        &self.entitlement_id
    }

    /// Borrows `holder_principal`.
    #[must_use]
    pub const fn holder_principal(&self) -> &PrincipalId {
        &self.holder_principal
    }

    /// Borrows `bound_handshake_key`.
    #[must_use]
    pub const fn bound_handshake_key(&self) -> &HandshakeKeyCommitment {
        &self.bound_handshake_key
    }

    /// Borrows `credential_interval`.
    #[must_use]
    pub const fn credential_interval(&self) -> &IntervalIndex {
        &self.credential_interval
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
}

impl AuthorizationEvaluationBatchRequest {
    /// Validates `1..=256` pagination bounds and common `settlement_reference` coherence across all `contexts` (`LC-06`, `BS36`).
    pub fn try_new(
        params: AuthorizationEvaluationBatchRequestConstructorParams,
    ) -> AuthorizationEvaluationBatchRequestTryNewReturn {
        let max_items = usize::from(params.max_page_items);
        if max_items == 0 || max_items > MAX_AUTHORIZATION_BATCH_PAGE_ITEMS {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
                actual_items: max_items,
            });
        }
        if params.contexts.is_empty() || params.contexts.len() > max_items {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items,
                actual_items: params.contexts.len(),
            });
        }
        for ctx in &params.contexts {
            if ctx.settlement_reference() != &params.settlement_reference {
                return Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation);
            }
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            page_offset: params.page_offset,
            max_page_items: params.max_page_items,
            contexts: params.contexts,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }

    /// Returns `page_offset`.
    #[must_use]
    pub const fn page_offset(&self) -> u32 {
        self.page_offset
    }

    /// Returns `max_page_items`.
    #[must_use]
    pub const fn max_page_items(&self) -> u16 {
        self.max_page_items
    }

    /// Borrows `contexts`.
    #[must_use]
    pub fn contexts(&self) -> &[AttemptContext] {
        &self.contexts
    }
}

impl DeclaredFreshnessWindowSeconds {
    /// Validates `seconds` within `1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`.
    pub fn try_new(
        params: DeclaredFreshnessWindowSecondsConstructorParams,
    ) -> DeclaredFreshnessWindowSecondsTryNewReturn {
        validate_freshness_window(params.seconds)?;
        Ok(Self {
            seconds: params.seconds,
        })
    }

    /// Returns the validated window in seconds.
    #[must_use]
    pub const fn seconds(self) -> u32 {
        self.seconds
    }
}

pub(super) fn validate_optional_nonzero_timestamp(
    ts: Option<u64>,
) -> InternalOptionalNonZeroU64Return {
    match ts {
        None => Ok(None),
        Some(raw) => NonZeroU64::new(raw)
            .map(Some)
            .ok_or(ChainLedgerViewError::ZeroTimestamp),
    }
}

impl VerifiedAuthorizedAttemptOutcome {
    /// Validates active interval match, non-zero `recorded_envelope_digest`, and unexpired optional `valid_until_unix_seconds` (`LC-06`, `LC-11`, `BS36`).
    pub fn try_new(
        params: VerifiedAuthorizedAttemptOutcomeConstructorParams,
    ) -> VerifiedAuthorizedAttemptOutcomeTryNewReturn {
        let maybe_expiry = validate_optional_nonzero_timestamp(params.valid_until_unix_seconds)?;
        let active_decoded = params
            .active_interval
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: params.active_interval.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let ctx_decoded = params
            .attempt_context
            .credential_interval()
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: params
                    .attempt_context
                    .credential_interval()
                    .form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        if active_decoded.interval != ctx_decoded.interval {
            return Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation);
        }
        if is_all_zero(&params.recorded_envelope_digest) {
            return Err(ChainLedgerViewError::MissingIntervalEnvelopeDigest);
        }
        if let Some(valid_until) = maybe_expiry
            && params
                .attempt_context
                .settlement_reference()
                .block_timestamp_unix_seconds()
                > valid_until.get()
        {
            return Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation);
        }
        Ok(Self {
            attempt_context: params.attempt_context,
            valid_until_unix_seconds: params.valid_until_unix_seconds,
            active_interval: params.active_interval,
            recorded_envelope_digest: params.recorded_envelope_digest,
        })
    }

    /// Borrows `attempt_context`.
    #[must_use]
    pub const fn attempt_context(&self) -> &AttemptContext {
        &self.attempt_context
    }

    /// Returns `valid_until_unix_seconds`.
    #[must_use]
    pub const fn valid_until_unix_seconds(&self) -> Option<u64> {
        self.valid_until_unix_seconds
    }

    /// Borrows `active_interval`.
    #[must_use]
    pub const fn active_interval(&self) -> &IntervalIndex {
        &self.active_interval
    }

    /// Borrows `recorded_envelope_digest`.
    #[must_use]
    pub const fn recorded_envelope_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.recorded_envelope_digest
    }
}

impl VerifiedPendingSettlementAttempt {
    /// Validates that `attempt_context.settlement_reference()` has not yet satisfied `required_minimum_tier` (`LC-04`).
    pub fn try_new(
        params: VerifiedPendingSettlementAttemptConstructorParams,
    ) -> VerifiedPendingSettlementAttemptTryNewReturn {
        let _ = validate_optional_nonzero_timestamp(params.valid_until_unix_seconds)?;
        if params
            .attempt_context
            .settlement_reference()
            .satisfies_minimum_tier(params.required_minimum_tier)
        {
            return Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation);
        }
        Ok(Self {
            attempt_context: params.attempt_context,
            valid_until_unix_seconds: params.valid_until_unix_seconds,
            required_minimum_tier: params.required_minimum_tier,
        })
    }

    /// Borrows `attempt_context`.
    #[must_use]
    pub const fn attempt_context(&self) -> &AttemptContext {
        &self.attempt_context
    }

    /// Returns `valid_until_unix_seconds`.
    #[must_use]
    pub const fn valid_until_unix_seconds(&self) -> Option<u64> {
        self.valid_until_unix_seconds
    }

    /// Returns `required_minimum_tier`.
    #[must_use]
    pub const fn required_minimum_tier(&self) -> SettlementTierIdentifier {
        self.required_minimum_tier
    }
}

impl AuthorizationEvaluationOutcome {
    /// Projects the closed [`AuthorizationDecision`] for this three-state outcome.
    #[must_use]
    pub const fn decision(&self) -> AuthorizationDecision {
        match self {
            Self::Authorized { .. } => AuthorizationDecision::Authorized,
            Self::PendingSettlement { .. } => AuthorizationDecision::PendingSettlement,
            Self::Denied { .. } => AuthorizationDecision::Denied,
        }
    }
}

impl AuthorizationItemEvaluation {
    /// Validates per-item `BS36` authorization invariants (`LC-02`, `LC-04`, `LC-06`, `LC-11`–`LC-13`, `BS36`).
    pub fn try_new(
        params: AuthorizationItemEvaluationConstructorParams,
    ) -> AuthorizationItemEvaluationTryNewReturn {
        let tau = DeclaredFreshnessWindowSeconds::try_new(
            DeclaredFreshnessWindowSecondsConstructorParams {
                seconds: params.declared_tau_soft_seconds,
            },
        )?;
        match params.outcome {
            AuthorizationEvaluationOutcome::Authorized {
                active_interval,
                recorded_envelope_digest,
            } => {
                let verified = VerifiedAuthorizedAttemptOutcome::try_new(
                    VerifiedAuthorizedAttemptOutcomeConstructorParams {
                        attempt_context: params.attempt_context,
                        valid_until_unix_seconds: params.valid_until_unix_seconds,
                        active_interval,
                        recorded_envelope_digest,
                    },
                )?;
                Ok(Self::from_validated(
                    ValidatedAuthorizationItemEvaluationParams {
                        declared_tau_soft_seconds: tau,
                        outcome: ValidatedAuthorizationOutcome::Authorized(verified),
                    },
                ))
            }
            AuthorizationEvaluationOutcome::PendingSettlement {
                required_minimum_tier,
            } => {
                let verified = VerifiedPendingSettlementAttempt::try_new(
                    VerifiedPendingSettlementAttemptConstructorParams {
                        attempt_context: params.attempt_context,
                        valid_until_unix_seconds: params.valid_until_unix_seconds,
                        required_minimum_tier,
                    },
                )?;
                Ok(Self::from_validated(
                    ValidatedAuthorizationItemEvaluationParams {
                        declared_tau_soft_seconds: tau,
                        outcome: ValidatedAuthorizationOutcome::PendingSettlement(verified),
                    },
                ))
            }
            AuthorizationEvaluationOutcome::Denied {
                reason,
                active_interval,
            } => {
                let valid_until_nz =
                    validate_optional_nonzero_timestamp(params.valid_until_unix_seconds)?;
                if let Some(ref interval) = active_interval {
                    let _ = interval
                        .decode_receipt(IntervalIndexReceiptParams {
                            accepted_form: interval.form_descriptor(),
                        })
                        .map_err(ChainLedgerViewError::DeploymentIdentity)?;
                }
                Ok(Self {
                    attempt_context: params.attempt_context,
                    declared_tau_soft_seconds: tau.seconds(),
                    valid_until_unix_seconds: valid_until_nz.map(NonZeroU64::get),
                    outcome: AuthorizationEvaluationOutcome::Denied {
                        reason,
                        active_interval,
                    },
                })
            }
        }
    }

    /// Constructs [`AuthorizationItemEvaluation`] infallibly from pre-validated witnesses with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedAuthorizationItemEvaluationParams) -> Self {
        let declared_tau_soft_seconds = params.declared_tau_soft_seconds.seconds();
        match params.outcome {
            ValidatedAuthorizationOutcome::Authorized(verified) => Self {
                attempt_context: verified.attempt_context,
                declared_tau_soft_seconds,
                valid_until_unix_seconds: verified.valid_until_unix_seconds,
                outcome: AuthorizationEvaluationOutcome::Authorized {
                    active_interval: verified.active_interval,
                    recorded_envelope_digest: verified.recorded_envelope_digest,
                },
            },
            ValidatedAuthorizationOutcome::PendingSettlement(verified) => Self {
                attempt_context: verified.attempt_context,
                declared_tau_soft_seconds,
                valid_until_unix_seconds: verified.valid_until_unix_seconds,
                outcome: AuthorizationEvaluationOutcome::PendingSettlement {
                    required_minimum_tier: verified.required_minimum_tier,
                },
            },
            ValidatedAuthorizationOutcome::Denied(denied) => Self {
                attempt_context: denied.attempt_context,
                declared_tau_soft_seconds,
                valid_until_unix_seconds: denied.valid_until_unix_seconds.map(NonZeroU64::get),
                outcome: AuthorizationEvaluationOutcome::Denied {
                    reason: denied.reason,
                    active_interval: denied.active_interval,
                },
            },
        }
    }

    /// Borrows the preserved [`AttemptContext`] (`LC-06`).
    #[must_use]
    pub const fn attempt_context(&self) -> &AttemptContext {
        &self.attempt_context
    }

    /// Returns `declared_tau_soft_seconds`.
    #[must_use]
    pub const fn declared_tau_soft_seconds(&self) -> u32 {
        self.declared_tau_soft_seconds
    }

    /// Returns `valid_until_unix_seconds`.
    #[must_use]
    pub const fn valid_until_unix_seconds(&self) -> Option<u64> {
        self.valid_until_unix_seconds
    }

    /// Borrows `outcome`.
    #[must_use]
    pub const fn outcome(&self) -> &AuthorizationEvaluationOutcome {
        &self.outcome
    }

    /// Projects the closed [`AuthorizationDecision`] (`BS36`).
    #[must_use]
    pub const fn decision(&self) -> AuthorizationDecision {
        self.outcome.decision()
    }
}

impl AuthorizationBatchPageView {
    /// Validates `1..=256` item count, checked `u32` pagination bounds, single-reference item coherence, and `Chain_PQ`-only `state_proof` rules (`LC-06`, `BS36`).
    pub fn try_new(
        params: AuthorizationBatchPageViewConstructorParams,
    ) -> AuthorizationBatchPageViewTryNewReturn {
        if params.evaluations.is_empty()
            || params.evaluations.len() > MAX_AUTHORIZATION_BATCH_PAGE_ITEMS
        {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
                actual_items: params.evaluations.len(),
            });
        }
        let _ = validate_pagination_bounds(
            params.page_offset,
            params.evaluations.len(),
            params.total_requested_items,
            params.next_page_offset,
        )?;
        for eval in &params.evaluations {
            if eval.attempt_context().settlement_reference() != &params.settlement_reference {
                return Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation);
            }
        }
        if let Some(ref proof) = params.state_proof {
            if !params
                .settlement_reference
                .chain_identifier()
                .requires_ct_jmt_and_receipt_proofs()
            {
                return Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
                    actual_chain: params.settlement_reference.chain_identifier(),
                });
            }
            if proof.settlement_reference() != &params.settlement_reference {
                return Err(ChainLedgerViewError::InconsistentAuthorizationEvaluation);
            }
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            page_offset: params.page_offset,
            total_requested_items: params.total_requested_items,
            next_page_offset: params.next_page_offset,
            evaluations: params.evaluations,
            state_proof: params.state_proof,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }

    /// Returns `page_offset`.
    #[must_use]
    pub const fn page_offset(&self) -> u32 {
        self.page_offset
    }

    /// Returns `total_requested_items`.
    #[must_use]
    pub const fn total_requested_items(&self) -> u32 {
        self.total_requested_items
    }

    /// Returns `next_page_offset`.
    #[must_use]
    pub const fn next_page_offset(&self) -> Option<u32> {
        self.next_page_offset
    }

    /// Borrows `evaluations`.
    #[must_use]
    pub fn evaluations(&self) -> &[AuthorizationItemEvaluation] {
        &self.evaluations
    }

    /// Borrows optional `state_proof`.
    #[must_use]
    pub const fn state_proof(&self) -> Option<&CtJmtStateProofPacket> {
        self.state_proof.as_ref()
    }
}
