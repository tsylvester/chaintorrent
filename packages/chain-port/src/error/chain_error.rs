//! [`ChainErrorBuildError`] and [`ChainError`] construction, opaque-source downcasting, outer equality, and `KMAC256` keyed digests for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeKind;
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::deployment_identity::{
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ProductKeyedDigestParams,
};

use crate::declaration::ChainOperation;
use crate::ledger_views::{ChainIdentifier, ChainReadObservationContext};

use super::interface::{
    CHAIN_ERROR_DIGEST_HEADER_BYTES, CHAIN_ERROR_KEYED_DIGEST_CUSTOMIZATION, ChainDisposition,
    ChainErrorDigestError, ChainErrorInvariantViolation, ChainRefusalKind, ChainSafeRecoveryAction,
};
use super::interface_chain_error::{
    ChainCauseInput, ChainCauseRef, ChainError, ChainErrorBuildError, ChainErrorConstructorParams,
    ChainErrorKeyedDigestReturn, ChainErrorTryNewReturn, ChainRecoveredSingleUseInput,
    ChainRefusalDetail, ChainValidErrorParams, ChainValidFailureEnvelope, InternalDigestDimensions,
    InternalDigestDimensionsReturn, InternalInvariantCheckReturn, ValidatedChainErrorCheck,
};
use super::single_use_and_proofs::validate_scope_rejection;

const TRANSCRIPT_CONTEXT_LEN_BYTES: usize = 4;

fn opt_recovered_to_vec(
    recovered_input: Option<ChainRecoveredSingleUseInput>,
) -> Vec<ChainRecoveredSingleUseInput> {
    match recovered_input {
        Some(input) => vec![input],
        None => Vec::new(),
    }
}

pub(super) fn checked_transcript_dimensions(
    header_bytes: usize,
    context_len: usize,
) -> InternalDigestDimensionsReturn {
    let context_len_u32 =
        u32::try_from(context_len).map_err(|_| ChainErrorDigestError::TranscriptLengthOverflow)?;
    let capacity = header_bytes
        .checked_add(TRANSCRIPT_CONTEXT_LEN_BYTES)
        .and_then(|n| n.checked_add(context_len))
        .ok_or(ChainErrorDigestError::TranscriptLengthOverflow)?;
    Ok(InternalDigestDimensions {
        context_len_u32,
        capacity,
    })
}

impl ChainErrorBuildError {
    /// Closed [`ChainErrorInvariantViolation`] identifying why [`ChainError::try_new`] refused construction.
    #[must_use]
    pub const fn violation(&self) -> ChainErrorInvariantViolation {
        self.violation
    }

    /// Count of moved unconsumed single-use inputs preserved inside `self`.
    #[must_use]
    pub const fn unconsumed_single_use_count(&self) -> usize {
        self.unconsumed_single_use_inputs.len()
    }

    /// Consumes `self` by value, recovering all moved [`ChainRecoveredSingleUseInput`] wrappers intact.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<ChainRecoveredSingleUseInput> {
        self.unconsumed_single_use_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainErrorBuildError {
    fn eq(&self, other: &Self) -> bool {
        self.violation == other.violation
            && self.unconsumed_single_use_inputs == other.unconsumed_single_use_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainErrorBuildError {}

fn validate_chain_error_params(
    params: &ChainErrorConstructorParams,
) -> InternalInvariantCheckReturn {
    let mut is_replayed_failure = false;
    match &params.cause {
        ChainCauseInput::MemberSource(_) => {
            if params.member.is_none() {
                return Err(ChainErrorInvariantViolation::MemberSourceRequiresChainIdentifier);
            }
        }
        ChainCauseInput::RefusalDetail(detail) => {
            if !detail.refusal_kind().admits_disposition(params.disposition) {
                return Err(ChainErrorInvariantViolation::DispositionIncompatibleWithRefusal);
            }
            match detail.as_ref() {
                ChainRefusalDetail::ReceiptFormRefusal { .. }
                | ChainRefusalDetail::UnselectedIdentifier { .. }
                | ChainRefusalDetail::LiveLeaseConflict { .. }
                | ChainRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {}
                ChainRefusalDetail::ReplayedFailure { outcome } => {
                    is_replayed_failure = true;
                    match outcome.outcome_kind() {
                        SettlementOutcomeKind::ObservedServiceSettlement => {}
                        SettlementOutcomeKind::OutputProducts => {
                            return Err(
                                ChainErrorInvariantViolation::ReplayedFailureCarriesOutputProducts,
                            );
                        }
                    }
                }
                ChainRefusalDetail::KeyPayloadMismatch {
                    recorded_fingerprint,
                    presented_fingerprint,
                    ..
                } => {
                    if recorded_fingerprint == presented_fingerprint {
                        return Err(ChainErrorInvariantViolation::KeyPayloadFingerprintsIdentical);
                    }
                }
                ChainRefusalDetail::AccessScopeViolation {
                    active_scope,
                    target,
                } => {
                    if params.member != Some(active_scope.chain_identifier()) {
                        return Err(ChainErrorInvariantViolation::AccessScopeTargetAlreadyAdmitted);
                    }
                    validate_scope_rejection(active_scope, target)?;
                }
                ChainRefusalDetail::QuorumVerification(quorum) => {
                    if params.member != Some(quorum.chain_identifier())
                        || params.operation != quorum.operation()
                    {
                        return Err(ChainErrorInvariantViolation::QuorumRefusalContextMismatch);
                    }
                }
            }
        }
    }
    if !params.unconsumed_single_use_inputs.is_empty() {
        if !params.disposition.permits_single_use_recovery() {
            return Err(ChainErrorInvariantViolation::SingleUseInputsForbiddenForDisposition);
        }
        if is_replayed_failure {
            return Err(ChainErrorInvariantViolation::SingleUseInputsForbiddenOnReplayedFailure);
        }
        let mut seen_slots = BTreeSet::new();
        for item in &params.unconsumed_single_use_inputs {
            if !seen_slots.insert(item.input_slot()) {
                return Err(ChainErrorInvariantViolation::DuplicateRecoveredSingleUseSlot);
            }
        }
    }
    Ok(ValidatedChainErrorCheck)
}

impl ChainError {
    /// Validates cause, disposition, replay, fingerprint, scope, quorum-context, and single-use recovery invariants, returning moved single-use inputs intact on failure.
    pub fn try_new(params: ChainErrorConstructorParams) -> ChainErrorTryNewReturn {
        if let Err(violation) = validate_chain_error_params(&params) {
            return Err(ChainErrorBuildError {
                violation,
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            });
        }
        Ok(Self {
            disposition: params.disposition,
            member: params.member,
            operation: params.operation,
            cause: params.cause,
            observation_context: params.observation_context,
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        })
    }

    /// Infallibly constructs [`ChainError`] from compile-time-valid [`ChainValidErrorParams`] with zero runtime checks.
    #[must_use]
    pub fn from_valid(params: ChainValidErrorParams) -> Self {
        let observation_context = params.observation_context;
        match params.envelope {
            ChainValidFailureEnvelope::PreEffectMember {
                disposition,
                member,
                operation,
                source,
                recovered_input,
            } => Self {
                disposition: disposition.into_disposition(),
                member: Some(member),
                operation,
                cause: ChainCauseInput::MemberSource(source),
                observation_context,
                unconsumed_single_use_inputs: opt_recovered_to_vec(recovered_input),
            },
            ChainValidFailureEnvelope::PostEffectMember {
                disposition,
                member,
                operation,
                source,
            } => Self {
                disposition: disposition.into_disposition(),
                member: Some(member),
                operation,
                cause: ChainCauseInput::MemberSource(source),
                observation_context,
                unconsumed_single_use_inputs: Vec::new(),
            },
            ChainValidFailureEnvelope::ReceiptForm {
                member,
                operation,
                slot,
                declaration_error,
                recovered_input,
            } => Self {
                disposition: ChainDisposition::ValueRefusal,
                member,
                operation,
                cause: ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::ReceiptFormRefusal {
                        slot,
                        declaration_error,
                    },
                )),
                observation_context,
                unconsumed_single_use_inputs: opt_recovered_to_vec(recovered_input),
            },
            ChainValidFailureEnvelope::UnselectedMember {
                member,
                operation,
                identifier,
                recovered_input,
            } => Self {
                disposition: ChainDisposition::ValueRefusal,
                member,
                operation,
                cause: ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::UnselectedIdentifier { identifier },
                )),
                observation_context,
                unconsumed_single_use_inputs: opt_recovered_to_vec(recovered_input),
            },
            ChainValidFailureEnvelope::ReplayedOutcome {
                disposition,
                member,
                operation,
                failure_record,
            } => Self {
                disposition: disposition.into_disposition(),
                member,
                operation,
                cause: ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::ReplayedFailure {
                        outcome: failure_record.into_outcome(),
                    },
                )),
                observation_context,
                unconsumed_single_use_inputs: Vec::new(),
            },
            ChainValidFailureEnvelope::LeaseConflict {
                disposition,
                member,
                operation,
                idempotency_key,
                active_fencing_token,
                recovered_input,
            } => Self {
                disposition: disposition.into_disposition(),
                member,
                operation,
                cause: ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::LiveLeaseConflict {
                        idempotency_key,
                        active_fencing_token,
                    },
                )),
                observation_context,
                unconsumed_single_use_inputs: opt_recovered_to_vec(recovered_input),
            },
            ChainValidFailureEnvelope::PayloadMismatch {
                member,
                operation,
                mismatch,
                recovered_input,
            } => Self {
                disposition: ChainDisposition::ValueRefusal,
                member,
                operation,
                cause: ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::KeyPayloadMismatch {
                        idempotency_key: mismatch.idempotency_key,
                        recorded_fingerprint: mismatch.recorded_fingerprint,
                        presented_fingerprint: mismatch.presented_fingerprint,
                    },
                )),
                observation_context,
                unconsumed_single_use_inputs: opt_recovered_to_vec(recovered_input),
            },
            ChainValidFailureEnvelope::ClaimedOutput {
                member,
                operation,
                idempotency_key,
                output_form,
                recovered_input,
            } => Self {
                disposition: ChainDisposition::ValueRefusal,
                member,
                operation,
                cause: ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::AlreadyClaimedSingleUseOutput {
                        idempotency_key,
                        output_form,
                    },
                )),
                observation_context,
                unconsumed_single_use_inputs: opt_recovered_to_vec(recovered_input),
            },
            ChainValidFailureEnvelope::ScopeViolation {
                operation,
                rejection,
                recovered_input,
            } => {
                let member = Some(rejection.chain_identifier());
                let parts = rejection.into_parts();
                Self {
                    disposition: ChainDisposition::ValueRefusal,
                    member,
                    operation,
                    cause: ChainCauseInput::RefusalDetail(Box::new(
                        ChainRefusalDetail::AccessScopeViolation {
                            active_scope: parts.active_scope,
                            target: parts.target,
                        },
                    )),
                    observation_context,
                    unconsumed_single_use_inputs: opt_recovered_to_vec(recovered_input),
                }
            }
            ChainValidFailureEnvelope::QuorumRefusal {
                disposition,
                quorum,
                recovered_input,
            } => Self {
                disposition: disposition.into_disposition(),
                member: Some(quorum.chain_identifier()),
                operation: quorum.operation(),
                cause: ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::QuorumVerification(quorum),
                )),
                observation_context,
                unconsumed_single_use_inputs: opt_recovered_to_vec(recovered_input),
            },
        }
    }

    /// Concrete-independent [`ChainDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> ChainDisposition {
        self.disposition
    }

    /// Owning chain member when known (`Some` on every `MemberSource`, `ScopeViolation`, and `QuorumVerification`).
    #[must_use]
    pub const fn member(&self) -> Option<ChainIdentifier> {
        self.member
    }

    /// Target `IChainPort` operation.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        self.operation
    }

    /// Borrowed two-arm cause view ([`ChainCauseRef`]).
    #[must_use]
    pub fn cause(&self) -> ChainCauseRef<'_> {
        match &self.cause {
            ChainCauseInput::MemberSource(source) => ChainCauseRef::MemberSource(source.as_ref()),
            ChainCauseInput::RefusalDetail(detail) => ChainCauseRef::RefusalDetail(detail.as_ref()),
        }
    }

    /// Borrows the uniquely owned opaque member source when present.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match &self.cause {
            ChainCauseInput::MemberSource(source) => Some(source.as_ref()),
            ChainCauseInput::RefusalDetail(_) => None,
        }
    }

    /// Recovers a concrete/adapter member error by reference when `self` carries `MemberSource` of type `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.member_source()
            .and_then(|source| source.downcast_ref::<E>())
    }

    /// Borrows the closed [`ChainRefusalDetail`] when `self` carries a family-level refusal.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&ChainRefusalDetail> {
        match &self.cause {
            ChainCauseInput::MemberSource(_) => None,
            ChainCauseInput::RefusalDetail(detail) => Some(detail.as_ref()),
        }
    }

    /// Projects `Some(detail.refusal_kind())` on family-level refusals and `None` on opaque member sources.
    #[must_use]
    pub fn refusal_kind(&self) -> Option<ChainRefusalKind> {
        match &self.cause {
            ChainCauseInput::MemberSource(_) => None,
            ChainCauseInput::RefusalDetail(detail) => Some(detail.refusal_kind()),
        }
    }

    /// Projects the actionable, bypass-free [`ChainSafeRecoveryAction`] (`XA-04`, `XA-06`).
    #[must_use]
    pub fn recovery_action(&self) -> ChainSafeRecoveryAction {
        match &self.cause {
            ChainCauseInput::RefusalDetail(detail) => detail.recovery_action(),
            ChainCauseInput::MemberSource(_) => match self.disposition {
                ChainDisposition::ValueRefusal => {
                    ChainSafeRecoveryAction::VerifyOnChainResourceState
                }
                ChainDisposition::PreEffectFailure => {
                    ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
                }
                ChainDisposition::SettledPostEffectFailure
                | ChainDisposition::AmbiguousInFlightFailure => {
                    ChainSafeRecoveryAction::ReconcileIdempotencyRecord
                }
            },
        }
    }

    /// Optional read-path observation context attached to `self`.
    #[must_use]
    pub const fn observation_context(&self) -> Option<ChainReadObservationContext> {
        self.observation_context
    }

    /// Borrows all recovered move-only single-use inputs held by `self`.
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[ChainRecoveredSingleUseInput] {
        &self.unconsumed_single_use_inputs
    }

    /// Consumes `self` by value, returning all unconsumed [`ChainRecoveredSingleUseInput`] wrappers by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<ChainRecoveredSingleUseInput> {
        self.unconsumed_single_use_inputs
    }

    /// Computes a domain-separated `64`-byte `KMAC256` keyed digest over `self`'s fixed `5`-byte wire-code header and caller `context` without exposing raw secret bytes.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> ChainErrorKeyedDigestReturn {
        if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
            return Err(ChainErrorDigestError::ContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            });
        }
        let dimensions =
            checked_transcript_dimensions(CHAIN_ERROR_DIGEST_HEADER_BYTES, params.context.len())?;
        let member_code = match self.member {
            Some(member) => member.wire_code(),
            None => 0_u8,
        };
        let refusal_kind_code = match self.refusal_kind() {
            Some(kind) => kind.wire_code(),
            None => 0_u8,
        };
        let mut transcript = Vec::with_capacity(dimensions.capacity);
        transcript.extend_from_slice(&[
            self.disposition.wire_code(),
            member_code,
            self.operation.wire_code(),
            refusal_kind_code,
            self.recovery_action().wire_code(),
        ]);
        transcript.extend_from_slice(&dimensions.context_len_u32.to_le_bytes());
        transcript.extend_from_slice(params.context);
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: CHAIN_ERROR_KEYED_DIGEST_CUSTOMIZATION,
                context: &transcript,
            })
            .map_err(ChainErrorDigestError::SecretWrapper)
    }
}

fn causes_equal(left: &ChainCauseInput, right: &ChainCauseInput) -> bool {
    match (left, right) {
        (ChainCauseInput::MemberSource(_), ChainCauseInput::MemberSource(_)) => true,
        (ChainCauseInput::RefusalDetail(a), ChainCauseInput::RefusalDetail(b)) => a == b,
        (ChainCauseInput::MemberSource(_), ChainCauseInput::RefusalDetail(_))
        | (ChainCauseInput::RefusalDetail(_), ChainCauseInput::MemberSource(_)) => false,
    }
}

#[cfg(any(test, feature = "test-support"))]
fn recovered_inputs_equal(
    left: &[ChainRecoveredSingleUseInput],
    right: &[ChainRecoveredSingleUseInput],
) -> bool {
    left == right
}

#[cfg(not(any(test, feature = "test-support")))]
fn recovered_inputs_equal(
    left: &[ChainRecoveredSingleUseInput],
    right: &[ChainRecoveredSingleUseInput],
) -> bool {
    left.len() == right.len()
        && left.iter().zip(right.iter()).all(|(a, b)| {
            a.input_slot() == b.input_slot() && a.form_descriptor() == b.form_descriptor()
        })
}

impl PartialEq for ChainError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member == other.member
            && self.operation == other.operation
            && self.observation_context == other.observation_context
            && causes_equal(&self.cause, &other.cause)
            && recovered_inputs_equal(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for ChainError {}
