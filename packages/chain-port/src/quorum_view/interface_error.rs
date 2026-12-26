//! Error payload structs, boxed thread-safe error enums, and internal return, future, and test-fixture helper types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use clock_port::acceptance::ClockCompositionRefusal;
#[cfg(test)]
use clock_port::call::CallClockDeps;
#[cfg(test)]
use clock_port::declaration::ClockStagePlanParams;
use clock_port::declaration::{ClockDeclarationError, ClockOperationKind};
use clock_port::error::ClockError;
use protocol_products::deployment_identity::{DeploymentIdentityError, EntitlementId};

use crate::acceptance::ChainCompositionRefusal;
use crate::declaration::ChainOperation;
use crate::error::{ChainError, ChainErrorInvariantViolation};
use crate::ledger_views::{
    ChainIdentifier, ChainLedgerViewError, SettlementReference, VerifiedChainProofBundle,
};

#[cfg(any(test, feature = "test-support"))]
use super::interface::QuorumVerifiedOutput;
use super::interface::QuorumViewDomain;
#[cfg(test)]
use super::interface::{ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewPayload};

/// Composite secret-free diagnostic payload emitted when sampled wall-clock time regresses behind the agreed reference timestamp (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BackwardClockRegressionDetail {
    /// Target chain member.
    pub chain: ChainIdentifier,
    /// Target `IChainPort` operation.
    pub operation: ChainOperation,
    /// Agreed settlement reference whose block timestamp lay ahead of sampled wall-clock time.
    pub reference: SettlementReference,
    /// Reference block timestamp scaled to Unix milliseconds.
    pub reference_unix_millis: u64,
    /// Regressed wall-clock Unix timestamp in milliseconds reported by `clock_port`.
    pub evaluated_unix_millis: u64,
    /// Backward clock skew magnitude in milliseconds (`reference_unix_millis - evaluated_unix_millis`).
    pub backward_skew_millis: u64,
}

/// Composite secret-free diagnostic payload emitted when an `Authorized` `BS36` evaluation's `P15`-clamped `valid_until_unix_seconds` has already terminated at sampled wall-clock time (`BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LicenseWindowClampedExpiredDetail {
    /// Target chain member.
    pub chain: ChainIdentifier,
    /// Target `IChainPort` operation.
    pub operation: ChainOperation,
    /// Agreed settlement reference whose `τ_soft` freshness window had not yet elapsed.
    pub reference: SettlementReference,
    /// Entitlement identifier whose `TimeLimited` or `Subscription` license window expired.
    pub entitlement_id: EntitlementId,
    /// Clamped license expiry timestamp in Unix seconds.
    pub valid_until_unix_seconds: u64,
    /// Observed wall-clock Unix timestamp in milliseconds exceeding `valid_until_unix_seconds * 1_000`.
    pub evaluated_unix_millis: u64,
}

/// Secret-free, uniquely owned (`Send + Sync + 'static`, `size_of::<Self>() < 128` B) boundary validation and pre-fanout composition refusal for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuorumViewValidationError {
    /// Boundary text matched no canonical spelling in `domain` (omits raw untrusted text).
    UnknownIdentifierName {
        /// Closed identifier domain that refused the candidate spelling.
        domain: QuorumViewDomain,
    },
    /// Boundary `u8` wire code was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnrecognizedWireCode {
        /// Closed identifier domain that refused `wire_code`.
        domain: QuorumViewDomain,
        /// Rejected wire code.
        wire_code: u8,
    },
    /// Pre-fold `ReadServiceDeclaration` or single-endpoint borrow-only `EstimateFeeAndResources` was presented as a quorum query.
    DisallowedNonQuorumOperation {
        /// Refused non-quorum `ChainOperation`.
        operation: ChainOperation,
    },
    /// Stage plan `operation()`, `input_forms.operation()`, and `query.operation()` did not all agree.
    OperationMismatch {
        /// Operation fixed by `params.plan_params`.
        plan_operation: ChainOperation,
        /// Operation fixed by `params.input_forms`.
        forms_operation: ChainOperation,
        /// Operation fixed by `payload.query`.
        query_operation: ChainOperation,
    },
    /// Stage plan, observation context, pinned reference, or query payload disagreed with `params.chain_identifier`.
    ChainIdentityMismatch {
        /// Expected chain member identifier.
        expected_chain: ChainIdentifier,
        /// Conflicting actual chain member identifier.
        actual_chain: ChainIdentifier,
    },
    /// `payload.observation_context.stage_idempotency_key()` was `None`.
    MissingStageIdempotencyKey,
    /// `payload.observation_context.stage_idempotency_key()` carried top-level `IdempotencyScopeKind::SagaRun`.
    DisallowedSagaRunScope,
    /// `params.tau_soft_seconds` lay outside `1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`.
    TauSoftWindowOutOfBounds {
        /// Rejected `τ_soft` value in seconds.
        supplied_seconds: u32,
        /// Inclusive upper bound (`MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`).
        max_seconds: u32,
    },
    /// `params.clock_plan_params.requested_form` was not `ClockRequestForm::FreshnessWindowCheck`.
    ClockPlanRequiresFreshnessCheck {
        /// Refused actual `ClockOperationKind`.
        actual_operation: ClockOperationKind,
    },
    /// `clock_bounds.effective_window_millis()` lay outside `MILLIS_PER_SECOND..=expected_max_window_millis` or was not a whole-second multiple.
    ClockFreshnessWindowIncompatible {
        /// Effective millisecond freshness window carried by `clock_plan_params`.
        clock_window_millis: u64,
        /// Inclusive maximum millisecond ceiling derived from `params.tau_soft_seconds`.
        expected_max_window_millis: u64,
    },
    /// Checked second-to-millisecond or millisecond-to-second timestamp conversion overflowed `u64`.
    TimestampConversionOverflow,
    /// `Chain_PQ` state, authorization, or archive view omitted its required `< 4 KiB` `ChainPqProofCompanion`.
    MissingChainPqProofCompanion {
        /// Primary `Chain_PQ` quorum operation missing its proof companion.
        operation: ChainOperation,
    },
    /// `ChainPqProofCompanion` was supplied on `Base` or on a query kind that does not take a proof companion.
    UnexpectedBaseProofCompanion {
        /// Primary quorum operation that refused the unexpected companion.
        operation: ChainOperation,
    },
    /// `ChainPqProofCompanion` violated chain, operation, query-count, or topic-filter invariants.
    InvalidProofCompanion {
        /// Primary `Chain_PQ` quorum operation owning the invalid companion.
        operation: ChainOperation,
    },
    /// Principal receipt decoding inside `ChainPqProofCompanion` failed, surfaced intact.
    DeploymentIdentity(Box<DeploymentIdentityError>),
    /// Pre-fanout `accept_chain` or uniform-TLS-profile verification failed, surfaced intact.
    ChainAcceptance(Box<ChainCompositionRefusal>),
    /// Pre-fanout `accept_clock_forms` verification failed, surfaced intact.
    ClockAcceptance(Box<ClockCompositionRefusal>),
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, `size_of::<Self>() < 128` B) secret-free error returned by [`super::read_quorum_view`] (`XA-06`, `BS36`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BS36, BRANCH-VALIDATION-AND-QUORUM-ERROR-DIAGNOSTICS
/// // Contract: QuorumViewError maps validation, chain, clock, regression, and license-expiry errors to actionable ChainSafeRecoveryAction guidance, formats secret-free diagnostics, and preserves std::error::Error::source.
/// // Arrange: a Validation(MissingStageIdempotencyKey) QuorumViewError.
/// // Act: inspect recovery_action(), Display text, and std::error::Error::source.
/// // Assert: recovery_action is InspectPlanAndAdapterSelection, Display contains canonical spellings, and source() downcasts to QuorumViewValidationError::MissingStageIdempotencyKey.
/// use std::error::Error;
/// use chain_port::error::ChainSafeRecoveryAction;
/// use chain_port::quorum_view::{QuorumViewError, QuorumViewValidationError};
///
/// // Arrange
/// let error = QuorumViewError::Validation(Box::new(
///     QuorumViewValidationError::MissingStageIdempotencyKey,
/// ));
///
/// // Act
/// let action = error.recovery_action();
/// let rendered = error.to_string();
/// let source = error
///     .source()
///     .and_then(|src| src.downcast_ref::<QuorumViewValidationError>());
///
/// // Assert
/// assert_eq!(action, ChainSafeRecoveryAction::InspectPlanAndAdapterSelection);
/// assert!(!rendered.is_empty());
/// assert_eq!(source, Some(&QuorumViewValidationError::MissingStageIdempotencyKey));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum QuorumViewError {
    /// Pre-fanout validation, proof-companion, or composition acceptance refusal.
    Validation(Box<QuorumViewValidationError>),
    /// Post-admission `chain-port` error (including `2`-of-`3` `ChainQuorumRefusal` and opaque member sources).
    Chain(Box<ChainError>),
    /// `chain-port/ledger_views` validation error (such as invalid `AttemptContext` or batch request).
    LedgerViews(Box<ChainLedgerViewError>),
    /// Closed `chain-port/error` constructor invariant violation.
    ChainInvariant(ChainErrorInvariantViolation),
    /// `clock-port` family error preserving `ClockDisposition` and `ClockError::downcast_member_source`.
    Clock(Box<ClockError>),
    /// `clock-port/declaration` product encoding, receipt-decode, or deadline-computation error.
    ClockDeclaration(Box<ClockDeclarationError>),
    /// `boundary-wrappers/idempotency_primitives` child-key derivation error.
    IdempotencyPrimitives(IdempotencyPrimitiveError),
    /// Wall-clock time sampled by `clock_port` regressed behind the agreed settlement reference timestamp (`XA-06`).
    BackwardClockRegression(Box<BackwardClockRegressionDetail>),
    /// `BS36` `P15`-clamped `valid_until_unix_seconds` expired at sampled wall-clock time (`BS36`).
    LicenseWindowClampedExpired(Box<LicenseWindowClampedExpiredDetail>),
}

pub(super) type InternalQuorumResult<T> = Result<T, QuorumViewError>;

pub(super) type BoxedSendFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(super) type BoxedSendFutureVec<'a, T> = Vec<BoxedSendFuture<'a, T>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InvalidPqProofTargetSummary {
    pub(super) target_is_receipts: bool,
    pub(super) proof_byte_length: usize,
}

pub(super) type ValidateChainPqProofOutputReturn =
    Result<VerifiedChainProofBundle, InvalidPqProofTargetSummary>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ExtractedReorgReplacement {
    pub(super) replacement_reference: Option<SettlementReference>,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) struct MockQueryOutputAndProofs {
    pub(super) verified_output: QuorumVerifiedOutput,
    pub(super) verified_chain_pq_proofs: Option<VerifiedChainProofBundle>,
}

#[cfg(test)]
pub(super) struct BuiltClockTestDeps {
    pub(super) clock_deps: CallClockDeps,
    pub(super) substitute: clock_port::port_substitute::ClockPortSubstitute,
    pub(super) clock_plan_params: ClockStagePlanParams,
}

#[cfg(test)]
pub(super) struct BuiltQuorumTestDeps {
    pub(super) deps: ReadQuorumViewDeps,
    pub(super) substitute: clock_port::port_substitute::ClockPortSubstitute,
    pub(super) clock_plan_params: ClockStagePlanParams,
}

#[cfg(test)]
pub(super) struct BuiltQuorumCallPair {
    pub(super) params: ReadQuorumViewParams,
    pub(super) payload: ReadQuorumViewPayload,
}
