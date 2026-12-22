//! Validated and boundary error constructor payloads, return alias, and uniquely owned thread-safe [`FirstFinderStageError`] for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};

use crate::declaration::FirstFinderBootstrapPhase;

use super::interface_identifiers::{
    FirstFinderFailedCapability, FirstFinderPostEffectDisposition, FirstFinderPreEffectDisposition,
    FirstFinderRecoveryAction, FirstFinderSettledRefusalDisposition, FirstFinderStageDisposition,
};
use super::interface_refusal::{
    FirstFinderSettledRefusalDetail, FirstFinderStageErrorCause,
    FirstFinderStageErrorValidationError, FirstFinderStageMemberSource,
    FirstFinderValueRefusalDetail,
};
use super::interface_unconsumed::FirstFinderStageUnconsumedInputs;

/// Closed validated payload sum for infallible [`FirstFinderStageError::from_validated`] guaranteeing disposition, cause, and recovery compatibility by construction.
pub enum FirstFinderValidatedErrorPayload {
    /// Pre-effect concrete or adapter member source permitting optional unconsumed single-use input recovery.
    PreEffectMemberSource {
        /// Narrowed pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: FirstFinderPreEffectDisposition,
        /// Uniquely owned opaque concrete or adapter member error source.
        source: FirstFinderStageMemberSource,
        /// Optional unconsumed move-only single-use inputs returned by move.
        unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs>,
    },
    /// Post-effect or in-flight concrete or adapter member source forbidding single-use input recovery.
    PostEffectMemberSource {
        /// Narrowed post-effect or in-flight disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: FirstFinderPostEffectDisposition,
        /// Uniquely owned opaque concrete or adapter member error source.
        source: FirstFinderStageMemberSource,
    },
    /// Family-level `ValueRefusal` detail permitting optional unconsumed single-use input recovery.
    ValueRefusalDetail {
        /// Narrowed `ValueRefusal` family-level refusal detail.
        detail: FirstFinderValueRefusalDetail,
        /// Optional unconsumed move-only single-use inputs returned by move.
        unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs>,
    },
    /// Pre-effect durable store live-lease conflict permitting optional unconsumed single-use input recovery (`FF-03`, `FF-07`).
    LiveLeaseConflict {
        /// Narrowed non-`SagaRun` execution idempotency key subject to the live lease conflict.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Authoritative active [`FencingToken`] held by the live lease owner.
        active_fencing_token: FencingToken,
        /// Optional unconsumed move-only single-use inputs returned by move.
        unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs>,
    },
    /// Settled family-level refusal detail (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`) forbidding single-use input recovery.
    SettledRefusalDetail {
        /// Narrowed settled refusal disposition (`ValueRefusal` or `SettledPostEffectFailure`).
        disposition: FirstFinderSettledRefusalDisposition,
        /// Narrowed settled family-level refusal detail.
        detail: FirstFinderSettledRefusalDetail,
    },
}

/// Validated constructor parameters for infallible [`FirstFinderStageError::from_validated`].
pub struct FirstFinderValidatedErrorParams {
    /// Active First Finder bootstrap phase where the error arose.
    pub phase: FirstFinderBootstrapPhase,
    /// Closed `XA-04` failed capability identifier.
    pub failed_capability: FirstFinderFailedCapability,
    /// Closed `XA-04` safe recovery action identifier.
    pub recovery_action: FirstFinderRecoveryAction,
    /// Validated disposition, cause, and recovery payload.
    pub payload: FirstFinderValidatedErrorPayload,
}

/// Boundary constructor parameters for [`FirstFinderStageError::try_new`].
pub struct FirstFinderStageErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: FirstFinderStageDisposition,
    /// Active First Finder bootstrap phase where the error arose.
    pub phase: FirstFinderBootstrapPhase,
    /// Closed `XA-04` failed capability identifier.
    pub failed_capability: FirstFinderFailedCapability,
    /// Closed `XA-04` safe recovery action identifier.
    pub recovery_action: FirstFinderRecoveryAction,
    /// Closed family error cause carrying either an opaque member source or a closed refusal detail.
    pub cause: FirstFinderStageErrorCause,
    /// Optional unconsumed move-only single-use inputs returned by move on permitted pre-effect refusals/failures.
    pub unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs>,
}

/// Two-arm boundary constructor return alias for [`FirstFinderStageError::try_new`].
pub type FirstFinderStageErrorReturn =
    Result<FirstFinderStageError, FirstFinderStageErrorValidationError>;

pub(super) struct FirstFinderStageErrorInner {
    pub(super) disposition: FirstFinderStageDisposition,
    pub(super) phase: FirstFinderBootstrapPhase,
    pub(super) failed_capability: FirstFinderFailedCapability,
    pub(super) recovery_action: FirstFinderRecoveryAction,
    pub(super) cause: FirstFinderStageErrorCause,
    pub(super) unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs>,
}

/// Uniquely owned thread-safe family error for `first-finder-stage-port` carrying opaque member sources or closed refusal details and returning unconsumed single-use inputs by move on pre-effect refusal (`FF-01` to `FF-09`, `CR-05`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: FF-04, FF-08, FF-09, CR-05, XA-04, BRANCH-ERROR-FROM-VALIDATED-MEMBER-SOURCE, BRANCH-ERROR-OPAQUE-MEMBER-SOURCE-RECOVERY, BRANCH-ERROR-SINGLE-USE-MOVE-EXTRACTION, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE
/// // Contract: FirstFinderStageError::from_validated carries an opaque member error unchanged for typed reference downcasting, preserves unconsumed single-use inputs for move extraction, and formats secret-free XA-04 diagnostics.
/// // Arrange: a local synthetic member error and a SingleUseDeploymentId wrapped in FirstFinderStageUnconsumedInputs.
/// // Act: build FirstFinderStageError via from_validated, downcast the opaque source by reference, format Display, and move out unconsumed inputs via into_unconsumed_inputs.
/// // Assert: downcast recovers the exact member error, Display includes capability and safe recovery guidance, and into_unconsumed_inputs returns the allocation by move.
/// use std::fmt::{self, Display, Formatter};
/// use first_finder_stage_port::declaration::FirstFinderBootstrapPhase;
/// use first_finder_stage_port::error::{
///     DeploymentIdAllocationUnconsumedInputs, BoundedRecoveredEncapsulatedKeys,
///     BoundedRecoveredPieceGroupKeys, BoundedRecoveredSignedIntents, FirstFinderFailedCapability,
///     FirstFinderPreEffectDisposition, FirstFinderRecoveryAction, FirstFinderStageCauseKind,
///     FirstFinderStageDisposition, FirstFinderStageError, FirstFinderStageUnconsumedInputs,
///     FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
///     FirstFinderValidatedUnconsumedInputsParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView,
///     SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// struct DemoMemberFailure(u32);
/// impl Display for DemoMemberFailure {
///     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
///         write!(f, "demo_member_failure({})", self.0)
///     }
/// }
/// impl std::error::Error for DemoMemberFailure {}
///
/// // Arrange
/// let allocation = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x3C_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let bundle = FirstFinderStageUnconsumedInputs::from_validated(
///     FirstFinderValidatedUnconsumedInputsParams::DeploymentIdAllocation(Box::new(
///         DeploymentIdAllocationUnconsumedInputs {
///             deployment_id_allocation: allocation,
///             payload_cipher_iv: None,
///             issuance_secret: None,
///             mint_reissue_witness: None,
///             self_grant_wrap_coins: None,
///             piece_group_keys: BoundedRecoveredPieceGroupKeys::empty(),
///             encapsulated_keys: BoundedRecoveredEncapsulatedKeys::empty(),
///             signed_intents: BoundedRecoveredSignedIntents::empty(),
///         },
///     )),
/// );
///
/// // Act
/// let err = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
///     phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
///     failed_capability: FirstFinderFailedCapability::DependencyClosureBootstrap,
///     recovery_action: FirstFinderRecoveryAction::RetryWithFreshInputs,
///     payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
///         disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
///         source: Box::new(DemoMemberFailure(7)),
///         unconsumed_inputs: Some(bundle),
///     },
/// });
/// let downcast = err.downcast_member_source_ref::<DemoMemberFailure>().copied();
/// let rendered = format!("{err}");
/// let recovered = err.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(downcast, Some(DemoMemberFailure(7)));
/// assert!(rendered.contains("pre_effect_failure"));
/// assert!(rendered.contains("dependency_closure_bootstrap"));
/// assert!(rendered.contains(FirstFinderRecoveryAction::RetryWithFreshInputs.guidance_message()));
/// assert!(recovered.is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FirstFinderStageError {
    pub(super) inner: Box<FirstFinderStageErrorInner>,
}
