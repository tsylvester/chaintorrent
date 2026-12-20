//! Public closed dispositions, cause discriminators, single-use item descriptors, constructor parameters, recovery containers, and [`SidecarStageError`] for [`super`].

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct,
};
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, SingleUseDeploymentId};

use crate::declaration::{
    SidecarStageIdentifier, SidecarStageOperationKind, SidecarUnconsumedSingleUseItem,
};

pub use super::interface_refusal::{
    NonRecoverableSidecarRefusalDetail, PreEffectSidecarRefusalDetail, SidecarStageRefusalDetail,
    SidecarStageRefusalDetailNarrowing,
};

/// Uniquely owned thread-safe opaque concrete member error carrying zero `Arc`/`Rc` handles and zero `Box<dyn Any>`.
pub type OpaqueMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Two-arm boundary constructor return type for [`SidecarStageError::try_new`].
pub type SidecarStageErrorTryNewReturn = Result<SidecarStageError, SidecarStageErrorTryNewError>;

/// Closed concrete-independent failure disposition for `sidecar-stage-port` (`CR-06`, `EC-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06, EC-01, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-DISPOSITION-PERMITS-RECOVERY-PRE-EFFECT, BRANCH-DISPOSITION-FORBIDS-RECOVERY-POST-CUSTODY
/// // Contract: SidecarStageDisposition::ALL is strictly ascending, name() yields canonical snake-case spellings, and permits_single_use_recovery / into_narrowing partition pre-effect from post-custody dispositions.
/// // Arrange: SidecarStageDisposition::ALL across all four closed variants.
/// // Act: inspect spellings, permits_single_use_recovery(), and into_narrowing() round-trips.
/// // Assert: ALL is strictly ascending, spellings match canonical names, pre-effect variants permit recovery and widen back identically, and post-custody variants forbid recovery and widen back identically.
/// use sidecar_stage_port::error::{
///     SidecarStageDisposition, SidecarStageDispositionNarrowing,
/// };
///
/// // Arrange
/// let all = SidecarStageDisposition::ALL;
///
/// // Act
/// let names = all.map(SidecarStageDisposition::name);
/// let recovery_flags = all.map(SidecarStageDisposition::permits_single_use_recovery);
/// let widened = all.map(|disposition| match disposition.into_narrowing() {
///     SidecarStageDispositionNarrowing::PreEffect(pre) => pre.into_disposition(),
///     SidecarStageDispositionNarrowing::PostCustody(post) => post.into_disposition(),
/// });
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(recovery_flags, [true, true, false, false]);
/// assert_eq!(widened, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarStageDisposition {
    /// Payload, receipt, or pre-decapsulation validation refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Narrowed pre-effect subset of [`SidecarStageDisposition`] under which unconsumed single-use inputs may be returned by move.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectSidecarDisposition {
    /// Payload, receipt, or pre-decapsulation validation refusal (`"value_refusal"`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering store custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Narrowed post-custody subset of [`SidecarStageDisposition`] under which zero unconsumed single-use inputs remain outside store custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostCustodySidecarDisposition {
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Closed consuming narrowing sum returned by [`SidecarStageDisposition::into_narrowing`] via one exhaustive `match`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarStageDispositionNarrowing {
    /// Narrowed pre-effect disposition admitting move-only single-use input recovery.
    PreEffect(PreEffectSidecarDisposition),
    /// Narrowed post-custody disposition forbidding move-only single-use input recovery.
    PostCustody(PostCustodySidecarDisposition),
}

/// Closed discriminator distinguishing opaque concrete member sources from closed family-level refusal details.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarStageCauseKind {
    /// Cause carries an opaque uniquely owned concrete member error (`"member_source"`).
    MemberSource,
    /// Cause carries a closed [`SidecarStageRefusalDetail`] (`"refusal_detail"`).
    RefusalDetail,
}

/// Closed identifier classifying family-level refusal details that forbid unconsumed single-use wrappers even under pre-effect dispositions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonRecoverableSidecarRefusalKind {
    /// Replayed data-only settled failure outcome (`"replayed_failure"`).
    ReplayedFailure,
    /// Already-claimed single-use settled output (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
}

/// Closed secret-free descriptor projection of [`SidecarUnconsumedSingleUseItem`] without reading or comparing secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarUnconsumedItemDescriptor {
    /// Closed form descriptor of an unconsumed [`SingleUseEncapsulatedKeyProduct`].
    EncapsulatedKey(EncapsulatedKeyFormDescriptor),
    /// Closed form descriptor of an unconsumed [`SingleUsePieceGroupKeyProduct`].
    PieceGroupKey(PieceGroupKeyFormDescriptor),
    /// Closed form descriptor of an unconsumed [`SingleUseDeploymentId`].
    DeploymentIdentity(DeploymentIdFormDescriptor),
    /// Closed form descriptor of an unconsumed capsule-coin [`SingleUseWrapper`].
    CapsuleCoins(SingleUseFormDescriptor),
}

/// Move-only closed two-arm family error cause carrying either an opaque concrete member error or a [`SidecarStageRefusalDetail`].
#[derive(Debug)]
pub enum SidecarStageCause {
    /// Uniquely owned thread-safe opaque concrete member error.
    MemberSource(OpaqueMemberError),
    /// Closed family-level refusal detail with zero live member error source.
    RefusalDetail(SidecarStageRefusalDetail),
}

/// Move-only boundary constructor parameters for [`SidecarStageError::try_new`].
pub struct SidecarStageErrorConstructorParams {
    /// Concrete-independent [`SidecarStageDisposition`].
    pub disposition: SidecarStageDisposition,
    /// Optional closed [`SidecarStageOperationKind`] active when the failure arose.
    pub operation: Option<SidecarStageOperationKind>,
    /// Optional closed [`SidecarStageIdentifier`] naming the member involved.
    pub member_identifier: Option<SidecarStageIdentifier>,
    /// Closed two-arm [`SidecarStageCause`].
    pub cause: SidecarStageCause,
    /// Unconsumed move-only single-use inputs returned in caller slot-submission order.
    pub unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>,
}

/// Move-only validation error returned by [`SidecarStageError::try_new`] preserving rejected unconsumed single-use inputs by move without dropping or exposing them.
pub enum SidecarStageErrorTryNewError {
    /// Unconsumed single-use inputs were attached to a post-custody disposition.
    DisallowedForPostCustodyDisposition {
        /// Post-custody disposition rejecting unconsumed single-use input attachment.
        disposition: PostCustodySidecarDisposition,
        /// Rejected unconsumed single-use wrappers returned by move.
        unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>,
    },
    /// Unconsumed single-use inputs were attached to a replayed failure or already-claimed single-use output refusal.
    ForbiddenOnReplayOrClaimedOutput {
        /// Closed non-recoverable refusal kind forbidding unconsumed single-use input attachment.
        refusal_kind: NonRecoverableSidecarRefusalKind,
        /// Rejected unconsumed single-use wrappers returned by move.
        unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>,
    },
}

/// Move-only constructor parameters for infallible [`SidecarStageError::from_pre_effect_member_source`].
pub struct PreEffectMemberSourceErrorParams {
    /// Narrowed pre-effect disposition admitting move-only single-use recovery.
    pub disposition: PreEffectSidecarDisposition,
    /// Optional closed [`SidecarStageOperationKind`] active when the failure arose.
    pub operation: Option<SidecarStageOperationKind>,
    /// Optional closed [`SidecarStageIdentifier`] naming the member raising `source`.
    pub member_identifier: Option<SidecarStageIdentifier>,
    /// Uniquely owned thread-safe opaque concrete member error.
    pub source: OpaqueMemberError,
    /// Unconsumed move-only single-use inputs returned in caller slot-submission order.
    pub unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>,
}

/// Move-only constructor parameters for infallible [`SidecarStageError::from_post_custody_member_source`].
#[derive(Debug)]
pub struct PostCustodyMemberSourceErrorParams {
    /// Narrowed post-custody disposition forbidding unconsumed single-use recovery.
    pub disposition: PostCustodySidecarDisposition,
    /// Optional closed [`SidecarStageOperationKind`] active when the failure arose.
    pub operation: Option<SidecarStageOperationKind>,
    /// Optional closed [`SidecarStageIdentifier`] naming the member raising `source`.
    pub member_identifier: Option<SidecarStageIdentifier>,
    /// Uniquely owned thread-safe opaque concrete member error.
    pub source: OpaqueMemberError,
}

/// Move-only constructor parameters for infallible [`SidecarStageError::from_pre_effect_refusal`].
pub struct PreEffectRefusalErrorParams {
    /// Narrowed pre-effect disposition admitting move-only single-use recovery.
    pub disposition: PreEffectSidecarDisposition,
    /// Optional closed [`SidecarStageOperationKind`] active when the refusal arose.
    pub operation: Option<SidecarStageOperationKind>,
    /// Optional closed [`SidecarStageIdentifier`] naming the member involved.
    pub member_identifier: Option<SidecarStageIdentifier>,
    /// Narrowed pre-effect-recoverable family-level refusal detail.
    pub detail: PreEffectSidecarRefusalDetail,
    /// Unconsumed move-only single-use inputs returned in caller slot-submission order.
    pub unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>,
}

/// Cloneable constructor parameters for infallible [`SidecarStageError::from_refusal_without_recovery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusalWithoutRecoveryErrorParams {
    /// Concrete-independent [`SidecarStageDisposition`].
    pub disposition: SidecarStageDisposition,
    /// Optional closed [`SidecarStageOperationKind`] active when the refusal arose.
    pub operation: Option<SidecarStageOperationKind>,
    /// Optional closed [`SidecarStageIdentifier`] naming the member involved.
    pub member_identifier: Option<SidecarStageIdentifier>,
    /// Closed family-level refusal detail carrying zero unconsumed single-use inputs.
    pub detail: SidecarStageRefusalDetail,
}

/// Move-only partitioned container of recovered single-use wrappers returned by [`SidecarStageError::into_recovered_keys`].
pub struct SidecarRecoveredSingleUseInputs {
    /// Recovered unconsumed single-use symmetric piece-group keys in slot-submission order.
    pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
    /// Recovered unconsumed single-use encapsulated keys in slot-submission order.
    pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
    /// Recovered unconsumed single-use deployment identities in slot-submission order.
    pub deployment_identities: Vec<SingleUseDeploymentId>,
    /// Recovered unconsumed single-use capsule-coin entropy wrappers in slot-submission order.
    pub capsule_coins: Vec<SingleUseWrapper>,
}

/// Move-only owned decomposition returned by [`SidecarStageError::into_parts`].
pub struct SidecarStageErrorParts {
    /// Concrete-independent [`SidecarStageDisposition`].
    pub disposition: SidecarStageDisposition,
    /// Optional closed [`SidecarStageOperationKind`] active when the failure arose.
    pub operation: Option<SidecarStageOperationKind>,
    /// Optional closed [`SidecarStageIdentifier`] naming the member involved.
    pub member_identifier: Option<SidecarStageIdentifier>,
    /// Closed two-arm [`SidecarStageCause`].
    pub cause: SidecarStageCause,
    /// Unconsumed move-only single-use inputs preserved in caller slot-submission order.
    pub unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>,
}

/// Uniquely owned move-only thread-safe secret-safe family error for `sidecar-stage-port` (`CR-06`, `EC-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06, EC-01, BRANCH-ERROR-CONSTRUCT-ADMITTED, BRANCH-ERROR-INSPECTION-AND-METADATA, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISS, BRANCH-ERROR-RECOVER-SINGLE-USE-INPUTS, BRANCH-ERROR-OUTER-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS
/// // Contract: SidecarStageError preserves opaque member sources for typed reference downcasting, compares outer metadata without inspecting opaque payloads, renders secret-free diagnostics, and returns unconsumed single-use wrappers by move.
/// // Arrange: a concrete member error value, a matching outer error carrying a different opaque source payload, and an unconsumed single-use capsule-coin wrapper carrying an ASCII secret marker.
/// // Act: construct both errors via from_pre_effect_member_source, compare outer equality, inspect stage metadata and unconsumed item descriptors, downcast by reference for matching and non-matching types, format Debug/Display, and consume into_recovered_keys().
/// // Assert: outer equality and stage metadata/descriptor projections hold, downcast recovers the exact concrete error and returns None for unrelated types, Debug/Display omit the secret marker, and into_recovered_keys recovers the capsule-coin wrapper intact.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use sidecar_stage_port::declaration::{
///     SidecarStageIdentifier, SidecarStageOperationKind, SidecarUnconsumedSingleUseItem,
/// };
/// use sidecar_stage_port::error::{
///     PreEffectMemberSourceErrorParams, PreEffectSidecarDisposition, SidecarStageCauseKind,
///     SidecarStageDisposition, SidecarStageError, SidecarUnconsumedItemDescriptor,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ConcreteWrapError(u16);
/// impl std::fmt::Display for ConcreteWrapError {
///     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         write!(f, "concrete_wrap_error({})", self.0)
///     }
/// }
/// impl std::error::Error for ConcreteWrapError {}
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct UnrelatedMemberError;
/// impl std::fmt::Display for UnrelatedMemberError {
///     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         f.write_str("unrelated_member_error")
///     }
/// }
/// impl std::error::Error for UnrelatedMemberError {}
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 16,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: b"SECRET_COIN_MARK".to_vec(),
/// })?;
/// let first_coin = SidecarUnconsumedSingleUseItem::CapsuleCoins(SingleUseWrapper::try_new(
///     SingleUseWrapperConstructorParams {
///         form_descriptor: single_use_form,
///         material: SingleUseMaterial::Secret(secret.clone()),
///     },
/// )?);
/// let second_coin = SidecarUnconsumedSingleUseItem::CapsuleCoins(SingleUseWrapper::try_new(
///     SingleUseWrapperConstructorParams {
///         form_descriptor: single_use_form,
///         material: SingleUseMaterial::Secret(secret),
///     },
/// )?);
///
/// // Act
/// let error = SidecarStageError::from_pre_effect_member_source(
///     PreEffectMemberSourceErrorParams {
///         disposition: PreEffectSidecarDisposition::PreEffectFailure,
///         operation: Some(SidecarStageOperationKind::WrapPieceGroupKey),
///         member_identifier: Some(SidecarStageIdentifier::SidecarStage),
///         source: Box::new(ConcreteWrapError(42)),
///         unconsumed_single_use_inputs: vec![first_coin],
///     },
/// );
/// let equivalent_outer = SidecarStageError::from_pre_effect_member_source(
///     PreEffectMemberSourceErrorParams {
///         disposition: PreEffectSidecarDisposition::PreEffectFailure,
///         operation: Some(SidecarStageOperationKind::WrapPieceGroupKey),
///         member_identifier: Some(SidecarStageIdentifier::SidecarStage),
///         source: Box::new(ConcreteWrapError(99)),
///         unconsumed_single_use_inputs: vec![second_coin],
///     },
/// );
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let matched_downcast = error.downcast_member_source::<ConcreteWrapError>();
/// let missed_downcast = error.downcast_member_source::<UnrelatedMemberError>();
/// let descriptors = error.unconsumed_single_use_descriptors();
///
/// // Assert
/// assert_eq!(error, equivalent_outer);
/// assert_eq!(error.disposition(), SidecarStageDisposition::PreEffectFailure);
/// assert_eq!(error.operation(), Some(SidecarStageOperationKind::WrapPieceGroupKey));
/// assert_eq!(error.member_identifier(), Some(SidecarStageIdentifier::SidecarStage));
/// assert_eq!(error.cause_kind(), SidecarStageCauseKind::MemberSource);
/// assert_eq!(matched_downcast, Some(&ConcreteWrapError(42)));
/// assert_eq!(missed_downcast, None);
/// assert_eq!(
///     descriptors,
///     vec![SidecarUnconsumedItemDescriptor::CapsuleCoins(single_use_form)]
/// );
/// assert!(!debug_text.contains("SECRET_COIN_MARK"));
/// assert!(!display_text.contains("SECRET_COIN_MARK"));
///
/// let recovered = error.into_recovered_keys();
/// assert!(!recovered.is_empty());
/// assert_eq!(recovered.total_count(), 1);
/// assert_eq!(recovered.capsule_coins.len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SidecarStageError {
    pub(super) disposition: SidecarStageDisposition,
    pub(super) operation: Option<SidecarStageOperationKind>,
    pub(super) member_identifier: Option<SidecarStageIdentifier>,
    pub(super) cause: SidecarStageCause,
    pub(super) unconsumed_single_use_inputs: Vec<SidecarUnconsumedSingleUseItem>,
}
