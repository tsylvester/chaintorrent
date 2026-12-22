//! Public concrete-independent failure dispositions, recovery actions, refusal details, opaque member-source aliases, constructor parameter records, and uniquely owned [`IdentityError`] for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityIdentifier, IdentityOperationKind,
    IdentitySlotIdentifier, IdentitySlotRelation,
};

/// Closed concrete-independent failure disposition shared across all `identity-port` members.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-DISPOSITION-SPELLING, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-REFUSES-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-NARROW-RECOVERABLE, BRANCH-DISPOSITION-NARROW-SETTLED-OR-AMBIGUOUS, BRANCH-NARROWED-DISPOSITION-WIDENING-AND-SPELLING
/// // Contract: IdentityDisposition::ALL is strictly ascending in Ord order, maps to canonical snake-case names, classifies single-use recovery eligibility, and narrows/widens losslessly across recoverable and non-recoverable subsets.
/// // Arrange: iterate IdentityDisposition::ALL alongside narrowed disposition subsets.
/// // Act: inspect Ord order over ALL, name(), admits_single_use_recovery(), into_narrowing(), and narrowed into_disposition()/name().
/// // Assert: ALL is strictly ascending under Ord, every variant's spelling and recovery flag match, ValueRefusal and AmbiguousInFlightFailure narrow onto their arms, one replayed disposition widens, and one non-recoverable spelling matches.
/// use identity_port::error::{
///     IdentityDisposition, IdentityDispositionNarrowing, IdentityNonRecoverableDisposition,
///     IdentityRecoverableDisposition, IdentityReplayedFailureDisposition,
/// };
///
/// // Arrange
/// let all = IdentityDisposition::ALL;
///
/// // Act
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let names: Vec<&str> = all.iter().map(|d| d.name()).collect();
/// let recoverable_flags: Vec<bool> = all.iter().map(|d| d.admits_single_use_recovery()).collect();
/// let narrowed_value = IdentityDisposition::ValueRefusal.into_narrowing();
/// let narrowed_ambiguous = IdentityDisposition::AmbiguousInFlightFailure.into_narrowing();
///
/// // Assert
/// assert!(strictly_ascending);
/// assert_eq!(
///     names,
///     vec![
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(recoverable_flags, vec![true, true, false, false]);
/// assert_eq!(
///     narrowed_value,
///     IdentityDispositionNarrowing::Recoverable(IdentityRecoverableDisposition::ValueRefusal)
/// );
/// assert_eq!(
///     narrowed_ambiguous,
///     IdentityDispositionNarrowing::SettledOrAmbiguous(
///         IdentityNonRecoverableDisposition::AmbiguousInFlight
///     )
/// );
/// assert_eq!(
///     IdentityReplayedFailureDisposition::SettledPostEffectFailure.into_disposition(),
///     IdentityDisposition::SettledPostEffectFailure
/// );
/// assert_eq!(
///     IdentityNonRecoverableDisposition::SettledPostEffect.name(),
///     "settled_post_effect_failure"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityDisposition {
    /// Payload, declaration, or service refusal with zero irreversible effect performed.
    ValueRefusal,
    /// Failure before any irreversible effect entered in-flight store custody.
    PreEffectFailure,
    /// Observed failure after an effect settled.
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled.
    AmbiguousInFlightFailure,
}

/// Narrowed closed disposition subset admitting move-recovery of unconsumed [`SingleUseWrapper`] inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityRecoverableDisposition {
    /// Narrowed equivalent of [`IdentityDisposition::ValueRefusal`].
    ValueRefusal,
    /// Narrowed equivalent of [`IdentityDisposition::PreEffectFailure`].
    PreEffectFailure,
}

/// Narrowed closed disposition subset representing settled or ambiguous failures carrying zero unconsumed single-use inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityNonRecoverableDisposition {
    /// Narrowed equivalent of [`IdentityDisposition::SettledPostEffectFailure`].
    SettledPostEffect,
    /// Narrowed equivalent of [`IdentityDisposition::AmbiguousInFlightFailure`].
    AmbiguousInFlight,
}

/// Narrowed closed disposition subset compatible with replaying a settled [`ObservedSettlementOutcome`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityReplayedFailureDisposition {
    /// Narrowed equivalent of [`IdentityDisposition::ValueRefusal`].
    ValueRefusal,
    /// Narrowed equivalent of [`IdentityDisposition::SettledPostEffectFailure`].
    SettledPostEffectFailure,
}

/// Exhaustive partition returned by [`IdentityDisposition::into_narrowing`] with zero runtime re-checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityDispositionNarrowing {
    /// Disposition admitting move-recovery of unconsumed [`SingleUseWrapper`] inputs.
    Recoverable(IdentityRecoverableDisposition),
    /// Settled or ambiguous disposition forbidding unconsumed single-use attachment.
    SettledOrAmbiguous(IdentityNonRecoverableDisposition),
}

/// Closed set of secret-free, bypass-free capability recovery actions for `XA-04` diagnostics.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-RECOVERY-ACTION-SPELLING, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// // Contract: Every IdentityRecoveryAction exposes a distinct canonical snake-case name and non-empty secret-free XA-04 remediation guidance.
/// // Arrange: all 8 variants from IdentityRecoveryAction::ALL.
/// // Act: read name() and guidance() across every variant.
/// // Assert: all 8 spellings are unique, every guidance string is non-empty, and key-separation and escrow actions carry expected names.
/// use std::collections::BTreeSet;
/// use identity_port::error::IdentityRecoveryAction;
///
/// // Arrange
/// let actions = IdentityRecoveryAction::ALL;
///
/// // Act
/// let names: BTreeSet<&str> = actions.iter().map(|a| a.name()).collect();
/// let guidances: Vec<&str> = actions.iter().map(|a| a.guidance()).collect();
///
/// // Assert
/// assert_eq!(names.len(), 8);
/// assert!(guidances.iter().all(|text| !text.is_empty()));
/// assert_eq!(
///     IdentityRecoveryAction::SeparateCapabilityLayerKeys.name(),
///     "separate_capability_layer_keys"
/// );
/// assert_eq!(
///     IdentityRecoveryAction::RecordZeroMaintainerEscrow.name(),
///     "record_zero_maintainer_escrow"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityRecoveryAction {
    /// Select an admitted `identity-port` member identifier in call dependencies.
    SelectAdmittedIdentityMember,
    /// Provide inputs conforming to the accepted slot form descriptor.
    ProvideAcceptedSlotForm,
    /// Separate signing, post-quantum anchor, and recipient envelope keys across `IW-01` capability layers.
    SeparateCapabilityLayerKeys,
    /// Supply valid `W3C CID v1.0` `RFC 9964` `AKP` (`priv` omitted) and `ChainTorrentModuleLweEnvelopeKey2026` DID anchor and key commitments.
    SupplyValidDidAnchorCommitments,
    /// Supply explicit publisher authority binding proof under `PC-01`.
    ProveExplicitPublisherAuthority,
    /// Record zero-maintainer escrow commitment or append-only dead-root replacement under `PC-02`.
    RecordZeroMaintainerEscrow,
    /// Retry with a fresh stage idempotency key after inspecting the settled outcome or conflict.
    RetryWithFreshIdempotencyKey,
    /// Inspect the concrete member error diagnostic via opaque-source recovery.
    InspectMemberDiagnostic,
}

/// Closed family-level refusal detail carrying zero concrete member variants and zero raw secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE, BRANCH-REFUSAL-DETAIL-NARROW-REPLAYED-FAILURE, BRANCH-RECOVERABLE-REFUSAL-WIDEN, BRANCH-REFUSAL-DETAIL-DISPLAY
/// // Contract: IdentityRefusalDetail partitions recoverable refusal details from ReplayedFailure outcomes, widens recoverable details losslessly, and formats secret-free canonical Display text.
/// // Arrange: one SlotRelationRefusal detail and one ReplayedFailure detail built from ObservedSettlementOutcome.
/// // Act: call into_narrowing(), widen the recoverable arm via into_refusal_detail(), and render Display text.
/// // Assert: SlotRelationRefusal round-trips identically through narrowing and widening, ReplayedFailure isolates ObservedSettlementOutcome, and Display contains canonical spellings.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, IdempotencyPrimitiveError, ObservedServiceSettlement,
///     ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
///     ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
///     SettlementOutcomeRecordVersion,
/// };
/// use identity_port::declaration::IdentitySlotRelation;
/// use identity_port::error::{
///     IdentityRecoverableRefusalDetail, IdentityRefusalDetail, IdentityRefusalDetailNarrowing,
/// };
///
/// // Arrange
/// let relation_detail = IdentityRefusalDetail::SlotRelationRefusal {
///     violated_relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
/// };
/// let observation = ObservedServiceSettlement::try_new(
///     ObservedServiceSettlementConstructorParams {
///         fact_kind: ObservedSettlementFactKind::NoEffectObserved,
///         observed_at_unix_millis: 1_700_000_001_000,
///         observed_fact_bytes: b"no-effect".to_vec(),
///     },
/// )?;
/// let outcome = ObservedSettlementOutcome::try_new(
///     ObservedSettlementOutcomeConstructorParams {
///         record_version: SettlementOutcomeRecordVersion::V1,
///         fencing_token: FencingToken::initial(),
///         settled_at_unix_millis: 1_700_000_002_000,
///         observation,
///     },
/// )?;
/// let replayed_detail = IdentityRefusalDetail::ReplayedFailure {
///     outcome: outcome.clone(),
/// };
///
/// // Act
/// let relation_text = relation_detail.to_string();
/// let replayed_text = replayed_detail.to_string();
/// let narrowed_relation = relation_detail.clone().into_narrowing();
/// let narrowed_replayed = replayed_detail.into_narrowing();
///
/// // Assert
/// assert!(relation_text.contains("distinct_capability_layers_bound"));
/// assert!(replayed_text.contains("no_effect_observed"));
/// assert_eq!(
///     narrowed_relation,
///     IdentityRefusalDetailNarrowing::Recoverable(
///         IdentityRecoverableRefusalDetail::SlotRelationRefusal {
///             violated_relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
///         }
///     )
/// );
/// assert_eq!(
///     IdentityRecoverableRefusalDetail::SlotRelationRefusal {
///         violated_relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
///     }
///     .into_refusal_detail(),
///     relation_detail
/// );
/// assert_eq!(
///     narrowed_replayed,
///     IdentityRefusalDetailNarrowing::ReplayedFailure(outcome)
/// );
/// Ok::<(), IdempotencyPrimitiveError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRefusalDetail {
    /// Received product form descriptor failed pre-decode acceptance on `expected_slot`.
    ReceiptFormRefusal {
        /// Typed closed slot identifier whose received form failed acceptance.
        expected_slot: IdentitySlotIdentifier,
    },
    /// Requested `identity-port` member identifier was absent from call dependencies.
    UnselectedIdentifier {
        /// Typed closed member identifier that was not selected.
        identifier: IdentityIdentifier,
    },
    /// Replayed settled failure carrying data-only [`ObservedSettlementOutcome`] metadata.
    ReplayedFailure {
        /// Settled data-only service observation outcome from [`boundary_wrappers::idempotency_primitives`].
        outcome: ObservedSettlementOutcome,
    },
    /// Active lease conflict prevented execution under the presented idempotency key.
    LiveLeaseConflict,
    /// Presented idempotency key conflicted with a previously recorded input fingerprint.
    KeyPayloadMismatch,
    /// Single-use output slot was already claimed and erased.
    AlreadyClaimedSingleUseOutput,
    /// Runtime cross-slot invariant violation across `IW-01`, `IW-03`, `PC-01`, `PC-02`, or `S42`.
    SlotRelationRefusal {
        /// Typed closed cross-slot relation violated at runtime.
        violated_relation: IdentitySlotRelation,
    },
    /// Declaration, product encoding, or receipt-decoder refusal from [`crate::declaration`].
    Declaration(IdentityDeclarationError),
}

/// Narrowed closed refusal-detail subset excluding [`IdentityRefusalDetail::ReplayedFailure`] so replayed failures never enter single-use recovery constructors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRecoverableRefusalDetail {
    /// Received product form descriptor failed pre-decode acceptance on `expected_slot`.
    ReceiptFormRefusal {
        /// Typed closed slot identifier whose received form failed acceptance.
        expected_slot: IdentitySlotIdentifier,
    },
    /// Requested `identity-port` member identifier was absent from call dependencies.
    UnselectedIdentifier {
        /// Typed closed member identifier that was not selected.
        identifier: IdentityIdentifier,
    },
    /// Active lease conflict prevented execution under the presented idempotency key.
    LiveLeaseConflict,
    /// Presented idempotency key conflicted with a previously recorded input fingerprint.
    KeyPayloadMismatch,
    /// Single-use output slot was already claimed and erased.
    AlreadyClaimedSingleUseOutput,
    /// Runtime cross-slot invariant violation across `IW-01`, `IW-03`, `PC-01`, `PC-02`, or `S42`.
    SlotRelationRefusal {
        /// Typed closed cross-slot relation violated at runtime.
        violated_relation: IdentitySlotRelation,
    },
    /// Declaration, product encoding, or receipt-decoder refusal from [`crate::declaration`].
    Declaration(IdentityDeclarationError),
}

/// Exhaustive partition returned by [`IdentityRefusalDetail::into_narrowing`] isolating replayed failures from recoverable refusal details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRefusalDetailNarrowing {
    /// Non-replayed refusal detail eligible for recoverable and non-recoverable refusal constructors.
    Recoverable(IdentityRecoverableRefusalDetail),
    /// Settled data-only replayed failure outcome isolated from single-use recovery paths.
    ReplayedFailure(ObservedSettlementOutcome),
}

/// Thread-safe dynamically typed opaque member error trait object carrying zero concrete member variants in `identity-port`.
pub type OpaqueIdentityMemberError = dyn std::error::Error + Send + Sync + 'static;

/// Uniquely owned heap-allocated opaque concrete member error (`Box`, zero `Arc`/`Rc`).
pub type BoxedIdentityMemberError = Box<OpaqueIdentityMemberError>;

/// Infallible constructor parameters for a recoverable [`IdentityError`] carrying an opaque member source and moved [`SingleUseWrapper`] inputs.
#[derive(Debug)]
pub struct IdentityRecoverableMemberSourceErrorParams {
    /// Narrowed recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: IdentityRecoverableDisposition,
    /// Failed `identity-port` operation kind.
    pub operation: IdentityOperationKind,
    /// Failed `IW-01` capability layer.
    pub capability_layer: IdentityCapabilityLayer,
    /// Closed secret-free, bypass-free recovery action (`XA-04`).
    pub recovery_action: IdentityRecoveryAction,
    /// Uniquely owned opaque concrete member error source.
    pub member_source: BoxedIdentityMemberError,
    /// Unconsumed move-only single-use inputs returned to the caller on pre-effect refusal.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Infallible constructor parameters for a non-recoverable [`IdentityError`] carrying an opaque member source and zero single-use inputs.
#[derive(Debug)]
pub struct IdentityNonRecoverableMemberSourceErrorParams {
    /// Narrowed non-recoverable disposition (`SettledPostEffect` or `AmbiguousInFlight`).
    pub disposition: IdentityNonRecoverableDisposition,
    /// Failed `identity-port` operation kind.
    pub operation: IdentityOperationKind,
    /// Failed `IW-01` capability layer.
    pub capability_layer: IdentityCapabilityLayer,
    /// Closed secret-free, bypass-free recovery action (`XA-04`).
    pub recovery_action: IdentityRecoveryAction,
    /// Uniquely owned opaque concrete member error source.
    pub member_source: BoxedIdentityMemberError,
}

/// Infallible constructor parameters for a recoverable [`IdentityError`] carrying a non-replayed [`IdentityRecoverableRefusalDetail`] and moved [`SingleUseWrapper`] inputs.
#[derive(Debug)]
pub struct IdentityRecoverableRefusalErrorParams {
    /// Narrowed recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: IdentityRecoverableDisposition,
    /// Failed `identity-port` operation kind.
    pub operation: IdentityOperationKind,
    /// Failed `IW-01` capability layer.
    pub capability_layer: IdentityCapabilityLayer,
    /// Closed secret-free, bypass-free recovery action (`XA-04`).
    pub recovery_action: IdentityRecoveryAction,
    /// Narrowed non-replayed family refusal detail.
    pub detail: IdentityRecoverableRefusalDetail,
    /// Unconsumed move-only single-use inputs returned to the caller on pre-effect refusal.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Infallible constructor parameters for a non-recoverable [`IdentityError`] carrying a non-replayed [`IdentityRecoverableRefusalDetail`] and zero single-use inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityNonRecoverableRefusalErrorParams {
    /// Narrowed non-recoverable disposition (`SettledPostEffect` or `AmbiguousInFlight`).
    pub disposition: IdentityNonRecoverableDisposition,
    /// Failed `identity-port` operation kind.
    pub operation: IdentityOperationKind,
    /// Failed `IW-01` capability layer.
    pub capability_layer: IdentityCapabilityLayer,
    /// Closed secret-free, bypass-free recovery action (`XA-04`).
    pub recovery_action: IdentityRecoveryAction,
    /// Narrowed non-replayed family refusal detail.
    pub detail: IdentityRecoverableRefusalDetail,
}

/// Infallible constructor parameters for a settled replayed-failure [`IdentityError`] carrying data-only [`ObservedSettlementOutcome`] and zero single-use inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityReplayedFailureErrorParams {
    /// Narrowed settled disposition (`ValueRefusal` or `SettledPostEffectFailure`).
    pub disposition: IdentityReplayedFailureDisposition,
    /// Failed `identity-port` operation kind.
    pub operation: IdentityOperationKind,
    /// Failed `IW-01` capability layer.
    pub capability_layer: IdentityCapabilityLayer,
    /// Closed secret-free, bypass-free recovery action (`XA-04`).
    pub recovery_action: IdentityRecoveryAction,
    /// Data-only settled observation outcome from [`boundary_wrappers::idempotency_primitives`].
    pub outcome: ObservedSettlementOutcome,
}

#[derive(Debug)]
pub(super) enum IdentityErrorCause {
    RefusalDetail(IdentityRefusalDetail),
    MemberSource(BoxedIdentityMemberError),
}

/// Uniquely owned, move-only, thread-safe (`Send + Sync + 'static`, zero `Arc`/`Rc`) concrete-independent error shared by every member of `identity-port`.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-ERROR-FROM-RECOVERABLE-MEMBER-SOURCE, BRANCH-ERROR-FROM-RECOVERABLE-REFUSAL, BRANCH-ERROR-CONTEXT-ACCESSORS, BRANCH-ERROR-CAUSE-INSPECT-REFUSAL-DETAIL, BRANCH-ERROR-CAUSE-INSPECT-MEMBER-SOURCE-MATCH, BRANCH-ERROR-SINGLE-USE-INSPECT-AND-EXTRACT, BRANCH-ERROR-DISPLAY-SECRET-SAFE, BRANCH-ERROR-SOURCE-MEMBER-SOURCE, BRANCH-ERROR-SOURCE-DECLARATION-REFUSAL
/// // Contract: IdentityError infallibly pairs dispositions, capability context, recovery actions, and opaque member sources or closed refusal details while recovering unconsumed SingleUseWrapper inputs by move and formatting secret-free diagnostics.
/// // Arrange: construct one secret-backed SingleUseWrapper, one recoverable refusal IdentityError carrying IdentityDeclarationError::ZeroAssetRoot, and one recoverable member-source IdentityError carrying a local error type.
/// // Act: inspect accessors, refusal_detail(), has_member_source(), Display text, std::error::Error::source(), downcast_member_source_ref, and into_unconsumed_single_use_inputs().
/// // Assert: context fields, refusal_detail(), and single-use forms match, has_member_source() discriminates the cause arms, Display names the disposition and is secret-free, source() downcasts to the Declaration and member errors, downcast_member_source_ref recovers the member error, and single-use recovery returns the moved wrapper.
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use identity_port::declaration::{
///     IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind,
/// };
/// use identity_port::error::{
///     IdentityDisposition, IdentityError, IdentityRecoverableDisposition,
///     IdentityRecoverableMemberSourceErrorParams, IdentityRecoverableRefusalDetail,
///     IdentityRecoverableRefusalErrorParams, IdentityRecoveryAction, IdentityRefusalDetail,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ExampleMemberError(&'static str);
///
/// impl Display for ExampleMemberError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         f.write_str(self.0)
///     }
/// }
///
/// impl Error for ExampleMemberError {}
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::IdentitySigningKey {
///     declared_byte_length: 32,
/// };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: b"DO_NOT_LEAK_SECRET_BYTES_32_LEN!".to_vec(),
/// })?;
/// let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(secret),
/// })?;
///
/// let refusal_error = IdentityError::from_recoverable_refusal(
///     IdentityRecoverableRefusalErrorParams {
///         disposition: IdentityRecoverableDisposition::ValueRefusal,
///         operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
///         capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///         recovery_action: IdentityRecoveryAction::RecordZeroMaintainerEscrow,
///         detail: IdentityRecoverableRefusalDetail::Declaration(
///             IdentityDeclarationError::ZeroAssetRoot,
///         ),
///         unconsumed_single_use_inputs: vec![wrapper],
///     },
/// );
/// let member_error = IdentityError::from_recoverable_member_source(
///     IdentityRecoverableMemberSourceErrorParams {
///         disposition: IdentityRecoverableDisposition::PreEffectFailure,
///         operation: IdentityOperationKind::VerifyDidAnchor,
///         capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
///         recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
///         member_source: Box::new(ExampleMemberError("anchor-check-refused")),
///         unconsumed_single_use_inputs: Vec::new(),
///     },
/// );
///
/// // Act
/// let refusal_detail = refusal_error.refusal_detail().cloned();
/// let refusal_has_member_source = refusal_error.has_member_source();
/// let refusal_display = refusal_error.to_string();
/// let refusal_source = refusal_error
///     .source()
///     .and_then(|source| source.downcast_ref::<IdentityDeclarationError>())
///     .cloned();
/// let refusal_forms = refusal_error.unconsumed_single_use_forms();
/// let recovered_wrappers = refusal_error.into_unconsumed_single_use_inputs();
/// let member_has_member_source = member_error.has_member_source();
/// let recovered_member = member_error.downcast_member_source_ref::<ExampleMemberError>();
/// let member_source = member_error
///     .source()
///     .and_then(|source| source.downcast_ref::<ExampleMemberError>());
///
/// // Assert
/// assert_eq!(
///     refusal_detail,
///     Some(IdentityRefusalDetail::Declaration(
///         IdentityDeclarationError::ZeroAssetRoot
///     ))
/// );
/// assert!(!refusal_has_member_source);
/// assert!(!refusal_display.contains("DO_NOT_LEAK_SECRET_BYTES"));
/// assert!(refusal_display.contains("value_refusal"));
/// assert_eq!(refusal_source, Some(IdentityDeclarationError::ZeroAssetRoot));
/// assert_eq!(refusal_forms, vec![single_use_form]);
/// assert_eq!(recovered_wrappers.len(), 1);
/// assert_eq!(recovered_wrappers[0].form_descriptor(), single_use_form);
/// assert!(member_has_member_source);
/// assert_eq!(
///     member_error.disposition(),
///     IdentityDisposition::PreEffectFailure
/// );
/// assert_eq!(
///     member_error.operation(),
///     IdentityOperationKind::VerifyDidAnchor
/// );
/// assert_eq!(
///     member_error.capability_layer(),
///     IdentityCapabilityLayer::PostQuantumAnchor
/// );
/// assert_eq!(
///     member_error.recovery_action(),
///     IdentityRecoveryAction::InspectMemberDiagnostic
/// );
/// assert_eq!(recovered_member, Some(&ExampleMemberError("anchor-check-refused")));
/// assert_eq!(member_source, Some(&ExampleMemberError("anchor-check-refused")));
/// Ok::<(), Box<dyn Error>>(())
/// ```
pub struct IdentityError {
    pub(super) disposition: IdentityDisposition,
    pub(super) operation: IdentityOperationKind,
    pub(super) capability_layer: IdentityCapabilityLayer,
    pub(super) recovery_action: IdentityRecoveryAction,
    pub(super) cause: IdentityErrorCause,
    pub(super) unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}
