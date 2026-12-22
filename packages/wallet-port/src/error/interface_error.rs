//! Thread-safe family error, opaque-source aliases, cause envelopes, boundary invariant errors, parameter structs, and decomposition records for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::WalletIdentifier;

use super::interface_identifiers::{
    PostCustodyWalletDisposition, RecoverableWalletDisposition, ReplayedWalletDisposition,
    WalletDisposition, WalletErrorDomain, WalletFailedCapability, WalletRecoveryAction,
};
use super::interface_refusal::{LiveWalletRefusalDetail, WalletRefusalDetail};

/// Uniquely owned thread-safe opaque concrete or adapter member error source (zero `Arc`/`Rc`).
pub type WalletOpaqueMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Borrowed reference to an opaque thread-safe concrete or adapter member error source.
pub type WalletMemberSourceRef<'a> = Option<&'a (dyn std::error::Error + Send + Sync + 'static)>;

/// Borrowed reference returned by [`std::error::Error::source`].
pub type WalletStdErrorSource<'a> = Option<&'a (dyn std::error::Error + 'static)>;

/// Two-arm boundary admission return type for [`WalletError::try_new`].
pub type WalletErrorTryNewReturn = Result<WalletError, WalletErrorInvariantError>;

/// Closed family-level error cause pairing either a concrete-independent [`WalletRefusalDetail`] or an opaque [`WalletOpaqueMemberError`].
#[derive(Debug)]
pub enum WalletErrorCause {
    /// Concrete-independent family-level refusal detail.
    RefusalDetail(WalletRefusalDetail),
    /// Uniquely owned opaque concrete or adapter member error source.
    MemberSource(WalletOpaqueMemberError),
}

/// Compile-time validated cause sum statically enforcing disposition, replay, and single-use ticket recovery invariants (`IW-07`).
#[derive(Debug)]
pub enum ValidatedWalletErrorCause {
    /// Recoverable live family refusal carrying an optional moved `SingleUseWrapper` presence ticket.
    RecoverableRefusal {
        /// Narrowed recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: RecoverableWalletDisposition,
        /// Narrowed live family refusal detail.
        detail: LiveWalletRefusalDetail,
        /// Optional unconsumed presence-confirmation ticket returned by move.
        unconsumed_presence_ticket: Option<SingleUseWrapper>,
    },
    /// Post-custody live family refusal structurally forbidding single-use ticket retention.
    PostCustodyRefusal {
        /// Narrowed post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: PostCustodyWalletDisposition,
        /// Narrowed live family refusal detail.
        detail: LiveWalletRefusalDetail,
    },
    /// Replayed data-only settled failure structurally forbidding single-use ticket retention and unsettled dispositions.
    ReplayedFailure {
        /// Narrowed settled replayed disposition (`ValueRefusal` or `SettledPostEffect`).
        disposition: ReplayedWalletDisposition,
        /// Boxed data-only [`ObservedSettlementOutcome`].
        outcome: Box<ObservedSettlementOutcome>,
    },
    /// Recoverable opaque member error source carrying an optional moved `SingleUseWrapper` presence ticket.
    RecoverableMemberSource {
        /// Narrowed recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: RecoverableWalletDisposition,
        /// Uniquely owned opaque member error source.
        source: WalletOpaqueMemberError,
        /// Optional unconsumed presence-confirmation ticket returned by move.
        unconsumed_presence_ticket: Option<SingleUseWrapper>,
    },
    /// Post-custody opaque member error source structurally forbidding single-use ticket retention.
    PostCustodyMemberSource {
        /// Narrowed post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: PostCustodyWalletDisposition,
        /// Uniquely owned opaque member error source.
        source: WalletOpaqueMemberError,
    },
}

/// Secret-free boundary validation reason for closed-set identifier admission and [`WalletError::try_new`] invariant enforcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletErrorValidationReason {
    /// Boundary text spelling matched no variant in `domain`.
    UnknownIdentifierName {
        /// Closed domain that rejected the unrecognized text spelling.
        domain: WalletErrorDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Single-use presence ticket was supplied on a post-custody disposition (`IW-07`).
    SingleUseTicketForbiddenOnPostCustodyDisposition {
        /// Narrowed post-custody disposition that refused single-use ticket retention.
        disposition: PostCustodyWalletDisposition,
    },
    /// Single-use presence ticket was supplied on a replayed failure outcome (`IW-07`).
    SingleUseTicketForbiddenOnReplayedFailure,
    /// Replayed failure received an unsettled disposition (`PreEffectFailure` or `AmbiguousInFlightFailure`).
    InvalidDispositionForReplayedFailure {
        /// Rejected unsettled disposition.
        disposition: WalletDisposition,
    },
}

/// Infallible constructor parameter object for [`WalletErrorInvariantError::new`].
#[derive(Debug)]
pub struct WalletErrorInvariantErrorConstructorParams {
    /// Secret-free validation reason describing the violated invariant.
    pub reason: WalletErrorValidationReason,
    /// Optional unconsumed presence-confirmation ticket preserved by move on refusal.
    pub unconsumed_presence_ticket: Option<SingleUseWrapper>,
}

/// Move-only (`!Clone`, `!Copy`), uniquely owned, thread-safe boundary invariant error preserving any supplied `SingleUseWrapper` by move (`IW-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v2, XA-04@v2, BRANCH-TRY-NEW-POST-CUSTODY-TICKET-REFUSED, BRANCH-SINGLE-USE-PRESENCE-TICKET-RECOVERY, BRANCH-STD-ERROR-SOURCE-CHAIN
/// // Contract: WalletError::try_new refuses an unconsumed single-use ticket on a post-custody disposition while preserving the ticket by move inside WalletErrorInvariantError.
/// // Arrange: a public PresenceConfirmationNonce SingleUseWrapper and post-custody SettledPostEffectFailure constructor params.
/// // Act: call WalletError::try_new, inspect reason and std::error::Error::source, and recover the ticket via into_unconsumed_presence_ticket.
/// // Assert: try_new returns SingleUseTicketForbiddenOnPostCustodyDisposition, source() points to the reason, and the moved ticket returns with its exact form descriptor.
/// use std::error::Error;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use wallet_port::declaration::WalletIdentifier;
/// use wallet_port::error::{
///     PostCustodyWalletDisposition, WalletDisposition, WalletError, WalletErrorCause,
///     WalletErrorConstructorParams, WalletErrorValidationReason, WalletFailedCapability,
///     WalletRecoveryAction, WalletRefusalDetail,
/// };
///
/// // Arrange
/// let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 16,
/// };
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: ticket_form,
///     material: SingleUseMaterial::Public(b"PRESENCE_TICKET!".to_vec()),
/// })?;
/// let params = WalletErrorConstructorParams {
///     disposition: WalletDisposition::SettledPostEffectFailure,
///     failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
///     member_id: Some(WalletIdentifier::Eip1193),
///     recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
///     cause: WalletErrorCause::RefusalDetail(WalletRefusalDetail::LiveLeaseConflict),
///     unconsumed_presence_ticket: Some(ticket),
/// };
///
/// // Act
/// let err = match WalletError::try_new(params) {
///     Ok(_) => unreachable!("post-custody ticket must be refused"),
///     Err(err) => err,
/// };
/// let reason = err.reason().clone();
/// let source_reason = err
///     .source()
///     .and_then(|s| s.downcast_ref::<WalletErrorValidationReason>())
///     .cloned();
/// let recovered = err.into_unconsumed_presence_ticket();
///
/// // Assert
/// assert_eq!(
///     reason,
///     WalletErrorValidationReason::SingleUseTicketForbiddenOnPostCustodyDisposition {
///         disposition: PostCustodyWalletDisposition::SettledPostEffect,
///     }
/// );
/// assert_eq!(source_reason.as_ref(), Some(&reason));
/// assert_eq!(recovered.map(|t| t.form_descriptor()), Some(ticket_form));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct WalletErrorInvariantError {
    pub(super) reason: WalletErrorValidationReason,
    pub(super) unconsumed_presence_ticket: Option<SingleUseWrapper>,
}

/// Fallible boundary constructor parameter object for [`WalletError::try_new`].
#[derive(Debug)]
pub struct WalletErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: WalletDisposition,
    /// Closed wallet capability that failed (`XA-04`).
    pub failed_capability: WalletFailedCapability,
    /// Optional external wallet member identifier associated with the failure.
    pub member_id: Option<WalletIdentifier>,
    /// Closed bypass-free recovery guidance (`XA-04`, `IW-07`).
    pub recovery_action: WalletRecoveryAction,
    /// Closed family-level refusal detail or opaque member error source.
    pub cause: WalletErrorCause,
    /// Optional unconsumed single-use presence ticket (admitted only on live recoverable failures).
    pub unconsumed_presence_ticket: Option<SingleUseWrapper>,
}

/// Infallible constructor parameter object for [`WalletError::from_validated`].
#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedWalletErrorParams {
    /// Closed wallet capability that failed (`XA-04`).
    pub failed_capability: WalletFailedCapability,
    /// Optional external wallet member identifier associated with the failure.
    pub member_id: Option<WalletIdentifier>,
    /// Closed bypass-free recovery guidance (`XA-04`, `IW-07`).
    pub recovery_action: WalletRecoveryAction,
    /// Compile-time validated cause sum encoding disposition, cause, and optional ticket.
    pub cause: ValidatedWalletErrorCause,
}

/// Infallible constructor parameter object for [`WalletError::from_live_refusal`].
#[derive(Debug)]
pub struct LiveWalletRefusalErrorParams {
    /// Narrowed recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: RecoverableWalletDisposition,
    /// Closed wallet capability that failed (`XA-04`).
    pub failed_capability: WalletFailedCapability,
    /// Optional external wallet member identifier associated with the failure.
    pub member_id: Option<WalletIdentifier>,
    /// Closed bypass-free recovery guidance (`XA-04`, `IW-07`).
    pub recovery_action: WalletRecoveryAction,
    /// Narrowed live family refusal detail.
    pub detail: LiveWalletRefusalDetail,
    /// Optional unconsumed single-use presence ticket returned by move.
    pub unconsumed_presence_ticket: Option<SingleUseWrapper>,
}

/// Infallible constructor parameter object for [`WalletError::from_replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedWalletFailureErrorParams {
    /// Narrowed settled replayed disposition (`ValueRefusal` or `SettledPostEffect`).
    pub disposition: ReplayedWalletDisposition,
    /// Closed wallet capability that failed (`XA-04`).
    pub failed_capability: WalletFailedCapability,
    /// Optional external wallet member identifier associated with the failure.
    pub member_id: Option<WalletIdentifier>,
    /// Closed bypass-free recovery guidance (`XA-04`, `IW-07`).
    pub recovery_action: WalletRecoveryAction,
    /// Boxed data-only [`ObservedSettlementOutcome`].
    pub outcome: Box<ObservedSettlementOutcome>,
}

/// Infallible constructor parameter object for [`WalletError::from_recoverable_member_error`].
#[derive(Debug)]
pub struct RecoverableMemberWalletErrorParams<E> {
    /// Narrowed recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: RecoverableWalletDisposition,
    /// Closed wallet capability that failed (`XA-04`).
    pub failed_capability: WalletFailedCapability,
    /// External wallet member identifier owning `source`.
    pub member_id: WalletIdentifier,
    /// Closed bypass-free recovery guidance (`XA-04`, `IW-07`).
    pub recovery_action: WalletRecoveryAction,
    /// Typed concrete or adapter member error boxed into [`WalletOpaqueMemberError`].
    pub source: E,
    /// Optional unconsumed single-use presence ticket returned by move.
    pub unconsumed_presence_ticket: Option<SingleUseWrapper>,
}

/// Infallible constructor parameter object for [`WalletError::from_post_custody_member_error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostCustodyMemberWalletErrorParams<E> {
    /// Narrowed post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
    pub disposition: PostCustodyWalletDisposition,
    /// Closed wallet capability that failed (`XA-04`).
    pub failed_capability: WalletFailedCapability,
    /// External wallet member identifier owning `source`.
    pub member_id: WalletIdentifier,
    /// Closed bypass-free recovery guidance (`XA-04`, `IW-07`).
    pub recovery_action: WalletRecoveryAction,
    /// Typed concrete or adapter member error boxed into [`WalletOpaqueMemberError`].
    pub source: E,
}

/// Full consuming decomposition returned by [`WalletError::into_parts`].
#[derive(Debug)]
pub struct WalletErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: WalletDisposition,
    /// Closed wallet capability that failed (`XA-04`).
    pub failed_capability: WalletFailedCapability,
    /// Optional external wallet member identifier associated with the failure.
    pub member_id: Option<WalletIdentifier>,
    /// Closed bypass-free recovery guidance (`XA-04`, `IW-07`).
    pub recovery_action: WalletRecoveryAction,
    /// Closed family-level refusal detail or opaque member error source.
    pub cause: WalletErrorCause,
    /// Optional unconsumed single-use presence ticket moved out intact.
    pub unconsumed_presence_ticket: Option<SingleUseWrapper>,
}

/// Uniquely owned, move-only (`!Clone`, `!Copy`), secret-safe, thread-safe (`Send + Sync + 'static`) family error for `wallet-port` (`IW-07`, `XA-04`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v2, XA-04@v2, BS32, BRANCH-FROM-VALIDATED-AND-TYPED-CONSTRUCTORS, BRANCH-OPAQUE-MEMBER-SOURCE-DOWNCAST, BRANCH-REFUSAL-DETAIL-AND-METADATA-INSPECTION, BRANCH-SINGLE-USE-PRESENCE-TICKET-RECOVERY, BRANCH-OUTER-EQUALITY-OPAQUE-BOUNDARY-AND-TICKET, BRANCH-SECRET-SAFE-DIAGNOSTIC-DISPLAY-AND-DEBUG@v2, BRANCH-STD-ERROR-SOURCE-CHAIN
/// // Contract: WalletError::from_recoverable_member_error boxes a concrete member error opaquely, preserves a moved single-use ticket, renders secret-safe diagnostics, supports outer equality and reference downcasting, and returns the ticket intact.
/// // Arrange: three distinct DemoAdapterError values and three public PresenceConfirmationNonce SingleUseWrapper tickets (two matching and one with a distinct form descriptor).
/// // Act: construct WalletError values via from_recoverable_member_error, inspect metadata getters, downcast member_source and Error::source, render Display/Debug, compare outer equality, and recover the ticket.
/// // Assert: metadata getters match, refusal_detail is None, downcast and Error::source recover DemoAdapterError(42), outer equality ignores opaque sources while distinguishing ticket forms, diagnostics include recovery_action spelling and omit payload bytes, and into_unconsumed_presence_ticket returns the ticket.
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use wallet_port::declaration::WalletIdentifier;
/// use wallet_port::error::{
///     RecoverableMemberWalletErrorParams, RecoverableWalletDisposition, WalletDisposition,
///     WalletError, WalletFailedCapability, WalletRecoveryAction,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// struct DemoAdapterError(u16);
/// impl Display for DemoAdapterError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "demo adapter error {}", self.0)
///     }
/// }
/// impl Error for DemoAdapterError {}
///
/// // Arrange
/// let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 16,
/// };
/// let ticket_a = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: ticket_form,
///     material: SingleUseMaterial::Public(b"SECRET_NONCE_AAA".to_vec()),
/// })?;
/// let ticket_same = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: ticket_form,
///     material: SingleUseMaterial::Public(b"SECRET_NONCE_AAA".to_vec()),
/// })?;
/// let ticket_b = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///         declared_byte_length: 24,
///     },
///     material: SingleUseMaterial::Public(b"SECRET_NONCE_BBBBBBBBBBB".to_vec()),
/// })?;
///
/// // Act
/// let err_a = WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
///     disposition: RecoverableWalletDisposition::PreEffectFailure,
///     failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
///     member_id: WalletIdentifier::WalletConnect,
///     recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
///     source: DemoAdapterError(42),
///     unconsumed_presence_ticket: Some(ticket_a),
/// });
/// let err_same_outer = WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
///     disposition: RecoverableWalletDisposition::PreEffectFailure,
///     failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
///     member_id: WalletIdentifier::WalletConnect,
///     recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
///     source: DemoAdapterError(77),
///     unconsumed_presence_ticket: Some(ticket_same),
/// });
/// let err_b = WalletError::from_recoverable_member_error(RecoverableMemberWalletErrorParams {
///     disposition: RecoverableWalletDisposition::PreEffectFailure,
///     failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
///     member_id: WalletIdentifier::WalletConnect,
///     recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
///     source: DemoAdapterError(99),
///     unconsumed_presence_ticket: Some(ticket_b),
/// });
/// let disposition = err_a.disposition();
/// let capability = err_a.failed_capability();
/// let member_id = err_a.member_id();
/// let recovery_action = err_a.recovery_action();
/// let refusal_detail_is_none = err_a.refusal_detail().is_none();
/// let ticket_form_projected = err_a.unconsumed_presence_ticket_form();
/// let has_member_source = err_a.has_member_source();
/// let downcast = err_a.downcast_member_source::<DemoAdapterError>().copied();
/// let std_source = err_a
///     .source()
///     .and_then(|s| s.downcast_ref::<DemoAdapterError>())
///     .copied();
/// let display_text = err_a.to_string();
/// let debug_text = format!("{err_a:?}");
/// let equals_same_outer = err_a == err_same_outer;
/// let differs_from_b = err_a != err_b;
/// let recovered = err_a.into_unconsumed_presence_ticket();
///
/// // Assert
/// assert_eq!(disposition, WalletDisposition::PreEffectFailure);
/// assert_eq!(capability, WalletFailedCapability::ExplicitNonceIntentSigning);
/// assert_eq!(member_id, Some(WalletIdentifier::WalletConnect));
/// assert_eq!(
///     recovery_action,
///     WalletRecoveryAction::RetryPromptOrSelectLocalCustody
/// );
/// assert!(refusal_detail_is_none);
/// assert_eq!(ticket_form_projected, Some(ticket_form));
/// assert!(has_member_source);
/// assert_eq!(downcast, Some(DemoAdapterError(42)));
/// assert_eq!(std_source, Some(DemoAdapterError(42)));
/// assert!(equals_same_outer);
/// assert!(differs_from_b);
/// assert!(display_text.contains("retry_prompt_or_select_local_custody"));
/// assert!(!display_text.contains("SECRET_NONCE_AAA"));
/// assert!(!debug_text.contains("SECRET_NONCE_AAA"));
/// assert_eq!(recovered.map(|t| t.form_descriptor()), Some(ticket_form));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: IW-07@v2, XA-04@v2, BRANCH-TRY-NEW-REPLAYED-TICKET-OR-DISPOSITION-REFUSED, BRANCH-TRY-NEW-ADMITTED
/// // Contract: WalletError::try_new refuses unsettled dispositions on ReplayedFailure and admits settled ReplayedFailure without a single-use ticket.
/// // Arrange: a validated ObservedSettlementOutcome wrapped in WalletRefusalDetail::ReplayedFailure.
/// // Act: invoke WalletError::try_new first with PreEffectFailure and then with SettledPostEffectFailure.
/// // Assert: PreEffectFailure returns InvalidDispositionForReplayedFailure while SettledPostEffectFailure succeeds with None ticket.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
///     ObservedSettlementFactKind, ObservedSettlementOutcome,
///     ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
/// };
/// use wallet_port::declaration::WalletIdentifier;
/// use wallet_port::error::{
///     WalletDisposition, WalletError, WalletErrorCause, WalletErrorConstructorParams,
///     WalletErrorInvariantError, WalletErrorInvariantErrorConstructorParams,
///     WalletErrorValidationReason, WalletFailedCapability, WalletRecoveryAction,
///     WalletRefusalDetail,
/// };
///
/// // Arrange
/// let observation = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
///     fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
///     observed_at_unix_millis: 1_700_000_000_000,
///     observed_fact_bytes: b"reverted".to_vec(),
/// })?;
/// let outcome = ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
///     record_version: SettlementOutcomeRecordVersion::V1,
///     fencing_token: FencingToken::initial(),
///     settled_at_unix_millis: 1_700_000_000_100,
///     observation,
/// })?;
///
/// // Act
/// let rejected = WalletError::try_new(WalletErrorConstructorParams {
///     disposition: WalletDisposition::PreEffectFailure,
///     failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
///     member_id: Some(WalletIdentifier::Eip1193),
///     recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
///     cause: WalletErrorCause::RefusalDetail(WalletRefusalDetail::ReplayedFailure {
///         outcome: Box::new(outcome.clone()),
///     }),
///     unconsumed_presence_ticket: None,
/// });
/// let admitted = WalletError::try_new(WalletErrorConstructorParams {
///     disposition: WalletDisposition::SettledPostEffectFailure,
///     failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
///     member_id: Some(WalletIdentifier::Eip1193),
///     recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
///     cause: WalletErrorCause::RefusalDetail(WalletRefusalDetail::ReplayedFailure {
///         outcome: Box::new(outcome),
///     }),
///     unconsumed_presence_ticket: None,
/// })?;
///
/// // Assert
/// assert_eq!(
///     rejected,
///     Err(WalletErrorInvariantError::new(
///         WalletErrorInvariantErrorConstructorParams {
///             reason: WalletErrorValidationReason::InvalidDispositionForReplayedFailure {
///                 disposition: WalletDisposition::PreEffectFailure,
///             },
///             unconsumed_presence_ticket: None,
///         }
///     ))
/// );
/// assert_eq!(admitted.disposition(), WalletDisposition::SettledPostEffectFailure);
/// assert!(admitted.unconsumed_presence_ticket().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct WalletError {
    pub(super) disposition: WalletDisposition,
    pub(super) failed_capability: WalletFailedCapability,
    pub(super) member_id: Option<WalletIdentifier>,
    pub(super) recovery_action: WalletRecoveryAction,
    pub(super) cause: WalletErrorCause,
    pub(super) unconsumed_presence_ticket: Option<SingleUseWrapper>,
}
