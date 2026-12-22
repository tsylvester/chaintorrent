//! Public closed-set identifiers, narrowed disposition subsets, and boundary admission return aliases for [`super`].

use super::interface_error::WalletErrorValidationReason;

/// Closed identifier naming every text-admitted identifier domain in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletErrorDomain {
    /// Domain of [`WalletErrorDomain`] itself (`"domain"`).
    Domain,
    /// Domain of [`WalletDisposition`] (`"disposition"`).
    Disposition,
    /// Domain of [`RecoverableWalletDisposition`] (`"recoverable_disposition"`).
    RecoverableDisposition,
    /// Domain of [`PostCustodyWalletDisposition`] (`"post_custody_disposition"`).
    PostCustodyDisposition,
    /// Domain of [`ReplayedWalletDisposition`] (`"replayed_disposition"`).
    ReplayedDisposition,
    /// Domain of [`WalletFailedCapability`] (`"failed_capability"`).
    FailedCapability,
    /// Domain of [`WalletRecoveryAction`] (`"recovery_action"`).
    RecoveryAction,
}

/// Two-arm boundary admission return type for [`WalletErrorDomain`].
pub type WalletErrorDomainAdmissionReturn = Result<WalletErrorDomain, WalletErrorValidationReason>;

/// Concrete-independent failure disposition for `wallet-port` (`IW-07`, `XA-04`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v2, XA-04@v2, BS32, BRANCH-CLOSED-SET-ORDER@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DISPOSITION-RECOVERY-AND-NARROWING, BRANCH-CAPABILITY-FOR-OPERATION
/// // Contract: closed identifiers parse canonical snake-case spellings, refuse unknown names with typed domain context, narrow dispositions losslessly, and map operations to capabilities.
/// // Arrange: WalletDisposition::ALL, WalletOperationKind variants, and an unrecognized disposition spelling.
/// // Act: round-trip try_from_name and name, narrow and re-widen dispositions, map operations via for_operation, and reject an unknown spelling.
/// // Assert: ALL is strictly ordered, canonical spelling, recovery predicates, and narrowings match, unknown spelling returns UnknownIdentifierName, and for_operation matches each operation.
/// use std::collections::BTreeSet;
/// use wallet_port::declaration::WalletOperationKind;
/// use wallet_port::error::{
///     WalletDisposition, WalletDispositionNarrowing, WalletErrorDomain,
///     WalletErrorValidationReason, WalletFailedCapability,
/// };
///
/// // Arrange
/// let ordered: Vec<WalletDisposition> = WalletDisposition::ALL
///     .into_iter()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Act
/// let parsed = WalletDisposition::try_from_name("pre_effect_failure")?;
/// let parsed_name = parsed.name();
/// let narrowed = parsed.into_narrowing();
/// let unknown = WalletDisposition::try_from_name("PRE_EFFECT_FAILURE");
/// let inspect_cap =
///     WalletFailedCapability::for_operation(WalletOperationKind::InspectActiveSession);
/// let sign_cap = WalletFailedCapability::for_operation(WalletOperationKind::SignExplicitNonceIntent);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), WalletDisposition::ALL.as_slice());
/// assert_eq!(parsed_name, "pre_effect_failure");
/// assert!(parsed.permits_single_use_recovery());
/// assert!(!WalletDisposition::SettledPostEffectFailure.permits_single_use_recovery());
/// assert!(matches!(narrowed, WalletDispositionNarrowing::Recoverable(_)));
/// assert_eq!(narrowed.into_disposition(), parsed);
/// assert_eq!(
///     unknown,
///     Err(WalletErrorValidationReason::UnknownIdentifierName {
///         domain: WalletErrorDomain::Disposition,
///         unrecognized_name: String::from("PRE_EFFECT_FAILURE"),
///     })
/// );
/// assert_eq!(inspect_cap, WalletFailedCapability::ActiveSessionInspection);
/// assert_eq!(sign_cap, WalletFailedCapability::ExplicitNonceIntentSigning);
/// # Ok::<(), WalletErrorValidationReason>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletDisposition {
    /// Payload, policy, or service refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an external signing request enters in-flight custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an external effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`WalletDisposition`].
pub type WalletDispositionAdmissionReturn = Result<WalletDisposition, WalletErrorValidationReason>;

/// Narrowed recoverable disposition subset permitting by-move single-use presence-ticket recovery (`IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoverableWalletDisposition {
    /// Payload, policy, or service refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an external signing request enters in-flight custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Two-arm boundary admission return type for [`RecoverableWalletDisposition`].
pub type RecoverableWalletDispositionAdmissionReturn =
    Result<RecoverableWalletDisposition, WalletErrorValidationReason>;

/// Narrowed post-custody disposition subset forbidding single-use presence-ticket retention (`IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostCustodyWalletDisposition {
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an external effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Two-arm boundary admission return type for [`PostCustodyWalletDisposition`].
pub type PostCustodyWalletDispositionAdmissionReturn =
    Result<PostCustodyWalletDisposition, WalletErrorValidationReason>;

/// Narrowed settled disposition subset admitted on replayed `ObservedSettlementOutcome` failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplayedWalletDisposition {
    /// Replayed value refusal (`"value_refusal"`).
    ValueRefusal,
    /// Replayed settled post-effect failure (`"settled_post_effect_failure"`).
    SettledPostEffect,
}

/// Two-arm boundary admission return type for [`ReplayedWalletDisposition`].
pub type ReplayedWalletDispositionAdmissionReturn =
    Result<ReplayedWalletDisposition, WalletErrorValidationReason>;

/// Closed consuming partition of [`WalletDisposition`] into recoverable vs post-custody subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletDispositionNarrowing {
    /// Recoverable pre-effect or value refusal permitting optional single-use ticket recovery.
    Recoverable(RecoverableWalletDisposition),
    /// Post-custody disposition forbidding single-use ticket retention.
    PostCustody(PostCustodyWalletDisposition),
}

/// Closed failed-capability identifier attributing every `wallet-port` failure (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletFailedCapability {
    /// Family member selection and dispatch (`"wallet_member_dispatch"`).
    MemberDispatch,
    /// Receipt decoding and signing-only secret-isolation gating (`"wallet_receipt_and_isolation_gate"`).
    ReceiptAndIsolationGate,
    /// Active external wallet `CAIP-2`/`CAIP-10` session inspection (`"wallet_active_session_inspection"`).
    ActiveSessionInspection,
    /// Explicit-`IntentNonce` unsigned intent signing (`"wallet_explicit_nonce_intent_signing"`).
    ExplicitNonceIntentSigning,
}

/// Two-arm boundary admission return type for [`WalletFailedCapability`].
pub type WalletFailedCapabilityAdmissionReturn =
    Result<WalletFailedCapability, WalletErrorValidationReason>;

/// Closed actionable, bypass-free recovery guidance identifier (`XA-04`, `IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletRecoveryAction {
    /// Select a configured external wallet family member (`"select_configured_member"`).
    SelectConfiguredMember,
    /// Switch the active external wallet chain or signer account (`"switch_chain_or_account"`).
    SwitchChainOrAccount,
    /// Retry the interactive signing prompt or fall back to local custody (`"retry_prompt_or_select_local_custody"`).
    RetryPromptOrSelectLocalCustody,
    /// Correct the request inputs, isolation posture, or holder access scope (`"correct_request_or_access_scope"`).
    CorrectRequestOrAccessScope,
    /// Inspect wallet transport health or reconcile by idempotency key (`"inspect_transport_or_reconcile_key"`).
    InspectTransportOrReconcileKey,
}

/// Two-arm boundary admission return type for [`WalletRecoveryAction`].
pub type WalletRecoveryActionAdmissionReturn =
    Result<WalletRecoveryAction, WalletErrorValidationReason>;
