//! Public closed-set identifiers, sanitized local Windows Defender Firewall failure details, cause union, move-only [`WindowsFirewallError`], and boundary construction error surface for [`super`].

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallOperationKind, FirewallPresenceNonce, FirewallRuleLabel,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
};
use idempotency_store_port::error::IdempotencyStoreError;

/// Closed identifier naming every wire-coded error identifier domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsFirewallErrorDomain {
    /// Error-domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Windows Defender Firewall local failure kind set (`"failure_kind"`, wire code `2_u8`).
    FailureKind,
    /// Windows Defender Firewall COM/API operation call-site set (`"com_operation"`, wire code `3_u8`).
    ComOperation,
    /// Member-error cause-kind set (`"cause_kind"`, wire code `4_u8`).
    CauseKind,
}

/// Two-arm boundary admission return type for [`WindowsFirewallErrorDomain`].
pub type WindowsFirewallErrorDomainAdmissionReturn =
    Result<WindowsFirewallErrorDomain, WindowsFirewallErrorConstructionError>;

/// Closed identifier classifying the Windows Defender Firewall COM/API call site without leaking vendor or OS handle types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsFirewallComOperation {
    /// Initializing `INetFwPolicy2` (`"initialize_policy2"`, wire code `1_u8`).
    InitializePolicy2,
    /// Enumerating rules via `INetFwRules` (`"enumerate_rules"`, wire code `2_u8`).
    EnumerateRules,
    /// Adding a consented rule (`"add_rule"`, wire code `3_u8`).
    AddRule,
    /// Removing a rule during compensation (`"remove_rule"`, wire code `4_u8`).
    RemoveRule,
    /// Querying existing rule state (`"query_rule"`, wire code `5_u8`).
    QueryRule,
    /// Verifying Windows Defender Firewall profile state (`"verify_profile_state"`, wire code `6_u8`).
    VerifyProfileState,
}

/// Two-arm boundary admission return type for [`WindowsFirewallComOperation`].
pub type WindowsFirewallComOperationAdmissionReturn =
    Result<WindowsFirewallComOperation, WindowsFirewallErrorConstructionError>;

/// Closed identifier classifying sanitized local Windows Defender Firewall failures (`SI-19`, `ST-06`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-04@v2, BRANCH-CLOSED-SET-ORDER-AND-WIRE-CODE, BRANCH-CLOSED-SET-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-SET-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ADMIT-KNOWN-NAME, BRANCH-CLOSED-SET-REFUSE-UNKNOWN-NAME, BRANCH-FAILURE-KIND-DEFAULT-RECOVERY-ACTION
/// // Contract: WindowsFirewallFailureKind round-trips canonical spellings and nonzero wire codes, refuses zero and unknown names with WindowsFirewallErrorDomain::FailureKind, and maps every variant to a consent-preserving FirewallRecoveryAction.
/// // Arrange: ConsentDeniedByOperator and ComApiFault variants.
/// // Act: inspect name(), wire_code(), try_from_name, try_from_wire_code, unknown refusals, and default_recovery_action.
/// // Assert: spellings and wire codes round-trip, 0_u8 and unknown names fail closed, and recovery actions match consent-preserving mappings.
/// use adapter_firewall_windows::error::{
///     WindowsFirewallErrorConstructionError, WindowsFirewallErrorDomain,
///     WindowsFirewallFailureKind,
/// };
/// use firewall_port::error::FirewallRecoveryAction;
///
/// // Arrange
/// let consent = WindowsFirewallFailureKind::ConsentDeniedByOperator;
/// let com_fault = WindowsFirewallFailureKind::ComApiFault;
///
/// // Act
/// let by_name = WindowsFirewallFailureKind::try_from_name(consent.name())?;
/// let by_code = WindowsFirewallFailureKind::try_from_wire_code(com_fault.wire_code())?;
/// let zero_refused = WindowsFirewallFailureKind::try_from_wire_code(0_u8);
/// let name_refused = WindowsFirewallFailureKind::try_from_name("disable_firewall");
/// let consent_action = consent.default_recovery_action();
/// let com_action = com_fault.default_recovery_action();
///
/// // Assert
/// assert_eq!(consent.name(), "consent_denied_by_operator");
/// assert_eq!(consent.wire_code(), 1_u8);
/// assert_eq!(by_name, consent);
/// assert_eq!(by_code, com_fault);
/// assert_eq!(
///     zero_refused,
///     Err(WindowsFirewallErrorConstructionError::UnknownWireCode {
///         domain: WindowsFirewallErrorDomain::FailureKind,
///         unrecognized_code: 0_u8,
///     })
/// );
/// assert_eq!(
///     name_refused,
///     Err(WindowsFirewallErrorConstructionError::UnknownName {
///         domain: WindowsFirewallErrorDomain::FailureKind,
///         unrecognized_name: "disable_firewall".to_owned(),
///     })
/// );
/// assert_eq!(
///     consent_action,
///     FirewallRecoveryAction::ReverifyConsentedRuleInput
/// );
/// assert_eq!(
///     com_action,
///     FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
/// );
/// # Ok::<(), WindowsFirewallErrorConstructionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsFirewallFailureKind {
    /// Interactive operator consent denied (`"consent_denied_by_operator"`, wire code `1_u8`).
    ConsentDeniedByOperator,
    /// Administrative elevation required by Windows Defender Firewall policy (`"elevation_required"`, wire code `2_u8`).
    ElevationRequired,
    /// Target Windows Defender Firewall profile policy is disabled (`"profile_policy_disabled"`, wire code `3_u8`).
    ProfilePolicyDisabled,
    /// Requested rule violated the configured listening-port or label envelope (`"rule_envelope_violation"`, wire code `4_u8`).
    RuleEnvelopeViolation,
    /// Windows Defender Firewall COM service is unavailable (`"com_service_unavailable"`, wire code `5_u8`).
    ComServiceUnavailable,
    /// Bounded Windows Defender Firewall call deadline elapsed (`"call_deadline_elapsed"`, wire code `6_u8`).
    CallDeadlineElapsed,
    /// Observed host rule state drifted from expected settled state (`"rule_state_drift_observed"`, wire code `7_u8`).
    RuleStateDriftObserved,
    /// Sanitized Windows Defender Firewall COM/API fault (`"com_api_fault"`, wire code `8_u8`).
    ComApiFault,
}

/// Two-arm boundary admission return type for [`WindowsFirewallFailureKind`].
pub type WindowsFirewallFailureKindAdmissionReturn =
    Result<WindowsFirewallFailureKind, WindowsFirewallErrorConstructionError>;

/// Closed identifier classifying which cause arm [`WindowsFirewallErrorCause`] carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsFirewallErrorCauseKind {
    /// Sanitized local Windows Defender Firewall failure detail (`"local_failure"`, wire code `1_u8`).
    LocalFailure,
    /// Upstream `firewall-port/declaration` refusal (`"firewall_declaration"`, wire code `2_u8`).
    FirewallDeclaration,
    /// Inner `idempotency-store-port/error` family error (`"idempotency_store"`, wire code `3_u8`).
    IdempotencyStore,
}

/// Two-arm boundary admission return type for [`WindowsFirewallErrorCauseKind`].
pub type WindowsFirewallErrorCauseKindAdmissionReturn =
    Result<WindowsFirewallErrorCauseKind, WindowsFirewallErrorConstructionError>;

/// Single-struct boundary constructor parameters for [`WindowsFirewallComHresult::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsFirewallComHresultConstructorParams {
    /// Raw Win32/COM `HRESULT` integer; must satisfy `raw_code < 0` (`FAILED(hr)`).
    pub raw_code: i32,
}

/// Two-arm boundary construction return type for [`WindowsFirewallComHresult::try_new`].
pub type WindowsFirewallComHresultReturn =
    Result<WindowsFirewallComHresult, WindowsFirewallErrorConstructionError>;

/// Sanitized negative Win32/COM failure `HRESULT` (`FAILED(hr)`, i.e., `raw_code < 0`) carrying zero raw COM pointers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsFirewallComHresult {
    pub(super) raw_code: i32,
}

/// Single-struct boundary constructor parameters for [`WindowsFirewallLocalDetail::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsFirewallLocalDetailConstructorParams {
    /// Sanitized local failure classification.
    pub failure_kind: WindowsFirewallFailureKind,
    /// Host firewall operation kind from `firewall-port/declaration`.
    pub operation: FirewallOperationKind,
    /// Optional COM/API call site; required when `failure_kind == WindowsFirewallFailureKind::ComApiFault`.
    pub com_operation: Option<WindowsFirewallComOperation>,
    /// Optional sanitized negative HRESULT; required when `failure_kind == WindowsFirewallFailureKind::ComApiFault`.
    pub hresult: Option<WindowsFirewallComHresult>,
    /// Optional validated host firewall rule label.
    pub rule_label: Option<FirewallRuleLabel>,
}

/// Two-arm boundary construction return type for [`WindowsFirewallLocalDetail::try_new`].
pub type WindowsFirewallLocalDetailReturn =
    Result<WindowsFirewallLocalDetail, WindowsFirewallErrorConstructionError>;

/// Sanitized local Windows Defender Firewall failure detail confining all COM handles locally with zero raw OS pointers or secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsFirewallLocalDetail {
    pub(super) failure_kind: WindowsFirewallFailureKind,
    pub(super) operation: FirewallOperationKind,
    pub(super) com_operation: Option<WindowsFirewallComOperation>,
    pub(super) hresult: Option<WindowsFirewallComHresult>,
    pub(super) rule_label: Option<FirewallRuleLabel>,
}

/// Closed member-error cause union carrying sanitized local detail, upstream `FirewallDeclarationError`, or uniquely boxed `IdempotencyStoreError`.
#[derive(Debug, PartialEq, Eq)]
pub enum WindowsFirewallErrorCause {
    /// Sanitized local Windows Defender Firewall failure detail.
    LocalFailure(WindowsFirewallLocalDetail),
    /// Upstream `firewall-port/declaration` validation refusal preserved unchanged.
    FirewallDeclaration(FirewallDeclarationError),
    /// Inner `idempotency-store-port/error` family error uniquely boxed and preserved unchanged.
    IdempotencyStore(Box<IdempotencyStoreError>),
}

/// Private closed-sum storage partitioning pre-effect single-use presence recovery from post-custody states.
pub(super) enum WindowsFirewallErrorState {
    PreEffect {
        disposition: FirewallPreEffectDisposition,
        cause: WindowsFirewallErrorCause,
        unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
    },
    PostCustody {
        disposition: FirewallPostCustodyDisposition,
        cause: WindowsFirewallErrorCause,
    },
}

/// Move-only, uniquely owned, thread-safe member error for `adapter-firewall-windows` (`SI-19`, `ST-06`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-04@v2, BRANCH-HRESULT-VALID, BRANCH-LOCAL-DETAIL-VALID, BRANCH-ERROR-INFALLIBLE-CONSTRUCTORS, BRANCH-ERROR-INSPECT-AND-SOURCE, BRANCH-ERROR-RECOVERY-ACTION, BRANCH-ERROR-UNCONSUMED-PRESENCE-SOME, BRANCH-ERROR-INTO-FIREWALL-ERROR-PRE-EFFECT
/// // Contract: WindowsFirewallError is pointer-sized (< 128 bytes), preserves target_platform as FirewallIdentifier::Windows, classifies consent-preserving recovery_action, and hoists its unconsumed FirewallPresenceNonce onto FirewallError via into_firewall_error while preserving downcastable &WindowsFirewallError.
/// // Arrange: a valid negative WindowsFirewallComHresult, a ComApiFault WindowsFirewallLocalDetail, and a 32-byte FirewallPresenceNonce.
/// // Act: construct WindowsFirewallError via from_pre_effect_local, inspect size_of, target_platform, recovery_action, and presence status, then lift into FirewallError via into_firewall_error and downcast the member source.
/// // Assert: WindowsFirewallError is pointer-sized, reports FirewallIdentifier::Windows and RetryPreEffectWithRecoveredInputs, and into_firewall_error hoists the nonce onto FirewallError while leaving the downcast WindowsFirewallError presence-free.
/// use adapter_firewall_windows::error::{
///     WindowsFirewallComHresult, WindowsFirewallComHresultConstructorParams,
///     WindowsFirewallComOperation, WindowsFirewallError, WindowsFirewallFailureKind,
///     WindowsFirewallLocalDetail, WindowsFirewallLocalDetailConstructorParams,
///     WindowsFirewallPreEffectLocalParams,
/// };
/// use firewall_port::declaration::{
///     FIREWALL_PRESENCE_NONCE_BYTES, FirewallIdentifier, FirewallOperationKind,
///     FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
///     FirewallPresenceSlotFormDescriptor,
/// };
/// use firewall_port::error::{FirewallPreEffectDisposition, FirewallRecoveryAction};
///
/// // Arrange
/// let hresult = WindowsFirewallComHresult::try_new(WindowsFirewallComHresultConstructorParams {
///     raw_code: -2_147_024_891_i32,
/// })?;
/// let detail = WindowsFirewallLocalDetail::try_new(WindowsFirewallLocalDetailConstructorParams {
///     failure_kind: WindowsFirewallFailureKind::ComApiFault,
///     operation: FirewallOperationKind::ApplyRule,
///     com_operation: Some(WindowsFirewallComOperation::AddRule),
///     hresult: Some(hresult),
///     rule_label: None,
/// })?;
/// let nonce = FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
///     slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     nonce_bytes: vec![0x3C_u8; FIREWALL_PRESENCE_NONCE_BYTES],
/// })?;
///
/// // Act
/// let error_size = std::mem::size_of::<WindowsFirewallError>();
/// let member_error = WindowsFirewallError::from_pre_effect_local(
///     WindowsFirewallPreEffectLocalParams {
///         disposition: FirewallPreEffectDisposition::PreEffectFailure,
///         detail,
///         unconsumed_presence_nonce: Some(nonce),
///     },
/// );
/// let platform = member_error.target_platform();
/// let action = member_error.recovery_action();
/// let had_nonce = member_error.has_unconsumed_presence_nonce();
/// let lifted = member_error.into_firewall_error();
/// let downcast_has_nonce = lifted
///     .downcast_member_source::<WindowsFirewallError>()
///     .map(WindowsFirewallError::has_unconsumed_presence_nonce);
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size < 128);
/// assert_eq!(platform, FirewallIdentifier::Windows);
/// assert_eq!(action, FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs);
/// assert!(had_nonce);
/// assert!(lifted.has_unconsumed_presence_nonce());
/// assert_eq!(downcast_has_nonce, Some(false));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct WindowsFirewallError {
    pub(super) state: Box<WindowsFirewallErrorState>,
}

/// Fallible boundary constructor parameters for [`WindowsFirewallError::try_new`].
#[derive(Debug)]
pub struct WindowsFirewallErrorConstructorParams {
    /// Concrete-independent firewall failure disposition.
    pub disposition: FirewallDisposition,
    /// Closed member-error cause.
    pub cause: WindowsFirewallErrorCause,
    /// Optional unconsumed single-use presence nonce (admitted only on pre-effect non-replay states).
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Two-arm fallible boundary construction return type for [`WindowsFirewallError::try_new`] and [`WindowsFirewallError::try_from_idempotency_store_error`].
pub type WindowsFirewallErrorTryNewReturn =
    Result<WindowsFirewallError, WindowsFirewallErrorConstructionError>;

/// Fallible store-lifting constructor parameters for [`WindowsFirewallError::try_from_idempotency_store_error`].
#[derive(Debug)]
pub struct WindowsFirewallIdempotencyStoreFailureParams {
    /// Inner `idempotency-store-port/error` family error preserved unchanged.
    pub error: IdempotencyStoreError,
    /// Optional unconsumed single-use presence nonce (refused on post-custody or `ReplayedFailure` store errors).
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Infallible pre-effect local failure parameters for [`WindowsFirewallError::from_pre_effect_local`].
#[derive(Debug)]
pub struct WindowsFirewallPreEffectLocalParams {
    /// Narrowed pre-effect disposition admitting single-use presence recovery.
    pub disposition: FirewallPreEffectDisposition,
    /// Sanitized local Windows Defender Firewall failure detail.
    pub detail: WindowsFirewallLocalDetail,
    /// Optional unconsumed single-use presence nonce.
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Infallible post-custody local failure parameters for [`WindowsFirewallError::from_post_custody_local`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsFirewallPostCustodyLocalParams {
    /// Narrowed post-custody disposition forbidding single-use presence recovery.
    pub disposition: FirewallPostCustodyDisposition,
    /// Sanitized local Windows Defender Firewall failure detail.
    pub detail: WindowsFirewallLocalDetail,
}

/// Infallible declaration failure parameters for [`WindowsFirewallError::from_declaration_error`].
#[derive(Debug)]
pub struct WindowsFirewallDeclarationFailureParams {
    /// Narrowed pre-effect disposition admitting single-use presence recovery.
    pub disposition: FirewallPreEffectDisposition,
    /// Upstream `firewall-port/declaration` validation refusal preserved unchanged.
    pub error: FirewallDeclarationError,
    /// Optional unconsumed single-use presence nonce.
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Infallible presence-free store failure parameters for [`WindowsFirewallError::from_idempotency_store_without_presence`].
#[derive(Debug)]
pub struct WindowsFirewallStoreOnlyFailureParams {
    /// Inner `idempotency-store-port/error` family error preserved unchanged.
    pub error: IdempotencyStoreError,
}

/// Owned split returned by [`WindowsFirewallError::split_unconsumed_presence_nonce`] separating the presence-free error from any recovered [`FirewallPresenceNonce`].
#[derive(Debug)]
pub struct WindowsFirewallErrorSplit {
    /// Presence-free `WindowsFirewallError` preserving disposition and cause unchanged.
    pub error_without_presence: WindowsFirewallError,
    /// Optional unconsumed single-use presence nonce moved out by value.
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Secret-free uniquely owned boundary construction error for [`super`] identifier admission, HRESULT/detail validation, and [`WindowsFirewallError::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsFirewallErrorConstructionError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownName {
        domain: WindowsFirewallErrorDomain,
        unrecognized_name: String,
    },
    /// Boundary wire code matched no variant in `domain` (including `0_u8`).
    UnknownWireCode {
        domain: WindowsFirewallErrorDomain,
        unrecognized_code: u8,
    },
    /// Non-negative Win32/COM status code (`raw_code >= 0`) refused by [`WindowsFirewallComHresult::try_new`].
    NonFailureHresult { raw_code: i32 },
    /// `ComApiFault` refused because `com_operation` or `hresult` was absent.
    ComApiFaultRequiresOperationAndHresult,
    /// Unconsumed single-use presence nonce refused on a post-custody disposition.
    UnconsumedPresenceOnPostCustodyDisposition {
        disposition: FirewallPostCustodyDisposition,
    },
    /// Unconsumed single-use presence nonce refused on an inner `ReplayedFailure` store error.
    UnconsumedPresenceOnReplayedStoreFailure,
}
