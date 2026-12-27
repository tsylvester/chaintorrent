//! Public closed error domains, Linux backend/failure-kind/OS-category identifiers, confined [`LinuxFirewallOsDetail`], move-only [`LinuxFirewallError`], telemetry summary, split recovery, and boundary construction error surface for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallIdentifier,
    FirewallOperationKind, FirewallPresenceNonce,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
    FirewallRecoveryAction,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalKind};

use crate::declaration::LinuxFirewallDeclarationError;

/// Closed identifier naming every unit identifier domain in [`super`] for typed unknown-name refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallErrorDomain {
    /// Error-domain identifier set itself (`"domain"`).
    Domain,
    /// Linux host firewall backend identifier set (`"backend_kind"`).
    BackendKind,
    /// Linux host firewall failure-kind identifier set (`"failure_kind"`).
    FailureKind,
    /// Narrowed pre-effect OS failure-kind identifier set (`"pre_effect_os_failure_kind"`).
    PreEffectOsFailureKind,
    /// Narrowed post-custody OS failure-kind identifier set (`"post_custody_os_failure_kind"`).
    PostCustodyOsFailureKind,
    /// Confined Linux OS failure-category identifier set (`"os_failure_category"`).
    OsFailureCategory,
}

/// Two-arm boundary admission return type for [`LinuxFirewallErrorDomain`].
pub type LinuxFirewallErrorDomainAdmissionReturn =
    Result<LinuxFirewallErrorDomain, LinuxFirewallErrorConstructionError>;

/// Closed Linux host firewall backend identifier used in confined OS diagnostics without coupling to `crate::settings` or exposing OS handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallBackendKind {
    /// Linux kernel `nftables` netlink backend (`"nftables"`).
    Nftables,
    /// Linux `ufw` subprocess backend (`"ufw"`).
    Ufw,
}

/// Two-arm boundary admission return type for [`LinuxFirewallBackendKind`].
pub type LinuxFirewallBackendKindAdmissionReturn =
    Result<LinuxFirewallBackendKind, LinuxFirewallErrorConstructionError>;

/// Closed Linux host firewall failure-kind identifier classifying member failures without exposing raw OS handles, vendor types, or command output (`SI-19`, `ST-06`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-04@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN, BRANCH-IDENTIFIER-REFUSE-UNKNOWN, BRANCH-OS-FAILURE-KIND-WIDEN
/// // Contract: LinuxFirewallFailureKind round-trips canonical spellings, refuses unknown names with LinuxFirewallErrorDomain::FailureKind, and matches widened pre-effect and post-custody OS failure kinds.
/// // Arrange: LinuxFirewallPreEffectOsFailureKind::ConsentDenied and LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous.
/// // Act: widen both narrowed kinds, query canonical spellings, admit "consent_denied", and attempt admission of "iptables_raw".
/// // Assert: widened kinds match ConsentDenied and RuleStateAmbiguous with matching spellings, "consent_denied" admits ConsentDenied, and "iptables_raw" fails with UnknownIdentifierName for FailureKind.
/// use adapter_firewall_linux::error::{
///     LinuxFirewallErrorConstructionError, LinuxFirewallErrorDomain, LinuxFirewallFailureKind,
///     LinuxFirewallPostCustodyOsFailureKind, LinuxFirewallPreEffectOsFailureKind,
/// };
///
/// // Arrange
/// let pre_kind = LinuxFirewallPreEffectOsFailureKind::ConsentDenied;
/// let post_kind = LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous;
///
/// // Act
/// let widened_pre = pre_kind.into_failure_kind();
/// let widened_post = post_kind.into_failure_kind();
/// let admitted = LinuxFirewallFailureKind::try_from_name(pre_kind.name())?;
/// let rejected = LinuxFirewallFailureKind::try_from_name("iptables_raw");
///
/// // Assert
/// assert_eq!(widened_pre, LinuxFirewallFailureKind::ConsentDenied);
/// assert_eq!(widened_pre.name(), "consent_denied");
/// assert_eq!(widened_post, LinuxFirewallFailureKind::RuleStateAmbiguous);
/// assert_eq!(widened_post.name(), "rule_state_ambiguous");
/// assert_eq!(admitted, LinuxFirewallFailureKind::ConsentDenied);
/// assert_eq!(
///     rejected,
///     Err(LinuxFirewallErrorConstructionError::UnknownIdentifierName {
///         domain: LinuxFirewallErrorDomain::FailureKind,
///         unrecognized_name: "iptables_raw".to_owned(),
///     })
/// );
/// # Ok::<(), LinuxFirewallErrorConstructionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallFailureKind {
    /// Linux member declaration refusal (`"declaration_refusal"`).
    DeclarationRefusal,
    /// Upstream `firewall-port` declaration refusal (`"firewall_declaration_refusal"`).
    FirewallDeclarationRefusal,
    /// Preserved inner `idempotency-store-port` failure (`"idempotency_store_failure"`).
    IdempotencyStoreFailure,
    /// Interactive local Polkit or operator consent denied prior to rule mutation (`"consent_denied"`).
    ConsentDenied,
    /// Privilege escalation refused prior to rule mutation (`"privilege_escalation_refused"`).
    PrivilegeEscalationRefused,
    /// Linux `nftables` netlink or `ufw` backend unavailable (`"backend_unavailable"`).
    BackendUnavailable,
    /// Bounded Linux rule operation deadline exceeded (`"rule_operation_timeout"`).
    RuleOperationTimeout,
    /// Linux backend command or netlink request rejected (`"backend_command_rejected"`).
    BackendCommandRejected,
    /// Post-custody host firewall rule state could not be verified deterministically (`"rule_state_ambiguous"`).
    RuleStateAmbiguous,
}

/// Two-arm boundary admission return type for [`LinuxFirewallFailureKind`].
pub type LinuxFirewallFailureKindAdmissionReturn =
    Result<LinuxFirewallFailureKind, LinuxFirewallErrorConstructionError>;

/// Narrowed pre-effect Linux OS failure-kind subset preventing invalid pre-effect versus post-custody pairings by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallPreEffectOsFailureKind {
    /// Interactive local Polkit or operator consent denied (`"consent_denied"`).
    ConsentDenied,
    /// Privilege escalation refused prior to mutation (`"privilege_escalation_refused"`).
    PrivilegeEscalationRefused,
    /// Linux backend unavailable prior to mutation (`"backend_unavailable"`).
    BackendUnavailable,
    /// Pre-effect rule operation timed out before custody (`"rule_operation_timeout"`).
    RuleOperationTimeout,
    /// Backend command rejected prior to mutation (`"backend_command_rejected"`).
    BackendCommandRejected,
}

/// Two-arm boundary admission return type for [`LinuxFirewallPreEffectOsFailureKind`].
pub type LinuxFirewallPreEffectOsFailureKindAdmissionReturn =
    Result<LinuxFirewallPreEffectOsFailureKind, LinuxFirewallErrorConstructionError>;

/// Narrowed post-custody Linux OS failure-kind subset preventing pre-effect-only failures from inhabiting post-custody states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallPostCustodyOsFailureKind {
    /// Post-custody rule operation timed out (`"rule_operation_timeout"`).
    RuleOperationTimeout,
    /// Post-custody backend command rejected (`"backend_command_rejected"`).
    BackendCommandRejected,
    /// Post-custody host firewall rule state remains ambiguous (`"rule_state_ambiguous"`).
    RuleStateAmbiguous,
}

/// Two-arm boundary admission return type for [`LinuxFirewallPostCustodyOsFailureKind`].
pub type LinuxFirewallPostCustodyOsFailureKindAdmissionReturn =
    Result<LinuxFirewallPostCustodyOsFailureKind, LinuxFirewallErrorConstructionError>;

/// Closed confined Linux OS failure category carrying zero raw stderr buffers, handles, or secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallOsFailureCategory {
    /// OS permission denied (`"permission_denied"`).
    PermissionDenied,
    /// Polkit interactive consent refused (`"polkit_consent_refused"`).
    PolkitConsentRefused,
    /// `ufw` binary or `nftables` netlink socket unavailable (`"binary_or_netlink_unavailable"`).
    BinaryOrNetlinkUnavailable,
    /// Expected Linux firewall chain or table missing (`"chain_or_table_missing"`).
    ChainOrTableMissing,
    /// Rule conflict or target rule not found (`"rule_conflict_or_not_found"`).
    RuleConflictOrNotFound,
    /// Bounded Linux rule operation deadline exceeded (`"deadline_exceeded"`).
    DeadlineExceeded,
    /// Netlink protocol or structured command output parse error (`"protocol_or_parse_error"`).
    ProtocolOrParseError,
    /// Post-mutation verification returned uncertain state (`"post_mutation_verification_uncertain"`).
    PostMutationVerificationUncertain,
}

/// Two-arm boundary admission return type for [`LinuxFirewallOsFailureCategory`].
pub type LinuxFirewallOsFailureCategoryAdmissionReturn =
    Result<LinuxFirewallOsFailureCategory, LinuxFirewallErrorConstructionError>;

/// Single-struct constructor parameters for [`LinuxFirewallOsDetail::from_parts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallOsDetailParams {
    /// Linux host firewall backend producing the confined failure.
    pub backend: LinuxFirewallBackendKind,
    /// Host firewall rule operation kind under execution.
    pub operation: FirewallOperationKind,
    /// Closed confined OS failure category.
    pub category: LinuxFirewallOsFailureCategory,
    /// Optional numeric POSIX `errno` confined as `i32`.
    pub os_errno: Option<i32>,
    /// Optional numeric subprocess exit status confined as `i32`.
    pub exit_status: Option<i32>,
}

/// Confined secret-free Linux OS failure detail holding only closed identifiers and optional numeric OS codes (`XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, BRANCH-OS-DETAIL-CONSTRUCT-AND-INSPECT, BRANCH-OS-DETAIL-DISPLAY-SECRET-FREE
/// // Contract: LinuxFirewallOsDetail::from_parts seals closed backend, operation, category, and numeric OS codes and formats a secret-free diagnostic via Display.
/// // Arrange: LinuxFirewallOsDetailParams for Nftables ApplyRule PolkitConsentRefused with errno 13 and no exit status.
/// // Act: construct LinuxFirewallOsDetail::from_parts, read all five const getters, and format via Display.
/// // Assert: getters return exact fields and Display includes backend, operation, category, and os_errno=13.
/// use adapter_firewall_linux::error::{
///     LinuxFirewallBackendKind, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
///     LinuxFirewallOsFailureCategory,
/// };
/// use firewall_port::declaration::FirewallOperationKind;
///
/// // Arrange
/// let params = LinuxFirewallOsDetailParams {
///     backend: LinuxFirewallBackendKind::Nftables,
///     operation: FirewallOperationKind::ApplyRule,
///     category: LinuxFirewallOsFailureCategory::PolkitConsentRefused,
///     os_errno: Some(13),
///     exit_status: None,
/// };
///
/// // Act
/// let detail = LinuxFirewallOsDetail::from_parts(params);
/// let formatted = detail.to_string();
///
/// // Assert
/// assert_eq!(detail.backend(), LinuxFirewallBackendKind::Nftables);
/// assert_eq!(detail.operation(), FirewallOperationKind::ApplyRule);
/// assert_eq!(
///     detail.category(),
///     LinuxFirewallOsFailureCategory::PolkitConsentRefused
/// );
/// assert_eq!(detail.os_errno(), Some(13));
/// assert_eq!(detail.exit_status(), None);
/// assert!(formatted.contains("nftables"));
/// assert!(formatted.contains("apply_rule"));
/// assert!(formatted.contains("polkit_consent_refused"));
/// assert!(formatted.contains("os_errno=13"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallOsDetail {
    pub(super) backend: LinuxFirewallBackendKind,
    pub(super) operation: FirewallOperationKind,
    pub(super) category: LinuxFirewallOsFailureCategory,
    pub(super) os_errno: Option<i32>,
    pub(super) exit_status: Option<i32>,
}

/// Secret-free uniquely owned boundary construction error for [`super`] identifier admission and [`LinuxFirewallError::try_from_idempotency_store`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinuxFirewallErrorConstructionError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: LinuxFirewallErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Unconsumed [`FirewallPresenceNonce`] was attached to a post-custody [`IdempotencyStoreError`] disposition.
    UnconsumedPresenceOnPostCustodyDisposition {
        /// Narrowed post-custody disposition forbidding single-use input recovery.
        disposition: FirewallPostCustodyDisposition,
    },
    /// Unconsumed [`FirewallPresenceNonce`] was attached to a replayed settled [`IdempotencyStoreError`] failure.
    UnconsumedPresenceOnReplayedStoreFailure,
}

/// Private closed-sum storage making unconsumed single-use presence nonces unrepresentable on post-custody OS failures and keeping [`LinuxFirewallError`] pointer-sized (`< 128` bytes).
pub(super) enum LinuxFirewallErrorState {
    DeclarationRefusal {
        error: LinuxFirewallDeclarationError,
        unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
    },
    FirewallDeclarationRefusal {
        error: FirewallDeclarationError,
        unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
    },
    IdempotencyStoreFailure {
        error: IdempotencyStoreError,
        unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
    },
    PreEffectOsFailure {
        disposition: FirewallPreEffectDisposition,
        failure_kind: LinuxFirewallPreEffectOsFailureKind,
        detail: LinuxFirewallOsDetail,
        unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
    },
    PostCustodyOsFailure {
        disposition: FirewallPostCustodyDisposition,
        failure_kind: LinuxFirewallPostCustodyOsFailureKind,
        detail: LinuxFirewallOsDetail,
    },
}

/// Move-only, uniquely owned thread-safe member error for `FirewallIdentifier::Linux`, confining Linux `nftables`/`ufw` failures locally, preserving inner [`IdempotencyStoreError`] unchanged, and recovering unconsumed single-use [`FirewallPresenceNonce`] values by move (`SI-19`, `ST-06`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-FROM-PRE-EFFECT-OS-FAILURE, BRANCH-ERROR-INSPECT-DECLARATION-AND-OS-ARMS, BRANCH-ERROR-RECOVERY-ACTION-CLASSIFICATION, BRANCH-ERROR-INTO-FIREWALL-ERROR-PRE-EFFECT
/// // Contract: LinuxFirewallError stays pointer-sized (< 128 bytes), preserves confined OS failure metadata and unconsumed FirewallPresenceNonce, and lifts into FirewallError with downcast recovery and hoisted nonce.
/// // Arrange: a 32-byte FirewallPresenceNonce and a pre-effect ConsentDenied OS failure detail.
/// // Act: inspect size_of::<LinuxFirewallError>(), construct LinuxFirewallError via from_pre_effect_os_failure, query metadata and recovery_action, lift via into_firewall_error, downcast the boxed member error, and move out the hoisted nonce.
/// // Assert: stack size equals size_of::<usize>(), LinuxFirewallError reports Linux/PreEffectFailure/ConsentDenied/RetryPreEffectWithRecoveredInputs, FirewallError downcasts to LinuxFirewallError without nonce, and hoisted nonce is Some.
/// use adapter_firewall_linux::error::{
///     LinuxFirewallBackendKind, LinuxFirewallError, LinuxFirewallFailureKind,
///     LinuxFirewallOsDetail, LinuxFirewallOsDetailParams, LinuxFirewallOsFailureCategory,
///     LinuxFirewallPreEffectOsFailureKind, LinuxFirewallPreEffectOsFailureParams,
/// };
/// use firewall_port::declaration::{
///     FIREWALL_PRESENCE_NONCE_BYTES, FirewallDeclarationError, FirewallIdentifier,
///     FirewallOperationKind, FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
///     FirewallPresenceSlotFormDescriptor,
/// };
/// use firewall_port::error::{
///     FirewallDisposition, FirewallPreEffectDisposition, FirewallRecoveryAction,
/// };
///
/// // Arrange
/// let nonce = FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
///     slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     nonce_bytes: vec![0x42_u8; FIREWALL_PRESENCE_NONCE_BYTES],
/// })?;
/// let detail = LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
///     backend: LinuxFirewallBackendKind::Nftables,
///     operation: FirewallOperationKind::ApplyRule,
///     category: LinuxFirewallOsFailureCategory::PolkitConsentRefused,
///     os_errno: Some(13),
///     exit_status: None,
/// });
///
/// // Act
/// let error_size = std::mem::size_of::<LinuxFirewallError>();
/// let member_error = LinuxFirewallError::from_pre_effect_os_failure(
///     LinuxFirewallPreEffectOsFailureParams {
///         disposition: FirewallPreEffectDisposition::PreEffectFailure,
///         failure_kind: LinuxFirewallPreEffectOsFailureKind::ConsentDenied,
///         detail,
///         unconsumed_presence_nonce: Some(nonce),
///     },
/// );
/// let member_id = member_error.member_identifier();
/// let disposition = member_error.disposition();
/// let failure_kind = member_error.failure_kind();
/// let recovery_action = member_error.recovery_action();
/// let firewall_error = member_error.into_firewall_error();
/// let downcast_ok = firewall_error
///     .downcast_member_source::<LinuxFirewallError>()
///     .is_some_and(|inner| {
///         inner.failure_kind() == LinuxFirewallFailureKind::ConsentDenied
///             && !inner.has_unconsumed_presence_nonce()
///     });
/// let recovered_nonce = firewall_error.into_unconsumed_presence_nonce();
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size < 128);
/// assert_eq!(member_id, FirewallIdentifier::Linux);
/// assert_eq!(disposition, FirewallDisposition::PreEffectFailure);
/// assert_eq!(failure_kind, LinuxFirewallFailureKind::ConsentDenied);
/// assert_eq!(
///     recovery_action,
///     FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
/// );
/// assert!(downcast_ok);
/// assert!(recovered_nonce.is_some());
/// # Ok::<(), FirewallDeclarationError>(())
/// ```
pub struct LinuxFirewallError {
    pub(super) state: Box<LinuxFirewallErrorState>,
}

/// Two-arm fallible constructor return type for [`LinuxFirewallError::try_from_idempotency_store`].
pub type LinuxFirewallErrorReturn = Result<LinuxFirewallError, LinuxFirewallErrorConstructionError>;

/// Single-struct parameters for infallible construction via [`LinuxFirewallError::from_declaration_refusal`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct LinuxFirewallDeclarationRefusalParams {
    /// Upstream Linux declaration error preserved unchanged.
    pub error: LinuxFirewallDeclarationError,
    /// Optional unconsumed single-use presence nonce retained for pre-effect recovery.
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Single-struct parameters for infallible construction via [`LinuxFirewallError::from_firewall_declaration_refusal`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct LinuxFirewallPortDeclarationRefusalParams {
    /// Upstream `firewall-port` declaration error preserved unchanged.
    pub error: FirewallDeclarationError,
    /// Optional unconsumed single-use presence nonce retained for pre-effect recovery.
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Single-struct parameters for fallible construction via [`LinuxFirewallError::try_from_idempotency_store`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct LinuxFirewallIdempotencyStoreErrorParams {
    /// Inner `idempotency-store-port` failure preserved unchanged.
    pub error: IdempotencyStoreError,
    /// Optional unconsumed single-use presence nonce admitted solely on pre-effect non-replay store failures.
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Single-struct parameters for infallible construction via [`LinuxFirewallError::from_pre_effect_os_failure`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct LinuxFirewallPreEffectOsFailureParams {
    /// Narrowed pre-effect failure disposition.
    pub disposition: FirewallPreEffectDisposition,
    /// Narrowed pre-effect Linux OS failure kind.
    pub failure_kind: LinuxFirewallPreEffectOsFailureKind,
    /// Confined secret-free Linux OS failure detail.
    pub detail: LinuxFirewallOsDetail,
    /// Optional unconsumed single-use presence nonce retained for pre-effect recovery.
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Single-struct parameters for infallible construction via [`LinuxFirewallError::from_post_custody_os_failure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallPostCustodyOsFailureParams {
    /// Narrowed post-custody failure disposition.
    pub disposition: FirewallPostCustodyDisposition,
    /// Narrowed post-custody Linux OS failure kind.
    pub failure_kind: LinuxFirewallPostCustodyOsFailureKind,
    /// Confined secret-free Linux OS failure detail.
    pub detail: LinuxFirewallOsDetail,
}

/// Secret-free structured telemetry summary projected from [`LinuxFirewallError::instrumentation_summary`] strictly over closed identifiers and form descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallErrorSummary {
    /// Fixed host firewall member identifier (`FirewallIdentifier::Linux`).
    pub member_identifier: FirewallIdentifier,
    /// Concrete-independent failure disposition.
    pub disposition: FirewallDisposition,
    /// Closed Linux member failure kind.
    pub failure_kind: LinuxFirewallFailureKind,
    /// Consent-preserving operator recovery action.
    pub recovery_action: FirewallRecoveryAction,
    /// Confined Linux OS failure detail when present.
    pub os_detail: Option<LinuxFirewallOsDetail>,
    /// Inner idempotency-store operation kind when present.
    pub store_operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Inner idempotency-store refusal kind when present.
    pub store_refusal_kind: Option<IdempotencyStoreRefusalKind>,
    /// Inner idempotency-store observed settlement fact kind when present.
    pub store_observed_fact_kind: Option<ObservedSettlementFactKind>,
    /// Active form descriptor of any held unconsumed single-use presence nonce.
    pub unconsumed_presence_form: Option<FirewallActivePresenceForm>,
}

/// Move-only decomposition returned by [`LinuxFirewallError::split_unconsumed_presence_nonce`], hoisting any unconsumed [`FirewallPresenceNonce`] out while preserving inner `!Clone` [`IdempotencyStoreError`] intact.
pub struct LinuxFirewallErrorSplit {
    /// Remaining [`LinuxFirewallError`] with its unconsumed presence-nonce slot cleared to `None`.
    pub error_without_nonce: LinuxFirewallError,
    /// Extracted unconsumed single-use presence nonce, if any.
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}
