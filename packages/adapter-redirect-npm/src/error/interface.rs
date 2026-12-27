//! Public closed-set classifiers, error detail sums, uniquely owned thread-safe [`NpmRedirectError`], typed constructor parameters, split/parts views, and validation error surface for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitError, SingleUseWrapper, SingleUseWrapperError,
};
use filesystem_port::error::FilesystemError;
use idempotency_store_port::error::IdempotencyStoreError;
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectDeclarationError, RedirectOperationKind, RedirectScope,
    RedirectTargetBindingKind,
};
use redirect_port::error::{
    RedirectDisposition, RedirectPostCustodyDisposition, RedirectPreEffectDisposition,
};

/// Closed capability classifier naming the exact failed `adapter-redirect-npm` capability without exposing adapter internals or secret payloads (`SI-07`, `IC-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-CLASSIFIER-ORDER-AND-NAME
/// // Contract: NpmRedirectFailureCategory::ALL is strictly ascending in derived Ord order and every variant maps to a distinct snake-case spelling.
/// // Arrange: NpmRedirectFailureCategory::ALL.
/// // Act: collect variants into a BTreeSet and inspect name() on every variant.
/// // Assert: BTreeSet order matches ALL identically and all 8 spellings are distinct and non-empty.
/// use std::collections::BTreeSet;
///
/// use adapter_redirect_npm::error::NpmRedirectFailureCategory;
///
/// // Arrange
/// let all = NpmRedirectFailureCategory::ALL;
///
/// // Act
/// let ordered: Vec<NpmRedirectFailureCategory> = all.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let names: BTreeSet<&'static str> = all.into_iter().map(NpmRedirectFailureCategory::name).collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &all);
/// assert_eq!(names.len(), all.len());
/// assert_eq!(NpmRedirectFailureCategory::NpmrcParse.name(), "npmrc_parse");
/// assert_eq!(NpmRedirectFailureCategory::InnerIdempotencyStore.name(), "inner_idempotency_store");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmRedirectFailureCategory {
    /// `.npmrc` parsing or syntax validation failure (`"npmrc_parse"`).
    NpmrcParse,
    /// `.npmrc` rendering or serialization failure (`"npmrc_write"`).
    NpmrcWrite,
    /// Target path confinement or settings-bound refusal (`"target_confinement"`).
    TargetConfinement,
    /// Host `.npmrc` drift detected against recorded backup snapshot (`"config_drift"`).
    ConfigDrift,
    /// Required backup snapshot unavailable during restore or finalization (`"backup_restore"`).
    BackupRestore,
    /// Presence-confirmation nonce or `redirect-port` declaration refusal (`"consent_and_declaration"`).
    ConsentAndDeclaration,
    /// Preserved inner `filesystem-port` failure (`"inner_filesystem"`).
    InnerFilesystem,
    /// Preserved inner `idempotency-store-port` failure (`"inner_idempotency_store"`).
    InnerIdempotencyStore,
}

/// Closed safe, non-bypassing recovery action classifier for `XA-04` failure reporting (`SI-07`, `IC-06`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmRedirectRecoveryAction {
    /// Inspect and repair the host `.npmrc` configuration or backup snapshot before retrying (`"inspect_and_repair_npmrc"`).
    InspectAndRepairNpmrc,
    /// Reconcile host `.npmrc` drift with the recorded snapshot or explicit force-restore policy (`"reconcile_config_drift"`).
    ReconcileConfigDrift,
    /// Verify confined target bounds, settings scope, and host filesystem permissions (`"verify_target_bounds_and_permissions"`).
    VerifyTargetBoundsAndPermissions,
    /// Reconfirm local operator presence with a fresh single-use presence-confirmation nonce (`"reconfirm_local_presence"`).
    ReconfirmLocalPresence,
    /// Retry or reconcile the idempotent stage under its recorded execution key (`"retry_or_reconcile_idempotent_stage"`).
    RetryOrReconcileIdempotentStage,
    /// Escalate settled post-effect or ambiguous in-flight `.npmrc` state for operator reconciliation (`"escalate_post_effect_inconsistency"`).
    EscalatePostEffectInconsistency,
}

/// Closed local `.npmrc` parser and writer issue classifier recording zero raw configuration lines or `_authToken` secrets (`SI-07`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmrcSyntaxIssueKind {
    /// Input `.npmrc` bytes were not valid UTF-8 (`"invalid_utf8"`).
    InvalidUtf8,
    /// Input `.npmrc` file exceeded the configured maximum byte ceiling (`"file_exceeds_max_bytes"`).
    FileExceedsMaxBytes,
    /// A directive line could not be parsed as valid `.npmrc` key-value syntax (`"malformed_directive_line"`).
    MalformedDirectiveLine,
    /// Duplicate conflicting registry keys appeared in the same `.npmrc` document (`"duplicate_conflicting_registry_key"`).
    DuplicateConflictingRegistryKey,
    /// Preserved `@scope:registry` or private-registry passthrough entries exceeded configured bounds (`"passthrough_scope_count_exceeded"`).
    PassthroughScopeCountExceeded,
    /// Secret-redaction guard detected an unsafe credential write or formatting attempt (`"secret_redaction_guard_triggered"`).
    SecretRedactionGuardTriggered,
}

/// Closed adapter-local failure detail carrying no inner port error and zero raw `.npmrc` or credential text (`SI-07`, `IC-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-DETAIL-CATEGORY-AND-WIDEN
/// // Contract: NpmRedirectLocalDetail projects its exact NpmRedirectFailureCategory and widens infallibly into NpmRedirectErrorDetail preserving category().
/// // Arrange: a ConfigDriftDetected local detail for FailClosedOnConfigDrift and CompensateRestore.
/// // Act: inspect category() on the local detail, widen via into_error_detail(), and inspect category() on the widened detail.
/// // Assert: both category() calls return NpmRedirectFailureCategory::ConfigDrift.
/// use adapter_redirect_npm::error::{NpmRedirectFailureCategory, NpmRedirectLocalDetail};
/// use redirect_port::declaration::{RedirectBackupPolicy, RedirectOperationKind};
///
/// // Arrange
/// let local = NpmRedirectLocalDetail::ConfigDriftDetected {
///     backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///     operation: RedirectOperationKind::CompensateRestore,
/// };
///
/// // Act
/// let local_category = local.category();
/// let widened = local.into_error_detail();
/// let widened_category = widened.category();
///
/// // Assert
/// assert_eq!(local_category, NpmRedirectFailureCategory::ConfigDrift);
/// assert_eq!(widened_category, NpmRedirectFailureCategory::ConfigDrift);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmRedirectLocalDetail {
    /// `.npmrc` parser refusal recording only structural line number and byte count, never raw file content.
    NpmrcParseFailed {
        /// Closed `.npmrc` syntax issue classifier.
        issue: NpmrcSyntaxIssueKind,
        /// Optional 1-indexed offending line number.
        line_number: Option<usize>,
        /// Optional observed byte length of the rejected document.
        byte_count: Option<u64>,
    },
    /// `.npmrc` writer refusal classified locally without emitting raw lines or `_authToken` values.
    NpmrcWriteFailed {
        /// Closed `.npmrc` syntax or redaction guard issue classifier.
        issue: NpmrcSyntaxIssueKind,
    },
    /// Target path fell outside the confined root for `target_binding` without echoing untrusted host paths verbatim.
    TargetOutsideConfinedRoot {
        /// Closed target-binding kind whose confinement bound was violated.
        target_binding: RedirectTargetBindingKind,
    },
    /// Requested redirect settings violated pre-fold admitted scope, target-binding, or backup-policy bounds.
    SettingsBoundRefused {
        /// Closed redirect scope refused by settings bounds.
        scope: RedirectScope,
        /// Closed target-binding kind refused by settings bounds.
        target_binding: RedirectTargetBindingKind,
        /// Closed backup policy refused by settings bounds.
        backup_policy: RedirectBackupPolicy,
    },
    /// Host `.npmrc` drifted from the recorded pre-mutation snapshot commitment (`SI-07`, `IC-06`).
    ConfigDriftDetected {
        /// Active backup policy governing the drift check.
        backup_policy: RedirectBackupPolicy,
        /// Cohesive redirect operation that detected configuration drift.
        operation: RedirectOperationKind,
    },
    /// Required backup snapshot was unavailable for the requested operation (`SI-07`, `IC-06`).
    BackupSnapshotUnavailable {
        /// Cohesive redirect operation requiring the missing backup snapshot.
        operation: RedirectOperationKind,
    },
    /// Underlying [`RedirectDeclarationError`] from [`redirect_port::declaration`] preserved unchanged.
    RedirectDeclaration(RedirectDeclarationError),
}

/// Closed full member-error detail union combining adapter-local failures, single-use nonce commit refusals, and uniquely owned inner port errors (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum NpmRedirectErrorDetail {
    /// `.npmrc` parser refusal recording only structural line number and byte count.
    NpmrcParseFailed {
        /// Closed `.npmrc` syntax issue classifier.
        issue: NpmrcSyntaxIssueKind,
        /// Optional 1-indexed offending line number.
        line_number: Option<usize>,
        /// Optional observed byte length of the rejected document.
        byte_count: Option<u64>,
    },
    /// `.npmrc` writer refusal classified locally.
    NpmrcWriteFailed {
        /// Closed `.npmrc` syntax or redaction guard issue classifier.
        issue: NpmrcSyntaxIssueKind,
    },
    /// Target path fell outside the confined root for `target_binding`.
    TargetOutsideConfinedRoot {
        /// Closed target-binding kind whose confinement bound was violated.
        target_binding: RedirectTargetBindingKind,
    },
    /// Requested redirect settings violated pre-fold admitted bounds.
    SettingsBoundRefused {
        /// Closed redirect scope refused by settings bounds.
        scope: RedirectScope,
        /// Closed target-binding kind refused by settings bounds.
        target_binding: RedirectTargetBindingKind,
        /// Closed backup policy refused by settings bounds.
        backup_policy: RedirectBackupPolicy,
    },
    /// Host `.npmrc` drifted from the recorded pre-mutation snapshot commitment.
    ConfigDriftDetected {
        /// Active backup policy governing the drift check.
        backup_policy: RedirectBackupPolicy,
        /// Cohesive redirect operation that detected configuration drift.
        operation: RedirectOperationKind,
    },
    /// Required backup snapshot was unavailable for the requested operation.
    BackupSnapshotUnavailable {
        /// Cohesive redirect operation requiring the missing backup snapshot.
        operation: RedirectOperationKind,
    },
    /// Underlying [`RedirectDeclarationError`] preserved unchanged.
    RedirectDeclaration(RedirectDeclarationError),
    /// Single-use presence-confirmation nonce commit refusal preserving [`SingleUseWrapperError`] unchanged.
    SingleUseNonceCommit {
        /// Underlying [`SingleUseWrapperError`] from [`boundary_wrappers::single_use_wrapper`].
        reason: SingleUseWrapperError,
    },
    /// Uniquely owned inner [`FilesystemError`] preserved unchanged via `Box`.
    Filesystem(Box<FilesystemError>),
    /// Uniquely owned inner [`IdempotencyStoreError`] preserved unchanged via `Box`.
    IdempotencyStore(Box<IdempotencyStoreError>),
}

/// Uniquely owned thread-safe (`Send + Sync + 'static`, `!Clone`, `!Copy`) member error for `adapter-redirect-npm` preserving inner `FilesystemError` and `IdempotencyStoreError` unchanged and recovering unconsumed single-use presence nonces by move (`SI-07`, `IC-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-LOCAL-PRE-EFFECT, BRANCH-NPM-ERROR-INSPECTORS-AND-INNER-BORROWS, BRANCH-NPM-ERROR-NONCE-DESCRIPTOR-INSPECTION, BRANCH-NPM-ERROR-INTO-REDIRECT-ERROR-PRE-EFFECT, BRANCH-NPM-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: from_local_pre_effect attaches an unconsumed presence nonce whose form is inspectable without leaking raw bytes, and into_redirect_error lifts both the downcastable NpmRedirectError and the nonce into RedirectError.
/// // Arrange: a 16-byte PresenceConfirmationNonce SingleUseWrapper holding sentinel bytes and a pre-effect NpmrcParseFailed local detail.
/// // Act: construct NpmRedirectError via from_local_pre_effect, inspect metadata and formatted output, then convert via into_redirect_error.
/// // Assert: Debug and Display omit sentinel bytes, member_identifier equals Npm, recovery_action equals InspectAndRepairNpmrc, and RedirectError downcasts back to &NpmRedirectError while carrying the moved nonce.
/// use adapter_redirect_npm::declaration::NPM_REDIRECT_IDENTIFIER;
/// use adapter_redirect_npm::error::{
///     NpmRedirectError, NpmRedirectFailureCategory, NpmRedirectLocalDetail,
///     NpmRedirectLocalPreEffectParams, NpmRedirectRecoveryAction, NpmrcSyntaxIssueKind,
/// };
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams, SingleUseWrapperError,
/// };
/// use redirect_port::declaration::{RedirectOperationKind, RedirectScope};
/// use redirect_port::error::{RedirectDisposition, RedirectPreEffectDisposition};
///
/// // Arrange
/// let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 16,
/// };
/// let nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: nonce_form,
///     material: SingleUseMaterial::Public(b"SECRET_NONCE_16!".to_vec()),
/// })?;
///
/// // Act
/// let error = NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
///     operation: RedirectOperationKind::BackupAndApply,
///     scope: Some(RedirectScope::Project),
///     execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
///     disposition: RedirectPreEffectDisposition::ValueRefusal,
///     detail: NpmRedirectLocalDetail::NpmrcParseFailed {
///         issue: NpmrcSyntaxIssueKind::MalformedDirectiveLine,
///         line_number: Some(4),
///         byte_count: Some(128),
///     },
///     unconsumed_presence_nonce: Some(nonce),
/// });
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let member_id = error.member_identifier();
/// let category = error.category();
/// let action = error.recovery_action();
/// let inspected_form = error.unconsumed_presence_nonce_form();
/// let redirect_error = error.into_redirect_error();
///
/// // Assert
/// assert!(!debug_text.contains("SECRET_NONCE_16!"));
/// assert!(!display_text.contains("SECRET_NONCE_16!"));
/// assert_eq!(member_id, NPM_REDIRECT_IDENTIFIER);
/// assert_eq!(category, NpmRedirectFailureCategory::NpmrcParse);
/// assert_eq!(action, NpmRedirectRecoveryAction::InspectAndRepairNpmrc);
/// assert_eq!(inspected_form, Some(nonce_form));
/// assert_eq!(redirect_error.disposition(), RedirectDisposition::ValueRefusal);
/// assert!(redirect_error.downcast_member_source::<NpmRedirectError>().is_some());
/// assert_eq!(redirect_error.unconsumed_single_use_form(), Some(nonce_form));
/// assert!(redirect_error.into_unconsumed_single_use().is_some());
/// # Ok::<(), SingleUseWrapperError>(())
/// ```
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NpmRedirectError {
    pub(super) operation: RedirectOperationKind,
    pub(super) scope: Option<RedirectScope>,
    pub(super) execution_scope: Option<ExecutionIdempotencyScopeKind>,
    pub(super) disposition: RedirectDisposition,
    pub(super) detail: NpmRedirectErrorDetail,
    pub(super) unconsumed_presence_nonce: Option<SingleUseWrapper>,
}

/// Infallible constructor parameters for [`NpmRedirectError::from_local_pre_effect`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NpmRedirectLocalPreEffectParams {
    /// Cohesive redirect operation that failed.
    pub operation: RedirectOperationKind,
    /// Optional redirect scope active when the failure occurred.
    pub scope: Option<RedirectScope>,
    /// Optional execution idempotency scope active when the failure occurred.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Narrowed pre-effect disposition admitting optional unconsumed presence-nonce recovery.
    pub disposition: RedirectPreEffectDisposition,
    /// Closed adapter-local failure detail.
    pub detail: NpmRedirectLocalDetail,
    /// Optional unconsumed move-only presence-confirmation nonce preserved by move.
    pub unconsumed_presence_nonce: Option<SingleUseWrapper>,
}

/// Infallible constructor parameters for [`NpmRedirectError::from_local_post_custody`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmRedirectLocalPostCustodyParams {
    /// Cohesive redirect operation that failed.
    pub operation: RedirectOperationKind,
    /// Optional redirect scope active when the failure occurred.
    pub scope: Option<RedirectScope>,
    /// Optional execution idempotency scope active when the failure occurred.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Narrowed post-custody disposition forbidding unconsumed presence-nonce attachment.
    pub disposition: RedirectPostCustodyDisposition,
    /// Closed adapter-local failure detail.
    pub detail: NpmRedirectLocalDetail,
}

/// Infallible constructor parameters for [`NpmRedirectError::from_single_use_commit_error`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NpmRedirectSingleUseCommitErrorParams {
    /// Cohesive redirect operation during which single-use commit failed.
    pub operation: RedirectOperationKind,
    /// Optional redirect scope active when single-use commit failed.
    pub scope: Option<RedirectScope>,
    /// Optional execution idempotency scope active when single-use commit failed.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Narrowed pre-effect disposition classifying the refused single-use commit.
    pub disposition: RedirectPreEffectDisposition,
    /// Move-only [`SingleUseCommitError`] pairing the refusal reason with the intact unconsumed wrapper.
    pub commit_error: SingleUseCommitError,
}

/// Fallible constructor parameters for [`NpmRedirectError::try_from_filesystem_error`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NpmRedirectFilesystemErrorParams {
    /// Cohesive redirect operation that invoked `filesystem-port`.
    pub operation: RedirectOperationKind,
    /// Optional redirect scope active when `filesystem-port` failed.
    pub scope: Option<RedirectScope>,
    /// Optional execution idempotency scope active when `filesystem-port` failed.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Inner [`FilesystemError`] preserved unchanged inside `NpmRedirectErrorDetail::Filesystem`.
    pub filesystem_error: FilesystemError,
    /// Optional unconsumed move-only presence-confirmation nonce admitted only on pre-effect dispositions.
    pub unconsumed_presence_nonce: Option<SingleUseWrapper>,
}

/// Fallible constructor parameters for [`NpmRedirectError::try_from_idempotency_store_error`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NpmRedirectIdempotencyStoreErrorParams {
    /// Cohesive redirect operation that invoked `idempotency-store-port`.
    pub operation: RedirectOperationKind,
    /// Optional redirect scope active when `idempotency-store-port` failed.
    pub scope: Option<RedirectScope>,
    /// Optional execution idempotency scope active when `idempotency-store-port` failed.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Inner [`IdempotencyStoreError`] preserved unchanged inside `NpmRedirectErrorDetail::IdempotencyStore`.
    pub idempotency_store_error: IdempotencyStoreError,
    /// Optional unconsumed move-only presence-confirmation nonce admitted only on pre-effect dispositions.
    pub unconsumed_presence_nonce: Option<SingleUseWrapper>,
}

/// Fallible boundary constructor parameters for [`NpmRedirectError::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NpmRedirectErrorConstructorParams {
    /// Cohesive redirect operation that failed.
    pub operation: RedirectOperationKind,
    /// Optional redirect scope active when the failure occurred.
    pub scope: Option<RedirectScope>,
    /// Optional execution idempotency scope active when the failure occurred.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Concrete-independent failure disposition validated against any inner port error and presence nonce.
    pub disposition: RedirectDisposition,
    /// Closed full member-error detail.
    pub detail: NpmRedirectErrorDetail,
    /// Optional unconsumed move-only presence-confirmation nonce admitted only on pre-effect dispositions.
    pub unconsumed_presence_nonce: Option<SingleUseWrapper>,
}

/// Two-arm boundary construction return type for [`NpmRedirectError`] fallible constructors.
pub type NpmRedirectErrorTryNewReturn = Result<NpmRedirectError, NpmRedirectErrorValidationError>;

/// Owned split returned by [`NpmRedirectError::take_unconsumed_presence_nonce`] moving out any unconsumed nonce while preserving [`NpmRedirectError`] unchanged.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NpmRedirectErrorSingleUseSplit {
    /// Intact [`NpmRedirectError`] with `unconsumed_presence_nonce` cleared to `None`.
    pub error: NpmRedirectError,
    /// Extracted unconsumed move-only [`SingleUseWrapper`] when present.
    pub unconsumed_presence_nonce: Option<SingleUseWrapper>,
}

/// Owned decomposition returned by [`NpmRedirectError::into_parts`] moving every field out by value.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NpmRedirectErrorParts {
    /// Cohesive redirect operation that failed.
    pub operation: RedirectOperationKind,
    /// Optional redirect scope active when the failure occurred.
    pub scope: Option<RedirectScope>,
    /// Optional execution idempotency scope active when the failure occurred.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Concrete-independent failure disposition.
    pub disposition: RedirectDisposition,
    /// Closed full member-error detail.
    pub detail: NpmRedirectErrorDetail,
    /// Extracted unconsumed move-only [`SingleUseWrapper`] when present.
    pub unconsumed_presence_nonce: Option<SingleUseWrapper>,
}

/// Move-only constructor invariant-validation error returned by [`NpmRedirectError`] fallible constructors, returning any rejected [`SingleUseWrapper`] intact by move (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum NpmRedirectErrorValidationError {
    /// Post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) refused attaching an unconsumed presence-confirmation nonce.
    PostCustodyCarriesPresenceNonce {
        /// Post-custody disposition that refused single-use attachment.
        disposition: RedirectDisposition,
        /// Rejected unconsumed [`SingleUseWrapper`] returned intact by move.
        unconsumed_presence_nonce: SingleUseWrapper,
    },
    /// Outer [`RedirectDisposition`] disagreed with the mapped disposition of an inner [`FilesystemError`] or [`IdempotencyStoreError`].
    InnerDispositionMismatch {
        /// Disposition required by the inner port error.
        expected_disposition: RedirectDisposition,
        /// Mismatched outer disposition supplied to `try_new`.
        actual_disposition: RedirectDisposition,
        /// Optional unconsumed [`SingleUseWrapper`] returned intact by move.
        unconsumed_presence_nonce: Option<SingleUseWrapper>,
    },
}
