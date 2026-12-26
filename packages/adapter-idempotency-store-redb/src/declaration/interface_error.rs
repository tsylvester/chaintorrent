//! Distinct, uniquely owned, thread-safe, secret-free pre-fold declaration refusal error for [`super`].

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestPlaintextTargetKind,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockRequestForm,
};
use filesystem_port::declaration::{
    FilesystemDeclarationError, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, FilesystemPathFormDescriptor, PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind,
};

use super::interface::{RedbDeclarationDomain, RedbDeclarationScopeKind};

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold declaration refusal for [`super`], separate from runtime store errors and settings-admission errors.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, CR-07@v3, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// // Contract: RedbDeclarationError formats secret-free diagnostics, exposes wrapped upstream port declaration errors via Error::source, and returns None on local refusal variants.
/// // Arrange: a local NamespaceNarrowingMismatch refusal and a wrapped IdempotencyStore(AtRestSecretEncryptionMandatory) refusal.
/// // Act: format both refusals via Display and inspect std::error::Error::source.
/// // Assert: NamespaceNarrowingMismatch reports no source while IdempotencyStore downcasts to IdempotencyStoreDeclarationError::AtRestSecretEncryptionMandatory.
/// use std::error::Error;
/// use adapter_idempotency_store_redb::declaration::RedbDeclarationError;
/// use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;
///
/// // Arrange
/// let local_refusal = RedbDeclarationError::NamespaceNarrowingMismatch;
/// let wrapped = RedbDeclarationError::from(
///     IdempotencyStoreDeclarationError::AtRestSecretEncryptionMandatory,
/// );
///
/// // Act
/// let local_message = local_refusal.to_string();
/// let local_source = local_refusal.source();
/// let recovered = wrapped
///     .source()
///     .and_then(|source| source.downcast_ref::<IdempotencyStoreDeclarationError>());
///
/// // Assert
/// assert!(local_message.contains("namespace"));
/// assert!(local_source.is_none());
/// assert_eq!(
///     recovered,
///     Some(&IdempotencyStoreDeclarationError::AtRestSecretEncryptionMandatory)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedbDeclarationError {
    /// Upstream [`idempotency_store_port::declaration`] refusal propagated unchanged.
    IdempotencyStore(IdempotencyStoreDeclarationError),
    /// Upstream [`clock_port::declaration`] refusal propagated unchanged.
    Clock(ClockDeclarationError),
    /// Upstream [`filesystem_port::declaration`] refusal propagated unchanged.
    Filesystem(FilesystemDeclarationError),
    /// Upstream [`at_rest_cipher_port::declaration`] refusal propagated unchanged.
    AtRestCipher(AtRestCipherDeclarationError),
    /// Boundary text name did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed declaration identifier domain that refused `unrecognized_name`.
        domain: RedbDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Upstream member declaration did not identify [`IdempotencyStoreIdentifier::Redb`].
    UnexpectedMemberIdentifier {
        /// Unexpected member identifier observed on the declaration.
        actual_identifier: IdempotencyStoreIdentifier,
    },
    /// Member declaration omitted a retained `SettlementOutcomeRecordVersion`.
    UnsupportedRecordVersionSet,
    /// Member declaration disagreed with the adapter's fixed fingerprint, single-use custody, or saga-stage ceilings.
    MemberSlotOrStageCeilingMismatch,
    /// Member declaration reported `can_raise_post_admission_failure == false`.
    PostAdmissionFailureFlagRequired,
    /// Declaration reported `performs_irreversible_side_effect == false`.
    IrreversibleEffectFlagRequired,
    /// Declaration reported `can_refuse_after_irreversible_effect == true`.
    PostEffectRefusalForbidden,
    /// Presence of `holder_plan_params` disagreed with `scope_kind`.
    ScopePlanParamsMismatch {
        /// Scope kind whose `holder_plan_params` presence invariant was violated.
        scope_kind: RedbDeclarationScopeKind,
    },
    /// `StaticFullCapability` declaration carried narrowed tables, operations, bounds, scan batch, or call deadline.
    StaticCapabilitySetNarrowed,
    /// `HolderScoped` declaration's `supported_tables` or `supported_operations` disagreed with `holder_plan_params`.
    HolderCapabilitySetMismatch,
    /// Operational call deadline lay outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Inclusive minimum admitted call deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum admitted call deadline in milliseconds.
        max_millis: u64,
        /// Rejected call deadline in milliseconds.
        actual_millis: u64,
    },
    /// Declaration `call_deadline_millis` disagreed with inner `filesystem-port` `call_deadline_ceiling_millis`.
    InnerDeadlineMismatch {
        /// Declaration operational call deadline in milliseconds.
        declaration_deadline_millis: u64,
        /// Inner `filesystem-port` call deadline ceiling in milliseconds.
        filesystem_deadline_millis: u64,
    },
    /// Inner `clock-port` selection or candidate declaration did not identify [`ClockIdentifier::OsClock`].
    UnexpectedInnerClockIdentifier {
        /// Unexpected clock member identifier.
        actual_identifier: ClockIdentifier,
    },
    /// Inner `clock-port` authority scope disagreed with or failed to permit [`ClockAuthorityScope::WallAndMonotonicReadOnly`].
    InvalidInnerClockAuthorityScope {
        /// Required least-authority clock scope.
        expected_scope: ClockAuthorityScope,
        /// Observed clock authority scope.
        actual_scope: ClockAuthorityScope,
    },
    /// Inner `clock-port` selection or candidate declaration omitted a required [`ClockRequestForm`].
    MissingInnerClockRequestForm {
        /// Required request form absent from the selection or candidate declaration.
        missing_form: ClockRequestForm,
    },
    /// Inner `clock-port` selection included a [`ClockRequestForm`] outside the adapter's required read-only forms.
    UnexpectedInnerClockRequestForm {
        /// Unrequested clock request form rejected at selection admission.
        unexpected_form: ClockRequestForm,
    },
    /// Inner `filesystem-port` selection or candidate declaration did not identify [`FilesystemIdentifier::Os`].
    UnexpectedInnerFilesystemIdentifier {
        /// Unexpected filesystem member identifier.
        actual_identifier: FilesystemIdentifier,
    },
    /// Inner `filesystem-port` holder scope disagreed with [`FilesystemHolderScope::JobAndIdempotencyStore`].
    InvalidInnerFilesystemHolderScope {
        /// Required holder scope (`JobAndIdempotencyStore`).
        expected_scope: FilesystemHolderScope,
        /// Observed holder scope.
        actual_scope: FilesystemHolderScope,
    },
    /// Inner `filesystem-port` selection or candidate declaration omitted a required [`FilesystemOperationKind`].
    MissingInnerFilesystemOperation {
        /// Required filesystem operation absent from the selection or candidate declaration.
        missing_operation: FilesystemOperationKind,
    },
    /// Inner `filesystem-port` selection included an unrequested [`FilesystemOperationKind`].
    UnexpectedInnerFilesystemOperation {
        /// Unrequested filesystem operation rejected at selection admission.
        unexpected_operation: FilesystemOperationKind,
    },
    /// Inner `filesystem-port` selection or candidate declaration omitted a required [`FilesystemPathFormDescriptor`].
    MissingInnerFilesystemPathForm {
        /// Required path form absent from the selection or candidate declaration.
        missing_path_form: FilesystemPathFormDescriptor,
    },
    /// Inner `filesystem-port` selection included an unrequested [`FilesystemPathFormDescriptor`].
    UnexpectedInnerFilesystemPathForm {
        /// Unrequested path form rejected at selection admission.
        unexpected_path_form: FilesystemPathFormDescriptor,
    },
    /// Inner `filesystem-port` selection or candidate declaration omitted a required [`PrincipalPermissionFormDescriptor`].
    MissingInnerFilesystemPermissionForm {
        /// Required permission form absent from the selection or candidate declaration.
        missing_permission: PrincipalPermissionFormDescriptor,
    },
    /// Inner `filesystem-port` selection included an unrequested [`PrincipalPermissionFormDescriptor`].
    UnexpectedInnerFilesystemPermissionForm {
        /// Unrequested permission form rejected at selection admission.
        unexpected_permission: PrincipalPermissionFormDescriptor,
    },
    /// Inner `filesystem-port` finality set did not match exact `{ Resumable }` (in `try_new`) or omitted `Resumable` (in verification).
    InvalidInnerFilesystemFinalitySet,
    /// Inner `filesystem-port` selection `max_required_io_bytes` disagreed with [`super::REDB_INNER_FILESYSTEM_MAX_IO_BYTES`].
    InnerFilesystemIoCeilingMismatch {
        /// Expected fixed inner I/O byte ceiling.
        expected_bytes: u64,
        /// Observed inner I/O byte ceiling.
        actual_bytes: u64,
    },
    /// Candidate `FilesystemDeclaration` `max_supported_io_bytes` fell below `max_required_io_bytes`.
    InnerFilesystemCapacityInsufficient {
        /// Required I/O capacity in bytes.
        required_bytes: u64,
        /// Candidate supported I/O capacity in bytes.
        supported_bytes: u64,
    },
    /// Candidate `FilesystemDeclaration` `max_supported_deadline_millis` fell below `call_deadline_ceiling_millis`.
    InnerFilesystemDeadlineInsufficient {
        /// Required call deadline ceiling in milliseconds.
        required_millis: u64,
        /// Candidate supported call deadline ceiling in milliseconds.
        supported_millis: u64,
    },
    /// Inner `at-rest-cipher-port` selection or candidate declaration did not identify [`AtRestCipherIdentifier::Aes256Gcm`].
    UnexpectedInnerAtRestIdentifier {
        /// Unexpected at-rest cipher member identifier.
        actual_identifier: AtRestCipherIdentifier,
    },
    /// Inner `at-rest-cipher-port` suite disagreed with [`AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag`].
    InvalidInnerAtRestSuite {
        /// Required authenticated cipher suite.
        expected_suite: AtRestCipherSuiteIdentifier,
        /// Observed cipher suite.
        actual_suite: AtRestCipherSuiteIdentifier,
    },
    /// Inner `at-rest-cipher-port` selection omitted a required [`AtRestCipherOperation`].
    MissingInnerAtRestOperation {
        /// Required cohesive operation absent from the selection.
        missing_operation: AtRestCipherOperation,
    },
    /// Inner `at-rest-cipher-port` selection included a disallowed [`AtRestCustodyPurpose`].
    DisallowedInnerAtRestPurpose {
        /// Disallowed custody purpose rejected at selection admission.
        disallowed_purpose: AtRestCustodyPurpose,
    },
    /// Inner `at-rest-cipher-port` selection omitted a required [`AtRestCustodyPurpose`].
    MissingInnerAtRestPurpose {
        /// Required custody purpose absent from the selection.
        missing_purpose: AtRestCustodyPurpose,
    },
    /// Inner `at-rest-cipher-port` selection included a disallowed [`AtRestContextFormDescriptor`].
    DisallowedInnerAtRestContextForm {
        /// Disallowed context form rejected at selection admission.
        disallowed_form: AtRestContextFormDescriptor,
    },
    /// Inner `at-rest-cipher-port` selection or candidate declaration omitted a required [`AtRestContextFormDescriptor`].
    MissingInnerAtRestContextForm {
        /// Required context form absent from the selection or candidate declaration.
        missing_form: AtRestContextFormDescriptor,
    },
    /// Inner `at-rest-cipher-port` selection requested an always-memory-only [`AtRestPlaintextTargetKind`] (`CR-07`).
    MemoryOnlyAtRestTargetForbidden {
        /// Memory-only plaintext target kind refused for durable persistence.
        target_kind: AtRestPlaintextTargetKind,
    },
    /// Inner `at-rest-cipher-port` selection included a non-custody public [`AtRestPlaintextTargetKind`].
    DisallowedInnerAtRestTargetKind {
        /// Disallowed plaintext target kind rejected at selection admission.
        disallowed_target: AtRestPlaintextTargetKind,
    },
    /// Inner `at-rest-cipher-port` selection or candidate declaration omitted a required custody-protected [`AtRestPlaintextTargetKind`].
    MissingInnerAtRestTargetKind {
        /// Required custody-protected plaintext target kind absent from the selection or candidate declaration.
        missing_target: AtRestPlaintextTargetKind,
    },
    /// Inner `at-rest-cipher-port` selection ceiling differed from `MAX_AT_REST_PLAINTEXT_BYTES` or candidate ceiling fell below `max_required_plaintext_bytes`.
    InnerAtRestPlaintextCeilingInsufficient {
        /// Required plaintext byte ceiling.
        required_bytes: usize,
        /// Observed or supported plaintext byte ceiling.
        supported_bytes: usize,
    },
    /// Monotonic holder narrowing attempted to change the `IdempotencyNamespace` of an already `HolderScoped` declaration.
    NamespaceNarrowingMismatch,
    /// Monotonic holder narrowing requested an [`IdempotencyRecordTableKind`] outside the parent declaration's admitted tables.
    TableScopeWideningRefused {
        /// Disallowed durable table requested during narrowing.
        disallowed_table: IdempotencyRecordTableKind,
    },
    /// Monotonic holder narrowing requested an [`IdempotencyStoreOperationKind`] outside the parent declaration's admitted operations.
    OperationScopeWideningRefused {
        /// Disallowed store operation requested during narrowing.
        disallowed_operation: IdempotencyStoreOperationKind,
    },
    /// Monotonic holder narrowing requested lease duration bounds wider than the parent declaration's `[parent_min_millis, parent_max_millis]`.
    LeaseBoundsWideningRefused {
        /// Parent inclusive minimum lease duration in milliseconds.
        parent_min_millis: u64,
        /// Parent inclusive maximum lease duration in milliseconds.
        parent_max_millis: u64,
        /// Requested inclusive minimum lease duration in milliseconds.
        requested_min_millis: u64,
        /// Requested inclusive maximum lease duration in milliseconds.
        requested_max_millis: u64,
    },
    /// Monotonic holder narrowing requested retention duration bounds wider than the parent declaration's `[parent_min_millis, parent_max_millis]`.
    RetentionBoundsWideningRefused {
        /// Parent inclusive minimum retention duration in milliseconds.
        parent_min_millis: u64,
        /// Parent inclusive maximum retention duration in milliseconds.
        parent_max_millis: u64,
        /// Requested inclusive minimum retention duration in milliseconds.
        requested_min_millis: u64,
        /// Requested inclusive maximum retention duration in milliseconds.
        requested_max_millis: u64,
    },
    /// Monotonic holder narrowing requested a scan batch ceiling exceeding `parent_max_records`.
    ScanBatchWideningRefused {
        /// Parent maximum scan batch record ceiling.
        parent_max_records: u16,
        /// Requested scan batch record ceiling.
        requested_max_records: u16,
    },
    /// Monotonic holder narrowing requested a call deadline exceeding `parent_deadline_millis`.
    CallDeadlineWideningRefused {
        /// Parent operational call deadline ceiling in milliseconds.
        parent_deadline_millis: u64,
        /// Requested operational call deadline in milliseconds.
        requested_deadline_millis: u64,
    },
}
