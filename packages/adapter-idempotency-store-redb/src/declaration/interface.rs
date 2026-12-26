//! Capability ceilings, closed-set identifiers, inner family selection descriptors, adapter member declaration types, named return aliases, and four-slot function signature types for [`super`].

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclaration, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestPlaintextTargetKind, MAX_AT_REST_PLAINTEXT_BYTES,
};
use boundary_wrappers::secret_wrapper::MAX_SECRET_BYTE_LENGTH;
use boundary_wrappers::single_use_wrapper::MAX_SINGLE_USE_BYTE_LENGTH;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockIdentifier, ClockRequestForm,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemFinalityMode, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, FilesystemPathFormDescriptor, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MAX_RELATIVE_PATH_DEPTH, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_RELATIVE_PATH_DEPTH,
    PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStorePlanParams, MAX_INPUT_FINGERPRINT_SLOTS,
    MAX_SAGA_STAGE_PROGRESS_ENTRIES, MAX_SINGLE_USE_CUSTODY_SLOTS,
};

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS, RedbIdempotencyStoreSettings,
};

pub use super::interface_error::RedbDeclarationError;

/// Per-record keyed-digest input-fingerprint slot ceiling admitted by `adapter-idempotency-store-redb` (`16`, equal to [`MAX_INPUT_FINGERPRINT_SLOTS`]).
pub const REDB_MAX_FINGERPRINT_SLOTS: usize = MAX_INPUT_FINGERPRINT_SLOTS;

/// Per-record move-only and at-rest-encrypted single-use custody slot ceiling admitted by `adapter-idempotency-store-redb` (`16`, equal to [`MAX_SINGLE_USE_CUSTODY_SLOTS`]).
pub const REDB_MAX_SINGLE_USE_CUSTODY_SLOTS: usize = MAX_SINGLE_USE_CUSTODY_SLOTS;

/// Ordered compensable stage checkpoint budget per `saga_runs` record (`64_u16`, matching [`MAX_SAGA_STAGE_PROGRESS_ENTRIES`]).
pub const REDB_MAX_SAGA_COMPENSABLE_STAGES: u16 = 64_u16;

/// Maximum relative path depth (`2_u8`, `<namespace>/<store>.redb`) beneath [`FilesystemHolderScope::JobAndIdempotencyStore`].
pub const REDB_STORE_MAX_RELATIVE_PATH_DEPTH: u8 = 2_u8;

/// Fixed inner `filesystem-port` I/O byte ceiling (`33_554_432_u64`, `32 MiB`), strictly inside `MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
pub const REDB_INNER_FILESYSTEM_MAX_IO_BYTES: u64 = 33_554_432_u64;

/// Cardinality of required inner `clock-port` request forms (`2`: `WallClockSample`, `MonotonicSample`).
pub const REDB_INNER_CLOCK_REQUEST_FORMS_COUNT: usize = 2_usize;

/// Cardinality of required inner `filesystem-port` operations (`4`).
pub const REDB_INNER_FILESYSTEM_OPERATIONS_COUNT: usize = 4_usize;

/// Cardinality of required inner `filesystem-port` path forms (`6`).
pub const REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT: usize = 6_usize;

/// Cardinality of required inner `filesystem-port` principal-permission forms (`2`).
pub const REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT: usize = 2_usize;

/// Cardinality of required inner `at-rest-cipher-port` custody purposes (`2`).
pub const REDB_INNER_AT_REST_PURPOSES_COUNT: usize = 2_usize;

/// Cardinality of required inner `at-rest-cipher-port` context forms (`6`).
pub const REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT: usize = 6_usize;

/// Cardinality of required inner `at-rest-cipher-port` custody-protected target kinds (`4`).
pub const REDB_INNER_AT_REST_TARGET_KINDS_COUNT: usize = 4_usize;

const _: () = assert!(
    REDB_MAX_SAGA_COMPENSABLE_STAGES == 64_u16 && MAX_SAGA_STAGE_PROGRESS_ENTRIES == 64_usize
);
const _: () = assert!(
    REDB_STORE_MAX_RELATIVE_PATH_DEPTH >= MIN_RELATIVE_PATH_DEPTH
        && REDB_STORE_MAX_RELATIVE_PATH_DEPTH <= MAX_RELATIVE_PATH_DEPTH
);
const _: () = assert!(
    REDB_INNER_FILESYSTEM_MAX_IO_BYTES > MIN_ATOMIC_WRITE_MAX_BYTES
        && REDB_INNER_FILESYSTEM_MAX_IO_BYTES < MAX_ATOMIC_WRITE_PAYLOAD_BYTES
);
const _: () = assert!(
    MIN_CALL_DEADLINE_MILLIS >= MIN_FILESYSTEM_CALL_DEADLINE_MILLIS
        && MAX_CALL_DEADLINE_MILLIS <= MAX_FILESYSTEM_CALL_DEADLINE_MILLIS
);
const _: () = assert!(
    MAX_AT_REST_PLAINTEXT_BYTES == MAX_SECRET_BYTE_LENGTH
        && MAX_AT_REST_PLAINTEXT_BYTES == MAX_SINGLE_USE_BYTE_LENGTH
);

/// Closed identifier naming every closed identifier domain in [`super`] for typed boundary refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: RedbDeclarationDomain::name maps all six closed variants to canonical snake-case names, try_from_name and TryFrom<&str> round-trip known names while refusing unknown names, and ALL is strictly ascending under Ord.
/// // Arrange: RedbDeclarationDomain::ALL and an unrecognized domain spelling "vendor".
/// // Act: inspect name(), call try_from_name and TryFrom::try_from on known and unknown spellings, and collect reversed ALL into a BTreeSet.
/// // Assert: every variant round-trips cleanly, "vendor" fails with UnknownIdentifierName, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_idempotency_store_redb::declaration::{RedbDeclarationDomain, RedbDeclarationError};
///
/// // Arrange
/// let all = RedbDeclarationDomain::ALL;
/// let unknown = "vendor";
///
/// // Act
/// let round_tripped: Result<Vec<RedbDeclarationDomain>, RedbDeclarationError> = all
///     .into_iter()
///     .map(|variant| RedbDeclarationDomain::try_from(variant.name()))
///     .collect();
/// let rejected = RedbDeclarationDomain::try_from_name(unknown);
/// let ordered: Vec<RedbDeclarationDomain> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(RedbDeclarationError::UnknownIdentifierName {
///         domain: RedbDeclarationDomain::Domain,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), RedbDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbDeclarationDomain {
    /// Domain identifier set itself (`"domain"`).
    Domain,
    /// Fixed inner family dependency kind set (`"inner_family"`).
    InnerFamily,
    /// Static-versus-holder declaration scope kind set (`"scope_kind"`).
    ScopeKind,
    /// Adapter finality mode set (`"finality"`).
    Finality,
    /// Crash-repetition convergence behavior set (`"crash_behavior"`).
    CrashBehavior,
    /// Custody slot storage policy set (`"custody_policy"`).
    CustodyPolicy,
}

/// Closed identifier naming the three fixed least-authority inner family selections of `adapter-idempotency-store-redb`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbInnerFamilyKind {
    /// Inner `clock-port` family dependency (`"clock_port"`).
    Clock,
    /// Inner `filesystem-port` family dependency (`"filesystem_port"`).
    Filesystem,
    /// Inner `at-rest-cipher-port` family dependency (`"at_rest_cipher_port"`).
    AtRestCipher,
}

/// Closed identifier distinguishing unnarrowed static catalog declarations from holder-narrowed least-authority adapter declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbDeclarationScopeKind {
    /// Unnarrowed static full-capability member declaration (`"static_full_capability"`).
    StaticFullCapability,
    /// Holder-narrowed least-authority adapter declaration bound to admitted settings (`"holder_scoped"`).
    HolderScoped,
}

/// Closed finality mode declaring that `adapter-idempotency-store-redb` executes resumable ACID lease-fenced store mutations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbFinalityMode {
    /// Durable ACID lease-fenced store mutations whose pre-commit refusals leave store state unchanged and settled outcomes replay idempotently (`"resumable"`).
    Resumable,
}

/// Closed crash-repetition convergence behavior declared for `adapter-idempotency-store-redb`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbCrashRepetitionBehavior {
    /// Monotonic `FencingToken` lease fencing, live-lease conflict refusal, lapsed-lease reclamation, and data-only settled-outcome replay (`"fencing_token_lease_and_key_replay"`).
    FencingTokenLeaseAndKeyReplay,
}

/// Closed storage policy classifying custody-eligible `SingleUseCustodySlotForm` entries (`CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbCustodyStoragePolicy {
    /// Secret-bearing custody slot encrypted at rest via inner `at-rest-cipher-port` `Aes256Gcm` (`"at_rest_encrypted_via_aes_256_gcm"`).
    AtRestEncryptedViaAes256Gcm,
    /// Non-secret single-use protocol artifact stored as canonical public bytes (`"canonical_public_bytes"`).
    CanonicalPublicBytes,
}

/// Parameterless constructor marker for infallible [`RedbInnerClockSelection::from_canonical`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedbCanonicalInnerClockParams {}

/// Boundary constructor parameters for [`RedbInnerClockSelection::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbInnerClockSelectionConstructorParams {
    /// Inner `clock-port` member identifier (must be [`ClockIdentifier::OsClock`]).
    pub identifier: ClockIdentifier,
    /// Required least-authority clock scope (must be [`ClockAuthorityScope::WallAndMonotonicReadOnly`]).
    pub required_authority_scope: ClockAuthorityScope,
    /// Exact required clock request forms (`{ WallClockSample, MonotonicSample }`).
    pub required_request_forms: BTreeSet<ClockRequestForm>,
}

/// Fixed least-authority inner `clock-port` selection descriptor over [`clock_port::declaration`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-INNER-CLOCK-CANONICAL-AND-VALID, BRANCH-INNER-CLOCK-EXPECTED-AND-VERIFY-VALID
/// // Contract: RedbInnerClockSelection::from_canonical builds the exact read-only OsClock selection, derives its expected ClockDeclaration, and verifies that declaration cleanly.
/// // Arrange: RedbCanonicalInnerClockParams {}.
/// // Act: construct RedbInnerClockSelection::from_canonical, derive expected_clock_declaration, and verify it via verify_clock_declaration.
/// // Assert: identifier is OsClock, authority scope is WallAndMonotonicReadOnly, request forms count equals 2, and verification returns Ok(()).
/// use adapter_idempotency_store_redb::declaration::{
///     REDB_INNER_CLOCK_REQUEST_FORMS_COUNT, RedbCanonicalInnerClockParams, RedbDeclarationError,
///     RedbInnerClockSelection,
/// };
/// use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier};
///
/// // Arrange
/// let selection = RedbInnerClockSelection::from_canonical(RedbCanonicalInnerClockParams {});
///
/// // Act
/// let expected = selection.expected_clock_declaration()?;
/// let verified = selection.verify_clock_declaration(&expected);
///
/// // Assert
/// assert_eq!(selection.identifier(), ClockIdentifier::OsClock);
/// assert_eq!(
///     selection.required_authority_scope(),
///     ClockAuthorityScope::WallAndMonotonicReadOnly
/// );
/// assert_eq!(
///     selection.required_request_forms().len(),
///     REDB_INNER_CLOCK_REQUEST_FORMS_COUNT
/// );
/// assert_eq!(verified, Ok(()));
/// # Ok::<(), RedbDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbInnerClockSelection {
    pub(super) identifier: ClockIdentifier,
    pub(super) required_authority_scope: ClockAuthorityScope,
    pub(super) required_request_forms: BTreeSet<ClockRequestForm>,
}

/// Parameterless constructor marker for infallible [`RedbInnerFilesystemSelection::from_static_ceiling`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedbStaticInnerFilesystemParams {}

/// Borrowed validated-settings parameter for infallible [`RedbInnerFilesystemSelection::from_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedbScopedInnerFilesystemParams<'a> {
    /// Validated holder-scoped settings supplying the narrowed call deadline ceiling.
    pub settings: &'a RedbIdempotencyStoreSettings,
}

/// Boundary constructor parameters for [`RedbInnerFilesystemSelection::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbInnerFilesystemSelectionConstructorParams {
    /// Inner `filesystem-port` member identifier (must be [`FilesystemIdentifier::Os`]).
    pub identifier: FilesystemIdentifier,
    /// Required least-authority holder scope (must be [`FilesystemHolderScope::JobAndIdempotencyStore`]).
    pub required_holder_scope: FilesystemHolderScope,
    /// Exact required filesystem operations (`4` operations).
    pub required_operations: BTreeSet<FilesystemOperationKind>,
    /// Exact required `JobAndIdempotencyStore` path forms (`6` path forms).
    pub required_path_forms: BTreeSet<FilesystemPathFormDescriptor>,
    /// Exact required principal-permission postures (`{ DirectoryExclusive, FileReadWrite }`).
    pub required_permission_forms: BTreeSet<PrincipalPermissionFormDescriptor>,
    /// Exact required finality modes (`{ Resumable }`).
    pub required_finality_modes: BTreeSet<FilesystemFinalityMode>,
    /// Fixed required inner I/O byte ceiling ([`REDB_INNER_FILESYSTEM_MAX_IO_BYTES`]).
    pub max_required_io_bytes: u64,
    /// Operational call deadline ceiling in milliseconds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
    pub call_deadline_ceiling_millis: u64,
}

/// Fixed least-authority inner `filesystem-port` selection descriptor confining `adapter-idempotency-store-redb` to [`FilesystemHolderScope::JobAndIdempotencyStore`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbInnerFilesystemSelection {
    pub(super) identifier: FilesystemIdentifier,
    pub(super) required_holder_scope: FilesystemHolderScope,
    pub(super) required_operations: BTreeSet<FilesystemOperationKind>,
    pub(super) required_path_forms: BTreeSet<FilesystemPathFormDescriptor>,
    pub(super) required_permission_forms: BTreeSet<PrincipalPermissionFormDescriptor>,
    pub(super) required_finality_modes: BTreeSet<FilesystemFinalityMode>,
    pub(super) max_required_io_bytes: u64,
    pub(super) call_deadline_ceiling_millis: u64,
}

/// Parameterless constructor marker for infallible [`RedbInnerAtRestCipherSelection::from_canonical`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedbCanonicalInnerAtRestCipherParams {}

/// Boundary constructor parameters for [`RedbInnerAtRestCipherSelection::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbInnerAtRestCipherSelectionConstructorParams {
    /// Inner `at-rest-cipher-port` member identifier (must be [`AtRestCipherIdentifier::Aes256Gcm`]).
    pub identifier: AtRestCipherIdentifier,
    /// Required authenticated symmetric suite (must be [`AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag`]).
    pub required_suite: AtRestCipherSuiteIdentifier,
    /// Required cohesive operations (`AtRestCipherOperation::ALL`).
    pub required_operations: BTreeSet<AtRestCipherOperation>,
    /// Exact required custody purposes (`{ InFlightLease, SettledOutcomeSlot }`).
    pub required_purposes: BTreeSet<AtRestCustodyPurpose>,
    /// Exact required associated-data context forms (`6` lease/outcome contexts across EVM and PQ principals).
    pub required_context_forms: BTreeSet<AtRestContextFormDescriptor>,
    /// Exact required custody-protected plaintext target kinds (`4` targets, refusing all memory-only targets).
    pub required_plaintext_target_kinds: BTreeSet<AtRestPlaintextTargetKind>,
    /// Required plaintext byte ceiling (must equal [`MAX_AT_REST_PLAINTEXT_BYTES`]).
    pub max_required_plaintext_bytes: usize,
}

/// Fixed least-authority inner `at-rest-cipher-port` selection descriptor confining custody encryption to lease and settled-outcome slots (`CR-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbInnerAtRestCipherSelection {
    pub(super) identifier: AtRestCipherIdentifier,
    pub(super) required_suite: AtRestCipherSuiteIdentifier,
    pub(super) required_operations: BTreeSet<AtRestCipherOperation>,
    pub(super) required_purposes: BTreeSet<AtRestCustodyPurpose>,
    pub(super) required_context_forms: BTreeSet<AtRestContextFormDescriptor>,
    pub(super) required_plaintext_target_kinds: BTreeSet<AtRestPlaintextTargetKind>,
    pub(super) max_required_plaintext_bytes: usize,
}

/// Parameterless constructor marker for infallible [`RedbInnerFamilySelections::from_static_ceiling`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedbStaticInnerSelectionsParams {}

/// Borrowed validated-settings parameter for infallible [`RedbInnerFamilySelections::from_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedbScopedInnerSelectionsParams<'a> {
    /// Validated holder-scoped settings narrowing the inner `filesystem-port` call deadline ceiling.
    pub settings: &'a RedbIdempotencyStoreSettings,
}

/// Validated component parameters for infallible [`RedbInnerFamilySelections::from_selections`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbInnerFamilySelectionsParams {
    /// Validated inner `clock-port` selection.
    pub clock: RedbInnerClockSelection,
    /// Validated inner `filesystem-port` selection.
    pub filesystem: RedbInnerFilesystemSelection,
    /// Validated inner `at-rest-cipher-port` selection.
    pub at_rest_cipher: RedbInnerAtRestCipherSelection,
}

/// Borrowed candidate upstream declarations consumed by [`RedbInnerFamilySelections::verify_inner_declarations`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyRedbInnerDeclarationsParams<'a> {
    /// Candidate inner `clock-port` member declaration.
    pub clock: &'a ClockDeclaration,
    /// Candidate inner `filesystem-port` member declaration.
    pub filesystem: &'a FilesystemDeclaration,
    /// Candidate inner `at-rest-cipher-port` member declaration.
    pub at_rest_cipher: &'a AtRestCipherDeclaration,
}

/// Aggregate of all three fixed least-authority inner family selections for `adapter-idempotency-store-redb`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbInnerFamilySelections {
    pub(super) clock: RedbInnerClockSelection,
    pub(super) filesystem: RedbInnerFilesystemSelection,
    pub(super) at_rest_cipher: RedbInnerAtRestCipherSelection,
}

/// Boundary constructor parameters for [`RedbIdempotencyStoreDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbIdempotencyStoreDeclarationConstructorParams {
    /// Whether this declaration is unnarrowed static full capability or holder-scoped.
    pub scope_kind: RedbDeclarationScopeKind,
    /// Upstream validated [`IdempotencyStoreDeclaration`] for `IdempotencyStoreIdentifier::Redb`.
    pub member_declaration: IdempotencyStoreDeclaration,
    /// Holder plan parameters (`None` for `StaticFullCapability`, `Some(_)` for `HolderScoped`).
    pub holder_plan_params: Option<IdempotencyStorePlanParams>,
    /// Operational call deadline ceiling in milliseconds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
    pub call_deadline_millis: u64,
    /// Fixed least-authority inner family selections aligned with `call_deadline_millis`.
    pub inner_selections: RedbInnerFamilySelections,
    /// Irreversible side-effect flag (must be `true` for durable ACID store mutations).
    pub performs_irreversible_side_effect: bool,
    /// Declared finality mode (`RedbFinalityMode::Resumable`).
    pub finality_mode: RedbFinalityMode,
    /// Declared crash-repetition convergence behavior (`RedbCrashRepetitionBehavior::FencingTokenLeaseAndKeyReplay`).
    pub crash_repetition_behavior: RedbCrashRepetitionBehavior,
    /// Post-effect refusal flag (must be `false` because ACID transactions commit atomically or fail before mutation).
    pub can_refuse_after_irreversible_effect: bool,
}

/// Validated static or holder-narrowed member declaration for `IdempotencyStoreIdentifier::Redb`, binding [`IdempotencyStoreDeclaration`], optional [`IdempotencyStorePlanParams`], call deadline, finality posture, and fixed inner family selections (`XA-03`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbIdempotencyStoreDeclaration {
    pub(super) scope_kind: RedbDeclarationScopeKind,
    pub(super) member_declaration: IdempotencyStoreDeclaration,
    pub(super) holder_plan_params: Option<IdempotencyStorePlanParams>,
    pub(super) call_deadline_millis: u64,
    pub(super) inner_selections: RedbInnerFamilySelections,
    pub(super) performs_irreversible_side_effect: bool,
    pub(super) finality_mode: RedbFinalityMode,
    pub(super) crash_repetition_behavior: RedbCrashRepetitionBehavior,
    pub(super) can_refuse_after_irreversible_effect: bool,
}

/// Named two-arm boundary admission return alias for [`RedbDeclarationDomain::try_from_name`].
pub type RedbDeclarationDomainAdmissionReturn = Result<RedbDeclarationDomain, RedbDeclarationError>;

/// Named two-arm boundary admission return alias for [`RedbInnerFamilyKind::try_from_name`].
pub type RedbInnerFamilyKindAdmissionReturn = Result<RedbInnerFamilyKind, RedbDeclarationError>;

/// Named two-arm boundary admission return alias for [`RedbDeclarationScopeKind::try_from_name`].
pub type RedbDeclarationScopeKindAdmissionReturn =
    Result<RedbDeclarationScopeKind, RedbDeclarationError>;

/// Named two-arm boundary admission return alias for [`RedbFinalityMode::try_from_name`].
pub type RedbFinalityModeAdmissionReturn = Result<RedbFinalityMode, RedbDeclarationError>;

/// Named two-arm boundary admission return alias for [`RedbCrashRepetitionBehavior::try_from_name`].
pub type RedbCrashRepetitionBehaviorAdmissionReturn =
    Result<RedbCrashRepetitionBehavior, RedbDeclarationError>;

/// Named two-arm boundary admission return alias for [`RedbCustodyStoragePolicy::try_from_name`].
pub type RedbCustodyStoragePolicyAdmissionReturn =
    Result<RedbCustodyStoragePolicy, RedbDeclarationError>;

/// Named two-arm return alias for [`RedbInnerClockSelection::try_new`].
pub type RedbInnerClockSelectionReturn = Result<RedbInnerClockSelection, RedbDeclarationError>;

/// Named two-arm return alias for [`RedbInnerFilesystemSelection::try_new`].
pub type RedbInnerFilesystemSelectionReturn =
    Result<RedbInnerFilesystemSelection, RedbDeclarationError>;

/// Named two-arm return alias for [`RedbInnerAtRestCipherSelection::try_new`].
pub type RedbInnerAtRestCipherSelectionReturn =
    Result<RedbInnerAtRestCipherSelection, RedbDeclarationError>;

/// Named two-arm return alias for inner family declaration verification.
pub type RedbInnerSelectionVerificationReturn = Result<(), RedbDeclarationError>;

/// Named two-arm return alias for [`RedbIdempotencyStoreDeclaration::admits_custody_slot_form`].
pub type RedbCustodySlotAdmissionReturn = Result<RedbCustodyStoragePolicy, RedbDeclarationError>;

/// Named two-arm return alias for [`RedbIdempotencyStoreDeclaration::try_new`] and [`RedbIdempotencyStoreDeclaration::narrow_for_holder_settings`].
pub type RedbIdempotencyStoreDeclarationReturn =
    Result<RedbIdempotencyStoreDeclaration, RedbDeclarationError>;

/// Named two-arm return alias for [`super::declare_redb_idempotency_store`].
pub type DeclareRedbIdempotencyStoreReturn =
    Result<RedbIdempotencyStoreDeclaration, RedbDeclarationError>;

/// Fieldless collaborator slot for [`super::declare_redb_idempotency_store`], holding zero runtime collaborators because pre-fold declaration construction and narrowing are pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareRedbIdempotencyStoreDeps {}

/// Fieldless caller-parameter slot for [`super::declare_redb_idempotency_store`], holding zero fields because scope and optional holder settings travel inside [`DeclareRedbIdempotencyStorePayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareRedbIdempotencyStoreParams {}

/// Closed payload sum for [`super::declare_redb_idempotency_store`] making illegal scope-settings combinations unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclareRedbIdempotencyStorePayload {
    /// Unnarrowed static `IdempotencyStoreIdentifier::Redb` full-capability ceiling.
    StaticFullCapability,
    /// Holder-narrowed least-authority declaration bound to admitted settings from [`crate::settings`].
    HolderScoped(RedbIdempotencyStoreSettings),
}

/// Named four-slot standalone function signature implemented by [`super::declare_redb_idempotency_store`].
pub type DeclareRedbIdempotencyStoreFn = fn(
    &DeclareRedbIdempotencyStoreDeps,
    DeclareRedbIdempotencyStoreParams,
    DeclareRedbIdempotencyStorePayload,
) -> DeclareRedbIdempotencyStoreReturn;
