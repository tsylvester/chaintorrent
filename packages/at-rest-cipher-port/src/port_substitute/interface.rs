//! Constants, closed substitute state/lifecycle/check identifiers, constructor/control/snapshot types, port-contract runner signatures, and secret-free error types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperError};

use crate::acceptance::AtRestCipherCompositionRefusal;
use crate::call::{
    AtRestCipherCallDeps, AtRestConsumerContractError, AtRestConsumerRegressionCase,
    AtRestProducerContractError,
};
use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherDeclaration,
    AtRestCipherDeclarationError, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestErasureReason, BYTES64_IDENTIFIER_BYTES,
};
use crate::error::AtRestCipherError;

use super::substitute::InMemoryAtRestCipherPort;

/// Hard upper bound on simultaneously tracked ciphertext records inside [`InMemoryAtRestCipherPort`] (`65_536`).
pub const MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS: usize = 65_536;

/// Default tracked ciphertext capacity used by builders, admitting multi-sample seeded contract sweeps (`4_096`).
pub const DEFAULT_SUBSTITUTE_TRACKED_CIPHERTEXTS: usize = 4_096;

/// `NIST SP 800-185` `KMAC256` customization string deriving deterministic `12`-byte nonces inside [`InMemoryAtRestCipherPort`].
pub const AT_REST_SUBSTITUTE_NONCE_CUSTOMIZATION: &[u8] =
    b"chaintorrent.at-rest-cipher.sub-nonce.v1";

/// `NIST SP 800-185` `KMAC256` customization string deriving deterministic `64`-byte ciphertext custody identifiers.
pub const AT_REST_SUBSTITUTE_CUSTODY_ID_CUSTOMIZATION: &[u8] =
    b"chaintorrent.at-rest-cipher.sub-custody-id.v1";

/// `NIST SP 800-185` `KMAC256` customization string deriving per-seal `64`-byte key-slot identifiers and key material.
pub const AT_REST_SUBSTITUTE_KEY_SLOT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.at-rest-cipher.sub-key-slot.v1";

/// `NIST SP 800-185` `KMAC256` customization string committing `AT_REST_AAD_DOMAIN_TAG`-prefixed associated-data transcripts.
pub const AT_REST_SUBSTITUTE_AAD_CUSTOMIZATION: &[u8] = b"chaintorrent.at-rest-cipher.sub-aad.v1";

/// `NIST SP 800-185` `KMAC256` customization string generating authenticated keystream blocks inside [`InMemoryAtRestCipherPort`].
pub const AT_REST_SUBSTITUTE_STREAM_CUSTOMIZATION: &[u8] =
    b"chaintorrent.at-rest-cipher.sub-stream.v1";

/// `NIST SP 800-185` `KMAC256` customization string computing `16`-byte authentication tags inside [`InMemoryAtRestCipherPort`].
pub const AT_REST_SUBSTITUTE_TAG_CUSTOMIZATION: &[u8] = b"chaintorrent.at-rest-cipher.sub-tag.v1";

/// Closed operational and outer-edge failure state machine for [`InMemoryAtRestCipherPort`] (`CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, BRANCH-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: AtRestSubstituteServiceState exposes ALL in strictly ascending Ord order, total canonical snake-case names, and exact failure_disposition mappings.
/// // Arrange: AtRestSubstituteServiceState::ALL inserted into a BTreeSet.
/// // Act: inspect BTreeSet iteration order, name(), and failure_disposition() across Operational, EntropyUnavailable, AmbiguousInFlightInterruption, and SettledPostEffectFault.
/// // Assert: BTreeSet order matches ALL identically, names match snake-case spellings, and failure_disposition maps each state to its exact Option<AtRestCipherDisposition>.
/// use std::collections::BTreeSet;
/// use at_rest_cipher_port::error::AtRestCipherDisposition;
/// use at_rest_cipher_port::port_substitute::AtRestSubstituteServiceState;
///
/// // Arrange
/// let ordered: Vec<AtRestSubstituteServiceState> =
///     BTreeSet::from(AtRestSubstituteServiceState::ALL)
///         .into_iter()
///         .collect();
///
/// // Act
/// let operational_disp = AtRestSubstituteServiceState::Operational.failure_disposition();
/// let entropy_disp = AtRestSubstituteServiceState::EntropyUnavailable.failure_disposition();
/// let ambiguous_disp =
///     AtRestSubstituteServiceState::AmbiguousInFlightInterruption.failure_disposition();
/// let settled_disp = AtRestSubstituteServiceState::SettledPostEffectFault.failure_disposition();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &AtRestSubstituteServiceState::ALL);
/// assert_eq!(AtRestSubstituteServiceState::Operational.name(), "operational");
/// assert_eq!(
///     AtRestSubstituteServiceState::SettledPostEffectFault.name(),
///     "settled_post_effect_fault"
/// );
/// assert_eq!(operational_disp, None);
/// assert_eq!(entropy_disp, Some(AtRestCipherDisposition::PreEffectFailure));
/// assert_eq!(
///     ambiguous_disp,
///     Some(AtRestCipherDisposition::AmbiguousInFlightFailure)
/// );
/// assert_eq!(
///     settled_disp,
///     Some(AtRestCipherDisposition::SettledPostEffectFailure)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestSubstituteServiceState {
    /// Normal operational state processing `Seal`, `Open`, and `Erase` (`"operational"`).
    Operational,
    /// Outer-edge entropy outage refusing `Seal` pre-effect while permitting `Open` and `Erase` (`"entropy_unavailable"`).
    EntropyUnavailable,
    /// Outer-edge key-slot backend outage refusing all operations pre-effect (`"key_slot_backend_offline"`).
    KeySlotBackendOffline,
    /// Outer-edge pre-effect deadline expiry refusing all operations pre-effect (`"pre_effect_deadline_elapsed"`).
    PreEffectDeadlineElapsed,
    /// Outer-edge interruption during an unsettled in-flight operation (`"ambiguous_in_flight_interruption"`).
    AmbiguousInFlightInterruption,
    /// Outer-edge fault surfacing after state mutation has already settled (`"settled_post_effect_fault"`).
    SettledPostEffectFault,
}

/// Closed secret-free lifecycle classification of a tracked ciphertext entry inside [`InMemoryAtRestCipherPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestSubstituteCiphertextLifecycle {
    /// Active multi-use ciphertext admitting repeated authenticated `Open` calls (`"live_multi_entry"`).
    LiveMultiEntry,
    /// Active single-use ciphertext awaiting its sole claim-once `Open` (`"pending_single_claim"`).
    PendingSingleClaim,
    /// Single-use ciphertext already claimed once and scrubbed from in-memory buffers (`"claimed_and_scrubbed"`).
    ClaimedAndScrubbed,
    /// Ciphertext explicitly erased for a purpose-admitted lifecycle transition (`"erased_for_lifecycle"`).
    ErasedForLifecycle {
        /// Lifecycle reason under which the entry was erased.
        erasure_reason: AtRestErasureReason,
    },
}

/// Closed secret-free lifecycle classification of a per-seal key slot inside [`InMemoryAtRestCipherPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestSubstituteKeySlotState {
    /// Substitute-managed `SecretWrapper` key material is active in memory (`"key_material_active"`).
    KeyMaterialActive,
    /// Slot binds a `Q17g` caller-supplied pairwise session key without retaining raw key bytes (`"pairwise_caller_bound"`).
    PairwiseCallerBound,
    /// Key slot material has been dropped, zeroized, and retired (`"zeroized_and_retired"`).
    ZeroizedAndRetired {
        /// Lifecycle reason under which the key slot was retired.
        erasure_reason: AtRestErasureReason,
    },
}

/// Closed identifier naming every suite executed by [`super::run_at_rest_cipher_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestPortContractCheck {
    /// Producer and consumer contract suites from [`crate::call`] (`"producer_and_consumer_conformance"`).
    ProducerAndConsumerConformance,
    /// Nonce and ciphertext custody-ID uniqueness across repeated `Seal` calls (`"fresh_nonce_distinctness"`).
    FreshNonceDistinctness,
    /// AAD transcript, AEAD tag, nonce, and pairwise session-key authentication (`"associated_data_and_tag_authentication"`).
    AssociatedDataAndTagAuthentication,
    /// Single-use claim-once `Open` and `AlreadyClaimedSingleUseOutput` refusal (`"single_use_claim_once_lifecycle"`).
    SingleUseClaimOnceLifecycle,
    /// Multi-use keyring and `Q17g` pairwise repeated `Open` constant-time equality (`"multi_use_keyring_and_pairwise_open"`).
    MultiUseKeyringAndPairwiseOpen,
    /// Idempotent zeroizing `Erase`, sibling keyring isolation, and post-erase `Open` refusal (`"idempotent_erase_and_post_erase_refusal"`).
    IdempotentEraseAndPostEraseRefusal,
    /// Direct port `ClockTimestamp`, slot-mismatch recovery, and `ResumeByKey` refusal (`"direct_port_guard_and_resume_rejection"`).
    DirectPortGuardAndResumeRejection,
}

/// Explicit constructor parameters for [`InMemoryAtRestCipherPort::try_new`] with zero production `Default` implementation (`CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InMemoryAtRestCipherPortConstructorParams {
    /// Validated member declaration enforced ahead of payload decoding.
    pub declaration: AtRestCipherDeclaration,
    /// Explicit initial operational or outer-edge fault state.
    pub initial_state: AtRestSubstituteServiceState,
    /// Deterministic non-zero `32`-byte seed driving `KMAC256` nonce, custody-ID, and key-slot derivation.
    pub deterministic_seed: [u8; AT_REST_AES_256_KEY_BYTES],
    /// Bounded maximum number of simultaneously tracked ciphertext records (`1..=MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS`).
    pub max_tracked_ciphertexts: usize,
}

/// Direct two-arm constructor return alias for [`InMemoryAtRestCipherPort::try_new`].
pub type InMemoryAtRestCipherPortTryNewReturn =
    Result<InMemoryAtRestCipherPort, AtRestSubstituteConstructionError>;

/// Fieldless parameters slot for [`InMemoryAtRestCipherPort::set_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteStateUpdateParams;

/// Payload slot specifying the target [`AtRestSubstituteServiceState`] for [`InMemoryAtRestCipherPort::set_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteStateUpdatePayload {
    /// Next operational or outer-edge failure state to activate.
    pub next_state: AtRestSubstituteServiceState,
}

/// Observed state transition record returned by [`InMemoryAtRestCipherPort::set_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteStateTransition {
    /// State active immediately prior to the transition.
    pub previous_state: AtRestSubstituteServiceState,
    /// State active after the transition completed.
    pub current_state: AtRestSubstituteServiceState,
}

/// Direct two-arm return alias for [`InMemoryAtRestCipherPort::set_service_state`].
pub type AtRestSubstituteStateUpdateReturn =
    Result<AtRestSubstituteStateTransition, AtRestSubstituteMemberError>;

/// Fieldless parameters slot for [`InMemoryAtRestCipherPort::inspect_custody_ledger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteLedgerQueryParams;

/// Fieldless payload slot for [`InMemoryAtRestCipherPort::inspect_custody_ledger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteLedgerQueryPayload;

/// Deterministic ordered map of tracked ciphertext custody identifiers to their secret-free lifecycle states.
pub type AtRestCiphertextLifecycleMap =
    BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], AtRestSubstituteCiphertextLifecycle>;

/// Deterministic ordered map of tracked per-seal key-slot identifiers to their secret-free slot states.
pub type AtRestKeySlotLifecycleMap =
    BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], AtRestSubstituteKeySlotState>;

/// Secret-free point-in-time snapshot of [`InMemoryAtRestCipherPort`] state omitting all key and ciphertext bytes (`CR-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSubstituteLedgerSnapshot {
    /// Current operational or outer-edge failure state.
    pub service_state: AtRestSubstituteServiceState,
    /// Configured upper bound on tracked ciphertext entries.
    pub max_tracked_ciphertexts: usize,
    /// Monotonic count of sealed ciphertexts issued so far.
    pub sealed_nonce_counter: u64,
    /// Ordered secret-free lifecycle states of all tracked ciphertext custody identifiers.
    pub ciphertexts: AtRestCiphertextLifecycleMap,
    /// Ordered secret-free states of all tracked per-seal key slots.
    pub key_slots: AtRestKeySlotLifecycleMap,
}

/// Direct two-arm return alias for [`InMemoryAtRestCipherPort::inspect_custody_ledger`].
pub type AtRestSubstituteLedgerSnapshotReturn =
    Result<AtRestSubstituteLedgerSnapshot, AtRestSubstituteMemberError>;

/// Collaborator bindings slot for [`super::run_at_rest_cipher_port_contract`], carrying concrete-free [`AtRestCipherCallDeps`].
#[derive(Clone, Debug)]
pub struct AtRestPortContractDeps {
    /// Family-call bindings shared across substitute verification and adapter fixture/live verification.
    pub call_deps: AtRestCipherCallDeps,
}

/// Target member identifier, validated declaration, and per-form sample count for [`super::run_at_rest_cipher_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestPortContractParams {
    /// Closed member identifier exercised through `call_at_rest_cipher` and direct `IAtRestCipherPort::invoke`.
    pub identifier: AtRestCipherIdentifier,
    /// Validated member declaration governing accepted forms, targets, and byte ceilings.
    pub declaration: AtRestCipherDeclaration,
    /// Positive number of seeded cases verified per accepted context form (`>= 1`).
    pub cases_per_form: u32,
}

/// Deterministic `32`-byte seed and ordered persisted regression fixtures for [`super::run_at_rest_cipher_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestPortContractPayload {
    /// Deterministic `32`-byte seed driving reproducible contract sweeps.
    pub seed: [u8; AT_REST_AES_256_KEY_BYTES],
    /// Persisted consumer regression fixtures replayed in deterministic list order ahead of seeded generation.
    pub consumer_regressions: Vec<AtRestConsumerRegressionCase>,
}

/// Success summary returned by [`super::run_at_rest_cipher_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestPortContractSuccessReturn {
    /// Number of [`AtRestPortContractCheck`] suites verified (`7`).
    pub checks_verified: usize,
    /// Total verified producer, consumer, lifecycle, authentication, and direct-guard cases.
    pub cases_verified: usize,
}

/// Direct two-arm return alias for [`super::run_at_rest_cipher_port_contract`].
pub type AtRestPortContractReturn =
    Result<AtRestPortContractSuccessReturn, AtRestPortContractError>;

/// Heap-allocated sendable future returned by [`super::run_at_rest_cipher_port_contract`].
pub type AtRestPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = AtRestPortContractReturn> + Send + 'a>>;

/// Four-slot standalone function signature implemented by [`super::run_at_rest_cipher_port_contract`].
pub type AtRestPortContractFn = for<'a> fn(
    &'a AtRestPortContractDeps,
    AtRestPortContractParams,
    AtRestPortContractPayload,
) -> AtRestPortContractFuture<'a>;

/// Uniquely owned thread-safe, secret-free construction refusal surfaced by [`InMemoryAtRestCipherPort::try_new`] (`CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtRestSubstituteConstructionError {
    /// Caller supplied an all-zero `32`-byte deterministic seed.
    ZeroDeterministicSeed,
    /// Caller supplied `max_tracked_ciphertexts == 0`.
    EmptyCiphertextCapacity,
    /// Caller supplied `max_tracked_ciphertexts > MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS`.
    CapacityExceedsCeiling {
        /// Requested tracked ciphertext capacity.
        requested: usize,
        /// Hard ceiling [`MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS`].
        ceiling: usize,
    },
    /// Underlying [`SecretWrapperError`] raised while wrapping the deterministic seed key.
    SecretWrapper(SecretWrapperError),
}

/// Uniquely owned thread-safe, secret-free member error raised by [`InMemoryAtRestCipherPort`] and carried inside `AtRestCipherCause::MemberSource` (`CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtRestSubstituteMemberError {
    /// Underlying [`AtRestCipherDeclarationError`] raised during receipt decoding, staging, validation, or reconstruction.
    Declaration(AtRestCipherDeclarationError),
    /// Configured simulated outer-edge service fault refused or interrupted the call.
    OuterEdgeState {
        /// Active [`AtRestSubstituteServiceState`] that caused the fault.
        state: AtRestSubstituteServiceState,
    },
    /// Internal `std::sync::Mutex` guarding the custody ledger was poisoned by a prior panic.
    StateLockPoisoned,
    /// Key-only `ResumeByKey` invocation is unsupported because `at-rest-cipher-port` holds zero durable in-flight lease.
    UnsupportedResumeEnvelope {
        /// Cohesive operation targeted by the unsupported resume envelope.
        operation: AtRestCipherOperation,
    },
    /// Staged custody plaintext byte length exceeded `declaration.max_plaintext_bytes()`.
    PlaintextExceedsMemberCeiling {
        /// Actual staged plaintext byte length.
        actual_bytes: usize,
        /// Member declaration's maximum plaintext byte ceiling.
        declared_max_bytes: usize,
    },
    /// In-memory ciphertext ledger reached its configured `max_tracked_ciphertexts` bound.
    TrackedCapacityExhausted {
        /// Configured tracked ciphertext ceiling.
        max_tracked_ciphertexts: usize,
    },
    /// Checked `sealed_nonce_counter.checked_add(1)` overflowed `u64::MAX`.
    NonceSequenceOverflow,
    /// Supplied associated-data context transcript disagreed with the ciphertext's committed AAD digest.
    AssociatedDataMismatch {
        /// Operation (`Open` or `Erase`) that observed the associated-data mismatch.
        operation: AtRestCipherOperation,
    },
    /// Target ciphertext custody ID was unknown, header-mismatched, tampered, or authenticated under a wrong key.
    UntrackedOrTamperedCiphertext {
        /// Operation (`Open` or `Erase`) that rejected the ciphertext.
        operation: AtRestCipherOperation,
    },
    /// Target ciphertext or key slot has already been explicitly erased for `erasure_reason`.
    CiphertextAlreadyErased {
        /// Lifecycle erasure reason under which the entry was retired.
        erasure_reason: AtRestErasureReason,
    },
}

/// Uniquely owned thread-safe, secret-free error surfaced by [`super::run_at_rest_cipher_port_contract`] (`CR-07`).
#[derive(Debug, PartialEq, Eq)]
pub enum AtRestPortContractError {
    /// Runner received `cases_per_form == 0`.
    InvalidCaseCount,
    /// Runner `identifier` disagreed with `declaration.member_identifier()`.
    DeclarationIdentifierMismatch {
        /// Member identifier requested by runner parameters.
        expected_identifier: AtRestCipherIdentifier,
        /// Member identifier carried by the supplied declaration.
        declaration_identifier: AtRestCipherIdentifier,
    },
    /// Underlying [`AtRestCipherDeclarationError`] surfaced during fixture construction or receipt decoding.
    Declaration(AtRestCipherDeclarationError),
    /// Underlying [`AtRestCipherCompositionRefusal`] surfaced by [`crate::acceptance::accept_at_rest_cipher_forms`].
    Composition(AtRestCipherCompositionRefusal),
    /// Underlying [`AtRestProducerContractError`] surfaced by [`crate::call::run_at_rest_cipher_producer_contract`].
    ProducerContract(AtRestProducerContractError),
    /// Underlying [`AtRestConsumerContractError`] surfaced by [`crate::call::run_at_rest_cipher_consumer_contract`].
    ConsumerVerification(AtRestConsumerContractError),
    /// Target `identifier` was absent from `deps.call_deps.members`.
    UnboundPortMember {
        /// Unregistered member identifier.
        identifier: AtRestCipherIdentifier,
    },
    /// An expected-valid `call_at_rest_cipher` or direct `IAtRestCipherPort::invoke` call returned `Err(source)`.
    UnexpectedCallFailure {
        /// Port-contract check under which the call failed.
        check: AtRestPortContractCheck,
        /// Surfaced family-call error preserved intact.
        source: Box<AtRestCipherError>,
    },
    /// Target port violated an invariant verified by `check` during `operation`.
    ViolationDetected {
        /// Port-contract check that detected the violation.
        check: AtRestPortContractCheck,
        /// Cohesive operation on which the violation occurred.
        operation: AtRestCipherOperation,
    },
    /// Checked `usize::checked_add` overflowed while tallying verified checks or cases.
    CounterOverflow,
}

pub(super) type InternalPortContractUnitReturn = Result<(), AtRestPortContractError>;
pub(super) type InternalPortContractContextReturn =
    Result<AtRestAssociatedDataContext, AtRestPortContractError>;
pub(super) type InternalMemberBytesReturn<const N: usize> =
    Result<[u8; N], AtRestSubstituteMemberError>;
pub(super) type InternalMemberSecretReturn = Result<SecretWrapper, AtRestSubstituteMemberError>;
pub(super) type InternalMemberUnitReturn = Result<(), AtRestSubstituteMemberError>;
