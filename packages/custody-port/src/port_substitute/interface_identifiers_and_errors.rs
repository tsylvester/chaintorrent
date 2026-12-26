//! Constants, closed service-state and contract-check identifiers, secret-free error types, and named two-arm return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use crate::call::{CustodyConsumerContractError, CustodyProducerContractError};
use crate::declaration::{
    CustodyOperationKind, CustodyRecordKind, CustodyUserPresenceMode, DeviceRole,
};
use crate::error::{
    CustodyDisposition, CustodyError, CustodyRefusalDetailKind, CustodyUnconsumedInputs,
};
use crate::reconcile::CustodyReconcileError;
use idempotency_store_port::error::IdempotencyStoreError;

use super::interface_contract::{
    CustodyPortContractReport, CustodySubstituteSubjectFactory, PreparedCustodyPortContractSubject,
};
use super::interface_substitute::CustodyPortSubstitute;

/// Fixed `256`-bit `SecretFormDescriptor::WrappingKey` byte length required by [`CustodyPortSubstitute`] and [`CustodySubstituteSubjectFactory`] (`32`).
pub const CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES: usize = 32_usize;

/// `128`-bit `KMAC256` authentication tag width appended to every encrypted at-rest secret and `IssuanceSecretProduct` ciphertext (`16`).
pub const CUSTODY_SUBSTITUTE_AUTH_TAG_BYTES: usize = 16_usize;

/// `NIST SP 800-185` `KMAC256` customization tag isolating counter-mode at-rest custody keystream blocks.
pub const CUSTODY_SUBSTITUTE_KEYSTREAM_CUSTOMIZATION: &[u8] =
    b"chaintorrent.custody-substitute.at-rest-stream.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating `128`-bit at-rest custody authentication tags.
pub const CUSTODY_SUBSTITUTE_TAG_CUSTOMIZATION: &[u8] =
    b"chaintorrent.custody-substitute.at-rest-tag.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating deterministic public-commitment and public-key derivations.
pub const CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION: &[u8] =
    b"chaintorrent.custody-substitute.derivation.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating per-key `InputFingerprint` digests.
pub const CUSTODY_SUBSTITUTE_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.custody-substitute.fingerprint.v1";

/// Default seeded sample budget executed by [`super::run_custody_port_contract`] (`4`).
pub const DEFAULT_CUSTODY_PORT_CONTRACT_SAMPLE_COUNT: u32 = 4_u32;

/// Deterministic virtual-clock lease duration in Unix milliseconds used during `XA-03` reconciliation checks (`60_000`).
pub const CUSTODY_PORT_CONTRACT_LEASE_DURATION_MILLIS: u64 = 60_000_u64;

/// Deterministic virtual-clock retention duration in Unix milliseconds used during `XA-03` reconciliation checks (`300_000`).
pub const CUSTODY_PORT_CONTRACT_RETENTION_DURATION_MILLIS: u64 = 300_000_u64;

/// Closed explicit outer-edge refusal, upgrade-failure, recovery-conflict, and crash state set for [`CustodyPortSubstitute`] without adding mock variants to [`crate::declaration::CustodyIdentifier`].
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, XA-03@v3, BRANCH-SUBSTITUTE-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: CustodySubstituteState::ALL orders all eight closed states in strictly ascending Ord order with distinct lowercase snake-case name() spellings.
/// // Arrange: all variants of CustodySubstituteState::ALL reversed.
/// // Act: collect into a BTreeSet and project name() across each state.
/// // Assert: BTreeSet iteration equals CustodySubstituteState::ALL verbatim with eight distinct canonical spellings.
/// use std::collections::BTreeSet;
///
/// use custody_port::port_substitute::CustodySubstituteState;
///
/// // Arrange
/// let mut reversed = CustodySubstituteState::ALL.to_vec();
/// reversed.reverse();
///
/// // Act
/// let ordered: Vec<CustodySubstituteState> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let names: Vec<&'static str> = ordered.iter().copied().map(CustodySubstituteState::name).collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), CustodySubstituteState::ALL.as_slice());
/// assert_eq!(
///     names,
///     vec![
///         "healthy",
///         "locked_keyring",
///         "upgrade_identity_mismatch",
///         "held_envelope_decryption_failed",
///         "recovery_principal_conflict",
///         "interrupted_in_flight",
///         "contended_lease",
///         "backing_store_offline",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodySubstituteState {
    /// Normal operational state serving all admitted operations.
    Healthy,
    /// Outer-edge locked OS keyring / withheld user-presence state returning `PreEffectFailure` with moved unconsumed inputs.
    LockedKeyring,
    /// Outer-edge `IW-02`/`IW-04` upgrade identity re-derivation failure leaving active blobs unretired.
    UpgradeIdentityMismatch,
    /// Outer-edge `IW-04` held-envelope transient decryption verification failure leaving active blobs unretired.
    HeldEnvelopeDecryptionFailed,
    /// Outer-edge `IW-05` fresh-profile `Root` recovery principal binding conflict leaving active custody unchanged.
    RecoveryPrincipalConflict,
    /// Outer-edge in-flight crash interruption staging unsettled work for `ResumeByKey` reconciliation and returning `AmbiguousInFlightFailure`.
    InterruptedInFlight,
    /// Outer-edge overlapping active lease conflict returning `PreEffectFailure` (`LiveLeaseConflict`) with moved unconsumed inputs.
    ContendedLease,
    /// Outer-edge backing keystore offline state returning `PreEffectFailure` (`BackingStoreUnavailable`) with moved unconsumed inputs.
    BackingStoreOffline,
}

/// Closed identifier enumerating all ten port-contract verification checks executed by [`super::run_custody_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, XA-03@v3, BRANCH-SUBSTITUTE-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: CustodyPortContractCheck::ALL orders all ten checks in strictly ascending Ord order with distinct lowercase snake-case name() spellings.
/// // Arrange: all ten CustodyPortContractCheck::ALL variants reversed.
/// // Act: collect into a BTreeSet and project name() across each check.
/// // Assert: BTreeSet iteration equals CustodyPortContractCheck::ALL verbatim with ten unique snake-case names.
/// use std::collections::BTreeSet;
///
/// use custody_port::port_substitute::CustodyPortContractCheck;
///
/// // Arrange
/// let mut reversed = CustodyPortContractCheck::ALL.to_vec();
/// reversed.reverse();
///
/// // Act
/// let ordered: Vec<CustodyPortContractCheck> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let names: Vec<&'static str> = ordered.iter().copied().map(CustodyPortContractCheck::name).collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), CustodyPortContractCheck::ALL.as_slice());
/// assert_eq!(
///     names,
///     vec![
///         "producer_baseline",
///         "consumer_refusals",
///         "root_role_confinement",
///         "single_use_issuance_storage",
///         "entitlement_envelope_persistence",
///         "in_place_upgrade_rollback_and_finalization",
///         "fresh_profile_root_recovery",
///         "revoked_device_local_purge",
///         "outer_edge_fault_handling",
///         "lapsed_lease_reconciliation",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyPortContractCheck {
    /// Delegated `crate::call::run_custody_producer_contract` baseline conformance.
    ProducerBaseline,
    /// Delegated `crate::call::run_custody_consumer_contract` refusal and unconsumed-recovery checks.
    ConsumerRefusals,
    /// `Root`-confined authority, `MemoryOnly` rejection, and `Q17g` pairwise-algebra rejection.
    RootRoleConfinement,
    /// Single-use `R_Z`-erased issuance-secret parameter-set digest guard, commit receipt, and read-back.
    SingleUseIssuanceStorage,
    /// Non-secret entitlement-envelope persistence, read-back, and missing-envelope signaling.
    EntitlementEnvelopePersistence,
    /// `IW-02`/`IW-04` upgrade rollback on verification failure and atomic finalization retiring old blobs.
    InPlaceUpgradeRollbackAndFinalization,
    /// `IW-05` fresh-profile `Root` recovery restoring archived entitlement envelopes and refusing binding conflicts.
    FreshProfileRootRecovery,
    /// `CR-07`/`IW-05` revoked-device local custody purge erasing blobs and retiring wrapping keys.
    RevokedDeviceLocalPurge,
    /// Injected outer-edge fault states, `KeyPayloadMismatch`, and `ReplayedFailure` behavior.
    OuterEdgeFaultHandling,
    /// End-to-end `XA-03` lapsed-lease reconciliation via `reconcile_custody` over `IdempotencyStorePortSubstitute`.
    LapsedLeaseReconciliation,
}

/// Uniquely owned secret-free setup validation error returned by [`CustodyPortSubstitute::try_new`] and [`CustodySubstituteSubjectFactory::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodySubstituteSetupError {
    /// Supplied wrapping key did not match `SecretFormDescriptor::WrappingKey { declared_byte_length: 32 }`.
    InvalidWrappingKeyForm {
        /// Actual [`SecretFormDescriptor`] carried by the rejected wrapping key.
        actual_form: SecretFormDescriptor,
    },
    /// Supplied `32`-byte `WrappingKey` contained all-zero bytes.
    AllZeroWrappingKeyMaterial,
    /// Supplied initial Unix timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
}

/// Uniquely owned secret-free opaque member error boxed inside [`CustodyError`] by [`CustodyPortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodySubstituteMemberError {
    /// Simulated locked OS keyring or withheld user-presence confirmation (`LockedKeyring`).
    KeyringLocked {
        /// Custody operation rejected while the keyring was locked.
        operation_kind: CustodyOperationKind,
        /// Required user-presence confirmation mode.
        user_presence_mode: CustodyUserPresenceMode,
    },
    /// Simulated offline backing keystore (`BackingStoreOffline` or interrupted read).
    BackingStoreUnavailable {
        /// Custody operation rejected while the backing store was offline.
        operation_kind: CustodyOperationKind,
    },
    /// Simulated in-flight crash interruption leaving unsettled custody for `ResumeByKey` reconciliation (`InterruptedInFlight`).
    InFlightMutationInterrupted {
        /// Irreversible custody operation interrupted in flight.
        operation_kind: CustodyOperationKind,
    },
    /// Requested non-entitlement custodied record was absent or failed header parity on read.
    MissingCustodiedRecord {
        /// Device custody role queried.
        device_role: DeviceRole,
        /// Missing custodied record kind.
        record_kind: CustodyRecordKind,
    },
    /// Stored at-rest ciphertext failed `128`-bit `KMAC256` authentication tag verification or reconstruction.
    CipherIntegrityCorrupted {
        /// Record kind whose stored ciphertext failed integrity verification.
        record_kind: CustodyRecordKind,
    },
    /// Wrapping-key generation counter reached `u64::MAX` and cannot advance.
    KeyGenerationOverflow {
        /// Last active wrapping-key generation counter before overflow.
        last_generation: u64,
    },
    /// Monotonic [`FencingToken`] sequence reached `u64::MAX` and cannot advance.
    FencingSequenceExhausted {
        /// Last authoritative [`FencingToken`] issued before overflow.
        last_token: FencingToken,
    },
}

/// Move-only (`!Clone`, `!Copy`), uniquely owned, secret-free thread-safe error returned by [`super::run_custody_port_contract`].
#[derive(PartialEq, Eq)]
pub enum CustodyPortContractError {
    /// Requested `sample_count` fell outside `[min_count, max_count]`.
    SampleCountOutOfBounds {
        /// Caller-supplied sample count.
        actual_count: u32,
        /// Inclusive minimum allowed sample count.
        min_count: u32,
        /// Inclusive maximum allowed sample count.
        max_count: u32,
    },
    /// Caller supplied zero `initial_unix_millis` (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Subject factory failed to prepare an isolated port-contract subject.
    SubjectSetup {
        /// Active [`CustodyPortContractCheck`] during which setup failed.
        check: CustodyPortContractCheck,
        /// Intact [`CustodyError`] returned by the subject factory.
        source: CustodyError,
    },
    /// Delegated `crate::call::run_custody_producer_contract` failed.
    ProducerBaseline(Box<CustodyProducerContractError>),
    /// Delegated `crate::call::run_custody_consumer_contract` failed.
    ConsumerRefusals(Box<CustodyConsumerContractError>),
    /// An expected-valid [`crate::call::call_custody`] or fault-controller call returned an unexpected [`CustodyError`].
    PortCall {
        /// Active [`CustodyPortContractCheck`] observing the unexpected error.
        check: CustodyPortContractCheck,
        /// Custody operation under test.
        operation_kind: CustodyOperationKind,
        /// Intact [`CustodyError`] returned by the subject.
        source: CustodyError,
    },
    /// [`crate::reconcile::reconcile_custody`] returned an unexpected [`CustodyReconcileError`].
    ReconcileCall {
        /// Active [`CustodyPortContractCheck`] observing the unexpected reconciliation error.
        check: CustodyPortContractCheck,
        /// Intact boxed [`CustodyReconcileError`].
        source: Box<CustodyReconcileError>,
    },
    /// Setting up or driving [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`] failed.
    IdempotencyStoreSetup {
        /// Active [`CustodyPortContractCheck`] observing the store error.
        check: CustodyPortContractCheck,
        /// Intact boxed [`IdempotencyStoreError`].
        source: Box<IdempotencyStoreError>,
    },
    /// An invocation expected to refuse with `expected_detail_kind` unexpectedly succeeded.
    ExpectedRefusalAbsent {
        /// Active [`CustodyPortContractCheck`] expecting refusal.
        check: CustodyPortContractCheck,
        /// Custody operation that unexpectedly succeeded.
        operation_kind: CustodyOperationKind,
        /// Expected [`CustodyRefusalDetailKind`].
        expected_detail_kind: CustodyRefusalDetailKind,
    },
    /// An observed failure diverged from the expected `(CustodyDisposition, Option<CustodyRefusalDetailKind>)`.
    DispositionOrDetailMismatch {
        /// Active [`CustodyPortContractCheck`] observing the mismatch.
        check: CustodyPortContractCheck,
        /// Custody operation returning the mismatched error.
        operation_kind: CustodyOperationKind,
        /// Expected [`CustodyDisposition`].
        expected_disposition: CustodyDisposition,
        /// Actual [`CustodyDisposition`] returned by the subject.
        actual_disposition: CustodyDisposition,
        /// Expected [`CustodyRefusalDetailKind`], or `None` for opaque member errors.
        expected_detail_kind: Option<CustodyRefusalDetailKind>,
        /// Actual [`CustodyRefusalDetailKind`] returned by the subject.
        actual_detail_kind: Option<CustodyRefusalDetailKind>,
    },
    /// Recovered [`CustodyUnconsumedInputs`] disagreed with the expected twin wrappers under constant-time equality.
    UnconsumedRecoveryMismatch {
        /// Active [`CustodyPortContractCheck`] observing the unconsumed-wrapper mismatch.
        check: CustodyPortContractCheck,
        /// Custody operation whose unconsumed-wrapper recovery failed.
        operation_kind: CustodyOperationKind,
        /// Expected unconsumed secret and single-use wrappers.
        expected_inputs: Box<CustodyUnconsumedInputs>,
        /// Actual unconsumed secret and single-use wrappers returned by the subject.
        actual_inputs: Box<CustodyUnconsumedInputs>,
    },
    /// A custody confinement, upgrade rollback/finalization, recovery, purge, or reconciliation state invariant failed.
    StateInvariantBroken {
        /// Active [`CustodyPortContractCheck`] detecting the invariant failure.
        check: CustodyPortContractCheck,
        /// Custody operation whose observed state violated the protocol invariant.
        operation_kind: CustodyOperationKind,
    },
}

/// Direct two-arm constructor return alias for [`CustodyPortSubstitute::try_new`].
pub type CustodyPortSubstituteTryNewReturn =
    Result<CustodyPortSubstitute, CustodySubstituteSetupError>;

/// Direct two-arm constructor return alias for [`CustodySubstituteSubjectFactory::try_new`].
pub type CustodySubstituteSubjectFactoryTryNewReturn =
    Result<CustodySubstituteSubjectFactory, CustodySubstituteSetupError>;

/// Direct two-arm control return alias for [`super::ICustodyPortContractFaultController::set_fault_state`].
pub type SetCustodyContractFaultStateReturn = Result<CustodySubstituteState, CustodyError>;

/// Direct two-arm subject preparation return alias for [`super::ICustodyPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareCustodyPortContractSubjectReturn =
    Result<PreparedCustodyPortContractSubject, CustodyError>;

/// Direct two-arm port-contract runner return alias for [`super::run_custody_port_contract`].
pub type CustodyPortContractReturn = Result<CustodyPortContractReport, CustodyPortContractError>;
